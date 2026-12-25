import { Router, type Response } from 'express';
import { z } from 'zod';
import type { ServerConfig } from '../config/env.js';
import {
  requireAuth,
  WEB_CSRF_COOKIE,
  WEB_SESSION_COOKIE,
  type AuthenticatedRequest,
} from '../middleware/auth.js';
import { AccountModel } from '../models/Account.js';
import {
  ActionGrantModel,
  OtpChallengeModel,
  PendingVerificationModel,
  SessionModel,
} from '../models/Auth.js';
import { BrevoError, sendBrevoTemplateEmail } from '../services/brevo.js';
import { consumeRollingRateLimit } from '../services/rateLimit.js';
import {
  computeOtpHmac,
  generateSixDigitOtp,
  hashPasswordVerifier,
  normalizeEmail,
  randomToken,
  randomUuid,
  sha256Hex,
  validatePasswordPolicy,
  verifyOtpHmac,
  verifyPasswordVerifier,
} from '../utils/crypto.js';

const emailSchema = z.string().trim().email().max(254);

const vaultKeyMetaSchema = z.object({
  wrappedVaultKey: z.string().min(16).max(1024),
  wrapIv: z.string().min(12).max(128),
  kdfSalt: z.string().min(16).max(128),
  kdfAlgorithm: z.literal('argon2id'),
  kdfTimeCost: z.number().int().min(1).max(20),
  kdfMemoryKiB: z.number().int().min(1024).max(524288),
  kdfParallelism: z.number().int().min(1).max(8),
  keyVersion: z.number().int().min(1).max(100),
});

function getClientIp(req: { ip?: string; socket?: { remoteAddress?: string } }): string {
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function setWebSessionCookies(
  res: Response,
  config: ServerConfig,
  rawToken: string,
  csrfToken: string
): void {
  const isProd = config.nodeEnv === 'production';
  res.cookie(WEB_SESSION_COOKIE, rawToken, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    maxAge: config.webSessionTtlSeconds * 1000,
    path: '/',
  });
  res.cookie(WEB_CSRF_COOKIE, csrfToken, {
    httpOnly: false,
    secure: isProd,
    sameSite: 'lax',
    maxAge: config.webSessionTtlSeconds * 1000,
    path: '/',
  });
}

function clearWebSessionCookies(res: Response, config: ServerConfig): void {
  const isProd = config.nodeEnv === 'production';
  res.clearCookie(WEB_SESSION_COOKIE, { path: '/', httpOnly: true, secure: isProd, sameSite: 'lax' });
  res.clearCookie(WEB_CSRF_COOKIE, { path: '/', httpOnly: false, secure: isProd, sameSite: 'lax' });
}

function formatAccountResponse(account: {
  accountId: string;
  name: string;
  emailDisplay: string;
  vaultKeyMeta: unknown;
  offlineRecovery: unknown;
  trustedDevices: unknown;
  vaultRevision: number;
}) {
  return {
    accountId: account.accountId,
    name: account.name,
    email: account.emailDisplay,
    vaultKeyMeta: account.vaultKeyMeta,
    recoveryMeta: {
      offlineRecovery: account.offlineRecovery,
      trustedDevices: account.trustedDevices,
    },
    vaultRevision: account.vaultRevision,
  };
}

export function createAuthRouter(config: ServerConfig): Router {
  const router = Router();

  router.get('/policy', (_req, res) => {
    res.json({
      passwordMinLength: config.passwordMinLength,
      passwordMaxLength: config.passwordMaxLength,
      otpLength: 6,
      otpExpiresSeconds: 300,
      otpResendSeconds: 60,
      loginMaxAttempts: 5,
      loginWindowSeconds: 60,
    });
  });

  // 1. Registration: Start (Name + Email -> Send OTP)
  router.post('/register/start', async (req, res) => {
    const parsed = z
      .object({
        name: z.string().trim().min(1, 'Name is required.').max(100),
        email: emailSchema,
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Valid name and email are required.' });
      return;
    }

    const emailNormalized = normalizeEmail(parsed.data.email);
    const ip = getClientIp(req);

    const ipLimit = await consumeRollingRateLimit(`otp_send:ip:${ip}`, 15, 300);
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: ipLimit.retryAfterSeconds,
        message: `Too many requests. Try again in ${ipLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const acctLimit = await consumeRollingRateLimit(`otp_send:signup:${emailNormalized}`, 5, 900);
    if (!acctLimit.allowed) {
      res.setHeader('Retry-After', String(acctLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: acctLimit.retryAfterSeconds,
        message: `Too many verification requests. Try again in ${acctLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const existingAccount = await AccountModel.exists({ emailNormalized });
    if (existingAccount) {
      res.status(409).json({
        error: 'ACCOUNT_EXISTS',
        message: 'An account with this email already exists.',
      });
      return;
    }

    // Check 60s resend cooldown
    const now = new Date();
    const latest = await OtpChallengeModel.findOne({
      emailNormalized,
      purpose: 'signup',
      superseded: false,
      consumed: false,
    }).sort({ createdAt: -1 });

    if (latest && latest.resendAvailableAt > now) {
      const waitSec = Math.ceil((latest.resendAvailableAt.getTime() - now.getTime()) / 1000);
      res.setHeader('Retry-After', String(waitSec));
      res.status(429).json({
        error: 'RESEND_COOLDOWN',
        retryAfterSeconds: waitSec,
        message: `Please wait ${waitSec}s before requesting another code.`,
      });
      return;
    }

    // Supersede previous active signup challenges
    await OtpChallengeModel.updateMany(
      { emailNormalized, purpose: 'signup', consumed: false, superseded: false },
      { $set: { superseded: true } }
    );

    await PendingVerificationModel.findOneAndUpdate(
      { emailNormalized },
      {
        emailNormalized,
        emailDisplay: parsed.data.email.trim(),
        name: parsed.data.name,
        expiresAt: new Date(now.getTime() + 30 * 60 * 1000),
      },
      { upsert: true, returnDocument: 'after' }
    );

    const challengeId = randomUuid();
    const code = generateSixDigitOtp();
    const codeHmac = computeOtpHmac(config.otpHmacKey, challengeId, emailNormalized, 'signup', code);

    const challenge = await OtpChallengeModel.create({
      challengeId,
      emailNormalized,
      purpose: 'signup',
      codeHmac,
      attempts: 0,
      maxAttempts: 5,
      consumed: false,
      superseded: false,
      resendAvailableAt: new Date(now.getTime() + 60 * 1000),
      expiresAt: new Date(now.getTime() + 5 * 60 * 1000),
    });

    try {
      await sendBrevoTemplateEmail(config, {
        toEmail: parsed.data.email.trim(),
        toName: parsed.data.name,
        templateId: config.brevo.signupTemplateId ?? 0,
        params: {
          code,
          expires_minutes: 5,
          name: parsed.data.name,
        },
        idempotencyKey: `signup-${challengeId}`,
      });
    } catch (err) {
      await OtpChallengeModel.updateOne({ _id: challenge._id }, { $set: { superseded: true } });
      if (err instanceof BrevoError) {
        res.status(err.statusCode).json({
          error: err.code,
          message: 'Unable to send verification email right now. Please try again later.',
        });
        return;
      }
      res.status(503).json({
        error: 'EMAIL_DELIVERY_FAILED',
        message: 'Unable to send verification email right now. Please try again later.',
      });
      return;
    }

    res.status(200).json({
      challengeId,
      resendAfterSeconds: 60,
      expiresInSeconds: 300,
    });
  });

  // 2. Registration: Verify OTP
  router.post('/register/verify', async (req, res) => {
    const parsed = z
      .object({
        challengeId: z.string().uuid(),
        email: emailSchema,
        code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit verification code.'),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid verification code format.' });
      return;
    }

    const emailNormalized = normalizeEmail(parsed.data.email);
    const ip = getClientIp(req);

    const ipLimit = await consumeRollingRateLimit(`otp_verify:ip:${ip}`, 25, 300);
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: ipLimit.retryAfterSeconds,
        message: `Too many attempts. Try again in ${ipLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const acctLimit = await consumeRollingRateLimit(`otp_verify:signup:${emailNormalized}`, 15, 900);
    if (!acctLimit.allowed) {
      res.setHeader('Retry-After', String(acctLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: acctLimit.retryAfterSeconds,
        message: `Too many verification attempts. Try again in ${acctLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const now = new Date();
    const challenge = await OtpChallengeModel.findOne({
      challengeId: parsed.data.challengeId,
      emailNormalized,
      purpose: 'signup',
      consumed: false,
      superseded: false,
      expiresAt: { $gt: now },
    });

    if (!challenge || challenge.attempts >= challenge.maxAttempts) {
      res.status(400).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Verification code is invalid or expired.',
      });
      return;
    }

    const valid = verifyOtpHmac(
      config.otpHmacKey,
      challenge.challengeId,
      emailNormalized,
      'signup',
      parsed.data.code,
      challenge.codeHmac
    );

    if (!valid) {
      await OtpChallengeModel.updateOne(
        { _id: challenge._id, consumed: false },
        { $inc: { attempts: 1 } }
      );
      res.status(400).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Verification code is invalid or expired.',
      });
      return;
    }

    const consumed = await OtpChallengeModel.findOneAndUpdate(
      {
        _id: challenge._id,
        consumed: false,
        superseded: false,
        expiresAt: { $gt: now },
        attempts: { $lt: challenge.maxAttempts },
      },
      { $set: { consumed: true } },
      { returnDocument: 'after' }
    );

    if (!consumed) {
      res.status(400).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Verification code is invalid or expired.',
      });
      return;
    }

    const rawGrant = randomToken(32);
    await ActionGrantModel.create({
      grantHash: sha256Hex(rawGrant),
      emailNormalized,
      purpose: 'signup_complete',
      consumed: false,
      expiresAt: new Date(now.getTime() + 10 * 60 * 1000),
    });

    res.json({ signupGrant: rawGrant });
  });

  // 3. Registration: Complete Account Setup
  router.post('/register/complete', async (req, res) => {
    const parsed = z
      .object({
        signupGrant: z.string().min(20),
        password: z.string(),
        vaultKeyMeta: vaultKeyMetaSchema,
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid account setup payload.' });
      return;
    }

    const policy = validatePasswordPolicy(
      parsed.data.password,
      config.passwordMinLength,
      config.passwordMaxLength
    );
    if (!policy.valid) {
      res.status(400).json({ error: 'PASSWORD_POLICY', message: policy.reason });
      return;
    }

    const now = new Date();
    const grant = await ActionGrantModel.findOneAndUpdate(
      {
        grantHash: sha256Hex(parsed.data.signupGrant),
        purpose: 'signup_complete',
        consumed: false,
        expiresAt: { $gt: now },
      },
      { $set: { consumed: true } },
      { returnDocument: 'after' }
    );

    if (!grant) {
      res.status(400).json({
        error: 'GRANT_INVALID',
        message: 'Signup verification expired. Please start again.',
      });
      return;
    }

    const pending = await PendingVerificationModel.findOne({
      emailNormalized: grant.emailNormalized,
      expiresAt: { $gt: now },
    });

    if (!pending) {
      res.status(400).json({
        error: 'PENDING_EXPIRED',
        message: 'Signup session expired. Please start again.',
      });
      return;
    }

    const existing = await AccountModel.exists({ emailNormalized: grant.emailNormalized });
    if (existing) {
      res.status(409).json({
        error: 'ACCOUNT_EXISTS',
        message: 'An account with this email already exists.',
      });
      return;
    }

    const accountId = randomUuid();
    const authVerifier = hashPasswordVerifier(parsed.data.password);

    await AccountModel.create({
      accountId,
      emailNormalized: pending.emailNormalized,
      emailDisplay: pending.emailDisplay,
      name: pending.name,
      authVerifier,
      vaultKeyMeta: parsed.data.vaultKeyMeta,
      vaultRevision: 0,
      passwordUpdatedAt: now,
    });

    await PendingVerificationModel.deleteOne({ _id: pending._id });

    res.status(201).json({
      ok: true,
      email: pending.emailDisplay,
    });
  });

  // 4. Login (Email + Password only, 5 attempts / rolling 60s per account across Web & Android)
  router.post('/login', async (req, res) => {
    const parsed = z
      .object({
        email: emailSchema,
        password: z.string().min(1),
        clientType: z.enum(['web', 'android']).default('web'),
        deviceLabel: z.string().trim().max(80).optional(),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Email and password are required.' });
      return;
    }

    const emailNormalized = normalizeEmail(parsed.data.email);
    const ip = getClientIp(req);

    const ipLimit = await consumeRollingRateLimit(`login:ip:${ip}`, 30, 60);
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: ipLimit.retryAfterSeconds,
        message: `Too many login attempts. Try again in ${ipLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const acctLimit = await consumeRollingRateLimit(`login:acct:${emailNormalized}`, 5, 60);
    if (!acctLimit.allowed) {
      res.setHeader('Retry-After', String(acctLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: acctLimit.retryAfterSeconds,
        message: `Too many login attempts. Try again in ${acctLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const account = await AccountModel.findOne({ emailNormalized });
    const passwordOk = account
      ? verifyPasswordVerifier(parsed.data.password, account.authVerifier)
      : false;

    if (!account || !passwordOk) {
      res.status(401).json({
        error: 'INVALID_CREDENTIALS',
        message: 'Invalid email or password.',
      });
      return;
    }

    const now = new Date();
    const sessionId = randomUuid();
    const rawToken = randomToken(32);
    const csrfToken = randomToken(24);
    const isAndroid = parsed.data.clientType === 'android';
    const rawRefreshToken = isAndroid ? randomToken(32) : undefined;

    const expiresAt = new Date(
      now.getTime() +
        (isAndroid ? config.mobileAccessTtlSeconds : config.webSessionTtlSeconds) * 1000
    );
    const refreshExpiresAt = isAndroid
      ? new Date(now.getTime() + config.mobileRefreshTtlSeconds * 1000)
      : undefined;

    await SessionModel.create({
      sessionId,
      accountId: account.accountId,
      clientType: parsed.data.clientType,
      tokenHash: sha256Hex(rawToken),
      refreshTokenHash: rawRefreshToken ? sha256Hex(rawRefreshToken) : undefined,
      csrfToken,
      deviceLabel: parsed.data.deviceLabel,
      ipAddress: ip,
      revoked: false,
      expiresAt,
      refreshExpiresAt,
    });

    if (!isAndroid) {
      setWebSessionCookies(res, config, rawToken, csrfToken);
      res.json({
        account: formatAccountResponse(account),
        csrfToken,
      });
      return;
    }

    res.json({
      account: formatAccountResponse(account),
      accessToken: rawToken,
      refreshToken: rawRefreshToken,
      expiresAt: expiresAt.toISOString(),
    });
  });

  // 5. Refresh Token (Android)
  router.post('/refresh', async (req, res) => {
    const parsed = z.object({ refreshToken: z.string().min(20) }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Refresh token required.' });
      return;
    }

    const now = new Date();
    const oldHash = sha256Hex(parsed.data.refreshToken);
    const newAccess = randomToken(32);
    const newRefresh = randomToken(32);
    const newExpiresAt = new Date(now.getTime() + config.mobileAccessTtlSeconds * 1000);
    const newRefreshExpiresAt = new Date(now.getTime() + config.mobileRefreshTtlSeconds * 1000);

    const session = await SessionModel.findOneAndUpdate(
      {
        refreshTokenHash: oldHash,
        clientType: 'android',
        revoked: false,
        refreshExpiresAt: { $gt: now },
      },
      {
        $set: {
          tokenHash: sha256Hex(newAccess),
          refreshTokenHash: sha256Hex(newRefresh),
          expiresAt: newExpiresAt,
          refreshExpiresAt: newRefreshExpiresAt,
        },
      },
      { returnDocument: 'after' }
    );

    if (!session) {
      res.status(401).json({ error: 'SESSION_INVALID', message: 'Refresh token is invalid or expired.' });
      return;
    }

    res.json({
      accessToken: newAccess,
      refreshToken: newRefresh,
      expiresAt: newExpiresAt.toISOString(),
    });
  });

  // 6. Current Session Profile
  router.get('/me', requireAuth, async (req: AuthenticatedRequest, res) => {
    const account = await AccountModel.findOne({ accountId: req.accountId });
    if (!account) {
      res.status(401).json({ error: 'SESSION_INVALID', message: 'Account not found.' });
      return;
    }
    res.json({
      account: formatAccountResponse(account),
      csrfToken: req.session?.csrfToken,
    });
  });

  // 7. Logout
  router.post('/logout', requireAuth, async (req: AuthenticatedRequest, res) => {
    if (req.session) {
      await SessionModel.updateOne({ _id: req.session._id }, { $set: { revoked: true } });
    }
    clearWebSessionCookies(res, config);
    res.json({ ok: true });
  });

  // 8. Forgot Password: Start (uniform response for registered & unknown emails)
  router.post('/reset/start', async (req, res) => {
    const parsed = z.object({ email: emailSchema }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Valid email is required.' });
      return;
    }

    const emailNormalized = normalizeEmail(parsed.data.email);
    const ip = getClientIp(req);

    const ipLimit = await consumeRollingRateLimit(`otp_send:ip:${ip}`, 15, 300);
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: ipLimit.retryAfterSeconds,
        message: `Too many requests. Try again in ${ipLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const acctLimit = await consumeRollingRateLimit(`otp_send:reset:${emailNormalized}`, 5, 900);
    if (!acctLimit.allowed) {
      res.setHeader('Retry-After', String(acctLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: acctLimit.retryAfterSeconds,
        message: `Too many reset requests. Try again in ${acctLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const now = new Date();
    const latest = await OtpChallengeModel.findOne({
      emailNormalized,
      purpose: 'reset',
      superseded: false,
      consumed: false,
    }).sort({ createdAt: -1 });

    if (latest && latest.resendAvailableAt > now) {
      const waitSec = Math.ceil((latest.resendAvailableAt.getTime() - now.getTime()) / 1000);
      res.setHeader('Retry-After', String(waitSec));
      res.status(429).json({
        error: 'RESEND_COOLDOWN',
        retryAfterSeconds: waitSec,
        message: `Please wait ${waitSec}s before requesting another code.`,
      });
      return;
    }

    const account = await AccountModel.findOne({ emailNormalized });
    const challengeId = randomUuid();

    if (!account) {
      // Never send a reset code to an unregistered address; perform comparable dummy HMAC work
      const dummyCode = generateSixDigitOtp();
      computeOtpHmac(config.otpHmacKey, challengeId, emailNormalized, 'reset', dummyCode);
      res.status(200).json({
        ok: true,
        challengeId,
        resendAfterSeconds: 60,
        expiresInSeconds: 300,
      });
      return;
    }

    await OtpChallengeModel.updateMany(
      { emailNormalized, purpose: 'reset', consumed: false, superseded: false },
      { $set: { superseded: true } }
    );

    const code = generateSixDigitOtp();
    const codeHmac = computeOtpHmac(config.otpHmacKey, challengeId, emailNormalized, 'reset', code);

    const challenge = await OtpChallengeModel.create({
      challengeId,
      emailNormalized,
      purpose: 'reset',
      codeHmac,
      attempts: 0,
      maxAttempts: 5,
      consumed: false,
      superseded: false,
      resendAvailableAt: new Date(now.getTime() + 60 * 1000),
      expiresAt: new Date(now.getTime() + 5 * 60 * 1000),
    });

    try {
      await sendBrevoTemplateEmail(config, {
        toEmail: account.emailDisplay,
        toName: account.name,
        templateId: config.brevo.resetTemplateId ?? 0,
        params: {
          code,
          expires_minutes: 5,
          name: account.name,
        },
        idempotencyKey: `reset-${challengeId}`,
      });
    } catch (err) {
      await OtpChallengeModel.updateOne({ _id: challenge._id }, { $set: { superseded: true } });
      if (err instanceof BrevoError) {
        res.status(err.statusCode).json({
          error: err.code,
          message: 'Unable to send reset email right now. Please try again later.',
        });
        return;
      }
      res.status(503).json({
        error: 'EMAIL_DELIVERY_FAILED',
        message: 'Unable to send reset email right now. Please try again later.',
      });
      return;
    }

    res.status(200).json({
      ok: true,
      challengeId,
      resendAfterSeconds: 60,
      expiresInSeconds: 300,
    });
  });

  // 9. Forgot Password: Verify OTP
  router.post('/reset/verify', async (req, res) => {
    const parsed = z
      .object({
        challengeId: z.string().uuid(),
        email: emailSchema,
        code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit verification code.'),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid verification code format.' });
      return;
    }

    const emailNormalized = normalizeEmail(parsed.data.email);
    const ip = getClientIp(req);

    const ipLimit = await consumeRollingRateLimit(`otp_verify:ip:${ip}`, 25, 300);
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: ipLimit.retryAfterSeconds,
        message: `Too many attempts. Try again in ${ipLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const acctLimit = await consumeRollingRateLimit(`otp_verify:reset:${emailNormalized}`, 15, 900);
    if (!acctLimit.allowed) {
      res.setHeader('Retry-After', String(acctLimit.retryAfterSeconds));
      res.status(429).json({
        error: 'RATE_LIMITED',
        retryAfterSeconds: acctLimit.retryAfterSeconds,
        message: `Too many verification attempts. Try again in ${acctLimit.retryAfterSeconds}s.`,
      });
      return;
    }

    const now = new Date();
    const challenge = await OtpChallengeModel.findOne({
      challengeId: parsed.data.challengeId,
      emailNormalized,
      purpose: 'reset',
      consumed: false,
      superseded: false,
      expiresAt: { $gt: now },
    });

    if (!challenge || challenge.attempts >= challenge.maxAttempts) {
      res.status(400).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Verification code is invalid or expired.',
      });
      return;
    }

    const valid = verifyOtpHmac(
      config.otpHmacKey,
      challenge.challengeId,
      emailNormalized,
      'reset',
      parsed.data.code,
      challenge.codeHmac
    );

    if (!valid) {
      await OtpChallengeModel.updateOne(
        { _id: challenge._id, consumed: false },
        { $inc: { attempts: 1 } }
      );
      res.status(400).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Verification code is invalid or expired.',
      });
      return;
    }

    const consumed = await OtpChallengeModel.findOneAndUpdate(
      {
        _id: challenge._id,
        consumed: false,
        superseded: false,
        expiresAt: { $gt: now },
        attempts: { $lt: challenge.maxAttempts },
      },
      { $set: { consumed: true } },
      { returnDocument: 'after' }
    );

    if (!consumed) {
      res.status(400).json({
        error: 'OTP_INVALID_OR_EXPIRED',
        message: 'Verification code is invalid or expired.',
      });
      return;
    }

    const rawGrant = randomToken(32);
    await ActionGrantModel.create({
      grantHash: sha256Hex(rawGrant),
      emailNormalized,
      purpose: 'reset_complete',
      consumed: false,
      expiresAt: new Date(now.getTime() + 10 * 60 * 1000),
    });

    res.json({ resetGrant: rawGrant });
  });

  // 10. Forgot Password: Complete Reset (Preserves encrypted vault, revokes all sessions)
  router.post('/reset/complete', async (req, res) => {
    const parsed = z
      .object({
        resetGrant: z.string().min(20),
        newPassword: z.string(),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid password reset payload.' });
      return;
    }

    const policy = validatePasswordPolicy(
      parsed.data.newPassword,
      config.passwordMinLength,
      config.passwordMaxLength
    );
    if (!policy.valid) {
      res.status(400).json({ error: 'PASSWORD_POLICY', message: policy.reason });
      return;
    }

    const now = new Date();
    const grant = await ActionGrantModel.findOneAndUpdate(
      {
        grantHash: sha256Hex(parsed.data.resetGrant),
        purpose: 'reset_complete',
        consumed: false,
        expiresAt: { $gt: now },
      },
      { $set: { consumed: true } },
      { returnDocument: 'after' }
    );

    if (!grant) {
      res.status(400).json({
        error: 'GRANT_INVALID',
        message: 'Reset verification expired. Please request a new code.',
      });
      return;
    }

    const account = await AccountModel.findOne({ emailNormalized: grant.emailNormalized });
    if (!account) {
      res.status(400).json({ error: 'ACCOUNT_NOT_FOUND', message: 'Account not found.' });
      return;
    }

    const newVerifier = hashPasswordVerifier(parsed.data.newPassword);
    await AccountModel.updateOne(
      { accountId: account.accountId },
      { $set: { authVerifier: newVerifier, passwordUpdatedAt: now } }
    );

    // Revoke all sessions, outstanding reset grants, and active OTP challenges
    await Promise.all([
      SessionModel.updateMany({ accountId: account.accountId }, { $set: { revoked: true } }),
      ActionGrantModel.updateMany(
        { emailNormalized: account.emailNormalized, purpose: 'reset_complete', consumed: false },
        { $set: { consumed: true } }
      ),
      OtpChallengeModel.updateMany(
        { emailNormalized: account.emailNormalized, purpose: 'reset', consumed: false },
        { $set: { superseded: true } }
      ),
    ]);

    // Send password-changed notification via Brevo (best effort, never blocks reset completion)
    if (config.brevo.passwordChangedTemplateId && config.brevo.apiKey) {
      sendBrevoTemplateEmail(config, {
        toEmail: account.emailDisplay,
        toName: account.name,
        templateId: config.brevo.passwordChangedTemplateId,
        params: {
          name: account.name,
          changed_at: now.toISOString(),
        },
        idempotencyKey: `pw-changed-${account.accountId}-${now.getTime()}`,
      }).catch(() => {
        // Logged without secrets in production monitoring
      });
    }

    clearWebSessionCookies(res, config);
    res.json({ ok: true });
  });

  // 11. Change Password while unlocked (re-wraps same vaultKey)
  router.post('/change-password', requireAuth, async (req: AuthenticatedRequest, res) => {
    const parsed = z
      .object({
        currentPassword: z.string().min(1),
        newPassword: z.string(),
        vaultKeyMeta: vaultKeyMetaSchema,
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid password change request.' });
      return;
    }

    const policy = validatePasswordPolicy(
      parsed.data.newPassword,
      config.passwordMinLength,
      config.passwordMaxLength
    );
    if (!policy.valid) {
      res.status(400).json({ error: 'PASSWORD_POLICY', message: policy.reason });
      return;
    }

    const account = await AccountModel.findOne({ accountId: req.accountId });
    if (!account || !verifyPasswordVerifier(parsed.data.currentPassword, account.authVerifier)) {
      res.status(401).json({ error: 'INVALID_CREDENTIALS', message: 'Current password is incorrect.' });
      return;
    }

    const now = new Date();
    const newVerifier = hashPasswordVerifier(parsed.data.newPassword);
    await AccountModel.updateOne(
      { accountId: account.accountId },
      {
        $set: {
          authVerifier: newVerifier,
          vaultKeyMeta: parsed.data.vaultKeyMeta,
          passwordUpdatedAt: now,
        },
      }
    );

    // Revoke other sessions
    await SessionModel.updateMany(
      { accountId: account.accountId, _id: { $ne: req.session?._id } },
      { $set: { revoked: true } }
    );

    if (config.brevo.passwordChangedTemplateId && config.brevo.apiKey) {
      sendBrevoTemplateEmail(config, {
        toEmail: account.emailDisplay,
        toName: account.name,
        templateId: config.brevo.passwordChangedTemplateId,
        params: {
          name: account.name,
          changed_at: now.toISOString(),
        },
        idempotencyKey: `pw-changed-${account.accountId}-${now.getTime()}`,
      }).catch(() => {});
    }

    res.json({ ok: true, vaultKeyMeta: parsed.data.vaultKeyMeta });
  });

  // 12. Recovery: Save Offline Recovery Wrapped Vault Key
  router.post('/recovery/offline', requireAuth, async (req: AuthenticatedRequest, res) => {
    const parsed = z
      .object({
        wrappedVaultKey: z.string().min(16).max(1024),
        wrapIv: z.string().min(12).max(128),
        keySalt: z.string().min(16).max(128),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid recovery metadata.' });
      return;
    }

    const offlineRecovery = {
      enabled: true,
      wrappedVaultKey: parsed.data.wrappedVaultKey,
      wrapIv: parsed.data.wrapIv,
      keySalt: parsed.data.keySalt,
      updatedAt: new Date(),
    };

    await AccountModel.updateOne(
      { accountId: req.accountId },
      { $set: { offlineRecovery } }
    );

    res.json({ ok: true, offlineRecovery });
  });

  // 13. Recovery: Register Trusted Android Device
  router.post('/recovery/device', requireAuth, async (req: AuthenticatedRequest, res) => {
    const parsed = z
      .object({
        deviceId: z.string().min(8).max(128),
        label: z.string().trim().min(1).max(80),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid device metadata.' });
      return;
    }

    const account = await AccountModel.findOne({ accountId: req.accountId });
    if (!account) {
      res.status(404).json({ error: 'NOT_FOUND', message: 'Account not found.' });
      return;
    }

    const existingIdx = account.trustedDevices.findIndex((d) => d.deviceId === parsed.data.deviceId);
    const now = new Date();
    if (existingIdx >= 0) {
      account.trustedDevices[existingIdx].label = parsed.data.label;
      account.trustedDevices[existingIdx].lastUsedAt = now;
    } else {
      account.trustedDevices.push({
        deviceId: parsed.data.deviceId,
        label: parsed.data.label,
        platform: 'android',
        createdAt: now,
        lastUsedAt: now,
      });
    }
    await account.save();

    res.json({ ok: true, trustedDevices: account.trustedDevices });
  });

  // 14. Recovery: Re-wrap Vault Key with New Password after Recovery
  router.post('/recovery/rewrap', requireAuth, async (req: AuthenticatedRequest, res) => {
    const parsed = z.object({ vaultKeyMeta: vaultKeyMetaSchema }).safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Invalid vault key metadata.' });
      return;
    }

    await AccountModel.updateOne(
      { accountId: req.accountId },
      { $set: { vaultKeyMeta: parsed.data.vaultKeyMeta } }
    );

    res.json({ ok: true, vaultKeyMeta: parsed.data.vaultKeyMeta });
  });

  return router;
}
