import crypto from 'node:crypto';
import { argon2id } from '@noble/hashes/argon2';

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function validatePasswordPolicy(
  password: unknown,
  minLength: number,
  maxLength: number
): { valid: boolean; reason?: string } {
  if (typeof password !== 'string') {
    return { valid: false, reason: 'Password must be a text value.' };
  }
  if (password.length < minLength) {
    return {
      valid: false,
      reason: `Password must be at least ${minLength} characters.`,
    };
  }
  if (password.length > maxLength) {
    return {
      valid: false,
      reason: `Password must be at most ${maxLength} characters.`,
    };
  }
  return { valid: true };
}

export function hashPasswordVerifier(authVerifierInput: string): string {
  const salt = crypto.randomBytes(16);
  const m = 65536;
  const t = 3;
  const p = 1;
  const dk = argon2id(authVerifierInput, salt, { m, t, p, dkLen: 32 });
  return `$argon2id$v=19$m=${m},t=${t},p=${p}$${salt.toString('base64')}$${Buffer.from(dk).toString('base64')}`;
}

export function verifyPasswordVerifier(authVerifierInput: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[1] !== 'argon2id') {
    return false;
  }
  const paramsPart = parts[3];
  const saltB64 = parts[4];
  const hashB64 = parts[5];
  if (!paramsPart || !saltB64 || !hashB64) return false;

  const paramMap = new Map<string, number>();
  for (const kv of paramsPart.split(',')) {
    const [k, v] = kv.split('=');
    if (k && v) {
      paramMap.set(k, Number.parseInt(v, 10));
    }
  }
  const m = paramMap.get('m');
  const t = paramMap.get('t');
  const p = paramMap.get('p');
  if (!m || !t || !p) return false;

  const salt = Buffer.from(saltB64, 'base64');
  const expected = Buffer.from(hashB64, 'base64');
  const actual = Buffer.from(argon2id(authVerifierInput, salt, { m, t, p, dkLen: expected.length }));
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function generateSixDigitOtp(): string {
  return crypto.randomInt(0, 1_000_000).toString().padStart(6, '0');
}

export function computeOtpHmac(
  otpHmacKey: string,
  challengeId: string,
  emailNormalized: string,
  purpose: string,
  code: string
): string {
  return crypto
    .createHmac('sha256', otpHmacKey)
    .update(`${challengeId}:${emailNormalized}:${purpose}:${code}`)
    .digest('hex');
}

export function verifyOtpHmac(
  otpHmacKey: string,
  challengeId: string,
  emailNormalized: string,
  purpose: string,
  code: string,
  expectedHex: string
): boolean {
  const actualHex = computeOtpHmac(otpHmacKey, challengeId, emailNormalized, purpose, code);
  const actual = Buffer.from(actualHex, 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function randomUuid(): string {
  return crypto.randomUUID();
}
