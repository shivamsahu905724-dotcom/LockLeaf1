import dotenv from 'dotenv';

dotenv.config();

export interface ServerConfig {
  nodeEnv: string;
  port: number;
  trustProxy: boolean;
  mongodbUri: string;
  corsOrigins: string[];
  sessionSecret: string;
  otpHmacKey: string;
  passwordMinLength: number;
  passwordMaxLength: number;
  webSessionTtlSeconds: number;
  mobileAccessTtlSeconds: number;
  mobileRefreshTtlSeconds: number;
  brevo: {
    apiKey: string;
    senderName: string;
    senderEmail: string;
    signupTemplateId: number | null;
    resetTemplateId: number | null;
    passwordChangedTemplateId: number | null;
    timeoutMs: number;
  };
}

function parsePositiveInt(val: string | undefined, fallback: number): number {
  if (!val) return fallback;
  const parsed = Number.parseInt(val, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseOptionalTemplateId(val: string | undefined): number | null {
  if (!val) return null;
  const parsed = Number.parseInt(val, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

export function loadConfig(): ServerConfig {
  const corsRaw = process.env.CORS_ORIGINS || 'http://localhost:5173,https://localhost,capacitor://localhost';
  return {
    nodeEnv: process.env.NODE_ENV || 'development',
    port: parsePositiveInt(process.env.PORT, 4000),
    trustProxy: process.env.TRUST_PROXY === 'true',
    mongodbUri: process.env.MONGODB_URI || '',
    corsOrigins: corsRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    sessionSecret: process.env.SESSION_SECRET || '',
    otpHmacKey: process.env.OTP_HMAC_KEY || '',
    passwordMinLength: parsePositiveInt(process.env.PASSWORD_MIN_LENGTH, 6),
    passwordMaxLength: parsePositiveInt(process.env.PASSWORD_MAX_LENGTH, 256),
    webSessionTtlSeconds: parsePositiveInt(process.env.WEB_SESSION_TTL_SECONDS, 86400),
    mobileAccessTtlSeconds: parsePositiveInt(process.env.MOBILE_ACCESS_TTL_SECONDS, 900),
    mobileRefreshTtlSeconds: parsePositiveInt(process.env.MOBILE_REFRESH_TTL_SECONDS, 2592000),
    brevo: {
      apiKey: process.env.BREVO_API_KEY || '',
      senderName: process.env.BREVO_SENDER_NAME || 'Lockleaf',
      senderEmail: process.env.BREVO_SENDER_EMAIL || '',
      signupTemplateId: parseOptionalTemplateId(process.env.BREVO_SIGNUP_TEMPLATE_ID),
      resetTemplateId: parseOptionalTemplateId(process.env.BREVO_RESET_TEMPLATE_ID),
      passwordChangedTemplateId: parseOptionalTemplateId(process.env.BREVO_PASSWORD_CHANGED_TEMPLATE_ID),
      timeoutMs: parsePositiveInt(process.env.BREVO_TIMEOUT_MS, 8000),
    },
  };
}

export function isBrevoConfigured(config: ServerConfig): boolean {
  const b = config.brevo;
  return Boolean(
    b.apiKey &&
      b.senderEmail &&
      b.signupTemplateId &&
      b.resetTemplateId &&
      b.passwordChangedTemplateId
  );
}
