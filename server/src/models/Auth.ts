import mongoose, { Schema, type Document } from 'mongoose';

export interface PendingVerificationDocument extends Document {
  emailNormalized: string;
  emailDisplay: string;
  name: string;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

const PendingVerificationSchema = new Schema<PendingVerificationDocument>(
  {
    emailNormalized: { type: String, required: true, unique: true, index: true },
    emailDisplay: { type: String, required: true },
    name: { type: String, required: true },
    expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
  },
  { timestamps: true }
);

export const PendingVerificationModel = mongoose.model<PendingVerificationDocument>(
  'PendingVerification',
  PendingVerificationSchema
);

export type OtpPurpose = 'signup' | 'reset';

export interface OtpChallengeDocument extends Document {
  challengeId: string;
  emailNormalized: string;
  purpose: OtpPurpose;
  codeHmac: string;
  attempts: number;
  maxAttempts: number;
  consumed: boolean;
  superseded: boolean;
  resendAvailableAt: Date;
  expiresAt: Date;
  createdAt: Date;
}

const OtpChallengeSchema = new Schema<OtpChallengeDocument>(
  {
    challengeId: { type: String, required: true, unique: true, index: true },
    emailNormalized: { type: String, required: true, index: true },
    purpose: { type: String, enum: ['signup', 'reset'], required: true },
    codeHmac: { type: String, required: true },
    attempts: { type: Number, required: true, default: 0 },
    maxAttempts: { type: Number, required: true, default: 5 },
    consumed: { type: Boolean, required: true, default: false },
    superseded: { type: Boolean, required: true, default: false },
    resendAvailableAt: { type: Date, required: true },
    expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);

OtpChallengeSchema.index({ emailNormalized: 1, purpose: 1, createdAt: -1 });

export const OtpChallengeModel = mongoose.model<OtpChallengeDocument>(
  'OtpChallenge',
  OtpChallengeSchema
);

export type GrantPurpose = 'signup_complete' | 'reset_complete';

export interface ActionGrantDocument extends Document {
  grantHash: string;
  emailNormalized: string;
  purpose: GrantPurpose;
  consumed: boolean;
  expiresAt: Date;
  createdAt: Date;
}

const ActionGrantSchema = new Schema<ActionGrantDocument>(
  {
    grantHash: { type: String, required: true, unique: true, index: true },
    emailNormalized: { type: String, required: true, index: true },
    purpose: { type: String, enum: ['signup_complete', 'reset_complete'], required: true },
    consumed: { type: Boolean, required: true, default: false },
    expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);

export const ActionGrantModel = mongoose.model<ActionGrantDocument>(
  'ActionGrant',
  ActionGrantSchema
);

export interface SessionDocument extends Document {
  sessionId: string;
  accountId: string;
  clientType: 'web' | 'android';
  tokenHash: string;
  refreshTokenHash?: string;
  csrfToken: string;
  deviceLabel?: string;
  ipAddress?: string;
  revoked: boolean;
  expiresAt: Date;
  refreshExpiresAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

const SessionSchema = new Schema<SessionDocument>(
  {
    sessionId: { type: String, required: true, unique: true, index: true },
    accountId: { type: String, required: true, index: true },
    clientType: { type: String, enum: ['web', 'android'], required: true },
    tokenHash: { type: String, required: true, unique: true, index: true },
    refreshTokenHash: { type: String, sparse: true, index: true },
    csrfToken: { type: String, required: true },
    deviceLabel: { type: String },
    ipAddress: { type: String },
    revoked: { type: Boolean, required: true, default: false },
    expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
    refreshExpiresAt: { type: Date },
  },
  { timestamps: true }
);

export const SessionModel = mongoose.model<SessionDocument>('Session', SessionSchema);

export interface RateLimitBucketDocument extends Document {
  key: string;
  timestamps: Date[];
  expiresAt: Date;
}

const RateLimitBucketSchema = new Schema<RateLimitBucketDocument>({
  key: { type: String, required: true, unique: true, index: true },
  timestamps: { type: [Date], required: true, default: [] },
  expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
});

export const RateLimitBucketModel = mongoose.model<RateLimitBucketDocument>(
  'RateLimitBucket',
  RateLimitBucketSchema
);
