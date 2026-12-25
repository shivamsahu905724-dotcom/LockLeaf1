import mongoose, { Schema, type Document } from 'mongoose';

export interface TrustedDevice {
  deviceId: string;
  label: string;
  platform: 'android';
  createdAt: Date;
  lastUsedAt?: Date;
}

export interface VaultKeyMeta {
  wrappedVaultKey: string;
  wrapIv: string;
  kdfSalt: string;
  kdfAlgorithm: 'argon2id';
  kdfTimeCost: number;
  kdfMemoryKiB: number;
  kdfParallelism: number;
  keyVersion: number;
}

export interface OfflineRecoveryMeta {
  enabled: boolean;
  wrappedVaultKey?: string;
  wrapIv?: string;
  keySalt?: string;
  updatedAt?: Date;
}

export interface AccountDocument extends Document {
  accountId: string;
  emailNormalized: string;
  emailDisplay: string;
  name: string;
  authVerifier: string;
  vaultKeyMeta: VaultKeyMeta;
  offlineRecovery: OfflineRecoveryMeta;
  trustedDevices: TrustedDevice[];
  vaultRevision: number;
  passwordUpdatedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

const TrustedDeviceSchema = new Schema<TrustedDevice>(
  {
    deviceId: { type: String, required: true },
    label: { type: String, required: true },
    platform: { type: String, enum: ['android'], required: true },
    createdAt: { type: Date, required: true, default: Date.now },
    lastUsedAt: { type: Date },
  },
  { _id: false }
);

const VaultKeyMetaSchema = new Schema<VaultKeyMeta>(
  {
    wrappedVaultKey: { type: String, required: true },
    wrapIv: { type: String, required: true },
    kdfSalt: { type: String, required: true },
    kdfAlgorithm: { type: String, enum: ['argon2id'], required: true, default: 'argon2id' },
    kdfTimeCost: { type: Number, required: true },
    kdfMemoryKiB: { type: Number, required: true },
    kdfParallelism: { type: Number, required: true },
    keyVersion: { type: Number, required: true, default: 1 },
  },
  { _id: false }
);

const OfflineRecoverySchema = new Schema<OfflineRecoveryMeta>(
  {
    enabled: { type: Boolean, required: true, default: false },
    wrappedVaultKey: { type: String },
    wrapIv: { type: String },
    keySalt: { type: String },
    updatedAt: { type: Date },
  },
  { _id: false }
);

const AccountSchema = new Schema<AccountDocument>(
  {
    accountId: { type: String, required: true, unique: true, index: true },
    emailNormalized: { type: String, required: true, unique: true, index: true },
    emailDisplay: { type: String, required: true },
    name: { type: String, required: true },
    authVerifier: { type: String, required: true },
    vaultKeyMeta: { type: VaultKeyMetaSchema, required: true },
    offlineRecovery: {
      type: OfflineRecoverySchema,
      required: true,
      default: () => ({ enabled: false }),
    },
    trustedDevices: { type: [TrustedDeviceSchema], default: [] },
    vaultRevision: { type: Number, required: true, default: 0 },
    passwordUpdatedAt: { type: Date, required: true, default: Date.now },
  },
  { timestamps: true }
);

export const AccountModel = mongoose.model<AccountDocument>('Account', AccountSchema);
