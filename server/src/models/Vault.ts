import mongoose, { Schema, type Document } from 'mongoose';

export type FolderColor = 'lilac' | 'amber' | 'mint' | 'blue' | 'rose' | 'slate';
export type VaultCategory = 'passwords' | 'files' | 'projects';

export interface VaultFolderDocument extends Document {
  folderId: string;
  accountId: string;
  color: FolderColor;
  category: VaultCategory;
  parentFolderId: string | null;
  isSystemRoot: boolean;
  systemKey: VaultCategory | null;
  ciphertext: string;
  iv: string;
  cryptoVersion: number;
  revision: number;
  isDeleted: boolean;
  deletedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

const VaultFolderSchema = new Schema<VaultFolderDocument>(
  {
    folderId: { type: String, required: true },
    accountId: { type: String, required: true, index: true },
    color: {
      type: String,
      enum: ['lilac', 'amber', 'mint', 'blue', 'rose', 'slate'],
      required: true,
      default: 'slate',
    },
    category: {
      type: String,
      enum: ['passwords', 'files', 'projects'],
      required: true,
      default: 'passwords',
    },
    parentFolderId: { type: String, default: null },
    isSystemRoot: { type: Boolean, required: true, default: false },
    systemKey: {
      type: String,
      enum: ['passwords', 'files', 'projects', null],
      default: null,
    },
    ciphertext: { type: String, required: true },
    iv: { type: String, required: true },
    cryptoVersion: { type: Number, required: true, default: 1 },
    revision: { type: Number, required: true },
    isDeleted: { type: Boolean, required: true, default: false },
    deletedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

VaultFolderSchema.index({ accountId: 1, folderId: 1 }, { unique: true });
VaultFolderSchema.index({ accountId: 1, revision: 1 });

export const VaultFolderModel = mongoose.model<VaultFolderDocument>(
  'VaultFolder',
  VaultFolderSchema
);

export interface VaultEntryDocument extends Document {
  entryId: string;
  accountId: string;
  folderId: string | null;
  isFavorite: boolean;
  isTrashed: boolean;
  trashedAt: Date | null;
  ciphertext: string;
  iv: string;
  cryptoVersion: number;
  revision: number;
  isDeleted: boolean;
  deletedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

const VaultEntrySchema = new Schema<VaultEntryDocument>(
  {
    entryId: { type: String, required: true },
    accountId: { type: String, required: true, index: true },
    folderId: { type: String, default: null },
    isFavorite: { type: Boolean, required: true, default: false },
    isTrashed: { type: Boolean, required: true, default: false },
    trashedAt: { type: Date, default: null },
    ciphertext: { type: String, required: true },
    iv: { type: String, required: true },
    cryptoVersion: { type: Number, required: true, default: 1 },
    revision: { type: Number, required: true },
    isDeleted: { type: Boolean, required: true, default: false },
    deletedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

VaultEntrySchema.index({ accountId: 1, entryId: 1 }, { unique: true });
VaultEntrySchema.index({ accountId: 1, folderId: 1 });
VaultEntrySchema.index({ accountId: 1, revision: 1 });

export const VaultEntryModel = mongoose.model<VaultEntryDocument>('VaultEntry', VaultEntrySchema);

export interface IdempotencyRecordDocument extends Document {
  accountId: string;
  key: string;
  statusCode: number;
  responseBody: Record<string, unknown>;
  expiresAt: Date;
}

const IdempotencyRecordSchema = new Schema<IdempotencyRecordDocument>({
  accountId: { type: String, required: true },
  key: { type: String, required: true },
  statusCode: { type: Number, required: true },
  responseBody: { type: Schema.Types.Mixed, required: true },
  expiresAt: { type: Date, required: true, index: { expireAfterSeconds: 0 } },
});

IdempotencyRecordSchema.index({ accountId: 1, key: 1 }, { unique: true });

export const IdempotencyRecordModel = mongoose.model<IdempotencyRecordDocument>(
  'IdempotencyRecord',
  IdempotencyRecordSchema
);

export interface VaultFileDocument extends Document {
  fileId: string;
  accountId: string;
  folderId: string | null;
  metaCiphertext: string;
  metaIv: string;
  dataCiphertext: string;
  dataIv: string;
  cryptoVersion: number;
  encryptedSizeBytes: number;
  isDeleted: boolean;
  deletedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

const VaultFileSchema = new Schema<VaultFileDocument>(
  {
    fileId: { type: String, required: true },
    accountId: { type: String, required: true, index: true },
    folderId: { type: String, default: null },
    metaCiphertext: { type: String, required: true },
    metaIv: { type: String, required: true },
    dataCiphertext: { type: String, default: '' },
    dataIv: { type: String, required: true },
    cryptoVersion: { type: Number, required: true, default: 1 },
    encryptedSizeBytes: { type: Number, required: true },
    isDeleted: { type: Boolean, required: true, default: false },
    deletedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

VaultFileSchema.index({ accountId: 1, fileId: 1 }, { unique: true });
VaultFileSchema.index({ accountId: 1, folderId: 1 });

export const VaultFileModel = mongoose.model<VaultFileDocument>('VaultFile', VaultFileSchema);
