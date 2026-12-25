import { argon2id } from '@noble/hashes/argon2';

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
}

export interface FolderPayload {
  name: string;
}

export interface CustomField {
  label: string;
  value: string;
  secret: boolean;
}

export interface ProjectFields {
  environment?: string;
  apiKey?: string;
  databaseUrl?: string;
  hostingInfo?: string;
  accessToken?: string;
}

export interface EntryPayload {
  title: string;
  email: string;
  username: string;
  phone: string;
  password: string;
  url: string;
  notes: string;
  customFields: CustomField[];
  entryType?: 'password' | 'project';
  projectFields?: ProjectFields;
}

export interface FileMetadataPayload {
  name: string;
  mimeType: string;
  size: number;
  uploadedAt: string;
}

const DEFAULT_KDF_PARAMS = {
  t: 2,
  m: 32768,
  p: 1,
};

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function importAesKey(rawKey: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', toArrayBuffer(rawKey), { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
}

function deriveWrappingKey(
  secret: string,
  salt: Uint8Array,
  t = DEFAULT_KDF_PARAMS.t,
  m = DEFAULT_KDF_PARAMS.m,
  p = DEFAULT_KDF_PARAMS.p
): Uint8Array {
  const normalizedSecret = new TextEncoder().encode(secret);
  return argon2id(normalizedSecret, salt, { t, m, p, dkLen: 32 });
}

export async function createInitialVaultKeyMeta(password: string): Promise<{
  vaultKey: Uint8Array;
  vaultKeyMeta: VaultKeyMeta;
}> {
  const vaultKey = randomBytes(32);
  const vaultKeyMeta = await rewrapVaultKeyWithPassword(vaultKey, password, 1);
  return { vaultKey, vaultKeyMeta };
}

export async function rewrapVaultKeyWithPassword(
  vaultKey: Uint8Array,
  password: string,
  keyVersion = 1
): Promise<VaultKeyMeta> {
  const kdfSalt = randomBytes(16);
  const wrapIv = randomBytes(12);
  const wrappingKey = deriveWrappingKey(
    password,
    kdfSalt,
    DEFAULT_KDF_PARAMS.t,
    DEFAULT_KDF_PARAMS.m,
    DEFAULT_KDF_PARAMS.p
  );
  const aesKey = await importAesKey(wrappingKey);
  const aad = new TextEncoder().encode(`lockleaf:vkey:v${keyVersion}`);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(wrapIv), additionalData: toArrayBuffer(aad) },
    aesKey,
    toArrayBuffer(vaultKey)
  );
  wrappingKey.fill(0);

  return {
    wrappedVaultKey: toBase64(new Uint8Array(cipherBuf)),
    wrapIv: toBase64(wrapIv),
    kdfSalt: toBase64(kdfSalt),
    kdfAlgorithm: 'argon2id',
    kdfTimeCost: DEFAULT_KDF_PARAMS.t,
    kdfMemoryKiB: DEFAULT_KDF_PARAMS.m,
    kdfParallelism: DEFAULT_KDF_PARAMS.p,
    keyVersion,
  };
}

export async function unwrapVaultKeyWithPassword(
  password: string,
  meta: VaultKeyMeta
): Promise<Uint8Array> {
  const kdfSalt = fromBase64(meta.kdfSalt);
  const wrapIv = fromBase64(meta.wrapIv);
  const wrapped = fromBase64(meta.wrappedVaultKey);
  const wrappingKey = deriveWrappingKey(
    password,
    kdfSalt,
    meta.kdfTimeCost,
    meta.kdfMemoryKiB,
    meta.kdfParallelism
  );
  try {
    const aesKey = await importAesKey(wrappingKey);
    const aad = new TextEncoder().encode(`lockleaf:vkey:v${meta.keyVersion}`);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(wrapIv), additionalData: toArrayBuffer(aad) },
      aesKey,
      toArrayBuffer(wrapped)
    );
    return new Uint8Array(plainBuf);
  } finally {
    wrappingKey.fill(0);
  }
}

export function generateRecoveryKeyString(): string {
  const bytes = randomBytes(24);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const groups = hex.match(/.{1,4}/g) ?? [hex];
  return `LLRK-${groups.join('-')}`;
}

export async function wrapVaultKeyWithRecoveryKey(
  vaultKey: Uint8Array,
  recoveryKey: string
): Promise<{ wrappedVaultKey: string; wrapIv: string; keySalt: string }> {
  const cleanKey = recoveryKey.trim().toUpperCase();
  const keySalt = randomBytes(16);
  const wrapIv = randomBytes(12);
  const wrappingKey = deriveWrappingKey(cleanKey, keySalt, 2, 32768, 1);
  try {
    const aesKey = await importAesKey(wrappingKey);
    const aad = new TextEncoder().encode('lockleaf:recovery:v1');
    const cipherBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(wrapIv), additionalData: toArrayBuffer(aad) },
      aesKey,
      toArrayBuffer(vaultKey)
    );
    return {
      wrappedVaultKey: toBase64(new Uint8Array(cipherBuf)),
      wrapIv: toBase64(wrapIv),
      keySalt: toBase64(keySalt),
    };
  } finally {
    wrappingKey.fill(0);
  }
}

export async function unwrapVaultKeyWithRecoveryKey(
  recoveryKey: string,
  meta: { wrappedVaultKey: string; wrapIv: string; keySalt: string }
): Promise<Uint8Array> {
  const cleanKey = recoveryKey.trim().toUpperCase();
  const keySalt = fromBase64(meta.keySalt);
  const wrapIv = fromBase64(meta.wrapIv);
  const wrapped = fromBase64(meta.wrappedVaultKey);
  const wrappingKey = deriveWrappingKey(cleanKey, keySalt, 2, 32768, 1);
  try {
    const aesKey = await importAesKey(wrappingKey);
    const aad = new TextEncoder().encode('lockleaf:recovery:v1');
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(wrapIv), additionalData: toArrayBuffer(aad) },
      aesKey,
      toArrayBuffer(wrapped)
    );
    return new Uint8Array(plainBuf);
  } finally {
    wrappingKey.fill(0);
  }
}

export async function encryptVaultPayload(
  vaultKey: Uint8Array,
  accountId: string,
  recordType: 'folder' | 'entry' | 'file-meta',
  recordId: string,
  payload: unknown,
  cryptoVersion = 1
): Promise<{ ciphertext: string; iv: string; cryptoVersion: number }> {
  const iv = randomBytes(12);
  const aesKey = await importAesKey(vaultKey);
  const aad = new TextEncoder().encode(
    `lockleaf:${accountId}:${recordType}:${recordId}:v${cryptoVersion}`
  );
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
    aesKey,
    toArrayBuffer(plaintext)
  );
  return {
    ciphertext: toBase64(new Uint8Array(cipherBuf)),
    iv: toBase64(iv),
    cryptoVersion,
  };
}

export async function decryptVaultPayload<T>(
  vaultKey: Uint8Array,
  accountId: string,
  recordType: 'folder' | 'entry' | 'file-meta',
  recordId: string,
  ciphertext: string,
  iv: string,
  cryptoVersion = 1
): Promise<T> {
  const aesKey = await importAesKey(vaultKey);
  const aad = new TextEncoder().encode(
    `lockleaf:${accountId}:${recordType}:${recordId}:v${cryptoVersion}`
  );
  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(fromBase64(iv)),
      additionalData: toArrayBuffer(aad),
    },
    aesKey,
    toArrayBuffer(fromBase64(ciphertext))
  );
  return JSON.parse(new TextDecoder().decode(plainBuf)) as T;
}

export async function encryptFileBytes(
  vaultKey: Uint8Array,
  accountId: string,
  fileId: string,
  bytes: Uint8Array,
  cryptoVersion = 1
): Promise<{ ciphertext: string; iv: string; cryptoVersion: number }> {
  const iv = randomBytes(12);
  const aesKey = await importAesKey(vaultKey);
  const aad = new TextEncoder().encode(
    `lockleaf:${accountId}:file-data:${fileId}:v${cryptoVersion}`
  );
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
    aesKey,
    toArrayBuffer(bytes)
  );
  return {
    ciphertext: toBase64(new Uint8Array(cipherBuf)),
    iv: toBase64(iv),
    cryptoVersion,
  };
}

export async function decryptFileBytes(
  vaultKey: Uint8Array,
  accountId: string,
  fileId: string,
  ciphertext: string,
  iv: string,
  cryptoVersion = 1
): Promise<Uint8Array> {
  const aesKey = await importAesKey(vaultKey);
  const aad = new TextEncoder().encode(
    `lockleaf:${accountId}:file-data:${fileId}:v${cryptoVersion}`
  );
  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(fromBase64(iv)),
      additionalData: toArrayBuffer(aad),
    },
    aesKey,
    toArrayBuffer(fromBase64(ciphertext))
  );
  return new Uint8Array(plainBuf);
}

export function vaultKeyToBase64(vaultKey: Uint8Array): string {
  return toBase64(vaultKey);
}

export function vaultKeyFromBase64(b64: string): Uint8Array {
  return fromBase64(b64);
}
