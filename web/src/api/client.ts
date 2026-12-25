import type { OfflineRecoveryMeta, VaultKeyMeta } from '../crypto/vaultCrypto';
import {
  clearNativeTokens,
  isAndroidNative,
  loadNativeTokens,
  saveNativeTokens,
} from '../native/keystore';

export interface AccountProfile {
  accountId: string;
  name: string;
  email: string;
  vaultKeyMeta: VaultKeyMeta;
  recoveryMeta: {
    offlineRecovery: OfflineRecoveryMeta;
    trustedDevices: Array<{
      deviceId: string;
      label: string;
      platform: 'android';
      createdAt: string;
      lastUsedAt?: string;
    }>;
  };
  vaultRevision: number;
}

export interface AuthPolicy {
  passwordMinLength: number;
  passwordMaxLength: number;
  otpLength: number;
  otpExpiresSeconds: number;
  otpResendSeconds: number;
  loginMaxAttempts: number;
  loginWindowSeconds: number;
}

export type FolderColor = 'lilac' | 'amber' | 'mint' | 'blue' | 'rose' | 'slate';
export type VaultCategory = 'passwords' | 'files' | 'projects';

export interface EncryptedFolderRecord {
  folderId: string;
  color: FolderColor;
  category?: VaultCategory;
  parentFolderId?: string | null;
  isSystemRoot?: boolean;
  systemKey?: VaultCategory | null;
  ciphertext: string;
  iv: string;
  cryptoVersion: number;
  revision: number;
  isDeleted: boolean;
  deletedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface EncryptedFileRecord {
  fileId: string;
  folderId: string | null;
  metaCiphertext: string;
  metaIv: string;
  dataCiphertext?: string;
  dataIv?: string;
  cryptoVersion: number;
  encryptedSizeBytes: number;
  createdAt: string;
  updatedAt: string;
}

export interface EncryptedEntryRecord {
  entryId: string;
  folderId: string | null;
  isFavorite: boolean;
  isTrashed: boolean;
  trashedAt: string | null;
  ciphertext: string;
  iv: string;
  cryptoVersion: number;
  revision: number;
  isDeleted: boolean;
  deletedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;
  readonly serverRecord?: unknown;

  constructor(
    status: number,
    code: string,
    message: string,
    retryAfterSeconds?: number,
    serverRecord?: unknown
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
    this.serverRecord = serverRecord;
  }
}

const API_ORIGIN = (import.meta.env.VITE_API_ORIGIN as string | undefined)?.replace(/\/+$/, '') || '';

let inMemoryCsrfToken = '';
let inMemoryAccessToken = '';
let inMemoryRefreshToken = '';
let inMemoryAccountId = '';

export function setCsrfToken(token: string): void {
  inMemoryCsrfToken = token;
}

function getCookie(name: string): string {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]!) : '';
}

export async function hydrateNativeAuth(): Promise<boolean> {
  if (!isAndroidNative()) return false;
  const tokens = await loadNativeTokens();
  if (tokens.accessToken && tokens.refreshToken && tokens.accountId) {
    inMemoryAccessToken = tokens.accessToken;
    inMemoryRefreshToken = tokens.refreshToken;
    inMemoryAccountId = tokens.accountId;
    return true;
  }
  return false;
}

export async function clearClientSessionTokens(): Promise<void> {
  inMemoryCsrfToken = '';
  inMemoryAccessToken = '';
  inMemoryRefreshToken = '';
  inMemoryAccountId = '';
  await clearNativeTokens();
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  retryOnAuth = true
): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }

  if (isAndroidNative()) {
    if (inMemoryAccessToken) {
      headers.set('Authorization', `Bearer ${inMemoryAccessToken}`);
    }
  } else {
    const method = (options.method || 'GET').toUpperCase();
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const csrf = inMemoryCsrfToken || getCookie('lockleaf_csrf');
      if (csrf) headers.set('X-CSRF-Token', csrf);
    }
  }

  let res: Response;
  try {
    res = await fetch(`${API_ORIGIN}${path}`, {
      ...options,
      headers,
      credentials: isAndroidNative() ? 'omit' : 'include',
    });
  } catch {
    throw new ApiError(0, 'NETWORK_OFFLINE', 'Unable to reach Lockleaf server. Check your connection.');
  }

  if (res.status === 401 && retryOnAuth && isAndroidNative() && inMemoryRefreshToken) {
    const refreshed = await tryRefreshAndroidToken();
    if (refreshed) {
      return apiFetch<T>(path, options, false);
    }
  }

  const data = (await res.json().catch(() => ({}))) as {
    error?: string;
    message?: string;
    retryAfterSeconds?: number;
    serverRecord?: unknown;
  };

  if (!res.ok) {
    const retryHeader = res.headers.get('Retry-After');
    const retryAfterSeconds =
      data.retryAfterSeconds ?? (retryHeader ? Number.parseInt(retryHeader, 10) : undefined);
    throw new ApiError(
      res.status,
      data.error || 'REQUEST_FAILED',
      data.message || 'Request failed.',
      retryAfterSeconds,
      data.serverRecord
    );
  }

  return data as T;
}

async function tryRefreshAndroidToken(): Promise<boolean> {
  try {
    const res = await fetch(`${API_ORIGIN}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: inMemoryRefreshToken }),
    });
    if (!res.ok) return false;
    const data = (await res.json()) as { accessToken: string; refreshToken: string };
    inMemoryAccessToken = data.accessToken;
    inMemoryRefreshToken = data.refreshToken;
    if (inMemoryAccountId) {
      await saveNativeTokens(inMemoryAccountId, data.accessToken, data.refreshToken);
    }
    return true;
  } catch {
    return false;
  }
}

export const api = {
  getPolicy: () => apiFetch<AuthPolicy>('/api/auth/policy'),

  registerStart: (name: string, email: string) =>
    apiFetch<{ challengeId: string; resendAfterSeconds: number; expiresInSeconds: number }>(
      '/api/auth/register/start',
      { method: 'POST', body: JSON.stringify({ name, email }) }
    ),

  registerVerify: (challengeId: string, email: string, code: string) =>
    apiFetch<{ signupGrant: string }>('/api/auth/register/verify', {
      method: 'POST',
      body: JSON.stringify({ challengeId, email, code }),
    }),

  registerComplete: (signupGrant: string, password: string, vaultKeyMeta: VaultKeyMeta) =>
    apiFetch<{ ok: boolean; email: string }>('/api/auth/register/complete', {
      method: 'POST',
      body: JSON.stringify({ signupGrant, password, vaultKeyMeta }),
    }),

  login: async (email: string, password: string, deviceLabel?: string) => {
    const clientType = isAndroidNative() ? 'android' : 'web';
    const res = await apiFetch<{
      account: AccountProfile;
      csrfToken?: string;
      accessToken?: string;
      refreshToken?: string;
    }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password, clientType, deviceLabel }),
    });

    if (res.csrfToken) {
      setCsrfToken(res.csrfToken);
    }
    if (isAndroidNative() && res.accessToken && res.refreshToken) {
      inMemoryAccessToken = res.accessToken;
      inMemoryRefreshToken = res.refreshToken;
      inMemoryAccountId = res.account.accountId;
      await saveNativeTokens(res.account.accountId, res.accessToken, res.refreshToken);
    }
    return res.account;
  },

  me: async () => {
    const res = await apiFetch<{ account: AccountProfile; csrfToken?: string }>('/api/auth/me');
    if (res.csrfToken) setCsrfToken(res.csrfToken);
    return res.account;
  },

  logout: async () => {
    try {
      await apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }, false);
    } finally {
      await clearClientSessionTokens();
    }
  },

  resetStart: (email: string) =>
    apiFetch<{ ok: boolean; challengeId: string; resendAfterSeconds: number; expiresInSeconds: number }>(
      '/api/auth/reset/start',
      { method: 'POST', body: JSON.stringify({ email }) }
    ),

  resetVerify: (challengeId: string, email: string, code: string) =>
    apiFetch<{ resetGrant: string }>('/api/auth/reset/verify', {
      method: 'POST',
      body: JSON.stringify({ challengeId, email, code }),
    }),

  resetComplete: (resetGrant: string, newPassword: string) =>
    apiFetch<{ ok: boolean }>('/api/auth/reset/complete', {
      method: 'POST',
      body: JSON.stringify({ resetGrant, newPassword }),
    }),

  changePassword: (currentPassword: string, newPassword: string, vaultKeyMeta: VaultKeyMeta) =>
    apiFetch<{ ok: boolean; vaultKeyMeta: VaultKeyMeta }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword, vaultKeyMeta }),
    }),

  saveOfflineRecovery: (wrappedVaultKey: string, wrapIv: string, keySalt: string) =>
    apiFetch<{ ok: boolean; offlineRecovery: OfflineRecoveryMeta }>('/api/auth/recovery/offline', {
      method: 'POST',
      body: JSON.stringify({ wrappedVaultKey, wrapIv, keySalt }),
    }),

  registerTrustedDevice: (deviceId: string, label: string) =>
    apiFetch<{ ok: boolean }>('/api/auth/recovery/device', {
      method: 'POST',
      body: JSON.stringify({ deviceId, label }),
    }),

  rewrapVaultKey: (vaultKeyMeta: VaultKeyMeta) =>
    apiFetch<{ ok: boolean; vaultKeyMeta: VaultKeyMeta }>('/api/auth/recovery/rewrap', {
      method: 'POST',
      body: JSON.stringify({ vaultKeyMeta }),
    }),

  syncVault: (sinceRevision = 0) =>
    apiFetch<{
      vaultRevision: number;
      folders: EncryptedFolderRecord[];
      entries: EncryptedEntryRecord[];
    }>(`/api/vault/sync?sinceRevision=${sinceRevision}`),

  createFolder: (
    payload: {
      folderId?: string;
      color: FolderColor;
      category?: VaultCategory;
      parentFolderId?: string | null;
      systemKey?: VaultCategory | null;
      ciphertext: string;
      iv: string;
      cryptoVersion: number;
    },
    idempotencyKey: string
  ) =>
    apiFetch<{ vaultRevision: number; folder: EncryptedFolderRecord }>('/api/vault/folders', {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: JSON.stringify(payload),
    }),

  updateFolder: (
    folderId: string,
    payload: { expectedRevision: number; color?: FolderColor; ciphertext?: string; iv?: string }
  ) =>
    apiFetch<{ vaultRevision: number; folder: EncryptedFolderRecord }>(
      `/api/vault/folders/${encodeURIComponent(folderId)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),

  deleteFolder: (folderId: string) =>
    apiFetch<{ ok: boolean; vaultRevision: number }>(
      `/api/vault/folders/${encodeURIComponent(folderId)}`,
      { method: 'DELETE' }
    ),

  createEntry: (
    payload: {
      entryId?: string;
      folderId: string | null;
      isFavorite: boolean;
      ciphertext: string;
      iv: string;
      cryptoVersion: number;
    },
    idempotencyKey: string
  ) =>
    apiFetch<{ vaultRevision: number; entry: EncryptedEntryRecord }>('/api/vault/entries', {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: JSON.stringify(payload),
    }),

  updateEntry: (
    entryId: string,
    payload: {
      expectedRevision: number;
      folderId?: string | null;
      isFavorite?: boolean;
      isTrashed?: boolean;
      ciphertext?: string;
      iv?: string;
    }
  ) =>
    apiFetch<{ vaultRevision: number; entry: EncryptedEntryRecord }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),

  deleteEntryPermanently: (entryId: string) =>
    apiFetch<{ ok: boolean; vaultRevision: number }>(
      `/api/vault/entries/${encodeURIComponent(entryId)}`,
      { method: 'DELETE' }
    ),

  emptyTrash: () =>
    apiFetch<{ ok: boolean; vaultRevision: number; deletedCount: number }>('/api/vault/trash/empty', {
      method: 'POST',
    }),

  listFiles: () => apiFetch<{ files: EncryptedFileRecord[] }>('/api/vault/files'),

  uploadFile: (payload: {
    fileId?: string;
    folderId: string | null;
    metaCiphertext: string;
    metaIv: string;
    dataCiphertext: string;
    dataIv: string;
    cryptoVersion: number;
  }) =>
    apiFetch<{ file: EncryptedFileRecord }>('/api/vault/files', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  downloadFile: (fileId: string) =>
    apiFetch<{ file: EncryptedFileRecord }>(`/api/vault/files/${encodeURIComponent(fileId)}`),

  deleteFile: (fileId: string) =>
    apiFetch<{ ok: boolean; fileId: string }>(`/api/vault/files/${encodeURIComponent(fileId)}`, {
      method: 'DELETE',
    }),
};
