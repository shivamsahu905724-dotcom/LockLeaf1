import { App as CapApp } from '@capacitor/app';
import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  api,
  ApiError,
  clearClientSessionTokens,
  hydrateNativeAuth,
  type AccountProfile,
  type AuthPolicy,
  type FolderColor,
  type VaultCategory,
} from './api/client';
import { AuthFlow, RecoveryView, UnlockView } from './components/AuthViews';
import {
  ChevronRight,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileIcon,
  Folder,
  FolderPlus,
  Home,
  KeyRound,
  Lock,
  LockleafBrand,
  LogOut,
  MoreDotsIcon,
  Plus,
  Search,
  Settings,
  Shield,
  Terminal,
  Trash2,
  Upload,
} from './components/Icons';
import { SettingsView } from './components/SettingsView';
import {
  ConfirmDialog,
  EntryDrawer,
  FolderDialog,
  type DecryptedEntry,
  type DecryptedFile,
  type DecryptedFolder,
} from './components/VaultModals';
import {
  decryptFileBytes,
  decryptVaultPayload,
  encryptFileBytes,
  encryptVaultPayload,
  unwrapVaultKeyWithPassword,
  type EntryPayload,
  type FileMetadataPayload,
  type FolderPayload,
} from './crypto/vaultCrypto';

type AppState =
  | 'loading'
  | 'unauthenticated'
  | 'locked'
  | 'recovery_needed'
  | 'unlocked'
  | 'offline_error'
  | 'permission_denied';

type NavView =
  | { kind: 'home' }
  | { kind: 'category'; category: VaultCategory; folderId: string | null }
  | { kind: 'settings' };

const DEFAULT_POLICY: AuthPolicy = {
  passwordMinLength: 6,
  passwordMaxLength: 256,
  otpLength: 6,
  otpExpiresSeconds: 300,
  otpResendSeconds: 60,
  loginMaxAttempts: 5,
  loginWindowSeconds: 60,
};

const CATEGORY_META: Record<
  VaultCategory,
  { number: string; title: string; shortTitle: string; description: string }
> = {
  passwords: {
    number: '01',
    title: 'Passwords',
    shortTitle: 'Passwords',
    description: 'Manage your accounts, logins and passwords.',
  },
  files: {
    number: '02',
    title: 'Files',
    shortTitle: 'Files',
    description: 'Store and access your important files.',
  },
  projects: {
    number: '03',
    title: 'Project Credentials',
    shortTitle: 'Projects',
    description: 'Organize your development credentials.',
  },
};

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '?';
  if (parts.length === 1) return parts[0]!.slice(0, 2).toUpperCase();
  return `${parts[0]![0]!}${parts[parts.length - 1]![0]!}`.toUpperCase();
}

function formatDateShort(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function App() {
  const [appState, setAppState] = useState<AppState>('loading');
  const [policy, setPolicy] = useState<AuthPolicy>(DEFAULT_POLICY);
  const [account, setAccount] = useState<AccountProfile | null>(null);
  const [loginPasswordForRecovery, setLoginPasswordForRecovery] = useState('');
  const [vaultKey, setVaultKey] = useState<Uint8Array | null>(null);

  const [folders, setFolders] = useState<DecryptedFolder[]>([]);
  const [entries, setEntries] = useState<DecryptedEntry[]>([]);
  const [files, setFiles] = useState<DecryptedFile[]>([]);
  const [syncStatus, setSyncStatus] = useState<'synced' | 'pending' | 'failed'>('synced');
  const [syncError, setSyncError] = useState('');

  const [navView, setNavView] = useState<NavView>({ kind: 'home' });
  const [searchQuery, setSearchQuery] = useState('');
  const [inactivityMinutes, setInactivityMinutes] = useState(5);
  const [toast, setToast] = useState<string | null>(null);
  const [revealedListIds, setRevealedListIds] = useState<Record<string, boolean>>({});
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);
  const [fileBusy, setFileBusy] = useState(false);

  const [folderDialog, setFolderDialog] = useState<
    | null
    | { mode: 'create'; category: VaultCategory; parentFolderId: string | null }
    | { mode: 'edit'; folder: DecryptedFolder }
  >(null);
  const [confirmDialog, setConfirmDialog] = useState<null | {
    title: string;
    message: string;
    confirmLabel: string;
    onConfirm: () => Promise<void>;
  }>(null);
  const [entryDrawer, setEntryDrawer] = useState<null | {
    mode: 'view' | 'edit' | 'create';
    entryType: 'password' | 'project';
    defaultFolderId: string | null;
    entry: DecryptedEntry | null;
  }>(null);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const vaultKeyRef = useRef<Uint8Array | null>(null);
  vaultKeyRef.current = vaultKey;

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => {
      setToast((prev) => (prev === msg ? null : prev));
    }, 2600);
  }, []);

  const clearUnlockedMemory = useCallback(() => {
    if (vaultKeyRef.current) {
      vaultKeyRef.current.fill(0);
    }
    setVaultKey(null);
    setFolders([]);
    setEntries([]);
    setFiles([]);
    setSearchQuery('');
    setEntryDrawer(null);
    setFolderDialog(null);
    setConfirmDialog(null);
    setOpenMenuId(null);
    setRevealedListIds({});
    setLoginPasswordForRecovery('');
  }, []);

  const handleLock = useCallback(() => {
    clearUnlockedMemory();
    setAppState(account ? 'locked' : 'unauthenticated');
  }, [account, clearUnlockedMemory]);

  const handleLogout = useCallback(async () => {
    clearUnlockedMemory();
    await api.logout();
    setAccount(null);
    setNavView({ kind: 'home' });
    setAppState('unauthenticated');
  }, [clearUnlockedMemory]);

  const bootstrapSession = useCallback(async () => {
    setAppState('loading');
    try {
      const [pol] = await Promise.all([api.getPolicy().catch(() => DEFAULT_POLICY)]);
      setPolicy(pol);
      await hydrateNativeAuth();
      const me = await api.me();
      setAccount(me);
      setAppState('locked');
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          await clearClientSessionTokens();
          setAccount(null);
          setAppState('unauthenticated');
          return;
        }
        if (err.status === 403) {
          setAppState('permission_denied');
          return;
        }
      }
      setAppState('offline_error');
    }
  }, []);

  useEffect(() => {
    void bootstrapSession();
  }, [bootstrapSession]);

  const ensureSystemRoots = useCallback(
    async (acct: AccountProfile, key: Uint8Array, existingFolders: DecryptedFolder[]) => {
      const required: VaultCategory[] = ['passwords', 'files', 'projects'];
      let createdAny = false;
      for (const cat of required) {
        const hasRoot = existingFolders.some((f) => f.isSystemRoot && f.systemKey === cat);
        if (!hasRoot) {
          const folderId = crypto.randomUUID();
          const encrypted = await encryptVaultPayload(key, acct.accountId, 'folder', folderId, {
            name: CATEGORY_META[cat].title,
          });
          await api.createFolder(
            {
              folderId,
              color: 'slate',
              category: cat,
              parentFolderId: null,
              systemKey: cat,
              ciphertext: encrypted.ciphertext,
              iv: encrypted.iv,
              cryptoVersion: encrypted.cryptoVersion,
            },
            `sys-root-${acct.accountId}-${cat}`
          );
          createdAny = true;
        }
      }
      return createdAny;
    },
    []
  );

  const syncVaultWithKey = useCallback(
    async (acct: AccountProfile, key: Uint8Array) => {
      setSyncStatus('pending');
      setSyncError('');
      try {
        let res = await api.syncVault(0);
        const decFolders: DecryptedFolder[] = [];
        for (const f of res.folders) {
          if (f.isDeleted) continue;
          const payload = await decryptVaultPayload<FolderPayload>(
            key,
            acct.accountId,
            'folder',
            f.folderId,
            f.ciphertext,
            f.iv,
            f.cryptoVersion
          );
          decFolders.push({
            folderId: f.folderId,
            name: payload.name,
            color: f.color,
            category: f.category ?? 'passwords',
            parentFolderId: f.parentFolderId ?? null,
            isSystemRoot: Boolean(f.isSystemRoot),
            systemKey: f.systemKey ?? null,
            revision: f.revision,
            updatedAt: f.updatedAt,
          });
        }

        const createdRoots = await ensureSystemRoots(acct, key, decFolders);
        if (createdRoots) {
          res = await api.syncVault(0);
          decFolders.length = 0;
          for (const f of res.folders) {
            if (f.isDeleted) continue;
            const payload = await decryptVaultPayload<FolderPayload>(
              key,
              acct.accountId,
              'folder',
              f.folderId,
              f.ciphertext,
              f.iv,
              f.cryptoVersion
            );
            decFolders.push({
              folderId: f.folderId,
              name: payload.name,
              color: f.color,
              category: f.category ?? 'passwords',
              parentFolderId: f.parentFolderId ?? null,
              isSystemRoot: Boolean(f.isSystemRoot),
              systemKey: f.systemKey ?? null,
              revision: f.revision,
              updatedAt: f.updatedAt,
            });
          }
        }

        const decEntries: DecryptedEntry[] = [];
        for (const e of res.entries) {
          if (e.isDeleted || e.isTrashed) continue;
          const payload = await decryptVaultPayload<EntryPayload>(
            key,
            acct.accountId,
            'entry',
            e.entryId,
            e.ciphertext,
            e.iv,
            e.cryptoVersion
          );
          decEntries.push({
            entryId: e.entryId,
            folderId: e.folderId,
            isFavorite: e.isFavorite,
            isTrashed: e.isTrashed,
            trashedAt: e.trashedAt,
            revision: e.revision,
            createdAt: e.createdAt,
            updatedAt: e.updatedAt,
            payload,
          });
        }

        const filesRes = await api.listFiles().catch(() => ({ files: [] }));
        const decFiles: DecryptedFile[] = [];
        for (const f of filesRes.files) {
          const meta = await decryptVaultPayload<FileMetadataPayload>(
            key,
            acct.accountId,
            'file-meta',
            f.fileId,
            f.metaCiphertext,
            f.metaIv,
            f.cryptoVersion
          );
          decFiles.push({
            fileId: f.fileId,
            folderId: f.folderId,
            name: meta.name,
            mimeType: meta.mimeType,
            size: meta.size,
            uploadedAt: meta.uploadedAt,
            encryptedSizeBytes: f.encryptedSizeBytes,
            createdAt: f.createdAt,
          });
        }

        setFolders(decFolders);
        setEntries(decEntries);
        setFiles(decFiles);
        setSyncStatus('synced');
      } catch (err) {
        setSyncStatus('failed');
        setSyncError(
          err instanceof ApiError
            ? err.message
            : 'Failed to sync vault. Existing local data was preserved.'
        );
      }
    },
    [ensureSystemRoots]
  );

  async function handleLoginSuccess(acct: AccountProfile, password: string) {
    setAccount(acct);
    try {
      const key = await unwrapVaultKeyWithPassword(password, acct.vaultKeyMeta);
      setVaultKey(key);
      setAppState('unlocked');
      await syncVaultWithKey(acct, key);
    } catch {
      setLoginPasswordForRecovery(password);
      setAppState('recovery_needed');
    }
  }

  async function handleUnlockWithPassword(password: string) {
    if (!account) return;
    const key = await unwrapVaultKeyWithPassword(password, account.vaultKeyMeta);
    setVaultKey(key);
    setAppState('unlocked');
    await syncVaultWithKey(account, key);
  }

  // Keyboard shortcuts: Ctrl/Cmd + K for search
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Close menus on outside click
  useEffect(() => {
    if (!openMenuId) return;
    const close = () => setOpenMenuId(null);
    window.addEventListener('click', close);
    return () => window.removeEventListener('click', close);
  }, [openMenuId]);

  // Inactivity auto-lock
  useEffect(() => {
    if (appState !== 'unlocked') return;
    let timer = window.setTimeout(handleLock, inactivityMinutes * 60 * 1000);
    const resetTimer = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(handleLock, inactivityMinutes * 60 * 1000);
    };
    const events = ['mousedown', 'keydown', 'touchstart', 'scroll'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    return () => {
      window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, [appState, inactivityMinutes, handleLock]);

  // Sync on reconnect and foreground resume
  useEffect(() => {
    const refreshIfUnlocked = () => {
      if (appState === 'unlocked' && account && vaultKeyRef.current) {
        void syncVaultWithKey(account, vaultKeyRef.current);
      }
    };
    window.addEventListener('online', refreshIfUnlocked);
    const listenerPromise = CapApp.addListener('appStateChange', ({ isActive }) => {
      if (isActive) refreshIfUnlocked();
    });
    return () => {
      window.removeEventListener('online', refreshIfUnlocked);
      void listenerPromise.then((h) => h.remove());
    };
  }, [appState, account, syncVaultWithKey]);

  // Android Back button handling
  useEffect(() => {
    const listenerPromise = CapApp.addListener('backButton', ({ canGoBack }) => {
      if (confirmDialog) {
        setConfirmDialog(null);
        return;
      }
      if (folderDialog) {
        setFolderDialog(null);
        return;
      }
      if (entryDrawer) {
        setEntryDrawer(null);
        return;
      }
      if (appState === 'unlocked') {
        if (navView.kind === 'category' && navView.folderId) {
          const currentFolder = folders.find((f) => f.folderId === navView.folderId);
          setNavView({
            kind: 'category',
            category: navView.category,
            folderId: currentFolder?.parentFolderId ?? null,
          });
          return;
        }
        if (navView.kind !== 'home') {
          setNavView({ kind: 'home' });
          return;
        }
      }
      if (!canGoBack) {
        void CapApp.minimizeApp();
      }
    });
    return () => {
      void listenerPromise.then((h) => h.remove());
    };
  }, [appState, confirmDialog, folderDialog, entryDrawer, navView, folders]);

  // Folder & Entry CRUD
  async function handleSaveFolder(
    name: string,
    color: FolderColor,
    category: VaultCategory,
    parentFolderId: string | null,
    existing?: DecryptedFolder
  ) {
    if (!account || !vaultKey) return;
    setSyncStatus('pending');
    try {
      const folderId = existing ? existing.folderId : crypto.randomUUID();
      const encrypted = await encryptVaultPayload(vaultKey, account.accountId, 'folder', folderId, {
        name,
      });
      if (existing) {
        await api.updateFolder(folderId, {
          expectedRevision: existing.revision,
          color,
          ciphertext: encrypted.ciphertext,
          iv: encrypted.iv,
        });
        showToast('Folder renamed.');
      } else {
        await api.createFolder(
          {
            folderId,
            color,
            category,
            parentFolderId,
            ciphertext: encrypted.ciphertext,
            iv: encrypted.iv,
            cryptoVersion: encrypted.cryptoVersion,
          },
          crypto.randomUUID()
        );
        showToast('Folder created.');
      }
      await syncVaultWithKey(account, vaultKey);
    } catch (err) {
      setSyncStatus('failed');
      throw err;
    }
  }

  function requestDeleteFolder(folder: DecryptedFolder) {
    if (folder.isSystemRoot) return;
    setConfirmDialog({
      title: 'Delete folder',
      message: `Delete "${folder.name}"? Items inside will be moved to the category root.`,
      confirmLabel: 'Delete folder',
      onConfirm: async () => {
        if (!account || !vaultKey) return;
        await api.deleteFolder(folder.folderId);
        if (navView.kind === 'category' && navView.folderId === folder.folderId) {
          setNavView({
            kind: 'category',
            category: navView.category,
            folderId: folder.parentFolderId ?? null,
          });
        }
        setConfirmDialog(null);
        showToast('Folder deleted.');
        await syncVaultWithKey(account, vaultKey);
      },
    });
  }

  async function handleSaveEntry(
    payload: EntryPayload,
    folderId: string | null,
    isFavorite: boolean,
    existing?: DecryptedEntry
  ) {
    if (!account || !vaultKey) return;
    setSyncStatus('pending');
    const entryId = existing ? existing.entryId : crypto.randomUUID();
    const encrypted = await encryptVaultPayload(vaultKey, account.accountId, 'entry', entryId, payload);
    if (existing) {
      await api.updateEntry(entryId, {
        expectedRevision: existing.revision,
        folderId,
        isFavorite,
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv,
      });
      showToast('Credential updated.');
    } else {
      await api.createEntry(
        {
          entryId,
          folderId,
          isFavorite,
          ciphertext: encrypted.ciphertext,
          iv: encrypted.iv,
          cryptoVersion: encrypted.cryptoVersion,
        },
        crypto.randomUUID()
      );
      showToast('Credential saved.');
    }
    await syncVaultWithKey(account, vaultKey);
  }

  async function handleToggleFavorite(entry: DecryptedEntry) {
    if (!account || !vaultKey) return;
    await api.updateEntry(entry.entryId, {
      expectedRevision: entry.revision,
      isFavorite: !entry.isFavorite,
    });
    setEntryDrawer(null);
    await syncVaultWithKey(account, vaultKey);
  }

  function requestDeleteEntry(entry: DecryptedEntry) {
    setConfirmDialog({
      title: 'Delete credential',
      message: `Permanently delete "${entry.payload.title}"? This action cannot be undone.`,
      confirmLabel: 'Delete',
      onConfirm: async () => {
        if (!account || !vaultKey) return;
        await api.deleteEntryPermanently(entry.entryId);
        setEntryDrawer(null);
        setConfirmDialog(null);
        showToast('Credential deleted.');
        await syncVaultWithKey(account, vaultKey);
      },
    });
  }

  // Encrypted File Upload / Download / Delete
  async function handleFileSelected(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !account || !vaultKey) return;
    if (file.size > 5 * 1024 * 1024) {
      showToast('File size must be 5 MB or less.');
      return;
    }
    setFileBusy(true);
    try {
      const fileId = crypto.randomUUID();
      const buffer = new Uint8Array(await file.arrayBuffer());
      const meta: FileMetadataPayload = {
        name: file.name,
        mimeType: file.type || 'application/octet-stream',
        size: file.size,
        uploadedAt: new Date().toISOString(),
      };
      const encMeta = await encryptVaultPayload(vaultKey, account.accountId, 'file-meta', fileId, meta);
      const encData = await encryptFileBytes(vaultKey, account.accountId, fileId, buffer);
      const targetFolderId = navView.kind === 'category' && navView.category === 'files' ? navView.folderId : null;

      await api.uploadFile({
        fileId,
        folderId: targetFolderId,
        metaCiphertext: encMeta.ciphertext,
        metaIv: encMeta.iv,
        dataCiphertext: encData.ciphertext,
        dataIv: encData.iv,
        cryptoVersion: 1,
      });
      showToast(`Encrypted & uploaded "${file.name}".`);
      await syncVaultWithKey(account, vaultKey);
    } catch (err) {
      showToast(err instanceof ApiError ? err.message : 'File upload failed.');
    } finally {
      setFileBusy(false);
    }
  }

  async function handleDownloadFile(file: DecryptedFile) {
    if (!account || !vaultKey) return;
    setFileBusy(true);
    try {
      const res = await api.downloadFile(file.fileId);
      const plainBytes = await decryptFileBytes(
        vaultKey,
        account.accountId,
        file.fileId,
        res.file.dataCiphertext ?? '',
        res.file.dataIv ?? '',
        res.file.cryptoVersion
      );
      const copy = new Uint8Array(plainBytes.byteLength);
      copy.set(plainBytes);
      const blob = new Blob([copy.buffer], { type: file.mimeType || 'application/octet-stream' });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = file.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
      showToast(`Decrypted "${file.name}".`);
    } catch {
      showToast('Unable to decrypt and download file.');
    } finally {
      setFileBusy(false);
    }
  }

  function requestDeleteFile(file: DecryptedFile) {
    setConfirmDialog({
      title: 'Delete file',
      message: `Permanently delete "${file.name}" from your encrypted vault?`,
      confirmLabel: 'Delete file',
      onConfirm: async () => {
        if (!account || !vaultKey) return;
        await api.deleteFile(file.fileId);
        setConfirmDialog(null);
        showToast('File deleted.');
        await syncVaultWithKey(account, vaultKey);
      },
    });
  }

  async function copyQuick(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value);
      showToast(`${label} copied to clipboard.`);
    } catch {
      showToast('Clipboard access blocked.');
    }
  }

  // Categorized derived data
  const customFoldersByCategory = useMemo(() => {
    const map: Record<VaultCategory, DecryptedFolder[]> = { passwords: [], files: [], projects: [] };
    for (const f of folders) {
      if (f.isSystemRoot) continue;
      map[f.category ?? 'passwords'].push(f);
    }
    return map;
  }, [folders]);

  const folderCategoryLookup = useMemo(() => {
    const m = new Map<string, VaultCategory>();
    for (const f of folders) {
      m.set(f.folderId, f.category ?? 'passwords');
    }
    return m;
  }, [folders]);

  const passwordEntries = useMemo(
    () =>
      entries.filter((e) => {
        if (e.payload.entryType === 'project') return false;
        if (e.folderId && folderCategoryLookup.get(e.folderId) === 'projects') return false;
        return true;
      }),
    [entries, folderCategoryLookup]
  );

  const projectEntries = useMemo(
    () =>
      entries.filter(
        (e) =>
          e.payload.entryType === 'project' ||
          (e.folderId !== null && folderCategoryLookup.get(e.folderId) === 'projects')
      ),
    [entries, folderCategoryLookup]
  );

  // Search filtering
  const q = searchQuery.trim().toLowerCase();

  const searchResults = useMemo(() => {
    if (!q) return null;
    const matchedEntries = entries.filter(
      (e) =>
        e.payload.title.toLowerCase().includes(q) ||
        e.payload.email.toLowerCase().includes(q) ||
        e.payload.username.toLowerCase().includes(q) ||
        e.payload.url.toLowerCase().includes(q) ||
        (e.payload.projectFields?.environment ?? '').toLowerCase().includes(q)
    );
    const matchedFiles = files.filter((f) => f.name.toLowerCase().includes(q));
    const matchedFolders = folders.filter((f) => !f.isSystemRoot && f.name.toLowerCase().includes(q));
    return { matchedEntries, matchedFiles, matchedFolders };
  }, [q, entries, files, folders]);

  // Early auth/state gates
  if (appState === 'loading') {
    return (
      <div className="auth-shell">
        <div className="auth-card auth-card-center">
          <LockleafBrand size="lg" showTagline />
          <p className="auth-subtitle" style={{ marginTop: '18px', marginBottom: 0 }}>
            Preparing encrypted session...
          </p>
        </div>
      </div>
    );
  }

  if (appState === 'offline_error') {
    return (
      <div className="auth-shell">
        <div className="auth-card">
          <LockleafBrand size="lg" showTagline />
          <h1 className="auth-title" style={{ marginTop: '20px' }}>
            Connection unavailable.
            <span className="auth-title-italic">Server unreachable.</span>
          </h1>
          <p className="auth-subtitle">Check your connection and retry.</p>
          <button type="button" className="btn-primary" onClick={() => void bootstrapSession()}>
            Retry connection
          </button>
        </div>
      </div>
    );
  }

  if (appState === 'permission_denied') {
    return (
      <div className="auth-shell">
        <div className="auth-card">
          <LockleafBrand size="lg" showTagline />
          <h1 className="auth-title" style={{ marginTop: '20px' }}>
            Access denied.
            <span className="auth-title-italic">Session expired or revoked.</span>
          </h1>
          <button type="button" className="btn-primary" onClick={() => void handleLogout()}>
            Return to sign in
          </button>
        </div>
      </div>
    );
  }

  if (appState === 'unauthenticated') {
    return <AuthFlow policy={policy} onLoginSuccess={handleLoginSuccess} />;
  }

  if (appState === 'locked' && account) {
    return (
      <UnlockView
        account={account}
        onUnlock={handleUnlockWithPassword}
        onSwitchAccount={handleLogout}
      />
    );
  }

  if (appState === 'recovery_needed' && account) {
    return (
      <RecoveryView
        account={account}
        loginPassword={loginPasswordForRecovery}
        onRecovered={(recoveredKey, updatedMeta) => {
          setVaultKey(recoveredKey);
          setAccount({ ...account, vaultKeyMeta: updatedMeta });
          setLoginPasswordForRecovery('');
          setAppState('unlocked');
          void syncVaultWithKey(account, recoveredKey);
        }}
        onLogout={handleLogout}
      />
    );
  }

  if (!account || !vaultKey) return null;

  const activeCategory = navView.kind === 'category' ? navView.category : null;

  // Build breadcrumbs for category / folder views
  const breadcrumbs: Array<{ label: string; onClick?: () => void }> = [
    { label: 'Home', onClick: () => setNavView({ kind: 'home' }) },
  ];
  if (navView.kind === 'settings') {
    breadcrumbs.push({ label: 'Settings' });
  } else if (navView.kind === 'category') {
    const catMeta = CATEGORY_META[navView.category];
    if (navView.folderId) {
      breadcrumbs.push({
        label: catMeta.title,
        onClick: () => setNavView({ kind: 'category', category: navView.category, folderId: null }),
      });
      const chain: DecryptedFolder[] = [];
      let cursor = folders.find((f) => f.folderId === navView.folderId);
      while (cursor && !cursor.isSystemRoot) {
        chain.unshift(cursor);
        cursor = cursor.parentFolderId
          ? folders.find((f) => f.folderId === cursor?.parentFolderId)
          : undefined;
      }
      chain.forEach((f, idx) => {
        const isLast = idx === chain.length - 1;
        breadcrumbs.push({
          label: f.name,
          onClick: isLast
            ? undefined
            : () => setNavView({ kind: 'category', category: navView.category, folderId: f.folderId }),
        });
      });
    } else {
      breadcrumbs.push({ label: catMeta.title });
    }
  }

  const currentFolders =
    navView.kind === 'category'
      ? customFoldersByCategory[navView.category].filter(
          (f) => (f.parentFolderId ?? null) === navView.folderId
        )
      : [];

  const currentEntries =
    navView.kind === 'category' && navView.category !== 'files'
      ? (navView.category === 'passwords' ? passwordEntries : projectEntries).filter((e) =>
          navView.folderId ? e.folderId === navView.folderId : e.folderId === null
        )
      : [];

  const currentFiles =
    navView.kind === 'category' && navView.category === 'files'
      ? files.filter((f) => (navView.folderId ? f.folderId === navView.folderId : f.folderId === null))
      : [];

  function renderEntryRow(entry: DecryptedEntry) {
    const isProject =
      entry.payload.entryType === 'project' ||
      (entry.folderId !== null && folderCategoryLookup.get(entry.folderId) === 'projects');
    const primarySecret = isProject
      ? entry.payload.projectFields?.apiKey ||
        entry.payload.projectFields?.accessToken ||
        entry.payload.projectFields?.databaseUrl ||
        entry.payload.password
      : entry.payload.password;
    const isShown = Boolean(revealedListIds[entry.entryId]);

    return (
      <div
        key={entry.entryId}
        className="vault-row"
        onClick={() =>
          setEntryDrawer({
            mode: 'view',
            entryType: isProject ? 'project' : 'password',
            defaultFolderId: entry.folderId,
            entry,
          })
        }
      >
        <div className="vault-row-main">
          <div className="vault-row-icon">
            {isProject ? <Terminal size={16} strokeWidth={1.5} /> : <KeyRound size={16} strokeWidth={1.5} />}
          </div>
          <div className="vault-row-text">
            <div className="vault-row-title">{entry.payload.title}</div>
            <div className="vault-row-meta mono-inline">
              {isProject
                ? entry.payload.projectFields?.environment || entry.payload.url || 'Project credential'
                : entry.payload.email || entry.payload.username || entry.payload.url || 'Login'}
            </div>
          </div>
        </div>

        <div className="vault-row-actions" onClick={(e) => e.stopPropagation()}>
          {primarySecret && (
            <>
              <span className="vault-secret-preview mono-inline">
                {isShown ? primarySecret : '••••••••'}
              </span>
              <button
                type="button"
                className="icon-btn"
                aria-label={isShown ? 'Hide secret' : 'Reveal secret'}
                onClick={() =>
                  setRevealedListIds((prev) => ({ ...prev, [entry.entryId]: !prev[entry.entryId] }))
                }
              >
                {isShown ? <EyeOff size={15} strokeWidth={1.6} /> : <Eye size={15} strokeWidth={1.6} />}
              </button>
              <button
                type="button"
                className="icon-btn"
                aria-label="Copy secret"
                onClick={() => void copyQuick(primarySecret, isProject ? 'Secret' : 'Password')}
              >
                <Copy size={15} strokeWidth={1.6} />
              </button>
            </>
          )}

          <div className="menu-anchor">
            <button
              type="button"
              className="icon-btn"
              aria-label="More actions"
              onClick={(e) => {
                e.stopPropagation();
                setOpenMenuId((cur) => (cur === entry.entryId ? null : entry.entryId));
              }}
            >
              <MoreDotsIcon size={15} />
            </button>
            {openMenuId === entry.entryId && (
              <div className="dropdown-menu" onClick={(e) => e.stopPropagation()}>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setOpenMenuId(null);
                    setEntryDrawer({
                      mode: 'view',
                      entryType: isProject ? 'project' : 'password',
                      defaultFolderId: entry.folderId,
                      entry,
                    });
                  }}
                >
                  View details
                </button>
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    setOpenMenuId(null);
                    setEntryDrawer({
                      mode: 'edit',
                      entryType: isProject ? 'project' : 'password',
                      defaultFolderId: entry.folderId,
                      entry,
                    });
                  }}
                >
                  Edit
                </button>
                <button
                  type="button"
                  className="dropdown-item dropdown-item-danger"
                  onClick={() => {
                    setOpenMenuId(null);
                    requestDeleteEntry(entry);
                  }}
                >
                  Delete
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      {/* Desktop Fixed Left Sidebar */}
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="sidebar-brand">
          <LockleafBrand size="md" showTagline />
        </div>

        <nav className="sidebar-nav">
          <button
            type="button"
            className={`nav-item ${navView.kind === 'home' ? 'active' : ''}`}
            onClick={() => {
              setSearchQuery('');
              setNavView({ kind: 'home' });
            }}
          >
            <Home size={17} strokeWidth={1.6} />
            <span>Home</span>
          </button>

          <button
            type="button"
            className={`nav-item ${activeCategory === 'passwords' ? 'active' : ''}`}
            onClick={() => {
              setSearchQuery('');
              setNavView({ kind: 'category', category: 'passwords', folderId: null });
            }}
          >
            <KeyRound size={17} strokeWidth={1.6} />
            <span>Passwords</span>
          </button>

          <button
            type="button"
            className={`nav-item ${activeCategory === 'files' ? 'active' : ''}`}
            onClick={() => {
              setSearchQuery('');
              setNavView({ kind: 'category', category: 'files', folderId: null });
            }}
          >
            <FileIcon size={17} strokeWidth={1.6} />
            <span>Files</span>
          </button>

          <button
            type="button"
            className={`nav-item ${activeCategory === 'projects' ? 'active' : ''}`}
            onClick={() => {
              setSearchQuery('');
              setNavView({ kind: 'category', category: 'projects', folderId: null });
            }}
          >
            <Terminal size={17} strokeWidth={1.6} />
            <span>Project Credentials</span>
          </button>

          <button
            type="button"
            className={`nav-item ${navView.kind === 'settings' ? 'active' : ''}`}
            onClick={() => {
              setSearchQuery('');
              setNavView({ kind: 'settings' });
            }}
          >
            <Settings size={17} strokeWidth={1.6} />
            <span>Settings</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-user">
            <div className="avatar-badge">{getInitials(account.name)}</div>
            <div className="sidebar-user-meta">
              <div className="sidebar-user-name">{account.name}</div>
              <div className="sidebar-user-email mono-inline">{account.email}</div>
            </div>
          </div>
          <div className="sidebar-footer-actions">
            <button type="button" className="btn-ghost-sm" onClick={handleLock} title="Lock vault">
              <Lock size={14} strokeWidth={1.6} />
              <span>Lock</span>
            </button>
            <button type="button" className="btn-ghost-sm" onClick={() => void handleLogout()} title="Log out">
              <LogOut size={14} strokeWidth={1.6} />
              <span>Log out</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile & Android Fixed Top Header */}
      <header className="mobile-header">
        <LockleafBrand size="sm" />
        <div className="mobile-header-actions">
          <button type="button" className="icon-btn" aria-label="Lock vault" onClick={handleLock}>
            <Lock size={16} strokeWidth={1.6} />
          </button>
        </div>
      </header>

      {/* Main Content Area */}
      <main className="main-area">
        <div className="topbar">
          <div className="search-wrap">
            <Search size={16} strokeWidth={1.6} className="search-icon" />
            <input
              ref={searchInputRef}
              type="search"
              className="search-input"
              placeholder="Search passwords, files, or project keys..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <span className="search-kbd mono-inline">⌘K</span>
          </div>

          <div className="topbar-status">
            <span className={`sync-pill mono-inline sync-${syncStatus}`}>
              <Shield size={12} strokeWidth={1.6} />
              <span>
                {syncStatus === 'pending'
                  ? 'SYNCING'
                  : syncStatus === 'failed'
                    ? 'OFFLINE'
                    : 'ENCRYPTED'}
              </span>
            </span>
          </div>
        </div>

        {syncError && <div className="banner banner-error" style={{ marginBottom: '20px' }}>{syncError}</div>}

        <input
          ref={fileInputRef}
          type="file"
          style={{ display: 'none' }}
          onChange={handleFileSelected}
        />

        {/* Global Search Results */}
        {searchResults ? (
          <section className="content-section">
            <div className="section-header">
              <div>
                <span className="section-kicker mono-inline">SEARCH RESULTS</span>
                <h1 className="section-title">
                  Results for <span className="section-title-italic">“{searchQuery}”</span>
                </h1>
              </div>
              <button type="button" className="btn-secondary" onClick={() => setSearchQuery('')}>
                Clear
              </button>
            </div>

            {searchResults.matchedFolders.length === 0 &&
            searchResults.matchedEntries.length === 0 &&
            searchResults.matchedFiles.length === 0 ? (
              <div className="empty-state">
                <p>No matching folders, credentials, or files found.</p>
              </div>
            ) : (
              <div className="search-results-stack">
                {searchResults.matchedFolders.length > 0 && (
                  <div className="list-group">
                    <div className="list-group-label mono-inline">FOLDERS</div>
                    <div className="folder-grid">
                      {searchResults.matchedFolders.map((f) => (
                        <button
                          key={f.folderId}
                          type="button"
                          className="folder-card"
                          onClick={() => {
                            setSearchQuery('');
                            setNavView({
                              kind: 'category',
                              category: f.category,
                              folderId: f.folderId,
                            });
                          }}
                        >
                          <Folder size={18} strokeWidth={1.5} />
                          <span className="folder-card-name">{f.name}</span>
                          <span className="folder-card-cat mono-inline">
                            {CATEGORY_META[f.category].shortTitle}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {searchResults.matchedEntries.length > 0 && (
                  <div className="list-group">
                    <div className="list-group-label mono-inline">CREDENTIALS</div>
                    <div className="vault-list">
                      {searchResults.matchedEntries.map((entry) => renderEntryRow(entry))}
                    </div>
                  </div>
                )}

                {searchResults.matchedFiles.length > 0 && (
                  <div className="list-group">
                    <div className="list-group-label mono-inline">FILES</div>
                    <div className="vault-list">
                      {searchResults.matchedFiles.map((file) => (
                        <div key={file.fileId} className="vault-row">
                          <div className="vault-row-main">
                            <div className="vault-row-icon">
                              <FileIcon size={16} strokeWidth={1.5} />
                            </div>
                            <div className="vault-row-text">
                              <div className="vault-row-title">{file.name}</div>
                              <div className="vault-row-meta mono-inline">
                                {formatBytes(file.size)} · {formatDateShort(file.uploadedAt)}
                              </div>
                            </div>
                          </div>
                          <div className="vault-row-actions">
                            <button
                              type="button"
                              className="btn-ghost-sm"
                              disabled={fileBusy}
                              onClick={() => void handleDownloadFile(file)}
                            >
                              <Download size={14} strokeWidth={1.6} />
                              <span>Download</span>
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>
        ) : navView.kind === 'home' ? (
          /* Home Dashboard */
          <section className="content-section">
            <div className="hero-welcome">
              <p className="hero-greeting mono-inline">
                WELCOME BACK, {account.name.toUpperCase()}
              </p>
              <h1 className="hero-title">
                Everything safe.
                <span className="hero-title-italic">Everything yours.</span>
              </h1>
              <p className="hero-subtitle">
                Your passwords, files and project credentials in one private place.
              </p>
            </div>

            <div className="category-grid">
              {(['passwords', 'files', 'projects'] as VaultCategory[]).map((cat) => {
                const meta = CATEGORY_META[cat];
                const count =
                  cat === 'passwords'
                    ? passwordEntries.length
                    : cat === 'files'
                      ? files.length
                      : projectEntries.length;
                const folderCount = customFoldersByCategory[cat].length;

                return (
                  <button
                    key={cat}
                    type="button"
                    className="category-card"
                    onClick={() => setNavView({ kind: 'category', category: cat, folderId: null })}
                  >
                    <div className="category-card-top">
                      <span className="category-number mono-inline">{meta.number}</span>
                      <span className="category-icon-box">
                        {cat === 'passwords' ? (
                          <KeyRound size={18} strokeWidth={1.5} />
                        ) : cat === 'files' ? (
                          <FileIcon size={18} strokeWidth={1.5} />
                        ) : (
                          <Terminal size={18} strokeWidth={1.5} />
                        )}
                      </span>
                    </div>
                    <div className="category-card-body">
                      <h2 className="category-card-title">{meta.title}</h2>
                      <p className="category-card-desc">{meta.description}</p>
                    </div>
                    <div className="category-card-footer mono-inline">
                      <span>
                        {count} {cat === 'files' ? (count === 1 ? 'FILE' : 'FILES') : count === 1 ? 'ITEM' : 'ITEMS'}
                      </span>
                      <span>
                        {folderCount} {folderCount === 1 ? 'FOLDER' : 'FOLDERS'}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>
        ) : navView.kind === 'settings' ? (
          /* Settings View */
          <section className="content-section">
            <nav className="breadcrumbs" aria-label="Breadcrumb">
              {breadcrumbs.map((b, i) => (
                <span key={i} className="breadcrumb-item">
                  {i > 0 && <ChevronRight size={14} strokeWidth={1.5} className="breadcrumb-sep" />}
                  {b.onClick ? (
                    <button type="button" className="breadcrumb-link" onClick={b.onClick}>
                      {b.label}
                    </button>
                  ) : (
                    <span className="breadcrumb-current">{b.label}</span>
                  )}
                </span>
              ))}
            </nav>

            <div className="section-header">
              <h1 className="section-title">
                Settings.
                <span className="section-title-italic">Security & recovery.</span>
              </h1>
            </div>

            <SettingsView
              account={account}
              policy={policy}
              vaultKey={vaultKey}
              inactivityMinutes={inactivityMinutes}
              onChangeInactivityMinutes={setInactivityMinutes}
              onAccountUpdated={setAccount}
              onLogout={handleLogout}
            />
          </section>
        ) : (
          /* Category & Folder View (Passwords / Files / Project Credentials) */
          <section className="content-section">
            <nav className="breadcrumbs" aria-label="Breadcrumb">
              {breadcrumbs.map((b, i) => (
                <span key={i} className="breadcrumb-item">
                  {i > 0 && <ChevronRight size={14} strokeWidth={1.5} className="breadcrumb-sep" />}
                  {b.onClick ? (
                    <button type="button" className="breadcrumb-link" onClick={b.onClick}>
                      {b.label}
                    </button>
                  ) : (
                    <span className="breadcrumb-current">{b.label}</span>
                  )}
                </span>
              ))}
            </nav>

            <div className="section-header">
              <div>
                <span className="section-kicker mono-inline">
                  {CATEGORY_META[navView.category].number} — {CATEGORY_META[navView.category].title.toUpperCase()}
                </span>
                <h1 className="section-title">
                  {navView.folderId
                    ? folders.find((f) => f.folderId === navView.folderId)?.name ?? 'Folder'
                    : CATEGORY_META[navView.category].title}
                </h1>
              </div>

              <div className="section-actions">
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() =>
                    setFolderDialog({
                      mode: 'create',
                      category: navView.category,
                      parentFolderId: navView.folderId,
                    })
                  }
                >
                  <FolderPlus size={15} strokeWidth={1.6} />
                  <span>{navView.category === 'files' ? 'New subfolder' : 'New folder'}</span>
                </button>

                {navView.category === 'files' ? (
                  <button
                    type="button"
                    className="btn-primary btn-inline"
                    disabled={fileBusy}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Upload size={15} strokeWidth={1.7} />
                    <span>{fileBusy ? 'Encrypting...' : 'Upload file'}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn-primary btn-inline"
                    onClick={() =>
                      setEntryDrawer({
                        mode: 'create',
                        entryType: navView.category === 'projects' ? 'project' : 'password',
                        defaultFolderId: navView.folderId,
                        entry: null,
                      })
                    }
                  >
                    <Plus size={15} strokeWidth={1.8} />
                    <span>
                      {navView.category === 'projects' ? 'New credential' : 'New password'}
                    </span>
                  </button>
                )}
              </div>
            </div>

            {/* Folders inside category */}
            {currentFolders.length > 0 && (
              <div className="list-group">
                <div className="list-group-label mono-inline">
                  {navView.category === 'files' && navView.folderId ? 'SUBFOLDERS' : 'FOLDERS'}
                </div>
                <div className="folder-grid">
                  {currentFolders.map((folder) => (
                    <div
                      key={folder.folderId}
                      className="folder-card"
                      onClick={() =>
                        setNavView({
                          kind: 'category',
                          category: navView.category,
                          folderId: folder.folderId,
                        })
                      }
                    >
                      <div className="folder-card-main">
                        <Folder size={18} strokeWidth={1.5} />
                        <span className="folder-card-name">{folder.name}</span>
                      </div>
                      <div className="menu-anchor" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label="Folder actions"
                          onClick={(e) => {
                            e.stopPropagation();
                            setOpenMenuId((cur) => (cur === folder.folderId ? null : folder.folderId));
                          }}
                        >
                          <MoreDotsIcon size={15} />
                        </button>
                        {openMenuId === folder.folderId && (
                          <div className="dropdown-menu" onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              className="dropdown-item"
                              onClick={() => {
                                setOpenMenuId(null);
                                setFolderDialog({ mode: 'edit', folder });
                              }}
                            >
                              Rename
                            </button>
                            <button
                              type="button"
                              className="dropdown-item dropdown-item-danger"
                              onClick={() => {
                                setOpenMenuId(null);
                                requestDeleteFolder(folder);
                              }}
                            >
                              Delete
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Category Content: Files or Credentials */}
            {navView.category === 'files' ? (
              currentFiles.length === 0 && currentFolders.length === 0 ? (
                <div className="empty-state">
                  <FileIcon size={28} strokeWidth={1.3} className="empty-icon" />
                  <h3>No files stored here</h3>
                  <p>Files are encrypted in your browser before upload and never exposed publicly.</p>
                  <button
                    type="button"
                    className="btn-primary btn-inline"
                    disabled={fileBusy}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Upload size={15} strokeWidth={1.7} />
                    <span>Upload your first file</span>
                  </button>
                </div>
              ) : currentFiles.length > 0 ? (
                <div className="list-group">
                  <div className="list-group-label mono-inline">ENCRYPTED FILES</div>
                  <div className="vault-list">
                    {currentFiles.map((file) => (
                      <div key={file.fileId} className="vault-row">
                        <div className="vault-row-main">
                          <div className="vault-row-icon">
                            <FileIcon size={16} strokeWidth={1.5} />
                          </div>
                          <div className="vault-row-text">
                            <div className="vault-row-title">{file.name}</div>
                            <div className="vault-row-meta mono-inline">
                              {file.mimeType || 'file'} · {formatBytes(file.size)} · {formatDateShort(file.uploadedAt)}
                            </div>
                          </div>
                        </div>
                        <div className="vault-row-actions">
                          <button
                            type="button"
                            className="btn-ghost-sm"
                            disabled={fileBusy}
                            onClick={() => void handleDownloadFile(file)}
                          >
                            <Download size={14} strokeWidth={1.6} />
                            <span>Download</span>
                          </button>
                          <button
                            type="button"
                            className="icon-btn icon-btn-danger"
                            aria-label={`Delete ${file.name}`}
                            onClick={() => requestDeleteFile(file)}
                          >
                            <Trash2 size={15} strokeWidth={1.6} />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null
            ) : currentEntries.length === 0 && currentFolders.length === 0 ? (
              <div className="empty-state">
                {navView.category === 'projects' ? (
                  <Terminal size={28} strokeWidth={1.3} className="empty-icon" />
                ) : (
                  <KeyRound size={28} strokeWidth={1.3} className="empty-icon" />
                )}
                <h3>
                  {navView.category === 'projects'
                    ? 'No project credentials yet'
                    : 'No passwords saved here'}
                </h3>
                <p>
                  {navView.category === 'projects'
                    ? 'Store API keys, database URLs, hosting credentials, and access tokens securely.'
                    : 'Add logins and passwords or create folders to organize your accounts.'}
                </p>
                <button
                  type="button"
                  className="btn-primary btn-inline"
                  onClick={() =>
                    setEntryDrawer({
                      mode: 'create',
                      entryType: navView.category === 'projects' ? 'project' : 'password',
                      defaultFolderId: navView.folderId,
                      entry: null,
                    })
                  }
                >
                  <Plus size={15} strokeWidth={1.8} />
                  <span>
                    {navView.category === 'projects' ? 'Add project credential' : 'Add password'}
                  </span>
                </button>
              </div>
            ) : currentEntries.length > 0 ? (
              <div className="list-group">
                <div className="list-group-label mono-inline">
                  {navView.category === 'projects' ? 'CREDENTIALS' : 'PASSWORDS'}
                </div>
                <div className="vault-list">{currentEntries.map((entry) => renderEntryRow(entry))}</div>
              </div>
            ) : null}
          </section>
        )}
      </main>

      {/* Mobile & Android Fixed Bottom Navigation (5 items) */}
      <nav className="mobile-bottom-nav" aria-label="Mobile navigation">
        <button
          type="button"
          className={`mobile-nav-item ${navView.kind === 'home' ? 'active' : ''}`}
          onClick={() => {
            setSearchQuery('');
            setNavView({ kind: 'home' });
          }}
        >
          <Home size={19} strokeWidth={1.6} />
          <span>Home</span>
        </button>

        <button
          type="button"
          className={`mobile-nav-item ${activeCategory === 'passwords' ? 'active' : ''}`}
          onClick={() => {
            setSearchQuery('');
            setNavView({ kind: 'category', category: 'passwords', folderId: null });
          }}
        >
          <KeyRound size={19} strokeWidth={1.6} />
          <span>Passwords</span>
        </button>

        <button
          type="button"
          className={`mobile-nav-item ${activeCategory === 'files' ? 'active' : ''}`}
          onClick={() => {
            setSearchQuery('');
            setNavView({ kind: 'category', category: 'files', folderId: null });
          }}
        >
          <FileIcon size={19} strokeWidth={1.6} />
          <span>Files</span>
        </button>

        <button
          type="button"
          className={`mobile-nav-item ${activeCategory === 'projects' ? 'active' : ''}`}
          onClick={() => {
            setSearchQuery('');
            setNavView({ kind: 'category', category: 'projects', folderId: null });
          }}
        >
          <Terminal size={19} strokeWidth={1.6} />
          <span>Projects</span>
        </button>

        <button
          type="button"
          className={`mobile-nav-item ${navView.kind === 'settings' ? 'active' : ''}`}
          onClick={() => {
            setSearchQuery('');
            setNavView({ kind: 'settings' });
          }}
        >
          <Settings size={19} strokeWidth={1.6} />
          <span>Settings</span>
        </button>
      </nav>

      {/* Modals & Drawers */}
      {folderDialog && (
        <FolderDialog
          title={
            folderDialog.mode === 'create'
              ? folderDialog.category === 'projects'
                ? 'New project folder'
                : folderDialog.category === 'files'
                  ? 'New subfolder'
                  : 'New folder'
              : 'Rename folder'
          }
          placeholder={
            folderDialog.mode === 'create' && folderDialog.category === 'projects'
              ? 'e.g. LockLeaf Production'
              : 'Folder name'
          }
          initialName={folderDialog.mode === 'edit' ? folderDialog.folder.name : ''}
          initialColor={folderDialog.mode === 'edit' ? folderDialog.folder.color : 'slate'}
          onClose={() => setFolderDialog(null)}
          onSave={async (name, color) => {
            if (folderDialog.mode === 'edit') {
              await handleSaveFolder(
                name,
                color,
                folderDialog.folder.category,
                folderDialog.folder.parentFolderId,
                folderDialog.folder
              );
            } else {
              await handleSaveFolder(
                name,
                color,
                folderDialog.category,
                folderDialog.parentFolderId
              );
            }
          }}
        />
      )}

      {confirmDialog && (
        <ConfirmDialog
          title={confirmDialog.title}
          message={confirmDialog.message}
          confirmLabel={confirmDialog.confirmLabel}
          onCancel={() => setConfirmDialog(null)}
          onConfirm={confirmDialog.onConfirm}
        />
      )}

      {entryDrawer && (
        <EntryDrawer
          entry={entryDrawer.entry}
          initialMode={entryDrawer.mode}
          entryType={entryDrawer.entryType}
          defaultFolderId={entryDrawer.defaultFolderId}
          folders={folders}
          onClose={() => setEntryDrawer(null)}
          onSave={handleSaveEntry}
          onToggleFavorite={handleToggleFavorite}
          onTrash={async (entry) => requestDeleteEntry(entry)}
          onRestore={async () => {}}
          onDeletePermanent={requestDeleteEntry}
        />
      )}

      {toast && (
        <div className="toast-banner" role="status" aria-live="polite">
          {toast}
        </div>
      )}
    </div>
  );
}

export default App;
