import { useEffect, useState, type FormEvent } from 'react';
import type { FolderColor, VaultCategory } from '../api/client';
import type { CustomField, EntryPayload, ProjectFields } from '../crypto/vaultCrypto';
import { Copy, Eye, EyeOff, Star, X } from './Icons';

export interface DecryptedFolder {
  folderId: string;
  name: string;
  color: FolderColor;
  category: VaultCategory;
  parentFolderId: string | null;
  isSystemRoot: boolean;
  systemKey: VaultCategory | null;
  revision: number;
  updatedAt: string;
}

export interface DecryptedEntry {
  entryId: string;
  folderId: string | null;
  isFavorite: boolean;
  isTrashed: boolean;
  trashedAt: string | null;
  revision: number;
  createdAt: string;
  updatedAt: string;
  payload: EntryPayload;
}

export interface DecryptedFile {
  fileId: string;
  folderId: string | null;
  name: string;
  mimeType: string;
  size: number;
  uploadedAt: string;
  encryptedSizeBytes: number;
  createdAt: string;
}

export function FolderDialog({
  initialName,
  initialColor,
  title,
  placeholder = 'Folder name',
  onClose,
  onSave,
}: {
  initialName: string;
  initialColor: FolderColor;
  title: string;
  placeholder?: string;
  onClose: () => void;
  onSave: (name: string, color: FolderColor) => Promise<void>;
}) {
  const [name, setName] = useState(initialName);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) {
      setError('Folder name is required.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      await onSave(name.trim(), initialColor || 'slate');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save folder.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="dialog-backdrop" onClick={onClose}>
      <div className="dialog-card" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <div className="dialog-header">
          <h2 className="dialog-title">{title}</h2>
          <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
            <X size={16} strokeWidth={1.6} />
          </button>
        </div>
        {error && <div className="banner banner-error">{error}</div>}
        <form onSubmit={handleSubmit}>
          <div className="field-group">
            <label className="field-label" htmlFor="folder-name-input">Folder name</label>
            <input
              id="folder-name-input"
              className="field-input"
              type="text"
              placeholder={placeholder}
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoFocus
              required
            />
          </div>
          <div className="dialog-actions">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" style={{ width: 'auto' }} disabled={busy}>
              {busy ? 'Saving...' : 'Save folder'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function ConfirmDialog({
  title,
  message,
  confirmLabel,
  danger = true,
  onCancel,
  onConfirm,
}: {
  title: string;
  message: string;
  confirmLabel: string;
  danger?: boolean;
  onCancel: () => void;
  onConfirm: () => Promise<void> | void;
}) {
  const [busy, setBusy] = useState(false);

  async function handleConfirm() {
    setBusy(true);
    try {
      await onConfirm();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="dialog-backdrop" onClick={onCancel}>
      <div className="dialog-card" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true">
        <h2 className="dialog-title">{title}</h2>
        <p className="dialog-message">{message}</p>
        <div className="dialog-actions">
          <button type="button" className="btn-secondary" onClick={onCancel}>
            Cancel
          </button>
          <button
            type="button"
            className={danger ? 'btn-danger' : 'btn-primary'}
            style={danger ? undefined : { width: 'auto' }}
            disabled={busy}
            onClick={handleConfirm}
          >
            {busy ? 'Working...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function EntryDrawer({
  entry,
  initialMode,
  entryType = 'password',
  defaultFolderId,
  folders,
  onClose,
  onSave,
  onToggleFavorite,
  onTrash,
  onRestore,
  onDeletePermanent,
}: {
  entry: DecryptedEntry | null;
  initialMode: 'view' | 'edit' | 'create';
  entryType?: 'password' | 'project';
  defaultFolderId: string | null;
  folders: DecryptedFolder[];
  onClose: () => void;
  onSave: (
    payload: EntryPayload,
    folderId: string | null,
    isFavorite: boolean,
    existing?: DecryptedEntry
  ) => Promise<void>;
  onToggleFavorite: (entry: DecryptedEntry) => Promise<void>;
  onTrash: (entry: DecryptedEntry) => Promise<void>;
  onRestore: (entry: DecryptedEntry) => Promise<void>;
  onDeletePermanent: (entry: DecryptedEntry) => void;
}) {
  const effectiveType: 'password' | 'project' = entry?.payload.entryType ?? entryType;
  const [mode, setMode] = useState<'view' | 'edit' | 'create'>(initialMode);
  const [title, setTitle] = useState(entry?.payload.title ?? '');
  const [folderId, setFolderId] = useState<string | null>(
    entry ? entry.folderId : defaultFolderId
  );
  const [email, setEmail] = useState(entry?.payload.email ?? '');
  const [username, setUsername] = useState(entry?.payload.username ?? '');
  const [phone, setPhone] = useState(entry?.payload.phone ?? '');
  const [password, setPassword] = useState(entry?.payload.password ?? '');
  const [url, setUrl] = useState(entry?.payload.url ?? '');
  const [notes, setNotes] = useState(entry?.payload.notes ?? '');
  const [customFields, setCustomFields] = useState<CustomField[]>(
    entry?.payload.customFields ?? []
  );

  // Project Credential fields
  const [environment, setEnvironment] = useState(entry?.payload.projectFields?.environment ?? '');
  const [apiKey, setApiKey] = useState(entry?.payload.projectFields?.apiKey ?? '');
  const [databaseUrl, setDatabaseUrl] = useState(entry?.payload.projectFields?.databaseUrl ?? '');
  const [hostingInfo, setHostingInfo] = useState(entry?.payload.projectFields?.hostingInfo ?? '');
  const [accessToken, setAccessToken] = useState(entry?.payload.projectFields?.accessToken ?? '');

  const isFavorite = entry?.isFavorite ?? false;

  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setRevealed({});
    setCopiedField(null);
  }, [entry?.entryId, mode]);

  function toggleReveal(key: string) {
    setRevealed((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  async function copyValue(label: string, val: string) {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedField(label);
      window.setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // Clipboard blocked
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!title.trim()) {
      setError('Title is required.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const projectFields: ProjectFields | undefined =
        effectiveType === 'project'
          ? {
              environment: environment.trim(),
              apiKey,
              databaseUrl,
              hostingInfo,
              accessToken,
            }
          : undefined;

      await onSave(
        {
          title: title.trim(),
          email,
          username,
          phone,
          password,
          url,
          notes,
          customFields: customFields.filter((f) => f.label.trim() || f.value),
          entryType: effectiveType,
          projectFields,
        },
        folderId,
        isFavorite,
        entry ?? undefined
      );
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save entry.');
    } finally {
      setBusy(false);
    }
  }

  const selectableFolders = folders.filter(
    (f) => !f.isSystemRoot && f.category === (effectiveType === 'project' ? 'projects' : 'passwords')
  );

  const folderName =
    folders.find((f) => f.folderId === (entry?.folderId ?? folderId))?.name ??
    (effectiveType === 'project' ? 'Project Credentials' : 'Passwords');

  function renderSecretRow(label: string, fieldKey: string, value: string, mono = true) {
    if (!value) return null;
    const isShown = Boolean(revealed[fieldKey]);
    return (
      <div className="detail-row">
        <div className="detail-label">{label}</div>
        <div className="detail-value-wrap">
          <span className={`detail-value ${mono ? 'mono-inline' : ''}`}>
            {isShown ? value : '••••••••••••'}
          </span>
          <div className="detail-actions">
            <button
              type="button"
              className="btn-ghost-sm"
              aria-label={isShown ? `Hide ${label}` : `Reveal ${label}`}
              onClick={() => toggleReveal(fieldKey)}
            >
              {isShown ? <EyeOff size={14} strokeWidth={1.6} /> : <Eye size={14} strokeWidth={1.6} />}
            </button>
            <button
              type="button"
              className="btn-ghost-sm"
              onClick={() => copyValue(fieldKey, value)}
            >
              <Copy size={13} strokeWidth={1.6} />
              <span>{copiedField === fieldKey ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  function renderPlainRow(label: string, fieldKey: string, value: string, mono = false) {
    if (!value) return null;
    return (
      <div className="detail-row">
        <div className="detail-label">{label}</div>
        <div className="detail-value-wrap">
          <span className={`detail-value ${mono ? 'mono-inline' : ''}`}>{value}</span>
          <button
            type="button"
            className="btn-ghost-sm"
            onClick={() => copyValue(fieldKey, value)}
          >
            <Copy size={13} strokeWidth={1.6} />
            <span>{copiedField === fieldKey ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div
        className="drawer-panel"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
      >
        <div className="drawer-header">
          <div>
            <span className="drawer-kicker mono-inline">
              {effectiveType === 'project' ? 'PROJECT CREDENTIAL' : 'PASSWORD ENTRY'}
            </span>
            <h2 className="drawer-title">
              {mode === 'create'
                ? effectiveType === 'project'
                  ? 'New project credential'
                  : 'New password'
                : mode === 'edit'
                  ? 'Edit credential'
                  : entry?.payload.title}
            </h2>
          </div>
          <div className="drawer-header-actions">
            {mode === 'view' && entry && !entry.isTrashed && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setMode('edit')}
              >
                Edit
              </button>
            )}
            <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
              <X size={16} strokeWidth={1.6} />
            </button>
          </div>
        </div>

        {mode === 'view' && entry ? (
          <>
            <div className="drawer-body">
              <div className="detail-row">
                <div className="detail-label">Folder</div>
                <div className="detail-value">{folderName}</div>
              </div>

              {effectiveType === 'project' ? (
                <>
                  {entry.payload.projectFields?.environment &&
                    renderPlainRow('Environment', 'env', entry.payload.projectFields.environment, true)}
                  {renderSecretRow('API Key', 'apiKey', entry.payload.projectFields?.apiKey ?? '', true)}
                  {renderSecretRow('Database Credentials', 'databaseUrl', entry.payload.projectFields?.databaseUrl ?? '', true)}
                  {renderSecretRow('Hosting Credentials', 'hostingInfo', entry.payload.projectFields?.hostingInfo ?? '', true)}
                  {renderSecretRow('Access Token', 'accessToken', entry.payload.projectFields?.accessToken ?? '', true)}
                  {renderPlainRow('Endpoint / URL', 'url', entry.payload.url, true)}
                </>
              ) : (
                <>
                  {renderPlainRow('Email', 'email', entry.payload.email)}
                  {renderPlainRow('Username', 'username', entry.payload.username, true)}
                  {renderPlainRow('Phone', 'phone', entry.payload.phone, true)}
                  {renderSecretRow('Password', 'password', entry.payload.password, true)}
                  {renderPlainRow('Website', 'url', entry.payload.url, true)}
                </>
              )}

              {entry.payload.notes && (
                <div className="detail-row">
                  <div className="detail-label">Notes</div>
                  <div className="detail-value" style={{ whiteSpace: 'pre-wrap' }}>
                    {entry.payload.notes}
                  </div>
                </div>
              )}

              {entry.payload.customFields.map((cf, idx) =>
                cf.secret
                  ? renderSecretRow(cf.label || 'Custom field', `cf-${idx}`, cf.value, true)
                  : renderPlainRow(cf.label || 'Custom field', `cf-${idx}`, cf.value, false)
              )}
            </div>

            <div className="drawer-footer">
              {entry.isTrashed ? (
                <>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => onRestore(entry)}
                  >
                    Restore
                  </button>
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => onDeletePermanent(entry)}
                  >
                    Delete permanently
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => onToggleFavorite(entry)}
                  >
                    <Star
                      size={14}
                      strokeWidth={1.6}
                      fill={entry.isFavorite ? '#E53946' : 'none'}
                      color={entry.isFavorite ? '#E53946' : 'currentColor'}
                    />
                    <span>{entry.isFavorite ? 'Favorited' : 'Favorite'}</span>
                  </button>
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => onTrash(entry)}
                  >
                    Delete
                  </button>
                </>
              )}
            </div>
          </>
        ) : (
          <form onSubmit={handleSubmit} className="drawer-form">
            <div className="drawer-body">
              {error && <div className="banner banner-error">{error}</div>}

              <div className="field-group">
                <label className="field-label" htmlFor="entry-title">Title *</label>
                <input
                  id="entry-title"
                  className="field-input"
                  type="text"
                  placeholder={effectiveType === 'project' ? 'e.g. Stripe Production' : 'e.g. GitHub Account'}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  required
                />
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="entry-folder">Folder</label>
                <select
                  id="entry-folder"
                  className="field-select"
                  value={folderId ?? ''}
                  onChange={(e) => setFolderId(e.target.value || null)}
                >
                  <option value="">
                    {effectiveType === 'project' ? 'Project Credentials (Root)' : 'Passwords (Root)'}
                  </option>
                  {selectableFolders.map((f) => (
                    <option key={f.folderId} value={f.folderId}>
                      {f.name}
                    </option>
                  ))}
                </select>
              </div>

              {effectiveType === 'project' ? (
                <>
                  <div className="field-group">
                    <label className="field-label" htmlFor="proj-env">Environment</label>
                    <input
                      id="proj-env"
                      className="field-input field-mono"
                      type="text"
                      placeholder="production / staging / development"
                      value={environment}
                      onChange={(e) => setEnvironment(e.target.value)}
                    />
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="proj-apikey">API Key</label>
                    <div className="field-input-wrap">
                      <input
                        id="proj-apikey"
                        className="field-input field-mono has-toggle"
                        type={revealed.apiKey ? 'text' : 'password'}
                        value={apiKey}
                        onChange={(e) => setApiKey(e.target.value)}
                      />
                      <button
                        type="button"
                        className="input-toggle-btn"
                        aria-label={revealed.apiKey ? 'Hide API key' : 'Show API key'}
                        onClick={() => toggleReveal('apiKey')}
                      >
                        {revealed.apiKey ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                      </button>
                    </div>
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="proj-db">Database Credentials</label>
                    <div className="field-input-wrap">
                      <input
                        id="proj-db"
                        className="field-input field-mono has-toggle"
                        type={revealed.databaseUrl ? 'text' : 'password'}
                        placeholder="postgres://user:pass@host:5432/db"
                        value={databaseUrl}
                        onChange={(e) => setDatabaseUrl(e.target.value)}
                      />
                      <button
                        type="button"
                        className="input-toggle-btn"
                        aria-label={revealed.databaseUrl ? 'Hide database credentials' : 'Show database credentials'}
                        onClick={() => toggleReveal('databaseUrl')}
                      >
                        {revealed.databaseUrl ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                      </button>
                    </div>
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="proj-hosting">Hosting Credentials</label>
                    <div className="field-input-wrap">
                      <input
                        id="proj-hosting"
                        className="field-input field-mono has-toggle"
                        type={revealed.hostingInfo ? 'text' : 'password'}
                        value={hostingInfo}
                        onChange={(e) => setHostingInfo(e.target.value)}
                      />
                      <button
                        type="button"
                        className="input-toggle-btn"
                        aria-label={revealed.hostingInfo ? 'Hide hosting credentials' : 'Show hosting credentials'}
                        onClick={() => toggleReveal('hostingInfo')}
                      >
                        {revealed.hostingInfo ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                      </button>
                    </div>
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="proj-token">Access Token</label>
                    <div className="field-input-wrap">
                      <input
                        id="proj-token"
                        className="field-input field-mono has-toggle"
                        type={revealed.accessToken ? 'text' : 'password'}
                        value={accessToken}
                        onChange={(e) => setAccessToken(e.target.value)}
                      />
                      <button
                        type="button"
                        className="input-toggle-btn"
                        aria-label={revealed.accessToken ? 'Hide access token' : 'Show access token'}
                        onClick={() => toggleReveal('accessToken')}
                      >
                        {revealed.accessToken ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                      </button>
                    </div>
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="entry-url">Endpoint / URL</label>
                    <input
                      id="entry-url"
                      className="field-input field-mono"
                      type="text"
                      value={url}
                      onChange={(e) => setUrl(e.target.value)}
                    />
                  </div>
                </>
              ) : (
                <>
                  <div className="field-group">
                    <label className="field-label" htmlFor="entry-email">Email</label>
                    <input
                      id="entry-email"
                      className="field-input"
                      type="text"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                    />
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="entry-username">Username</label>
                    <input
                      id="entry-username"
                      className="field-input field-mono"
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="entry-phone">Phone</label>
                    <input
                      id="entry-phone"
                      className="field-input field-mono"
                      type="text"
                      value={phone}
                      onChange={(e) => setPhone(e.target.value)}
                    />
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="entry-password">Password</label>
                    <div className="field-input-wrap">
                      <input
                        id="entry-password"
                        className="field-input field-mono has-toggle"
                        type={revealed.password ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                      />
                      <button
                        type="button"
                        className="input-toggle-btn"
                        aria-label={revealed.password ? 'Hide password' : 'Show password'}
                        onClick={() => toggleReveal('password')}
                      >
                        {revealed.password ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                      </button>
                    </div>
                  </div>

                  <div className="field-group">
                    <label className="field-label" htmlFor="entry-url">Website</label>
                    <input
                      id="entry-url"
                      className="field-input field-mono"
                      type="text"
                      value={url}
                      onChange={(e) => setUrl(e.target.value)}
                    />
                  </div>
                </>
              )}

              <div className="field-group">
                <label className="field-label" htmlFor="entry-notes">Notes</label>
                <textarea
                  id="entry-notes"
                  className="field-textarea"
                  rows={3}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
              </div>

              <div className="field-group">
                <div className="custom-fields-header">
                  <span className="field-label">Custom fields</span>
                  <button
                    type="button"
                    className="btn-link"
                    onClick={() =>
                      setCustomFields((prev) => [...prev, { label: '', value: '', secret: true }])
                    }
                  >
                    + Add field
                  </button>
                </div>
                {customFields.map((cf, idx) => (
                  <div key={idx} className="custom-field-card">
                    <input
                      className="field-input"
                      placeholder="Label (e.g. Webhook Secret)"
                      value={cf.label}
                      onChange={(e) =>
                        setCustomFields((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, label: e.target.value } : item))
                        )
                      }
                    />
                    <input
                      className="field-input field-mono"
                      type={cf.secret ? 'password' : 'text'}
                      placeholder="Value"
                      value={cf.value}
                      onChange={(e) =>
                        setCustomFields((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, value: e.target.value } : item))
                        )
                      }
                    />
                    <div className="custom-field-controls">
                      <label className="checkbox-label">
                        <input
                          type="checkbox"
                          checked={cf.secret}
                          onChange={(e) =>
                            setCustomFields((prev) =>
                              prev.map((item, i) =>
                                i === idx ? { ...item, secret: e.target.checked } : item
                              )
                            )
                          }
                        />
                        Mask value
                      </label>
                      <button
                        type="button"
                        className="btn-link btn-link-danger"
                        onClick={() =>
                          setCustomFields((prev) => prev.filter((_, i) => i !== idx))
                        }
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="drawer-footer">
              <button type="button" className="btn-secondary" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="btn-primary" style={{ width: 'auto' }} disabled={busy}>
                {busy ? 'Saving...' : 'Save'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
