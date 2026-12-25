import { useEffect, useState, type FormEvent } from 'react';
import { api, ApiError, type AccountProfile, type AuthPolicy } from '../api/client';
import {
  generateRecoveryKeyString,
  rewrapVaultKeyWithPassword,
  vaultKeyToBase64,
  wrapVaultKeyWithRecoveryKey,
} from '../crypto/vaultCrypto';
import {
  enrollTrustedAndroidDevice,
  getKeystoreAvailability,
} from '../native/keystore';

interface SettingsViewProps {
  account: AccountProfile;
  policy: AuthPolicy;
  vaultKey: Uint8Array;
  inactivityMinutes: number;
  onChangeInactivityMinutes: (mins: number) => void;
  onAccountUpdated: (account: AccountProfile) => void;
  onLogout: () => Promise<void>;
}

export function SettingsView({
  account,
  policy,
  vaultKey,
  inactivityMinutes,
  onChangeInactivityMinutes,
  onAccountUpdated,
  onLogout,
}: SettingsViewProps) {
  const [currentPw, setCurrentPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [pwMsg, setPwMsg] = useState('');
  const [pwErr, setPwErr] = useState('');
  const [pwBusy, setPwBusy] = useState(false);

  const [generatedRecoveryKey, setGeneratedRecoveryKey] = useState('');
  const [recoveryMsg, setRecoveryMsg] = useState('');
  const [recoveryErr, setRecoveryErr] = useState('');
  const [deviceSupported, setDeviceSupported] = useState(false);

  useEffect(() => {
    getKeystoreAvailability()
      .then((res) => setDeviceSupported(res.available))
      .catch(() => setDeviceSupported(false));
  }, []);

  async function handleChangePassword(e: FormEvent) {
    e.preventDefault();
    setPwMsg('');
    setPwErr('');
    if (newPw.length < policy.passwordMinLength) {
      setPwErr(`Password must be at least ${policy.passwordMinLength} characters.`);
      return;
    }
    if (newPw !== confirmPw) {
      setPwErr('Passwords do not match.');
      return;
    }
    setPwBusy(true);
    try {
      const nextMeta = await rewrapVaultKeyWithPassword(
        vaultKey,
        newPw,
        account.vaultKeyMeta.keyVersion + 1
      );
      const res = await api.changePassword(currentPw, newPw, nextMeta);
      onAccountUpdated({ ...account, vaultKeyMeta: res.vaultKeyMeta });
      setCurrentPw('');
      setNewPw('');
      setConfirmPw('');
      setPwMsg('Password updated. Other active sessions were signed out.');
    } catch (err) {
      setPwErr(err instanceof ApiError ? err.message : 'Unable to change password.');
    } finally {
      setPwBusy(false);
    }
  }

  async function handleGenerateOfflineKey() {
    setRecoveryErr('');
    setRecoveryMsg('');
    try {
      const key = generateRecoveryKeyString();
      const wrapped = await wrapVaultKeyWithRecoveryKey(vaultKey, key);
      const res = await api.saveOfflineRecovery(
        wrapped.wrappedVaultKey,
        wrapped.wrapIv,
        wrapped.keySalt
      );
      onAccountUpdated({
        ...account,
        recoveryMeta: { ...account.recoveryMeta, offlineRecovery: res.offlineRecovery },
      });
      setGeneratedRecoveryKey(key);
      setRecoveryMsg('Offline recovery key saved. Store it somewhere safe offline.');
    } catch {
      setRecoveryErr('Unable to save offline recovery key.');
    }
  }

  async function handleEnrollAndroidDevice() {
    setRecoveryErr('');
    setRecoveryMsg('');
    try {
      const enrolled = await enrollTrustedAndroidDevice(
        account.accountId,
        vaultKeyToBase64(vaultKey)
      );
      await api.registerTrustedDevice(enrolled.deviceId, enrolled.deviceLabel);
      const fresh = await api.me();
      onAccountUpdated(fresh);
      setRecoveryMsg(`Trusted device enrolled (${enrolled.deviceLabel}).`);
    } catch {
      setRecoveryErr('Unable to enroll this Android device.');
    }
  }

  return (
    <div className="settings-stack">
      <section className="settings-card">
        <h2 className="settings-section-title">Account</h2>
        <p className="settings-account-name">{account.name}</p>
        <p className="settings-account-email mono-inline">{account.email}</p>
        <div className="settings-actions-row">
          <button type="button" className="btn-secondary" onClick={onLogout}>
            Log out
          </button>
        </div>
      </section>

      <section className="settings-card">
        <h2 className="settings-section-title">Auto-lock</h2>
        <div className="field-group" style={{ marginBottom: 0 }}>
          <label className="field-label" htmlFor="lock-timeout">Lock vault after inactivity</label>
          <select
            id="lock-timeout"
            className="field-select"
            value={inactivityMinutes}
            onChange={(e) => onChangeInactivityMinutes(Number(e.target.value))}
          >
            <option value={1}>1 minute</option>
            <option value={5}>5 minutes</option>
            <option value={15}>15 minutes</option>
            <option value={30}>30 minutes</option>
          </select>
        </div>
      </section>

      <section className="settings-card">
        <h2 className="settings-section-title">Vault recovery</h2>
        {recoveryErr && <div className="banner banner-error">{recoveryErr}</div>}
        {recoveryMsg && <div className="banner banner-info">{recoveryMsg}</div>}

        {generatedRecoveryKey && (
          <div className="banner banner-warning" style={{ wordBreak: 'break-all' }}>
            <strong>Save this offline recovery key now (shown once):</strong>
            <div className="mono-inline" style={{ marginTop: '8px', fontWeight: 500, fontSize: '14px' }}>
              {generatedRecoveryKey}
            </div>
          </div>
        )}

        <div className="settings-actions-row">
          <button type="button" className="btn-secondary" onClick={handleGenerateOfflineKey}>
            {account.recoveryMeta.offlineRecovery.enabled
              ? 'Rotate offline recovery key'
              : 'Create offline recovery key'}
          </button>

          {deviceSupported && (
            <button type="button" className="btn-secondary" onClick={handleEnrollAndroidDevice}>
              Trust this Android device
            </button>
          )}
        </div>
        {!deviceSupported && (
          <p className="settings-hint">
            Trusted device enrollment is available in the lockleaf. Android app using Android Keystore.
          </p>
        )}
      </section>

      <section className="settings-card">
        <h2 className="settings-section-title">Change password</h2>
        {pwErr && <div className="banner banner-error">{pwErr}</div>}
        {pwMsg && <div className="banner banner-info">{pwMsg}</div>}
        <form onSubmit={handleChangePassword}>
          <div className="field-group">
            <label className="field-label" htmlFor="cur-pw">Current password</label>
            <input
              id="cur-pw"
              className="field-input"
              type="password"
              value={currentPw}
              onChange={(e) => setCurrentPw(e.target.value)}
              required
            />
          </div>
          <div className="field-group">
            <label className="field-label" htmlFor="new-pw">
              New password (minimum {policy.passwordMinLength} characters)
            </label>
            <input
              id="new-pw"
              className="field-input"
              type="password"
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              required
            />
          </div>
          <div className="field-group">
            <label className="field-label" htmlFor="conf-pw">Confirm new password</label>
            <input
              id="conf-pw"
              className="field-input"
              type="password"
              value={confirmPw}
              onChange={(e) => setConfirmPw(e.target.value)}
              required
            />
          </div>
          <button type="submit" className="btn-primary" style={{ width: 'auto' }} disabled={pwBusy}>
            {pwBusy ? 'Updating...' : 'Update password'}
          </button>
        </form>
      </section>
    </div>
  );
}
