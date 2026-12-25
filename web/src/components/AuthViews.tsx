import { useEffect, useState, type FormEvent } from 'react';
import { api, ApiError, type AccountProfile, type AuthPolicy } from '../api/client';
import {
  createInitialVaultKeyMeta,
  rewrapVaultKeyWithPassword,
  unwrapVaultKeyWithPassword,
  unwrapVaultKeyWithRecoveryKey,
  vaultKeyFromBase64,
} from '../crypto/vaultCrypto';
import {
  hasTrustedDeviceRecovery,
  recoverVaultKeyFromTrustedDevice,
} from '../native/keystore';
import { Eye, EyeOff, LockleafBrand } from './Icons';

export type AuthScreen = 'login' | 'register' | 'forgot';

interface AuthFlowProps {
  policy: AuthPolicy;
  initialEmail?: string;
  onLoginSuccess: (account: AccountProfile, password: string) => Promise<void>;
}

export function AuthFlow({ policy, initialEmail = '', onLoginSuccess }: AuthFlowProps) {
  const [screen, setScreen] = useState<AuthScreen>('login');
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [busy, setBusy] = useState(false);
  const [cooldown, setCooldown] = useState(0);

  // Registration state
  const [regStep, setRegStep] = useState<1 | 2 | 3>(1);
  const [regName, setRegName] = useState('');
  const [regChallengeId, setRegChallengeId] = useState('');
  const [regOtp, setRegOtp] = useState('');
  const [regGrant, setRegGrant] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  // Reset state
  const [resetStep, setResetStep] = useState<1 | 2 | 3>(1);
  const [resetChallengeId, setResetChallengeId] = useState('');
  const [resetOtp, setResetOtp] = useState('');
  const [resetGrant, setResetGrant] = useState('');

  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setInterval(() => {
      setCooldown((c) => (c > 1 ? c - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  function switchScreen(next: AuthScreen) {
    setScreen(next);
    setError('');
    setInfo('');
    setPassword('');
    setConfirmPassword('');
    setShowPw(false);
    setRegStep(1);
    setResetStep(1);
    setRegOtp('');
    setResetOtp('');
  }

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setError('');
    setInfo('');
    if (!email.trim() || !password) {
      setError('Enter your email and password.');
      return;
    }
    setBusy(true);
    try {
      const account = await api.login(email.trim(), password);
      await onLoginSuccess(account, password);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429 && err.retryAfterSeconds) {
          setCooldown(err.retryAfterSeconds);
        }
        setError(err.message);
      } else {
        setError('Unable to sign in right now.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRegStart(e: FormEvent) {
    e.preventDefault();
    setError('');
    setInfo('');
    if (!regName.trim() || !email.trim()) {
      setError('Enter your name and email address.');
      return;
    }
    setBusy(true);
    try {
      const res = await api.registerStart(regName.trim(), email.trim());
      setRegChallengeId(res.challengeId);
      setCooldown(res.resendAfterSeconds);
      setRegStep(2);
      setInfo('Verification code sent to your email.');
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.retryAfterSeconds) setCooldown(err.retryAfterSeconds);
        setError(err.message);
      } else {
        setError('Unable to send verification code.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRegVerify(e: FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await api.registerVerify(regChallengeId, email.trim(), regOtp.trim());
      setRegGrant(res.signupGrant);
      setRegStep(3);
      setInfo('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRegComplete(e: FormEvent) {
    e.preventDefault();
    setError('');
    if (password.length < policy.passwordMinLength) {
      setError(`Password must be at least ${policy.passwordMinLength} characters.`);
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const { vaultKey, vaultKeyMeta } = await createInitialVaultKeyMeta(password);
      vaultKey.fill(0);
      await api.registerComplete(regGrant, password, vaultKeyMeta);
      switchScreen('login');
      setInfo('Account created. Sign in with your email and password.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Account setup failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleResetStart(e: FormEvent) {
    e.preventDefault();
    setError('');
    setInfo('');
    if (!email.trim()) {
      setError('Enter your registered email address.');
      return;
    }
    setBusy(true);
    try {
      const res = await api.resetStart(email.trim());
      setResetChallengeId(res.challengeId);
      setCooldown(res.resendAfterSeconds);
      setResetStep(2);
      setInfo('If an account exists for this email, a reset code has been sent.');
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.retryAfterSeconds) setCooldown(err.retryAfterSeconds);
        setError(err.message);
      } else {
        setError('Unable to process reset request.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleResetVerify(e: FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await api.resetVerify(resetChallengeId, email.trim(), resetOtp.trim());
      setResetGrant(res.resetGrant);
      setResetStep(3);
      setInfo('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleResetComplete(e: FormEvent) {
    e.preventDefault();
    setError('');
    if (password.length < policy.passwordMinLength) {
      setError(`Password must be at least ${policy.passwordMinLength} characters.`);
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      await api.resetComplete(resetGrant, password);
      switchScreen('login');
      setInfo('Account password reset. Sign in to unlock or recover your vault.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Password reset failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-brand">
          <LockleafBrand size="lg" showTagline />
        </div>

        {error && <div className="banner banner-error" role="alert">{error}</div>}
        {info && <div className="banner banner-info">{info}</div>}

        {screen === 'login' && (
          <form onSubmit={handleLogin}>
            <h1 className="auth-title">
              Sign in.
              <span className="auth-title-italic">Enter your vault.</span>
            </h1>
            <p className="auth-subtitle">Enter your verified email and master password.</p>

            <div className="field-group">
              <label className="field-label" htmlFor="login-email">Email</label>
              <input
                id="login-email"
                className="field-input"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="login-password">Password</label>
              <div className="field-input-wrap">
                <input
                  id="login-password"
                  className="field-input has-toggle"
                  type={showPw ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="input-toggle-btn"
                  aria-label={showPw ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPw((v) => !v)}
                >
                  {showPw ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                </button>
              </div>
            </div>

            <button className="btn-primary" type="submit" disabled={busy || cooldown > 0}>
              {cooldown > 0 ? `Try again in ${cooldown}s` : busy ? 'Signing in...' : 'Log in'}
            </button>

            <div className="auth-links">
              <button type="button" className="btn-link" onClick={() => switchScreen('forgot')}>
                Forgot password
              </button>
              <button type="button" className="btn-link" onClick={() => switchScreen('register')}>
                Create account
              </button>
            </div>
          </form>
        )}

        {screen === 'register' && (
          <>
            <h1 className="auth-title">
              Create account.
              <span className="auth-title-italic">Claim your private vault.</span>
            </h1>
            {regStep === 1 && (
              <form onSubmit={handleRegStart}>
                <p className="auth-subtitle">Verify your email address to create your private Lockleaf vault.</p>
                <div className="field-group">
                  <label className="field-label" htmlFor="reg-name">Name</label>
                  <input
                    id="reg-name"
                    className="field-input"
                    type="text"
                    autoComplete="name"
                    value={regName}
                    onChange={(e) => setRegName(e.target.value)}
                    required
                  />
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="reg-email">Email</label>
                  <input
                    id="reg-email"
                    className="field-input"
                    type="email"
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                  />
                </div>
                <button className="btn-primary" type="submit" disabled={busy}>
                  {busy ? 'Sending code...' : 'Send verification code'}
                </button>
              </form>
            )}

            {regStep === 2 && (
              <form onSubmit={handleRegVerify}>
                <p className="auth-subtitle">Enter the 6-digit code sent to {email.trim()}.</p>
                <div className="field-group">
                  <label className="field-label" htmlFor="reg-otp">Verification code</label>
                  <input
                    id="reg-otp"
                    className="field-input field-mono"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="000000"
                    value={regOtp}
                    onChange={(e) => setRegOtp(e.target.value)}
                    required
                  />
                </div>
                <button className="btn-primary" type="submit" disabled={busy}>
                  {busy ? 'Verifying...' : 'Verify code'}
                </button>
                <div className="auth-links">
                  <button
                    type="button"
                    className="btn-link"
                    disabled={cooldown > 0 || busy}
                    onClick={handleRegStart}
                  >
                    {cooldown > 0 ? `Resend in ${cooldown}s` : 'Resend code'}
                  </button>
                </div>
              </form>
            )}

            {regStep === 3 && (
              <form onSubmit={handleRegComplete}>
                <p className="auth-subtitle">
                  Choose your account password (minimum {policy.passwordMinLength} characters).
                </p>
                <div className="field-group">
                  <label className="field-label" htmlFor="reg-pw">Password</label>
                  <div className="field-input-wrap">
                    <input
                      id="reg-pw"
                      className="field-input has-toggle"
                      type={showPw ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                    />
                    <button
                      type="button"
                      className="input-toggle-btn"
                      aria-label={showPw ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPw((v) => !v)}
                    >
                      {showPw ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                    </button>
                  </div>
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="reg-pw-confirm">Confirm password</label>
                  <input
                    id="reg-pw-confirm"
                    className="field-input"
                    type={showPw ? 'text' : 'password'}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    required
                  />
                </div>
                <button className="btn-primary" type="submit" disabled={busy}>
                  {busy ? 'Creating account...' : 'Finish setup'}
                </button>
              </form>
            )}

            <div className="auth-links">
              <button type="button" className="btn-link" onClick={() => switchScreen('login')}>
                Back to Log in
              </button>
            </div>
          </>
        )}

        {screen === 'forgot' && (
          <>
            <h1 className="auth-title">
              Reset password.
              <span className="auth-title-italic">Verify your identity.</span>
            </h1>
            {resetStep === 1 && (
              <form onSubmit={handleResetStart}>
                <div className="banner banner-warning">
                  Resetting your account password does not by itself decrypt saved secrets. After signing in, you will need a trusted phone, recovery key, or your previous vault password.
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="reset-email">Registered email</label>
                  <input
                    id="reset-email"
                    className="field-input"
                    type="email"
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                  />
                </div>
                <button className="btn-primary" type="submit" disabled={busy}>
                  {busy ? 'Sending...' : 'Send reset code'}
                </button>
              </form>
            )}

            {resetStep === 2 && (
              <form onSubmit={handleResetVerify}>
                <p className="auth-subtitle">Enter the 6-digit reset code sent to {email.trim()}.</p>
                <div className="field-group">
                  <label className="field-label" htmlFor="reset-otp">Reset code</label>
                  <input
                    id="reset-otp"
                    className="field-input field-mono"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="000000"
                    value={resetOtp}
                    onChange={(e) => setResetOtp(e.target.value)}
                    required
                  />
                </div>
                <button className="btn-primary" type="submit" disabled={busy}>
                  {busy ? 'Verifying...' : 'Verify code'}
                </button>
                <div className="auth-links">
                  <button
                    type="button"
                    className="btn-link"
                    disabled={cooldown > 0 || busy}
                    onClick={handleResetStart}
                  >
                    {cooldown > 0 ? `Resend in ${cooldown}s` : 'Resend code'}
                  </button>
                </div>
              </form>
            )}

            {resetStep === 3 && (
              <form onSubmit={handleResetComplete}>
                <p className="auth-subtitle">
                  Enter your new password (minimum {policy.passwordMinLength} characters).
                </p>
                <div className="field-group">
                  <label className="field-label" htmlFor="reset-pw">New password</label>
                  <div className="field-input-wrap">
                    <input
                      id="reset-pw"
                      className="field-input has-toggle"
                      type={showPw ? 'text' : 'password'}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                    />
                    <button
                      type="button"
                      className="input-toggle-btn"
                      aria-label={showPw ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPw((v) => !v)}
                    >
                      {showPw ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
                    </button>
                  </div>
                </div>
                <div className="field-group">
                  <label className="field-label" htmlFor="reset-pw-confirm">Confirm new password</label>
                  <input
                    id="reset-pw-confirm"
                    className="field-input"
                    type={showPw ? 'text' : 'password'}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    required
                  />
                </div>
                <button className="btn-primary" type="submit" disabled={busy}>
                  {busy ? 'Resetting...' : 'Reset password'}
                </button>
              </form>
            )}

            <div className="auth-links">
              <button type="button" className="btn-link" onClick={() => switchScreen('login')}>
                Back to Log in
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

interface UnlockViewProps {
  account: AccountProfile;
  onUnlock: (password: string) => Promise<void>;
  onSwitchAccount: () => Promise<void>;
}

export function UnlockView({ account, onUnlock, onSwitchAccount }: UnlockViewProps) {
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      await onUnlock(password);
    } catch {
      setError('Incorrect password for this vault.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-brand">
          <LockleafBrand size="lg" showTagline />
        </div>
        <h1 className="auth-title">
          Vault locked.
          <span className="auth-title-italic">Welcome back, {account.name}.</span>
        </h1>
        <p className="auth-subtitle">
          Signed in as <span className="mono-inline">{account.email}</span>. Enter your password to decrypt your vault.
        </p>

        {error && <div className="banner banner-error" role="alert">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="field-group">
            <label className="field-label" htmlFor="unlock-pw">Password</label>
            <div className="field-input-wrap">
              <input
                id="unlock-pw"
                className="field-input has-toggle"
                type={showPw ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              <button
                type="button"
                className="input-toggle-btn"
                aria-label={showPw ? 'Hide password' : 'Show password'}
                onClick={() => setShowPw((v) => !v)}
              >
                {showPw ? <EyeOff size={16} strokeWidth={1.6} /> : <Eye size={16} strokeWidth={1.6} />}
              </button>
            </div>
          </div>

          <button className="btn-primary" type="submit" disabled={busy}>
            {busy ? 'Unlocking...' : 'Unlock'}
          </button>
        </form>

        <div className="auth-links">
          <button type="button" className="btn-link" onClick={onSwitchAccount}>
            Switch account
          </button>
        </div>
      </div>
    </div>
  );
}

interface RecoveryViewProps {
  account: AccountProfile;
  loginPassword: string;
  onRecovered: (vaultKey: Uint8Array, updatedMeta: AccountProfile['vaultKeyMeta']) => void;
  onLogout: () => Promise<void>;
}

export function RecoveryView({
  account,
  loginPassword,
  onRecovered,
  onLogout,
}: RecoveryViewProps) {
  const [mode, setMode] = useState<'choose' | 'recoveryKey' | 'oldPassword'>('choose');
  const [recoveryKeyInput, setRecoveryKeyInput] = useState('');
  const [oldPasswordInput, setOldPasswordInput] = useState('');
  const [deviceAvailable, setDeviceAvailable] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    hasTrustedDeviceRecovery(account.accountId)
      .then(setDeviceAvailable)
      .catch(() => setDeviceAvailable(false));
  }, [account.accountId]);

  async function finishWithRecoveredKey(vaultKey: Uint8Array) {
    const newMeta = await rewrapVaultKeyWithPassword(
      vaultKey,
      loginPassword,
      account.vaultKeyMeta.keyVersion + 1
    );
    const res = await api.rewrapVaultKey(newMeta);
    onRecovered(vaultKey, res.vaultKeyMeta);
  }

  async function handleDeviceRecovery() {
    setError('');
    setBusy(true);
    try {
      const b64 = await recoverVaultKeyFromTrustedDevice(account.accountId);
      const vaultKey = vaultKeyFromBase64(b64);
      await finishWithRecoveredKey(vaultKey);
    } catch {
      setError('Trusted device recovery failed or was cancelled.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRecoveryKeySubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    const offline = account.recoveryMeta.offlineRecovery;
    if (!offline.enabled || !offline.wrappedVaultKey || !offline.wrapIv || !offline.keySalt) {
      setError('No offline recovery key is configured for this account.');
      return;
    }
    setBusy(true);
    try {
      const vaultKey = await unwrapVaultKeyWithRecoveryKey(recoveryKeyInput, {
        wrappedVaultKey: offline.wrappedVaultKey,
        wrapIv: offline.wrapIv,
        keySalt: offline.keySalt,
      });
      await finishWithRecoveredKey(vaultKey);
    } catch {
      setError('Invalid recovery key.');
    } finally {
      setBusy(false);
    }
  }

  async function handleOldPasswordSubmit(e: FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const vaultKey = await unwrapVaultKeyWithPassword(oldPasswordInput, account.vaultKeyMeta);
      await finishWithRecoveredKey(vaultKey);
    } catch {
      setError('Incorrect previous vault password.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-brand">
          <LockleafBrand size="lg" showTagline />
        </div>
        <h1 className="auth-title">
          Vault recovery.
          <span className="auth-title-italic">Your saved data is still locked.</span>
        </h1>
        <p className="auth-subtitle">
          Your account password was changed, so your existing encrypted vault is preserved and waiting for recovery.
        </p>

        {error && <div className="banner banner-error" role="alert">{error}</div>}

        {mode === 'choose' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {deviceAvailable && (
              <button
                type="button"
                className="btn-primary"
                disabled={busy}
                onClick={handleDeviceRecovery}
              >
                Recover with trusted Android device
              </button>
            )}
            {account.recoveryMeta.offlineRecovery.enabled && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setMode('recoveryKey')}
              >
                Use offline recovery key
              </button>
            )}
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setMode('oldPassword')}
            >
              Use previous vault password
            </button>
          </div>
        )}

        {mode === 'recoveryKey' && (
          <form onSubmit={handleRecoveryKeySubmit}>
            <div className="field-group">
              <label className="field-label" htmlFor="rec-key">Offline recovery key</label>
              <input
                id="rec-key"
                className="field-input"
                type="text"
                placeholder="LLRK-..."
                value={recoveryKeyInput}
                onChange={(e) => setRecoveryKeyInput(e.target.value)}
                required
              />
            </div>
            <button className="btn-primary" type="submit" disabled={busy}>
              {busy ? 'Recovering...' : 'Recover vault'}
            </button>
            <div className="auth-links">
              <button type="button" className="btn-link" onClick={() => setMode('choose')}>
                Other recovery options
              </button>
            </div>
          </form>
        )}

        {mode === 'oldPassword' && (
          <form onSubmit={handleOldPasswordSubmit}>
            <div className="field-group">
              <label className="field-label" htmlFor="old-pw">Previous vault password</label>
              <input
                id="old-pw"
                className="field-input"
                type="password"
                value={oldPasswordInput}
                onChange={(e) => setOldPasswordInput(e.target.value)}
                required
              />
            </div>
            <button className="btn-primary" type="submit" disabled={busy}>
              {busy ? 'Recovering...' : 'Recover vault'}
            </button>
            <div className="auth-links">
              <button type="button" className="btn-link" onClick={() => setMode('choose')}>
                Other recovery options
              </button>
            </div>
          </form>
        )}

        <div className="auth-links">
          <button type="button" className="btn-link" onClick={onLogout}>
            Log out
          </button>
        </div>
      </div>
    </div>
  );
}
