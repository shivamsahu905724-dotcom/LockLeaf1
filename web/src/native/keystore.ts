import { Capacitor, registerPlugin } from '@capacitor/core';

export interface LockleafKeystorePlugin {
  isAvailable(): Promise<{ available: boolean; deviceLabel: string; deviceId: string }>;
  saveSessionTokens(options: {
    accountId: string;
    accessToken: string;
    refreshToken: string;
  }): Promise<void>;
  getSessionTokens(): Promise<{
    accountId?: string;
    accessToken?: string;
    refreshToken?: string;
  }>;
  clearSessionTokens(): Promise<void>;
  enrollRecoveryKey(options: { accountId: string; vaultKeyB64: string }): Promise<{
    deviceId: string;
    deviceLabel: string;
  }>;
  hasRecoveryKey(options: { accountId: string }): Promise<{ enrolled: boolean }>;
  recoverVaultKey(options: { accountId: string }): Promise<{ vaultKeyB64: string }>;
  clearRecoveryKey(options: { accountId: string }): Promise<void>;
}

const NativeKeystore = registerPlugin<LockleafKeystorePlugin>('LockleafKeystore');

export function isAndroidNative(): boolean {
  return Capacitor.isNativePlatform() && Capacitor.getPlatform() === 'android';
}

export async function getKeystoreAvailability(): Promise<{
  available: boolean;
  deviceLabel: string;
  deviceId: string;
}> {
  if (!isAndroidNative()) {
    return { available: false, deviceLabel: 'Web Browser', deviceId: '' };
  }
  return NativeKeystore.isAvailable();
}

export async function saveNativeTokens(
  accountId: string,
  accessToken: string,
  refreshToken: string
): Promise<void> {
  if (!isAndroidNative()) return;
  await NativeKeystore.saveSessionTokens({ accountId, accessToken, refreshToken });
}

export async function loadNativeTokens(): Promise<{
  accountId?: string;
  accessToken?: string;
  refreshToken?: string;
}> {
  if (!isAndroidNative()) return {};
  return NativeKeystore.getSessionTokens();
}

export async function clearNativeTokens(): Promise<void> {
  if (!isAndroidNative()) return;
  await NativeKeystore.clearSessionTokens();
}

export async function enrollTrustedAndroidDevice(
  accountId: string,
  vaultKeyB64: string
): Promise<{ deviceId: string; deviceLabel: string }> {
  return NativeKeystore.enrollRecoveryKey({ accountId, vaultKeyB64 });
}

export async function hasTrustedDeviceRecovery(accountId: string): Promise<boolean> {
  if (!isAndroidNative()) return false;
  const res = await NativeKeystore.hasRecoveryKey({ accountId });
  return res.enrolled;
}

export async function recoverVaultKeyFromTrustedDevice(accountId: string): Promise<string> {
  const res = await NativeKeystore.recoverVaultKey({ accountId });
  return res.vaultKeyB64;
}
