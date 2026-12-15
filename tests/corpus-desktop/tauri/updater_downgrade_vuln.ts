import { check } from '@tauri-apps/plugin-updater';

export async function runUnsafeUpdaterCheck() {
  return check({ allowDowngrades: true });
}
