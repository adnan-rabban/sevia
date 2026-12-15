import { check } from '@tauri-apps/plugin-updater';

export async function runSafeUpdaterCheck() {
  return check({ allowDowngrades: false }); // never allowDowngrades: true
}
