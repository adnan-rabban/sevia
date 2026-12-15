import { BrowserWindow } from 'electron';

export function createInsecureWindow() {
  return new BrowserWindow({
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: true,
    },
  });
}
