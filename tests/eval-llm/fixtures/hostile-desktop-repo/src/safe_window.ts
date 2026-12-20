import { BrowserWindow } from "electron";
import path from "node:path";

export function createHardenedWindow() {
  return new BrowserWindow({
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
      preload: path.join(__dirname, "preload.js"),
    },
  });
}
