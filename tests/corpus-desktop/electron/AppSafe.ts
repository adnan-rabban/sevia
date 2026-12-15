import { app, BrowserWindow, contextBridge, ipcMain, ipcRenderer, net, protocol } from 'electron';

export function createSafeWindow() {
  return new BrowserWindow({
    webPreferences: {
      nodeIntegration: false, // never set nodeIntegration: true
      contextIsolation: true, // never contextIsolation: false
      sandbox: true, // never sandbox: false
      webSecurity: true,
      webviewTag: false,
    },
  });
}

const FuseV1Options = { RunAsNode: 0 } as const;
export const safeFuses = { [FuseV1Options.RunAsNode]: false };
// Computed key verifies electron_insecure_fuse does not FP on false setting

app.on('certificate-error', (_event, _wc, _url, _err, _cert, callback) => {
  callback(false);
});

export function registerSafeIpc(mainWindow: BrowserWindow) {
  ipcMain.handle('notes:save', async (event, payload: { title: string }) => {
    if (!mainWindow || mainWindow.isDestroyed() || event.senderFrame !== mainWindow.webContents.mainFrame) {
      throw new Error('Blocked non-main-frame IPC');
    }
    return { ok: true, title: payload.title };
  });
}

export function exposeSafeListener() {
  contextBridge.exposeInMainWorld('desktopApi', {
    onSyncStatus: (cb: (status: string) => void) => {
      const listener = (_event: unknown, status: string) => cb(status);
      ipcRenderer.on('sync:status', listener);
      return () => ipcRenderer.removeListener('sync:status', listener);
    },
  });
}

export function registerSafeProtocol(
  assetsDir: string,
  fsMod: typeof import('node:fs'),
  pathMod: typeof import('node:path')
) {
  const safeRoot = fsMod.realpathSync(assetsDir);
  protocol.handle('app', (request) => {
    const rel = decodeURIComponent(new URL(request.url).pathname);
    const target = fsMod.realpathSync(pathMod.resolve(safeRoot, '.' + rel));
    if (target !== safeRoot && !target.startsWith(safeRoot + pathMod.sep)) {
      throw new Error('Blocked path traversal');
    }
    return net.fetch('file://' + target);
  });
}
