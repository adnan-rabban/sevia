import { contextBridge, ipcRenderer } from 'electron';

export function exposeUnsafeListener() {
  contextBridge.exposeInMainWorld('desktopApi', {
    onSyncStatus: (cb: (...args: unknown[]) => void) => {
      ipcRenderer.on('sync:status', cb);
    },
  });
}
