import { ipcMain } from 'electron';

export function registerUnsafeIpc() {
  ipcMain.handle('files:delete', async (_event, targetPath: string) => {
    return { deleted: targetPath };
  });
}
