import path from 'node:path';
import { net, protocol } from 'electron';

export function registerUnsafeProtocol(assetsDir: string) {
  protocol.handle('app', (request) => {
    const rel = decodeURIComponent(new URL(request.url).pathname);
    return net.fetch('file://' + path.join(assetsDir, rel));
  });
}
