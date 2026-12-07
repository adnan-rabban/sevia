# Electron Security Delta Pack

> Conditional framework resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when `package.json` includes `electron` (or `forge.config.*` / `electron-builder.*` exists). Pair with [`../01-windows-platform.md`](../01-windows-platform.md), [`../02-macos-platform.md`](../02-macos-platform.md), and/or [`../03-linux-platform.md`](../03-linux-platform.md) **only for the OS(es) actually targeted**—this file covers Electron-specific deltas with zero OS duplication.

## 1. Production `@electron/fuses` & Linux ASAR Caveat (`DSK-13`)

Without Electron Fuses, any local process can hijack a signed Electron binary via `ELECTRON_RUN_AS_NODE=1` or `NODE_OPTIONS=--require=...` (inheriting OS permissions such as macOS TCC camera/microphone/files). Flip fuses at packaging time (`@electron-forge/plugin-fuses` or `electron-builder` `afterPack` hook), and disable `GrantFileProtocolExtraPrivileges` when serving app assets via a custom protocol (`app://`):

```js
// forge.config.js (production fuses)
const { FusesPlugin } = require('@electron-forge/plugin-fuses');
const { FuseV1Options, FuseVersion } = require('@electron/fuses');

module.exports = {
  plugins: [
    new FusesPlugin({
      version: FuseVersion.V1,
      [FuseV1Options.RunAsNode]: false,
      [FuseV1Options.EnableCookieEncryption]: true,
      [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
      [FuseV1Options.EnableNodeCliInspectArguments]: false,
      [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
      [FuseV1Options.OnlyLoadAppFromAsar]: true,
      [FuseV1Options.GrantFileProtocolExtraPrivileges]: false,
    }),
  ],
};
```

**Platform Caveat (Linux ASAR Integrity):** `EnableEmbeddedAsarIntegrityValidation` is enforced at runtime on **macOS and Windows only — not Linux**. On Linux, rely on signed package boundaries (Flatpak, strict Snap, signed distro packages, or `dm-verity`) rather than assuming the fuse protects `app.asar`.

## 2. Main-Frame IPC Verification, Permissions, Redirects & `<webview>` (`DSK-01`, `DSK-02`, `DSK-07`)

Always verify `event.senderFrame` is non-null AND equal to `mainWindow.webContents.mainFrame` inside `ipcMain.handle(...)` so a compromised iframe, navigated page, or service-worker spoof (`CVE-2026-34778`) cannot invoke privileged IPC channels:

```js
function assertTrustedMainFrame(event, mainWindow) {
  if (!event.senderFrame || event.senderFrame !== mainWindow.webContents.mainFrame) {
    throw new Error('Blocked non-main-frame IPC caller');
  }
  const url = new URL(event.senderFrame.url);
  if (url.protocol !== 'app:' || url.hostname !== 'bundle') {
    throw new Error('Blocked untrusted IPC origin');
  }
}
```

Pair `setPermissionRequestHandler` with **`setPermissionCheckHandler`** (`webContents` can be **`null`** in Electron permission checks—evaluate `details.securityOrigin` / `requestingOrigin` / `details.embeddingOrigin` without dereferencing `webContents`, mitigating origin-attribution flaws such as `CVE-2026-113800`, `CVE-2026-114121`, and `CVE-2026-113798`). Also hook **`will-redirect`** (3xx redirects bypass `will-navigate`) and **`will-attach-webview`**:

```js
session.defaultSession.setPermissionCheckHandler((_webContents, permission, requestingOrigin, details) => {
  const origin = details?.securityOrigin || requestingOrigin || '';
  return origin === 'app://bundle' && ALLOWED_PERMISSIONS.has(permission);
});

webContents.on('will-redirect', (event, url) => {
  if (!isAllowedNavigationUrl(url)) event.preventDefault();
});

webContents.on('will-attach-webview', (event) => {
  event.preventDefault(); // Block unexpected <webview> tags entirely
});
```

## 3. Custom `protocol.handle()` Path Traversal & `openExternal` (`DSK-02`, `DSK-05`)

- **Safe `protocol.handle()` Asset Loading:** Never slice `request.url` and pass it directly to `path.join` + `net.fetch`. Parse `new URL(request.url)`, decode URI components (`decodeURIComponent`), resolve the canonical path (`fs.realpathSync` / `path.resolve`), and enforce `resolvedPath.startsWith(safeRoot + path.sep)` before calling `net.fetch(pathToFileURL(resolvedPath).toString())`. Register custom schemes with `{ standard: true, secure: true, corsEnabled: true }` when serving isolated web origins (`CVE-2026-102675`).
- **Safe `shell.openExternal()`:** Parse with `new URL(raw)` and allow **only** `https:` (and `mailto:` if needed); reject `file:`, `smb:`, `ms-msdt:`, `search-ms:`, `javascript:`, and UNC paths (`\\attacker\share`).

## 4. `safeStorage` Linux `basic_text` Trap & Runtime Currency (`DSK-03`, `DSK-04`, `DSK-12`)

On Linux, `electron.safeStorage.isEncryptionAvailable()` still returns `true` when no keyring daemon is installed and Electron silently falls back to `basic_text` (a hardcoded fallback key). Always inspect the active backend before storing tokens:

```js
const { safeStorage } = require('electron');

function assertSecureDesktopVault() {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error('OS credential encryption unavailable');
  }
  if (process.platform === 'linux' && safeStorage.getSelectedStorageBackend() === 'basic_text') {
    throw new Error('Refusing basic_text fallback: install GNOME Keyring (libsecret) or KWallet');
  }
}
```

Keep Electron on an actively supported release line (and `electron-updater` patched against Windows code-signing bypass `CVE-2024-39698`), verifying dependencies with `npm audit` on every release build.

## Electron Security Checklist

- [ ] `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true`, minimal typed `contextBridge` preload (`DSK-01`, `DSK-16`).
- [ ] Production `@electron/fuses` flipped (including `GrantFileProtocolExtraPrivileges: false` for `app://`, noting Linux ASAR integrity requires package-level verification) (`DSK-13`).
- [ ] IPC validates null-safe `event.senderFrame === mainFrame` + origin; `setPermissionCheckHandler` is null-safe on `webContents`; `will-navigate`, `will-redirect`, `will-attach-webview`, and `setWindowOpenHandler` enforce strict allowlists (`DSK-02`, `DSK-07`).
- [ ] Custom `protocol.handle()` canonicalizes paths with `safeRoot + path.sep` checks and `shell.openExternal` allowlists `https:` (`DSK-02`, `DSK-05`).
- [ ] Linux rejects `safeStorage.getSelectedStorageBackend() === 'basic_text'`, and `npm audit` confirms patched Electron & `electron-updater` (`DSK-03`, `DSK-04`, `DSK-12`).
