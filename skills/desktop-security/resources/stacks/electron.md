# Electron Security Delta Pack

> Conditional framework resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when `package.json` includes `electron` (or `forge.config.*` / `electron-builder.*` exists). Pair with [`../01-windows-platform.md`](../01-windows-platform.md), [`../02-macos-platform.md`](../02-macos-platform.md), and/or [`../03-linux-platform.md`](../03-linux-platform.md) **only for the OS(es) actually targeted**—this file covers Electron-specific deltas with zero OS duplication.

## Patterns

### Renderer Sandbox Weakening & `contextBridge` `event.sender` Leaks (`DSK-01`, `DSK-16`)

- **Tell:** Configuring `BrowserWindow` / `WebContentsView` with `nodeIntegration: true`, `nodeIntegrationInWorker: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, or `webviewTag: true`; exposing raw `ipcRenderer` or arbitrary channel names (`ipcRenderer.invoke(channel, ...)`) through `contextBridge`; or forwarding `(event, ...args)` directly to renderer callbacks in `ipcRenderer.on(...)`.
- **Why:** Any renderer XSS with Node integration or disabled context isolation escalates directly to local RCE. Forwarding the raw `IpcRendererEvent` object leaks `event.sender` (full `ipcRenderer`) back into the untrusted renderer context, completely defeating `contextBridge` scoping (`DSK-01`, `DSK-16`).
- **Fix:** Keep `nodeIntegration: false`, `nodeIntegrationInWorker: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true`, and `webviewTag: false`; expose only minimal, fixed-channel methods via `contextBridge.exposeInMainWorld()` and always strip `_event` before calling renderer callbacks (`DSK-01`, `DSK-16`):
  ```js
  // preload.js — fixed channel allowlist and stripped _event
  const { contextBridge, ipcRenderer } = require('electron');

  contextBridge.exposeInMainWorld('desktopApi', {
    saveNote: (payload) => ipcRenderer.invoke('notes:save', payload),
    onSyncStatus: (cb) => {
      const listener = (_event, status) => cb(status); // Never pass _event!
      ipcRenderer.on('sync:status', listener);
      return () => ipcRenderer.removeListener('sync:status', listener);
    },
  });
  ```

### Production `@electron/fuses`, Linux ASAR Caveat & `asarUnpack` Gap (`DSK-13`, `DSK-16`)

- **Tell:** Shipping packaged Electron apps with default fuses (leaving `ELECTRON_RUN_AS_NODE=1` and `NODE_OPTIONS` active), omitting `OnlyLoadAppFromAsar`, assuming ASAR integrity protects Linux builds, or unpacking sensitive scripts/helpers into `app.asar.unpacked` via broad `asarUnpack` rules.
- **Why:** Without fuses, any local process can hijack a signed Electron binary via `ELECTRON_RUN_AS_NODE=1` or `NODE_OPTIONS=--require=...` and inherit its OS permissions (e.g., macOS TCC camera/microphone/files). Embedded ASAR integrity (`EnableEmbeddedAsarIntegrityValidation`) is enforced on **macOS and Windows only (not Linux)**, and loose files inside `app.asar.unpacked` (native `.node` addons/helpers) live outside `app.asar` and are **not covered** by ASAR header hashes (`DSK-13`, `DSK-16`).
- **Fix:** Flip all production fuses at packaging time (`@electron-forge/plugin-fuses` or `electron-builder` `afterPack`), disable `GrantFileProtocolExtraPrivileges` when serving via `app://`, keep `asarUnpack` minimal (relying on full-bundle OS signing/notarization for `.node` addons), and use signed Flatpak/strict Snap/distro packages for integrity on Linux (`DSK-13`, `DSK-16`):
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

### Main-Frame IPC Verification, Null-Safe Permission Checks & Navigation Guards (`DSK-02`, `DSK-07`)

- **Tell:** Trusting `ipcMain.handle` calls without verifying `event.senderFrame`, relying on return values from `webContents.executeJavaScript()` / `webFrameMain.executeJavaScript()` for security-sensitive decisions, dereferencing `webContents` blindly in `setPermissionCheckHandler`, approving `openExternal` permission requests based only on `requestingUrl`, hooking only `will-navigate` (missing 3xx `will-redirect`), or failing to block `<webview>` attachment and popups.
- **Why:** Compromised iframes or navigated pages can invoke privileged `ipcMain` channels unless `senderFrame === mainFrame` is enforced. Separately, in unpatched Electron releases, a compromised Service Worker in the same session can spoof internal IPC replies to `webContents.executeJavaScript()` / `webFrameMain.executeJavaScript()` (`CVE-2026-34778`), resolving the main-process promise with attacker-controlled data. In `setPermissionCheckHandler`, `webContents` can be **`null`**; origin-attribution bugs (`GHSA-997q-gvvc-jwmx` / `CVE-2026-114121`, `CVE-2026-113800`, `CVE-2026-113798`) and sandboxed iframes can spoof `openExternal` requests. 3xx redirects bypass `will-navigate` (`DSK-02`, `DSK-07`).
- **Fix:** Validate non-null `event.senderFrame === mainWindow.webContents.mainFrame` and exact origin on every IPC handler; avoid making security-sensitive main-process decisions from `executeJavaScript()` return values and keep Electron patched (`CVE-2026-34778`); pair `setPermissionRequestHandler` with a null-safe `setPermissionCheckHandler` checking `details.securityOrigin` / `requestingOrigin` (never blindly allowing `openExternal`); and enforce strict allowlists in `will-navigate`, `will-redirect`, `will-attach-webview`, and `setWindowOpenHandler` (`DSK-02`, `DSK-07`):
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

  session.defaultSession.setPermissionCheckHandler((_wc, permission, requestingOrigin, details) => {
    const origin = details?.securityOrigin || requestingOrigin || '';
    return origin === 'app://bundle' && ALLOWED_PERMISSIONS.has(permission);
  });

  webContents.on('will-redirect', (event, url) => {
    if (!isAllowedNavigationUrl(url)) event.preventDefault();
  });
  webContents.on('will-attach-webview', (event) => event.preventDefault());
  ```

### Session `partition` Isolation & Production `certificate-error` Bypasses (`DSK-01`, `DSK-07`, `DSK-10`)

- **Tell:** Loading untrusted third-party or preview web content inside `defaultSession` (sharing auth cookies and `localStorage` with the app UI), omitting explicit `session` on `ProtocolResponse` redirects, or leaving `app.on('certificate-error', (e, ..., cb) => { e.preventDefault(); cb(true); })` active in packaged builds.
- **Why:** Shared sessions let untrusted pages read or reuse privileged cookies/caches (including `GHSA-r4w5-6pfg-jxp5` where `ProtocolResponse` without an explicit `session` fell back to `defaultSession` cache across partitions). Unconditional `certificate-error` overrides silently disable TLS verification against MitM attackers (`DSK-07`, `DSK-10`).
- **Fix:** Isolate untrusted content in a dedicated non-persistent `partition` (e.g., `partition: 'untrusted-preview'`), pass explicit `session` on custom protocol responses, and never bypass `certificate-error` when `app.isPackaged` is `true` (`DSK-07`, `DSK-10`).

### Custom `protocol.handle()` Traversal, CORS & `openExternal` Safety (`DSK-02`, `DSK-05`)

- **Tell:** Slicing `request.url` straight into `path.join` + `net.fetch`, registering custom fetchable protocols (`supportFetchAPI: true`) without `corsEnabled: true`, or passing unvalidated URLs to `shell.openExternal()`.
- **Why:** Uncanonicalized `protocol.handle()` URLs allow `../` arbitrary local file reads. Omitting `corsEnabled: true` on fetch-capable custom protocols enabled cross-origin reads (`GHSA-j84w-jfhq-vhvj` / `CVE-2026-102675`). Unvalidated `shell.openExternal()` launches `file:`, `smb:`, `ms-msdt:`, or UNC paths (`DSK-02`, `DSK-05`).
- **Fix:** Register app schemes with `{ standard: true, secure: true, corsEnabled: true }`, canonicalize `protocol.handle()` paths via `decodeURIComponent` + `fs.realpathSync` and enforce `resolvedPath.startsWith(safeRoot + path.sep)` before `net.fetch(pathToFileURL(resolvedPath).toString())`, and parse `shell.openExternal()` targets with `new URL(raw)` allowing only `https:` (and `mailto:` if required) (`DSK-02`, `DSK-05`).

### Deep-Link `second-instance` / `open-url` & `setAsDefaultProtocolClient` Hardening (`DSK-05`)

- **Tell:** Passing untrusted/dynamic scheme names to `app.setAsDefaultProtocolClient()`, omitting `'--'` in Windows dev protocol registration, or forwarding raw `argv` strings from `app.on('second-instance', ...)` / `open-url` directly into navigation or shells.
- **Why:** Passing untrusted protocol names to `setAsDefaultProtocolClient()` on Windows allowed Registry key path injection under `HKCU\Software\Classes\` (Apr 2026 advisory); raw `argv` handling risks `--flag` argument injection (`DSK-05`).
- **Fix:** Always pass a hardcoded constant scheme to `app.setAsDefaultProtocolClient('my-app', ...)` (including `'--'` when `process.defaultApp` is true), enforce `app.requestSingleInstanceLock()`, extract only the expected scheme URL from `second-instance` `argv` / macOS `open-url`, and validate parsed `new URL(...)` routes and parameters against an explicit allowlist (`DSK-05`).

### `safeStorage` Linux `basic_text` Trap & Runtime / Updater Currency (`DSK-03`, `DSK-04`, `DSK-12`)

- **Tell:** Relying on `safeStorage.isEncryptionAvailable()` alone on Linux without checking `getSelectedStorageBackend()`, or running unpatched Electron or `electron-updater` releases (e.g., Windows code-signing bypass `CVE-2024-39698`).
- **Why:** On Linux without GNOME Keyring/KWallet, `safeStorage.isEncryptionAvailable()` still returns `true` while silently falling back to `basic_text` (a hardcoded key). Outdated Electron/Chromium builds expose renderer sandbox escapes and ASAR bypasses (`GHSA-296p-m29w-w257`, `GHSA-xw5q-g62x-2qjc`), while old `electron-updater` versions bypassed Windows signature verification (`DSK-03`, `DSK-04`, `DSK-12`).
- **Fix:** Reject `basic_text` explicitly on Linux before storing secrets, keep Electron on an actively supported release line, and verify `electron` and `electron-updater` via `npm audit` on every release (`DSK-03`, `DSK-04`, `DSK-12`):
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

## Electron Security Checklist

- [ ] `nodeIntegration: false`, `nodeIntegrationInWorker: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true`, `webviewTag: false`, and `contextBridge` strips `_event` on fixed channels (`DSK-01`, `DSK-16`).
- [ ] Production `@electron/fuses` flipped (including `GrantFileProtocolExtraPrivileges: false` for `app://`), `asarUnpack` minimized and OS-signed, and Linux integrity backed by signed packages (`DSK-13`, `DSK-16`).
- [ ] IPC checks null-safe `event.senderFrame === mainFrame` + origin; `setPermissionCheckHandler` is null-safe on `webContents`; `will-navigate`, `will-redirect`, `will-attach-webview`, and `setWindowOpenHandler` enforce strict allowlists (`DSK-02`, `DSK-07`).
- [ ] Untrusted content runs in an isolated non-persistent `partition`, custom protocols pass explicit `session`, and `certificate-error` is never bypassed when `app.isPackaged` is `true` (`DSK-07`, `DSK-10`).
- [ ] Custom `protocol.handle()` uses `{ standard: true, secure: true, corsEnabled: true }` with `realpathSync` containment, and `shell.openExternal` allows `https:` only (`DSK-02`, `DSK-05`).
- [ ] `setAsDefaultProtocolClient` uses a hardcoded scheme name (with `'--'` on Windows dev) and `second-instance`/`open-url` strictly parse and allowlist deep-link URLs (`DSK-05`).
- [ ] Linux rejects `safeStorage.getSelectedStorageBackend() === 'basic_text'`, and `npm audit` verifies current Electron & patched `electron-updater` (`DSK-03`, `DSK-04`, `DSK-12`).
