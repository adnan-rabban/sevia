# Electron Security Delta Pack

> Conditional framework resource for [`sevia-desktop-security/SKILL.md`](../../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when `package.json` includes `electron` (or `forge.config.*` / `electron-builder.*` exists). Pair with [`../01-windows-platform.md`](../01-windows-platform.md), [`../02-macos-platform.md`](../02-macos-platform.md), and/or [`../03-linux-platform.md`](../03-linux-platform.md) **only for the OS(es) actually targeted**—this file covers Electron-specific deltas with zero OS duplication.

## Patterns

### Renderer Sandbox Weakening, CLI Switches & `contextBridge` Leaks (`DSK-01`, `DSK-12`, `DSK-16`)

- **Tell:** Configuring `BrowserWindow` / `WebContentsView` with `nodeIntegration: true`, `nodeIntegrationInWorker: true`, `nodeIntegrationInSubFrames: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `webviewTag: true`, or undocumented `commandLineSwitches` webPreferences (`CVE-2026-34769`); calling `app.commandLine.appendSwitch` or `app.commandLine.appendArgument` with `'ignore-certificate-errors'`, `'no-sandbox'`, `'disable-web-security'`, or `'remote-debugging-port'`; allowing Chromium `--remote-debugging-port` / `--remote-debugging-pipe` + `--headless` launch flags in packaged builds; forwarding untrusted renderer code/paths or raw unvalidated `MessagePort` payloads into unsandboxed `utilityProcess.fork()` workers; exposing raw `ipcRenderer` or arbitrary channel names (`ipcRenderer.invoke(channel, ...)`) through `contextBridge`; or forwarding `(event, ...args)` directly to renderer callbacks in `ipcRenderer.on(...)`.
- **Why:** Any renderer XSS with Node integration (including subframes/workers) or disabled context isolation escalates directly to local RCE; `<webview>` tags enabled worker Node.js integration despite embedder restrictions (`CVE-2026-102676`), and unpatched Electron builds suffered sandboxed preload code-cache poisoning (`CVE-2026-102677`, allowing a compromised renderer to execute code in the privileged preload context) as well as `contextBridge` isolation bypasses via `Function.prototype.bind`, prototype setters, and `VideoFrame` transfer (`CVE-2026-70601`, `CVE-2026-70610`, `CVE-2026-34780`). Electron's `utilityProcess` executes with full unsandboxed Node.js privileges—bridging an unvalidated renderer `MessagePort` directly to it bypasses main-process authorization. Launching a packaged Electron binary with `--remote-debugging-port` (especially paired with `--headless`) lets local malware attach over CDP to steal decrypted cookies, localStorage, and execute arbitrary JS in renderer sessions. Forwarding raw `IpcRendererEvent` leaks `event.sender` (full `ipcRenderer`) back into the untrusted renderer (`DSK-01`, `DSK-12`, `DSK-16`).
- **Fix:** Keep `nodeIntegration: false`, `nodeIntegrationInWorker: false`, `nodeIntegrationInSubFrames: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true`, `webviewTag: false`, and `devTools: false` in production; never pass dangerous `appendSwitch`/`appendArgument` flags or `commandLineSwitches`, and reject/strip `--remote-debugging-port`/`--remote-debugging-pipe`/`--inspect` arguments in packaged builds; treat `utilityProcess` workers as privileged Node.js boundaries (launch only bundled read-only entrypoints and schema-validate every `MessagePort`/IPC payload); expose only minimal, fixed-channel methods via `contextBridge.exposeInMainWorld()` transferring plain cloned data (never leaking `_event`); and keep Electron patched (`CVE-2026-102677`) (`DSK-01`, `DSK-12`, `DSK-16`):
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
- **Why:** Without fuses, any local process can hijack a signed Electron binary via `ELECTRON_RUN_AS_NODE=1` or `NODE_OPTIONS=--require=...` and inherit its OS permissions (e.g., macOS TCC camera/microphone/files). Embedded ASAR integrity (`EnableEmbeddedAsarIntegrityValidation`) is enforced on **macOS and Windows only (not Linux)**, loose files inside `app.asar.unpacked` (native `.node` addons/helpers) live outside `app.asar` and are **not covered** by ASAR header hashes, and `EnableCookieEncryption` encrypts Chromium's HTTP cookie database only—**not** `localStorage`, `IndexedDB`, or app JSON files (`DSK-13`, `DSK-16`).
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

### Main-Frame IPC Verification, Null-Safe Permission Checks & Navigation / Popup Guards (`DSK-02`, `DSK-07`)

- **Tell:** Trusting `ipcMain.handle` calls without verifying `event.senderFrame`, relying on return values from `webContents.executeJavaScript()` / `webFrameMain.executeJavaScript()` for security-sensitive decisions, dereferencing `webContents` blindly in `setPermissionCheckHandler`, approving `openExternal` or media permissions based only on `requestingUrl`, hooking only `will-navigate` (missing 3xx `will-redirect` or HTTP→`file:` redirects), failing to block `<webview>` attachment, or allowing `window.open` / link popups without locking `overrideBrowserWindowOptions`.
- **Why:** Compromised iframes or navigated pages can invoke privileged `ipcMain` channels unless `senderFrame === mainFrame` is enforced. In unpatched Electron builds, a Service Worker in the same session could spoof `executeJavaScript()` IPC replies (`CVE-2026-34778`). In `setPermissionCheckHandler`, `webContents` can be **`null`**, and iframe origin-attribution bugs (`CVE-2026-70599`, `CVE-2026-34777`, `CVE-2026-114121`, `CVE-2026-113800`, `CVE-2026-113798`) misattributed iframe permission checks to the main frame. Popups opened from links or sandboxed iframes dropped inherited `session`, `webPreferences`, `SameSite`, and HTML sandbox flags (`GHSA-9vrx-2w5f-5mw4`, `CVE-2026-113796`, `CVE-2026-102673`, `CVE-2026-102674`, `CVE-2026-70608`), while HTTP redirects could follow into local file loaders (`CVE-2026-70605`) (`DSK-02`, `DSK-07`).
- **Fix:** Validate `!mainWindow.isDestroyed()` and non-null `event.senderFrame === mainWindow.webContents.mainFrame` + exact origin on every IPC handler; avoid security decisions from `executeJavaScript()` return values; pair `setPermissionRequestHandler` with a null-safe `setPermissionCheckHandler` checking `details.securityOrigin` / `requestingOrigin`; disable DevTools in production (`CVE-2026-70611`); and enforce strict allowlists in `will-navigate`, `will-redirect`, `will-attach-webview`, and `setWindowOpenHandler` (`{ action: 'deny' }` or explicitly locked `overrideBrowserWindowOptions`) (`DSK-02`, `DSK-07`):
  ```js
  // Custom non-special schemes (e.g., app://) yield url.origin === 'null' in Node.js URL; validate parsed components directly
  function isTrustedAppUrl(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl) return false;
    try {
      const url = new URL(rawUrl);
      return url.protocol === 'app:' && url.hostname === 'bundle' && !url.port && !url.username && !url.password;
    } catch {
      return false;
    }
  }

  function assertTrustedMainFrame(event, mainWindow) {
    if (!mainWindow || mainWindow.isDestroyed() || !event.senderFrame || event.senderFrame !== mainWindow.webContents.mainFrame) {
      throw new Error('Blocked non-main-frame IPC caller');
    }
    if (!isTrustedAppUrl(event.senderFrame.url)) {
      throw new Error('Blocked untrusted IPC origin');
    }
  }

  session.defaultSession.setPermissionCheckHandler((_wc, permission, requestingOrigin, details) => {
    // Do NOT fall back to requestingOrigin when details.securityOrigin is explicitly '' (opaque/sandboxed iframe)
    const rawOrigin = details && Object.prototype.hasOwnProperty.call(details, 'securityOrigin')
      ? details.securityOrigin
      : requestingOrigin;
    return isTrustedAppUrl(rawOrigin) && ALLOWED_PERMISSIONS.has(permission);
  });

  webContents.on('will-redirect', (event, url) => {
    if (!isAllowedNavigationUrl(url)) event.preventDefault();
  });
  webContents.on('will-attach-webview', (event) => event.preventDefault());
  ```

### Session `partition`, `onHeadersReceived` CSP Stripping & Production `certificate-error` (`DSK-01`, `DSK-07`, `DSK-10`)

- **Tell:** Loading untrusted third-party or preview web content inside `defaultSession` (sharing auth cookies and `localStorage` with the app UI), stripping `Content-Security-Policy` or `X-Frame-Options` headers inside `session.webRequest.onHeadersReceived`, omitting explicit `session` on `ProtocolResponse` redirects, leaving `app.on('certificate-error', (e, ..., cb) => { e.preventDefault(); cb(true); })` active in packaged builds, or returning `0` unconditionally in `session.setCertificateVerifyProc()`.
- **Why:** Shared sessions let untrusted pages read or reuse privileged cookies/caches (including `CVE-2026-70606` / `GHSA-r4w5-6pfg-jxp5` where `ProtocolResponse.url` fell back to `defaultSession` cache across partitions). Deleting `Content-Security-Policy` or `X-Frame-Options` via `onHeadersReceived` weakens embedded pages against XSS and clickjacking. Unconditional `certificate-error` or `setCertificateVerifyProc` overrides silently disable TLS verification against MitM attackers, while unpatched Electron builds skipped `setCertificateVerifyProc` on some concurrent connections (`GHSA-9qg3-w338-qgj3`) and failed to distrust compromised eMudhra intermediate CAs across Chromium networking and Node.js `tls`/`https`/`fetch` (`CVE-2026-115570`) (`DSK-07`, `DSK-10`, `DSK-12`).
- **Fix:** Isolate untrusted content in a dedicated non-persistent `partition` (e.g., `partition: 'untrusted-preview'`), never strip `Content-Security-Policy`/`X-Frame-Options` globally in `onHeadersReceived`, pass explicit `session` on custom protocol responses, never bypass `certificate-error` when `app.isPackaged` is `true`, and keep Electron patched for current CA distrust lists and `setCertificateVerifyProc` (`CVE-2026-115570`, `GHSA-9qg3-w338-qgj3`) (`DSK-07`, `DSK-10`, `DSK-12`).

### Custom `protocol.handle()`, `will-download` Traversal & `openExternal` / `openPath` Safety (`DSK-02`, `DSK-05`)

- **Tell:** Slicing `request.url` straight into `path.join` + `net.fetch`, registering custom fetchable protocols (`supportFetchAPI: true`, `protocol.handle`, or `protocol.registerSource`) without `corsEnabled: true`, passing `item.getFilename()` from `session.on('will-download')` directly into `path.join(dir, item.getFilename())` + `item.setSavePath()`, passing unvalidated URLs to `shell.openExternal()`, or passing strings with unchecked NUL bytes/traversal to `shell.openPath()`.
- **Why:** Uncanonicalized `protocol.handle()` URLs allow `../` arbitrary local file reads, and unpatched `protocol.registerSource()` followed ASAR links outside the served root directory (keep Electron patched per `baselines.json`). Omitting `corsEnabled: true` on fetch-capable or source-registered custom protocols enabled cross-origin reads (`GHSA-5q23-9fhh-mfv4`, `CVE-2026-102675`, `CVE-2026-70604`). Untrusted `Content-Disposition` filenames in `will-download` can contain traversal segments or Windows reserved names (`../`, `..\\`), overwriting startup files via `item.setSavePath()`. Unvalidated `shell.openExternal()` launches `file:`, `smb:`, `ms-msdt:`, or UNC paths, and embedded NUL bytes bypassed `shell.openPath()` path checks (`CVE-2026-70603`) (`DSK-02`, `DSK-05`).
- **Fix:** Register app schemes with `{ standard: true, secure: true, corsEnabled: true }`, canonicalize both `safeRoot` and target paths via `decodeURIComponent` + `fs.realpathSync` and enforce `resolvedPath === realSafeRoot || resolvedPath.startsWith(realSafeRoot + path.sep)` before `net.fetch(pathToFileURL(resolvedPath).toString())`, sanitize `will-download` targets with `path.basename` + reserved-name rejection + `realpathSync` containment before `item.setSavePath()`, reject NUL bytes (`\0`) and verify containment before `shell.openPath()`, and parse `shell.openExternal()` targets with `new URL(raw)` allowing only `https:` (and `mailto:` if required) (`DSK-02`, `DSK-05`).

### Deep-Link `second-instance`, `setAsDefaultProtocolClient`, `moveToApplicationsFolder` & `setLoginItemSettings` (`DSK-05`, `DSK-08`)

- **Tell:** Passing untrusted/dynamic scheme names to `app.setAsDefaultProtocolClient()`, omitting `'--'` in Windows dev protocol registration, calling `app.moveToApplicationsFolder()` or `app.setLoginItemSettings()` on unpatched Electron builds with untrusted paths/names, or forwarding raw `argv` strings from `app.on('second-instance', ...)` / `open-url` directly into navigation or shells.
- **Why:** Untrusted protocol names in `setAsDefaultProtocolClient()` on Windows allowed Registry key path injection under `HKCU\Software\Classes\` (`CVE-2026-34773`), `app.moveToApplicationsFolder()` suffered macOS AppleScript injection (`CVE-2026-34779`), and `app.setLoginItemSettings()` wrote unquoted Windows executable paths (`CVE-2026-34768`); raw `argv` handling risks `--flag` argument injection (`DSK-05`, `DSK-08`).
- **Fix:** Always pass a hardcoded constant scheme to `app.setAsDefaultProtocolClient('my-app', ...)` (including `'--'` when `process.defaultApp` is true), enforce `app.requestSingleInstanceLock()`, extract only the expected scheme URL from `second-instance` `argv` / macOS `open-url`, validate parsed `new URL(...)` routes against an allowlist, and keep Electron patched (`DSK-05`, `DSK-08`).

### `safeStorage` Linux `basic_text` Trap, Signed Update Manifests & Runtime Currency (`DSK-03`, `DSK-04`, `DSK-09`, `DSK-12`)

- **Tell:** Relying on `safeStorage.isEncryptionAvailable()` alone on Linux without checking `getSelectedStorageBackend()`, omitting Ed25519 manifest signing (`updateManifestPublicKey`) in `electron-updater`, or shipping unpatched Electron / `electron-builder` / `builder-util-runtime` / `app-builder-lib` releases (`CVE-2024-39698`, `CVE-2026-54673`, `CVE-2026-54672`).
- **Why:** On Linux without GNOME Keyring/KWallet, `safeStorage.isEncryptionAvailable()` still returns `true` while silently falling back to `basic_text` (a hardcoded key). Unpatched `builder-util-runtime` leaked `PRIVATE-TOKEN` and mixed-case `Authorization` headers across cross-origin update redirects (`CVE-2026-54673`), unpatched `app-builder-lib` injected empty `LD_LIBRARY_PATH` segments in Linux AppImages (`CVE-2026-54672`), and outdated Electron builds expose macOS ASAR integrity bypasses (`GHSA-296p-m29w-w257`), Squirrel.Mac update races (`CVE-2026-102672`), and renderer sandbox escapes (`DSK-03`, `DSK-04`, `DSK-09`, `DSK-12`).
- **Fix:** Reject both `basic_text` and `unknown` explicitly on Linux (after `app.whenReady()`) before storing secrets, configure `updateManifestPublicKey` (Ed25519) + Windows publisher verification in `electron-updater`, keep Electron and `electron-builder` toolchains current per `baselines.json`, and verify lockfiles via `npm audit` on every release (`DSK-03`, `DSK-04`, `DSK-09`, `DSK-12`):
  ```js
  const { safeStorage } = require('electron');

  // Call only after app.whenReady() so Linux backend detection has completed
  function assertSecureDesktopVault() {
    if (!safeStorage.isEncryptionAvailable()) {
      throw new Error('OS credential encryption unavailable');
    }
    if (process.platform === 'linux') {
      const backend = safeStorage.getSelectedStorageBackend();
      if (backend === 'basic_text' || backend === 'unknown') {
        throw new Error(`Refusing insecure safeStorage backend (${backend}): require GNOME Keyring (libsecret) or KWallet`);
      }
    }
  }
  ```

## Electron Security Checklist

- [ ] `nodeIntegration: false`, `nodeIntegrationInWorker: false`, `nodeIntegrationInSubFrames: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true`, `webviewTag: false`, `devTools: false`, no dangerous `appendSwitch`/`appendArgument`/`commandLineSwitches` (`CVE-2026-34769`) or `--remote-debugging-port`, `utilityProcess` inputs/ports are validated, `contextBridge` strips `_event` on fixed channels, and Electron is patched past `CVE-2026-102677` / `CVE-2026-115570` (`DSK-01`, `DSK-12`, `DSK-16`).
- [ ] Production `@electron/fuses` flipped (including `GrantFileProtocolExtraPrivileges: false` for `app://`), `asarUnpack` minimized and OS-signed, and Linux integrity backed by signed packages (`DSK-13`, `DSK-16`).
- [ ] IPC checks `!mainWindow.isDestroyed()` + null-safe `event.senderFrame === mainFrame` + origin; `setPermissionCheckHandler` is null-safe (`details.securityOrigin`); production DevTools disabled; `will-navigate`, `will-redirect`, `will-attach-webview`, and `setWindowOpenHandler` enforce strict allowlists/locked `overrideBrowserWindowOptions` (`DSK-02`, `DSK-07`).
- [ ] Untrusted content runs in an isolated non-persistent `partition`, `onHeadersReceived` never strips CSP/XFO globally, custom protocols pass explicit `session`, and `certificate-error` / `setCertificateVerifyProc` (`GHSA-9qg3-w338-qgj3`) are never bypassed in packaged builds (`DSK-07`, `DSK-10`).
- [ ] Custom `protocol.handle()` / `protocol.registerSource` uses `{ standard: true, secure: true, corsEnabled: true }` (`GHSA-5q23-9fhh-mfv4`) with `realpathSync` containment on both root & target; `will-download` sanitizes `item.getFilename()` before `setSavePath()`; `shell.openPath` rejects NUL bytes (`CVE-2026-70603`); `shell.openExternal` allows `https:` only (`DSK-02`, `DSK-05`).
- [ ] `setAsDefaultProtocolClient` uses a hardcoded scheme name (`CVE-2026-34773`, `'--'` on Windows dev) and `second-instance`/`open-url` strictly parse and allowlist deep-link URLs (`DSK-05`).
- [ ] Linux rejects `safeStorage.getSelectedStorageBackend() === 'basic_text'`, `electron-updater` pins `updateManifestPublicKey`, and `npm audit` verifies patched Electron, `builder-util-runtime` (`CVE-2026-54673`), and `app-builder-lib` (`CVE-2026-54672`) (`DSK-03`, `DSK-04`, `DSK-09`, `DSK-12`).
