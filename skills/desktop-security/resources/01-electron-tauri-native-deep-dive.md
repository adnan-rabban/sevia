# Desktop Security Deep Dive (Electron, Tauri, Windows, macOS, Linux)

> Companion resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

## 0. Target Desktop OS Baselines

- **Windows:** Target **Windows 11** as the primary baseline. Windows 10 (22H2) reached standard End of Support on October 14, 2025 (security updates now require paid Commercial ESU or Consumer ESU enrollment through 2027); avoid relying on legacy Windows 10 behaviors and enforce Authenticode signing, per-user `%LOCALAPPDATA%\Programs` installs or protected `Program Files` ACLs, and safe DLL search flags.
- **macOS:** Target Apple-supported releases (**macOS 14 Sonoma / 15 Sequoia+**), where **Hardened Runtime**, Developer ID signing, and Apple Notarization are mandatory for distribution outside the App Store.
- **Linux:** Target Wayland + `xdg-desktop-portal` first (with `fallback-x11` only when needed) and verify desktop secret-service availability (`libsecret` / KWallet) rather than assuming a keyring daemon exists.

## 1. Electron Fuses, `safeStorage` Linux Caveat & ASAR Integrity (`DSK-01`, `DSK-03`, `DSK-13`)

Without Electron Fuses, any local process can hijack a signed Electron binary via `ELECTRON_RUN_AS_NODE=1` or `NODE_OPTIONS=--require=...` (inheriting the app's macOS TCC permissions like camera/microphone/files). Flip fuses during packaging (e.g., Electron Forge `@electron-forge/plugin-fuses` or `afterPack` hook in `electron-builder`):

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
    }),
  ],
};
```

Always validate `event.senderFrame.url` inside `ipcMain.handle(...)` so a compromised iframe or navigated page cannot invoke privileged IPC channels:

```js
function assertTrustedOrigin(event) {
  const url = new URL(event.senderFrame.url);
  if (url.protocol !== 'app:' || url.hostname !== 'bundle') {
    throw new Error('Blocked untrusted IPC origin');
  }
}
```

On Linux, `electron.safeStorage.isEncryptionAvailable()` still returns `true` when no keyring daemon is installed and Electron silently falls back to `basic_text` (a hardcoded fallback key). Always inspect the active backend before storing sensitive tokens:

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

## 2. Tauri v2 Capabilities & Sidecar Hardening (`DSK-01`, `DSK-02`, `DSK-16`)

In Tauri v2, keep `src-tauri/capabilities/default.json` scoped to explicit window labels and narrow permissions:
- Never grant `fs:allow-read-file` / `fs:allow-write-file` with `**` wildcards; scope to `$APPDATA/**` or use the OS file picker dialog.
- Never allow arbitrary shell commands; if spawning an `externalBin` sidecar, validate every argument against a strict allowlist in Rust before passing to `Command`.
- Enforce a tight `csp` in `tauri.conf.json` (`default-src 'self'; script-src 'self'; object-src 'none'`).

## 3. Linux Flatpak & Snap Sandbox Hygiene (`DSK-14`)

- **Flatpak (`finish-args`):**
  - Avoid `--filesystem=host`, `--filesystem=home`, `--socket=session-bus`, and `--talk-name=org.freedesktop.Flatpak` (which lets the app break out via `flatpak-spawn --host`).
  - Use `--socket=wayland` + `--socket=fallback-x11` (avoid raw `--socket=x11` alone when Wayland is available) and rely on `xdg-desktop-portal` for file open/save dialogs and `org.freedesktop.secrets`.
- **Snap (`snapcraft.yaml`):**
  - Use `confinement: strict` (avoid `classic` unless building an IDE/compiler that genuinely requires unrestricted host access).
  - Declare only minimal `plugs` (`network`, `desktop`, `password-manager-service`) and avoid auto-connecting `home` or `removable-media` unless required by user workflow.

## 4. macOS Hardened Runtime & Entitlements (`DSK-09`, `DSK-15`)

Audit `entitlements.mac.plist` before signing and notarizing:
- Enable `com.apple.security.app-sandbox` (`true`) where feasible.
- Remove `com.apple.security.get-task-allow` from release builds.
- Never ship `com.apple.security.cs.disable-library-validation` or `com.apple.security.cs.allow-dyld-environment-variables` in production; both let local attackers inject unsigned `.dylib` libraries into your signed process.

## 5. Windows Deep-Link Argument Smuggling & DLL Safety (`DSK-05`, `DSK-09`)

- **Custom Protocol (`myapp://`):** Windows passes the URI as a command-line argument to your executable. In Chromium/Electron, an attacker can smuggle flags like `--gpu-launcher=...` if the registry command omits `--` before `"%1"`. Register `"C:\Path\MyApp.exe" -- "%1"` and parse only the expected URI argument after `--`.
- **Safe `openExternal`:** Always parse with `new URL(raw)` and allow **only** `https:` (and `mailto:` if needed); reject `file:`, `smb:`, `ms-msdt:`, `javascript:`, and UNC paths (`\\attacker\share`).
- **Native DLL Loading:** Avoid loading DLLs from the current working directory (`SetDllDirectory("")` / `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`), and install into `%LOCALAPPDATA%\Programs\<App>` or `C:\Program Files\<App>` rather than world-writable `C:\ProgramData`.
