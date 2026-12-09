---
name: desktop-security
description: Cross-platform desktop application security filter and structured auditor (DSK-01 to DSK-16) for Electron, Tauri, pure-Rust native GUIs, and OS-level hardening on Windows, macOS, and Linux. Use whenever writing, reviewing, or auditing desktop IPC, WebViews, Electron Fuses/ASAR, Tauri capabilities, Rust native desktop apps (iced, egui, slint, gpui, gtk4, wry), Flatpak/Snap/macOS sandboxing, OS credential storage, auto-updaters, code signing, custom URL protocols, local loopback servers, or native installers.
---
# desktop-security

> Part of **sevia** (`v1.0.2`). Desktop Application Security Module (`DSK-01` to `DSK-16`) for **Electron, Tauri, pure-Rust native GUIs, and OS-level desktop hardening (Windows, macOS, Linux)**.

Desktop applications run with the full OS user's filesystem, network, and credential privileges. A single XSS, unvalidated IPC handler, disabled Electron fuse, custom protocol injection, or unsigned auto-update turns into immediate local Remote Code Execution (RCE).

## Output Language & Mode Resolution

- **Language:** Write findings, explanations, and checklists in the **same language as the user's prompt**. Keep rule IDs (`DSK-01`–`DSK-16`), status tokens (`EXPLOITABLE`, `UNVERIFIED`, `HARDENING`, `PASS`, `FAIL`), and code symbols in English.
- **Modes:** Default to `during` (preventive coding filter) on build/edit requests and `after` (read-only evidence audit with `EXPLOITABLE` 4-Link Exploit Trace / `UNVERIFIED` / `HARDENING` statuses) on review/audit requests. Announce `sevia/desktop-security active: <mode>.` once.

## Module Routing (Composable 2-Layer)

Inspect project manifests (`package.json`, `forge.config.*`, `electron-builder.*`, `src-tauri/tauri.conf.json`, `src-tauri/capabilities/*.json`, `Cargo.toml`, `.wixproj`, `Info.plist`, `*.entitlements`, `flatpak/*.json`/`*.yml`, `snapcraft.yaml`, `.desktop`) and load **only** the OS(es) and framework in scope—never load macOS/Linux resources for a Windows-only app or vice versa:

| File / Module | Load When |
| :--- | :--- |
| **Platform OS Modules** | *(Load **ONLY** the OS(es) present in the repo or requested by the user)* |
| `resources/01-windows-platform.md` | Target includes Windows (`.wixproj`, `.nsi`, `*.manifest`, Win32/WPF/WinUI/.NET, Windows packaging/signing, or Windows-scoped prompt) |
| `resources/02-macos-platform.md` | Target includes macOS (`Info.plist`, `*.entitlements`, `*.xcodeproj`, SwiftUI/AppKit, notarization/Sparkle, or macOS-scoped prompt) |
| `resources/03-linux-platform.md` | Target includes Linux (`flatpak/*`, `snapcraft.yaml`, `.desktop`, AppImage/deb/rpm, GTK/Qt/Wayland, or Linux-scoped prompt) |
| **Conditional Cross-Platform Framework Packs** | *(Load **ONLY** when the framework manifest is detected)* |
| `resources/stacks/electron.md` | Electron (`package.json` with `electron`, `@electron/fuses`, `forge.config.*`, `electron-builder.*`) |
| `resources/stacks/tauri.md` | Tauri v2 (`src-tauri/`, `tauri.conf.json`, `@tauri-apps/*`) |
| `resources/stacks/rust-native.md` | Pure-Rust native GUIs (`Cargo.toml` with `iced`, `egui`/`eframe`, `slint`, `gpui`, `gtk4`, `floem`, `dioxus-desktop`, `wry`) |

## Mandatory Rules (`DSK-01` to `DSK-16`)

### Tier 1: Hard Gate (Absolute Bans, `DSK-01` to `DSK-06`)

- **DSK-01 (WebView & Renderer Sandbox Isolation):**
  - *Electron:* Never ship `nodeIntegration: true`, `nodeIntegrationInWorker: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `webviewTag: true`, or `allowRunningInsecureContent: true`. Expose only a minimal, fixed-channel `contextBridge.exposeInMainWorld()` preload API that strips `_event` on `ipcRenderer.on` (never leaking `event.sender`, raw `ipcRenderer`, `fs`, or `child_process`).
  - *Tauri:* Enforce strict `capabilities` per window/label, narrow filesystem/`assetProtocol` scopes (never `["**"]`) and `tauri-plugin-opener` over legacy shell `open`, a non-permissive `csp` (`dangerousDisableAssetCspModification: false`, `freezePrototype: true` where compatible), and scrub `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` at Windows startup.
- **DSK-02 (Strict IPC & Command Input Validation):** Treat every renderer-to-main IPC message, Tauri `#[tauri::command]`, or native UI bridge call as untrusted input. Validate schemas strictly on the privileged side, verify null-safe `event.senderFrame === mainFrame` and `event.senderFrame.url` origin in Electron, canonicalize filesystem paths (`realpath` + allowed base-directory prefix check), and execute subprocesses via argument arrays (`shell: false`) with `--` flag delimiters and escaping for tool DSLs (e.g., FFmpeg filtergraphs), never interpolating IPC parameters into `cmd.exe`, PowerShell, or `/bin/sh`.
- **DSK-03 (OS-Native Credential Storage, No Plaintext Secrets):** Never store OAuth tokens, API keys, database passwords, or private keys in plaintext JSON/YAML/INI/SQLite files under `%APPDATA%`, `~/Library/Application Support`, or `~/.config`, nor in `tauri-plugin-store` or Electron `localStorage`. Use OS-native vaults: **Windows Credential Manager / per-user DPAPI** (`CurrentUser`, never `CRYPTPROTECT_LOCAL_MACHINE`), **macOS Data Protection Keychain** (`kSecUseDataProtectionKeychain: true`), **Linux Secret Service (`libsecret` / KWallet)**, or `electron.safeStorage` / `keyring` crates (`0600` on Unix, user-only ACL on Windows). On Linux, reject `safeStorage.getSelectedStorageBackend() === 'basic_text'`.
- **DSK-04 (Cryptographically Verified Auto-Updates & Code Signing):** Never download or execute updates over plain HTTP or without cryptographic signature verification. Sign release binaries and installers (**Windows Authenticode**, **macOS Developer ID + Notarization**, **Linux GPG/Ed25519**), pin updater public keys in the app binary (e.g., Tauri updater Ed25519 pubkey, `electron-updater` publisher verification), and verify hashes before replacing binaries.
- **DSK-05 (Custom URL Protocol & Deep-Link Hardening):** When registering custom OS URI schemes (`myapp://`) or file associations (Windows Registry, macOS `CFBundleURLTypes`, Linux `.desktop`), never pass raw CLI/URI arguments directly into shells, `shell.openExternal()`, or file loaders. Explicitly allowlist `https://` before calling `openExternal` / `xdg-open` / `ShellExecute` (blocking `file://`, `smb://`, `ms-msdt:`, `javascript:`), and parse deep-link arguments strictly to prevent argument injection (`--flag` smuggling on Windows/Linux).
- **DSK-06 (Local Loopback Server & Socket Isolation):** Bind local HTTP/WS/gRPC helpers strictly to `127.0.0.1` / `::1` (never `0.0.0.0`) with CSPRNG bearer tokens and `Origin`/`Host` anti-rebinding checks (closing ephemeral OAuth listeners immediately). Harden local IPC: Windows Named Pipes with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, user DACL, and client `SECURITY_SQOS_PRESENT`; macOS XPC with `setCodeSigningRequirement`; Linux `0700` `$XDG_RUNTIME_DIR` sockets with `SO_PEERCRED` and Polkit `system-bus-name`.

### Tier 2: Platform Hardening & OS Boundaries (`DSK-07`–`DSK-16`)

- **DSK-07 (Navigation, New-Window & Permission Denials):** In Electron/WebView apps, block unexpected navigation (`will-navigate` and `will-redirect`), block untrusted `<webview>` attachments (`will-attach-webview`) and popups (`setWindowOpenHandler` returning `{ action: 'deny' }` unless matching an explicit HTTPS allowlist), and reject untrusted media/geolocation/USB/HID/clipboard permissions in both `setPermissionRequestHandler` and null-safe `setPermissionCheckHandler` (checking `details.securityOrigin`/`requestingOrigin`).
- **DSK-08 (Least-Privilege Execution & Installer Safety):** Run desktop apps as a standard unprivileged user, never requiring UAC Admin / `sudo` / `root` for normal operation. Avoid world-writable install directories (`C:\ProgramData` or `/tmp`) where unprivileged local users can plant malicious DLLs or binaries (privilege escalation).
- **DSK-09 (DLL, Shared-Library & PATH Hijacking Prevention):** On Windows, load native libraries from verified absolute paths or safe DLL search flags (`LOAD_LIBRARY_SEARCH_SYSTEM32` / `SetDefaultDllDirectories`); on macOS/Linux, avoid untrusted `DYLD_LIBRARY_PATH`/`LD_LIBRARY_PATH` or relative `RPATH` entries, and enable macOS **Hardened Runtime** without unnecessary `allow-unsigned-executable-memory` or `disable-library-validation` entitlements.
- **DSK-10 (Local Database, Cache & Temp File Hygiene):** Create temp files securely inside user-private temp directories with restricted permissions (`0600`), delete decrypted temporary exports immediately after use, and encrypt sensitive local SQLite stores (e.g., SQLCipher with key in OS vault) when storing regulated PII or offline enterprise data.
- **DSK-11 (Crash Dump, Log & Telemetry Redaction):** Never pass secrets via CLI `argv` (readable via WMI/`/proc/<pid>/cmdline`), call `prctl(PR_SET_DUMPABLE, 0)` on Linux secret vaults, and scrub tokens, passwords, usernames, and private keys from rotating local logs (`~/.local/share/.../logs`, `%LOCALAPPDATA%`) and crash reporters (Sentry/Breakpad/Crashpad) before disk write or upload.
- **DSK-12 (Runtime & Native Dependency Currency):** Keep Electron/Chromium, Tauri/WebView2, OpenSSL, and bundled native toolchains patched against memory-corruption and sandbox-escape CVEs; audit lockfiles (`npm audit`, `cargo audit`) on every release build.
- **DSK-13 (Electron Fuses & ASAR Integrity Verification):** For packaged Electron apps, flip production `@electron/fuses` at build time: `RunAsNode: false`, `EnableNodeOptionsEnvironmentVariable: false`, `EnableNodeCliInspectArguments: false`, `EnableCookieEncryption: true`, `EnableEmbeddedAsarIntegrityValidation: true`, `OnlyLoadAppFromAsar: true`, and `GrantFileProtocolExtraPrivileges: false` (when using `app://`). Note that embedded ASAR integrity is validated on macOS/Windows only (on Linux, rely on signed Flatpak/Snap/package integrity).
- **DSK-14 (Linux Flatpak & Snap Sandbox Least Privilege):** On Linux, avoid blanket sandbox holes in Flatpak (`--filesystem=host`, `--filesystem=home`, `--socket=session-bus`, `--talk-name=org.freedesktop.Flatpak`) and avoid `confinement: classic` in Snap unless strictly required. Prefer XDG Desktop Portals (`xdg-desktop-portal`) for file pickers, notifications, and secret storage.
- **DSK-15 (macOS App Sandbox & Entitlement Minimization):** Enable `com.apple.security.app-sandbox` where feasible and keep `*.entitlements` minimal, never leaving `com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.allow-dyld-environment-variables`, or `com.apple.security.get-task-allow` enabled in release builds.
- **DSK-16 (Preload & Native Addon Supply-Chain Surface):** Keep preload scripts minimal, bundled, and read-only; verify integrity/signatures of bundled native helper binaries (`.node`, `.dll`, `.dylib`, `.so`, sidecar binaries in Tauri `externalBin`) and never execute downloaded plugins/extensions without cryptographic signature checks.

## Delivery Gate

- **During mode:** End with a compact gate stating detected desktop stack & target OS(es) (Windows/macOS/Linux), `DSK-01`–`DSK-06` Hard Gate verdict (`PASS`/`FAIL`), active `DSK-07`–`DSK-16` controls, and 1–2 OS packaging checks (e.g., verify Electron Fuses/ASAR, Flatpak permissions, Authenticode/Notarization, or deep-link argument parsing).
- **After mode:** Run `node <skill_dir>/scripts/desktop-guard.cjs inventory <target_path>` to map desktop entry points and heuristic red flags, then present findings grouped as `EXPLOITABLE` (with 4-Link Exploit Trace) -> `UNVERIFIED` -> `HARDENING`, citing `DSK-XX` and exact `file:line`. Validate optional JSON findings with `node <skill_dir>/scripts/desktop-guard.cjs validate <findings.json> --root <target_path>`. Wait for approval before editing.
