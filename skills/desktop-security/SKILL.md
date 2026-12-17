---
name: desktop-security
description: Cross-platform desktop application security filter and structured auditor (DSK-01 to DSK-16) for Electron, Tauri, pure-Rust native GUIs, and OS-level hardening on Windows, macOS, and Linux. Use whenever writing, reviewing, or auditing desktop IPC, WebViews, Electron Fuses/ASAR, Tauri capabilities, Rust native desktop apps (iced, egui, slint, gpui, gtk4, wry), Flatpak/Snap/macOS sandboxing, OS credential storage, auto-updaters, code signing, custom URL protocols, local loopback servers, or native installers.
---
# desktop-security

> Part of **sevia** (`v1.4.2`). Desktop Application Security Module (`DSK-01`–`DSK-16`) for **Electron, Tauri, pure-Rust native GUIs, and OS hardening (Windows, macOS, Linux)**, aligned with **OWASP Desktop App Security Top 10 (`DA1`–`DA10`)**, **CWE Top 25**, **NIST SSDF (`SP 800-218`)**, and **SLSA `v1.2`**.

Desktop apps run with the OS user's full filesystem, network, and credential privileges. One XSS, unvalidated IPC handler, disabled Electron fuse, URI injection, or unsigned update escalates directly to local RCE.

## Output Language & Mode Resolution

- **Language:** Write findings and checklists in the **same language as the user's prompt**; keep rule IDs (`DSK-01`–`DSK-16`), `DA1`–`DA10`/CWE refs, status tokens (`EXPLOITABLE`, `UNVERIFIED`, `HARDENING`, `PASS`, `FAIL`), and code symbols in English.
- **Modes:** Default to `during` (preventive coding filter) on build/edit requests and `after` (read-only two-pass audit: Pass 1 inventory/leads, Pass 2 falsification -> `EXPLOITABLE` with 4-Link Exploit Trace / `UNVERIFIED` with no severity / `HARDENING` LOW/INFO) on review requests. Announce `sevia/desktop-security active: <mode>.` once.

## Module Routing (Composable 2-Layer)

Inspect manifests (`package.json`, `forge.config.*`, `electron-builder.*`, `src-tauri/tauri.conf.json`, `src-tauri/capabilities/*.json`, `Cargo.toml`, `.wixproj`, `.nsi`, `*.manifest`, `Info.plist`, `*.entitlements`, `flatpak/*`, `snapcraft.yaml`, `.desktop`, `wails.json`) and load **only** the OS(es) and framework in scope (Wails, Flutter Desktop, .NET/WinUI/WPF, and Qt map to their target OS modules):

| File / Module | Load When |
| :--- | :--- |
| **Platform OS Modules** | *(Load **ONLY** targeted OS(es))* |
| `resources/01-windows-platform.md` | Windows (`.wixproj`, `.nsi`, `*.manifest`, Win32/WPF/WinUI/.NET/WebView2, Authenticode/MSIX) |
| `resources/02-macos-platform.md` | macOS (`Info.plist`, `*.entitlements`, `*.xcodeproj`, SwiftUI/AppKit, notarization/Sparkle) |
| `resources/03-linux-platform.md` | Linux (`flatpak/*`, `snapcraft.yaml`, `.desktop`, AppImage/deb/rpm, GTK/Qt/Wayland/Polkit) |
| **Framework Packs** | *(Load **ONLY** when detected)* |
| `resources/stacks/electron.md` | Electron (`electron`, `@electron/fuses`, `forge.config.*`, `electron-builder.*`) |
| `resources/stacks/tauri.md` | Tauri v2 (`src-tauri/`, `tauri.conf.json`, `@tauri-apps/*`) |
| `resources/stacks/rust-native.md` | Pure-Rust GUIs (`iced`, `egui`/`eframe`, `slint`, `gpui`, `gtk4`, `floem`, `dioxus-desktop`, `wry`) |

## Mandatory Rules (`DSK-01` to `DSK-16`)

### Tier 1: Hard Gate (Absolute Bans, `DSK-01` to `DSK-06`)

- **DSK-01 (WebView & Renderer Sandbox Isolation, `DA6`):**
  - *Electron:* Ban `nodeIntegration: true`, `nodeIntegrationInWorker: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `webviewTag: true`, `allowRunningInsecureContent: true`, and dangerous `appendSwitch`/`commandLineSwitches` overrides. Expose only fixed-channel `contextBridge.exposeInMainWorld()` APIs stripping `_event` on `ipcRenderer.on`.
  - *Tauri/WebView2:* Enforce narrow per-window `capabilities` (never `["**"]` FS/`assetProtocol` or interpreter `shell:allow-execute`), `tauri-plugin-opener` over legacy shell `open`, opt-in HTTP `scopeRedirects`, strict `csp` (no `data:`/`blob:` in `script-src`, `dangerousDisableAssetCspModification: false`, `freezePrototype: true`), scoped WebView2 `AddHostObjectToScript`/virtual hosts, and scrub `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` at startup.
- **DSK-02 (Strict IPC & Command Input Validation, `DA1`/`DA2`):** Treat every renderer IPC, Tauri `#[tauri::command]`, or native bridge call as untrusted. Validate schemas on the privileged side, verify null-safe `event.senderFrame === mainFrame` + origin in Electron, canonicalize paths (`realpath` + base-dir containment), reject Windows ADS/device names, and run subprocesses via argument arrays (`shell: false`) with `--` delimiters—never interpolating into `cmd.exe`, PowerShell, or `/bin/sh`.
- **DSK-03 (OS-Native Credential Storage, No Plaintext Secrets, `DA3`/`DA4`):** Never store tokens, keys, or passwords in plaintext JSON/YAML/INI/SQLite under `%APPDATA%`, `~/Library/Application Support`, `~/.config`, `tauri-plugin-store`, or `localStorage`. Use OS vaults: **Windows Credential Manager / per-user DPAPI** (`CurrentUser`, never `LocalMachine`), **macOS Data Protection Keychain** (`kSecUseDataProtectionKeychain: true`, never `kSecAttrAccessibleAlways`), **Linux `org.freedesktop.portal.Secret` / Secret Service**, or `safeStorage` (rejecting Linux `basic_text`) / `keyring`.
- **DSK-04 (Cryptographically Verified Auto-Updates & Code Signing, `DA4`/`DA8`):** Never fetch or execute updates over plain HTTP or without cryptographic signature checks. Sign binaries/installers (**Windows Authenticode / Azure Artifact Signing / MSIX**, **macOS Developer ID + Notarization**, **Linux GPG/Ed25519**), pin updater public keys (`updateManifestPublicKey`, Tauri Ed25519 `pubkey`, Sparkle `SUPublicEDKey`), forbid frontend `allowDowngrades`, and verify digests before swap.
- **DSK-05 (Custom URL Protocol & Deep-Link Hardening, `DA1`):** Register custom URI schemes (`myapp://`) with `--` delimiters (Windows `-- "%1"`, Linux unquoted `-- %u`) and never forward raw URIs/CLI args to shells, `shell.openExternal()`, `shell.openPath()` (reject NUL bytes), `xdg-open`, or `ShellExecute`. Allowlist `https:` (and `mailto:` if needed), blocking `file:`, `smb:`, `ms-msdt:`, `javascript:`, and `--flag` smuggling.
- **DSK-06 (Local Loopback Server & Socket Isolation, `DA2`/`DA7`):** Bind local HTTP/WS/gRPC helpers strictly to `127.0.0.1`/`::1` (never `0.0.0.0`) with CSPRNG bearer tokens and `Origin`/`Host` checks (closing ephemeral OAuth listeners immediately). Harden local IPC: Windows Named Pipes (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, user DACL, client `SECURITY_SQOS_PRESENT`); macOS XPC (`setCodeSigningRequirement` / `LOCAL_PEERTOKEN`); Linux `0700` `$XDG_RUNTIME_DIR` sockets (`SO_PEERCRED`) and Polkit `system-bus-name`.

### Tier 2: Platform Hardening & OS Boundaries (`DSK-07`–`DSK-16`)

- **DSK-07 (Navigation, Permissions & TLS Verification, `DA6`/`DA7`):** Enforce `will-navigate`, `will-redirect`, `will-attach-webview`, and `setWindowOpenHandler` (`{ action: 'deny' }` or locked `overrideBrowserWindowOptions`), and deny untrusted permissions in `setPermissionRequestHandler` + null-safe `setPermissionCheckHandler` (`details.securityOrigin`). Never disable TLS verification in release builds (`certificate-error` bypass, permissive `setCertificateVerifyProc`, macOS `NSAllowsArbitraryLoads: true`, `danger_accept_invalid_certs`, or `DangerousAcceptAnyServerCertificateValidator`).
- **DSK-08 (Least-Privilege Execution & Installer Safety, `DA5`):** Run as a standard unprivileged user (`asInvoker`, Windows Administrator Protection compatible; never `requireAdministrator` / `sudo` / `root` for normal use). Avoid world-writable install/temp dirs (`C:\ProgramData`, `/tmp`), reparse-point/symlink LPE in elevated installers/services, and unquoted service/login paths.
- **DSK-09 (DLL, Shared-Library & PATH Hijacking Prevention, `DA8`):** On Windows, enforce `SetDefaultDllDirectories` + `ProcessImageLoadPolicy` and absolute DLL paths; on macOS/Linux, avoid untrusted `DYLD_*`/`LD_LIBRARY_PATH` or writable `RPATH`, and enable macOS **Hardened Runtime** (plus `MIE`/`EMTE` on M5/macOS 26+) without `disable-library-validation`.
- **DSK-10 (Local Database, Cache & Temp File Hygiene, `DA3`):** Create temp files atomically in user-private dirs (`0600`), wipe decrypted exports immediately, and encrypt sensitive local SQLite stores (e.g., SQLCipher with OS-vault key).
- **DSK-11 (Crash Dump, Log & Telemetry Redaction, `DA3`/`DA10`):** Never pass secrets via CLI `argv` (exposed via WMI/`/proc/<pid>/cmdline`), call `prctl(PR_SET_DUMPABLE, 0)` on Linux vaults, and redact tokens/keys/PII from local logs (`os.Logger` `.private`) and crash uploads.
- **DSK-12 (Runtime & Native Dependency Currency, `DA9`):** Keep Electron/Chromium, Tauri/WebView2, Flatpak/portals, Sparkle/updaters, and native toolchains patched; run live lockfile audits (`npm audit`, `cargo audit`, `govulncheck`, `dotnet list package --vulnerable`) every release.
- **DSK-13 (Electron Fuses & ASAR Integrity Verification, `DA6`/`DA8`):** Flip production `@electron/fuses` (`RunAsNode: false`, `EnableNodeOptionsEnvironmentVariable: false`, `EnableNodeCliInspectArguments: false`, `EnableCookieEncryption: true`, `EnableEmbeddedAsarIntegrityValidation: true`, `OnlyLoadAppFromAsar: true`, `GrantFileProtocolExtraPrivileges: false`). Embedded ASAR integrity covers macOS/Windows only (rely on signed packages on Linux).
- **DSK-14 (Linux Flatpak & Snap Sandbox Least Privilege, `DA5`/`DA6`):** Omit Flatpak holes (`--filesystem=host`/`host-os`/`home`/`xdg-config/autostart`, `--socket=session-bus`, `--allow=devel`, `--device=all`, `--talk-name=org.freedesktop.Flatpak`/`systemd1`/`secrets`) and Snap `confinement: classic`. Prefer Wayland + XDG Desktop Portals (`org.freedesktop.portal.Secret`).
- **DSK-15 (macOS App Sandbox & Entitlement Minimization, `DA5`/`DA6`):** Enable `com.apple.security.app-sandbox` where feasible and omit `get-task-allow`, `cs.disable-library-validation`, and `cs.allow-dyld-environment-variables` in release entitlements.
- **DSK-16 (Preload & Native Addon Supply-Chain Surface, `DA8`/`DA9`):** Keep preload scripts minimal/read-only, sign bundled native helpers (`.node`, `.dll`, `.dylib`, `.so`, Tauri `externalBin`), enforce Workspace Trust on project hooks, and verify signatures before executing plugins/extensions.

## Delivery Gate

- **Evidence Rule:** Mark a verifiable control `PASS` only after citing observed command output, manifest/config inspection, or test execution from this session; otherwise report `UNVERIFIED` (no severity) with the exact verification step.
- **During mode:** End with a compact gate stating detected desktop stack & target OS(es), `DSK-01`–`DSK-06` Hard Gate verdict (`PASS`/`FAIL`), active `DSK-07`–`DSK-16` controls (with `DA1`–`DA10`/CWE refs), and 1–2 packaging checks (Fuses/ASAR, Flatpak/entitlements, signing/notarization, or deep-link parsing).
- **After mode:** Run `node <skill_dir>/scripts/desktop-guard.cjs inventory <target_path>` to map entry points and heuristic red flags (report every `coverage` gap as not inspected, never as clean), falsify in Pass 2, and report `EXPLOITABLE` (4-Link Exploit Trace) -> `UNVERIFIED` -> `HARDENING` citing `DSK-XX`, `DA`/`CWE`, and exact `file:line`. Validate JSON findings with `node <skill_dir>/scripts/desktop-guard.cjs validate <findings.json> --root <target_path>`. Wait for approval before editing.
