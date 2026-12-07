# Tauri v2 & Rust Desktop Security Delta Pack

> Conditional framework resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when `src-tauri/`, `tauri.conf.json`, or `@tauri-apps/*` exists. Pair with [`../01-windows-platform.md`](../01-windows-platform.md), [`../02-macos-platform.md`](../02-macos-platform.md), and/or [`../03-linux-platform.md`](../03-linux-platform.md) **only for the OS(es) actually targeted**—this file covers Tauri v2 / Rust-specific deltas with zero OS duplication.

## 1. Tauri v2 Capabilities, CSP & Protocol Advisories (`DSK-01`, `DSK-05`, `DSK-12`)

- **Least-Privilege `capabilities`:** Keep `src-tauri/capabilities/*.json` scoped to explicit window labels and minimal permissions. Never grant `fs:allow-read-file` / `fs:allow-write-file` with `**` wildcards (scope to `$APPDATA/**` or use OS file picker dialogs), and never expose local-only IPC capabilities to remote web origins.
- **Keep Tauri Core & Plugins Patched (`cargo audit`):**
  - Patch `tauri` against remote-origin IPC confusion (`CVE-2026-42184`, allowing remote pages to invoke local-only commands).
  - Prefer **`tauri-plugin-opener`** with explicit `https://`/`mailto:` allowlists over legacy `tauri-plugin-shell` `open` (`CVE-2025-31477` protocol scope bypass allowing `file://`/`smb://`/`nfs://`).
- **Hardened `tauri.conf.json` Security Defaults:** Enforce a tight `csp` (`default-src 'self'; script-src 'self'; object-src 'none'`), keep `dangerousDisableAssetCspModification: false`, and enable `freezePrototype: true` where compatible with frontend dependencies.

## 2. Windows WebView2 Env Injection (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`) (`DSK-01`, `DSK-16`)

On Windows, local processes or user environment/registry policies can inject `--remote-debugging-port` or `--proxy-server` into Tauri's WebView2 runtime via `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` (analogous to `NODE_OPTIONS` in Electron):
- Clear `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` at single-threaded entry in production builds **before** initializing WebView2 (`main.rs` before spawning threads/Tauri builder).
- Isolate `data_directory` across distinct WebView contexts so caches and storage do not leak between windows with different trust levels.

## 3. Cryptographically Verified Auto-Updates (`tauri-plugin-updater`) (`DSK-04`)

Configure `tauri-plugin-updater` with mandatory **Ed25519** signature verification in `tauri.conf.json`:
- Set `"bundle": { "createUpdaterArtifacts": true }` so release builds generate `.sig` files automatically.
- Embed the raw string content of your `.key.pub` file under `plugins.updater.pubkey` and serve `endpoints` strictly over **HTTPS** (never set `dangerousInsecureTransportProtocol: true` in production).
- Keep `TAURI_SIGNING_PRIVATE_KEY` and its password exclusively in CI/CD secret storage, never committed to Git or bundled into the app.

## 4. Rust IPC, Path Traversal, Sidecars & Memory/Log Hygiene (`DSK-02`, `DSK-11`, `DSK-12`, `DSK-16`)

- **Rust `Path::join()` Replacement Footgun (`DSK-02`):** `Path::new(&base).join(untrusted)` **replaces `base` completely** if `untrusted` is an absolute path (`"/etc/passwd"` or `"C:\\..."`). Reject `Component::RootDir`, `Component::Prefix`, and `Component::ParentDir` before joining, then verify `std::fs::canonicalize()` starts with the canonical base directory.
- **Sidecar (`externalBin`) Argument Safety:** Never expose arbitrary shell execution via `shell:allow-execute`; validate every argument against a strict Rust allowlist and pass `--` before positional inputs in `Command::new(...)`.
- **Release Overflows, Panics & Secret Redaction:** Enable `[profile.release] overflow-checks = true` in `Cargo.toml` (Rust wraps integers silently in `--release`), avoid `.unwrap()`/`.expect()` on untrusted `#[tauri::command]` inputs, wrap tokens/keys in `secrecy::SecretString` so `#[derive(Debug)]` never leaks secrets into local logs, isolate `unsafe`/FFI blocks, and run `cargo audit` on every release build.

## Tauri v2 Security Checklist

- [ ] `src-tauri/capabilities/` scopes permissions per window with no wildcard `**` FS or remote local-IPC exposure; `tauri` & plugins pass `cargo audit` (`DSK-01`, `DSK-12`).
- [ ] External links use `tauri-plugin-opener` with strict `https://`/`mailto:` allowlists; `csp` is tight, `dangerousDisableAssetCspModification: false`, and `freezePrototype: true` where compatible (`DSK-01`, `DSK-05`).
- [ ] Windows production startup clears `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` before WebView2 initialization (`DSK-01`, `DSK-16`).
- [ ] `tauri-plugin-updater` enforces HTTPS `endpoints` and pinned Ed25519 `pubkey` (`TAURI_SIGNING_PRIVATE_KEY` kept out of Git) (`DSK-04`).
- [ ] Rust IPC commands reject `RootDir`/`Prefix`/`ParentDir` before `Path::join()`, pass `--` to `externalBin` sidecars, enable `overflow-checks = true`, and wrap secrets in `secrecy::SecretString` (`DSK-02`, `DSK-11`).
