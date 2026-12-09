# Tauri v2 & Rust Desktop Security Delta Pack

> Conditional framework resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when `src-tauri/`, `tauri.conf.json`, or `@tauri-apps/*` exists. Pair with [`../01-windows-platform.md`](../01-windows-platform.md), [`../02-macos-platform.md`](../02-macos-platform.md), and/or [`../03-linux-platform.md`](../03-linux-platform.md) **only for the OS(es) actually targeted**—this file covers Tauri v2 / Rust-specific deltas with zero OS duplication.

## Patterns

### Overbroad `capabilities`, Wildcard `remote.urls` & Origin-Confusion Advisories (`DSK-01`, `DSK-12`)

- **Tell:** Assigning `fs:allow-read-file` / `fs:allow-write-file` with `**` wildcards, attaching privileged local IPC capabilities to windows that load remote web origins or wildcard `remote.urls` (e.g., `https://*.example.com`), or running unpatched `tauri` / plugin crates.
- **Why:** Wildcard FS scopes give any WebView XSS full disk read/write. Subdomain takeovers or XSS on any matched `remote.urls` domain gain IPC access. Unpatched Tauri v2 builds expose remote-origin local-IPC confusion (`CVE-2026-42184` / `GHSA-7gmj-67g7-phm9`, where `http://<scheme>.attacker.com` passed `is_local_url()`), fetch IPC access-control bypasses (`GHSA-w28w-mhc8-qvjv`), and broad default FS permissions (`GHSA-9g54-6x48-9vpw`) (`DSK-01`, `DSK-12`).
- **Fix:** Scope `src-tauri/capabilities/*.json` strictly per window label with minimal permissions and narrow path scopes (prefer OS file-picker dialogs over broad FS globs), never expose local-only commands to remote/wildcard origins, and run `cargo audit` on every release build (`DSK-01`, `DSK-12`):
  ```json
  // src-tauri/capabilities/main.json
  {
    "identifier": "main-capability",
    "windows": ["main"],
    "permissions": [
      "core:default",
      { "identifier": "opener:allow-open-url", "allow": [{ "url": "https://**" }] }
    ]
  }
  ```

### `assetProtocol` (`asset://`) Scope Exposure, CSP & `freezePrototype` (`DSK-01`, `DSK-02`)

- **Tell:** Enabling `app.security.assetProtocol` (`convertFileSrc`) with `"scope": ["**"]`, setting `csp: null` or `dangerousDisableAssetCspModification: true`, loading untrusted remote CDN scripts, or omitting `freezePrototype`.
- **Why:** A wildcard `assetProtocol` scope allows any WebView XSS to read arbitrary files from the user's filesystem via `fetch(convertFileSrc(...))`. Disabling CSP or prototype freezing enables script injection and prototype pollution of internal Tauri IPC objects (`DSK-01`, `DSK-02`).
- **Fix:** Restrict `assetProtocol.scope` to narrow subdirectories (`$APPDATA/media/*`, `$RESOURCE/*`), enforce a strict `csp` (`default-src 'self' ipc: http://ipc.localhost; object-src 'none'`), keep `dangerousDisableAssetCspModification: false`, and enable `freezePrototype: true` where compatible with frontend dependencies (`DSK-01`, `DSK-02`).

### Legacy `tauri-plugin-shell` `open` & Deep-Link / Single-Instance Validation (`DSK-05`)

- **Tell:** Calling legacy `tauri-plugin-shell` `open` on user-controlled URLs, or forwarding incoming `tauri-plugin-deep-link` / `tauri-plugin-single-instance` URIs directly to `opener`, WebView navigation, or `std::process::Command`.
- **Why:** Legacy `tauri-plugin-shell` `open` suffered scope bypasses (`CVE-2025-31477` / `GHSA-c9pr-q8gx-3mgp`) allowing `file://`, `smb://`, and `nfs://` launches. Unvalidated deep-link URIs from browsers or local apps can trigger unauthorized local actions or flag injection (`DSK-05`).
- **Fix:** Migrate to **`tauri-plugin-opener`** with explicit `https://` / `mailto:` allowlists in capabilities, combine `tauri-plugin-single-instance` (`features = ["deep-link"]`) with `tauri-plugin-deep-link`, and validate every incoming URI via `url::Url::parse` against an allowlist of schemes, routes, and typed parameters before acting (`DSK-05`).

### `tauri-plugin-store` Plaintext JSON & Unencrypted `tauri-plugin-sql` (`DSK-03`, `DSK-10`)

- **Tell:** Persisting OAuth tokens, API keys, passwords, or regulated PII in `tauri-plugin-store`, WebView `localStorage`, or default unencrypted `tauri-plugin-sql` SQLite files under `$APPDATA`.
- **Why:** `tauri-plugin-store` writes **unencrypted plaintext JSON** to disk, and default `tauri-plugin-sql` SQLite databases are plaintext—any local process, backup copy, or XSS read exposes stored credentials immediately (`DSK-03`, `DSK-10`).
- **Fix:** Reserve `tauri-plugin-store` strictly for non-sensitive UI preferences (themes, window layout). Store tokens and encryption keys in OS-native vaults via the `keyring` crate (macOS Keychain, Windows Credential Manager, Linux Secret Service) or encrypted vaults (`tauri-plugin-stronghold`), and encrypt sensitive offline SQLite data (e.g., SQLCipher with key in OS keyring) (`DSK-03`, `DSK-10`).

### Windows WebView2 Env Injection (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`) & `data_directory` (`DSK-01`, `DSK-16`)

- **Tell:** Launching Tauri on Windows without scrubbing `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, or sharing a single WebView2 `data_directory` across windows with distinct trust levels or browser flags.
- **Why:** Local processes or user env/registry settings can inject `--remote-debugging-port` or `--proxy-server` into WebView2 via `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` (analogous to `NODE_OPTIONS` in Electron). Shared `data_directory` paths leak cookies/storage between untrusted and privileged windows and cause profile lock corruption (`DSK-01`, `DSK-16`).
- **Fix:** Clear `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` at single-threaded entry in `main.rs` before spawning threads or initializing Tauri (note: `std::env::remove_var` requires `unsafe` in Rust 2024 edition), and assign unique `data_directory` paths to isolated WebViews (`DSK-01`, `DSK-16`):
  ```rust
  fn main() {
      // SAFETY: called once at single-threaded startup before spawning threads or WebView2
      #[cfg(all(windows, not(debug_assertions)))]
      unsafe { std::env::remove_var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"); }

      tauri::Builder::default()
          .run(tauri::generate_context!())
          .expect("error while running tauri application");
  }
  ```

### Cryptographically Verified Auto-Updates (`tauri-plugin-updater`) (`DSK-04`)

- **Tell:** Serving updater endpoints over HTTP (`dangerousInsecureTransportProtocol: true`), passing a file path instead of the raw public key string under `plugins.updater.pubkey`, committing `TAURI_SIGNING_PRIVATE_KEY` to Git, or running CI release builds without checking that `.sig` artifacts were produced.
- **Why:** Unsigned or HTTP-fetched updates turn network/CDN tampering into immediate RCE. If `TAURI_SIGNING_PRIVATE_KEY` is missing in CI, `tauri build` completes without failing while silently omitting `.sig` files, breaking production signature verification (`DSK-04`).
- **Fix:** Enable `"createUpdaterArtifacts": true`, embed the raw Ed25519 public key string under `plugins.updater.pubkey`, serve `endpoints` strictly over HTTPS, keep `TAURI_SIGNING_PRIVATE_KEY` (and password) exclusively in CI secrets, and assert `.sig` generation in release workflows (`DSK-04`):
  ```json
  // src-tauri/tauri.conf.json (security + updater excerpt)
  {
    "app": {
      "security": {
        "csp": "default-src 'self' ipc: http://ipc.localhost; object-src 'none'",
        "dangerousDisableAssetCspModification": false,
        "freezePrototype": true,
        "assetProtocol": { "enable": true, "scope": ["$APPDATA/media/*"] }
      }
    },
    "bundle": { "createUpdaterArtifacts": true },
    "plugins": {
      "updater": {
        "pubkey": "dW50cnVzdGVkIGNvbW1lbnQ6...",
        "endpoints": ["https://updates.example.com/latest.json"]
      }
    }
  }
  ```

### Rust IPC `Path::join()` Trap, `externalBin` Sidecars, `unsafe` Soundness & Supply Chain (`DSK-02`, `DSK-11`, `DSK-12`, `DSK-16`)

- **Tell:** Calling `Path::new(&base).join(untrusted)` inside `#[tauri::command]`, extracting archives via abandoned `tokio-tar` (`RUSTSEC-2025-0111`), unmaintained `astral-tokio-tar` (`RUSTSEC-2026-0440`), or unpatched `tar`/`zip` `extract()` (`CVE-2026-115905` Zip Cloaking), deserializing IPC/file bytes with unmaintained `bincode` (`RUSTSEC-2025-0141`) or unchecked `rkyv::access_unchecked` / `from_bytes_unchecked`, granting `shell:allow-execute` for arbitrary sidecar flags, compiling `--release` without overflow checks, using `.unwrap()`/`.expect()` or unbounded recursive parsers on IPC payloads, deriving `Debug` on structs containing secrets, writing `unsafe` blocks without unwind `Drop` guards (or trusting safe caller trait impls for memory invariants), keeping the deprecated `rustls` `ring` crypto provider, or updating Cargo dependencies without cooldown/lockfile checks.
- **Why:** Rust's `Path::join()` **completely replaces `base`** when `untrusted` is an absolute path (`"/etc/passwd"` or `"C:\\..."`), and unpatched `tar`/`zip` or abandoned `tokio-tar` extractors permit symlink escapes, SUID preservation, and dual-header overwrites. `bincode` is permanently unmaintained and `rkyv` `*_unchecked` causes memory corruption on crafted inputs. Release builds silently wrap integer overflows by default; panicking or hitting unbounded recursion stack overflow (even in Safe Rust) crashes the desktop app; `#[derive(Debug)]` leaks plaintext tokens into local log files; panicking inside `unsafe` without restoring invariants yields UB, and Safe Rust soundness relies on keeping `rustc` current; `rustls`'s `ring` provider lacks hybrid PQC (`X25519MLKEM768`) and is deprecated; and malicious crates execute code during desktop builds via `build.rs`/proc-macros (`DSK-02`, `DSK-11`, `DSK-12`).
- **Fix:** Use `cap-std::fs::Dir` or reject `Component::RootDir`, `Component::Prefix(_)`, and `Component::ParentDir` before `Path::join()` + `canonicalize()` prefix check; extract archives with patched sync `tar` (`spawn_blocking`) and `zip::ZipFile::enclosed_name()` (skipping symlinks and capping decompressed bytes); migrate off `bincode` to bounded `postcard`/`prost` or checked `rkyv`; pass `--` before positional arguments to allowlisted `externalBin` sidecars; enable `[profile.release] overflow-checks = true`; return typed `Result<_, String>` errors (no `.unwrap()`) and cap parser recursion depth; wrap secrets in `secrecy::SecretString`; guard `unsafe` invariants against unwinding via `Drop` guards and never trust safe trait impls for memory safety; prefer `rustls` with `aws-lc-rs` (audit via `cargo tree -i rustls -i ring`); keep `rustc` current; configure `[registry] global-min-publish-age` in `.cargo/config.toml` (Rust 1.100+); build offline (`cargo fetch --locked` -> `--locked --offline`) with `cargo-auditable` SBOMs; and run `cargo audit` / `cargo deny` directly against RustSec on every release (OSV/Dependabot can lag) (`DSK-02`, `DSK-11`, `DSK-12`, `DSK-16`).

## Tauri v2 Security Checklist

- [ ] `src-tauri/capabilities/` scopes permissions per window with no wildcard `**` FS or remote/wildcard local-IPC exposure, and `cargo audit` verifies patched `tauri` (`CVE-2026-42184`, `GHSA-w28w-mhc8-qvjv`) and plugins (`DSK-01`, `DSK-12`).
- [ ] `assetProtocol.scope` is narrowly constrained (never `["**"]`), `csp` is tight, `dangerousDisableAssetCspModification: false`, and `freezePrototype: true` where compatible (`DSK-01`, `DSK-02`).
- [ ] External links use `tauri-plugin-opener` with explicit `https://`/`mailto:` allowlists, and `deep-link`/`single-instance` URIs are strictly parsed and allowlisted (`DSK-05`).
- [ ] Zero tokens or PII stored in plaintext `tauri-plugin-store` or `localStorage`; secrets use OS keyring / encrypted vaults (`DSK-03`, `DSK-10`).
- [ ] Windows production startup clears `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` at single-threaded entry and isolates `data_directory` per WebView context (`DSK-01`, `DSK-16`).
- [ ] `tauri-plugin-updater` enforces HTTPS `endpoints`, raw Ed25519 `pubkey`, `createUpdaterArtifacts: true`, and CI-only `TAURI_SIGNING_PRIVATE_KEY` with verified `.sig` output (`DSK-04`).
- [ ] Rust IPC uses `cap-std` or rejects `RootDir`/`Prefix`/`ParentDir` before `Path::join()`, avoids `tokio-tar`/`astral-tokio-tar`/unpatched `tar`/`zip` and unmaintained `bincode`/unchecked `rkyv`, passes `--` to `externalBin` sidecars, enables `overflow-checks = true`, avoids `.unwrap()` and unbounded recursion on IPC inputs, wraps secrets in `secrecy::SecretString`, keeps `unsafe` unwind-safe (`Drop` guards), prefers `rustls` `aws-lc-rs` (not deprecated `ring`), keeps `rustc` current, sets Cargo `global-min-publish-age`, builds `--locked --offline` with `cargo-auditable`, and runs `cargo audit` / `cargo deny` (`DSK-02`, `DSK-11`, `DSK-12`).
