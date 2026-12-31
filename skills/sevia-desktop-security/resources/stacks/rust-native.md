# Pure-Rust Native Desktop GUI Security Pack (`iced`, `egui`/`eframe`, `slint`, `gpui`, `gtk4-rs`, `floem`, `dioxus-desktop`/`wry`)

> Conditional framework resource for [`sevia-desktop-security/SKILL.md`](../../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop application is built as a pure-Rust native GUI (`Cargo.toml` declaring `iced`, `egui`, `eframe`, `slint`, `gpui`, `gtk4`, `libadwaita`, `floem`, `dioxus-desktop`, or direct `wry` without Tauri). Pair with [`../01-windows-platform.md`](../01-windows-platform.md), [`../02-macos-platform.md`](../02-macos-platform.md), and/or [`../03-linux-platform.md`](../03-linux-platform.md) **only for the OS(es) targeted**—this file covers pure-Rust desktop deltas with zero OS duplication.

## Patterns

### Untrusted Workspace Configs, Project Hooks & Agent Tool Approvals (`DSK-02`, `DSK-08`, `DSK-16`)

- **Tell:** Automatically loading executable paths, LSP/formatter/linter commands, build tasks, or `.git/config` `core.fsmonitor` hooks from an opened project directory (e.g., `.app/settings.json`), or letting embedded AI/automation tools edit workspace config files without explicit user confirmation.
- **Why:** Pure-Rust editors and developer tools run with full OS user privileges even without Chromium or Node.js. Real-world Rust desktop CVEs (e.g., Zed `gpui` `CVE-2025-68432`, where opening a repo with crafted `.zed/settings.json` LSP config executed arbitrary shell commands, and `CVE-2025-55012`, where an agent panel bypassed permissions by modifying project config) turn cloning and opening an untrusted repo into immediate local RCE (`DSK-02`, `DSK-08`, `DSK-16`).
- **Fix:** Implement an explicit **Workspace Trust** boundary: start newly opened directories in Restricted Mode, ignore executable/binary/LSP/hook paths defined in project-local config files until the user explicitly grants trust, and block automated tools or AI agents from writing project settings or executable hooks without per-action user approval (`DSK-02`, `DSK-08`, `DSK-16`).

### OS URL/File Launchers, Deep Links & Subprocess Injection (`DSK-02`, `DSK-05`)

- **Tell:** Passing untrusted URLs, markdown links, or deep-link arguments directly to `open::that()`, `open::that_detached()`, or `webbrowser::open()`; running unpatched `webbrowser` (`RUSTSEC-2026-0257` Unix `BROWSER` env argument injection); or spawning `std::process::Command::new("sh" | "bash" | "cmd" | "powershell")` or Windows `.bat`/`.cmd` scripts (`BatBadBut` / `CVE-2024-24576`) with untrusted arguments.
- **Why:** OS openers invoke registered handlers for `file://`, `smb://`, `ms-msdt:`, or local executables—triggering NTLM credential leaks or arbitrary execution on Windows/macOS/Linux. Passing unseparated user strings to CLI tools or shells enables `--flag` smuggling and shell command injection; on Windows, spawning `.bat`/`.cmd` invokes `cmd.exe` where `--` does **not** neutralize `&`, `|`, `%VAR%`, or `^` (`CVE-2024-24576`) (`DSK-02`, `DSK-05`).
- **Fix:** Parse every external URL with `url::Url::parse` and allowlist only `https` (and `mailto` where required) before calling `open::that` or `webbrowser::open`; keep `webbrowser` patched via `cargo audit`; and spawn native executables (never `.bat`/`.cmd` with untrusted inputs) directly via `Command::new(bin).arg("--").arg(val)` without a shell (`DSK-02`, `DSK-05`):
  ```rust
  use std::process::Command;
  use url::Url;

  pub fn open_external_url(raw: &str) -> Result<(), &'static str> {
      let parsed = Url::parse(raw).map_err(|_| "invalid url")?;
      if parsed.scheme() != "https" {
          return Err("blocked non-https scheme");
      }
      open::that(parsed.as_str()).map_err(|_| "launcher failed")
  }

  pub fn inspect_media(file_path: &std::path::Path) -> std::io::Result<std::process::Output> {
      Command::new("/usr/bin/exiftool")
          .arg("--")
          .arg(file_path)
          .output()
  }
  ```

### GPU (`wgpu`), Image, SVG & Font Parser DoS / Driver Exposure (`DSK-10`, `DSK-12`)

- **Tell:** Compiling untrusted WGSL/SPIR-V shaders from plugins or user files in `wgpu`, decoding arbitrary user-supplied images/SVGs/fonts (`image`, `resvg`, `fontdue`, `cosmic-text`) with default unbounded memory limits, or rendering remote SVG/external entity references on the main UI thread.
- **Why:** Safe Rust prevents most host buffer overflows, **not** GPU driver hangs/TDR resets, vendor shader-compiler memory corruption, gigabyte decompression bombs, or unrecoverable stack overflows in deeply nested recursive parsers (`DSK-10`, `DSK-12`).
- **Fix:** Reject untrusted shader sources (ship signed/bundled shaders only); apply explicit dimension and allocation caps via `image::Limits` before decoding untrusted media; disable external resource/file resolution in SVG renderers; and isolate untrusted preview decoders in a separate low-privilege worker process when processing hostile files (`DSK-10`, `DSK-12`).

### Hybrid WebView (`dioxus-desktop`, `wry`) IPC, CSP & Windows WebView2 Env (`DSK-01`, `DSK-02`, `DSK-07`, `DSK-16`)

- **Tell:** Building a `wry::WebViewBuilder` or `dioxus-desktop` window with `with_ipc_handler` while omitting `with_navigation_handler` / `with_new_window_req_handler`, serving local files via `with_custom_protocol` without path canonicalization or CSP headers, shipping `with_devtools(true)` in release builds, or launching Windows WebView2 without clearing `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, and `WEBVIEW2_USER_DATA_FOLDER`.
- **Why:** Without navigation pinning, an open redirect or external link loads an attacker origin inside the WebView that can still invoke `with_ipc_handler`. Unchecked custom protocol handlers expose arbitrary local file read; missing CSP allows XSS to escalate directly into native Rust IPC; and Windows `WEBVIEW2_*` env vars let local processes inject `--remote-debugging-port` or hijack the WebView2 binary/profile directory (`DSK-01`, `DSK-02`, `DSK-07`, `DSK-16`).
- **Fix:** Scrub `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, and `WEBVIEW2_USER_DATA_FOLDER` at single-threaded startup before spawning threads (requires `unsafe` in Rust Edition 2024), pin allowed origins (including `u.port().is_none()` on Windows) in `with_navigation_handler`, deny unexpected popups, enforce strict `Content-Security-Policy` headers on custom protocol responses, validate IPC payloads strictly with typed schemas, and gate DevTools behind `cfg!(debug_assertions)` (`DSK-01`, `DSK-02`, `DSK-07`, `DSK-16`):
  ```rust
  pub fn init_windows_webview_env() {
      // SAFETY: called once at single-threaded entry in main() before spawning threads or WebView2
      #[cfg(all(windows, not(debug_assertions)))]
      unsafe {
          for var in [
              "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
              "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
              "WEBVIEW2_USER_DATA_FOLDER",
          ] {
              std::env::remove_var(var);
          }
      }
  }

  // On wry::WebViewBuilder (parse via url::Url — never raw prefix .starts_with(); note Windows maps custom schemes to http://<scheme>.localhost):
  // .with_devtools(cfg!(debug_assertions))
  // .with_new_window_req_handler(|_url, _features| wry::NewWindowResponse::Deny)
  // .with_navigation_handler(|raw| {
  //     url::Url::parse(&raw).is_ok_and(|u| {
  //         u.username().is_empty() && u.password().is_none()
  //             && ((u.scheme() == "app" && u.host_str() == Some("localhost") && u.port().is_none())
  //                 || (cfg!(windows) && u.scheme() == "http" && u.host_str() == Some("app.localhost") && u.port().is_none()))
  //     })
  // })
  ```

### Local IPC (`interprocess`), Unix Sockets, Named Pipes & Loopback OAuth (`DSK-06`)

- **Tell:** Binding embedded OAuth/callback or helper HTTP servers (`tokio::net::TcpListener`, `tiny_http`) to `0.0.0.0`, accepting loopback requests without `Host`/`Origin` validation or a per-session CSPRNG token, leaving ephemeral OAuth listeners open after login, or creating `interprocess` Unix sockets / Windows Named Pipes with default broad OS permissions.
- **Why:** Binding `0.0.0.0` exposes privileged desktop endpoints to the LAN; unauthenticated `127.0.0.1` servers are reachable via browser CSRF and DNS rebinding; and world-accessible local sockets or Named Pipes allow other local users/processes to hijack single-instance or helper IPC (`DSK-06`).
- **Fix:** Bind strictly to `127.0.0.1:0` or `[::1]:0`, require a CSPRNG bearer token / OAuth `state` + `PKCE`, reject mismatched `Host`/`Origin` headers, and shut down ephemeral OAuth listeners immediately after one callback. Place Unix sockets inside a `0700` `$XDG_RUNTIME_DIR` subdirectory and verify `SO_PEERCRED`; configure Windows Named Pipes with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and a user-only DACL (`DSK-06`).

### Unsigned Auto-Updaters (`self_update`), Dynamic Libraries (`libloading`) & `wasmtime` Plugins (`DSK-04`, `DSK-09`, `DSK-12`, `DSK-16`)

- **Tell:** Using `self_update` to download release archives from GitHub/HTTPS without verifying a detached cryptographic signature against a pinned public key; calling `libloading::Library::new()` with relative names or paths inside writable user/temp directories; or hosting third-party plugins via outdated `wasmtime` without fuel/memory limits.
- **Why:** TLS alone does not defend against a compromised release host, CDN, or GitHub account—unsigned auto-update downloads turn into immediate RCE. Relative or user-writable `libloading` calls allow DLL/`.so`/`.dylib` hijacking. Outdated `wasmtime` runtimes have suffered WASI filesystem sandbox escapes via trailing slashes on paths/symlinks (`CVE-2026-115392`), Cranelift miscompilation (`CVE-2026-115889`, `CVE-2026-115893`), Winch stack-pointer desync host memory corruption (`RUSTSEC-2026-0692`), cross-thread GC stack-root heap corruption (`RUSTSEC-2026-0693`), async-fiber nested Wasm stack-limit host aborts (`RUSTSEC-2026-0691`, `RUSTSEC-2026-0644`), and missing Spectre guards on bulk memory ops (`RUSTSEC-2026-0639`) (`DSK-04`, `DSK-09`, `DSK-12`, `DSK-16`).
- **Fix:** Verify detached Ed25519 / minisign / Authenticode / notarized signatures against an embedded public key and SHA-256 digest before replacing binaries; load native libraries only from verified immutable installation paths (calling `SetDefaultDllDirectories` on Windows); and prefer sandboxed Wasm plugins (`wasmtime`) configured with fuel/epoch interrupts, strict `StoreLimitsBuilder` memory caps, narrow WASI preopens, and continuous `cargo audit` (`DSK-04`, `DSK-09`, `DSK-12`, `DSK-16`).

### OS Credential Vaults (`keyring`), UI State Persistence & Memory/Dump Hygiene (`DSK-03`, `DSK-11`)

- **Tell:** Storing tokens or passwords inside `eframe`/`egui` auto-persisted app state structs (`serde`), plaintext JSON/TOML/RON files under `directories::ProjectDirs::config_dir()`, or CLI `argv`; deriving `#[derive(Debug)]` on secret-bearing structs; or accepting a silent mock/plaintext `keyring` fallback on headless Linux.
- **Why:** Auto-persisted UI state files and config directories are plaintext on disk; `Debug` prints credentials into local crash logs; CLI `argv` is readable by local processes via `/proc/<pid>/cmdline` or WMI; and Linux processes without dump protection expose in-memory secrets to `ptrace`/core dumps (`DSK-03`, `DSK-11`).
- **Fix:** Annotate every secret field in persisted UI structs with `#[serde(skip)]`, store credentials exclusively in OS vaults via `keyring` (verifying a real OS backend—macOS Keychain, Windows Credential Manager, Linux `libsecret`/KWallet—and failing closed rather than writing plaintext), wrap in-memory secrets in `secrecy::SecretString` / `zeroize::Zeroizing`, and disable Linux core dumps (`PR_SET_DUMPABLE`) on secret-holding processes (`DSK-03`, `DSK-11`):
  ```rust
  use secrecy::SecretString;

  #[derive(serde::Serialize, serde::Deserialize)]
  pub struct AppState {
      pub theme: String,
      #[serde(skip)] // Never write tokens into eframe/egui persistence or config JSON
      pub api_token: Option<SecretString>,
  }

  pub fn harden_secret_process() {
      #[cfg(target_os = "linux")]
      // SAFETY: valid prctl constant with integer flag disables ptrace/core dumps
      unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0); }
  }
  ```

### Filesystem Confinement (`cap-std`), Archives, Deserialization, Drag-and-Drop & Supply Chain (`DSK-02`, `DSK-10`, `DSK-11`, `DSK-12`)

- **Tell:** Joining untrusted filenames via `Path::join()` (silently replaces the base directory when the right-hand path is absolute!), opening Windows UNC paths (`\\host\share\...`) from drag-and-drop or project files, extracting archives with abandoned `tokio-tar` (`RUSTSEC-2025-0111`), unmaintained `astral-tokio-tar` (`RUSTSEC-2026-0440`), or unpatched `tar`/`zip` (`CVE-2026-115905` Zip Cloaking), using unmaintained `bincode` (`RUSTSEC-2025-0141`) or unchecked `rkyv::access_unchecked` / `from_bytes_unchecked`, keeping deprecated `rustls::crypto::ring::default_provider()`, leaving passwords on `arboard` clipboard indefinitely, or shipping binaries without lockfile/cooldown/SBOM hygiene.
- **Why:** `Path::join()` enables arbitrary file overwrite/read; opening dropped UNC paths leaks Windows Net-NTLMv2 hashes over SMB; unpatched `tar`/`zip` extractors permit symlink escapes, SUID preservation, and dual-header overwrites; `rkyv` `*_unchecked` causes immediate memory corruption on crafted bytes; `ring` lacks hybrid PQC; clipboard managers record copied secrets; and malicious `crates.io` updates run arbitrary code in `build.rs`/proc-macros during desktop builds (`DSK-02`, `DSK-10`, `DSK-11`, `DSK-12`).
- **Fix:** Use capability-based **`cap-std::fs::Dir`** (or reject `RootDir`/`Prefix`/`ParentDir` + canonicalize) and block UNC/network paths on untrusted file drops; use patched synchronous `tar` (inside `tokio::task::spawn_blocking`, disabling symlink/permission preservation) and `zip::ZipFile::enclosed_name()` with symlink skipping and `Read::take()` byte caps; migrate off `bincode` to bounded `postcard`, `prost`, or checked `rkyv::access`/`from_bytes` (`bytecheck`); prefer `rustls` with `aws-lc-rs`; clear copied secrets from `arboard` on a short timer (marking sensitive Windows clipboard formats excluded from history); enable `[profile.release] overflow-checks = true`, set `.cargo/config.toml` `[registry] global-min-publish-age`, build offline (`cargo fetch --locked` -> `cargo build --locked --offline --release`) with `cargo-auditable` embedded SBOMs, and run `cargo audit` / `cargo deny` directly against RustSec (`DSK-02`, `DSK-10`, `DSK-11`, `DSK-12`):
  ```rust
  use cap_std::{ambient_authority, fs::Dir};
  use std::path::Path;

  pub fn open_workspace_file(workspace_root: &Path, rel: &Path) -> std::io::Result<cap_std::fs::File> {
      let dir = Dir::open_ambient_dir(workspace_root, ambient_authority())?;
      dir.open(rel) // Enforces handle-level confinement against ../ and symlink escapes
  }
  ```

## Pure-Rust Native Desktop Security Checklist

- [ ] Newly opened folders/projects run in Restricted Mode until explicit Workspace Trust is granted; project configs/hooks never auto-execute binaries, and AI/automation tools cannot modify config files unapproved (`DSK-02`, `DSK-08`, `DSK-16`).
- [ ] External links and deep links validate `https://` via `url::Url::parse` before `open::that` / `webbrowser::open` (`RUSTSEC-2026-0257` patched), and external tools run via `Command::new(bin).arg("--").arg(...)` without a shell (`DSK-02`, `DSK-05`).
- [ ] Untrusted WGSL/SPIR-V shaders are rejected, `image::Limits` caps decoded media dimensions/RAM, and external SVG entity/file references are disabled (`DSK-10`, `DSK-12`).
- [ ] Hybrid `wry`/`dioxus-desktop` windows pin origins (`u.port().is_none()`) in `with_navigation_handler`, block popups, enforce strict CSP on custom protocols, disable release DevTools, and scrub `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` / `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` / `WEBVIEW2_USER_DATA_FOLDER` at single-threaded startup (`DSK-01`, `DSK-02`, `DSK-07`, `DSK-16`).
- [ ] Loopback/OAuth servers bind `127.0.0.1:0`/`[::1]:0` with CSPRNG tokens, `Host`/`Origin` checks, and immediate shutdown; local sockets/pipes enforce `0700`+`SO_PEERCRED` or user DACL+`PIPE_REJECT_REMOTE_CLIENTS` (`DSK-06`).
- [ ] Auto-updaters (`self_update`) verify cryptographic signatures against pinned keys before swap, `libloading` loads only verified immutable paths, and `wasmtime` plugins enforce fuel/memory caps + current `cargo audit` (`CVE-2026-115392`, `CVE-2026-115889`, `CVE-2026-115893`, `RUSTSEC-2026-0691`–`0693`) (`DSK-04`, `DSK-09`, `DSK-12`, `DSK-16`).
- [ ] Secrets use `#[serde(skip)]` in UI persistence, OS-native `keyring` vaults (no silent plaintext fallback), `secrecy::SecretString` / `zeroize`, and `PR_SET_DUMPABLE = 0` on Linux (`DSK-03`, `DSK-11`).
- [ ] Untrusted paths use `cap-std::fs::Dir` and reject Windows UNC drops; archives avoid `tokio-tar`/`astral-tokio-tar` and unpatched `tar`/`zip`; binary deserialization avoids unmaintained `bincode` and unchecked `rkyv`; `rustls` uses `aws-lc-rs`; builds use `--locked`, `overflow-checks = true`, `global-min-publish-age`, `cargo-auditable`, and `cargo audit` (`DSK-02`, `DSK-10`, `DSK-11`, `DSK-12`).
