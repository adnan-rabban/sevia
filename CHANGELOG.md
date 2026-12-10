# Changelog

All notable changes to `sevia` are documented in this file.

## [1.1.0] - 2026-12-10

### Added
- Standalone pure-Rust native GUI desktop security pack (`skills/desktop-security/resources/stacks/rust-native.md`) covering `iced`, `egui`/`eframe`, `slint`, `gpui`, `gtk4-rs`, and `wry`/`tao` across 8 threat classes (`cap-std` filesystem confinement, `rustls-platform-verifier` + `aws-lc-rs`, archive Zip Slip/TARmageddon defense, `postcard`/checked `rkyv` deserialization, `Command::new()` argument arrays + `env_clear()`, keyring + `zeroize` secret lifecycle, WebView/loopback/URL-scheme hardening, and signed Ed25519 self-updaters + `cargo-auditable`), wired into `skills/desktop-security/SKILL.md` and `tests/validate_skills.py` (23 deep-dive resources total).
- 6 live OSV-tracked Rust crate baselines (`serde_json`, `tokio`, `rustls_webpki`, `quinn_proto`, `tar`, `zip`) in `skills/web-security/baselines.json` (15 Rust baselines total) and `scripts/check-baselines.mjs`, plus verified RustSec advisory summaries (including Dec 2026 `serde_json` `RUSTSEC-2026-0649/0650/0659`) and deprecation warnings for abandoned/unmaintained crates (`tokio-tar`, `astral-tokio-tar`, `bincode`).
- 6 zero-false-positive Rust heuristic red-flag rules across client guards:
  - `skills/desktop-security/scripts/desktop-guard.cjs` (15 → 19 rules): `rust_desktop_tls_invalid_certs`, `rust_desktop_command_shell`, `rust_desktop_rustls_ring`, `rust_desktop_rkyv_unchecked`, plus `rust_native` stack detection and Rust desktop entry points.
  - `skills/mobile-security/scripts/mobile-guard.cjs` (14 → 16 rules): `rust_ffi_rustls_ring` and `rust_ffi_rkyv_unchecked`.
- Section-aware `Cargo.toml` classification (`classifyCargoToml`) in `cli/doctor.mjs` and `cli/index.mjs` that routes pure-Rust GUI workspaces to `desktop`, Rust web backends to `web`, and dual-stack workspaces to both while ignoring `[dev-dependencies]`, plus `Desktop` detection in `npx sevia --doctor`.
- Expanded benchmark and CLI smoke coverage (`tests/benchmark_guard.mjs`: 75/75 contract rules with `0` false positives and `F1 = 1.00`; `tests/smoke_cli.mjs`: pure-Rust `iced` GUI, `[dev-dependencies]` isolation, and dual-stack workspace cases).

### Changed
- Deepened Rust security guidance across all 3 standalone skills without adding cross-skill dependencies:
  - `skills/web-security/resources/stacks/rust.md`: TARmageddon (`tokio-tar`/`astral-tokio-tar`), `zip` Zip Cloaking/SUID/symlink & `compress-tools` archive hardening, `serde_json::Value`/`RawValue` DoS & validation bypass (`RUSTSEC-2026-0649/0650`), `bincode` unmaintained migration (`postcard`/checked `rkyv`), Tokio async cancellation safety & `spawn_blocking`, `tower-http` `CorsLayer::permissive()`/`very_permissive()` guards, compile-time `Cargo.toml [lints]` anti-unsafe/anti-panic gates, `rustls-webpki`/`quinn-proto` TLS & QUIC baselines, Rust Edition 2024 `unsafe extern` / `#[unsafe(no_mangle)]` / `Command::env()`, Cargo `min-publish-age` + emergency override, `cargo-auditable`/`cargo-vet`, and offline `--locked --offline` CI builds.
  - `skills/web-security/resources/04-ai-llm-mcp-agentic.md`: added `wasmtime` sandbox currency guidance for recent WebAssembly runtime advisories (`RUSTSEC-2026-0639`, `RUSTSEC-2026-0644`).
  - `skills/mobile-security/resources/stacks/native-ffi-rust-cpp.md`: replaced unmaintained `bincode` (`RUSTSEC-2025-0141`) FFI example with bounded `postcard::from_bytes`, updated `#[no_mangle]` to Edition 2024 `#[unsafe(no_mangle)]`, and added `rkyv` `*_unchecked` soundness guidance.
  - `skills/desktop-security/resources/stacks/tauri.md`: synced `cap-std`, archive/unmaintained-`bincode`/checked-`rkyv`, `--locked --offline` CI, and `cargo-auditable` practices.
- Refreshed Node.js LTS runtime baselines in `skills/web-security/baselines.json` for the December 2026 security release (`CVE-2026-143941/143942/143943/143948/144275`).
- Added canonical repository/license attribution headers to `audit-guard.cjs`, `mobile-guard.cjs`, and `desktop-guard.cjs` while keeping `audit-guard.cjs` strictly at 40/40 rules (plus archive and zero-copy Rust entry-point detection).

## [1.0.2] - 2026-12-09

### Added
- Multi-stack evaluation corpus (`tests/corpus/`: 20 isolated vulnerable fixtures and 20 syntactically similar `safe_decoy` counterparts across Node, Python, and Go) and zero-dependency scorer (`tests/score_corpus.mjs`, `npm run test:corpus`) wired into `npm test` and CI.
- Contributor guide (`CONTRIBUTING.md`) and GitHub issue/PR templates (`.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/`).

### Changed
- Improved `skills/web-security/scripts/audit-guard.cjs` inventory accuracy while keeping `RED_FLAG_RULES` at 40 rules with `0%` false positives: added `os.getenv()` support to `py_fallback_secret`, bounded multi-line lookahead for `py_subprocess_shell_true`, `cors_wildcard_with_credentials`, and `js_postmessage_wildcard`, `export function` and `export const` Next.js App Router route detection, `cors_or_proxy_config`, `crypto_or_rng`, raw SQL, and `postMessage` entry points, default comment and test-file exclusion on `entry_points`, and priority-stratified round-robin truncation under `--max-entries`.
- Updated `tests/benchmark_guard.mjs` header to reflect all 69 contract rules and added multi-line safe fixtures.
- Hardened `.github/workflows/release.yml` with workflow-level `permissions: {}`, a dedicated Node 22 `verify` job (`npm test` + `npm pack --dry-run`), a Node 24 `publish` job using npm OIDC Trusted Publishing (`npm >= 11.5.1` without long-lived `NPM_TOKEN` or floating `npm@latest`), and automatic GitHub Release notes generated from `CHANGELOG.md`.

### Fixed
- Re-mapped `iframe_sandbox_scripts_same_origin` in `skills/web-security/scripts/audit-guard.cjs` from `WEB-01` to `WEB-05` to match `skills/web-security/SKILL.md`, with an explicit Pass 2 cross-origin falsification note.

## [1.0.1] - 2026-12-08

### Fixed
- Updated `README.md` asset image links to raw GitHub URLs so screenshots and banners render cleanly on `npmjs.com`.
- Replaced the slow `shields.io` workflow status badge with GitHub's native CI badge and switched the `skills.sh` badge to a stable status badge so both GitHub and `npmjs.com` render without broken or error badges.

## [1.0.0] - 2026-12-08

### Added
- Modular 3-skill architecture selectable via interactive TUI or CLI flags:
  - `web-security`: 44 rules (`SEC-01`–`SEC-37` + conditional `WEB-01`–`WEB-07`), 12 deep-dive resources (6 core modules + 6 conditional `resources/stacks/` modules including Rust PQC TLS, `unsafe` soundness, and Cargo cooldown guidance), `baselines.json` (with `freshness_policy`, `rustc_min` toolchain floor, and automated Node.js, Rust, Java/Maven, Python/PyPI, Go & PHP/Packagist OSV tracking), and zero-dependency `scripts/audit-guard.cjs` (attack-surface inventory, 40 heuristic `red_flags` leads with default test-file exclusion, and evidence validator).
  - `mobile-security`: 16 rules (`MOB-01`–`MOB-16`) with 5 composable 2-layer resources (`Android`, `iOS`, `React Native/Expo`, `Flutter`, and `Native FFI Rust/C++`) and standalone `scripts/mobile-guard.cjs` (14 heuristic `red_flags` leads, cross-OS `macos/` isolation).
  - `desktop-security`: 16 rules (`DSK-01`–`DSK-16`) with 5 composable 2-layer resources (`Windows`, `macOS`, `Linux`, `Electron`, and `Tauri v2`) and standalone `scripts/desktop-guard.cjs` (15 heuristic `red_flags` leads, cross-OS `ios/` isolation).
- Zero-dependency responsive CLI/TUI (`npx sevia`) with Arctic Cyan / Ice Blue adaptive Dark & Light themes, 9 IDE/agent presets, `--doctor` diagnostics, and multi-platform `inventory` / `validate` / `self-test` orchestration (`--platform auto|web|mobile|desktop|all`, `--fail-on-red-flags`).
- 12 native multi-agent plugin manifests (`Antigravity`, `Claude Code`, `Cursor`, `Codex`, `Gemini CLI`, `Cline`, `Kimi`, `Qoder`, `OMP`, `Universal .agents`, `root plugin.json`) and `skills.sh` compatibility.
- Automated baseline checker (`scripts/check-baselines.mjs`) and GitHub Actions workflows (`ci.yml`, `release.yml`, `check-baselines.yml`).
