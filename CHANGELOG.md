# Changelog

All notable changes to `sevia` are documented in this file.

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
