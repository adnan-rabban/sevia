# Changelog

All notable changes to `sevia` are documented in this file.

## [1.0.0] - 2026-12-05

### Added
- Modular 3-skill architecture selectable via interactive TUI or CLI flags:
  - `web-security`: 44 rules (`SEC-01`–`SEC-37` + conditional `WEB-01`–`WEB-07`), 7 deep-dive resources, `baselines.json`, and zero-dependency `scripts/audit-guard.cjs`.
  - `mobile-security`: 16 rules (`MOB-01`–`MOB-16`) for iOS, Android, React Native, Expo, and Flutter clients.
  - `desktop-security`: 16 rules (`DSK-01`–`DSK-16`) for Electron, Tauri, and OS-level desktop hardening on Windows, macOS, and Linux.
- Zero-dependency responsive CLI/TUI (`npx sevia`) with Arctic Cyan / Ice Blue adaptive Dark & Light themes, 9 IDE/agent presets, `--doctor` diagnostics, and direct `inventory` / `validate` / `self-test` subcommands.
- 12 native multi-agent plugin manifests (`Antigravity`, `Claude Code`, `Cursor`, `Codex`, `Gemini CLI`, `Cline`, `Kimi`, `Qoder`, `OMP`, `Universal .agents`, `root plugin.json`) and `skills.sh` compatibility.
- Automated baseline checker (`scripts/check-baselines.mjs`) and GitHub Actions workflows (`ci.yml`, `release.yml`, `check-baselines.yml`).
