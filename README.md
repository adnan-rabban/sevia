<p align="center">
  <img src="https://raw.githubusercontent.com/adnan-rabban/sevia/main/assets/banner.png" alt="sevia: Multi-Platform Security Skills for AI Coding Agents" width="100%" />
</p>

<h3 align="center">Security guardrails and offline audits for AI coding agents.</h3>

<p align="center">
  <strong>76 rules</strong> across 3 platforms &nbsp;&middot;&nbsp; <strong>23</strong> CI-verified deep-dive resources &nbsp;&middot;&nbsp; Zero dependencies &nbsp;&middot;&nbsp; 100% offline audit-guard
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/sevia"><img src="https://img.shields.io/npm/v/sevia?style=flat-square&color=cb3837&label=npm" alt="npm version" /></a>
  <a href="https://github.com/adnan-rabban/sevia/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/adnan-rabban/sevia/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white" alt="CI status" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Node.js-22%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js 22+" /></a>
  <a href="https://skills.sh/adnan-rabban/sevia"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fskills.sh%2Fapi%2Fbadge%2Fadnan-rabban%2Fsevia&style=flat-square" alt="Skills" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-f4c430?style=flat-square" alt="MIT license" /></a>
  <br />
  <a href="#platform-coverage-76-rules"><img src="https://img.shields.io/badge/OWASP-2025%20%7C%20API%202023%20%7C%20LLM%202026%20%7C%20ASVS%205.0%20%7C%20MASVS%20v2.1-0369A1?style=flat-square&logo=owasp&logoColor=white" alt="OWASP 2025, API 2023, LLM 2026, ASVS 5.0, MASVS v2.1" /></a>
  <a href="#platform-coverage-76-rules"><img src="https://img.shields.io/badge/Standards-2025%20CWE%20Top%2025%20%7C%20SLSA%20v1.2%20%7C%20SBOM%2FVEX%20%7C%20NIST%20SSDF-0F766E?style=flat-square" alt="2025 CWE Top 25, SLSA v1.2, SBOM/OpenVEX, NIST SSDF" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &nbsp;&middot;&nbsp;
  <a href="#platform-coverage-76-rules">Platforms</a> &nbsp;&middot;&nbsp;
  <a href="#structured-offline-audits-audit-guardcjs-mobile-guardcjs-desktop-guardcjs">Audit Guard</a> &nbsp;&middot;&nbsp;
  <a href="#before-vs-after">Before vs After</a> &nbsp;&middot;&nbsp;
  <a href="#modes--cli">Modes &amp; CLI</a>
</p>

## Quick Start

```bash
npx sevia
```

Pick your target platforms, scope (**Project** or **Global**), and AI coding agent, or install non-interactively:

```bash
npx sevia --skill web-security --target agents
npx sevia --skill all --target claude
npx sevia --doctor
```

<details>
<summary><strong>Alternative install methods (skills.sh, native agent plugins, manual)</strong></summary>

```bash
# skills.sh (open skills directory)
npx skills add adnan-rabban/sevia

# Claude Code plugin
/plugin marketplace add https://github.com/adnan-rabban/sevia
/plugin install sevia@sevia

# Antigravity plugin
agy plugin install https://github.com/adnan-rabban/sevia

# Gemini CLI extension
gemini extensions install https://github.com/adnan-rabban/sevia

# Codex plugin
codex plugin marketplace add adnan-rabban/sevia
codex plugin add sevia@sevia

# Cursor / Kimi Code plugin
/plugins install https://github.com/adnan-rabban/sevia

# Cline plugin
cline plugin install https://github.com/adnan-rabban/sevia.git

# Oh My Pi (omp) plugin
omp plugin marketplace add adnan-rabban/sevia
omp plugin install sevia@sevia

# Pi package
pi install git:github.com/adnan-rabban/sevia
```

**Manual:** Copy any folder from `skills/` (`web-security`, `mobile-security`, `desktop-security`) into `.agents/skills/` (project) or `~/.agents/skills/` (global).

</details>

## Platform Coverage (76 Rules)

`sevia` is a **preventive security guardrail** (`during` mode) and **structured offline auditor** (`after` mode) designed to **complement** SAST/SCA tools (such as Semgrep, CodeQL, Trail of Bits rulesets, and native lockfile scanners) by blocking insecure AI-generated patterns before they enter a diff. Rules split by runtime surface so your agent loads only the OS and stack packs your codebase uses: `web-security` covers backend and browser web code, while `mobile-security` and `desktop-security` cover client-side hardening across 23 `Tell / Why / Fix` deep-dive resources with checklists.

| Platform | Skill | Rules &amp; Standards | Key Surfaces Covered |
| :--- | :--- | :--- | :--- |
| **Web (Backend &amp; Browser)** | **`web-security`** | `SEC-01`–`SEC-37` + conditional `WEB-01`–`WEB-07` *(OWASP 2025 / API 2023 / LLM 2026 / ASI 2026 / ASVS 5.0 `L1`–`L3` / 2025 CWE Top 25 / SLSA `v1.2` / NIST SSDF)* | 6 core surface modules + 6 conditional stack packs (**Node/Next.js/Supabase/Firebase/Payments**, **Python**, **Go**, **PHP/Laravel**, **Rust**, **Java/Spring**): JWT (`kid`/`jku`), OAuth RFC 9700/Pre-ATO, Passkeys/WebAuthn, SAML, KMS DEK/KEK key rotation &amp; AAD, multi-tenant pools, `API9`/`API10` &amp; strict `Content-Type`, GraphQL/gRPC/SSE, connect-time SSRF/PDF, H2 single-packet races, Web Cache Poisoning/WCD, reverse proxy &amp; subdomain takeover, `CWE-117` log forging, MCP OAuth 2.1/RFC 8707 &amp; `ASI06` memory/sandbox isolation (`wasmtime`, `SP 800-218A`), Rust TARmageddon/Zip Cloaking/Edition 2024/`cargo-auditable`/async cancellation/compile-time lints, CI/CD OIDC + SLSA `v1.2` Build/Source + `gh`/`cosign` deploy verification + CycloneDX/SPDX/OpenVEX, mXSS/Trusted Types/CSPT/XS-Leaks, `baselines.json`, and `audit-guard.cjs` |
| **Mobile (Client)** | **`mobile-security`** | `MOB-01`–`MOB-16` *(OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2 &amp; Mobile Top 10:2024 / CWE)* | Composable 2-layer OS + stack packs (5 resources) + standalone `mobile-guard.cjs`: **Android 10–17** (Keystore StrongBox/`ML-DSA`, `ContentProvider` SQLi &amp; `DISPLAY_NAME` traversal, `FileProvider`, `IntentSanitizer`, Android 14+ Java &amp; Android 17 native DCL `System.load()` `setReadOnly()`, default CT, `ACCESS_LOCAL_NETWORK`, `AuthTabIntent`, Dynamic App Links, Play Integrity `appAccessRiskVerdict`/`Device Recall`, `CredentialManager`), **iOS 18/26/27+** (`FileProtectionType.complete`, Keychain uninstall guard, `CryptoKit` PQC `ML-KEM`, MIE/EMTE Enhanced Security, `AppIntent` `.requiresLocalDeviceAuthentication`, App Attest `signCount`, `os.Logger`), **Expo/React Native** (CNG plugins, Metro RCE &amp; `react-native-webview` `injectedJavaScriptObject`, `expo-updates` signing, `redux-persist`/Zustand traps), **Flutter** (`dart:io` BoringSSL, v10&rarr;v11 storage, `pub` Zip-Slip/`file_picker` CVEs, release `print()` leaks), and **Rust/C++ NDK FFI &amp; Tauri Mobile v2** (`rustls-platform-verifier`, `catch_unwind`, bounded `postcard`/checked `rkyv`, 16 KB ELF alignment, Tauri v2 plugins `scopeRedirects`) |
| **Desktop (Client)** | **`desktop-security`** | `DSK-01`–`DSK-16` *(OWASP Desktop Top 10 `DA1`–`DA10` / CWE Top 25 / NIST SSDF / SLSA `v1.2`)* | Composable 2-layer OS + framework packs (6 resources) + standalone `desktop-guard.cjs`: **Windows 11** (`24H2`–`26H2` Administrator Protection, per-user DPAPI &amp; App-Bound Encryption, clipboard/Recall concealment, Named Pipe squatting/SQOS, WebView2 `AddHostObjectToScript`/env scrubbing, `BatBadBut` &amp; toast injection, `ProcessImageLoadPolicy`, elevated reparse-point LPE + `GetFinalPathNameByHandleW`, Azure Artifact Signing, MotW), **macOS 15/26/27+** (Sequoia+ notarization, Tahoe/M5 `MIE`/`EMTE`, Data Protection Keychain, `.pkg` root TOCTOU, XPC `setCodeSigningRequirement`, Sparkle 2 EdDSA &amp; 2026 advisories, pasteboard/screen privacy), **Linux** (Wayland/Flatpak/Portal 2026 escapes, Polkit `system-bus-name`, `SO_PEERCRED`/abstract sockets, `prctl(PR_SET_DUMPABLE, 0)`, `Landlock`/`seccomp-bpf`, ELF `Full RELRO`, Wails advisories), **Electron** (`@electron/fuses`, `contextBridge` `_event` strip, CDP `--remote-debugging-port`, `will-download` &amp; `onHeadersReceived`, `asarUnpack` gap, 2026 advisories), **Tauri v2** (`capabilities`, `assetProtocol`, Isolation Pattern, `tauri-plugin-sql`/store traps, `scopeRedirects`, Windows `WEBVIEW2_*` scrubbing, Ed25519 updater), and **Pure-Rust Native GUIs** (`iced`, `egui`, `slint`, `gpui`, `gtk4-rs`, `wry`/`tao`: Workspace Trust, `cap-std`, archive/Wasmtime hardening, `Command::new()` + `--`, keyring + `zeroize`) |

## Structured Offline Audits (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`)

Generic AI security reviews often flood teams with speculative `CRITICAL` warnings. Each `sevia` skill ships its own standalone, zero-dependency, **100% offline** companion script (`audit-guard.cjs` for web, `mobile-guard.cjs` for mobile, `desktop-guard.cjs` for desktop), orchestrated automatically via `npx sevia`:

1. **Attack-surface &amp; heuristic red-flag mapping:** `npx sevia inventory .` auto-detects project platforms (`--platform auto|web|mobile|desktop|all`, including section-aware `Cargo.toml` classification for Rust web, mobile FFI, and pure-Rust GUI workspaces), catalogs entry points across 6 backend stacks plus Android/iOS/Expo/Flutter/Electron/Tauri/pure-Rust GUI/Windows/macOS/Linux (skipping comment lines and test/fixture files by default unless `--include-tests` is passed, and applying priority-stratified truncation on large repos), flags deterministic `red_flags` mapped to `SEC-XX`/`WEB-XX`/`MOB-XX`/`DSK-XX` (101 contract rules with inline comment stripping and bounded multi-line call lookahead), and supports `--fail-on-red-flags` (exits `2` when heuristic leads are found for lightweight CI gating). `red_flags` are fast triage leads requiring Pass 2 falsification, not a replacement for AST/taint SAST or live lockfile audits (`npm audit`, `pip-audit`, `govulncheck`, `composer audit`, `cargo audit`).
2. **4-Link Exploit Trace:** Every `EXPLOITABLE` finding requires `entry_point` &rarr; `data_flow` &rarr; `failed_control` &rarr; `impact` fields and a two-pass falsification review.
3. **Strict triage buckets:** Findings are separated into `EXPLOITABLE`, `UNVERIFIED` (missing runtime/config proof, no severity score), and `HARDENING` (defense-in-depth).
4. **Offline schema &amp; location validation:** `npx sevia validate findings.json --root .` checks that required evidence fields are populated, rule IDs are valid (`--platform auto|web|mobile|desktop`), and every `file:line` exists on disk. It validates structure and locations rather than proving exploitability; final falsification remains the reviewer's responsibility.
5. **Coverage report:** every `inventory` run returns a `coverage` block listing skipped directories (`vendor`, `build`, `.<agent>/skills`, ...), oversize/unreadable files, file/line truncation limits, and source languages the guard does not scan (Ruby, C#, Kotlin, Terraform, ...). `coverage.complete: false` means an empty result is not a clean result.

## Before vs After

Illustrative comparison of one vulnerable module, audited and remediated without `sevia` vs with `sevia`.

### 1. Web Backend & Browser (`web-security`)

| Without `sevia` | With `sevia` |
| :---: | :---: |
| <img src="https://raw.githubusercontent.com/adnan-rabban/sevia/main/assets/before-web.png" alt="Web security without sevia" width="100%" /> | <img src="https://raw.githubusercontent.com/adnan-rabban/sevia/main/assets/after-web.png" alt="Web security with sevia" width="100%" /> |

```text
Without sevia (illustrative):
  - Ships fallback JWT secrets or trusts client-supplied `price` / `userId`
  - Floods reviews with speculative "CRITICAL" alerts lacking exploit paths

With sevia (illustrative):
  - Enforces DAL ownership predicates, atomic concurrency, strict DTOs, and WEB-01..07 guards
  - Separates structured [EXPLOITABLE] traces from [UNVERIFIED] leads and [HARDENING] notes
```

### 2. Mobile & Desktop Clients (`mobile-security` & `desktop-security`)

| Without `sevia` | With `sevia` |
| :---: | :---: |
| <img src="https://raw.githubusercontent.com/adnan-rabban/sevia/main/assets/before-client.png" alt="Mobile and desktop security without sevia" width="100%" /> | <img src="https://raw.githubusercontent.com/adnan-rabban/sevia/main/assets/after-client.png" alt="Mobile and desktop security with sevia" width="100%" /> |

- **Mobile:** Replaces plaintext `AsyncStorage`/`redux-persist`/`get_storage`/`hive` with hardware Keychain/Keystore vaults, enforces Android 14+ DCL `setReadOnly()` and `ContentProvider`/`IntentSanitizer` safety, iOS `FileProtectionType.complete` + uninstall sentinel, Expo OTA code signing, Flutter `dart:io` TLS adapters, and Rust/C++ FFI panic/OOM containment.
- **Desktop:** Locks down Electron Fuses/ASAR + `contextBridge` `_event` stripping + 2026 IPC advisories, Tauri v2 `capabilities` + `assetProtocol` + `WEBVIEW2` scrubbing, pure-Rust native GUIs (`iced`/`egui`/`slint`/`gpui`/`gtk4-rs`/`wry` with `cap-std`, archive hardening, `Command::new()` + `env_clear()`, and `zeroize`), Windows Named Pipes/reparse-point LPE/`ProcessImageLoadPolicy`, macOS Data Protection Keychain/`.pkg` TOCTOU/XPC, and Linux Flatpak/Polkit/`SO_PEERCRED`/`prctl`.

## Modes & CLI

| Mode / Command | Behavior |
| :--- | :--- |
| **`during` mode** *(default)* | Preventive coding guardrail so vulnerabilities never enter the diff; closes with the Adaptive Delivery Gate (3-line compact gate for small edits, full 5-block gate for auth/payment/AI/multi-file changes). |
| **`after` mode** *(read-only audit)* | Runs attack-surface inventory, two-pass discovery + adversarial falsification, and waits for your approval before editing code. |
| `npx sevia inventory [path]` | Maps attack-surface entry points, `coverage` gaps, and heuristic `red_flags` (`--platform auto\|web\|mobile\|desktop\|all`, `--fail-on-red-flags`, `--max-entries`, `--max-red-flags`, `--max-files`, `--include-tests`). |
| `npx sevia validate <file>` | Validates structured findings JSON against evidence rules and `--root` file/line bounds (`--platform auto\|web\|mobile\|desktop`). Rejects blank or comment-only locations and placeholder exploit traces; warns when locations are unverified (no `--root`), and `--require-root` turns that into an error. |
| `npx sevia self-test` | Runs built-in unit tests across all three standalone offline guard scripts (`web`, `mobile`, `desktop`). |
| `npx sevia --doctor` | Read-only stack detection and installed skills diagnostics. |
| `npx sevia --update` / `--uninstall` | Safely replaces or removes installed skill directories. Only folders sevia installed (`.sevia.json` marker, or the legacy sevia banner in `SKILL.md`) are touched; pass `--force` to overwrite or remove a same-named skill from another source. |

## Credits

Skill architecture (`during`/`after` modes, tiered rule gates, Delivery Gate, and multi-agent distribution) was inspired by [**anti-slop**](https://github.com/miqdadbadjuber/anti-slop) by <a href="https://github.com/miqdadbadjuber"><img src="https://github.com/miqdadbadjuber.png?size=48" width="20" height="20" align="absmiddle" alt="Miqdad Badjuber" />&nbsp;**Miqdad Badjuber** (`@miqdadbadjuber`)</a>.

## License

Released under the [MIT License](LICENSE).
