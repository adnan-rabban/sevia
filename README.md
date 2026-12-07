<p align="center">
  <img src="assets/banner.png" alt="sevia: Multi-Platform Security Skills for AI Coding Agents" width="100%" />
</p>

<h3 align="center">Preventive security guardrails and structured offline audits for AI coding agents.</h3>

<p align="center">
  <strong>76 rules</strong> across 3 platforms &nbsp;&middot;&nbsp; Zero dependencies &nbsp;&middot;&nbsp; 100% offline audit-guard
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/sevia"><img src="https://img.shields.io/npm/v/sevia?style=flat-square&color=cb3837&label=npm" alt="npm version" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Node.js-22%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js 22+" /></a>
  <a href="https://skills.sh/adnan-rabban/sevia"><img src="https://skills.sh/b/adnan-rabban/sevia?style=flat-square" alt="skills.sh" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-f4c430?style=flat-square" alt="MIT license" /></a>
  <br />
  <a href="#platform-coverage-76-rules"><img src="https://img.shields.io/badge/OWASP-2025%20%7C%20LLM%202026%20%7C%20ASVS%205.0%20%7C%20MASVS%20v2.1-0369A1?style=flat-square&logo=owasp&logoColor=white" alt="OWASP 2025, LLM 2026, ASVS 5.0, MASVS v2.1" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &nbsp;&middot;&nbsp;
  <a href="#platform-coverage-76-rules">Platforms</a> &nbsp;&middot;&nbsp;
  <a href="#structured-offline-audits-audit-guardcjs">Audit Guard</a> &nbsp;&middot;&nbsp;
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

`sevia` splits security rules by runtime surface so your agent loads only the guardrails your codebase needs: `web-security` covers backend and browser web code, while `mobile-security` and `desktop-security` cover client-side hardening. Architecture stays yours; insecure shortcuts never ship.

| Platform | Skill | Rules &amp; Standards | Key Surfaces Covered |
| :--- | :--- | :--- | :--- |
| **Web (Backend &amp; Browser)** | **`web-security`** | `SEC-01`–`SEC-37` + conditional `WEB-01`–`WEB-07` *(OWASP 2025 / LLM 2026 / ASVS 5.0)* | Node.js, Python, Go, PHP/Laravel, Rust, Java; auth/OAuth/BOLA, SSRF, payments, AI/LLM/MCP, Docker/CI, Next.js/Supabase/Firebase, browser UI guards, 12 deep-dive resources, `baselines.json`, and `audit-guard.cjs` |
| **Mobile (Client)** | **`mobile-security`** | `MOB-01`–`MOB-16` *(OWASP MASVS v2.1 / MASTG v2)* | Android, iOS, Expo/React Native, Flutter, Rust/C++ FFI; Keychain/Keystore vaults, `network_security_config`, SPKI pinning, Play Integrity / App Attest, tapjacking/task hijacking, WebViews, deep links + 5 composable OS &amp; stack resources |
| **Desktop (Client)** | **`desktop-security`** | `DSK-01`–`DSK-16` | Electron, Tauri, and OS-level desktop hardening (Windows, macOS, Linux); renderer/IPC isolation, Electron Fuses &amp; ASAR integrity, Flatpak/Snap/macOS sandboxing, DPAPI/Keychain/libsecret, code signing &amp; auto-updaters + 5 composable OS &amp; stack resources |

## Structured Offline Audits (`audit-guard.cjs`)

Generic AI security reviews often flood teams with speculative `CRITICAL` warnings. `sevia` ships a zero-dependency, **100% offline** companion script (`audit-guard.cjs`) that structures audit output before reporting:

1. **Attack-surface &amp; heuristic red-flag mapping:** `npx sevia inventory .` catalogs HTTP routes (Node.js, Python, Go, PHP, Rust, Java), handlers, auth boundaries, and single-line heuristic `red_flags` mapped to `SEC-XX`/`WEB-XX` (skipping test/fixture files by default unless `--include-tests` is passed), and detects whether the conditional `WEB-01`–`WEB-07` browser pack should activate. `red_flags` are fast triage leads requiring Pass 2 falsification—not a replacement for AST/taint SAST or live dependency audits (`npm audit`, `pip-audit`, `govulncheck`, `composer audit`, `cargo audit`).
2. **4-Link Exploit Trace:** Every `EXPLOITABLE` finding requires `entry_point` &rarr; `data_flow` &rarr; `failed_control` &rarr; `impact` fields and a two-pass falsification review.
3. **Strict triage buckets:** Findings are separated into `EXPLOITABLE`, `UNVERIFIED` (missing runtime/config proof, no severity score), and `HARDENING` (defense-in-depth).
4. **Offline schema &amp; location validation:** `npx sevia validate findings.json --root .` checks that required evidence fields are populated, rule IDs are valid, and every `file:line` exists on disk. It validates structure and locations rather than proving exploitability; final falsification remains the reviewer's responsibility.

## Before vs After

Illustrative comparison of one vulnerable module, audited and remediated without `sevia` vs with `sevia`.

### 1. Web Backend & Browser (`web-security`)

| Without `sevia` | With `sevia` |
| :---: | :---: |
| <img src="assets/before-web.png" alt="Web security without sevia" width="100%" /> | <img src="assets/after-web.png" alt="Web security with sevia" width="100%" /> |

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
| <img src="assets/before-client.png" alt="Mobile and desktop security without sevia" width="100%" /> | <img src="assets/after-client.png" alt="Mobile and desktop security with sevia" width="100%" /> |

- **Mobile:** Replaces `AsyncStorage`/plaintext secrets with hardware Keychain/Keystore vaults, cert pinning, and Android `network_security_config`.
- **Desktop:** Locks down Electron Fuses/ASAR, Tauri v2 capabilities, OS sandboxing, and signed auto-updates.

## Modes & CLI

| Mode / Command | Behavior |
| :--- | :--- |
| **`during` mode** *(default)* | Preventive coding guardrail so vulnerabilities never enter the diff; closes with the Adaptive Delivery Gate (3-line compact gate for small edits, full 5-block gate for auth/payment/AI/multi-file changes). |
| **`after` mode** *(read-only audit)* | Runs attack-surface inventory, two-pass discovery + adversarial falsification, and waits for your approval before editing code. |
| `npx sevia inventory [path]` | Maps attack-surface entry points and heuristic `red_flags` (`--max-entries`, `--max-red-flags`, `--include-tests`). |
| `npx sevia validate <file>` | Validates structured findings JSON against evidence rules and `--root` file/line bounds. |
| `npx sevia self-test` | Runs built-in `audit-guard.cjs` unit tests offline. |
| `npx sevia --doctor` | Read-only stack detection and installed skills diagnostics. |
| `npx sevia --update` / `--uninstall` | Safely replaces or removes installed skill directories. |

## Credits

Skill architecture (`during`/`after` modes, tiered rule gates, Delivery Gate, and multi-agent distribution) was inspired by [**anti-slop**](https://github.com/miqdadbadjuber/anti-slop) by <a href="https://github.com/miqdadbadjuber"><img src="https://github.com/miqdadbadjuber.png?size=48" width="20" height="20" align="absmiddle" alt="Miqdad Badjuber" />&nbsp;**Miqdad Badjuber** (`@miqdadbadjuber`)</a>.

## License

Released under the [MIT License](LICENSE).
