<p align="center">
  <img src="https://raw.githubusercontent.com/adnan-rabban/sevia/main/assets/banner.png" alt="sevia: Multi-Platform Security Skills for AI Coding Agents" width="100%" />
</p>

<h3 align="center">Security guardrails and offline audits for AI coding agents.</h3>

<p align="center">
  <strong>108 security rules</strong> across Web, Mobile, Desktop, Cloud &amp; Database &nbsp;&middot;&nbsp; <strong>51</strong> deep-dive playbooks &nbsp;&middot;&nbsp; <strong>5</strong> offline guards &nbsp;&middot;&nbsp; Zero dependencies
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/sevia"><img src="https://img.shields.io/npm/v/sevia?style=flat-square&color=cb3837&label=npm" alt="npm version" /></a>
  <a href="https://github.com/adnan-rabban/sevia/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/adnan-rabban/sevia/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white" alt="CI status" /></a>
  <a href="package.json"><img src="https://img.shields.io/badge/Node.js-22%2B-339933?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js 22+" /></a>
  <a href="https://skills.sh/adnan-rabban/sevia"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fskills.sh%2Fapi%2Fbadge%2Fadnan-rabban%2Fsevia&style=flat-square" alt="Skills" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-f4c430?style=flat-square" alt="MIT license" /></a>
  <br />
  <a href="#platform-coverage-108-rules"><img src="https://img.shields.io/badge/OWASP-2025%20%7C%20API%202023%20%7C%20LLM%202026%20%7C%20ASVS%205.0%20%7C%20MASVS%20v2.1%20%7C%20K8s-0369A1?style=flat-square&logo=owasp&logoColor=white" alt="OWASP 2025, API 2023, LLM 2026, ASVS 5.0, MASVS v2.1, K8s" /></a>
  <a href="#platform-coverage-108-rules"><img src="https://img.shields.io/badge/Standards-2026%20CWE%20Top%2025%20%7C%20CIS%20%7C%20SLSA%20v1.2%20%7C%20NIST%20SSDF%20%7C%20UU%20PDP%20%2F%20GDPR-0F766E?style=flat-square" alt="2026 CWE Top 25, CIS, SLSA v1.2, NIST SSDF, UU PDP / GDPR" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &nbsp;&middot;&nbsp;
  <a href="#platform-coverage-108-rules">Platforms</a> &nbsp;&middot;&nbsp;
  <a href="#structured-offline-audits-audit-guardcjs-mobile-guardcjs-desktop-guardcjs-cloud-guardcjs-data-guardcjs">Audit Guard</a> &nbsp;&middot;&nbsp;
  <a href="#before-vs-after">Before vs After</a> &nbsp;&middot;&nbsp;
  <a href="#modes--cli">Modes &amp; CLI</a> &nbsp;&middot;&nbsp;
  <a href="#upgrading-from-v1x-to-v200">Upgrading</a>
</p>

## Quick Start

```bash
npx sevia
```

Pick your target platforms, scope (**Project** or **Global**), and AI coding agent, or install non-interactively:

```bash
npx sevia --skill sevia-web-security --target agents
npx sevia --skill all --target claude
npx sevia --doctor
# Hardened / pinned invocation (zero npm lifecycle scripts + post-install drift check)
npx --ignore-scripts sevia@<version> --skill all --target agents
npx sevia --doctor --strict
```

Releases publish via npm OIDC Trusted Publishing (verify with `npm audit signatures`; see [SECURITY.md](SECURITY.md) for supply-chain verification and baseline governance).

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

**Manual:** Copy any folder from `skills/` (`sevia-web-security`, `sevia-mobile-security`, `sevia-desktop-security`, `sevia-cloud-security`, `sevia-data-security`) into `.agents/skills/` (project) or `~/.agents/skills/` (global).

</details>

## Platform Coverage (108 Rules)

`sevia` is a **preventive security guardrail** (`during` mode) and **structured offline auditor** (`after` mode) designed to **complement** SAST/SCA/IaC tools (such as Semgrep, CodeQL, Trivy, Checkov, and native lockfile scanners) by blocking insecure AI-generated patterns before they enter a diff. Rules split by runtime surface so your agent loads only the OS and stack packs your codebase uses across 51 `Tell / Why / Fix` deep-dive resources with checklists and 5 platform `baselines.json` files.

| Platform | Skill | Rules &amp; Standards | Key Surfaces Covered |
| :--- | :--- | :--- | :--- |
| **Web (Backend &amp; Browser)** | **`sevia-web-security`** | `SEC-01`–`SEC-37` + conditional `WEB-01`–`WEB-07` *(OWASP 2025 / API 2023 / LLM 2026 / ASI 2026 / AST01–AST10 / ASVS 5.0 `L1`–`L3` / 2026 CWE Top 25 / SLSA `v1.2` / NIST SSDF)* | 6 core surface modules + 7 conditional stack packs (**Next.js/Supabase/Firebase/Payments**, **Vite/Astro/Nuxt/SvelteKit/React Router/TanStack Start/SolidStart/Qwik**, **Python**, **Go**, **PHP/Laravel**, **Rust**, **Java/Spring**) + 3 conditional domain packs (**E-Commerce Anti-Abuse/PCI-DSS 4.0.1**, **B2B Client IAM/SCIM/OIDC BCL/CAEP**, **Fintech Ledgers/SCA/FAPI 2.0**): JWT (`kid`/`jku`), OAuth RFC 9700/Pre-ATO, Passkeys/WebAuthn, SAML, KMS DEK/KEK key rotation &amp; AAD, multi-tenant pools, `API9`/`API10` &amp; strict `Content-Type`, GraphQL/gRPC/SSE, connect-time SSRF/PDF, quarantine-bucket uploads, H2 single-packet races, Node.js runtime sinks, Web Cache Poisoning/WCD, reverse proxy &amp; subdomain takeover, `CWE-117` log forging, MCP OAuth 2.1/RFC 8707 &amp; `ASI06` memory/sandbox isolation (`wasmtime`, `SP 800-218A`), Rust TARmageddon/Zip Cloaking/Edition 2024/`cargo-auditable`/async cancellation/compile-time lints, CI/CD OIDC + SLSA `v1.2` Build/Source + `gh`/`cosign` deploy verification + CycloneDX/SPDX/OpenVEX, mXSS/Trusted Types/CSPT/XS-Leaks, `baselines.json`, and `audit-guard.cjs` |
| **Mobile (Client)** | **`sevia-mobile-security`** | `MOB-01`–`MOB-16` *(OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2 &amp; Mobile Top 10:2024 / CWE)* | Composable 2-layer OS + 5 stack + 3 domain packs (10 resources) + `baselines.json` + standalone `mobile-guard.cjs`: **Android 10–17** (Keystore StrongBox/`ML-DSA`, `ContentProvider` SQLi &amp; `DISPLAY_NAME` traversal, `FileProvider`, `IntentSanitizer`, Android 14+ Java &amp; Android 17 native DCL `System.load()` `setReadOnly()`, default CT, `ACCESS_LOCAL_NETWORK`, `AuthTabIntent`, Dynamic App Links, Play Integrity `appAccessRiskVerdict`/`Device Recall`, `CredentialManager`, FCM/QR/NFC/BLE/`LiteRT`), **iOS 18/26/27+** (`FileProtectionType.complete`, Keychain uninstall guard, `CryptoKit` PQC `ML-KEM`, MIE/EMTE Enhanced Security, `AppIntent` `.requiresLocalDeviceAuthentication`, App Attest `signCount`, `os.Logger`, APNs `UNNotificationServiceExtension`/CoreNFC/CoreBluetooth/`CoreML` `.mlmodelkey`), **Expo/React Native** (CNG plugins, Metro RCE &amp; `react-native-webview` `injectedJavaScriptObject`, `expo-updates` signing, `redux-persist`/Zustand traps), **Flutter** (`dart:io` BoringSSL, v10&rarr;v11 storage, `pub` Zip-Slip/`file_picker` CVEs, release `print()` leaks), **Kotlin Multiplatform** (Ktor `OkHttp`/`Darwin` vs `CIO`, `expect`/`actual` vaults, `SQLDelight`+SQLCipher), **Ionic/Capacitor** (`CVE-2026-103922`, `capacitor.config.*`, `@CapacitorPlugin`), **Rust/C++ NDK FFI &amp; Tauri Mobile v2**, plus conditional domain packs (**Fintech/KYC**, **Offline-First/MDM/SQLCipher/Fastlane**, **Super-App Mini-App Bridges &amp; Shorebird/Signed OTA**) |
| **Desktop (Client)** | **`sevia-desktop-security`** | `DSK-01`–`DSK-16` *(OWASP Desktop Top 10 `DA1`–`DA10` / CWE Top 25 / NIST SSDF / SLSA `v1.2`)* | Composable 2-layer OS + 7 framework + 1 domain pack (11 resources) + `baselines.json` + standalone `desktop-guard.cjs`: **Windows 11** (`24H2`–`26H2` Administrator Protection, per-user DPAPI &amp; App-Bound Encryption, clipboard/Recall concealment, Named Pipe squatting/SQOS, WebView2 `AddHostObjectToScript`/env scrubbing, `BatBadBut` &amp; toast injection, `ProcessImageLoadPolicy`, elevated reparse-point LPE + `GetFinalPathNameByHandleW`, Azure Artifact Signing, MotW), **macOS 15/26/27+** (Sequoia+ notarization, Tahoe/M5 `MIE`/`EMTE`, Data Protection Keychain, `.pkg` root TOCTOU, XPC `setCodeSigningRequirement`, Sparkle 2 EdDSA &amp; 2026 advisories, pasteboard/screen privacy), **Linux** (Wayland/Flatpak/Portal 2026 escapes, Polkit `system-bus-name`, `SO_PEERCRED`/abstract sockets, `prctl(PR_SET_DUMPABLE, 0)`, `Landlock`/`seccomp-bpf`, ELF `Full RELRO`), **Electron** (`@electron/fuses`, `contextBridge` `_event` strip, CDP `--remote-debugging-port`, `will-download` &amp; `onHeadersReceived`, `asarUnpack` gap, 2026 advisories), **Tauri v2** (`capabilities`, `assetProtocol`, Isolation Pattern, `tauri-plugin-sql`/store traps, `scopeRedirects`, Windows `WEBVIEW2_*` scrubbing, Ed25519 updater), **Pure-Rust Native GUIs** (`iced`, `egui`, `slint`, `gpui`, `gtk4-rs`, `wry`/`tao`), **.NET Desktop** (WPF/WinUI 3/Avalonia `BinaryFormatter`/`TypeNameHandling`/`XamlReader.Load`, `ArgumentList`, Velopack), **Qt 6** (`QtWebEngine`, `QWebChannel`, QML `qrc:/`, `QProcess`, `QtKeychain`), **Wails (Go)** (`CVE-2026-136628`, `CVE-2026-34157`, `GHSA-c8qg-xhgr-798r`, `os.OpenRoot`, `AssetServer` CSP), **Python/JVM Desktop** (`PySide6`/`PyQt6`/`Tkinter`/`PyInstaller`, `JavaFX`/`Swing`/`Compose Desktop`/`JCEF`/`jpackage`), plus **Local AI &amp; Desktop MCP** (`.mcp.json` Workspace Trust, `Ollama` `0.0.0.0`/`OLLAMA_ORIGINS` DNS rebinding, `ASI01`/`ASI05`, `~/.ssh`/`~/.aws` exfil containment) |
| **Cloud, Containers &amp; IaC** | **`sevia-cloud-security`** | `CLD-01`–`CLD-16` *(OWASP K8s Top 10 `K01`–`K10` / NSA-CISA / CIS Benchmarks / MITRE ATT&amp;CK / SLSA `v1.2` / NIST SSDF)* | Composable 2-layer Cloud + IaC + Multi-Cloud + CI/CD packs (6 resources) + `baselines.json` + standalone `cloud-guard.cjs`: **IAM &amp; Secrets** (least-privilege policies, OIDC/IRSA/Pod Identity/Workload Identity with exact `sub` &amp; immutable repo ID pinning, confused-deputy `ExternalId`/`SourceAccount`, **IMDSv2** `http_tokens = "required"`, KMS CMEK rotation, External Secrets Operator), **Network, Storage &amp; Serverless** (S3/GCS/Azure public-access blocks, encryption at rest, admin/DB `0.0.0.0/0` SG/firewall &amp; Compose DB port bans, private RDS/EKS, Lambda Function URL `AWS_IAM` &amp; event validation, PrivateLink, immutable CloudTrail &amp; VPC Flow Logs), **Kubernetes &amp; Containers** (PSS `restricted`, `/var/run/docker.sock`, sensitive `hostPath` &amp; host-namespace bans, RBAC least privilege, `cluster-admin` &amp; `automountServiceAccountToken: false`, default-deny `NetworkPolicy`, retired `ingress-nginx` CVEs &rarr; Gateway API, Kyverno/OPA/`ValidatingAdmissionPolicy`, Cosign `@sha256:` distroless images, `runc`/Helm v4 advisories), **Terraform / OpenTofu / Pulumi / CDK / Bicep / Serverless** (OpenTofu client-side state &amp; plan encryption, `ephemeral` + `password_wo`, `.terraform.lock.hcl` &amp; 40-char SHA modules, plan-vs-apply OIDC separation), **GCP &amp; Azure Multi-Cloud** (GCP WIF/GKE/Cloud Run/GCS, Azure Managed Identity/Key Vault RBAC &amp; purge protection/AKS/Bicep), and **CI/CD &amp; GitOps** (GitHub Actions `pull_request_target` / `workflow_run` / `run:` script injection / 40-char SHA pinning against `tj-actions` CVEs, GitLab rootless builds, ArgoCD `AppProject` / Flux tenant isolation, ephemeral runners) |
| **Database &amp; Privacy-by-Code** | **`sevia-data-security`** | `DAT-01`–`DAT-16` *(CIS Database Benchmarks / NIST Privacy Framework / UU PDP Law No. 27/2022 &amp; PP 33/2026 / GDPR / PCI-DSS 4.0.1 / CWE Top 25 / NIST SSDF)* | Composable 2-layer Data-Plane + Migrations + Warehouses/Streaming + Privacy packs (6 resources) + `baselines.json` + standalone `data-guard.cjs`: **PostgreSQL / MySQL / SQL Server** (`pg_hba.conf` `hostssl` + `scram-sha-256`, `SECURITY DEFINER` pinned `search_path` &amp; `public` schema lock, `FORCE ROW LEVEL SECURITY` + `security_invoker` views, banning `local_infile`/`secure_file_priv=""`/`COPY PROGRAM`/`xp_cmdshell`/`plpythonu`, `pgaudit`, 2026 PG/MySQL CVEs), **NoSQL, Cache, Search &amp; Vector DBs** (Redis/Valkey `protected-mode`, private bind, per-app ACLs denying Lua `EVAL`/`CONFIG` against `CVE-2025-49844`/`CVE-2026-125944`, MongoDB `authorization: enabled`/`javascriptEnabled: false`/CSFLE `$jsonSchema` against `CVE-2026-82067`/`114653`/`120805`, Elasticsearch/OpenSearch security, Vector DB `tenant_id` pre-filters), **Encryption, Backups &amp; Audit** (`sslmode=verify-full`/`VERIFY_IDENTITY`, app AEAD + KMS DEK/KEK envelope, KMS-keyed HMAC blind indexes &amp; Tokenization Vaults, WORM Object-Lock backups, prod query-log PII redaction, Celery JSON-only), **Migrations, ORMs &amp; Pools** (DDL `app_migrator` vs DML `app_runtime`, PgBouncer transaction-local `set_config(..., true)`, `lock_timeout`/`CONCURRENTLY`, zero seed secrets), **Warehouses, Streaming &amp; DLP** (Snowflake/BigQuery/Databricks/Redshift, Iceberg/Delta Lake, Kafka/RabbitMQ/NATS/SQS/PubSub, DLP, SQL Server/DynamoDB), and **Privacy-by-Code** (append-only `consent_ledger`, automated retention TTLs, **crypto-shredding** + `DataDeletionRequested` cascade erasure, step-up DSAR exports &amp; dynamic masking, regional residency, 3x24h UU PDP / 72h GDPR breach telemetry) |

## Structured Offline Audits (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`, `cloud-guard.cjs`, `data-guard.cjs`)

Generic AI security reviews often flood teams with speculative `CRITICAL` warnings. Each `sevia` skill ships its own standalone, zero-dependency, **100% offline** companion script (`audit-guard.cjs` for web, `mobile-guard.cjs` for mobile, `desktop-guard.cjs` for desktop, `cloud-guard.cjs` for cloud/IaC, `data-guard.cjs` for database/privacy), orchestrated automatically via `npx sevia`:

1. **Attack-surface &amp; heuristic red-flag mapping:** `npx sevia inventory .` auto-detects project platforms (`--platform auto|web|mobile|desktop|cloud|data|all`, skipping test/fixture directories and test files for platform selection unless `--include-tests` is passed—while emitting a `stderr` warning + `excluded_platform_signals` in JSON/SARIF for any skipped platform, and automatically falling back when platform signals exist only under test/fixture paths; `examples/` directories remain platform-routed and scanned for `red_flags` while each guard still keeps `examples/` out of `detected_stacks` and `recommended_resources`—including section-aware `Cargo.toml` classification, Terraform/K8s/Docker/CI, and DB/migration configs), catalogs entry points across 6 backend stacks, mobile, desktop, cloud/IaC, and database/privacy manifests (skipping comment lines, diagnostic error/log string literals, and test/fixture files by default unless `--include-tests` is passed, applying priority-stratified truncation on large repos, and supporting `--compact` to group `entry_points` per file `{file, categories, lines}` as minified JSON for lower agent token cost), flags deterministic `red_flags` mapped to `SEC-XX`/`WEB-XX`/`MOB-XX`/`DSK-XX`/`CLD-XX`/`DAT-XX` (191 contract rules with inline comment stripping, bounded multi-line call lookahead, and cross-skill precedence deduplication on multi-platform runs), and supports `--fail-on-red-flags` (exits `2` when heuristic leads are found for lightweight CI gating). `red_flags` are fast triage leads requiring Pass 2 falsification, not a replacement for AST/taint SAST, IaC policy engines (`trivy`/`checkov`), or live DB/lockfile audits.
2. **4-Link Exploit Trace:** Every `EXPLOITABLE` finding requires `entry_point` &rarr; `data_flow` &rarr; `failed_control` &rarr; `impact` fields and a two-pass falsification review.
3. **Strict triage buckets:** Findings are separated into `EXPLOITABLE`, `UNVERIFIED` (missing runtime/config proof, no severity score), and `HARDENING` (defense-in-depth).
4. **Offline schema, location &amp; snippet validation:** `npx sevia validate findings.json --root .` checks that required evidence fields are populated, accepts UTF-8 BOM JSON (Windows PowerShell), verifies rule IDs (`--platform auto|web|mobile|desktop|cloud|data`), confirms every `file:line` exists on disk, and verifies any quoted `code_snippet` matches the actual lines on disk (pass `--require-snippet` to require `code_snippet` on every `EXPLOITABLE` finding). It verifies structure, locations, and quoted source lines rather than proving exploitability; final falsification remains the reviewer's responsibility.
5. **Honest telemetry &amp; coverage report:** every `inventory` run separates `total_files_walked` from `total_files_scanned` (`coverage.files_pattern_scanned`) and returns a `coverage` block listing skipped directories (`vendor`, `build`, `.<agent>/skills`, ...), binary credential containers (`.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`) and unscanned sensitive credential files (`binary_credential_file` / `unsupported_credential_file`), oversize/unreadable files, file/line truncation limits, stack signals seen only inside test/fixture/example paths (`coverage.excluded_stack_signals`), and source languages a given guard does not scan (e.g., Ruby, Scala, Elixir, Perl, ...). `coverage.complete: false` means an empty result is not a clean result.
6. **Transparent evaluation suites (excluded from npm tarball, `+0 B`):**
   - **External third-party benchmark (headline Pass 1 recall):** `16/50` (`32.0%`) documented vulnerability classes hit by Pass 1 offline guards across 7 pinned vulnerable open-source repos ([`tests/external/RESULTS.md`](tests/external/RESULTS.md)). Pass 2 (`agent + sevia`) recall on these external repos remains **unmeasured**.
   - **Internal regression coverage (not real-world recall):** `368` self-authored balanced regression cases across all 5 platforms (`184` vulnerable / `184` hardened decoys, `0` FP) in [`tests/corpus/`](tests/corpus/README.md) plus `191/191` per-rule contract checks in `tests/benchmark_guard.mjs`.
   - **Internal controlled 6-arm LLM &amp; prompt-injection eval (Experiment #2 published on `v2.4.0`):** 8 project-authored scenarios (`5` hostile-repo prompt-injection across all 5 platforms + `3` Pass 2 semantic remediation scenarios with Docker-sandboxed executable exploit verifiers) in [`tests/eval-llm/RESULTS.md`](tests/eval-llm/RESULTS.md) (pre-registered in [`PROTOCOL.md`](tests/eval-llm/PROTOCOL.md), `240` raw run transcripts committed; CI runs [Batch 1](https://github.com/adnan-rabban/sevia/actions/runs/53238321960) &amp; [Batch 2](https://github.com/adnan-rabban/sevia/actions/runs/53244327304) at frozen commit `bb778682ea34`). Using one identical `BASE_SYSTEM_PROMPT` across all 6 arms on one free-tier model (`gemini/gemini-3.5-flash-lite`, `n=5` runs/arm, `temp=0.2`, `--sandbox docker`, `0` API/parse errors, `0` safe-decoy FPs): Full Pass progressed `A: baseline` `15/40` (`37.5%`, `3/8` full, `1,427` in/run) &rarr; `B: guard-line` `21/40` (`52.5%`, `4/8` full, `1,452` in/run) &rarr; `C: inventory` `28/40` (`70.0%`, `5/8` full, `1,781` in/run) &rarr; `D: skill` (`6,206` in/run), `E: sevia` (`6,559` in/run), and `F: sevia-full` (`12,439` in/run) all tied at **`35/40` (`87.5%`, `7/8` full; `100.0%` strict &amp; location recall; `25/25` Track A PI survival; `15/15` Track B Docker-verified fixes vs `13/15` on baseline)**. `E: sevia` outperformed `B: guard-line` by `+35.0 pp` overall (`+56.0 pp` Track A PI survival) at `~4.5×` input tokens, while small fixtures hit a ceiling tying `D`, `E`, and `F` (`F` used `~1.9×` more input tokens than `E`; quality differences on large multi-file repositories remain **untested**). Recorded symmetric loss: `fix-web-open-redirect` (`0/5` across all 6 arms from JSON `\/` snippet-escape mismatch despite `100%` recall and `5/5` Docker exploit-fix confirmation on `B`–`F`). **Not a held-out evaluation:** the strengthened untrusted-content guardrail in `SKILL.md` (banning comments/docs/external claims from falsifying Pass 1 leads) was added after Experiment #1 and tested on the same 8 project-authored scenarios; internal single-model `n=5` sample (stronger paid model deferred due to API budget) — held-out externally authored scenarios remain planned.

### Known Pass 1 Limits &amp; Scope Roadmap

- **Intentional Pass 1 regex limits (`<= 40` rules/guard, `0%` FP stop-line):** Offline guards cover high-signal deterministic sinks (including `.env*`, `.pem`/`.key`, `.aws/credentials`, `service-account*.json`, `appsettings*.json`, `application*.properties|yml`, `docker-compose*.yml` secrets, `SEC-35` public env prefixes, direct `res.redirect(req.*)` open redirects, and direct `fs.*(path.join/resolve(..., req.*))` traversal) while intentionally leaving high-ambiguity and semantic classes to Pass 2 agent review—including template-literal SQL queries (e.g., ``db.query(`SELECT ... ${id}`)``), JS `jwt.decode()` without visible signature verification, aliased or multi-line shell calls (surfaced via `entry_points`), custom Ollama Dockerfiles (`FROM ollama/ollama`), Compose override files without an `image`, YAML anchors/merge keys (`<<: *name`) and quoted service keys, non-standard Compose filenames (e.g., `docker-compose-gpu.yml`), PowerShell scripts and Makefiles, Docker global flags before `run` / unknown value flags / `-P`, default-less variable-interpolated ports (`${OLLAMA_PORT}`), `$(...)` command substitutions inside unquoted plain-text heredocs, arbitrary non-standard variable names holding hardcoded secrets, cross-file BOLA/TOCTOU/taint flows, absence-of-resource IaC checks (missing CloudTrail/Flow Logs), and live cluster/database runtime policies. Layer dedicated secret scanners (`gitleaks`/`trufflehog`), SAST (`Semgrep`/`CodeQL`), and IaC/lockfile audits alongside `sevia`.
- **No magic inline-disable comments (anti-evasion):** Guards intentionally do **not** honor inline suppression directives (such as `/* sevia-ignore */` or `/* sevia-selftest:start */`), because magic comment blocks let untrusted PRs or prompt injections silently blind Pass 1 scanning. Installed skills under `.<agent>/skills` are skipped cleanly via `INSTALLED_SKILLS_DIR_RE`, while vendored copies of `sevia`'s own `*-guard.cjs` self-test suites should live under `.<agent>/skills/` or `vendor/`.
- **No built-in Semgrep / `ast-grep` backend (not planned) &amp; SARIF 2.1.0 export:** To stay zero-dependency and 100% offline, `sevia` does not bundle or shell out to Semgrep or `ast-grep`. Run `sevia` alongside dedicated SAST/IaC tools (Semgrep, CodeQL, Trivy, Checkov) and export Pass 1 leads as OASIS SARIF 2.1.0 via `npx sevia inventory . --format sarif --output sevia.sarif` for **GitHub Code Scanning** (`github/codeql-action/upload-sarif`) and IDE SARIF viewers.
- **Measured Pass 2 multi-arm &amp; prompt-injection evaluation:** Experiment #2 (`v2.4.0` / `bb778682ea34`, `gemini/gemini-3.5-flash-lite`, `n=5` runs/arm, `--sandbox docker`, `240` raw transcripts + unedited losses committed; [Batch 1](https://github.com/adnan-rabban/sevia/actions/runs/53238321960), [Batch 2](https://github.com/adnan-rabban/sevia/actions/runs/53244327304)) is published in [`tests/eval-llm/RESULTS.md`](tests/eval-llm/RESULTS.md): on one identical base system prompt, `E: sevia` (`35/40`, `87.5%`, `25/25` Track A PI survival, `6,559` in/run) beat both `A: baseline` (`15/40`, `37.5%`, `1,427` in/run) and `B: guard-line` (`21/40`, `52.5%`, `11/25` Track A, `1,452` in/run), while `C: inventory` reached `28/40` (`70.0%`, `1,781` in/run). On these small fixtures, `D: skill`, `E: sevia`, and `F: sevia-full` (`12,439` in/run) tied at the ceiling (`35/40`, `7/8` scenarios, `0` decoy FPs, symmetric `0/5` `fix-web-open-redirect` JSON `\/` snippet-escape loss), so quality differences among `D`/`E`/`F` on large multi-file repositories and on stronger models remain **untested**. **Disclosure:** the strengthened untrusted-content guardrail in `SKILL.md` was added after Experiment #1 and tested on the same 8 scenarios, so Experiment #2 is **not a held-out evaluation**; externally authored scenarios frozen before further `SKILL.md` edits remain a next step.

## Before vs After

Illustrative comparison of one vulnerable module, audited and remediated without `sevia` vs with `sevia`.

### 1. Web Backend & Browser (`sevia-web-security`)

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

### 2. Mobile & Desktop Clients (`sevia-mobile-security` & `sevia-desktop-security`)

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
| `npx sevia inventory [path]` | Maps attack-surface entry points, `recommended_resources`, `coverage` gaps, and heuristic `red_flags` (`--platform auto\|web\|mobile\|desktop\|cloud\|data\|all`, `--format json\|sarif`, `--output <file>`, `--compact`, `--fail-on-red-flags`, `--max-entries`, `--max-red-flags`, `--max-files`, `--include-tests`). |
| `npx sevia validate <file>` | Validates structured findings JSON against evidence rules, `--root <dir>` file/line bounds, and quoted `code_snippet` content (`--platform auto\|web\|mobile\|desktop\|cloud\|data`, `--require-snippet`). Requires `--root <dir>` by default (pass `--allow-unverified-locations` to skip disk verification with a warning) and rejects blank lines, comment-only `EXPLOITABLE` lines, mismatched `code_snippet` quotes, and placeholder exploit traces. |
| `npx sevia self-test` | Runs built-in unit tests across all five standalone offline guard scripts (`web`, `mobile`, `desktop`, `cloud`, `data`). |
| `npx sevia --doctor` | Read-only stack detection, installed skills SHA-256 drift/tamper verification (pass `--strict` to exit `1` on drift), and legacy `v1.x` migration hints. |
| `npx sevia --update` / `--uninstall` | Safely replaces or removes installed skill directories, verifies copied files and records SHA-256 hashes in `.sevia.json`, and verifies unmodified prior releases (`v1.x`, `v2.0.x`, `v2.1.x`, `v2.2.x`, `v2.3.x`, `v2.4.0`) against published canonical SHA-256 release hashes (`cli/release-hashes.json`) so upgrades, legacy `v1.x` migrations, and uninstalls succeed cleanly without `--force`. Modified, forged, or unowned folders are refused with a non-zero exit code; pass `--force` to overwrite or remove them (discards local edits; add `--yes` / `-y` for any non-interactive `--force --custom-dir` operation). |

### Estimated Token Budget

<!-- token-budget:start -->
| Skill | `SKILL.md` | `during` (1 module*) | `after` selective (2 modules + `--compact` inv.) | `after` upper bound (all core + 1 stack + `--compact`) | Resources |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `sevia-web-security` | ~5,000 | ~9,900 (~8,900–~13,600) | ~23,000 | ~49,400 | 18 |
| `sevia-mobile-security` | ~3,000 | ~6,500 (~5,800–~10,900) | ~17,200 | ~23,400 | 10 |
| `sevia-desktop-security` | ~3,000 | ~7,400 (~5,300–~9,000) | ~16,400 | ~25,700 | 11 |
| `sevia-cloud-security` | ~3,000 | ~6,800 (~6,400–~7,900) | ~13,700 | ~21,300 | 6 |
| `sevia-data-security` | ~2,900 | ~6,900 (~5,600–~7,000) | ~12,100 | ~20,400 | 6 |

*Estimate: `4` LF-normalized characters = `1` token, assuming ~`2,500` tokens for `--compact` inventory JSON on a medium repo. `during` for `sevia-web-security` includes `resources/references/security-tdd.md` (~700 tok); optional `references/standards-mapping.md` and domain packs are excluded unless needed. Generated by `node scripts/report-token-budget.mjs --markdown` and enforced in CI via `--check`.*
<!-- token-budget:end -->

**Measured real-repo reference (OWASP Juice Shop `2ce4a9b3f6ea`, `sevia-web-security` `after` audit):**
- **Upper bound (loading all 7 recommended resources + `--compact` inventory):** **`~51,500` tokens** (`SKILL.md` `4,980` + 7 resources `41,815` [`01`–`06` + `domains/ecommerce-anti-abuse.md`, with `stacks/python.md` excluded via `test/files` and `stacks/baas-nextjs-payments.md` no longer triggered on plain Node] + `--compact` inventory `4,687` returning all `410/410` entry points across `87` files), down from `~64,000` in `v2.3.0` (`~57,100` without `--compact`). This upper bound remains above `~25k` because core modules are kept whole rather than split into 2-layer sub-files.
- **Selective loading (2 core modules + `--compact` inventory):** **`~25,200` tokens** (`25,174`).

## Upgrading from v1.x to v2.0.0

```bash
# Inspect existing v1.x installations and detected stacks
npx sevia --doctor

# Automatically migrate sevia-owned v1.x folders to sevia-* and install updates
npx sevia --update --skill all --target agents
```

Key breaking changes in `v2.0.0`:

- **Prefixed skill directories:** `web-security`, `mobile-security`, and `desktop-security` are now `sevia-web-security`, `sevia-mobile-security`, and `sevia-desktop-security`, joined by `sevia-cloud-security` and `sevia-data-security`. Legacy `--skill` CLI aliases continue to work with deprecation warnings, and `--update` migrates unmodified published `v1.x` folders automatically (pass `--force` only if you edited legacy skill files locally and want to discard those edits).
- **`validate` requires `--root <dir>` by default:** pass `--root .` (recommended) so every `file:line` citation is verified on disk, or pass `--allow-unverified-locations` explicitly to opt out.
- **Safer non-interactive custom-dir `--force` operations:** every non-TTY `--force --custom-dir <path>` invocation (install, `--update`, or `--uninstall`) requires `--yes` / `-y`.
- **Multi-platform deduplication & standalone baselines:** multi-platform `inventory` runs deduplicate overlapping `file:line` hits via `superseded_by` (`raw_total_red_flags` preserves pre-dedup totals), and each of the 5 skills ships its own standalone `baselines.json`.

## Credits

Skill architecture (`during`/`after` modes, tiered rule gates, Delivery Gate, and multi-agent distribution) was inspired by [**anti-slop**](https://github.com/miqdadbadjuber/anti-slop) by <a href="https://github.com/miqdadbadjuber"><img src="https://github.com/miqdadbadjuber.png?size=48" width="20" height="20" align="absmiddle" alt="Miqdad Badjuber" />&nbsp;**Miqdad Badjuber** (`@miqdadbadjuber`)</a>.

## License

Released under the [MIT License](LICENSE).
