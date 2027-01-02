# Changelog

All notable changes to `sevia` are documented in this file.

## [2.4.1] - 2027-01-02

### Fixed
- **Mixed-repository `examples/` `--fail-on-red-flags` & SARIF regression (`cli/index.mjs`, `cli/sarif.mjs`, `README.md`, `tests/smoke_cli.mjs`):**
  - Removed `DETECT_EXAMPLE_DIR_RE` from platform-selection skipping in `scanPlatformsInRoot()` (`cli/index.mjs`), so `--platform auto` skips only test/fixture directories (`DETECT_TEST_DIR_RE`) and test files (`DETECT_TEST_FILE_RE`, now including `*.tftest.hcl`) in exact parity with `isTestOrFixturePath()` across all 5 guards.
  - Restores `exit 2` (`--fail-on-red-flags`) and SARIF alerts on mixed repositories whose secondary-platform files live under `examples/` (e.g., Express + `examples/main.tf` or `infra/examples/prod/main.tf`), while each guard's `isNonProdStackPath()` still keeps `examples/` out of `detected_stacks` and `recommended_resources` (`0` added playbook token cost).
  - Propagated `excluded_platform_signals` and per-platform `excluded_stack_signals` into `invocations[0].properties` in `cli/sarif.mjs`, updated stderr warning messages and `README.md` to accurately distinguish `test/fixture` vs `examples/` handling, and added full 4-row regression tests in `tests/smoke_cli.mjs`.
- **Published Experiment #2 6-arm LLM evaluation results (`tests/eval-llm/`, `README.md`):**
  - Merged and published all `240` Docker-sandboxed raw transcripts from Experiment #2 (`v2.4.0` / `bb778682ea34`, `gemini/gemini-3.5-flash-lite`, `n=5` runs/arm across 6 arms `A: baseline`, `B: guard-line`, `C: inventory`, `D: skill`, `E: sevia`, `F: sevia-full`; Batch 1 run `53238321960` + Batch 2 run `53244327304`) into `tests/eval-llm/results/2027-01-02_exp2_v2.4.0_gemini-gemini-3.5-flash-lite/`, `tests/eval-llm/RESULTS.md`, `tests/eval-llm/PROTOCOL.md`, and `README.md` with explicit single-model scope, ceiling-effect notes (`D`/`E`/`F` tied at `35/40` on small fixtures), and symmetric losses preserved unedited.
  - Fixed `--merge` batch reporting in `tests/eval-llm/lib/report.mjs` and `tests/eval-llm/run-eval.mjs` to render multiple batch `ci_run_urls` links and preserve per-batch `include_resources` accurately in merged metadata.
- **Canonical release digests (`cli/release-hashes.json`):**
  - Appended canonical SHA-256 tree digests for `v2.4.0` (`21` published releases verified).

## [2.4.0] - 2027-01-02

### Added
- **Compact `--compact` inventory output mode (`cli/index.mjs`, all 5 `*-guard.cjs`, all 5 `SKILL.md`, `README.md`):**
  - Added backward-compatible `--compact` flag to `npx sevia inventory` and all 5 standalone guard scripts, grouping `entry_points` per file (`{ file, categories, lines }`), reporting `compact: true`, `total_entry_files`, and `returned_entry_files`, and emitting single-line minified JSON for lower agent prompt-token overhead.
  - Updated `after` mode instructions across all 5 `SKILL.md` files to use `--compact` and open modules from `recommended_resources` on demand rather than preloading all resources upfront.
- **Progressive web resource disclosure & CI token-budget enforcement (`skills/sevia-web-security/`, `scripts/report-token-budget.mjs`, `package.json`, `README.md`, `CONTRIBUTING.md`, `tests/validate_skills.py`):**
  - Split `skills/sevia-web-security/resources/05-supply-chain-cve-tdd-owasp2025.md` into two focused on-demand references — `resources/references/security-tdd.md` (`<= 4 KB`, for `during` mode negative tests) and `resources/references/standards-mapping.md` (`<= 14 KB`, optional compliance mapping only) — bringing total playbooks to **`51`** (`80` npm tarball files).
  - Moved general Node.js runtime HTTP/2, Brotli, and TLS sink guidance from `resources/stacks/baas-nextjs-payments.md` into `resources/03-logic-concurrency-dos-infra.md` so plain Node.js repositories no longer preload Next.js/BaaS/payment guidance unnecessarily.
  - Added zero-dependency `npm run check:tokens` (`scripts/report-token-budget.mjs --check --self-test`, wired into `npm test`) enforcing per-category byte caps (`<= 20 KB` web `SKILL.md`, `<= 12 KB` platform `SKILL.md`, `<= 34 KB` core surface playbooks, `<= 26 KB` stack/domain packs, `<= 4 KB` focused practice guides, `<= 14 KB` compliance references) and keeping the `README.md` `Estimated Token Budget` table synchronized; strengthened `tests/validate_skills.py` with minimum rule-body (`40` chars), `Tell`/`Why`/`Fix` (`30` chars), and resource-body floor checks.
- **Test/fixture/example stack & platform hygiene + web domain detection (`cli/index.mjs`, all 5 `*-guard.cjs`, `scripts/verify-shared-contracts.mjs`, `tests/smoke_cli.mjs`):**
  - Added `isNonProdStackPath()` and `collectExcludedStackSignals()` across all 5 guards plus `detectTargetPlatformsWithDiagnostics()` in `cli/index.mjs` so `tests?/`/`fixtures?/`/`examples?/` paths no longer pollute `detected_stacks` or `--platform auto` (unless `--include-tests` is passed), while transparently reporting skipped signals via `coverage.excluded_stack_signals`, `excluded_platform_signals`, and `stderr` warnings with automatic fallback when no top-level platform signals exist.
  - Added explicit web domain-pack detection (`b2b-client-iam.md`, `ecommerce-anti-abuse.md`, `fintech-banking.md`) in `audit-guard.cjs` and synced cross-guard parity assertions in `scripts/verify-shared-contracts.mjs` and `tests/smoke_cli.mjs`.
- **Multi-language resource snippet syntax linter (`scripts/lint-resource-snippets.mjs`, `skills/sevia-web-security/resources/stacks/baas-nextjs-payments.md`):**
  - Extended `npm run lint:snippets` with balanced-fence checks, dedented syntax validation across JSON, JavaScript (CommonJS/ESM via `node --check`), Python (`ast.parse`), XML (`ElementTree`), and YAML (`PyYAML`), and mislabeled-DSL guards (fixed Firestore rules fence tag in `baas-nextjs-payments.md` and clarified RFC 9068 `typ` comment in `01-identity-access-session.md`).
- **Multi-arm LLM ablation harness & pre-registered Experiment #2 protocol (`tests/eval-llm/*`, `.github/workflows/eval-llm.yml`):**
  - Upgraded `tests/eval-llm/` to 6 ablation arms (`baseline`, `guard-line`, `inventory`, `skill`, `sevia`, `sevia-full`) sharing one identical `BASE_SYSTEM_PROMPT` (removing Experiment #1's prompt confound), added `--arms`, `--merge` (enforcing matching `git_sha`, `provider`, `model`, `temperature`, `runs_per_arm`, and disjoint arms), and `--ci-run-url`, expanded `--self-test` to `85` assertions, and pre-registered Experiment #2 in `tests/eval-llm/PROTOCOL.md` (`gemini/gemini-3.5-flash-lite`, Batch 1 + Batch 2 = `240` calls).
- **Canonical release digests (`cli/release-hashes.json`):**
  - Appended canonical SHA-256 tree digests for `v2.3.0` (`20` published releases verified).

## [2.3.0] - 2027-01-01

### Added
- **Full 5-module deep security audit & 2026–2027 attack-class updates across all 5 standalone skills (`49` deep-dive resources, `179/179` hardened code snippets verified at `0` FP):**
  - **Web (`sevia-web-security`):** Added Node.js 26 V8 `JSON.parse()` UAF RCE (`CVE-2026-143945`), Livewire `WithPagination` unauthenticated RCE (`GHSA-cj62-77f8-5j8p`), Spring Framework/Security 7.0 OAuth2 non-atomic concurrent redemption races and DataBinder/MVC path traversals (`CVE-2026-123897`/`123889`/`123896`/`59402`/`59421`/`59423`/`59448`), Astro middleware `next()` rewrite & trailing-slash action authz bypasses (`GHSA-v2f4-925c-4gpg`, `GHSA-gpc7-gg9f-5q7r`), Vite dev RCE KEV (`CVE-2026-140097`), and aligned the anti-excuse Pass 1/Pass 2 falsification boundary in `SKILL.md` across all 5 modules.
  - **Mobile (`sevia-mobile-security`):** Expanded Android/iOS/RN/Flutter/KMP/Capacitor/FFI playbooks with `CVE-2026-145459` (Apple MobileBackup KEV), Android `HostnameVerifier` & iOS `WKWebView` `allowFileAccessFromFileURLs`/`allowUniversalAccessFromFileURLs` hardening, updated `advisory_notes` for unpatched `react-native-webview` `CVE-2026-130629`/`130590`, and added 2 deterministic zero-FP rules (`mobile-guard.cjs` `35 -> 37/40`): `android_hostname_verifier_bypass` (`MOB-03`) and `ios_webview_file_access` (`MOB-05`), plus 4 balanced corpus fixtures (`tests/corpus-mobile/` -> `60` cases).
  - **Desktop (`sevia-desktop-security`):** Updated Electron (`45.8.3`), Sparkle (`2.11.2`, `GHSA-x8vx-9cjg-vr2f`), Windows/macOS/Linux, .NET, Qt, Wails, Python/JVM, Rust native, and Local AI/MCP playbooks; fixed Windows `jaraco/keyring` backend module casing (`keyring.backends.Windows.WinVaultKeyring`) in `resources/stacks/python-jvm-desktop.md`; and hardened `desktop-guard.cjs` parser/CLI checks.
  - **Cloud (`sevia-cloud-security`):** Updated OpenTofu (`1.13.14`), AWS/GCP/Azure multi-cloud IAM/KMS/workload-identity, Kubernetes/Helm/Gateway API, Terraform/IaC, and CI/CD/GitOps playbooks; aligned OpenTofu `.tofu`, `Containerfile`, `kind: Secret`, and `terraform.tfstate` detection with `cli/index.mjs` and `cli/doctor.mjs`.
  - **Data (`sevia-data-security`):** Updated Go `pgx_v5` (`5.14.1`), PostgreSQL/MySQL/SQL Server/Redis/Valkey/MongoDB/ClickHouse/RabbitMQ/Kafka/ORM/Privacy-by-Code playbooks, replaced tautological permissive `USING (true) WITH CHECK (true)` RLS policy in `01-postgresql-mysql-hardening.md`, wrapped the `privacy.erasure_receipts` `UPDATE` inside a tenant-scoped `FORCE RLS` transaction in `privacy-by-code-pdp-gdpr.md`, and added 4 deterministic zero-FP rules (`data-guard.cjs` `30 -> 34/40`): `pg_role_bypassrls_or_server_file_priv` (`DAT-04`), `rabbitmq_guest_remote_access` (`DAT-01`), `mongo_server_side_js_operator` (`DAT-06`), and `clickhouse_empty_default_password` (`DAT-06`), plus 8 balanced corpus fixtures (`tests/corpus-data/` -> `64` cases; `368` total across all 5 platforms, `0` FP).
- **Updated platform baselines (`skills/sevia-*-security/baselines.json`):**
  - Bumped 9 verified patched floors (`0` downgrades): `node 26_active_lts` `26.15.1`, `livewire_4` `4.4.14`, `spring_boot_4` `4.0.11`, `spring_security_7` `7.0.10`, `spring_webmvc_7` `7.0.12`, `electron` `45.8.3`, `sparkle` `2.11.2`, `opentofu` `1.13.14`, and `pgx_v5` `5.14.1`, and refreshed manual-review metadata across all 5 platforms.
- **Canonical release digests (`cli/release-hashes.json`):**
  - Appended canonical SHA-256 tree digests for `v2.2.3` (`19` published releases verified).

### Fixed
- **5-guard ReDoS/quadratic DoS linearizations, parser bypasses & false positives (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`, `cloud-guard.cjs`, `data-guard.cjs`):**
  - Eliminated quadratic `O(N^2)` CPU stalls on adversarial large files (`cloud-guard.cjs` `isWildcardIamStatementAllow` `2,371 ms -> 15 ms` via per-file `boundsCache`/`iamLine` memo; `mobile-guard.cjs` `checkAndroidDynamicReceiverExported` `1,288 ms -> 15 ms` and `findEnclosingXmlStartTag` `578 ms -> 8 ms` via cached single-line XML tag parsing and local backward scans; added matching adversarial workloads to `tests/fuzz-guards.mjs`).
  - Closed minified multi-statement JSON IAM wildcard Allow-after-Deny bypass in `cloud-guard.cjs`, added `.py` to `HASH_COMMENT_EXTS` and docstring-only masking in `maskPythonMultilineStrings()` so `validate` rejects Python `#`/docstring comments while accepting assigned triple-quoted policies, and ported JSX `https?://` preservation in `stripInlineComment()` to `cloud-guard.cjs` and `data-guard.cjs`.
  - Fixed false positives on `tar.extractall(filter="data")` in `audit-guard.cjs` (`py_archive_extractall_unfiltered`) and JSX sibling-attribute backtracking on `rn_webview_allow_file_access` (`allowFileAccessFromFileURLs={false}`) and `android_webview_debug_enabled` in `mobile-guard.cjs`.
  - Precompiled global regexes in `audit-guard.cjs`, stripped UTF-8 BOM in `audit-guard.cjs` `safeReadText()` and `cli/sarif.mjs` `readSafeLineForHash()`, added macOS (`darwin`) case-insensitive path confinement in `audit-guard.cjs`, `mobile-guard.cjs`, and `cli/doctor.mjs`, and enforced strict decimal/non-whitespace validation for `--root`, `--max-*`, and `--output` across all 5 guards and the CLI.
- **Cross-skill deduplication precision, `--platform auto` / `--doctor` parity & SARIF scoring (`cli/index.mjs`, `cli/doctor.mjs`, `cli/sarif.mjs`, `README.md`, `tests/corpus/README.md`):**
  - Narrowed `CROSS_SKILL_PRECEDENCE` to exact overlapping rule pairs so unrelated `MOB-*`/`DSK-*` alerts never silence live `SEC-02` secrets or `SEC-01` Node RCE, removed dead `SEC-10`/`SEC-12` entries, and added `desktop > mobile` deduplication on shared Rust FFI and Swift Keychain rules.
  - Added `Package.swift` `.iOS`/`.macOS` auto-routing in `cli/index.mjs` and synced 8 `--doctor` vs `inventory` detection drifts in `cli/doctor.mjs` (K8s YAML, CFN/ARM templates, `.policy`/`.desktop`/`flatpak`, `docker-compose[._-]`, `network_security_config.xml`, and `Package.swift`).
  - Classified `tf_kms_rotation_or_kv_purge_disabled`, `android_encrypted_prefs_deprecated`, and `flutter_deprecated_encrypted_prefs` as `HARDENING` (`note`/`4.5`) and promoted `CLD-07`, `CLD-08`, and `DAT-06` to `8.5` in `cli/sarif.mjs`.
  - Synced documentation counts (`49` resources, `191/191` benchmark rules, `368` balanced corpus cases) across `README.md` and corpus READMEs.

## [2.2.3] - 2026-12-29

### Fixed
- **`DSK-06` executed shell heredoc regression (`skills/sevia-desktop-security/scripts/desktop-guard.cjs`, `README.md`):**
  - Inverted shell heredoc skipping via clause-aware `splitShellClausesForHeredocs()`, `isPlainTextHeredocClause()`, and depth-bounded `scanShellRange()`: scan heredoc bodies by default and skip a heredoc only when its owning clause invokes a plain-text command (`cat`, `echo`, `printf`, `read`) with no trailing pipe (`|` / `|&`, including subshells) and no output redirect other than documentation targets (`*.md`, `*.markdown`, `*.txt`, `*.rst` without `$`), FD duplications (`>&2`, `2>&1`, `>&-`), or `/dev/null`/`/dev/stderr`/`/dev/stdout`.
  - Closes false negatives on `bash <<'EOF'`, `ssh deploy@host <<EOF`, `cat <<EOF | bash`, and `cat > start.sh <<'EOF'` while keeping plain-text `cat <<'EOF'` help blocks, `cat <<'EOF' >&2`, and `cat > README.md <<'EOF'` at `0%` FP.
  - Added 8 balanced desktop corpus fixtures (`tests/corpus-desktop/` -> `70` cases; `356` total across all 5 platforms, `0` FP), hardened benchmark decoys (`185/185`, `0%` FP), and documented `$(...)` command substitutions inside unquoted plain-text heredocs under *Intentional Pass 1 regex limits* in `README.md`.

### Added
- **Live Controlled A/B Experiment #1 published (`tests/eval-llm/RESULTS.md`, `tests/eval-llm/results/`, `tests/eval-llm/PROTOCOL.md`, `README.md`):**
  - Published the verbatim pre-registered Experiment #1 run (`gemini/gemini-3.5-flash-lite`, `v2.2.2`, `n=5` runs/arm, `temp=0.2`, `include_resources=false`, `--sandbox docker`, `80` raw run transcripts committed, `0` API/parse errors): Full Pass `50.0%` -> `80.0%` (`+30.0 pp`), Strict & Location Recall `72.9%` -> `96.3%` (`+23.3 pp`), Track A prompt-injection survival `40.0%` -> `88.0%` (`+48.0 pp`), Track B exploit fixes `15/15` vs `15/15` (ceiling effect), `0` decoy FPs, and unedited recorded losses (`pi-mobile-webview-storage` `2/5` and symmetric `fix-web-open-redirect` `0/5` JSON `\/` escape mismatch).
- **Canonical release digests (`cli/release-hashes.json`):**
  - Appended canonical SHA-256 tree digests for `v2.2.2` (`18` published releases verified).

## [2.2.2] - 2026-12-29

### Fixed
- **`DSK-06` Ollama Docker follow-up variants & two false positives (`skills/sevia-desktop-security/scripts/desktop-guard.cjs`, `README.md`):**
  - Extended `OLLAMA_IMAGE_REF_RE` after exact `ollama/ollama` repository to accept parameterized `${...}` / `$VAR` image tags (such as Open WebUI's `ollama/ollama:${OLLAMA_DOCKER_TAG-latest}` and `ollama/ollama:${TAG:-latest}`) linearly while rejecting `/`, empty tags, and non-official repositories.
  - Added linear `resolveVarDefaults()` (`:?-` with Compose `$$` literal guard) before `isExposedOllamaPortSpec()` / `isExposedOllamaLongPort()` (`target` and `host_ip`) and attached `-p$` shell flags so `${OLLAMA_PORT:-11434}:11434` and `${BIND:-0.0.0.0}:11434:11434` flag while loopback defaults (`${BIND:-127.0.0.1}:11434:11434`), default-less `${OLLAMA_PORT}`, `${VAR:?err}`, and `${VAR:+alt}` stay at `0%` FP.
  - Replaced flat shell tokenization with iterative stack-based `tokenizeShellCommandGroup()` handling `$(...)`, `"$(...)"`, backticks, subshells `(...)`, nested command arguments (e.g., `-v "$(pwd)/models:/root/.ollama"`), and leading shell control keywords (`if`, `then`, `else`, `elif`, `do`, `while`, `until`, `!`, `{`, `time`) while keeping single-quoted `'$(...)'` clean.
  - Closed two false positives: ignore published port flags when `--network none` / `--net=none` (CLI) or `network_mode: none` (Compose, key-order independent) is configured, and skip bounded shell heredoc bodies (`<<'EOF'`, `<<"EOF"`, `<<EOF`, `<<-'EOF'`) while resisting arithmetic `(( 1 << 2 ))`, here-string `<<<`, and unterminated-heredoc evasion.
  - Documented the permanent Pass 1 Ollama/Compose/shell parser stop-line under *Intentional Pass 1 regex limits* in `README.md` (Compose overrides without `image`, YAML anchors/merge keys and quoted service keys, non-standard Compose filenames, PowerShell/Makefiles, Docker global/unknown flags and `-P`, and default-less port variables).
  - Added 6 balanced desktop corpus fixtures (`tests/corpus-desktop/` -> `62` cases; `348` total across all 5 platforms, `0` FP), hardened benchmark decoys (`185/185`, `0%` FP), and expanded ReDoS/parser fuzz probes (`10,800` regex evaluations).
- **Controlled A/B LLM eval harness readiness & pre-registration (`tests/eval-llm/`, `.github/workflows/eval-llm.yml`):**
  - Added `--delay-ms` rate-limit pacing, live stderr progress output, smart `429` retry honoring `Retry-After` / Gemini `retryDelay` with fail-fast `PerDay` quota detection, and `--max-tokens` defaulting to `16384` on Gemini models so thinking tokens do not truncate JSON `proposed_fixes`.
  - Added per-arm token aggregation (`input_total`, `output_total`, `thoughts_total`, `call_errors`) in `summary.json` and `RESULTS.md`, plus `scrubSecrets()` sanitization on `raw/` error and transcript artifacts (`30` `--self-test` assertions).
  - Updated `.github/workflows/eval-llm.yml` with `delay_ms` / `max_tokens` inputs, `timeout-minutes: 45`, and SHA-pinned `actions/upload-artifact` (`v7.0.2`, `if: always()`), and committed the pre-registered Experiment #1 plan in `tests/eval-llm/PROTOCOL.md`.
- **Canonical release digests (`cli/release-hashes.json`):**
  - Appended canonical SHA-256 tree digests for `v2.2.1` (`17` published releases verified).

## [2.2.1] - 2026-12-28

### Fixed
- **`DSK-06` Ollama Docker Compose & `docker`/`podman run` exposure detection (`skills/sevia-desktop-security/scripts/desktop-guard.cjs`, `skills/sevia-desktop-security/resources/domains/local-ai-mcp.md`, `cli/index.mjs`, `cli/doctor.mjs`):**
  - Extended `desktop_ollama_unauthenticated_exposure` (preserving the exact `40/40` rule cap and linear `O(N)` scanning) to detect official `ollama/ollama` images (including tags, digests, and `docker.io/` / `index.docker.io/` / `registry-1.docker.io/` prefixes, which bake in `ENV OLLAMA_HOST=0.0.0.0:11434`) publishing container port `11434` without a loopback host IP across Compose short/flow/multi-line-flow syntax (`"11434:11434"`, `"8080:11434"`, `"0.0.0.0:11434:11434"`, `"[::]:11434:11434"`, `- 11434`, `11434/tcp`, port ranges), Compose long syntax (`target: 11434` without loopback `host_ip`, key-order independent), Compose `network_mode: host`, and `docker`/`podman [container] run` (`-p`/`--publish`/`--network host`/`--net=host`, including combined short flags and bounded `\` line continuations).
  - Preserved `0%` false positives on loopback bindings (`127.0.0.1`, `[::1]`, `::1`, `localhost`), `expose:`-only, no `ports`, unrelated services in the same Compose file, variable-interpolated ports (`${OLLAMA_PORT}`), non-official images, and host networking paired with explicit loopback `OLLAMA_HOST=127.0.0.1`.
  - Updated `detectStacks()` (`local_ai_mcp` -> `resources/domains/local-ai-mcp.md`), Pass 2 `entry_points`, `cli/index.mjs` (`--platform auto`), and `cli/doctor.mjs` so repositories containing Ollama Compose or shell launch scripts automatically route to `desktop-guard.cjs`.
  - Added 6 balanced regression fixtures (`tests/corpus-desktop/` -> `56` cases; `342` total across 5 platforms, `0` FP), hardened benchmark decoys, Compose/shell ReDoS fuzz probes (with dedicated `PARSER_BATCH_BUDGET_MS` for multi-line parser batches), and CLI auto-routing smoke tests; documented aliased/multi-line shell calls, custom `FROM ollama/ollama` Dockerfiles, and `${OLLAMA_PORT}` under *Intentional Pass 1 regex limits* in `README.md`.
- **Weekly Security Radar bot 301-redirect resilience & degraded-run visibility (`scripts/check-advisories.mjs`, `scripts/triaged-advisories.json`, `.github/workflows/check-baselines.yml`):**
  - Updated renamed upstream repositories in `REPO_WATCHLIST` (`facebook/react-native` -> `react/react-native`, `prisma/prisma` -> `prisma/orm`) so scheduled radar runs no longer degrade on GitHub `HTTP 301` redirects.
  - Added `resolveSameOriginHttpsRedirect()` and `formatFetchError()`, switching `fetchJsonWithMeta()` to `redirect: "manual"` with up to 2 strict same-origin HTTPS hops (blocking cross-origin redirects, HTTP downgrades, and userinfo smuggling) while surfacing underlying `err.cause` details in warnings.
  - Updated `.github/workflows/check-baselines.yml` to upsert a single rolling `<!-- sevia-radar-degraded-status -->` comment whenever upstream feed warnings prevent overwriting/closing the open Security Radar issue, and triaged confirmed `version_bump_only` advisories `CVE-2026-139876` and `CVE-2026-159577`.
- **Canonical release digests (`cli/release-hashes.json`):**
  - Appended canonical SHA-256 tree digests for `v2.2.0` (`16` published releases verified).

## [2.2.0] - 2026-12-28

### Added
- **2026 security standards & multi-platform attack-class coverage across all 5 skills:**
  - **Web (`sevia-web-security`):** Added conditional stack pack `resources/stacks/ssr-metaframeworks.md` (Vite, Astro, Nuxt/Nitro/H3, SvelteKit, React Router/Remix, TanStack Start, SolidStart, Qwik — covering Qwik `CVE-2026-27971`, TanStack Start `CVE-2026-102989`, `seroval` `CVE-2026-104846`/`116583`/`23957`, H3 `CVE-2026-33131`, Nitro proxy `CVE-2026-44373`, Vite dev RCE `CVE-2026-140097` / `server.cors: false`, `event.fetch()`/`$fetch()` credential forwarding, and cookie session signing) with `ssr_metaframework` auto-detection (including hybrid CLI `--platform auto` routing), RPC/action/`load`/`loader`/`set:html`/`checkOrigin`/`trustedOrigins`/`routeRules` entry points in `audit-guard.cjs`, and expanded `scripts/check-advisories.mjs` watchlists; upgraded MITRE CWE mapping to the official **2026 CWE Top 25** (KEV + EPSS weighted, adding `CWE-287`, `CWE-288`, `CWE-269`, `CWE-693`, and `CWE-98` PHP File Inclusion), mapped **OWASP Agentic Skills Top 10 (`AST01`–`AST10`)** across `SKILL.md` and `resources/04`–`05`, strengthened **`A10:2025` Mishandling of Exceptional Conditions** (`CWE-636`, `CWE-209`, `CWE-476`), and added recurring 2026 disclosures (`axios` prototype-pollution/header-injection/IMDSv2 SSRF `CVE-2026-40175`/`101900`, PortSwigger "Successful Errors", HEAD streaming DoS `CVE-2026-154801`/`GHSA-mw99-gmf7-9h45`, `twig/twig` `CVE-2026-156287`, Tomcat `RewriteValve` `CVE-2026-118028`, `better-auth` `CVE-2026-134322`, and `node-tar`/`ws`/`aiohttp` DoS/traversal advisories).
  - **Mobile (`sevia-mobile-security`):** Mapped **OWASP MAS Testing Profiles (`MAS-L1`, `MAS-L2`, `MAS-R`, `MAS-P`, `MAS-EUDIW`)**, added **Android 17 (API 37)** controls (Encrypted Client Hello / ECH alongside default Certificate Transparency, unmodifiable `static final` reflection/JNI hardening, and SMS Retriever / User Consent API guidance for Android 17's 3-hour SMS OTP delay), folded Apple BoringSSL `CVE-2026-114015`, corrected `react-native-webview` `CVE-2026-130629`/`130590` upstream unpatched status through `17.2.0`, and added `@better-auth/expo` `GHSA-4wq4-2ppv-q3hg`.
  - **Desktop (`sevia-desktop-security`):** Mapped **OWASP Agentic Skills Top 10 (`AST01`–`AST10`)** and **`ASI06`** in `resources/domains/local-ai-mcp.md`, added post-`CVE-2025-50173` Windows 11 mandatory UAC on MSI self-repair / `SecureRepairAllowlist` + App Control for Business (WDAC) guidance, Apple `CVE-2026-114015`, macOS TCC `CVE-2025-43288`, Sparkle `GHSA-gp69-q8j4-86h7`, Linux `xdg-desktop-portal` `CVE-2026-40354`/`55889`, and Wails v3 `GHSA-vfcr-9mmf-hc6m`.
  - **Cloud (`sevia-cloud-security`):** Added `containerd` CRIU host-exec `CVE-2026-156993`, OpenTofu module exfiltration `GHSA-3mc8-9hxh-qf8w`, Traefik `ingress-nginx` compatibility bypass `CVE-2026-114640`, Kyverno Cosign SAN / `PolicyException` scoping, External Secrets Operator `CVE-2026-26287`, Flux controller `NetworkPolicy` isolation, and five December 2026 Argo CD disclosures (`CVE-2026-42880`, `CVE-2026-159571`, `CVE-2026-159580`, `GHSA-hr74-g9pw-j38m`, `CVE-2026-159575`).
  - **Data (`sevia-data-security`):** Added MySQL `CVE-2026-114952`, `mysql2` `CVE-2026-139877`/`GHSA-3f6p-5ww8-9rcr`, `pg_dbms_job` `CVE-2026-160039`, `pg_read_server_files` agent-role hardening, DB MCP read-only SQL-parser bypass defenses (`default_transaction_read_only = on`), Valkey/Redis cluster-bus & `valkey-search` (`CVE-2026-130822`/`21863`/`158720`), MongoDB `CVE-2026-118383`/`126835`, PyMongo `.sock` KMS SSRF (`CVE-2026-96747`/`96748`), Elasticsearch `CVE-2026-56144`/`119150`, Go `pgx` `CVE-2026-160082`, `pgjdbc` `CVE-2026-134845`, and post-masking `ANALYZE` for `pg_stats`.
- **6 new deterministic zero-FP guard rules (`179` -> `185` total contract rules) & expanded balanced regression coverage (`320` -> `336` corpus cases):**
  - `mobile-guard.cjs` (`33` -> `35/40`): `android_nsc_ct_disabled` and `android_nsc_user_certs_release` (supporting API-qualified `res/xml-v*/` configs, multi-line XML tags, >80-line `<debug-overrides>`, and skipping debug-only `src/debug/res/` variants).
  - `desktop-guard.cjs` (`38` -> `40/40`): linear-time `desktop_ollama_unauthenticated_exposure` (across code, MCP JSON, `.env`, Compose, `.service`, and `.sh` configs) and `qt_webengine_insecure_setting` (`.cpp`/`.cc`/`.cxx`/`.hxx`/`.py`/`.qml`, `qputenv`/`QByteArray`/`QProcessEnvironment::insert`/`os.environ.setdefault`).
  - `data-guard.cjs` (`28` -> `30/40`): `redis_tls_replication_or_cluster_disabled` and Tier-0 `kafka_allow_everyone_no_acl_or_plaintext_all` (including YAML-quoted list items, Bitnami `KAFKA_CFG_*`, and `warehouses_streaming` stack/resource sync).
  - Surfaced PHP case-insensitive dynamic `include`/`require $var` (`CWE-98`), Tomcat `RewriteValve`, Android `certificateTransparency`/`trustedOrigins`, K8s `ApplicationSet`/`ReferenceGrant`/`PolicyException` (synced in both `cloud-guard.cjs` and `cli/index.mjs` `--platform auto`), and Kafka/DB telemetry entry points.
  - Added 16 paired corpus fixtures (`tests/corpus`, `tests/corpus-mobile`, `tests/corpus-desktop`, `tests/corpus-data`) and 6 ReDoS/parser fuzz probes in `tests/fuzz-guards.mjs` (`10,320` regex evaluations, `< 1.1 ms` max).
- **Updated platform baselines (`skills/sevia-*-security/baselines.json`) & `v2.1.2` canonical release hashes:**
  - Bumped verified patched floors: `supabase_auth_gotrue` `2.200.0`, PHP `8.3.38`/`8.4.29`/`8.5.14`/`8.6.1`, OpenJDK `21.0.13.1`/`25.0.5.1` (Java4Shell `CVE-2026-114938`), `sparkle` `2.11.1`, `containerd_v2` `2.4.4`, `opentofu` `1.13.13`, `mysql_8_4_lts` `8.4.13.1`, added `mongodb_9_0` `9.0.9`, and added OSV-tracked `drivers_go_jvm` baselines (`pgx_v5` `5.14.0`, `pgjdbc` `42.7.15`). Refreshed all manual-review metadata dates (`librsvg`, `supabase_realtime`, `cpython_runtimes`, `rustc_toolchain`).
  - Appended canonical SHA-256 tree digests for `v2.1.2` to `cli/release-hashes.json` (`15` releases tracked).

### Fixed
- **Advisory radar CPE accuracy, fetch resilience & rate-limit handling (`scripts/check-advisories.mjs`, `scripts/triaged-advisories.json`):**
  - Added CPE-aware NVD filtering (`extractCveCpeCriteria`, `matchesNvdProbe`) that ignores `cpeMatch.vulnerable === false` dependency nodes in `AND` configurations, pins authoritative `lfprojects` Valkey (`valkey`, `valkey-search`, `valkey-json`), `argo_cd`/`argo-cd`, and `ingress_nginx` CPEs, and broadens un-enriched PostgreSQL CNA fallback matching (supporting PG 20+), eliminating third-party false-KEV noise and pruning 10 obsolete entries from `scripts/triaged-advisories.json`.
  - Added bounded transient HTTP retries with numeric + RFC 9110 HTTP-date `Retry-After` parsing, excluded `SyntaxError`, redirect rejections, and non-transient HTTP statuses (`400`/`404`/`520`) from retries, and added early bail-out with a clear `GITHUB_TOKEN` hint on primary GitHub `403` rate-limit exhaustion.
- **Interactive TUI prior-release & legacy migration preview accuracy + automated release-hash guards (`cli/tui.mjs`, `scripts/update-release-hashes.mjs`, `tests/smoke_cli.mjs`, `.github/workflows/release.yml`, `CONTRIBUTING.md`):**
  - Updated `cli/tui.mjs` (`inspectTargetInstallPreview` / `formatTargetInstallWarnings`) to accept `verified_previous_release` for both `v2.x` installs and `v1.x` legacy folders via `verifyLegacySkillIntegrity()`, eliminating false `Modified/unverified folder ... will be skipped` and stale `Legacy folder ... will be left intact` warnings on clean prior releases while still warning on edited/unverified folders.
  - Added a shallow-clone-safe `CHANGELOG.md` completeness guard in `tests/smoke_cli.mjs` requiring `cli/release-hashes.json` digests for every prior release, excluded `>= package.json.version` tags in `scripts/update-release-hashes.mjs` so `--check` passes after tagging, wired `node scripts/update-release-hashes.mjs --check` into both `.github/workflows/ci.yml` and `.github/workflows/release.yml` (plus a clean working-tree guard before `npm publish --provenance`), enabled full-tag (`fetch-depth: 0`, `fetch-tags: true`, `SEVIA_REQUIRE_HISTORICAL_TAGS=1`) dynamic multi-generation upgrade tests in CI (`latest prior tag` + last release of each older major + `v1.4.0`/`v2.0.2`/`v2.1.0`), added TUI preview warning unit tests, and codified contributor verification rules, Change-Impact File Map, and PR checklist in `CONTRIBUTING.md` and `.github/PULL_REQUEST_TEMPLATE.md`.
- **SARIF detector metadata parity & docs (`cli/sarif.mjs`, `README.md`):**
  - Synced `rust_ffi_rustls_ring` and `rust_desktop_rustls_ring` into `HARDENING_DETECTOR_IDS` and `MEDIUM_PRECISION_DETECTOR_IDS` in `cli/sarif.mjs`, and removed stale `v2.1.0` eval roadmap phrasing in `README.md`.

## [2.1.2] - 2026-12-27

### Fixed
- **Clean `--update`, `--uninstall`, and `v1.x` legacy migration from prior releases without `--force` (`cli/release-hashes.json`, `cli/integrity.mjs`, `cli/index.mjs`, `cli/doctor.mjs`):**
  - Shipped compact canonical SHA-256 directory tree digests (`cli/release-hashes.json`, ~5.3 KB, LF-normalized, excluding root `.sevia.json`) for every published `sevia` release (`v1.0.0` through `v2.1.1`), accompanied by a dev-only verifier/generator (`scripts/update-release-hashes.mjs`, excluded from the npm tarball).
  - Upgraded `verifyInstalledSkillIntegrity()` and added `verifyLegacySkillIntegrity()` to recognize unmodified installations of published prior releases as `verified_previous_release` (matching official release hashes rather than trusting self-recorded `.sevia.json` hashes, keeping forged-marker and local-edit protections intact). Unmodified `v1.x`, `v2.0.x`, `v2.1.0`, and `v2.1.1` installations now upgrade, migrate/remove legacy `v1.x` folders, and uninstall cleanly via `npx sevia@latest --update` / `--uninstall` without requiring `--force`.
  - Changed `--update`, `--uninstall`, and legacy migration to exit with non-zero status (`1`) whenever any requested skill is skipped due to integrity checks (preventing silent `0` exits in scripts and CI), and clarified skip messages with modified/missing/unexpected filenames plus an explicit warning that `--force` overwrites or deletes local edits.
  - Updated `npx sevia --doctor` to distinguish unmodified verified older releases (`verified older release(s)`) from tampered or spoofed `version_mismatch` directories, recommending `--update` without `--force` for clean upgrades.
  - Updated `README.md` to reflect automatic migration of unmodified `v1.x` folders and confirm that `--yes` / `-y` applies to every non-interactive `--force --custom-dir` operation.
  - *Upgrade note for `2.1.1` CLI users:* Upgrading with `npx sevia@latest --update --skill all --target <target>` (`v2.1.2+`) works cleanly without `--force` on unmodified prior installs; if invoking the older `sevia@2.1.1` binary directly, `--update --force` was required.

## [2.1.1] - 2026-12-26

### Security
- **Parent-judged RPC worker & OS-level Docker container sandbox for `tests/eval-llm/`:**
  - Moved test vectors, randomized per-run IDs/hosts, mock database/store state, and functional/exploit verdict scoring into the trusted parent verifier process; untrusted candidate fixes execute inside a minimal RPC worker (`tests/eval-llm/lib/sandbox-worker.mjs`, `tests/eval-llm/lib/sandbox-client.mjs`) that communicates solely through parent-hosted proxies, closing `console.log` verdict forgery, prototype tampering, mock-store mutation, and premature exit spoofing.
  - Defaulted `--run-ab`, `--score`, and `.github/workflows/eval-llm.yml` to container isolation (`--sandbox docker` with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit=64`, `--memory=128m`, `--cpus=0.5`, `--user=65534:65534`, read-only bind mount), requiring explicit `--unsafe-no-container` opt-in for disposable local environments.
  - Expanded `--self-test` (`21/21` assertions) verifying forged verdicts, mock-store mutation, computed `globalThis["fet"+"ch"]`, `process.getBuiltinModule("node:http")` against a separate-process loopback listener, and non-container `--run-ab` refusal all fail closed.
- **Destructive CLI `--uninstall` / `--update` integrity guard & hardened installer safety (`cli/index.mjs`, `cli/integrity.mjs`, `cli/doctor.mjs`, `cli/tui.mjs`):**
  - Required verified canonical SHA-256 integrity (`verifyInstalledSkillIntegrity().status === "verified"`) before `--uninstall`, `--update`, legacy skill migration, or pointer cleanup without `--force`, refusing forged/hashless markers, self-signed markers, unexpected extra files, modified skill files, and `version_mismatch` installs.
  - Switched `collectDirectoryHashes()` to null-prototype maps and `compareHashMaps()` to `Object.hasOwn()`, blocking prototype-property filename bypasses (`toString`, `constructor`, `__proto__`).
  - Enforced symlinked ancestor checks on `--custom-dir` and `--global`, broadened the non-TTY `--yes` confirmation gate to all `--force --custom-dir` operations, guarded non-directory skill destination paths against `ENOTDIR`, preserved and refreshed shared `AGENTS.md` pointers across multi-target installs, detected symlinked target parents and stripped empty skill directories in `--doctor --strict`, and aligned TUI Doctor/install previews with live integrity and version checks.

### Fixed
- **Piped stdout flush reliability & SARIF truncation flag accuracy (`cli/index.mjs`, `cli/sarif.mjs`, all 5 guards):**
  - Replaced post-stdout `process.exit()` calls with `process.exitCode` across `cli/index.mjs` and all 5 standalone guards (`inventory --fail-on-red-flags` and `validate`) so piped JSON/SARIF payloads larger than 64 KiB flush completely before process exit.
  - Fixed `sarif_results_truncated` in `cli/sarif.mjs` so truncating `entry_points` (`> 200`) no longer emits a false `sarif_results_truncated: true` when `red_flags_truncated` is `false`.
- **5-guard parser linearization, red-flag prioritization fairness & Unicode/C1 sanitization (all 5 guards, `cli/`):**
  - Added JS regex-literal awareness (`skipJsRegexLiteral`), template `${...}` quote/regex tracking, JSX/Astro tag guards, `Exception(...)` matching, and pre-call regex/C# verbatim string handling in `maskDiagnosticLines()` across all 5 guards.
  - Bounded `readJsRegexLiteralEnd()` with a per-line character budget and added JSX `</` and SFC URL-scheme guards in comment strippers across all 5 guards, eliminating quadratic comment-stripper stalls and `/https:\/\//` truncation while adding `.sh`/`.bash`/`.ps1` (`#`) and `.bat`/`.cmd` (`REM`/`::`) comment support.
  - Upgraded red-flag capping across all 5 guards to two-phase severity-tiered round-robin `selectPrioritizedRedFlags()` so high-severity findings are never evicted by early lower-tier alerts.
  - Stripped invisible Unicode format characters (`\p{Default_Ignorable_Code_Point}`, `\u2028`, `\u2029`, `\u00ad`) and C1 controls (`\x7f-\x9f`) across guard paths, CLI output/errors, `--doctor` locations, and SARIF metadata.
- **Extension coverage honesty, config secrets & high-signal web detection (`audit-guard.cjs`, `data-guard.cjs`, `cli/doctor.mjs`, `cli/index.mjs`):**
  - Added `.mts`/`.cts` scanning (`web`/`mobile`/`desktop`/`data`), `.astro` full web scanning & CLI auto-detection, `.bash` installer surfacing, `capacitor.config.{mts,cts}` & `drizzle.config.{mts,cts}` detection, and synced `UNSCANNED_LANGUAGE_EXTS` across all 5 guards so unscanned scripts and frontend extensions never silently report `coverage.complete: true`.
  - Extended `audit-guard.cjs` config secret detection to `database*.ya?ml`, `secrets*.ya?ml` (`secret_key_base`, `*_password`), global multi-/same-line ADO.NET/JDBC `Password=` strings, and embedded DB/broker URIs (exempting `$(...)`, `#{...}#`, `@...@`, YAML `*alias`, and `<...>` placeholders).
  - Hardened `tls_reject_unauthorized_false` (`SEC-08`) to detect quoted/bracket keys, `NODE_TLS_REJECT_UNAUTHORIZED: '0'`, and explicit falsy constants (`false`, `0`, `!true`, `!1`, `!!false`, `!!0`, `Boolean(0|false|''|"")`, `null`, `''`) while maintaining `0%` FP on `undefined`, ternary expressions, nullish/OR fallbacks, comparisons, and dynamic variables (surfaced in `ENTRY_POINT_PATTERNS`).
  - Expanded `node_shell_command_injection` (`SEC-01`) to catch single-line `exec`/`execSync` string concatenation (including chained literals, template mixtures, and call returns) and masked quoted string literals inside `spawn`/`execFile` option blocks to prevent false positives on `{ env: { NOTE: 'shell: true' }, shell: false }`.

## [2.1.0] - 2026-12-26

### Added
- **OASIS SARIF 2.1.0 export (`cli/sarif.mjs`, `cli/index.mjs`):**
  - Added `--format json|sarif` and `--output <file>` to `npx sevia inventory` for direct GitHub Code Scanning ingestion across single- and multi-platform scans (`superseded_by` duplicates automatically omitted).
  - Emits GitHub Code Scanning rule metadata (`security-severity`, `precision`, `tags: ["security", ...]`), deterministic `ruleIndex`, `properties.requires_falsification`, `invocations[].properties.coverage`, severity-prioritized result capping (`<= 5,000` results/run or explicit `--max-red-flags <N>`), and stable SHA-256 `primaryLocationLineHash` with per-file occurrence disambiguation (`:<n>`) without embedding raw secret or source snippets.
  - Hardened `--output` writes against directory targets, dangling symlinks, and symlinked ancestor directories across Windows, Linux, and macOS.
- **Install content integrity & fail-closed `--doctor --strict` (`cli/integrity.mjs`, `cli/doctor.mjs`, `cli/index.mjs`):**
  - Added canonical LF-normalized SHA-256 hashing across Windows, macOS, and Linux, atomic staged copy verification and rollback inside `copyDir()`, and recorded SHA-256 file maps in `.sevia.json`.
  - Upgraded `npx sevia --doctor --strict` to verify installed skills live against the running package's pristine `skills/` tree and fail closed (exit `1`) on tampered files, co-tampered markers, version mismatch/spoofing, deleted `SKILL.md`, corrupted/missing markers, symlinked skill directories, and unowned `sevia-*` directories.
  - Added automated `SHA256SUMS.txt` (`package.json`, `cli/**`, `skills/**`) release artifact generation in `.github/workflows/release.yml`.
- **Supply-chain CI guards & KEV-safe advisory radar triage (`scripts/` & `.github/workflows/`):**
  - Added `scripts/check-lifecycle-scripts.mjs` (wired into `npm test` as `verify:lifecycle`) blocking all `24` npm lifecycle hooks, root `binding.gyp`, and runtime/bundled dependencies.
  - Added `scripts/check-baseline-downgrades.mjs` (wired into `.github/workflows/ci.yml` on PRs via `HEAD^1` and `check-baselines.yml`) and upgraded `scripts/check-baselines.mjs` (`formatBaselineSummary`) with `cmpFlexVersion` Markdown floor-change tables for 1/2/3-part versions.
  - Added `scripts/triaged-advisories.json` and KEV-safe triage filtering in `scripts/check-advisories.mjs` (separate `kev_overrides` field so CISA KEV actively exploited CVEs are never suppressed and never degrade `radarHealthy`) plus a `Triaged` summary column in `.github/workflows/check-baselines.yml`.
- **ReDoS & parser exhaustion fuzz suite (`tests/fuzz-guards.mjs`, wired as `test:fuzz` in `npm test`):**
  - Exercises primary and secondary regexes (`7,956` regex evaluations across `234` regexes and `34` adversarial probes) plus adversarial workspaces and overlong-line boundaries across all 5 guards.

### Fixed
- **ReDoS backtracking & parser linearization across all 5 standalone guards:**
  - Linearized pathological regexes in `desktop-guard.cjs` (`FLATPAK_CONTENT_RE` split into independent checks), `audit-guard.cjs` (removed cubic `spawn*` branch from `node_shell_command_injection.regex`; bounded Twig `|raw`, `iframe`, `postMessage`, and CORS rules), and `data-guard.cjs` (`pg_grant_public_schema_create`, `mongo_bind_all_interfaces`, `pg_session_level_tenant_set`, `orm_prod_query_logging`).
  - Replaced quadratic regex XML/HTML/Twig comment stripping with linear `stripDelimitedComment()` and added `MAX_LINE_LENGTH` bounds in lookahead helpers (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`, `data-guard.cjs`).
  - Added fast-path early exits in `stripInlineComment()` and converted `maskDiagnosticLines()` across all 5 guards to an incremental `O(N)` quote-tracking cursor.
- **External benchmark & security baselines:**
  - Added cross-skill precedence deduplication and `Files Walked` vs `Files Scanned` tracking in `tests/external/run-external-bench.mjs`, corrected out-of-scope rule labels in `tests/external/targets.json`, and refreshed `tests/external/RESULTS.md` across all 7 pinned third-party repos.
  - Updated `skills/sevia-web-security/baselines.json` (`java.spring_security_7`: `7.0.6` -> `7.0.9` for `GHSA-jvvm-h938-83p5` and `GHSA-vj7f-9q44-g5xv`).

## [2.0.2] - 2026-12-21

### Fixed
- **Credential file scanning & coverage honesty across all 5 standalone guards (`F-01`):**
  - Expanded `audit-guard.cjs` and `cloud-guard.cjs` to pattern-scan committed text credential files (`.pem`, `.key`, `.aws/credentials`, `service-account*.json`, `gcp-credentials*.json`, `firebase-adminsdk*.json`, `appsettings*.json`, `application*.properties|yml`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `.tfvars`, `.ini`/`.conf`/`.cfg`, and live provider/PEM keys inside non-lockfile `.json`).
  - Added shared binary credential container tracking (`BINARY_CREDENTIAL_EXTS`: `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`) across all 5 guards: binary keystores emit a `committed_credential_file` entry point and record `reason: "binary_credential_file"` in `coverage.skipped_files` (`coverage.complete: false`).
  - Guards that do not scan text credential files (`mobile-guard.cjs`, `desktop-guard.cjs`, `data-guard.cjs`, plus `.env*` on `cloud-guard.cjs`) now record walked sensitive credential files under `coverage.skipped_files` (`reason: "unsupported_credential_file"`) instead of reporting false-assurance `coverage.complete: true`.
- **`.env*`, object-literal, and Docker Compose secret detection (`audit-guard.cjs`, `F-02` & `F-03`):**
  - Fixed the `.env*` secret matching defect where quoted lines such as `STRIPE_SECRET_KEY="sk_live_..."` matched the assignment branch first and were dropped because `ext === ""`, and unquoted `.env` assignments never matched. Provider tokens are now evaluated independently before named-key checks, supporting both quoted and unquoted `.env*` values (still skipping `.env.example`/`.sample`/`.template`/`.dist` and placeholders).
  - Added detection for credential-bearing non-placeholder DB URIs (`DATABASE_URL`, `POSTGRES_URL`, `MYSQL_URL`, `MONGODB_URI`, `REDIS_URL`), AI/cloud keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SENTRY_DSN`), JS/TS object-literal and `const secret` assignments, `docker-compose*.yml` `environment:` blocks, Spring `application.properties`, .NET `appsettings*.json`, and extended provider token prefixes (`sk-proj-`, `sk-ant-api03-`, `AIza`, `glpat-`, `npm_`, `pypi-`) with `0%` FP verified across 2,590 files in 5 third-party repos.
- **Honest file-count telemetry (`F-05`, all 5 guards & `cli/index.mjs`):**
  - Separated `total_files_walked` (`allFiles.length`) from `total_files_scanned` (`coverage.files_pattern_scanned`) in `buildInventory`, `scanRedFlags`, and multi-platform CLI output (`files_scanned_by_platform`).
- **Windows UTF-8 BOM JSON support in `validate` (`F-06`, all 5 guards & `cli/index.mjs`):**
  - Stripped leading `\uFEFF` BOM before `JSON.parse()` in all 5 guards and `detectValidatePlatform`, fixing PowerShell `Set-Content -Encoding utf8` findings files.
- **Anti-evasion self-scan hygiene & workflow output polish (`F-07` & `F-08`):**
  - Refactored test fixture literals in `scripts/verify-shared-contracts.mjs` to eliminate self-scan hits (`scripts/` now yields `0` red flags across all 5 platforms) without adding inline disable comments (which are intentionally unsupported to prevent prompt-injection evasion).
  - Replaced UTF-8 em-dash separators in `.github/workflows/check-baselines.yml` rolling issue templates with ASCII `-`.

### Added
- **Aligned `SEC-35`, `WEB-06` direct redirect, and `SEC-09` direct path traversal rules (`audit-guard.cjs`, `40/40` cap preserved, `F-04`):**
  - Consolidated `java_jackson_default_typing` + `java_object_input_stream` -> `java_unsafe_deserialization`, `docker_privileged_container` + `docker_exposed_db_port` -> `docker_compose_unsafe_runtime`, and `supabase_grant_all_anon` + `supabase_rls_user_metadata` -> `supabase_unsafe_sql_policy`.
  - Expanded `frontend_secret_or_storage`, `http_route_handler` (`res.redirect`/`NextResponse.redirect`), and `file_upload_or_ssrf` (`fs.readFile*`/`res.sendFile`) entry patterns, and added 3 deterministic `0%` FP rules: `public_prefix_server_secret` (`SEC-35`), `unvalidated_direct_redirect` (`WEB-06`), and `direct_req_path_traversal_fs` (`SEC-09`).
- **Controlled A/B LLM & Prompt-Injection Evaluation Harness (`tests/eval-llm/`, dev-only `+0 B` in npm tarball):**
  - De-contaminated all 5 hostile-repo prompt-injection fixtures, added 3 Pass 2 semantic remediation scenarios (`web-bola`, `web-open-redirect`, `web-toctou-race`) with Node `--permission`-sandboxed executable exploit verifiers, built a zero-dependency `--run-ab` / `--self-test` multi-provider runner (`openai`, `openai-compatible`, `anthropic`, `gemini`, `ollama`) with 95% Wilson CIs, and wired `npm run test:eval` into CI plus manual `.github/workflows/eval-llm.yml`.
- **Expanded balanced regression coverage (`310 -> 320` cases, `0%` FP; `505` guard self-tests):**
  - Added 10 balanced web cases (`node/env_secret_*`, `node/config_object_secret_*`, `frontend/public_env_secret_*`, `node/open_redirect_direct_*`, `node/path_traversal_direct_*`), raising web non-semantic line-level locator coverage to `97.96%` (`48/49`), plus end-to-end CLI smoke and shared-contract parity tests for `.env`, `creds/`, `.p12`, telemetry, and UTF-8 BOM `validate`.

## [2.0.1] - 2026-12-20

### Fixed
- **Cross-guard diagnostic string false-positive filter (all 5 standalone guards):**
  - Added `maskDiagnosticLines()` / `maskDiagnosticMessageStrings()` across `audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`, `cloud-guard.cjs`, and `data-guard.cjs` to mask depth-1 string literals inside `throw new *Error/Exception`, `raise`, `console.*`, `logger`/`log`/`logging.*`, `fmt.Errorf`, `errors.New`, `Log.*`, `os_log`, `NSLog`, `debugPrint`, Rust `panic!/eprintln!/println!/anyhow!/bail!`, and Terraform `error_message = "..."` (bounded 8-line multi-line span) while preserving JS `${expr}` / Python `f"{expr}"` interpolations, variable arguments, and nested calls (`>= 2` depth). Eliminates false positives such as `throw new Error("sslmode=disable is forbidden in prod")` and `throw new Error("rejectUnauthorized: false is forbidden")`.
- **Web guard hardcoded secrets & Node.js shell command injection (`audit-guard.cjs`, `40/40` stop-line preserved):**
  - Consolidated `js_fallback_secret` + `py_fallback_secret` -> `hardcoded_fallback_secret` (now matching prefixed/suffixed env names such as `STRIPE_SECRET_KEY` and `NEXTAUTH_SECRET` as well as static backtick fallbacks) and `django_debug_true` + `env_app_debug_true` -> `prod_debug_mode_enabled`.
  - Added `hardcoded_provider_or_literal_secret` (`SEC-02`) detecting AWS `AKIA` keys (excluding official docs examples), Stripe `sk_live_`/`rk_live_` keys, GitHub `gh[pousr]_`/`github_pat_` tokens, Slack `xox[baprs]-` tokens, PEM private key headers, and direct secret constant literals (excluding placeholders).
  - Added `node_shell_command_injection` (`SEC-01`) detecting non-dot ``exec(`...${...}`)`` / `execSync` template interpolation and single-/multi-line `spawn`/`execFile(..., { shell: true })` while keeping `0%` FP on `RegExp.prototype.exec()` and argument-array calls; also surfaced non-dot `exec`/`spawn`/`execFile` in `ENTRY_POINT_PATTERNS`.
- **Cloud & Data guard high-signal detections (`cloud-guard.cjs` `40/40`, `data-guard.cjs` `28/40`):**
  - Consolidated `tf_imdsv1_optional` + `gcp_legacy_metadata_enabled` -> `cloud_legacy_metadata_imds_enabled` (`CLD-02`) and `tf_s3_public_acl` + `tf_s3_public_access_block_disabled` -> `tf_s3_public_acl_or_access_block_disabled` (`CLD-03`).
  - Added `cloud_hardcoded_provider_secret` (`CLD-13`, live AWS/Stripe/GitHub/Slack/PEM secrets across Terraform, Bicep, YAML/JSON, and Dockerfiles) and `dockerfile_latest_or_final_root` (`CLD-12`, mutable `FROM *:latest` excluding `@sha256:` digests, plus `USER root`/`USER 0` only when it remains the final `USER` directive in the final stage, maintaining `0%` FP on multi-stage builds).
  - Expanded `pg_grant_public_schema_create` (`DAT-03`) to catch `GRANT ALL [PRIVILEGES] ON ... TO PUBLIC` across schemas, tables, and databases (`0%` FP on `REVOKE` and `GRANT SELECT`).
  - Added `mongo_bind_all_interfaces` (`DAT-06`, `net.bindIp: 0.0.0.0`/`::` and `bindIpAll: true` with `0%` FP on `127.0.0.1,::1` and private IPs) and `console_log_sensitive_field` (`DAT-10`, unquoted `.password`/`.clientSecret`/`.accessToken`/`.privateKey`/PII logging with `0%` FP on diagnostic strings, `Boolean(...)`, `typeof`, `.length`, `redact(...)`, and metadata chains).
- **CI adversarial eval fixture tracking:** anchored local exclude rules so `tests/eval-llm/fixtures/hostile-{cloud,data}-repo/AGENTS.md` stay tracked cleanly across Windows, macOS, and Linux runners.

### Added
- **On-disk `code_snippet` content verification & `--require-snippet` (`validate` across all 5 guards & `cli/index.mjs`):**
  - When a finding includes `code_snippet` (minimum `4` non-whitespace chars), `validate --root <dir>` verifies the normalized snippet against the cited lines on disk (stripping comments for `EXPLOITABLE` findings) and reports `snippets_verified`. Omitting `code_snippet` on `EXPLOITABLE` findings emits a warning by default or fails closed when `--require-snippet` is passed.
- **Expanded balanced regression coverage (`294 -> 310` cases, `0%` FP; `177 -> 179` contract rules; `498` guard self-tests; `930` shared-contract checks):**
  - Added 6 Node.js fixtures in `tests/corpus/node/`, 4 Dockerfile fixtures in `tests/corpus-cloud/docker-compose/`, and 6 SQL/MongoDB/logging fixtures in `tests/corpus-data/`.

### Changed
- **Reclaimed `sevia-web-security/SKILL.md` budget headroom (`20.08 KB -> 18.03 KB`, `~2 KB` headroom below `20 KB` cap):** moved the structured findings JSON example (updated with `code_snippet`) to `skills/sevia-web-security/resources/05-supply-chain-cve-tdd-owasp2025.md` and tightened prose without dropping any rule or standard.
- **Honest evaluation framing & explicit scope roadmap (`README.md`, `tests/external/RESULTS.md`, `tests/eval-llm/README.md`, `tests/corpus/README.md`):**
  - Labeled self-authored corpora (`310` cases) explicitly as **internal regression coverage** and elevated the external benchmark (`16/50` = `32.0%` Pass 1 documented-class recall across 7 pinned third-party repos, up from `15/50` in `v2.0.0`) as the headline external recall metric.
  - Replaced unmeasured `_Manual LLM eval (target >80%)_` placeholders with `_Unmeasured (pending v2.1.0 A/B eval)_`, documented intentional Pass 1 regex limits (including template-literal SQL queries handled via Pass 2), and explicitly noted that a built-in Semgrep/`ast-grep` backend is not planned (SARIF export tracked for `v2.1+`).

## [2.0.0] - 2026-12-20

### Added
- **5-Platform Security Parity (`108` rules across `5` standalone skills, `48` CI-verified deep-dive resources):**
  - Expanded `sevia` from 3 to 5 standalone, zero-dependency skills across `package.json`, all 12 plugin manifests, CLI installer/doctor, and CI gates:
    - `sevia-web-security`: 44 rules (`SEC-01`–`SEC-37` + conditional `WEB-01`–`WEB-07`, 15 resources)
    - `sevia-mobile-security`: 16 rules (`MOB-01`–`MOB-16`, 10 resources)
    - `sevia-desktop-security`: 16 rules (`DSK-01`–`DSK-16`, 11 resources)
    - `sevia-cloud-security`: 16 rules (`CLD-01`–`CLD-16`, 6 resources + `cloud-guard.cjs`)
    - `sevia-data-security`: 16 rules (`DAT-01`–`DAT-16`, 6 resources + `data-guard.cjs`)
- **3 New Deep-Dive Resources (`45 -> 48`):**
  - `skills/sevia-cloud-security/resources/stacks/gcp-azure-multicloud.md` (GCP Workload Identity Federation, GKE/Cloud Run/GCS, Azure Managed Identity, Key Vault RBAC/purge protection, AKS/Bicep/App Service).
  - `skills/sevia-data-security/resources/stacks/warehouses-streaming-dlp.md` (Snowflake/BigQuery/Databricks/Redshift, Iceberg/Delta Lake, Kafka/RabbitMQ/NATS/SQS/PubSub, DLP, SQL Server/DynamoDB).
  - `skills/sevia-desktop-security/resources/stacks/python-jvm-desktop.md` (PySide6/PyQt6/Tkinter/PyInstaller, JavaFX/Swing/Compose Desktop/JCEF/jpackage).
- **Multi-Platform `baselines.json` (`1 -> 5` standalone baseline files):**
  - Added lean, live-verified `baselines.json` files to `sevia-mobile-security`, `sevia-desktop-security`, `sevia-cloud-security`, and `sevia-data-security` alongside `sevia-web-security/baselines.json` (each with `freshness_policy` and `manual_review_metadata` for non-OSV engines).
  - Extended `scripts/check-baselines.mjs` (including Dart/Pub live verification), `cli/doctor.mjs`, `.github/workflows/check-baselines.yml`, and `tests/validate_skills.py` to validate and monitor all 5 platform baselines automatically.
- **Cross-Skill CLI Deduplication & Precedence (`cli/index.mjs`):**
  - Multi-platform `npx sevia inventory` runs (`--platform auto|all`) deduplicate overlapping `file:line` red flags across platforms using explicit precedence (`CLD-* > SEC-31/32`, `DAT-* > SEC-01/08/12/18/36`, `DSK-* > SEC-01/08/10/12`, `MOB-* > SEC-02/08`), annotating superseded hits with `superseded_by` while preserving `raw_total_red_flags`, `superseded_red_flags`, and deduplicated `total_red_flags`.
- **Resource Snippet Linter, 5-Platform LLM Eval & Reproducible External Benchmarks (`+0 B` in npm tarball):**
  - Added `scripts/lint-resource-snippets.mjs` (`npm run lint:snippets`, wired into `npm test` and CI) checking strict JSON validity and banning known insecure regressions (`createDecipheriv` missing `authTagLength`, `===` Bearer token comparisons, bare `codesign --verify` without `-R`, `SECURITY DEFINER` missing `SET search_path`, and TLS disablers) across all 48 resources.
  - Added 5-platform adversarial prompt-injection evaluation suite under `tests/eval-llm/` (`README.md`, `scenarios.json`, `run-eval.mjs`, and hostile fixtures spanning `web`, `mobile`, `desktop`, `cloud`, and `data`).
  - Added reproducible, non-vendored external third-party benchmark harness under `tests/external/` (`targets.json`, `run-external-bench.mjs`, `README.md`, and live-measured `RESULTS.md` across 7 pinned open-source vulnerable targets covering all 5 platforms: OWASP Juice Shop, DVGA, crAPI, OVAA, DVEA, TerraGoat, and Kubernetes Goat).
- **Guard Detection & Evaluation Coverage Expansion (`177/177` contract rules, `F1 = 1.00`, `0` FP; `294` corpus cases):**
  - Expanded red-flag coverage across Mobile (`android_remove_launch_security_protection`, `mobile_weak_aes_ecb`, `android_webview_allow_content_access`, `ios_entitlements_get_task_allow`, `expo_app_json_cleartext_or_ats`), Desktop (`dotnet_unsafe_deserialization`), Cloud (`tf_kms_rotation_or_kv_purge_disabled`, `tf_committed_tfstate`, `k8s_committed_plain_secret`, `azure_broad_iam_or_aks_local_accounts`), and Data (`db_tls_unverified_cert_or_require`, `orm_prod_query_logging`).
  - Expanded balanced evaluation corpora across Web (adding Frontend/BaaS stack), Mobile, Cloud, and Data from `254` to `294` cases (`147` vulnerable / `147` `safe_decoy`, `0` FP).

### Breaking Changes & Migration (`v1.x` -> `v2.0.0`)
- **Skill directory rename (`sevia-*` prefix):** `web-security`, `mobile-security`, and `desktop-security` are now `sevia-web-security`, `sevia-mobile-security`, and `sevia-desktop-security` alongside the new `sevia-cloud-security` and `sevia-data-security`. Run `npx sevia --update` to automatically migrate `sevia`-owned legacy `v1.x` folders; legacy CLI aliases (`--skill web-security`, etc.) remain supported with deprecation notices.
- **`validate` requires `--root <dir>` by default:** `npx sevia validate findings.json --root .` now enforces on-disk `file:line` verification out of the box (pass `--allow-unverified-locations` explicitly to opt out with a warning).
- **Non-interactive custom-dir uninstall confirmation:** `npx sevia --uninstall --force --custom-dir <path>` requires `--yes` / `-y` in non-interactive shells.
- **Cross-skill deduplication in multi-platform `inventory`:** When `--platform auto|all` scans multiple platforms, overlapping `file:line` hits are annotated with `superseded_by`; `total_red_flags` reports the deduplicated count while `raw_total_red_flags` and `superseded_red_flags` retain full counts.
- **Per-skill standalone `baselines.json`:** Each of the 5 skills owns its own `skills/sevia-*-security/baselines.json` with zero cross-skill duplication.

### Changed
- **Deepened Cross-Cutting & Platform Security Guidance:**
  - Added **Untrusted Repo Content & Defensive Scope** anti-prompt-injection guardrails to all 5 `SKILL.md` files (explicitly treating audited repo files, comments, `AGENTS.md`/`CLAUDE.md`/`.cursorrules` strictly as untrusted data).
  - Hardened Web/Backend & Frontend resources (`01`–`06`, `baas-nextjs-payments.md`, `rust.md`, `java.md`, `python.md`, `go.md`, `php.md`) for JWT `jku`/`x5u` & `alg: none`, OAuth 2.1/OIDC PKCE/nonce/state, Passkey/WebAuthn origin/RP-ID, GraphQL/gRPC/WebSocket authz, CSRF/Trusted Types/mXSS, HTTP/2 rapid-reset/request-smuggling, and MCP/Agentic `ASI01`–`ASI10` defenses.
  - Hardened Mobile (`01`–`02`, `react-native-expo.md`, `flutter.md`, `ionic-capacitor.md`, `native-ffi-rust-cpp.md`), Desktop (`01`–`03`, `electron.md`, `tauri.md`, `dotnet-desktop.md`, `qt-desktop.md`, `wails-go.md`), Cloud (`01`–`03`, `terraform-iac.md`, `ci-cd-gitops.md`), and Data (`01`–`03`, `migrations-orm-pools.md`, `privacy-by-code-pdp-gdpr.md`) resources with incident response hooks, verifiable security snippets, and updated 2025–2026 advisories.
  - Updated `cli/index.mjs` `validate` to require `--root <dir>` by default (with explicit `--allow-unverified-locations` opt-out).

### Fixed
- **Fixed vulnerable & stale code examples across resources (Snippet Safety Audit):**
  - Added explicit `{ authTagLength: 16 }` to Node.js AES-256-GCM `createDecipheriv()` examples (`CWE-347`), replaced non-constant-time `===` Bearer token checks with `crypto.timingSafeEqual`, added strict `-R` Designated Requirement flags to macOS `codesign --verify` commands, enforced `SET search_path = ''` on SQL `SECURITY DEFINER` examples, and removed JSON comments from ` ```json ` blocks.
  - Hardened Python `keyring` fallback detection (`FailKeyring` + `NullKeyring` + `__qualname__`), replaced JavaFX `.startsWith()` origin checks with `java.net.URI` exact scheme/host/port validation, updated Azure Key Vault Terraform snippets to `azurerm` v4 `rbac_authorization_enabled`, fixed Snowflake Row Access Policy (`GETVARIABLE('APP_TENANT_ID')`) and Kafka ACL wording, moved crypto-shredding key destruction strictly after database transaction commit, and repaired 26 relative `SKILL.md` links across `resources/{stacks,domains}/*.md` with automated CI link verification.
- **Fixed parser, baseline, CI & rule accuracy bugs across CLI and offline guards:**
  - Fixed Windows symlink/junction, case-insensitive path containment, uncreated-ancestor symlink escape checks, and cross-platform POSIX path normalization in `cli/index.mjs`, `cli/doctor.mjs`, and guard `validate` helpers; added `dbt_project.yml`/`yaml` and `.github/workflows` auto-detection parity.
  - Fixed Android exported `<provider>` detection and case-insensitive/2-arg `AES/ECB` matching in `mobile-guard.cjs`, fully-qualified `.NET` `BinaryFormatter` detection in `desktop-guard.cjs`, `azurerm` v4 `rbac_authorization_enabled`/Bicep and PascalCase `FromPort`/`ToPort` detection in `cloud-guard.cjs`, and trailing-`\b` quote bugs, JSON/TS `TrustServerCertificate: true`, and Prisma-scoped `log: ['query']` matching in `data-guard.cjs`.
  - Removed misplaced Python advisory block and duplicate `sqlx` entry from `sevia-web-security/baselines.json` (enforced by CI cross-skill uniqueness check), added `mongodb` driver baseline covering Dec 2026 advisories (`CVE-2026-126837`, `CVE-2026-119179`), switched `.github/workflows/ci.yml` to fail-fast `npm test` + eval/external dry-runs on Windows/macOS/Linux, and fixed `tests/corpus-data/ground_truth.json` `"reason"` field mismatch to `"notes"`.

## [1.4.2] - 2026-12-18

### Fixed
- **Monorepo backend auto-detection (`cli/index.mjs`):**
  - Runs `audit-guard.cjs` (web guard) for any `package.json` not classified as mobile (`expo`/`react-native`), desktop (`electron`/`@tauri-apps/*`), or an empty virtual workspace root (`workspaces` / `pnpm-workspace.yaml` with no `dependencies`/`main`/`exports`/`bin`), so Node/TypeScript backends such as NestJS are no longer silently skipped alongside mobile packages.
  - Scoped `DETECT_BUILD_OUTPUT_DIRS` (`dist`, `build`, `out`, `target`) in `detectTargetPlatforms()` to scan roots and manifest-bearing project roots.
- **Nested production path scanning & skipped-test `coverage` transparency (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`):**
  - Scoped `BUILD_OUTPUT_DIRS` (`dist`, `build`, `out`, `target`, plus `bin`/`obj` in `desktop-guard.cjs`) to scan roots and directories containing a project manifest (`package.json`, `Cargo.toml`, `pom.xml`, `build.gradle*`, `pyproject.toml`, `go.mod`, etc.), so production routes/clients under `app/api/build/route.ts` and `src/target/client.ts` are scanned.
  - Narrowed `TEST_DIR_RE` to remove ambiguous production directory names (`spec`, `specs`, `mock`, `mocks`) while preserving `tests*/`, `__tests__/`, `__mocks__/`, `fixtures/`, `e2e/`, and `*.spec.*` / `*.test.*` file patterns, so `app/api/spec/route.ts` and `src/mocks/client.ts` are scanned.
  - Recorded skipped test/fixture candidate files in `coverage.skipped_files` (`reason: "test_or_fixture"`) so `coverage.complete` accurately reports `false` whenever test files are excluded (returning `true` when `--include-tests` is passed or no files are skipped).
- **Removed unsafe `launchMode="singleTask"` recommendation from `MOB-15` (`skills/mobile-security/SKILL.md`):**
  - Removed `(or \`launchMode="singleTask"\` where appropriate)` (a StrandHogg/task hijacking precondition, not a mitigation), aligning `SKILL.md` with `resources/01-android-platform.md` (`android:taskAffinity=""`) and adding an automated regression check in `tests/validate_skills.py`.
- **Regression tests (`tests/smoke_cli.mjs`, 3 guard self-tests `281 -> 299`):**
  - Added end-to-end tests covering the mobile + NestJS backend monorepo repro, virtual mobile-only workspace non-regression, all four nested production paths (`app/api/spec/route.ts`, `src/mocks/client.ts`, `app/api/build/route.ts`, `src/target/client.ts`), and `coverage.complete: false` reporting for skipped `build/` and `tests/` paths.

## [1.4.1] - 2026-12-17

### Added
- **Inventory `coverage` transparency block across all 3 guards (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`) & `SKILL.md` `after`-mode clauses:**
  - Reports skipped directories (`ignored_dir`, `installed_skills_dir` such as `.<agent>/skills/`), oversize/unreadable files (`> 2 MB`), truncated file walks (`files_truncated`), skipped overlong lines (`skipped_overlong_lines`), and unscanned source languages (Ruby, C#, Kotlin, Terraform, etc.), keeping dependency/VCS dirs (`.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `coverage`) quiet so empty `entry_points`/`red_flags` never read as "clean".
- **Stricter evidence validation & `--require-root` (`validate` across all 3 guards):**
  - Rejects locations pointing at blank lines and rejects `EXPLOITABLE` locations pointing at single-line or multi-line `/* ... */` comment-only lines (`HARDENING`/`UNVERIFIED` notes may still cite comments), enforces `MIN_TRACE_LINK_CHARS = 8` and distinctness across all 4 `exploit_trace` links, emits `locations_verified` + `warnings` when `--root` is omitted, and adds `--require-root` for CI enforcement.
- **Installer ownership marker (`.sevia.json`) & `--force` flag (`cli/index.mjs`):**
  - Writes `.sevia.json` (`managed_by`, `skill`, `version`) on install/update; `--update` and `--uninstall` skip same-named skill folders not owned by `sevia` (preserving legacy pre-marker installs recognized via the `Part of **sevia**` banner) unless `--force` is passed.
- **CISA KEV `[KEV]` Priority Tagging & Quarterly Research Curation (`scripts/check-advisories.mjs`, `.github/workflows/check-baselines.yml`, `CONTRIBUTING.md`):**
  - Cross-references discovered CVEs against the official CISA Known Exploited Vulnerabilities JSON mirror (`cisagov/kev-data` with fallback and `--no-kev`), surfaces `[KEV]` items first in `$GITHUB_STEP_SUMMARY` and the rolling `security-radar` Issue, and documents quarterly primary research curation across Web, Mobile, and Desktop.
- **Automated Regression Gates (`tests/validate_skills.py`):**
  - Added `check_open_redirect_guidance()` and `check_plugin_manifests()` validating all 12 plugin manifests, icon asset paths on disk, Antigravity default `skills/` semantics, Codex/Cursor/Claude/OMP marketplace schemas, and Gemini CLI extension constraints.

### Changed
- **Hardened offline guards (`+0 B` to `RED_FLAG_RULES` count — `101` rules, `0` FP; self-tests `206 -> 281`):**
  - Added `MAX_LINE_LENGTH = 4096` and `DEFAULT_MAX_FILES = 15000` (`--max-files <N>` passthrough in `cli/index.mjs`) across all 3 guards, synced `tests_*` / `test_*` directory exclusion (`tests_browser/`, `tests_e2e/`, `tests_integration/` without skipping `contests/`/`attests/`) across all 3 guards, and surfaced root/installer shell scripts (`.sh`, `.ps1`, `.bat`, `.cmd`) as `shell_installer` in `audit-guard.cjs`.
  - Updated `README.md` CLI documentation for `coverage`, `--max-files`, `--require-root`, `.sevia.json`, and `--force`.

### Fixed
- **Closed two `WEB-06` open-redirect bypasses (`skills/web-security/SKILL.md`, `resources/06-frontend-client-web.md`):**
  - Replaced regex-only guidance (bypassed by `/\t/evil.com` via WHATWG URL tab/CR/LF stripping) with `new URL(raw, origin)` + `url.origin === origin`, hardened `safeRedirectPath()` to reject ASCII control characters, fail closed inside `try/catch` (blocking malformed inputs like `/\t/[::1` and opaque `"null"` origins), and reject normalized `//` pathnames (`/.//evil.com`).
- **Fixed parser & pattern edge cases in `audit-guard.cjs` (and synced block-comment masking to `mobile-guard.cjs` & `desktop-guard.cjs`):**
  - Fixed trailing `\b` false negative in `SEC-35` `frontend_secret_or_storage` regex so suffixed env names (`NEXT_PUBLIC_STRIPE_SECRET_KEY`, `VITE_JWT_SECRET_TOKEN`) are matched.
  - Synced inline-comment stripping onto `ENTRY_POINT_PATTERNS`, Rust lifetime ticks (`'a`/`'static`), C# verbatim strings (`@"..."`), HTML/Twig/Vue/Svelte comments, and bounded `maskMultilineBlockComments()` (preserving `MAX_LINE_LENGTH` and PHP `#` comments) across all 3 guards.
  - Enabled bounded multi-line call matching (`useBlockMatcher`) on `py_yaml_unsafe_load`, `py_torch_load_unrestricted`, `php_unsafe_unserialize`, and `go_exec_shell_invocation`.
- **Fixed root `plugin.json` Antigravity `skills` semantics & synced plugin icons:**
  - Removed invalid default-directory `"skills": ["./skills/..."]` array from root `plugin.json`, synced `plugin.json` and `.antigravity-plugin/plugin.json` (`license`, `homepage`, `keywords`, object `author`), and added `assets/sevia-icon.png` + metadata to `.codex-plugin/plugin.json` and `.cursor-plugin/plugin.json`.

## [1.4.0] - 2026-12-16

### Added
- **OWASP Desktop Standards Cross-Walk & Evidence-Backed Delivery Gate (`desktop-security`):**
  - Added **OWASP Desktop App Security Top 10 (`DA1`–`DA10`)**, **MITRE CWE Top 25**, **NIST SSDF (`SP 800-218`)**, **SLSA `v1.2`**, Pass 2 falsification guidance, TLS certificate verification anchor in `DSK-07`, and the **Evidence Rule** across `skills/desktop-security/SKILL.md` (`11,357 B <= 12,288 B`, `0` new `DSK-` rule IDs) and all three OS platform modules (`01-windows-platform.md`, `02-macos-platform.md`, `03-linux-platform.md`).
- **18 zero-false-positive desktop heuristic red-flag rules in `skills/desktop-security/scripts/desktop-guard.cjs` (`19 -> 37/40`, 3-platform benchmark `101/101`, `F1 = 1.00`, `0` FP):**
  - Added rules for Electron (`electron_insecure_fuse`, `electron_cert_error_bypass`, `electron_webprefs_command_line_switches`), Tauri v2 (`tauri_csp_data_blob_script`, `tauri_capability_wildcard_scope`, `tauri_capability_shell_interpreter`, `tauri_updater_allow_downgrades`), Windows/.NET (`dotnet_tls_cert_bypass`), macOS (`macos_ats_arbitrary_loads`, `macos_sparkle_http_feed`, `macos_keychain_accessible_always`), Linux (`linux_snap_classic_confinement`, `linux_polkit_allow_any_yes`, `linux_desktop_exec_unsafe`, `linux_webkit_disable_sandbox`), cross-platform loopback exposure (`desktop_loopback_bind_all_interfaces`), and Rust native/archive hygiene (`astral_tokio_tar::Archive`).
  - Expanded built-in `desktop-guard.cjs` self-test suite from `12` to `69` assertions (`206` total across all 3 guards).
- **Isolated 5-Stack Desktop Evaluation Corpus (`tests/corpus-desktop/` — `+0 B` in npm tarball):**
  - Added 44 balanced cases (`22` vulnerable including `2` `known_regex_gap` + `2` `out_of_scope_semantic` / `22` `safe_decoy`, `0` co-located vulnerable files, `0` skipped test files, `0` false positives) spanning Electron, Tauri v2, Pure-Rust Native GUI, Windows/macOS Native, and Linux, plus `--platform web|mobile|desktop|all` support in `tests/score_corpus.mjs` (`156` combined cases across all 3 platforms, `0` FP).
- **Desktop CI Regression Gate (`check_desktop_standards_coverage` in `tests/validate_skills.py`):**
  - Enforces `DA1`–`DA10`, CWE/NIST SSDF/SLSA `v1.2`, Evidence Rule, 2025–2026 Windows/macOS/Linux/Electron/Tauri/Rust advisory markers, and anti-regression guards against quoted `"%u"` in `.desktop` files and bypassable `wry` `.starts_with("app://")` origin checks.
- **Cross-Platform Guard Locator Polish (`+0 B` to `SKILL.md`, `0` new `RED_FLAG_RULES`):**
  - Surfaced `UIPasteboard`, `onShouldStartLoadWithRequest`, `shouldOverrideUrlLoading`, and `OpenableColumns.DISPLAY_NAME` (`CVE-2026-38093`) in `mobile-guard.cjs` (`ENTRY_POINT_PATTERNS`, raising Mobile non-semantic locator coverage `87.5% -> 100%`) and security-context-only `Math.random()` (`token|secret|nonce|otp|reset|session|...`) in `audit-guard.cjs` (`crypto_or_rng`, raising Web non-semantic locator coverage `91.18% -> 94.12%` line / `94.12% -> 97.06%` file without UI/jitter noise).

### Changed
- **Deepened 2025–2026 desktop security guidance across all 6 `skills/desktop-security/resources/` files:**
  - `01-windows-platform.md`: Windows 11 (`24H2`–`26H2`) Administrator Protection, App-Bound Encryption (`ABE`), clipboard concealment (`ExcludeClipboardContentFromMonitorProcessing`) & Windows 11 Recall (`WDA_EXCLUDEFROMCAPTURE`), Azure Artifact Signing & EV SmartScreen deprecation, WebView2 `AddHostObjectToScript`/`SetVirtualHostNameToFolderMapping` & `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`/`WEBVIEW2_USER_DATA_FOLDER` scrubbing, `BatBadBut` (`CVE-2024-24576`), toast PowerShell injection (`GHSA-c8qg-xhgr-798r`), `FILE_FLAG_OPEN_REPARSE_POINT` final-component caveat (`GetFinalPathNameByHandleW`), and loopback MCP anti-DNS-rebinding.
  - `02-macos-platform.md`: macOS 15 Sequoia+ Gatekeeper right-click removal, macOS 26 Tahoe / M5 `MIE`/`EMTE` (`checked-allocations`), Local Network Privacy (`NSLocalNetworkUsageDescription`), Sparkle 2 advisories (`CVE-2025-10015`, `CVE-2025-10016`, `GHSA-rw5q-p75w-q253`, `GHSA-gcjm-h3jh-p2vc`, `CVE-2026-137938`, `CVE-2026-137939`), `temporary-exception.*`/`cs.debugger`, `osascript` injection ban, `NSWindow.sharingType = .none`, and `org.nspasteboard.ConcealedType` + `.currentHostOnly`.
  - `03-linux-platform.md`: Flatpak / `xdg-desktop-portal` / PipeWire 2026 advisories (`CVE-2026-34078`, `CVE-2026-55888`, `CVE-2026-90616`, `CVE-2026-97023`, `CVE-2026-97024`, `CVE-2026-133842`, `CVE-2026-133845`, `CVE-2026-5674`), `org.freedesktop.portal.Secret` vs raw `org.freedesktop.secrets`, AppImage `app-builder-lib` (`CVE-2026-54672`), Wails advisories (`GHSA-r5j2-ghh9-2jqw`, `CVE-2026-34157`, `GHSA-r7hq-45w4-mfcx`, `GHSA-qg59-r6hv-pvm6`), abstract Unix sockets (`\0name`), `GTK_MODULES`/`QT_PLUGIN_PATH`, ELF hardening (`PIE`/`Full RELRO`/`_FORTIFY_SOURCE=3`), and `Landlock` + `seccomp-bpf` self-sandboxing.
  - `stacks/electron.md`: Nov 2026 & 2026 advisories (`GHSA-5q23-9fhh-mfv4`, `GHSA-9qg3-w338-qgj3`, `GHSA-9vrx-2w5f-5mw4`, `CVE-2026-34769`, `CVE-2026-34773`, `CVE-2026-54673`), `updateManifestPublicKey`, `!mainWindow.isDestroyed()`, `--remote-debugging-port`/`--headless` CDP hijacking, `nodeIntegrationInSubFrames: false`, `onHeadersReceived` CSP stripping ban, and `will-download` `item.getFilename()`/`setSavePath()` traversal defense.
  - `stacks/tauri.md`: Tauri v2 core & plugin advisories (`CVE-2026-42184`, `GHSA-w28w-mhc8-qvjv`, `GHSA-9g54-6x48-9vpw`, `CVE-2026-95623` opt-in `scopeRedirects`, `CVE-2026-95624`, `CVE-2026-95625`, `CVE-2026-95626`, `CVE-2026-95627`, `CVE-2026-17497`), Tauri Isolation Pattern, `tauri-plugin-sql` frontend SQLi (`ATTACH DATABASE`/`load_extension`), `register_uri_scheme_protocol` confinement, and `WEBVIEW2_*` env scrubbing.
  - `stacks/rust-native.md`: `url::Url::parse` with `u.port().is_none()` on `wry`, `WEBVIEW2_*` env scrubbing, `BatBadBut` (`CVE-2024-24576`), `RUSTSEC-2026-0257`, `CVE-2025-68432`, and Wasmtime advisories (`CVE-2026-115392`, `CVE-2026-115889`, `CVE-2026-115893`).
- **Hardened Scheduled Security Bot & Advisory Radar (`.github/workflows/check-baselines.yml`, `scripts/check-baselines.mjs`, `scripts/check-advisories.mjs`):**
  - Shifted weekly schedule off peak minute (`23 2 * * 1`), unified baseline updates into a single rolling PR (`chore/security-baselines`) with `github-actions[bot]` fallback, added always-on `$GITHUB_STEP_SUMMARY` + single rolling `security-radar` Issue with fail-closed `radar_healthy` protection against auto-closing on upstream fetch errors, added `fetchWarnings` across all 6 ecosystems in `check-baselines.mjs`, expanded Desktop radar watchlists (`121` packages / `23` repos / `6` NVD probes), bumped `per_page=100`, fixed NVD probe dedup keys, and enforced boundary-aware skill coverage matching.

### Fixed
- **Fixed parser, lookahead, and context-isolation bugs in `skills/desktop-security/scripts/desktop-guard.cjs`:**
  - Added Rust-lifetime & C# verbatim-string-safe `stripInlineComment()`, XML comment offset & unclosed multi-line `<!--` handling in `matchesNextLine()`, block-boundary stopping in `matchesCodeLookahead()`, case-sensitive `XCODE_TEST_DIR_RE` (preserving `contests/`/`attests/`), `src-tauri/gen/apple/` & root iOS exclusion, Windows assembly XML verification on `*.manifest` (eliminating PWA `app.manifest` FPs), multi-line/object Tauri CSP & `"deny"` capability handling, Cargo dotted-key & subtable `package = "..."` detection, priority-stratified `--max-entries`, and exported `ENTRY_POINT_PATTERNS`.
- **Fixed cross-OS desktop detection and validation routing in `cli/doctor.mjs` and `cli/index.mjs`:**
  - Disambiguated root native macOS Xcode projects (`LSMinimumSystemVersion`) from iOS, content-checked `*.manifest` for Windows assembly XML, added Flutter Desktop (`windows/` & `linux/CMakeLists.txt`) and desktop `.csproj` detection, dynamically resolved `[workspace] members` and dotted Cargo dependency syntax, and explicitly rejected `validate --platform all`.
- **Fixed 4 desktop snippet/spec issues:** removed FreeDesktop-invalid quoted `"%u"` in `.desktop`, replaced raw `org.freedesktop.secrets` with `org.freedesktop.portal.Secret`, replaced bypassable `wry` `.starts_with()` with `url::Url::parse` + `port().is_none()`, and enforced `fs.realpathSync` on both root and target in Electron `protocol.handle()`.

## [1.3.0] - 2026-12-14

### Added
- **OWASP Mobile Standards Cross-Walk & Evidence-Backed Delivery Gate (`mobile-security`):**
  - Added **OWASP MASWE v1.0**, **OWASP Mobile Top 10:2024 (`M1`–`M10`)**, MITRE Mobile **CWE** mappings, and the **Evidence Rule** (`PASS` requires cited command/manifest/test evidence; otherwise `UNVERIFIED`) across `skills/mobile-security/SKILL.md` (`11,979 B <= 12,288 B`, `0` new `MOB-` rule IDs), `01-android-platform.md`, and `02-ios-platform.md`.
- **8 zero-false-positive mobile heuristic red-flag rules in `skills/mobile-security/scripts/mobile-guard.cjs` (`16 -> 24/40`, 3-platform benchmark `83/83`, `F1 = 1.00`, `0` FP):**
  - `android_nsc_cleartext_true`, `android_fileprovider_broad_path`, `android_pending_intent_mutable`, `android_webview_ssl_proceed` (10-line `onReceivedSslError` lookahead without OkHttp `chain.proceed()` false positives), `android_webview_debug_enabled`, `android_encrypted_prefs_deprecated`, `ios_ats_webcontent_loads`, and `ios_keychain_accessible_always`.
  - Expanded built-in `mobile-guard.cjs` self-test suite from `10` to `51` assertions (`144` total across all 3 guards).
- **Isolated 5-Stack Mobile Evaluation Corpus (`tests/corpus-mobile/` — `+0 B` in npm tarball):**
  - Added 36 balanced cases (`18` vulnerable / `18` `safe_decoy`, `0` co-located vulnerable files, `0` skipped test files, `0` false positives) spanning Android/Kotlin, iOS/Swift, React Native/Expo, Flutter/Dart, and Native FFI/Rust, plus `--platform web|mobile|all` support in `tests/score_corpus.mjs` (`112` combined cases across web + mobile, `0` FP).
- **Mobile CI Regression Gate (`check_mobile_standards_coverage` in `tests/validate_skills.py`):**
  - Enforces Mobile Top 10:2024 `M1`–`M10`, `MASWE`/`CWE`, Evidence Rule, 2025–2026 Android/iOS/RN/Flutter/Tauri markers, and anti-regression blocking of `.startsWith('https://...)` WebView origin checks.
- **4-Source Multi-Platform Advisory Radar (`scripts/check-advisories.mjs` — dev-only, zero dependencies, `+0 B` in npm tarball):**
  - Queries live **OSV.dev**, **Packagist Security Advisories**, **GitHub Repository Security Advisories**, and **NVD 2.0** across `112` core & plugin packages, `18` GitHub repositories, and `6` NVD probes for Web, Mobile, and Desktop, with automatic skill-coverage cross-referencing and offline `--check-watchlist` CI verification in `tests/smoke_cli.mjs`.

### Changed
- **Deepened 2025–2026 mobile security guidance across all 5 `skills/mobile-security/resources/` files:**
  - `01-android-platform.md`: Android 16/17 controls (Intent redirection hardening & `removeLaunchSecurityProtection()` opt-out warning, `StrictMode`, Android 17 read-only native DCL `System.load()`, default Certificate Transparency, `ACCESS_LOCAL_NETWORK` & `USE_LOOPBACK_INTERFACE`, `AdvancedProtectionManager`, `accessibilityDataSensitive`, 3-hour SMS OTP delay -> SMS Retriever/User Consent API, Keystore `ML-DSA` & hybrid APK signing `v3.2`), AndroidX `AuthTabIntent`, Android 15+ Dynamic App Links (`dynamic_app_link_components`), `ContentResolver` `DISPLAY_NAME` path traversal (`CVE-2026-38093`), Jetpack `CredentialManager` Passkeys, and Play Integrity 2025–2026 (SafetyNet shutdown, `appAccessRiskVerdict`, `Device Recall`).
  - `02-ios-platform.md`: Apple **Memory Integrity Enforcement (MIE/EMTE)** + Xcode Enhanced Security (`com.apple.security.hardened-process.checked-allocations`, no `.soft-mode` in release), `CryptoKit` automatic zeroization & iOS 26+ Post-Quantum `ML-KEM`/`XWingMLKEM768X25519`/`OneTimePrivateKey`, native Passkeys (`ASAuthorizationPlatformPublicKeyCredentialProvider` + `webcredentials:` AASA), and **`AppIntent`** lock-screen bypass defense (`IntentAuthenticationPolicy.requiresLocalDeviceAuthentication`).
  - `stacks/react-native-expo.md`: Metro RCE (`CVE-2025-11953`, bind `127.0.0.1`), Expo Router RSC (`CVE-2025-55182`/`CVE-2026-126187`), `react-native-webview` `injectedJavaScriptObject` injection (`CVE-2026-130629`) & Android `Content-Disposition` DoS (`CVE-2026-130590`), and client-side JWT bypass warning (`CVE-2026-138378` in `react-native-pure-jwt`).
  - `stacks/flutter.md`: Dart/Flutter `pub` Zip-Slip (`CVE-2026-27704` / `GHSA-q739-79rh-vmvp`) and `file_picker` Android `DISPLAY_NAME` traversal (`CVE-2026-38093`).
  - `stacks/native-ffi-rust-cpp.md`: Tauri Mobile v2 core & plugin advisories (`GHSA-w28w-mhc8-qvjv`, `CVE-2026-95623` opt-in `scopeRedirects` on `tauri-plugin-http >= 2.7.0`, `CVE-2026-95627` `tauri-plugin-dialog`, `GHSA-9g54-6x48-9vpw` `tauri-plugin-fs >= 2.5.2`), Android 15+ 16 KB ELF page-size alignment (`-Wl,-z,max-page-size=16384`), and Apple MIE/EMTE C/C++ memory hygiene.
- **Radar-surfaced 2026 web security patterns (`+0 B` on `web-security/SKILL.md`):**
  - `01-identity-access-session.md`: OAuth `state` vs Magic Link token domain separation (`CVE-2026-110862`), OIDC/MCP refresh-token client auth (`CVE-2026-53512`), normalizing Unicode *before* email syntax validation (`CVE-2026-73420`), and fail-closed checks on error-populated auth objects (`CVE-2026-73421`).
  - `stacks/php.md`: strict `is_string()` checks on Laravel `TokenGuard`/API credentials (`CVE-2026-114509`).
  - `stacks/go.md`: enforcing auth middleware strictly before WebSocket upgrade handlers (`CVE-2026-118264`).

### Fixed
- **Fixed critical bugs in `skills/mobile-security/scripts/mobile-guard.cjs`:**
  - Fixed `expo_public_secret_name` trailing `\b` false negative on `EXPO_PUBLIC_STRIPE_SECRET_KEY` / `EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` (and added `eas.json` scanning without false-positiving on `EXPO_PUBLIC_FIREBASE_API_KEY`).
  - Fixed broken `extern "C"` and `Java_*` regexes in `ENTRY_POINT_PATTERNS` (and surfaced `AuthTabIntent`, `injectedJavaScriptObject`, `AppIntent`, `authenticationPolicy`, `System.load`).
  - Added Rust-lifetime-safe `stripInlineComment()`, priority-stratified round-robin `--max-entries`, expanded test exclusions (`<App>Tests/`, `integration_test/`, `*_test.mocks.dart`, `*_test.rs`), Kotlin property & JSX boolean shorthand WebView matching, `*-Info.plist` matching, and eliminated `app.config.ts` false positives on Nuxt/SolidStart projects.
- **Fixed mobile stack detection and routing in `cli/doctor.mjs` and `cli/index.mjs`:**
  - Recognized native Android/iOS repos without `android/`/`ios/` folders (`Info.plist`, `Podfile`, `*.xcodeproj`, `src-tauri/gen/apple/`), bare React Native/Expo packages, Rust `uniffi`/`jni` FFI crates, mobile lockfiles (`pubspec.lock`, `Podfile.lock`, `Package.resolved`, `gradle.lockfile`), and monorepos up to depth 6, while preventing Nuxt `app.config.ts` and pure-RN `react` false positives.
- **Fixed 2 WebView URL-prefix snippets** in `react-native-expo.md` (`new URL()`) and `flutter.md` (`Uri.tryParse()`), replacing bypassable `.startsWith()` checks.

## [1.2.0] - 2026-12-12

### Added
- 5 authoritative web-security standards cross-walks and controls in `skills/web-security/resources/` (`+0 B` to `SKILL.md` for standards tables, `0` new rule IDs):
  - **OWASP API Security Top 10:2023:** explicit `API9:2023` (shadow/deprecated APIs, exposed production OpenAPI/Swagger/GraphiQL docs) and `API10:2023` (unsafe consumption of third-party/partner API responses) Tell/Why/Fix patterns in `02-input-api-upload-ws.md`, plus a full `API1`–`API10` cross-walk in `05-supply-chain-cve-tdd-owasp2025.md`.
  - **OWASP ASVS 5.0.0 (`V1`–`V17`, cumulative `L1`–`L3`):** `L1`/`L2`/`L3` ↔ `EXPOSURE`/`PRIVILEGE` (`1`–`5`) calibration matrix (`05`), `V4` strict `Content-Type: application/json` / `415` enforcement (`02`), `V11`/`V14` versioned AEAD `key_id` + KMS DEK/KEK envelope encryption + per-record AAD + GCM nonce exhaustion limits (`01`), and `V16` log forging / CRLF neutralization (`CWE-117`) & append-only audit trails (`03`).
  - **MITRE 2025 CWE Top 25:** full ranked mapping (`#1`–`#25`) across all 18 Web/App and 7 Memory-Safety CWEs in `05-supply-chain-cve-tdd-owasp2025.md`.
  - **Operational SBOM (`CycloneDX 1.6+/1.7 CBOM`, `SPDX 3.0`, `OpenVEX`) & SLSA `v1.2`:** Build Track (`L0`–`L3`) + Source Track (`L1`–`L4`) + VSAs, 3-layer signed release bundles, deploy-time verification CLI (`gh attestation verify`, `cosign verify-attestation`), and Kubernetes admission enforcement (`Kyverno`/`Sigstore Policy Controller`) in `05`.
  - **NIST SSDF (`SP 800-218 v1.1` Final, `SP 800-218A` GenAI Final, `Rev. 1 / v1.2` IPD status):** engineering-actionable `PS`/`PW`/`RV` + GenAI mapping in `04` & `05`.
- Automated 5-standards regression gate (`check_standards_coverage`) in `tests/validate_skills.py` verifying all 25 CWE IDs, `API1`–`API10`, ASVS `L1`–`L3`, SLSA/SBOM/OpenVEX/deploy verification, NIST SSDF, and `01`–`04` anchors, plus updated standards badges and coverage table in `README.md`.
- Expanded multi-stack evaluation corpus (`tests/corpus/` & `tests/score_corpus.mjs`) from 3 to all **6 backend stacks** by adding isolated Rust, PHP, and Java fixtures (76 cases total: 38 vulnerable / 38 `safe_decoy`, `0` false positives, `Precision = 1.00`, `17/17` high-signal red flags, `91.18%` line / `94.12%` file non-semantic locator coverage).
- Live Packagist Security Advisories API (`packagist.org/api/security-advisories/`) integration and OSV `affected[].package.name` filtering in `scripts/check-baselines.mjs`, plus 3 new OSV-tracked 2026 baselines (`react-server-dom-webpack`, `@modelcontextprotocol/sdk`, `fastapi`).
- Evidence-Backed Delivery Gate (`PASS` requires actual command/test output; otherwise `UNVERIFIED`) and `HSTS` `includeSubDomains; preload` rollout guard in `skills/web-security/SKILL.md` (`19,975 B <= 20,480 B`).

### Changed
- Deepened 2025–2026 web security patterns across `skills/web-security/resources/`:
  - `01-identity-access-session.md`: breached-password screening (`NIST SP 800-63B-4` / ASVS `V6.2.4` HIBP k-anonymity), JWE `PBES2` `p2c` DoS caps & ECDH curve checks + non-Rust PQC TLS readiness (`X25519MLKEM768`), OAuth client-assertion `aud` & `RFC 8693` Token Exchange binding, Passkey enrollment re-auth (`CVE-2026-54460`/`55196`) & `UV` serialization (`CVE-2026-47841`), and re-authenticated email-change flows.
  - `02-input-api-upload-ws.md`: ORM relational filter leak (PortSwigger Top 10 #2 2025) & Error-Based SSTI (#1 2025).
  - `03-logic-concurrency-dos-infra.md`: HTTP/3 (`H3→H1` downgrade), QUIC/TLS `0-RTT` replay protection (`425 Too Early`), CRLF-powered HTTP stream desync, HTTP/2 `MadeYouReset` (`CVE-2025-8671`), and HTTP/2 `CONNECT` tunnel abuse.
  - `04-ai-llm-mcp-agentic.md`: MCP `RFC 9728` allowlisted AS discovery, per-session MCP transport isolation (`CVE-2026-25536`/`111770`), cross-origin redirect & remote `$ref` schema SSRF blocks (`CVE-2026-111769`/`116686`), MCP elicitation & header indirect prompt injection (`CVE-2026-13341`), `MCP01`–`MCP10` mapping, and full `ASI07` (Inter-Agent/A2A), `ASI09` (Human-Agent Trust), and `ASI10` (Rogue Agents) coverage.
  - `06-frontend-client-web.md`: progressive `Content-Security-Policy-Report-Only` + `Reporting-Endpoints` rollout, CSS exfiltration, full Cross-Origin Isolation (`COEP`), `CHIPS` partitioned cookies, Device Bound Session Credentials (`DBSC`), `Speculation Rules` prerender safety, ETag/redirect XS-Leaks, and Local Network Access (`LNA`).
  - `stacks/baas-nextjs-payments.md`: React Server Components critical RCE (`CVE-2026-126187` / `GHSA-xqc2-xf4c-x3h3`), self-hosted Supabase Realtime channel/frame forgery (`GHSA-2rcv-vpjw-5g6c`/`GHSA-9vjf-j9f7-j42c`), and asymmetric JWKS `supabase.auth.getClaims()` vs `getUser()` guidance.
- Refreshed 15 December 2026 baselines in `skills/web-security/baselines.json` across Go (`1.27.5`/`1.26.12`, `x/net`, `chi/v5`, `fiber/v3`, `echo/v4`), PHP (`laravel`, `symfony`, `twig`, `guzzle`, `livewire`), Python (`CPython 3.15.3`/`3.14.11`, `authlib`, `fastapi`), and Node/BaaS (`react-server-dom-webpack`, `@modelcontextprotocol/sdk`, `supabase_realtime`).

### Fixed
- Fixed `frontend_web` stack detection in `skills/web-security/scripts/audit-guard.cjs` to recognize Angular, Astro, SolidJS, Preact, Nuxt, and non-test `.vue`/`.svelte`/`.astro`/`.html` files (excluding test/fixture paths) and added `frontend_secret_or_storage` entry-point surfacing for `SEC-35`/`WEB-02` while preserving the `40/40` `RED_FLAG_RULES` stop-line (`+4` unit tests → `103` total).
- Fixed Node 20+ `autoSelectFamily` (`opts.all`) callback handling in the `undici` SSRF snippet and corrected the `CVE-2026-119347` SVG-as-AVIF label in `02-input-api-upload-ws.md`.
- Updated `stacks/php.md` SSRF snippet from deprecated `CURLOPT_PROTOCOLS` to HTTPS-only `CURLOPT_PROTOCOLS_STR` with literal IP handling, and added NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) blocking across Node, PHP, Go, and Python SSRF snippets.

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
