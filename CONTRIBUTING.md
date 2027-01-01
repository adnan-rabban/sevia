# Contributing to `sevia`

Contributions are welcome for security rule improvements, baseline updates, guard bug fixes, CLI fixes, and evaluation corpus cases.

> Do not report exploitable vulnerabilities in `cli/`, `*-guard.cjs`, or GitHub Actions workflows in a public issue. Follow [SECURITY.md](SECURITY.md) and use GitHub Private Vulnerability Reporting instead.

## Project Guardrails

`tests/validate_skills.py` and `tests/benchmark_guard.mjs` enforce these constraints in CI:

- Zero external runtime dependencies across `package.json`, `cli/`, `scripts/`, and all `*-guard.cjs` scripts (Node.js `>= 22`), zero npm lifecycle hooks (`preinstall`/`install`/`postinstall`/`prepare`/etc.), and no root `binding.gyp` (enforced by `scripts/check-lifecycle-scripts.mjs`).
- No baseline floor downgrades: PRs touching `skills/sevia-*-security/baselines.json` are checked in CI by `scripts/check-baseline-downgrades.mjs` against the PR base commit so version floors only move forward (EOL branch removals emit a visible CI warning for human review).
- Standalone skills only: `sevia-web-security`, `sevia-mobile-security`, `sevia-desktop-security`, `sevia-cloud-security`, and `sevia-data-security` must work when installed alone, with no cross-skill file dependencies (verified by `scripts/verify-shared-contracts.mjs`).
- Recurring security vulnerability classes only: skip single-app quirks, UX tweaks, and non-security performance advice.
- `SKILL.md` and resource size caps: `<= 20 KB` for `skills/sevia-web-security/SKILL.md`, `<= 12 KB` each for `sevia-mobile-security`, `sevia-desktop-security`, `sevia-cloud-security`, and `sevia-data-security`, plus resource caps (`<= 34 KB` core surface playbooks, `<= 26 KB` stack/domain packs, `<= 4 KB` focused practice guides, `<= 14 KB` compliance references) enforced by `tests/validate_skills.py` and `npm run check:tokens` (`scripts/report-token-budget.mjs`).
- `RED_FLAG_RULES` cap: at most `40` deterministic rules per guard script, with `0%` false positives on hardened fixtures (`tests/benchmark_guard.mjs`) and `safe_decoy` fixtures (`tests/corpus*`). Leave multi-line dataflow and business-logic reasoning to the reviewing agent and `resources/`.
- Single source of truth for version floors: update the relevant platform `skills/sevia-*-security/baselines.json` instead of hardcoding baseline `X.Y.Z` versions in `.md` or `.cjs` files. Always verify candidate tags and advisories against primary registries and OSV/GHSA.
- Strict YAML frontmatter: quote scalar values in `SKILL.md` whenever they contain `: `.
- Version sync & release hashes on releases: keep `package.json`, `CHANGELOG.md`, and all 12 plugin manifests on the same version, keep `"strict": true` in `.claude-plugin/marketplace.json`, and regenerate `cli/release-hashes.json` via `node scripts/update-release-hashes.mjs` whenever preparing a new release so unmodified upgrades from the previous version continue working without `--force`.

## Where Changes Belong

| Change type | Target location |
| :--- | :--- |
| New CVE or patched runtime/package floor | Matching `skills/sevia-*-security/baselines.json` (and `scripts/check-baselines.mjs` if OSV-trackable) |
| New attack variant inside an existing rule | Relevant on-demand file under `skills/<skill>/resources/` (Tell / Why / Fix + checklist), plus at most one short clause in `SKILL.md` |
| High-signal deterministic sink or config check | Relevant `skills/<skill>/scripts/*-guard.cjs` (`0` prompt tokens added) |
| New language or framework stack | Conditional resource under `skills/<skill>/resources/stacks/` loaded only when that stack is detected |
| Industry-specific application domain | Conditional resource under `skills/<skill>/resources/domains/` loaded only when that domain is in scope |
| Multi-stack evaluation cases | `tests/corpus/`, `tests/corpus-mobile/`, `tests/corpus-desktop/`, `tests/corpus-cloud/`, or `tests/corpus-data/` (follow [tests/corpus/README.md](tests/corpus/README.md)) |

## Verification & Change Discipline

Follow these working rules (for both human contributors and coding agents) on every PR; review them and the file map below at each major release:

1. **Test the legitimate path, not only the blocked one:** Every new refusal or guard needs both assertions — malicious/invalid input is blocked, AND the normal user workflow still succeeds.
2. **Upgrade is a first-class user path:** Test changes to install, `--update`, `--uninstall`, or `.sevia.json` against real published older releases (not only synthetic markers written by the current code).
3. **Test output the way it is consumed:** Verify file output, backpressured piped stdout (`> 64 KiB`), and exit codes across CLI and guards.
4. **Fix the vulnerability class, not only the reported line:** Before closing a detection or CLI bug, cover sibling spellings (aliases, import styles, multi-line variants) or document remaining limits explicitly.
5. **Attack your own safety claim:** Before describing a check as "isolated", "verified", or "closed", try at least one unexpected bypass against your implementation.
6. **Update documentation in the same commit:** Search `README.md`, `cli/index.mjs` (`--help`), and `SECURITY.md` for every flag or behavior you changed.
7. **State what was not tested:** List untested platforms, runtimes, or interactive flows explicitly in the PR description.
8. **Keep breaking changes deliberate:** Major releases may break compatibility only with a tested migration path and a release note that names it.
9. **Check the file map before opening a PR:** For every matching row below, update each listed file or explain why no change is needed.

### Change-Impact File Map

| If you change | Also check |
| :--- | :--- |
| A CLI flag or its behavior | `cli/index.mjs` (including `--help`), `cli/tui.mjs`, `cli/doctor.mjs`, `README.md`, `SECURITY.md` (if security-relevant), `tests/smoke_cli.mjs` |
| Install, `--update`, `--uninstall`, or `.sevia.json` | `cli/index.mjs`, `cli/integrity.mjs`, `cli/doctor.mjs`, `cli/tui.mjs`, `cli/release-hashes.json`, `scripts/update-release-hashes.mjs`, the upgrade section of `README.md`, real-tag upgrade tests in `tests/smoke_cli.mjs` |
| Logic shared by the guards | All five `skills/sevia-*-security/scripts/*-guard.cjs`, `scripts/verify-shared-contracts.mjs`, `tests/benchmark_guard.mjs`, `tests/fuzz-guards.mjs` |
| A detection rule | The guard script, the matching `SKILL.md` and `resources/`, `cli/sarif.mjs` (if adding a new rule/CWE mapping), `tests/benchmark_guard.mjs`, vulnerable + `safe_decoy` pairs in `tests/corpus*`, and size/rule caps |
| Output format (JSON, SARIF) | `cli/sarif.mjs`, `cli/index.mjs`, all five guards, backpressured `> 64 KiB` pipe tests in `tests/smoke_cli.mjs` |
| Recall or evaluation claims | `tests/external/RESULTS.md`, `tests/eval-llm/`, and matching prose in `README.md` |
| A release | `CHANGELOG.md`, `package.json`, `cli/release-hashes.json` (`node scripts/update-release-hashes.mjs`), version references in `README.md`, all 12 plugin manifests, and all 5 `SKILL.md` banners + guard headers (checked by `tests/validate_skills.py`) |

## Local Checks

Run these commands before opening a pull request:

```bash
npm test
node scripts/update-release-hashes.mjs --check                # before tagging a release (regenerate with no flags when bumping version)
node scripts/check-baselines.mjs --dry-run                    # when changing baselines.json or the checker
node scripts/check-baseline-downgrades.mjs --base origin/main # verify no baseline floor was lowered
node scripts/check-advisories.mjs --check-watchlist           # when changing advisory radar watchlists
npm pack --dry-run                                            # when changing cli/, skills/, or package.json
```

`npm test` runs `validate` (`tests/validate_skills.py`), `lint:snippets` (`scripts/lint-resource-snippets.mjs`), `check:tokens` (`scripts/report-token-budget.mjs --check --self-test`), `verify:lifecycle` (`scripts/check-lifecycle-scripts.mjs`), `test:guard` (5-platform `self-test`), `test:bench` (per-rule contract benchmark), `test:corpus` (`tests/score_corpus.mjs`), `test:fuzz` (`tests/fuzz-guards.mjs` ReDoS/exhaustion fuzzing), `test:smoke` (cross-OS CLI smoke tests), `test:cli`, and `verify:contracts` (`scripts/verify-shared-contracts.mjs`).

## Corpus Contributions

When adding cases to `tests/corpus/`, keep an approximate 1:1 ratio of vulnerable cases to syntactically similar `safe_decoy` counterparts, place each vulnerable case in its own isolated `*_vuln.*` file (`co_located_vulnerable_files: 0`), avoid test/fixture filenames that `audit-guard.cjs` skips by default, and use clearly synthetic placeholder strings instead of real secret key prefixes. Full rules live in [tests/corpus/README.md](tests/corpus/README.md).

## Quarterly Research Curation (Non-CVE & Real-World Patterns)

Automated feeds (`scripts/check-baselines.mjs` and `scripts/check-advisories.mjs` — OSV.dev, Packagist, GitHub Advisories, NVD 2.0, and CISA KEV) catch package CVEs, while non-CVE business-logic and protocol flaws rely on quarterly human curation from high-signal public sources:

- **Web, Supply Chain & Cloud:** PortSwigger Research / *Top 10 Web Hacking Techniques*, Socket.dev Research, Snyk Security Research, OpenSSF, Chromium / WebKit / Mozilla Security Advisories, Cloudflare / AWS / Google Cloud Security Blogs (post-mortems), MITRE ATT&CK (Enterprise/Cloud/SaaS/Mobile), CIS Benchmarks, and OWASP Cheat Sheet Series.
- **Real-World Bug Bounty Disclosures:** HackerOne Hacktivity, Bugcrowd, Intigriti, YesWeHack, and PentesterLand Writeups.
- **Mobile (Android & iOS):** Android Security Bulletins (AOSP), Apple Security Releases, Oversecured Blog, NowSecure / Ostorlab Research, and OWASP MASTG / MASWE GitHub.
- **Desktop (Windows, macOS & Linux):** Microsoft Security Response Center (MSRC), Apple Security Releases, Doyensec Research (Electron/Desktop), Objective-See (macOS), Zero Day Initiative (ZDI), Google Project Zero, Synacktiv, Trail of Bits, Black Hat / DEF CON / USENIX / NDSS, and RustSec / Electron / Tauri Security Advisories.
- **Cloud, IaC & Databases:** AWS/GCP/Azure Security Bulletins, Kubernetes Official CVE Feed, CIS Benchmarks (Cloud/K8s/Docker/PostgreSQL/MySQL/MongoDB), NSA-CISA Kubernetes Hardening Guide, PostgreSQL/MySQL/MongoDB/Redis/Valkey advisories, and NIST Privacy Framework / UU PDP / GDPR engineering guidance.

Apply this strict **3-step curation filter** so skills stay compact and actionable:

1. **Triage:** Confirm the finding is a recurring, generalizable code or config class (skip one-off company bugs, UX quirks, or pure legal paperwork).
2. **Route:** Place general patterns in `resources/01`–`06`, framework-specific guidance in `resources/stacks/`, and industry-specific patterns in `resources/domains/`.
3. **Distill (`Tell / Why / Fix`):** Condense writeups into compact `Tell / Why / Fix` entries + checklist items (never auto-scrape into `baselines.json`), surface deterministic sinks in `*-guard.cjs` where appropriate, and verify `npm test` and `SKILL.md` byte budgets pass.
