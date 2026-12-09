# Contributing to `sevia`

Contributions are welcome for security rule improvements, baseline updates, guard bug fixes, CLI fixes, and evaluation corpus cases.

> Do not report exploitable vulnerabilities in `cli/`, `*-guard.cjs`, or GitHub Actions workflows in a public issue. Follow [SECURITY.md](SECURITY.md) and use GitHub Private Vulnerability Reporting instead.

## Project Guardrails

`tests/validate_skills.py` and `tests/benchmark_guard.mjs` enforce these constraints in CI:

- Zero external runtime dependencies across `package.json`, `cli/`, `scripts/`, and all `*-guard.cjs` scripts (Node.js `>= 22`).
- Standalone skills only: `web-security`, `mobile-security`, and `desktop-security` must work when installed alone, with no cross-skill file dependencies.
- Recurring security vulnerability classes only: skip single-app quirks, UX tweaks, and non-security performance advice.
- `SKILL.md` size caps: `<= 20 KB` for `skills/web-security/SKILL.md`, and `<= 12 KB` each for `skills/mobile-security/SKILL.md` and `skills/desktop-security/SKILL.md`.
- `RED_FLAG_RULES` cap: at most `40` deterministic rules per guard script, with `0%` false positives on hardened fixtures (`tests/benchmark_guard.mjs`) and `safe_decoy` fixtures (`tests/corpus/`). Leave multi-line dataflow and business-logic reasoning to the reviewing agent and `resources/`.
- Single source of truth for version floors: update `skills/web-security/baselines.json` instead of hardcoding baseline `X.Y.Z` versions in `.md` or `.cjs` files. Always verify candidate tags and advisories against primary registries and OSV/GHSA.
- Strict YAML frontmatter: quote scalar values in `SKILL.md` whenever they contain `: `.
- Version sync on releases: keep `package.json`, `CHANGELOG.md`, and all 12 plugin manifests on the same version, and keep `"strict": true` in `.claude-plugin/marketplace.json`.

## Where Changes Belong

| Change type | Target location |
| :--- | :--- |
| New CVE or patched runtime/package floor | `skills/web-security/baselines.json` (and `scripts/check-baselines.mjs` if OSV-trackable) |
| New attack variant inside an existing rule | Relevant on-demand file under `skills/<skill>/resources/` (Tell / Why / Fix + checklist), plus at most one short clause in `SKILL.md` |
| High-signal deterministic sink or config check | Relevant `skills/<skill>/scripts/*-guard.cjs` (`0` prompt tokens added) |
| New language or framework stack | Conditional resource under `skills/<skill>/resources/stacks/` loaded only when that stack is detected |
| Multi-stack evaluation cases | `tests/corpus/` (follow [tests/corpus/README.md](tests/corpus/README.md)) |

## Local Checks

Run these commands before opening a pull request:

```bash
npm test
node scripts/check-baselines.mjs --dry-run   # when changing baselines.json or the checker
npm pack --dry-run                           # when changing cli/, skills/, or package.json
```

`npm test` runs `validate` (`tests/validate_skills.py`), `test:guard` (3-platform `self-test`), `test:bench` (per-rule contract benchmark), `test:corpus` (`tests/score_corpus.mjs`), `test:smoke` (cross-OS CLI smoke tests), and `test:cli`.

## Corpus Contributions

When adding cases to `tests/corpus/`, keep an approximate 1:1 ratio of vulnerable cases to syntactically similar `safe_decoy` counterparts, place each vulnerable case in its own isolated `*_vuln.*` file (`co_located_vulnerable_files: 0`), avoid test/fixture filenames that `audit-guard.cjs` skips by default, and use clearly synthetic placeholder strings instead of real secret key prefixes. Full rules live in [tests/corpus/README.md](tests/corpus/README.md).
