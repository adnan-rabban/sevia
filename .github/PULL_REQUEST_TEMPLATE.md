## Summary

Briefly describe what this PR changes and why.

## Scope

- [ ] Security rule or deep-dive resource (`skills/*/SKILL.md`, `skills/*/resources/`)
- [ ] Guard script (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`, `cloud-guard.cjs`, `data-guard.cjs`)
- [ ] Version baselines (`skills/sevia-*-security/baselines.json` or `scripts/check-baselines.mjs`)
- [ ] Evaluation corpus or tests (`tests/`)
- [ ] CLI installer or documentation (`cli/`, `README.md`, `CONTRIBUTING.md`)

## Checks

- [ ] `npm test` passes locally (includes `verify:lifecycle`)
- [ ] `npm pack --dry-run` verified (when touching `cli/`, `skills/`, or `package.json`)
- [ ] `node scripts/check-baselines.mjs --dry-run` verified (when touching `baselines.json`)

## Guardrail Checklist

- [ ] Zero new runtime dependencies (Node.js `>= 22`), zero npm lifecycle scripts (`preinstall`/`install`/`postinstall`/`prepare`/etc.), and no root `binding.gyp`
- [ ] No version floor downgrades in any `skills/sevia-*-security/baselines.json` (checked by `scripts/check-baseline-downgrades.mjs`)
- [ ] No cross-skill file dependencies between `sevia-web-security`, `sevia-mobile-security`, `sevia-desktop-security`, `sevia-cloud-security`, and `sevia-data-security`
- [ ] `RED_FLAG_RULES` stays within `<= 40` per guard with `0%` false positives on hardened and `safe_decoy` fixtures
- [ ] `SKILL.md` stays within size caps (`<= 20 KB` web, `<= 12 KB` mobile/desktop/cloud/data) and quotes any frontmatter scalar containing `: `
- [ ] No hardcoded baseline `X.Y.Z` versions in `.md` or `.cjs` files
- [ ] Synthetic placeholder values only in any `tests/corpus/` additions (no real provider secret prefixes)
