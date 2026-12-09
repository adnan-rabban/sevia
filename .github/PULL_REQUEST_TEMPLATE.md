## Summary

Briefly describe what this PR changes and why.

## Scope

- [ ] Security rule or deep-dive resource (`skills/*/SKILL.md`, `skills/*/resources/`)
- [ ] Guard script (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`)
- [ ] Version baselines (`skills/web-security/baselines.json` or `scripts/check-baselines.mjs`)
- [ ] Evaluation corpus or tests (`tests/`)
- [ ] CLI installer or documentation (`cli/`, `README.md`, `CONTRIBUTING.md`)

## Checks

- [ ] `npm test` passes locally
- [ ] `npm pack --dry-run` verified (when touching `cli/`, `skills/`, or `package.json`)
- [ ] `node scripts/check-baselines.mjs --dry-run` verified (when touching `baselines.json`)

## Guardrail Checklist

- [ ] Zero new runtime dependencies (Node.js `>= 22`)
- [ ] No cross-skill file dependencies between `web-security`, `mobile-security`, and `desktop-security`
- [ ] `RED_FLAG_RULES` stays within `<= 40` per guard with `0%` false positives on hardened and `safe_decoy` fixtures
- [ ] `SKILL.md` stays within size caps (`<= 20 KB` web, `<= 12 KB` mobile/desktop) and quotes any frontmatter scalar containing `: `
- [ ] No hardcoded baseline `X.Y.Z` versions in `.md` or `.cjs` files
- [ ] Synthetic placeholder values only in any `tests/corpus/` additions (no real provider secret prefixes)
