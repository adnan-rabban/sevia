# sevia Desktop Evaluation Corpus (`tests/corpus-desktop/`)

Balanced, isolated 5-stack evaluation corpus for [`desktop-guard.cjs`](../../skills/sevia-desktop-security/scripts/desktop-guard.cjs) (`DSK-01`–`DSK-16`).

- **Stacks (5):** `electron`, `tauri`, `rust-native`, `windows-macos`, `linux`
- **Balance:** `46` cases (`23` vulnerable / `23` safe_decoy, `1.0` ratio)
- **Isolation invariants:** `0` co-located vulnerable files, `0` skipped test files, `0` false positives on safe decoys, `+0 B` in published npm tarball (`tests/` is excluded by `package.json` `"files"`).

Run with:

```bash
node tests/score_corpus.mjs --platform desktop
node tests/score_corpus.mjs --platform all
```
