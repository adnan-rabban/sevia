# `tests/corpus/`: Multi-Stack Evaluation Corpus

> Warning: files named `*_vuln.*` in this directory contain intentionally vulnerable code for static evaluation only. Do not copy or deploy them. Released under the repository [MIT License](../../LICENSE).

`package.json` excludes `tests/` from `"files"`, so this directory adds `0 B` to the npm package and `0` agent prompt tokens.

## Contract Benchmark vs. Evaluation Corpus

| Suite | Role | What it measures |
| :--- | :--- | :--- |
| `tests/benchmark_guard.mjs` | Per-rule contract benchmark | Every signature rule fires on its authored positive fixture (`100%`) and stays clean on authored safe fixtures (`0%` FP). |
| `tests/corpus/` + `tests/score_corpus.mjs` | **Internal regression coverage** *(not real-world recall)* | Balanced regression precision, recall (`TPR`), `FPR`, Youden's J (`TPR - FPR`), and locator coverage across 7 web stacks (`110` cases: Node, Python, Go, Rust, PHP, Java, and Frontend/BaaS/SSR) + 4 isolated sibling corpora (`348` total cases). For headline real-world recall on third-party codebases, see [`../external/RESULTS.md`](../external/RESULTS.md) (`16/50` = `32.0%` Pass 1 documented-class recall). |

## Running the Scorer

```bash
npm run test:corpus
node tests/score_corpus.mjs --platform web --json
node tests/score_corpus.mjs --platform mobile --json
node tests/score_corpus.mjs --corpus path/to/custom-corpus --platform web
```

> Isolated sibling corpora cover all remaining platforms (`348` balanced cases total across all 5 guards, `0` FP) so platform guards never cross-scan each other's fixtures:
> - [`../corpus-mobile/`](../corpus-mobile/): `56` cases (`28` vulnerable / `28` safe decoy)
> - [`../corpus-desktop/`](../corpus-desktop/): `62` cases (`31` vulnerable / `31` safe decoy)
> - [`../corpus-cloud/`](../corpus-cloud/): `64` cases (`32` vulnerable / `32` safe decoy)
> - [`../corpus-data/`](../corpus-data/): `56` cases (`28` vulnerable / `28` safe decoy)

## `ground_truth.json` Classification (`expected_tier`)

Every entry in `cases` sets one of five `expected_tier` values:

| `expected_tier` | `vulnerable` | CI behavior |
| :--- | :---: | :--- |
| `red_flag_high` | `true` | Must fire in default `red_flags` (fails CI on miss). |
| `entry_point_only` | `true` | Must appear in `entry_points` for Pass 1 and Pass 2 agent review (not expected in `red_flags`). |
| `known_regex_gap` | `true` | Reported as a tracked gap without failing CI. |
| `out_of_scope_semantic` | `true` | Semantic or business-logic issue left to the reviewing agent (BOLA, client-supplied price); reported without failing CI. |
| `safe_decoy` | `false` | Syntactically similar safe counterpart; must report `0` FP in default `red_flags` (unmapped red flags in safe-only files also fail CI). |

## Adding Cases

1. Keep an approximate 1:1 balance by pairing each vulnerable category with a syntactically similar `safe_decoy`, including cross-language idiom traps such as PyJWT `jwt.decode(..., algorithms=["RS256"])`, `RegExp.prototype.exec()`, HIBP `sha1(password)[:5]`, and fixed-origin HTTP requests with request-derived query parameters or headers.
2. Put each vulnerable case in its own isolated `*_vuln.*` file (`co_located_vulnerable_files: 0`) so an unrelated `entry_point` in the same file never inflates `file_level_coverage`.
3. Do not create subfolders named `test/`, `tests/`, `__tests__/`, `__mocks__/`, `fixtures/`, or `e2e/`, and do not name files `test_*.py`, `*_test.go`, `*.test.js`, or `*.spec.ts` inside `tests/corpus/`. `audit-guard.cjs` skips test paths by default, and `score_corpus.mjs` rejects skipped fixtures.
4. Use synthetic placeholder strings instead of real provider key prefixes (`sk_live_`, `ghp_`, `AKIA`, `AIza`) or PEM private key headers. `score_corpus.mjs` checks for these automatically.
