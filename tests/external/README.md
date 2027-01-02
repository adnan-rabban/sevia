# External Third-Party Benchmarks (`tests/external/`)

Reproducible, non-vendored evaluation harness measuring `sevia` against **real third-party intentionally vulnerable repositories** pinned to exact 40-character Git commit SHAs (never vendored into `sevia`, `+0 B` in the published npm tarball, and never executing any code or package manager scripts from target repositories).

## Methodology: Pass 1 Offline Guard vs. Pass 2 Agent + `sevia`

`sevia` splits auditing into two distinct stages:

1. **Pass 1 (`*-guard.cjs` deterministic offline locator):** Fast, zero-dependency, `0%` false-positive (`<= 40` rules per platform) triage that maps **entry points**, **recommended resources**, **coverage gaps**, and unambiguous single-line / bounded-block **red flags**. It intentionally excludes semantic business-logic flaws (BOLA, TOCTOU, multi-file taint, missing cloud resources) to avoid drowning developers in noisy regex alerts.
2. **Pass 2 (`agent + sevia` semantic audit & falsification):** The AI coding agent reads `SKILL.md` + only the matching on-demand `resources/*.md` packs, inspects Pass 1 entry points and red flags, falsifies false leads, and catches semantic flaws that regex guards cannot detect. **Full 7-repo Pass 2 recall remains unmeasured**; a controlled 2-repo Pass 2 pilot (DVGA & DVEA, 3 arms × 3 runs = 18 runs, with pre-registered ground truth, identical de-spoiling, uniform `sevia validate --root --require-snippet`, and manual adjudication) is frozen in [`pilot/PROTOCOL.md`](pilot/PROTOCOL.md). (Internal 6-arm fixture ablation results live separately in [`../eval-llm/RESULTS.md`](../eval-llm/RESULTS.md).)

## Pinned Targets (`targets.json`)

| Target | Platform(s) | Stack |
| :--- | :--- | :--- |
| **OWASP Juice Shop** | `web` | Node.js / Express / TypeScript / Angular / SQLite / MongoDB |
| **DVGA** | `web` | Python / Flask / Graphene GraphQL / SQLite |
| **OWASP crAPI** | `web`, `data` | Go / Python / Java Spring / PostgreSQL / MongoDB / Compose |
| **OVAA** | `mobile` | Android / Java / Kotlin / WebView / FileProvider |
| **DVEA** | `desktop` | Electron / Node.js / Preload IPC / Custom Protocols |
| **TerraGoat** | `cloud` | Terraform (AWS, GCP, Azure, OCI) |
| **Kubernetes Goat** | `cloud` | Kubernetes YAML / Dockerfiles / Helm / CI |

## Running Locally

```bash
# Offline config & RESULTS.md integrity verification (zero network, runs in CI)
node tests/external/run-external-bench.mjs --dry-run

# Live reproducible Pass 1 benchmark on a single pinned target
node tests/external/run-external-bench.mjs --target terragoat

# Live reproducible Pass 1 benchmark across all 7 pinned targets & refresh RESULTS.md
node tests/external/run-external-bench.mjs --target all --write-results

# Offline Pass 2 pilot config, protocol, de-spoiling & scorer self-test (zero network, runs in CI)
node tests/external/run-pass2-pilot.mjs --dry-run --self-test
node tests/external/score-pass2-pilot.mjs --self-test

# Live Pass 2 pilot (3 arms x 3 runs x 2 targets = 18 runs; see pilot/PROTOCOL.md)
node tests/external/run-pass2-pilot.mjs --live --provider gemini --model gemini-3.5-flash-lite --runs 3 --delay-ms 25000
```

See [RESULTS.md](RESULTS.md) for the latest empirically measured Pass 1 telemetry and [pilot/PROTOCOL.md](pilot/PROTOCOL.md) for the frozen 2-repo Pass 2 pilot design.
