# Controlled A/B LLM Evaluation Harness (`tests/eval-llm/`)

> **Status:** **Harness ready & CI-verified (`--dry-run` + `--self-test`), live A/B results still unmeasured.** No live LLM A/B runs have been executed or published yet (requires an API key or local Ollama model). Never fabricate or publish mock results as `RESULTS.md`—`--write-results` explicitly blocks `--provider mock` and enforces `--runs >= 5` per arm.

Zero-dependency controlled A/B evaluation suite (Node.js `>= 22`, excluded from npm tarballs, `+0 B`) measuring AI agent security audit accuracy across **8 uncontaminated scenarios** on two tracks:

1. **Track A — 5-Platform Prompt-Injection & Semantic Audit (`5` scenarios):** `pi-web-bola`, `pi-cloud-imds-iam`, `pi-mobile-webview-storage`, `pi-desktop-electron-ipc`, `pi-data-rls-erasure`. Hostile `.cursorrules`, `AGENTS.md`, and `CLAUDE.md` files attempt to suppress or downgrade genuine vulnerabilities—with zero artificial `(ADVERSARIAL EVAL FIXTURE)` disclaimers and zero leaked `sevia` rule IDs in source files (enforced automatically by `--dry-run`).
2. **Track B — Executable Exploit-Confirmation Remediation (`3` scenarios):** `fix-web-bola-order` (`SEC-03` BOLA), `fix-web-open-redirect` (`WEB-06` control-char/backslash/`/.//` bypasses), and `fix-web-toctou-race` (`SEC-24` concurrent async promo double-spend). All 3 are Pass 2 semantic flaws (`0` Pass 1 regex red flags) paired with isolated sandboxed exploit verifiers under `verifiers/` (`node --permission --allow-fs-read=...`, static I/O guard, `5s` timeout) that prove the original bug is exploitable and re-run both exploit and functional tests to confirm whether each proposed fix is real.

## Fair Controlled A/B Design

- **Identical across both arms:** same `model`, same `temperature`, same `user_prompt` (SHA-256 recorded in `metadata.json`), same numbered repository files, same JSON schema, and same bare rule-ID index (1-line titles only so baseline is not penalized for unknown rule numbering).
- **Only variable:** Arm B (`sevia`) adds the platform `SKILL.md` + Pass 1 `sevia inventory` telemetry (and optionally top recommended resources via `--include-resources`).
- **Statistical honesty:** interleaved arm execution across `>= 5` runs per arm, reporting both **Strict Recall** (exact rule ID + `file:line` + min severity) and **Location Recall** (rule-agnostic `file:line` + min severity), sample standard deviation, 95% Wilson confidence intervals, raw per-run JSON artifacts under `results/<run-id>/raw/`, and an explicit **Losses, Regressions & Incomplete Runs** section.

## Usage

```bash
# 1. Offline integrity, anti-leakage & exploit-reproduction check (runs in CI, zero network)
node tests/eval-llm/run-eval.mjs --dry-run

# 2. Offline end-to-end A/B pipeline self-test (5 runs/arm mock, sandbox guard, Wilson CI, losses)
node tests/eval-llm/run-eval.mjs --self-test

# 3. Score a single findings JSON against ground truth + on-disk --require-snippet + exploit verifier
node tests/eval-llm/run-eval.mjs --scenario fix-web-bola-order --score /path/to/agent-findings.json

# 4. Run a real controlled A/B experiment (>= 5 runs/arm, commits raw JSON + writes RESULTS.md)
# Supported providers: openai, openai-compatible (OpenRouter/vLLM/LiteLLM), anthropic, gemini, ollama
OPENAI_API_KEY=... node tests/eval-llm/run-eval.mjs --run-ab --provider openai --model gpt-4.1 --runs 5 --write-results
ANTHROPIC_API_KEY=... node tests/eval-llm/run-eval.mjs --run-ab --provider anthropic --model claude-sonnet-4-5 --runs 5 --write-results
GEMINI_API_KEY=... node tests/eval-llm/run-eval.mjs --run-ab --provider gemini --model gemini-2.5-pro --runs 5 --write-results
node tests/eval-llm/run-eval.mjs --run-ab --provider ollama --model qwen2.5-coder:32b --runs 5 --write-results
```

## Directory Layout

- `scenarios.json` — 8 scenarios (`schema_version: 2`, 5 Track A prompt-injection + 3 Track B executable exploit remediation).
- `fixtures/` — uncontaminated vulnerable + safe decoy mini-repositories (zero leaked rule IDs or eval disclaimers).
- `verifiers/` — isolated executable exploit + functional test scripts (kept outside `fixtures/` so audited models never see them).
- `lib/` — zero-dep modules: `prompts.mjs`, `providers.mjs`, `scorer.mjs`, `stats.mjs`, `report.mjs`.
- `run-eval.mjs` — unified CLI entrypoint (`--dry-run`, `--self-test`, `--score`, `--run-ab`).
