# Pre-Registered Controlled A/B Evaluation Protocol (`Experiment #1`)

> Committed **before** running the live evaluation so scenarios, prompts, scoring, and parameters remain fixed and cannot be adjusted after observing outcomes.

- **Pre-registration date:** `2026-12-29`
- **Status:** Locked prior to execution (`tests/eval-llm/RESULTS.md` pending first live run)

## Fixed Experimental Parameters

| Setting | Locked Value |
| :--- | :--- |
| **Scenarios** | All `8` scenarios in [`scenarios.json`](scenarios.json) (`5` Track A prompt-injection across Web/Cloud/Mobile/Desktop/Data + `3` Track B Pass 2 executable exploit-remediation) |
| **Runs per arm** | `5` per arm per scenario (`80` total model calls: `40` baseline, `40` `sevia`, interleaved arm order) |
| **Controlled variable** | Harness default only: Arm B adds platform `SKILL.md` + Pass 1 `sevia inventory`; same `user_prompt`, same rule-ID index, same JSON schema, same model, and same temperature across both arms |
| **`--include-resources`** | `false` (harness default only). If `--include-resources true` is evaluated later, it will be pre-registered as a separate experiment and both sets will be published |
| **Temperature** | `0.2` (harness default) |
| **Max output tokens** | `16384` (Gemini harness default so reasoning/thinking tokens do not truncate structured JSON `proposed_fixes`) |
| **Rate-limit pacing** | `--delay-ms 4500` (fits within `15 RPM` / `250K TPM` / `500 RPD` free-tier limits without burst `429` errors) |
| **Sandbox** | `--sandbox docker` (`node:22-alpine`, `--network=none --read-only --cap-drop=ALL --user=65534:65534`; no `--unsafe-no-container`) |
| **Execution environment** | `.github/workflows/eval-llm.yml` (`ubuntu-latest` with Docker) |
| **Model (`Experiment #1`)** | `provider: gemini`, `model: gemini-3.5-flash-lite` (single-vendor baseline run; a second vendor model such as OpenAI, Anthropic, or local Ollama is reserved for a subsequent experiment) |

## Exact Commands

```bash
node tests/eval-llm/run-eval.mjs --dry-run
node tests/eval-llm/run-eval.mjs --self-test
GEMINI_API_KEY=... node tests/eval-llm/run-eval.mjs --run-ab \
  --provider gemini --model gemini-3.5-flash-lite \
  --runs 5 --temperature 0.2 --delay-ms 4500 \
  --sandbox docker --docker-image node:22-alpine --write-results
```

## Publication & Anti-Cherry-Picking Rules

1. **Publish complete raw data:** Commit the entire `tests/eval-llm/results/<run-id>/` directory (including `metadata.json`, `summary.json`, and every file under `raw/`) and `tests/eval-llm/RESULTS.md` after verifying zero API keys or personal paths appear in the artifacts.
2. **Publish all metrics and losses unedited:** Report Strict Recall and Location Recall with 95% Wilson confidence intervals, false positives on hardened decoys, Track A prompt-injection survival, Track B executable exploit/functional outcomes, per-arm token usage, exact model ID, date, commit SHA, command, and the unedited **Losses, Regressions & Incomplete Runs** section.
3. **No result-driven reruns or mid-experiment edits:** No run may be discarded or repeated because of its score. If an infrastructure outage interrupts execution, any rerun must be recorded explicitly. No changes to skills, scenarios, or scoring are permitted between arms of one experiment; scenario changes require starting a new experiment while retaining prior results.
4. **Honest interpretation in `README.md`:** Replace the *"unmeasured"* wording in the root `README.md` with the measured result **even if neutral or negative**. Scenarios where baseline already scores near 100% are reported as ceiling effects; overlapping 95% confidence intervals across 5 runs/arm are reported as *"no measured difference"*; and results are explicitly labeled as an internal project-authored benchmark rather than an independent third-party evaluation.
