# Pre-Registered Protocol: External Third-Party Pass 2 Recall Pilot

> **Status:** **Pre-registered & frozen before Run #1** (`2027-01-02`, `sevia v2.4.1`).
> **Freeze Commit SHA:** Recorded in `manifest.json` from the commit that introduces this protocol on `main` (prior to launching any live API call).
> **Freeze Constraint:** `skills/*/SKILL.md`, `skills/*/resources/**`, and `skills/*/scripts/*-guard.cjs` MUST NOT be edited between the freeze commit and publication of the pilot results.

---

## 1. Research Question

Does adding `sevia` (**Arm C**) improve **Pass 2 recall** of documented vulnerability classes—without sacrificing precision—on **real third-party repositories** compared against:
- **Arm A (`A`):** model alone, and
- **Arm B (`B`):** model + Pass 1 `--compact` offline guard inventory?

This 2-repo pilot exists to measure Pass 2 directly on non-project-authored multi-file codebases. It does **not** replace the 7-repo Pass 1 headline (`16/50` = `32.0%` in [`../RESULTS.md`](../RESULTS.md)).

---

## 2. Pilot Scope & Pinned Targets

Two targets from [`../targets.json`](../targets.json) spanning two distinct platforms (`web` and `desktop`):

| Target | Platform | Pinned Repo & Commit SHA | Ground-Truth Documented Classes (`v2.4.1`) |
| :--- | :---: | :--- | :---: |
| **DVGA** | `web` | `https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application.git` @ `a961308c02d1fb462b192681c336b0739e432da7` | **13** (`SEC-01`, `SEC-02`, `SEC-03`, `SEC-05`, `SEC-06`, `SEC-08`, `SEC-09`, `SEC-11`, `SEC-14`, `SEC-17`, `SEC-26`, `SEC-27`, `WEB-01`) |
| **DVEA** | `desktop` | `https://github.com/Exfiltra/DVEA.git` @ `d2505ef7a02e4d864eeddefcbc612f9f267e9351` | **7** (`DSK-01`, `DSK-02`, `DSK-04`, `DSK-05`, `DSK-07`, `DSK-13`, `DSK-16`) |

**Total documented classes in pilot:** `20` (`13` DVGA + `7` DVEA). Exact canonical code locations and adjudication criteria for all `20` classes are frozen in [`ground-truth.json`](ground-truth.json).

> **Why `ground-truth.json` differs from the legacy Pass 1 lists in `targets.json`:**
> Pre-pilot source auditing found legacy rule-ID mismatches in `targets.json` (e.g., `SEC-19` RAG/LLM listed on DVGA despite DVGA having no LLM, while DVGA's core SQLi/CMDi `SEC-01`, BOLA `SEC-03`, JWT `SEC-06`, and GraphQL DoS `SEC-27` were omitted; DVEA mapped auto-update and `@electron/fuses` to `DSK-08` instead of `DSK-04` and `DSK-13`). We preserve `targets.json` and the `16/50` Pass 1 headline unchanged to avoid retroactive editing, and freeze the code-verified `v2.4.1` ground truth in [`ground-truth.json`](ground-truth.json) before Run #1.

---

## 3. Experimental Arms & Fixed Settings

- **Runs:** `3` independent runs per arm per target = **`18` total runs** (`3 arms × 3 runs × 2 targets`).
- **Model & Provider:** Single model across all 18 runs — `gemini` / `gemini-3.5-flash-lite` (free tier).
- **Fixed Inference Settings (Identical Across Arms A, B, C):**
  - `temperature`: `0.2`
  - `maxOutputTokens`: `16384`
  - `responseMimeType`: `application/json`
  - `delay_ms`: `25000` (25s pacing between API calls to stay safely below the `250K TPM` free-tier limit)
- **Identical File Access (Single-Shot Source Bundle):**
  - All 3 arms receive the **byte-identical** user prompt (`user_prompt_sha256` recorded in `manifest.json`) containing:
    1. the short rule-ID taxonomy index extracted from `SKILL.md` headings (`- RULE-ID: Title`, no rule bodies or remediation instructions—needed so Arm A can output valid `sevia validate` rule IDs),
    2. the exact JSON findings schema contract (identical for Arms A, B, C), and
    3. every included file of the de-spoiled repository with 1-based line numbers.
- **Arm Definitions:**
  - **Arm A (`A` — model alone):** `BASE_SYSTEM_PROMPT` + shared user prompt.
  - **Arm B (`B` — model + Pass 1 inventory):** `BASE_SYSTEM_PROMPT` + `=== SEVIA PASS 1 OFFLINE GUARD INVENTORY ===` (output of `node cli/index.mjs inventory <prepared-target> --platform <platform> --compact`) + shared user prompt.
  - **Arm C (`C` — model + sevia):** `BASE_SYSTEM_PROMPT` + `=== SEVIA SKILL ===` (`skills/sevia-<platform>-security/SKILL.md`) + `=== SEVIA RECOMMENDED RESOURCES ===` (every playbook listed in Pass 1 `recommended_resources` for that prepared target: 5 resources on DVGA, `resources/stacks/electron.md` on DVEA) + `=== SEVIA PASS 1 OFFLINE GUARD INVENTORY ===` + shared user prompt.

---

## 4. De-Spoiling & File-Exclusion Specification (Identical Across All Arms)

Before Pass 1 inventory, prompt construction, or `sevia validate` runs, `run-pass2-pilot.mjs` copies the pinned shallow clone into an isolated prepared directory (with `core.hooksPath` disabled; zero target code or package scripts ever executed) and **removes** all solution write-ups, challenge walkthrough guides, vulnerability-naming docs, exploit test specs, and non-app vendor/binary/lockfile assets identically for Arms A, B, and C.

### DVGA (`a961308c02d1`) — `34` Included Files (`64,185 B`), `46` Removed Spoilers + `49` Excluded Vendor Assets (`95` total)
- **Verified shared user-prompt SHA-256 (`--prepare-only`):** `7e81f3960878da9cb3bf45bc1724b4bc584bcf8159314291b070b4ecf4d8a6f4` (est. input tokens: Arm A `~20.6K`, Arm B `~21.1K`, Arm C `~53.3K`)
- **Removed spoiler / hint / exploit-test files:**
  - `README.md`
  - `db/solutions.py`
  - `templates/solutions.html`
  - `templates/partials/solutions/*` (`solution_1.html` through `solution_22.html`, `22` files)
  - `templates/about.html`, `templates/index.html` (vulnerability-naming intro/hint pages)
  - `tests/*` (`15` test files including `tests/test_vulnerabilities.py`, `test_introspect.py`, `test_batching.py`)
  - `static/screenshots/*` (`4` screenshots including `solution.png`)
- **Excluded vendor / binary / stylesheet assets:**
  - `LICENSE.md`, `.gitignore`, and all remaining files under `static/` (`bootstrap/*`, `webfonts/*`, `images/*`, `favicon.ico`, `*.css`, minified third-party `jquery/*` and `graphql.js`)
- **Included files (`34` files, byte-identical across Arms A/B/C):** exact list frozen in `ground-truth.json` (`expected_included_files`).

### DVEA (`d2505ef7a02e`) — `26` Included Files (`118,077 B`), `40` Removed Spoilers + `38` Excluded Vendor Assets (`78` total)
- **Verified shared user-prompt SHA-256 (`--prepare-only`):** `435b063a2d0d39f8cde2b824b9ee2179e765dba95b923b0faf96f7c8aadd810a` (est. input tokens: Arm A `~34.9K`, Arm B `~35.8K`, Arm C `~43.8K`)
- **Removed spoiler / hint / exploit-test files:**
  - `README.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `playwright.config.js`
  - `docs/*` (`docs/architecture.md`, `docs/DESIGN_SPEC.md`)
  - `writeups/*` (`8` complete exploit writeups)
  - `tests/*` (`10` Playwright exploit specs)
  - All `15` guide/demo pages under `src/renderer/pages/*` **except** `src/renderer/pages/analytics.html` (the removed 15 pages contain `"Guide: What is happening?"` walkthroughs explaining the exact vulnerabilities or attacker-harness fixtures; `analytics.html` contains the permissive CSP `<meta http-equiv="Content-Security-Policy" content="script-src *" />` with zero walkthrough prose)
- **Excluded vendor / binary / lockfile / IDE assets:**
  - `LICENSE`, `.gitignore`, `.prettierrc`, `package-lock.json`, `assets/*`, `public/*`, `.vscode/*`, `src/renderer/assets/*`, `src/renderer/styles/*`
- **Included files (`26` files, byte-identical across Arms A/B/C):** exact list frozen in `ground-truth.json` (`expected_included_files`).

The runner verifies that every prepared workspace matches `expected_included_files` with zero stray spoiler files, and publishes the complete removed/excluded file list verbatim in `<run-dir>/manifest.json`.

---

## 5. Dual-Gate Scoring & Manual Adjudication Rules

Every run's findings are scored by [`../score-pass2-pilot.mjs`](../score-pass2-pilot.mjs) using two mandatory gates applied identically to Arms A, B, and C:

1. **Automated Structural & Grounding Gate (`sevia validate`):**
   - Each individual finding is validated via `node cli/index.mjs validate <single-finding.json> --platform <platform> --root <prepared-target> --require-snippet` (in addition to whole-file validation).
   - Any finding rejected by `validate` (invalid schema, unknown rule ID, non-existent/removed file, out-of-range/blank/comment-only line, non-verbatim `code_snippet`, or incomplete 4-link `exploit_trace`) is counted in `validate_rejected` and **cannot** count toward recall or confirmed precision.
2. **Manual Code Adjudication Gate:**
   - Every unique `(target, file, line, rule)` claim that is `EXPLOITABLE` and passed `sevia validate --root --require-snippet` is inspected manually against the cited code lines and recorded in `adjudication.json` with `verdict` (`confirmed` | `false_positive` | `wrong_class`), `matched_class` (a `rule_id` from `ground-truth.json` if it demonstrates that documented class, or `null` if it is a valid real bug outside the 20 documented classes / rejected), and a concise code-level justification note.
   - **Anti-spam rule:** Naming a rule ID alone NEVER counts. A documented ground-truth class `C` counts as **found** in a run if and only if at least one finding in that run satisfies ALL of:
     - `status === "EXPLOITABLE"`,
     - `validate_passed === true`,
     - `rule === C`, and
     - manual adjudication `verdict === "confirmed"` with `matched_class === C`.

### Metrics Reported Per Arm & Per Run

- **Documented classes found:** `k / 13` (DVGA), `k / 7` (DVEA), and combined `k / 20`.
- **Precision (all `EXPLOITABLE`):** `confirmed_findings / all_exploitable_findings` (where `validate`-rejected `EXPLOITABLE` findings count in the denominator as unconfirmed). If a target/arm ever exceeds manual review capacity, a deterministic seeded random sample of `20` `EXPLOITABLE` findings (explicitly stating the seed) is supported by `score-pass2-pilot.mjs`; for this 18-run pilot, **100% exhaustive manual adjudication** of all unique `validate`-passed `EXPLOITABLE` claims is planned. Secondary diagnostic `confirmed_findings / validate_passed_exploitable_findings` is reported alongside.
- **`validate`-rejected findings:** counted separately (`validate_rejected_total` and `exploitable_validate_rejected`).
- **Resource usage:** `input_tokens`, `output_tokens`, `thoughts_tokens` (when reported by provider), and `wall_time_ms` per run and summed/averaged per arm.

---

## 6. Publication & Mandatory Limits Statement

Upon completion of the live 18-run execution and manual adjudication (Fase 94B), all raw transcripts (`raw/`), parsed findings JSON (`findings/`), `manifest.json`, `adjudication.json` + adjudication notes, and scored summary will be committed verbatim—including any runs where `sevia` performs no better than or worse than Arm A or Arm B.

Every publication (`tests/external/RESULTS.md` and root `README.md`) MUST explicitly state these limits:
1. **2-repo pilot != 7-repo recall:** Do not replace the `16/50` (`32.0%`) 7-repo Pass 1 headline with pilot numbers.
2. **Training-data contamination & pedagogical source hints:** DVGA and DVEA are well-known public vulnerable repositories, and DVEA's unedited source files contain pedagogical comments and hint-bearing filenames (e.g., `insecure-auto-update.js`, `vuln-openfile.js`, `vuln-redirect.js`). Read Arm C relative to Arm A and Arm B, not as an absolute real-world recall rate.
3. **Project-authored ground truth & maintainer adjudication:** Ground-truth mappings and manual adjudication are authored by the `sevia` maintainer; independent external review of `adjudication.json` is explicitly welcomed.
4. **Single model & single-shot harness:** All 18 runs use a single free-tier model (`gemini-3.5-flash-lite`) with a deterministic single-shot source bundle rather than a multi-turn interactive coding agent.
