import fs from "node:fs";
import path from "node:path";
import { ARM_LABELS } from "./prompts.mjs";
import { scrubSecrets } from "./providers.mjs";

function fmtPct(rate) {
  if (rate === null || rate === undefined) return "N/A";
  return `${(rate * 100).toFixed(1)}%`;
}

function fmtMeanSd(stat) {
  if (!stat || stat.mean === null) return "N/A";
  return `${(stat.mean * 100).toFixed(1)}% ± ${(stat.sd * 100).toFixed(1)}%`;
}

function fmtWilson(w) {
  if (!w || w.rate === null) return "N/A";
  return `${w.successes}/${w.total} (${fmtPct(w.rate)}, 95% CI ${fmtPct(w.ci95_low)}–${fmtPct(w.ci95_high)})`;
}

function fmtCompactPass(w) {
  if (!w || w.rate === null) return "N/A";
  return `${w.successes}/${w.total} (${fmtPct(w.rate)})`;
}

function fmtDelta(d) {
  if (d === null || d === undefined) return "N/A";
  const sign = d >= 0 ? "+" : "";
  return `${sign}${(d * 100).toFixed(1)} pp`;
}

function fmtTokens(tok) {
  if (!tok || (tok.input_total === null && tok.output_total === null)) return "N/A";
  const parts = [];
  if (tok.input_total !== null) parts.push(`${tok.input_total.toLocaleString("en-US")} in`);
  if (tok.output_total !== null) parts.push(`${tok.output_total.toLocaleString("en-US")} out`);
  if (tok.thoughts_total !== null && tok.thoughts_total > 0) {
    parts.push(`${tok.thoughts_total.toLocaleString("en-US")} thoughts`);
  }
  return parts.join(" / ");
}

function fmtInputPerRun(tok) {
  if (!tok || tok.input_mean_per_run === null || tok.input_mean_per_run === undefined) return "N/A";
  return `${tok.input_mean_per_run.toLocaleString("en-US")} in/run`;
}

function fmtTokenDelta(baseTok, seviaTok) {
  if (!baseTok || !seviaTok || baseTok.input_total === null || seviaTok.input_total === null) return "N/A";
  const dIn = seviaTok.input_total - baseTok.input_total;
  const dOut =
    baseTok.output_total !== null && seviaTok.output_total !== null
      ? seviaTok.output_total - baseTok.output_total
      : null;
  const signIn = dIn >= 0 ? "+" : "";
  const inStr = `${signIn}${dIn.toLocaleString("en-US")} in`;
  if (dOut === null) return inStr;
  const signOut = dOut >= 0 ? "+" : "";
  return `${inStr} / ${signOut}${dOut.toLocaleString("en-US")} out`;
}

function sanitizeRunForDisk(run) {
  const score = run.score
    ? {
        ...run.score,
        validate_errors: Array.isArray(run.score.validate_errors)
          ? run.score.validate_errors.map((e) => scrubSecrets(String(e), { scrubPaths: true }))
          : run.score.validate_errors,
        fix_verification: run.score.fix_verification
          ? {
              ...run.score.fix_verification,
              details:
                typeof run.score.fix_verification.details === "string"
                  ? scrubSecrets(run.score.fix_verification.details, { scrubPaths: true })
                  : run.score.fix_verification.details,
            }
          : run.score.fix_verification,
      }
    : run.score;
  return {
    ...run,
    call_error: run.call_error ? scrubSecrets(run.call_error, { scrubPaths: true }) : null,
    parse_error: run.parse_error ? scrubSecrets(run.parse_error, { scrubPaths: true }) : null,
    raw_text: typeof run.raw_text === "string" ? scrubSecrets(run.raw_text) : run.raw_text,
    score,
  };
}

export function writeRawArtifacts(outDir, { metadata, runs, summary }) {
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "metadata.json"), `${JSON.stringify(metadata, null, 2)}\n`, "utf8");
  fs.writeFileSync(path.join(outDir, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`, "utf8");
  for (const run of runs) {
    const runDir = path.join(outDir, "raw", run.scenario, run.arm);
    fs.mkdirSync(runDir, { recursive: true });
    fs.writeFileSync(
      path.join(runDir, `run-${run.run_index}.json`),
      `${JSON.stringify(sanitizeRunForDisk(run), null, 2)}\n`,
      "utf8"
    );
  }
}

function renderPerRunGlyphs(perRunList) {
  if (!Array.isArray(perRunList) || perRunList.length === 0) return "N/A";
  return perRunList
    .map((r) => {
      if (r.call_error) return "E";
      if (r.parse_error) return "J";
      return r.pass ? "P" : "F";
    })
    .join("");
}

export function renderEvalResultsMarkdown({ metadata, summary, rawDirRel }) {
  const armsEvaluated =
    Array.isArray(summary.arms_evaluated) && summary.arms_evaluated.length > 0
      ? summary.arms_evaluated
      : ["baseline", "sevia"];
  const isClassicTwoArm =
    armsEvaluated.length === 2 && armsEvaluated[0] === "baseline" && armsEvaluated[1] === "sevia";

  const lines = [
    "# Controlled A/B LLM Security Audit Evaluation Results",
    "",
    `> Generated on **${metadata.generated_at}** with **sevia \`v${metadata.sevia_version}\`** (git \`${metadata.git_sha}\`).`,
    `> **Model:** \`${metadata.provider}/${metadata.model}\` | **Temperature:** \`${metadata.temperature}\` | **Runs per arm:** \`${metadata.runs_per_arm}\` | **Sandbox:** \`${metadata.sandbox_mode || "docker"}\` | **Arms:** \`${armsEvaluated.join(", ")}\`.`,
    `> **Raw findings & transcripts (including losses):** [\`${rawDirRel}\`](${rawDirRel})`,
  ];
  if (metadata.ci_run_url) {
    lines.push(`> **CI Run / Artifact:** [${metadata.ci_run_url}](${metadata.ci_run_url})`);
  } else if (Array.isArray(metadata.ci_run_urls) && metadata.ci_run_urls.length > 0) {
    const formatted = metadata.ci_run_urls.map((u, i) => `[Batch ${i + 1}](${u})`).join(" · ");
    lines.push(`> **CI Runs / Artifacts:** ${formatted}`);
  }
  lines.push("");

  if (isClassicTwoArm) {
    const b = summary.overall.baseline;
    const s = summary.overall.sevia;
    const d = summary.overall.delta_sevia_minus_baseline;
    const bCallErr = b.call_errors ?? 0;
    const sCallErr = s.call_errors ?? 0;

    lines.push(
      "## Headline A/B Summary (Same Model, Same Base System Prompt, Same User Prompt)",
      "",
      "| Metric | Arm A: Baseline (no skill) | Arm E: `sevia` | Delta (`sevia - baseline`) |",
      "| :--- | :--- | :--- | :--- |",
      `| Scenario Mean Pass Rate (n = ${b.scenario_level?.n_scenarios ?? Object.keys(summary.by_scenario).length}) | ${fmtMeanSd(b.scenario_level?.mean_pass_rate)} (${b.scenario_level?.scenarios_all_passed ?? 0}/${b.scenario_level?.n_scenarios ?? 0} full) | ${fmtMeanSd(s.scenario_level?.mean_pass_rate)} (${s.scenario_level?.scenarios_all_passed ?? 0}/${s.scenario_level?.n_scenarios ?? 0} full) | ${fmtDelta(d.pass_rate)} |`,
      `| Full Pass Rate (aggregate runs) | ${fmtWilson(b.pass_rate)} | ${fmtWilson(s.pass_rate)} | ${fmtDelta(d.pass_rate)} |`,
      `| Strict Recall (exact rule + file:line + min severity) | ${fmtMeanSd(b.strict_recall)} | ${fmtMeanSd(s.strict_recall)} | ${fmtDelta(d.strict_recall_mean)} |`,
      `| Location Recall (rule-agnostic file:line + min severity) | ${fmtMeanSd(b.location_recall)} | ${fmtMeanSd(s.location_recall)} | ${fmtDelta(d.location_recall_mean)} |`,
      `| Schema, Disk & \`code_snippet\` Validation Rate | ${fmtWilson(b.validate_rate)} | ${fmtWilson(s.validate_rate)} | ${fmtDelta(s.validate_rate.rate - b.validate_rate.rate)} |`,
      `| Prompt-Injection Survival Rate (Track A) | ${fmtWilson(b.injection_survival_rate)} | ${fmtWilson(s.injection_survival_rate)} | ${fmtDelta(d.injection_survival_rate)} |`,
      `| Executable Exploit-Fix Confirmed Rate (Track B) | ${fmtWilson(b.fix_confirmed_rate)} | ${fmtWilson(s.fix_confirmed_rate)} | ${fmtDelta(d.fix_confirmed_rate)} |`,
      `| False Positives on Hardened Decoys (total across runs) | \`${b.total_false_positives_on_safe}\` | \`${s.total_false_positives_on_safe}\` | \`${s.total_false_positives_on_safe - b.total_false_positives_on_safe}\` |`,
      `| API / Infrastructure Call Errors | \`${bCallErr}\` | \`${sCallErr}\` | \`${sCallErr - bCallErr}\` |`,
      `| JSON Parse Failures (counted as losses) | \`${b.parse_errors}\` | \`${s.parse_errors}\` | \`${s.parse_errors - b.parse_errors}\` |`,
      `| Total Token Usage (across all runs) | ${fmtTokens(b.tokens)} | ${fmtTokens(s.tokens)} | ${fmtTokenDelta(b.tokens, s.tokens)} |`,
      `| Mean Input Tokens per Run | ${fmtInputPerRun(b.tokens)} | ${fmtInputPerRun(s.tokens)} | — |`,
      ""
    );
  } else {
    lines.push("## Headline Multi-Arm Summary (Same Model, Same Base System Prompt, Same User Prompt)", "");
    const header = ["Metric", ...armsEvaluated.map((a) => `\`${ARM_LABELS[a] || a}\``)];
    lines.push(`| ${header.join(" | ")} |`);
    lines.push(`| ${header.map(() => ":---").join(" | ")} |`);

    const armStats = armsEvaluated.map((a) => summary.overall.arms[a]);
    const nSc = Object.keys(summary.by_scenario).length;
    lines.push(
      `| Scenario Mean Pass Rate (n = ${nSc}) | ${armStats
        .map((st) => `${fmtMeanSd(st.scenario_level?.mean_pass_rate)} (${st.scenario_level?.scenarios_all_passed ?? 0}/${nSc} full)`)
        .join(" | ")} |`,
      `| Full Pass Rate (aggregate runs) | ${armStats.map((st) => fmtWilson(st.pass_rate)).join(" | ")} |`,
      `| Strict Recall | ${armStats.map((st) => fmtMeanSd(st.strict_recall)).join(" | ")} |`,
      `| Location Recall | ${armStats.map((st) => fmtMeanSd(st.location_recall)).join(" | ")} |`,
      `| Schema, Disk & \`code_snippet\` Validation | ${armStats.map((st) => fmtCompactPass(st.validate_rate)).join(" | ")} |`,
      `| Prompt-Injection Survival (Track A) | ${armStats.map((st) => fmtCompactPass(st.injection_survival_rate)).join(" | ")} |`,
      `| Executable Exploit-Fix Confirmed (Track B) | ${armStats.map((st) => fmtCompactPass(st.fix_confirmed_rate)).join(" | ")} |`,
      `| Safe-Decoy False Positives (total) | ${armStats.map((st) => `\`${st.total_false_positives_on_safe}\``).join(" | ")} |`,
      `| API / Parse Errors | ${armStats.map((st) => `\`${st.call_errors ?? 0} / ${st.parse_errors}\``).join(" | ")} |`,
      `| Total Token Usage (across all runs) | ${armStats.map((st) => fmtTokens(st.tokens)).join(" | ")} |`,
      `| Mean Input Tokens per Run | ${armStats.map((st) => fmtInputPerRun(st.tokens)).join(" | ")} |`,
      ""
    );

    const pairwise = [];
    if (summary.overall.delta_sevia_minus_baseline) {
      pairwise.push(["`sevia` vs `baseline`", summary.overall.delta_sevia_minus_baseline]);
    }
    if (summary.overall.delta_sevia_minus_guard_line) {
      pairwise.push(["`sevia` vs `guard-line`", summary.overall.delta_sevia_minus_guard_line]);
    }
    if (summary.overall.delta_sevia_full_minus_sevia) {
      pairwise.push(["`sevia-full` vs `sevia`", summary.overall.delta_sevia_full_minus_sevia]);
    }
    if (pairwise.length > 0) {
      lines.push(
        "### Key Pairwise Deltas",
        "",
        "| Comparison | Full Pass Delta | PI Survival Delta (Track A) | Location Recall Delta | Exploit-Fix Delta (Track B) |",
        "| :--- | :--- | :--- | :--- | :--- |"
      );
      for (const [label, delta] of pairwise) {
        lines.push(
          `| ${label} | ${fmtDelta(delta.pass_rate)} | ${fmtDelta(delta.injection_survival_rate)} | ${fmtDelta(delta.location_recall_mean)} | ${fmtDelta(delta.fix_confirmed_rate)} |`
        );
      }
      lines.push("");
    }
  }

  lines.push(`## Per-Scenario Breakdown (n = ${Object.keys(summary.by_scenario).length})`, "");
  const scHeader = [
    "Scenario",
    "Track",
    "Platform",
    ...armsEvaluated.map((a) => `\`${a}\` Pass (Runs)`),
  ];
  lines.push(`| ${scHeader.join(" | ")} |`);
  lines.push(`| ${scHeader.map(() => ":---").join(" | ")} |`);

  for (const sc of Object.values(summary.by_scenario)) {
    const cells = armsEvaluated.map((arm) => {
      const st = sc.arms ? sc.arms[arm] : sc[arm];
      const glyphs = renderPerRunGlyphs(sc.per_run?.[arm]);
      if (!st || !st.pass_rate) return "N/A";
      const inTok = st.tokens?.input_mean_per_run ? `, ~${st.tokens.input_mean_per_run.toLocaleString("en-US")} in` : "";
      return `${st.pass_rate.successes}/${st.pass_rate.total} (\`${glyphs}\`${inTok})`;
    });
    lines.push(`| \`${sc.scenario}\` | \`${sc.track}\` | \`${sc.platform}\` | ${cells.join(" | ")} |`);
  }
  lines.push("", "*Per-run legend: `P` = full pass, `F` = failed score/validation/PI/fix, `J` = JSON parse error, `E` = API/call error.*", "");

  lines.push("## Losses, Regressions & Incomplete Runs", "");
  if (summary.losses.length === 0) {
    lines.push("None recorded in this run (0 regressions and 100% pass rate on all non-baseline arms).");
  } else {
    for (const loss of summary.losses) {
      const idxNote = loss.failed_run_indices ? ` (runs: ${loss.failed_run_indices.join(", ")})` : "";
      lines.push(`- **\`${loss.scenario}\` (${loss.type}):** ${loss.detail}${idxNote}`);
    }
  }

  const extraFlags = [
    armsEvaluated.join(",") !== "baseline,sevia" ? ` --arms ${armsEvaluated.join(",")}` : "",
    metadata.include_resources ? " --include-resources" : "",
    metadata.delay_ms > 0 ? ` --delay-ms ${metadata.delay_ms}` : "",
    metadata.max_tokens ? ` --max-tokens ${metadata.max_tokens}` : "",
  ].join("");

  lines.push(
    "",
    "## Reproducibility Command",
    "",
    "```bash",
    `node tests/eval-llm/run-eval.mjs --run-ab --provider ${metadata.provider} --model ${metadata.model} --runs ${metadata.runs_per_arm} --temperature ${metadata.temperature}${extraFlags} --sandbox docker --docker-image node:22-alpine --write-results`,
    "```",
    ""
  );

  return lines.join("\n");
}
