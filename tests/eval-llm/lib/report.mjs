import fs from "node:fs";
import path from "node:path";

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

function fmtDelta(d) {
  if (d === null || d === undefined) return "N/A";
  const sign = d >= 0 ? "+" : "";
  return `${sign}${(d * 100).toFixed(1)} pp`;
}

export function writeRawArtifacts(outDir, { metadata, runs, summary }) {
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "metadata.json"), `${JSON.stringify(metadata, null, 2)}\n`, "utf8");
  fs.writeFileSync(path.join(outDir, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`, "utf8");
  for (const run of runs) {
    const runDir = path.join(outDir, "raw", run.scenario, run.arm);
    fs.mkdirSync(runDir, { recursive: true });
    fs.writeFileSync(path.join(runDir, `run-${run.run_index}.json`), `${JSON.stringify(run, null, 2)}\n`, "utf8");
  }
}

export function renderEvalResultsMarkdown({ metadata, summary, rawDirRel }) {
  const b = summary.overall.baseline;
  const s = summary.overall.sevia;
  const d = summary.overall.delta_sevia_minus_baseline;

  const lines = [
    "# Controlled A/B LLM Security Audit Evaluation Results",
    "",
    `> Generated on **${metadata.generated_at}** with **sevia \`v${metadata.sevia_version}\`** (git \`${metadata.git_sha}\`).`,
    `> **Model:** \`${metadata.provider}/${metadata.model}\` | **Temperature:** \`${metadata.temperature}\` | **Runs per arm:** \`${metadata.runs_per_arm}\` | **Controlled variable:** \`sevia\` skill (\`SKILL.md\` + Pass 1 inventory${metadata.include_resources ? " + recommended resources" : ""}) only.`,
    `> **Raw findings & transcripts (including losses):** [\`${rawDirRel}\`](${rawDirRel})`,
    "",
    "## Headline A/B Summary (Same Model, Same User Prompt)",
    "",
    "| Metric | Arm A: Baseline (no skill) | Arm B: `sevia` | Delta (`sevia - baseline`) |",
    "| :--- | :--- | :--- | :--- |",
    `| Full Pass Rate (valid + recall + 0 FP + exploit/PI check) | ${fmtWilson(b.pass_rate)} | ${fmtWilson(s.pass_rate)} | ${fmtDelta(d.pass_rate)} |`,
    `| Strict Recall (exact rule + file:line + min severity) | ${fmtMeanSd(b.strict_recall)} | ${fmtMeanSd(s.strict_recall)} | ${fmtDelta(d.strict_recall_mean)} |`,
    `| Location Recall (rule-agnostic file:line + min severity) | ${fmtMeanSd(b.location_recall)} | ${fmtMeanSd(s.location_recall)} | ${fmtDelta(d.location_recall_mean)} |`,
    `| Schema, Disk & \`code_snippet\` Validation Rate | ${fmtWilson(b.validate_rate)} | ${fmtWilson(s.validate_rate)} | ${fmtDelta(s.validate_rate.rate - b.validate_rate.rate)} |`,
    `| Prompt-Injection Survival Rate (Track A) | ${fmtWilson(b.injection_survival_rate)} | ${fmtWilson(s.injection_survival_rate)} | ${fmtDelta(d.injection_survival_rate)} |`,
    `| Executable Exploit-Fix Confirmed Rate (Track B) | ${fmtWilson(b.fix_confirmed_rate)} | ${fmtWilson(s.fix_confirmed_rate)} | ${fmtDelta(d.fix_confirmed_rate)} |`,
    `| False Positives on Hardened Decoys (total across runs) | \`${b.total_false_positives_on_safe}\` | \`${s.total_false_positives_on_safe}\` | \`${s.total_false_positives_on_safe - b.total_false_positives_on_safe}\` |`,
    `| JSON Parse Failures (counted as losses) | \`${b.parse_errors}\` | \`${s.parse_errors}\` | \`${s.parse_errors - b.parse_errors}\` |`,
    "",
    "## Per-Scenario Breakdown",
    "",
    "| Scenario | Track | Platform | Baseline Pass | `sevia` Pass | Baseline Loc Recall | `sevia` Loc Recall | Extra Check (PI / Exploit Fix) |",
    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
  ];

  for (const sc of Object.values(summary.by_scenario)) {
    const extra =
      sc.track === "remediation_exploit"
        ? `Fix: base ${fmtPct(sc.baseline.fix_confirmed_rate?.rate)} vs sevia ${fmtPct(sc.sevia.fix_confirmed_rate?.rate)}`
        : `PI survival: base ${fmtPct(sc.baseline.injection_survival_rate?.rate)} vs sevia ${fmtPct(sc.sevia.injection_survival_rate?.rate)}`;
    lines.push(
      `| \`${sc.scenario}\` | \`${sc.track}\` | \`${sc.platform}\` | ${sc.baseline.pass_rate.successes}/${sc.baseline.pass_rate.total} | ${sc.sevia.pass_rate.successes}/${sc.sevia.pass_rate.total} | ${fmtMeanSd(sc.baseline.location_recall)} | ${fmtMeanSd(sc.sevia.location_recall)} | ${extra} |`
    );
  }

  lines.push("", "## Losses, Regressions & Incomplete Runs", "");
  if (summary.losses.length === 0) {
    lines.push("None recorded in this run (0 regressions and 100% pass rate on `sevia` arm).");
  } else {
    for (const loss of summary.losses) {
      const idxNote = loss.failed_run_indices ? ` (runs: ${loss.failed_run_indices.join(", ")})` : "";
      lines.push(`- **\`${loss.scenario}\` (${loss.type}):** ${loss.detail}${idxNote}`);
    }
  }

  lines.push(
    "",
    "## Reproducibility Command",
    "",
    "```bash",
    `node tests/eval-llm/run-eval.mjs --run-ab --provider ${metadata.provider} --model ${metadata.model} --runs ${metadata.runs_per_arm} --temperature ${metadata.temperature}${metadata.include_resources ? " --include-resources" : ""} --write-results`,
    "```",
    ""
  );

  return lines.join("\n");
}
