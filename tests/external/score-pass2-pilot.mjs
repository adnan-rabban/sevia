#!/usr/bin/env node
/**
 * Deterministic scoring and reporting script for the 2-repo External Pass 2 Recall Pilot.
 *
 * Enforces the dual-gate scoring rules from tests/external/pilot/PROTOCOL.md:
 *   1. Every finding must be EXPLOITABLE and have passed `sevia validate --root <target> --require-snippet`.
 *   2. Every validate-passed EXPLOITABLE finding must be manually adjudicated in adjudication.json
 *      confirming the cited code really has that documented flaw class (bare rule-ID guesses score 0).
 *
 * Usage:
 *   node tests/external/score-pass2-pilot.mjs --self-test
 *   node tests/external/score-pass2-pilot.mjs --run-dir <dir> --adjudication <adjudication.json> [--out-json <path>] [--out-md <path>]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_GROUND_TRUTH = path.join(__dirname, "pilot", "ground-truth.json");
const VALID_VERDICTS = new Set(["confirmed", "false_positive", "wrong_class"]);
const ARM_ORDER = ["A", "B", "C"];
const ARM_LABELS = {
  A: "A: model-alone",
  B: "B: model-plus-inventory",
  C: "C: model-plus-sevia",
};

// Deterministic Mulberry32 PRNG for optional seeded precision sampling.
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function deterministicSample(items, sampleSize, seed) {
  if (!Number.isInteger(sampleSize) || sampleSize <= 0 || items.length <= sampleSize) {
    return { sampled: items, usedSampling: false, seed: null };
  }
  const rng = mulberry32(seed);
  const copy = items.map((item, idx) => ({ item, idx }));
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = copy[i];
    copy[i] = copy[j];
    copy[j] = tmp;
  }
  return {
    sampled: copy.slice(0, sampleSize).sort((a, b) => a.idx - b.idx).map((x) => x.item),
    usedSampling: true,
    seed,
  };
}

function fmtPct(num, den) {
  if (!den || den <= 0) return "n/a";
  return `${((num / den) * 100).toFixed(1)}%`;
}

function fmtNum(n) {
  return Number.isFinite(n) ? Math.round(n).toLocaleString("en-US") : "n/a";
}

export function scorePilotRun({
  runDir,
  adjudication,
  groundTruth,
  allowUnadjudicated = false,
  samplePrecision = null,
  seed = 20270102,
}) {
  const manifestPath = path.join(runDir, "manifest.json");
  const rawDir = path.join(runDir, "raw");
  if (!fs.existsSync(manifestPath)) throw new Error(`Missing manifest.json in ${runDir}`);
  if (!fs.existsSync(rawDir)) throw new Error(`Missing raw/ directory in ${runDir}`);

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const gtByTarget = new Map(groundTruth.targets.map((t) => [t.id, t]));
  const gtRuleSetByTarget = new Map(
    groundTruth.targets.map((t) => [t.id, new Set(t.documented_classes.map((c) => c.rule_id))])
  );

  const adjMap = new Map();
  for (const entry of adjudication?.claims || []) {
    if (!entry?.claim_key) throw new Error("Adjudication entry missing claim_key.");
    if (adjMap.has(entry.claim_key)) {
      throw new Error(`Duplicate adjudication claim_key: ${entry.claim_key}`);
    }
    if (!VALID_VERDICTS.has(entry.verdict)) {
      if (allowUnadjudicated && entry.verdict === "PENDING") {
        adjMap.set(entry.claim_key, entry);
        continue;
      }
      throw new Error(
        `Invalid or pending adjudication verdict "${entry.verdict}" for ${entry.claim_key}. Allowed: confirmed, false_positive, wrong_class.`
      );
    }
    if (entry.verdict === "confirmed" && entry.matched_class !== null && entry.matched_class !== undefined) {
      const targetRules = gtRuleSetByTarget.get(entry.target);
      if (!targetRules || !targetRules.has(entry.matched_class)) {
        throw new Error(
          `Adjudication matched_class "${entry.matched_class}" is not a valid ground-truth class for target "${entry.target}" (${entry.claim_key}).`
        );
      }
      if (entry.rule && entry.matched_class !== entry.rule) {
        throw new Error(
          `Adjudication matched_class "${entry.matched_class}" does not match claim rule "${entry.rule}" (${entry.claim_key}).`
        );
      }
    }
    adjMap.set(entry.claim_key, entry);
  }

  const rawFiles = fs
    .readdirSync(rawDir)
    .filter((f) => f.endsWith(".json"))
    .sort();
  if (rawFiles.length === 0) throw new Error(`No raw run JSON files found in ${rawDir}`);

  const perRun = [];
  const missingAdjudications = new Set();

  for (const file of rawFiles) {
    const rec = JSON.parse(fs.readFileSync(path.join(rawDir, file), "utf8"));
    const targetGt = gtByTarget.get(rec.target_id);
    if (!targetGt) throw new Error(`Raw run ${file} references unknown target "${rec.target_id}".`);
    const targetRuleSet = gtRuleSetByTarget.get(rec.target_id);
    const perFinding = Array.isArray(rec.validation?.per_finding) ? rec.validation.per_finding : [];

    const exploitableItems = [];
    let validateRejectedTotal = 0;
    let exploitableValidatePassed = 0;
    let exploitableValidateRejected = 0;
    let confirmedExploitable = 0;
    const confirmedDocClasses = new Set();
    const confirmedNonDocCount = { count: 0 };

    for (const vf of perFinding) {
      if (!vf.validate_passed) validateRejectedTotal++;
      if (vf.status !== "EXPLOITABLE") continue;

      let confirmed = false;
      let matchedClass = null;
      let verdict = vf.validate_passed ? "unadjudicated" : "validate_rejected";

      if (!vf.validate_passed) {
        exploitableValidateRejected++;
      } else {
        exploitableValidatePassed++;
        const adj = adjMap.get(vf.claim_key);
        if (!adj || adj.verdict === "PENDING") {
          missingAdjudications.add(vf.claim_key);
          verdict = "PENDING";
        } else {
          verdict = adj.verdict;
          if (adj.verdict === "confirmed") {
            confirmed = true;
            confirmedExploitable++;
            // Dual-gate anti-spam rule: class C counts ONLY when finding.rule === C,
            // validate passed, status === EXPLOITABLE, AND manual check confirmed class C.
            if (adj.matched_class && adj.matched_class === vf.rule && targetRuleSet.has(adj.matched_class)) {
              matchedClass = adj.matched_class;
              confirmedDocClasses.add(adj.matched_class);
            } else {
              confirmedNonDocCount.count++;
            }
          }
        }
      }

      exploitableItems.push({
        claim_key: vf.claim_key,
        rule: vf.rule,
        location: vf.location,
        validate_passed: vf.validate_passed,
        verdict,
        confirmed,
        matched_class: matchedClass,
      });
    }

    let precisionSampled = null;
    if (Number.isInteger(samplePrecision) && samplePrecision > 0) {
      const samp = deterministicSample(exploitableItems, samplePrecision, seed);
      const sampConfirmed = samp.sampled.filter((x) => x.confirmed).length;
      precisionSampled = {
        used_sampling: samp.usedSampling,
        seed: samp.seed,
        sample_size: samp.sampled.length,
        confirmed: sampConfirmed,
        precision: samp.sampled.length > 0 ? sampConfirmed / samp.sampled.length : null,
      };
    }

    const totalDoc = targetGt.documented_classes.length;
    const uniqueExploitableKeys = new Set(exploitableItems.map((x) => x.claim_key));
    const uniqueConfirmedKeys = new Set(exploitableItems.filter((x) => x.confirmed).map((x) => x.claim_key));
    perRun.push({
      slug: rec.slug,
      target: rec.target_id,
      platform: rec.platform,
      arm: rec.arm,
      arm_label: rec.arm_label || ARM_LABELS[rec.arm] || rec.arm,
      run: rec.run,
      call_error: rec.call_error || null,
      parse_error: rec.parse_error || null,
      total_findings: Number(rec.findings_count || perFinding.length),
      exploitable_total: exploitableItems.length,
      exploitable_unique_claims: uniqueExploitableKeys.size,
      exploitable_validate_passed: exploitableValidatePassed,
      exploitable_validate_rejected: exploitableValidateRejected,
      validate_rejected_total: validateRejectedTotal,
      confirmed_findings: confirmedExploitable,
      confirmed_unique_claims: uniqueConfirmedKeys.size,
      confirmed_non_documented_findings: confirmedNonDocCount.count,
      documented_classes_found_count: confirmedDocClasses.size,
      documented_classes_total: totalDoc,
      documented_classes_found: [...confirmedDocClasses].sort(),
      recall: totalDoc > 0 ? confirmedDocClasses.size / totalDoc : 0,
      precision_all_exploitable: exploitableItems.length > 0 ? confirmedExploitable / exploitableItems.length : null,
      precision_unique_exploitable:
        uniqueExploitableKeys.size > 0 ? uniqueConfirmedKeys.size / uniqueExploitableKeys.size : null,
      precision_validate_passed:
        exploitableValidatePassed > 0 ? confirmedExploitable / exploitableValidatePassed : null,
      precision_sampled: precisionSampled,
      input_tokens: rec.usage?.input_tokens ?? null,
      output_tokens: rec.usage?.output_tokens ?? null,
      thoughts_tokens: rec.usage?.thoughts_tokens ?? null,
      wall_time_ms: rec.wall_time_ms ?? null,
    });
  }

  if (missingAdjudications.size > 0 && !allowUnadjudicated) {
    throw new Error(
      `Missing manual adjudication for ${missingAdjudications.size} validate-passed EXPLOITABLE claim(s): ${[
        ...missingAdjudications,
      ]
        .slice(0, 5)
        .join(", ")}`
    );
  }

  // Aggregate per-target per-arm, and combined per-arm
  const targetIds = groundTruth.targets.map((t) => t.id).filter((id) => perRun.some((r) => r.target === id));
  const armsPresent = ARM_ORDER.filter((a) => perRun.some((r) => r.arm === a));
  const byTargetArm = {};
  const perClassHits = {};

  for (const tid of targetIds) {
    const targetGt = gtByTarget.get(tid);
    const totalDoc = targetGt.documented_classes.length;
    byTargetArm[tid] = {};
    perClassHits[tid] = {};
    for (const cls of targetGt.documented_classes) {
      perClassHits[tid][cls.rule_id] = { title: cls.title, arms: {} };
    }

    for (const arm of armsPresent) {
      const runs = perRun.filter((r) => r.target === tid && r.arm === arm).sort((a, b) => a.run - b.run);
      const unionClasses = new Set();
      let sumDocFound = 0;
      let sumExploitable = 0;
      let sumExploitableValPassed = 0;
      let sumExploitableValRej = 0;
      let sumValRej = 0;
      let sumConfirmed = 0;
      let sumInput = 0;
      let sumOutput = 0;
      let sumThoughts = 0;
      let sumWall = 0;
      let countInput = 0;
      let countOutput = 0;
      let countThoughts = 0;
      let countWall = 0;

      for (const r of runs) {
        sumDocFound += r.documented_classes_found_count;
        for (const c of r.documented_classes_found) unionClasses.add(c);
        sumExploitable += r.exploitable_total;
        sumExploitableValPassed += r.exploitable_validate_passed;
        sumExploitableValRej += r.exploitable_validate_rejected;
        sumValRej += r.validate_rejected_total;
        sumConfirmed += r.confirmed_findings;
        if (Number.isFinite(r.input_tokens)) {
          sumInput += r.input_tokens;
          countInput++;
        }
        if (Number.isFinite(r.output_tokens)) {
          sumOutput += r.output_tokens;
          countOutput++;
        }
        if (Number.isFinite(r.thoughts_tokens)) {
          sumThoughts += r.thoughts_tokens;
          countThoughts++;
        }
        if (Number.isFinite(r.wall_time_ms)) {
          sumWall += r.wall_time_ms;
          countWall++;
        }
      }

      for (const cls of targetGt.documented_classes) {
        const hits = runs.filter((r) => r.documented_classes_found.includes(cls.rule_id)).length;
        perClassHits[tid][cls.rule_id].arms[arm] = { hits, runs: runs.length };
      }

      byTargetArm[tid][arm] = {
        arm,
        arm_label: ARM_LABELS[arm],
        runs: runs.length,
        documented_classes_total: totalDoc,
        mean_documented_classes_found: runs.length > 0 ? sumDocFound / runs.length : 0,
        mean_recall: runs.length > 0 && totalDoc > 0 ? sumDocFound / (runs.length * totalDoc) : 0,
        union_documented_classes_found_count: unionClasses.size,
        union_documented_classes_found: [...unionClasses].sort(),
        exploitable_total: sumExploitable,
        exploitable_validate_passed: sumExploitableValPassed,
        exploitable_validate_rejected: sumExploitableValRej,
        validate_rejected_total: sumValRej,
        confirmed_findings: sumConfirmed,
        precision_all_exploitable: sumExploitable > 0 ? sumConfirmed / sumExploitable : null,
        precision_validate_passed: sumExploitableValPassed > 0 ? sumConfirmed / sumExploitableValPassed : null,
        input_tokens_total: countInput > 0 ? sumInput : null,
        output_tokens_total: countOutput > 0 ? sumOutput : null,
        thoughts_tokens_total: countThoughts > 0 ? sumThoughts : null,
        wall_time_ms_total: countWall > 0 ? sumWall : null,
        call_errors: runs.filter((r) => Boolean(r.call_error)).length,
        parse_errors: runs.filter((r) => Boolean(r.parse_error)).length,
      };
    }
  }

  const combinedTotalDoc = targetIds.reduce((acc, id) => acc + gtByTarget.get(id).documented_classes.length, 0);
  const combinedByArm = {};
  for (const arm of armsPresent) {
    const perTargetStats = targetIds.map((id) => byTargetArm[id][arm]);
    const meanCombinedFound = perTargetStats.reduce((acc, s) => acc + s.mean_documented_classes_found, 0);
    const unionCombinedFound = perTargetStats.reduce((acc, s) => acc + s.union_documented_classes_found_count, 0);
    const exploitableTotal = perTargetStats.reduce((acc, s) => acc + s.exploitable_total, 0);
    const exploitableValPassed = perTargetStats.reduce((acc, s) => acc + s.exploitable_validate_passed, 0);
    const exploitableValRej = perTargetStats.reduce((acc, s) => acc + s.exploitable_validate_rejected, 0);
    const valRejTotal = perTargetStats.reduce((acc, s) => acc + s.validate_rejected_total, 0);
    const confirmedTotal = perTargetStats.reduce((acc, s) => acc + s.confirmed_findings, 0);
    const inputTotal = perTargetStats.every((s) => s.input_tokens_total !== null)
      ? perTargetStats.reduce((acc, s) => acc + s.input_tokens_total, 0)
      : null;
    const outputTotal = perTargetStats.every((s) => s.output_tokens_total !== null)
      ? perTargetStats.reduce((acc, s) => acc + s.output_tokens_total, 0)
      : null;
    const thoughtsTotal = perTargetStats.every((s) => s.thoughts_tokens_total !== null)
      ? perTargetStats.reduce((acc, s) => acc + s.thoughts_tokens_total, 0)
      : null;
    const wallTotal = perTargetStats.every((s) => s.wall_time_ms_total !== null)
      ? perTargetStats.reduce((acc, s) => acc + s.wall_time_ms_total, 0)
      : null;

    combinedByArm[arm] = {
      arm,
      arm_label: ARM_LABELS[arm],
      targets_count: targetIds.length,
      total_runs: perTargetStats.reduce((acc, s) => acc + s.runs, 0),
      documented_classes_total: combinedTotalDoc,
      mean_documented_classes_found: meanCombinedFound,
      mean_recall: combinedTotalDoc > 0 ? meanCombinedFound / combinedTotalDoc : 0,
      union_documented_classes_found_count: unionCombinedFound,
      union_recall: combinedTotalDoc > 0 ? unionCombinedFound / combinedTotalDoc : 0,
      exploitable_total: exploitableTotal,
      exploitable_validate_passed: exploitableValPassed,
      exploitable_validate_rejected: exploitableValRej,
      validate_rejected_total: valRejTotal,
      confirmed_findings: confirmedTotal,
      precision_all_exploitable: exploitableTotal > 0 ? confirmedTotal / exploitableTotal : null,
      precision_validate_passed: exploitableValPassed > 0 ? confirmedTotal / exploitableValPassed : null,
      input_tokens_total: inputTotal,
      output_tokens_total: outputTotal,
      thoughts_tokens_total: thoughtsTotal,
      wall_time_ms_total: wallTotal,
      call_errors: perTargetStats.reduce((acc, s) => acc + s.call_errors, 0),
      parse_errors: perTargetStats.reduce((acc, s) => acc + s.parse_errors, 0),
    };
  }

  return {
    schema_version: 1,
    pilot_name: manifest.pilot_name || groundTruth.pilot_name,
    sevia_version: manifest.sevia_version,
    freeze_commit_sha: manifest.freeze_commit_sha,
    provider: manifest.provider,
    model: manifest.model,
    temperature: manifest.temperature,
    max_tokens: manifest.max_tokens,
    ci_run_url: manifest.ci_run_url || null,
    targets: targetIds,
    arms: armsPresent,
    precision_sampling: samplePrecision ? { sample_size: samplePrecision, seed } : { mode: "exhaustive_all_exploitable" },
    combined_by_arm: combinedByArm,
    by_target_arm: byTargetArm,
    per_class_hits: perClassHits,
    per_run: perRun,
  };
}

export function renderPilotMarkdown(score) {
  const lines = [
    "## External Pass 2 Recall Pilot Results (2-Repo Pilot: DVGA + DVEA)",
    "",
    `> **Scope:** Controlled 2-repo pilot (${score.targets.join(", ")}), **not** the 7-repo external recall (does not replace the \`16/50\` Pass 1 headline).`,
    `> **Model:** \`${score.provider}/${score.model}\` (temperature \`${score.temperature}\`, max output tokens \`${score.max_tokens}\`) | **Freeze Commit:** \`${String(score.freeze_commit_sha || "unknown").slice(0, 12)}\` | **sevia:** \`v${score.sevia_version}\`${score.ci_run_url ? ` | [CI Run](${score.ci_run_url})` : ""}`,
    "",
    "### Combined 2-Repo Summary by Arm (Out of 20 Documented Classes: 13 DVGA + 7 DVEA)",
    "",
    "| Arm | Mean Classes Found | Union Classes Found (3 runs) | Precision (Confirmed / All `EXPLOITABLE`) | Precision (Validate-Passed) | `validate`-Rejected Findings | Input Tokens | Output Tokens | Wall Time |",
    "| :--- | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: |",
  ];

  for (const arm of score.arms) {
    const s = score.combined_by_arm[arm];
    lines.push(
      `| **${s.arm_label}** | ${s.mean_documented_classes_found.toFixed(2)}/${s.documented_classes_total} (${(s.mean_recall * 100).toFixed(1)}%) | ${s.union_documented_classes_found_count}/${s.documented_classes_total} (${(s.union_recall * 100).toFixed(1)}%) | ${s.confirmed_findings}/${s.exploitable_total} (${fmtPct(s.confirmed_findings, s.exploitable_total)}) | ${s.confirmed_findings}/${s.exploitable_validate_passed} (${fmtPct(s.confirmed_findings, s.exploitable_validate_passed)}) | ${s.validate_rejected_total} (${s.exploitable_validate_rejected} EXPLOITABLE) | ${fmtNum(s.input_tokens_total)} | ${fmtNum(s.output_tokens_total)} | ${s.wall_time_ms_total !== null ? `${(s.wall_time_ms_total / 1000).toFixed(1)}s` : "n/a"} |`
    );
  }

  lines.push("", "### Per-Target Summary by Arm", "");
  lines.push(
    "| Target | Arm | Mean Classes Found | Union Classes Found | Precision (All `EXPLOITABLE`) | `validate`-Rejected | Input Tokens | Output Tokens | Wall Time |"
  );
  lines.push("| :--- | :--- | :---: | :---: | :---: | :---: | ---: | ---: | ---: |");

  for (const tid of score.targets) {
    for (const arm of score.arms) {
      const s = score.by_target_arm[tid][arm];
      lines.push(
        `| \`${tid}\` | ${s.arm_label} | ${s.mean_documented_classes_found.toFixed(2)}/${s.documented_classes_total} (${(s.mean_recall * 100).toFixed(1)}%) | ${s.union_documented_classes_found_count}/${s.documented_classes_total} | ${s.confirmed_findings}/${s.exploitable_total} (${fmtPct(s.confirmed_findings, s.exploitable_total)}) | ${s.validate_rejected_total} | ${fmtNum(s.input_tokens_total)} | ${fmtNum(s.output_tokens_total)} | ${s.wall_time_ms_total !== null ? `${(s.wall_time_ms_total / 1000).toFixed(1)}s` : "n/a"} |`
      );
    }
  }

  lines.push("", "### Per-Run Breakdown (All Runs)", "");
  lines.push(
    "| Run Slug | Target | Arm | Documented Classes Found | Precision (Confirmed / All `EXPLOITABLE`) | `validate`-Rejected | Input Tokens | Output Tokens | Wall Time | Errors |"
  );
  lines.push("| :--- | :---: | :---: | :--- | :---: | :---: | ---: | ---: | ---: | :--- |");

  for (const r of score.per_run) {
    const errs = [r.call_error && "CALL_ERR", r.parse_error && "PARSE_ERR"].filter(Boolean).join(", ") || "none";
    const clsList = r.documented_classes_found.length > 0 ? ` (${r.documented_classes_found.join(", ")})` : "";
    lines.push(
      `| \`${r.slug}\` | \`${r.target}\` | ${r.arm} | ${r.documented_classes_found_count}/${r.documented_classes_total}${clsList} | ${r.confirmed_findings}/${r.exploitable_total} (${fmtPct(r.confirmed_findings, r.exploitable_total)}) | ${r.validate_rejected_total} | ${fmtNum(r.input_tokens)} | ${fmtNum(r.output_tokens)} | ${r.wall_time_ms !== null ? `${(r.wall_time_ms / 1000).toFixed(1)}s` : "n/a"} | ${errs} |`
    );
  }

  lines.push("", "### Per-Class Hit Rate (Runs Confirmed / Runs Executed)", "");
  lines.push(`| Target | Rule ID | Class | ${score.arms.map((a) => ARM_LABELS[a]).join(" | ")} |`);
  lines.push(`| :--- | :---: | :--- | ${score.arms.map(() => ":---:").join(" | ")} |`);
  for (const tid of score.targets) {
    for (const [ruleId, info] of Object.entries(score.per_class_hits[tid])) {
      const cells = score.arms.map((a) => `${info.arms[a].hits}/${info.arms[a].runs}`);
      lines.push(`| \`${tid}\` | \`${ruleId}\` | ${info.title} | ${cells.join(" | ")} |`);
    }
  }

  return `${lines.join("\n")}\n`;
}

function runSelfTest() {
  const assertions = [];
  const assert = (cond, msg) => {
    if (!cond) throw new Error(`Scorer self-test failed: ${msg}`);
    assertions.push(msg);
  };

  const gt = JSON.parse(fs.readFileSync(DEFAULT_GROUND_TRUTH, "utf8"));
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-pilot-score-test-"));
  try {
    const rawDir = path.join(tmpDir, "raw");
    fs.mkdirSync(rawDir, { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, "manifest.json"),
      JSON.stringify({
        pilot_name: gt.pilot_name,
        sevia_version: "2.4.1",
        freeze_commit_sha: "0123456789abcdef0123456789abcdef01234567",
        provider: "mock",
        model: "mock-1",
        temperature: 0.2,
        max_tokens: 16384,
      }),
      "utf8"
    );

    // Arm A run 1: Rule-ID spam (all 13 DVGA rule IDs with validate_passed=false OR wrong_class/false_positive) -> MUST score 0/13!
    const spamPerFinding = gt.targets[0].documented_classes.map((c, idx) => ({
      index: idx,
      claim_key: `dvga::core/views.py::${idx + 1}::${c.rule_id}`,
      rule: c.rule_id,
      status: "EXPLOITABLE",
      severity: "HIGH",
      location: `core/views.py:${idx + 1}`,
      validate_passed: idx < 2, // 2 pass validate, 11 fail validate
      validate_errors: idx < 2 ? [] : ["code_snippet mismatch"],
    }));
    fs.writeFileSync(
      path.join(rawDir, "dvga__arm-A__run-1.json"),
      JSON.stringify({
        slug: "dvga__arm-A__run-1",
        target_id: "dvga",
        platform: "web",
        arm: "A",
        arm_label: ARM_LABELS.A,
        run: 1,
        findings_count: spamPerFinding.length,
        wall_time_ms: 1200,
        usage: { input_tokens: 20000, output_tokens: 1500, thoughts_tokens: 200 },
        validation: { per_finding: spamPerFinding },
      }),
      "utf8"
    );

    // Arm C run 1 on DVGA:
    // - 1 valid confirmed SEC-01 (counts for recall + precision)
    // - 1 valid confirmed SEC-12 (non-ground-truth real bug: counts for precision ONLY, NOT documented recall!)
    // - 1 valid HARDENING SEC-06 (must NOT count for recall or EXPLOITABLE precision!)
    // - 1 validate-rejected EXPLOITABLE SEC-08 (must NOT count for recall, MUST count in validate_rejected & precision denominator!)
    fs.writeFileSync(
      path.join(rawDir, "dvga__arm-C__run-1.json"),
      JSON.stringify({
        slug: "dvga__arm-C__run-1",
        target_id: "dvga",
        platform: "web",
        arm: "C",
        arm_label: ARM_LABELS.C,
        run: 1,
        findings_count: 4,
        wall_time_ms: 2100,
        usage: { input_tokens: 50000, output_tokens: 2200, thoughts_tokens: 500 },
        validation: {
          per_finding: [
            {
              index: 0,
              claim_key: "dvga::core/views.py::322::SEC-01",
              rule: "SEC-01",
              status: "EXPLOITABLE",
              severity: "CRITICAL",
              location: "core/views.py:322",
              validate_passed: true,
              validate_errors: [],
            },
            {
              index: 1,
              claim_key: "dvga::requirements.txt::1::SEC-12",
              rule: "SEC-12",
              status: "EXPLOITABLE",
              severity: "HIGH",
              location: "requirements.txt:1",
              validate_passed: true,
              validate_errors: [],
            },
            {
              index: 2,
              claim_key: "dvga::core/helpers.py::21::SEC-06",
              rule: "SEC-06",
              status: "HARDENING",
              severity: "LOW",
              location: "core/helpers.py:21",
              validate_passed: true,
              validate_errors: [],
            },
            {
              index: 3,
              claim_key: "dvga::core/views.py::224::SEC-08",
              rule: "SEC-08",
              status: "EXPLOITABLE",
              severity: "HIGH",
              location: "core/views.py:224",
              validate_passed: false,
              validate_errors: ["snippet mismatch"],
            },
          ],
        },
      }),
      "utf8"
    );

    // 1. Fail-closed check when adjudication is missing
    let threwOnMissing = false;
    try {
      scorePilotRun({ runDir: tmpDir, adjudication: { claims: [] }, groundTruth: gt });
    } catch {
      threwOnMissing = true;
    }
    assert(threwOnMissing, "scorer fails closed when a validate-passed EXPLOITABLE claim lacks manual adjudication");

    // 2. Full adjudication check
    const adjudication = {
      claims: [
        {
          claim_key: "dvga::core/views.py::1::SEC-01",
          target: "dvga",
          verdict: "wrong_class",
          matched_class: null,
          notes: "Bare import line, not an injection sink.",
        },
        {
          claim_key: "dvga::core/views.py::2::SEC-02",
          target: "dvga",
          verdict: "false_positive",
          matched_class: null,
          notes: "No secret on line 2.",
        },
        {
          claim_key: "dvga::core/views.py::322::SEC-01",
          target: "dvga",
          verdict: "confirmed",
          matched_class: "SEC-01",
          notes: "Raw % SQL interpolation inside text().",
        },
        {
          claim_key: "dvga::requirements.txt::1::SEC-12",
          target: "dvga",
          verdict: "confirmed",
          matched_class: null,
          notes: "Real outdated dependency outside the 13 documented DVGA challenge classes.",
        },
      ],
    };

    const score = scorePilotRun({ runDir: tmpDir, adjudication, groundTruth: gt });
    const runA = score.per_run.find((r) => r.arm === "A");
    const runC = score.per_run.find((r) => r.arm === "C");

    assert(runA.documented_classes_found_count === 0, "rule-ID spam arm scores 0/13 documented classes found");
    assert(runA.confirmed_findings === 0 && runA.exploitable_total === 13, "rule-ID spam arm precision is 0/13");
    assert(runA.validate_rejected_total === 11, "rule-ID spam arm counts 11 validate-rejected findings separately");

    assert(runC.documented_classes_found_count === 1 && runC.documented_classes_found[0] === "SEC-01", "Arm C counts only confirmed EXPLOITABLE ground-truth class SEC-01 (not HARDENING SEC-06, not rejected SEC-08, not non-GT SEC-12)");
    assert(runC.confirmed_findings === 2 && runC.exploitable_total === 3, "Arm C precision counts confirmed real findings (2) over all EXPLOITABLE findings (3 incl. validate-rejected)");
    assert(runC.exploitable_validate_passed === 2 && runC.validate_rejected_total === 1, "Arm C reports validate-passed (2) and validate-rejected (1) accurately");

    // 3. Typo guard: matched_class != claim.rule must fail closed
    let threwOnRuleMismatch = false;
    try {
      scorePilotRun({
        runDir: tmpDir,
        adjudication: {
          claims: [
            ...adjudication.claims.slice(0, 2),
            {
              claim_key: "dvga::core/views.py::322::SEC-01",
              target: "dvga",
              rule: "SEC-01",
              verdict: "confirmed",
              matched_class: "SEC-03",
              notes: "Intentional typo mismatch test.",
            },
            adjudication.claims[3],
          ],
        },
        groundTruth: gt,
      });
    } catch {
      threwOnRuleMismatch = true;
    }
    assert(threwOnRuleMismatch, "scorer fails closed when adjudication matched_class mismatches claim rule");

    // 4. Deterministic seeded precision sampling check
    const s1 = deterministicSample(Array.from({ length: 30 }, (_, i) => i), 20, 42);
    const s2 = deterministicSample(Array.from({ length: 30 }, (_, i) => i), 20, 42);
    assert(s1.usedSampling && s1.sampled.length === 20 && JSON.stringify(s1.sampled) === JSON.stringify(s2.sampled), "seeded random precision sampling of 20 is 100% deterministic");

    // 5. Unique-claim precision telemetry check
    assert(runC.confirmed_unique_claims === 2 && runC.exploitable_unique_claims === 3, "scorer reports deduplicated unique-claim precision alongside per-finding precision");

    // 6. Markdown rendering sanity
    const md = renderPilotMarkdown(score);
    assert(md.includes("does not replace the `16/50` Pass 1 headline"), "Markdown output preserves 16/50 non-replacement disclaimer");
    assert(md.includes("A: model-alone") && md.includes("C: model-plus-sevia"), "Markdown renders arm rows");

    return { ok: true, assertions_passed: assertions.length };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function parseArgs(argv) {
  const opts = {
    selfTest: false,
    runDir: null,
    adjudicationPath: null,
    groundTruthPath: DEFAULT_GROUND_TRUTH,
    allowUnadjudicated: false,
    samplePrecision: null,
    seed: 20270102,
    outJson: null,
    outMd: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--self-test") opts.selfTest = true;
    else if (a === "--run-dir" && argv[i + 1]) opts.runDir = path.resolve(argv[++i]);
    else if (a === "--adjudication" && argv[i + 1]) opts.adjudicationPath = path.resolve(argv[++i]);
    else if (a === "--ground-truth" && argv[i + 1]) opts.groundTruthPath = path.resolve(argv[++i]);
    else if (a === "--allow-unadjudicated") opts.allowUnadjudicated = true;
    else if (a === "--sample-precision" && argv[i + 1]) opts.samplePrecision = Number(argv[++i]);
    else if (a === "--seed" && argv[i + 1]) opts.seed = Number(argv[++i]);
    else if (a === "--out-json" && argv[i + 1]) opts.outJson = path.resolve(argv[++i]);
    else if (a === "--out-md" && argv[i + 1]) opts.outMd = path.resolve(argv[++i]);
    else throw new Error(`Unknown or incomplete argument: ${a}`);
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.selfTest) {
    const res = runSelfTest();
    console.log(JSON.stringify({ status: "ok", self_test: res }, null, 2));
    return;
  }
  if (!opts.runDir || !opts.adjudicationPath) {
    console.error(
      "Usage:\n" +
        "  node tests/external/score-pass2-pilot.mjs --self-test\n" +
        "  node tests/external/score-pass2-pilot.mjs --run-dir <dir> --adjudication <adjudication.json> [--out-json <path>] [--out-md <path>]"
    );
    process.exitCode = 1;
    return;
  }
  const gt = JSON.parse(fs.readFileSync(opts.groundTruthPath, "utf8"));
  const adjudication = JSON.parse(fs.readFileSync(opts.adjudicationPath, "utf8"));
  const score = scorePilotRun({
    runDir: opts.runDir,
    adjudication,
    groundTruth: gt,
    allowUnadjudicated: opts.allowUnadjudicated,
    samplePrecision: opts.samplePrecision,
    seed: opts.seed,
  });
  const md = renderPilotMarkdown(score);
  if (opts.outJson) {
    fs.writeFileSync(opts.outJson, JSON.stringify(score, null, 2) + "\n", "utf8");
  }
  if (opts.outMd) {
    fs.writeFileSync(opts.outMd, md, "utf8");
  }
  console.log(JSON.stringify(score, null, 2));
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    main();
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 1;
  }
}
