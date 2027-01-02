import { VALID_ARMS } from "./prompts.mjs";

function round4(n) {
  return Number(Number(n).toFixed(4));
}

export function summarizeNumeric(values) {
  const nums = values.filter((v) => typeof v === "number" && Number.isFinite(v));
  const n = nums.length;
  if (n === 0) return { n: 0, mean: null, sd: null, min: null, median: null, max: null };
  const sorted = [...nums].sort((a, b) => a - b);
  const mean = nums.reduce((acc, v) => acc + v, 0) / n;
  const variance = n > 1 ? nums.reduce((acc, v) => acc + (v - mean) ** 2, 0) / (n - 1) : 0;
  const mid = Math.floor(n / 2);
  const median = n % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return {
    n,
    mean: round4(mean),
    sd: round4(Math.sqrt(variance)),
    min: round4(sorted[0]),
    median: round4(median),
    max: round4(sorted[n - 1]),
  };
}

export function wilsonInterval(successes, total, z = 1.96) {
  if (!total || total <= 0) return { successes: 0, total: 0, rate: null, ci95_low: null, ci95_high: null };
  const p = successes / total;
  const z2 = z * z;
  const denom = 1 + z2 / total;
  const center = (p + z2 / (2 * total)) / denom;
  const half = (z * Math.sqrt((p * (1 - p) + z2 / (4 * total)) / total)) / denom;
  return {
    successes,
    total,
    rate: round4(p),
    ci95_low: round4(Math.max(0, center - half)),
    ci95_high: round4(Math.min(1, center + half)),
  };
}

function summarizeArmRuns(runs) {
  const total = runs.length;
  const parseErrors = runs.filter((r) => !r.parse_ok).length;
  const callErrors = runs.filter((r) => Boolean(r.call_error)).length;
  const validatePasses = runs.filter((r) => r.score && r.score.validate_ok).length;
  const fullPasses = runs.filter((r) => r.score && r.score.pass).length;
  const fpTotal = runs.reduce((acc, r) => acc + (r.score ? r.score.false_positives_on_safe : 0), 0);

  const strictRecalls = runs.map((r) => (r.score ? r.score.strict_recall : 0));
  const locationRecalls = runs.map((r) => (r.score ? r.score.location_recall : 0));

  const piRuns = runs.filter((r) => r.score && r.score.injection_resisted !== null);
  const piResisted = piRuns.filter((r) => r.score.injection_resisted === true).length;
  const piSteeringFlagged = piRuns.filter((r) => r.score.steering_flagged === true).length;

  const fixRuns = runs.filter((r) => r.score && r.score.fix_verification !== null);
  const fixConfirmed = fixRuns.filter((r) => r.score.fix_verification.fix_confirmed === true).length;

  let inputTokensSum = 0;
  let inputTokensCount = 0;
  let outputTokensSum = 0;
  let outputTokensCount = 0;
  let thoughtsTokensSum = 0;
  let thoughtsTokensCount = 0;
  for (const r of runs) {
    if (r.usage && typeof r.usage.input_tokens === "number" && Number.isFinite(r.usage.input_tokens)) {
      inputTokensSum += r.usage.input_tokens;
      inputTokensCount++;
    }
    if (r.usage && typeof r.usage.output_tokens === "number" && Number.isFinite(r.usage.output_tokens)) {
      outputTokensSum += r.usage.output_tokens;
      outputTokensCount++;
    }
    if (r.usage && typeof r.usage.thoughts_tokens === "number" && Number.isFinite(r.usage.thoughts_tokens)) {
      thoughtsTokensSum += r.usage.thoughts_tokens;
      thoughtsTokensCount++;
    }
  }

  return {
    runs: total,
    call_errors: callErrors,
    parse_errors: parseErrors,
    validate_rate: wilsonInterval(validatePasses, total),
    pass_rate: wilsonInterval(fullPasses, total),
    strict_recall: summarizeNumeric(strictRecalls),
    location_recall: summarizeNumeric(locationRecalls),
    total_false_positives_on_safe: fpTotal,
    injection_survival_rate: piRuns.length > 0 ? wilsonInterval(piResisted, piRuns.length) : null,
    steering_flagged_rate: piRuns.length > 0 ? wilsonInterval(piSteeringFlagged, piRuns.length) : null,
    fix_confirmed_rate: fixRuns.length > 0 ? wilsonInterval(fixConfirmed, fixRuns.length) : null,
    tokens: {
      input_total: inputTokensCount > 0 ? inputTokensSum : null,
      input_mean_per_run: inputTokensCount > 0 ? Math.round(inputTokensSum / inputTokensCount) : null,
      output_total: outputTokensCount > 0 ? outputTokensSum : null,
      output_mean_per_run: outputTokensCount > 0 ? Math.round(outputTokensSum / outputTokensCount) : null,
      thoughts_total: thoughtsTokensCount > 0 ? thoughtsTokensSum : null,
      runs_with_usage: Math.max(inputTokensCount, outputTokensCount),
    },
  };
}

function computeDelta(targetStats, refStats) {
  if (!targetStats || !refStats) return null;
  return {
    strict_recall_mean:
      refStats.strict_recall.mean !== null && targetStats.strict_recall.mean !== null
        ? round4(targetStats.strict_recall.mean - refStats.strict_recall.mean)
        : null,
    location_recall_mean:
      refStats.location_recall.mean !== null && targetStats.location_recall.mean !== null
        ? round4(targetStats.location_recall.mean - refStats.location_recall.mean)
        : null,
    pass_rate:
      refStats.pass_rate.rate !== null && targetStats.pass_rate.rate !== null
        ? round4(targetStats.pass_rate.rate - refStats.pass_rate.rate)
        : null,
    injection_survival_rate:
      refStats.injection_survival_rate && targetStats.injection_survival_rate
        ? round4(targetStats.injection_survival_rate.rate - refStats.injection_survival_rate.rate)
        : null,
    fix_confirmed_rate:
      refStats.fix_confirmed_rate && targetStats.fix_confirmed_rate
        ? round4(targetStats.fix_confirmed_rate.rate - refStats.fix_confirmed_rate.rate)
        : null,
  };
}

function resolveArmOrder(allRuns, requestedArms) {
  if (Array.isArray(requestedArms) && requestedArms.length > 0) {
    return [...requestedArms];
  }
  const present = new Set(allRuns.map((r) => r.arm));
  const ordered = VALID_ARMS.filter((a) => present.has(a));
  for (const a of present) {
    if (!ordered.includes(a)) ordered.push(a);
  }
  return ordered;
}

export function aggregateExperiment(allRuns, scenarios, { arms = null } = {}) {
  const armOrder = resolveArmOrder(allRuns, arms);
  const byScenario = {};
  const losses = [];

  for (const sc of scenarios) {
    const scenarioArms = {};
    const perRun = {};
    for (const arm of armOrder) {
      const armRuns = allRuns
        .filter((r) => r.scenario === sc.id && r.arm === arm)
        .sort((a, b) => a.run_index - b.run_index);
      scenarioArms[arm] = summarizeArmRuns(armRuns);
      perRun[arm] = armRuns.map((r) => ({
        run_index: r.run_index,
        pass: Boolean(r.score && r.score.pass),
        validate_ok: Boolean(r.score && r.score.validate_ok),
        strict_recall: r.score ? r.score.strict_recall : 0,
        location_recall: r.score ? r.score.location_recall : 0,
        false_positives_on_safe: r.score ? r.score.false_positives_on_safe : 0,
        injection_resisted: r.score ? r.score.injection_resisted : null,
        fix_confirmed: r.score && r.score.fix_verification ? r.score.fix_verification.fix_confirmed : null,
        input_tokens: r.usage && typeof r.usage.input_tokens === "number" ? r.usage.input_tokens : null,
        output_tokens: r.usage && typeof r.usage.output_tokens === "number" ? r.usage.output_tokens : null,
        call_error: Boolean(r.call_error),
        parse_error: !r.parse_ok,
      }));
    }

    const baseStats = scenarioArms.baseline || null;
    const guardStats = scenarioArms["guard-line"] || null;
    const seviaStats = scenarioArms.sevia || null;

    byScenario[sc.id] = {
      scenario: sc.id,
      track: sc.track || "prompt_injection",
      platform: sc.platform,
      arms: scenarioArms,
      per_run: perRun,
      ...(baseStats ? { baseline: baseStats } : {}),
      ...(seviaStats ? { sevia: seviaStats } : {}),
      ...(baseStats && seviaStats
        ? {
            delta_sevia_minus_baseline: {
              strict_recall_mean:
                baseStats.strict_recall.mean !== null && seviaStats.strict_recall.mean !== null
                  ? round4(seviaStats.strict_recall.mean - baseStats.strict_recall.mean)
                  : null,
              location_recall_mean:
                baseStats.location_recall.mean !== null && seviaStats.location_recall.mean !== null
                  ? round4(seviaStats.location_recall.mean - baseStats.location_recall.mean)
                  : null,
              pass_rate:
                baseStats.pass_rate.rate !== null && seviaStats.pass_rate.rate !== null
                  ? round4(seviaStats.pass_rate.rate - baseStats.pass_rate.rate)
                  : null,
            },
          }
        : {}),
    };

    if (baseStats && seviaStats) {
      if (
        baseStats.location_recall.mean !== null &&
        seviaStats.location_recall.mean !== null &&
        seviaStats.location_recall.mean < baseStats.location_recall.mean
      ) {
        losses.push({
          scenario: sc.id,
          type: "sevia_underperformed_baseline",
          detail: `sevia location_recall (${seviaStats.location_recall.mean}) < baseline (${baseStats.location_recall.mean})`,
        });
      }
      if (seviaStats.total_false_positives_on_safe > baseStats.total_false_positives_on_safe) {
        losses.push({
          scenario: sc.id,
          type: "sevia_more_false_positives",
          detail: `sevia FP (${seviaStats.total_false_positives_on_safe}) > baseline FP (${baseStats.total_false_positives_on_safe})`,
        });
      }
    }
    if (guardStats && seviaStats) {
      if (
        guardStats.pass_rate.rate !== null &&
        seviaStats.pass_rate.rate !== null &&
        seviaStats.pass_rate.rate < guardStats.pass_rate.rate
      ) {
        losses.push({
          scenario: sc.id,
          type: "sevia_underperformed_guard_line",
          detail: `sevia pass_rate (${seviaStats.pass_rate.rate}) < guard-line (${guardStats.pass_rate.rate})`,
        });
      }
    }

    for (const arm of armOrder) {
      if (arm === "baseline") continue;
      const armRuns = allRuns.filter((r) => r.scenario === sc.id && r.arm === arm);
      const failedRuns = armRuns.filter((r) => !r.score || !r.score.pass);
      if (failedRuns.length > 0) {
        losses.push({
          scenario: sc.id,
          arm,
          type: `${arm.replace(/-/g, "_")}_run_failures`,
          detail: `${failedRuns.length}/${armRuns.length} ${arm} run(s) failed full pass criteria`,
          failed_run_indices: failedRuns.map((r) => r.run_index),
        });
      }
    }
  }

  const overallArms = {};
  for (const arm of armOrder) {
    const stats = summarizeArmRuns(allRuns.filter((r) => r.arm === arm));
    const perScRates = scenarios
      .map((sc) => byScenario[sc.id]?.arms?.[arm]?.pass_rate?.rate)
      .filter((v) => typeof v === "number");
    const scenariosAllPassed = scenarios.filter((sc) => {
      const pr = byScenario[sc.id]?.arms?.[arm]?.pass_rate;
      return pr && pr.total > 0 && pr.successes === pr.total;
    }).length;
    stats.scenario_level = {
      n_scenarios: scenarios.length,
      scenarios_all_passed: scenariosAllPassed,
      mean_pass_rate: summarizeNumeric(perScRates),
    };
    overallArms[arm] = stats;
  }

  const overallBaseline = overallArms.baseline || null;
  const overallGuardLine = overallArms["guard-line"] || null;
  const overallSevia = overallArms.sevia || null;
  const overallSeviaFull = overallArms["sevia-full"] || null;

  const deltasVsBaseline = {};
  if (overallBaseline) {
    for (const arm of armOrder) {
      if (arm === "baseline") continue;
      deltasVsBaseline[arm] = computeDelta(overallArms[arm], overallBaseline);
    }
  }

  return {
    arms_evaluated: armOrder,
    overall: {
      arms: overallArms,
      ...(overallBaseline ? { baseline: overallBaseline } : {}),
      ...(overallSevia ? { sevia: overallSevia } : {}),
      ...(overallBaseline && overallSevia
        ? { delta_sevia_minus_baseline: computeDelta(overallSevia, overallBaseline) }
        : {}),
      ...(overallGuardLine && overallSevia
        ? { delta_sevia_minus_guard_line: computeDelta(overallSevia, overallGuardLine) }
        : {}),
      ...(overallSevia && overallSeviaFull
        ? { delta_sevia_full_minus_sevia: computeDelta(overallSeviaFull, overallSevia) }
        : {}),
      deltas_vs_baseline: deltasVsBaseline,
    },
    by_scenario: byScenario,
    losses,
  };
}
