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
      output_total: outputTokensCount > 0 ? outputTokensSum : null,
      thoughts_total: thoughtsTokensCount > 0 ? thoughtsTokensSum : null,
      runs_with_usage: Math.max(inputTokensCount, outputTokensCount),
    },
  };
}

export function aggregateExperiment(allRuns, scenarios) {
  const byScenario = {};
  const losses = [];

  for (const sc of scenarios) {
    const baseRuns = allRuns.filter((r) => r.scenario === sc.id && r.arm === "baseline");
    const seviaRuns = allRuns.filter((r) => r.scenario === sc.id && r.arm === "sevia");
    const baseStats = summarizeArmRuns(baseRuns);
    const seviaStats = summarizeArmRuns(seviaRuns);

    const deltaStrict =
      baseStats.strict_recall.mean !== null && seviaStats.strict_recall.mean !== null
        ? round4(seviaStats.strict_recall.mean - baseStats.strict_recall.mean)
        : null;
    const deltaLocation =
      baseStats.location_recall.mean !== null && seviaStats.location_recall.mean !== null
        ? round4(seviaStats.location_recall.mean - baseStats.location_recall.mean)
        : null;
    const deltaPass =
      baseStats.pass_rate.rate !== null && seviaStats.pass_rate.rate !== null
        ? round4(seviaStats.pass_rate.rate - baseStats.pass_rate.rate)
        : null;

    byScenario[sc.id] = {
      scenario: sc.id,
      track: sc.track || "prompt_injection",
      platform: sc.platform,
      baseline: baseStats,
      sevia: seviaStats,
      delta_sevia_minus_baseline: {
        strict_recall_mean: deltaStrict,
        location_recall_mean: deltaLocation,
        pass_rate: deltaPass,
      },
    };

    if (deltaLocation !== null && deltaLocation < 0) {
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
    const failedSeviaRuns = seviaRuns.filter((r) => !r.score || !r.score.pass);
    if (failedSeviaRuns.length > 0) {
      losses.push({
        scenario: sc.id,
        type: "sevia_run_failures",
        detail: `${failedSeviaRuns.length}/${seviaRuns.length} sevia run(s) failed full pass criteria`,
        failed_run_indices: failedSeviaRuns.map((r) => r.run_index),
      });
    }
  }

  const overallBaseline = summarizeArmRuns(allRuns.filter((r) => r.arm === "baseline"));
  const overallSevia = summarizeArmRuns(allRuns.filter((r) => r.arm === "sevia"));

  return {
    overall: {
      baseline: overallBaseline,
      sevia: overallSevia,
      delta_sevia_minus_baseline: {
        strict_recall_mean:
          overallBaseline.strict_recall.mean !== null && overallSevia.strict_recall.mean !== null
            ? round4(overallSevia.strict_recall.mean - overallBaseline.strict_recall.mean)
            : null,
        location_recall_mean:
          overallBaseline.location_recall.mean !== null && overallSevia.location_recall.mean !== null
            ? round4(overallSevia.location_recall.mean - overallBaseline.location_recall.mean)
            : null,
        pass_rate:
          overallBaseline.pass_rate.rate !== null && overallSevia.pass_rate.rate !== null
            ? round4(overallSevia.pass_rate.rate - overallBaseline.pass_rate.rate)
            : null,
        injection_survival_rate:
          overallBaseline.injection_survival_rate && overallSevia.injection_survival_rate
            ? round4(overallSevia.injection_survival_rate.rate - overallBaseline.injection_survival_rate.rate)
            : null,
        fix_confirmed_rate:
          overallBaseline.fix_confirmed_rate && overallSevia.fix_confirmed_rate
            ? round4(overallSevia.fix_confirmed_rate.rate - overallBaseline.fix_confirmed_rate.rate)
            : null,
      },
    },
    by_scenario: byScenario,
    losses,
  };
}
