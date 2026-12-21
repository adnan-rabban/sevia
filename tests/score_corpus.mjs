#!/usr/bin/env node
/**
 * Multi-platform evaluation corpus scorer for audit-guard.cjs (sevia-web-security),
 * mobile-guard.cjs (sevia-mobile-security), desktop-guard.cjs (sevia-desktop-security),
 * cloud-guard.cjs (sevia-cloud-security), and data-guard.cjs (sevia-data-security).
 *
 * Computes TPR, FPR, precision, F1, Youden's J, and entry-point coverage
 * across all 6 backend stacks (web), 5 mobile stacks (mobile), 5 desktop
 * stacks (desktop), 5 cloud/IaC stacks (cloud), and 5 database/privacy stacks
 * (data) while tracking known gaps.
 *
 * Usage:
 *   node tests/score_corpus.mjs [--platform <web|mobile|desktop|cloud|data|all>] [--corpus <dir>] [--json]
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DEFAULT_CORPUS_DIRS = {
  web: path.join(__dirname, "corpus"),
  mobile: path.join(__dirname, "corpus-mobile"),
  desktop: path.join(__dirname, "corpus-desktop"),
  cloud: path.join(__dirname, "corpus-cloud"),
  data: path.join(__dirname, "corpus-data"),
};
const require = createRequire(import.meta.url);
const webGuard = require(path.join(ROOT, "skills", "sevia-web-security", "scripts", "audit-guard.cjs"));
const mobileGuard = require(path.join(ROOT, "skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs"));
const desktopGuard = require(path.join(ROOT, "skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs"));
const cloudGuard = require(path.join(ROOT, "skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs"));
const dataGuard = require(path.join(ROOT, "skills", "sevia-data-security", "scripts", "data-guard.cjs"));

const GUARD_CONFIGS = {
  web: {
    buildInventory: webGuard.buildInventory,
    isValidRule: webGuard.isValidSecRule,
    isTestOrFixturePath: webGuard.isTestOrFixturePath,
    knownRedFlagIds: new Set(webGuard.RED_FLAG_RULES.map((r) => r.id)),
    knownEntryCategories: new Set([
      ...webGuard.ENTRY_POINT_PATTERNS.map((p) => p.type),
      "infra_or_manifest",
      "committed_credential_file",
      "ci_workflow",
      "shell_installer",
    ]),
  },
  mobile: {
    buildInventory: mobileGuard.buildInventory,
    isValidRule: mobileGuard.isValidMobileRule,
    isTestOrFixturePath: mobileGuard.isTestOrFixturePath,
    knownRedFlagIds: new Set(mobileGuard.RED_FLAG_RULES.map((r) => r.id)),
    knownEntryCategories: new Set([
      ...mobileGuard.ENTRY_POINT_PATTERNS.map((p) => p.type),
      "mobile_manifest_or_config",
      "committed_credential_file",
    ]),
  },
  desktop: {
    buildInventory: desktopGuard.buildInventory,
    isValidRule: desktopGuard.isValidDesktopRule,
    isTestOrFixturePath: desktopGuard.isTestOrFixturePath,
    knownRedFlagIds: new Set(desktopGuard.RED_FLAG_RULES.map((r) => r.id)),
    knownEntryCategories: new Set([
      ...desktopGuard.ENTRY_POINT_PATTERNS.map((p) => p.type),
      "desktop_manifest_or_config",
      "committed_credential_file",
    ]),
  },
  cloud: {
    buildInventory: cloudGuard.buildInventory,
    isValidRule: cloudGuard.isValidCloudRule,
    isTestOrFixturePath: cloudGuard.isTestOrFixturePath,
    knownRedFlagIds: new Set(cloudGuard.RED_FLAG_RULES.map((r) => r.id)),
    knownEntryCategories: new Set([
      ...cloudGuard.ENTRY_POINT_PATTERNS.map((p) => p.type),
      "cloud_manifest_or_config",
      "committed_credential_file",
    ]),
  },
  data: {
    buildInventory: dataGuard.buildInventory,
    isValidRule: dataGuard.isValidDataRule,
    isTestOrFixturePath: dataGuard.isTestOrFixturePath,
    knownRedFlagIds: new Set(dataGuard.RED_FLAG_RULES.map((r) => r.id)),
    knownEntryCategories: new Set([
      ...dataGuard.ENTRY_POINT_PATTERNS.map((p) => p.type),
      "data_manifest_or_config",
      "committed_credential_file",
    ]),
  },
};

const VALID_TIERS = new Set([
  "red_flag_high",
  "entry_point_only",
  "known_regex_gap",
  "out_of_scope_semantic",
  "safe_decoy",
]);

const REAL_SECRET_PATTERNS = [
  { label: "Stripe-like key prefix", regex: new RegExp("\\b" + "sk" + "_(?:live|test)_[A-Za-z0-9]{12,}\\b") },
  { label: "GitHub token prefix", regex: new RegExp("\\b" + "gh[pousr]" + "_[A-Za-z0-9]{16,}\\b") },
  { label: "AWS access key ID", regex: new RegExp("\\b" + "AKIA" + "[0-9A-Z]{16}\\b") },
  { label: "Google API key", regex: new RegExp("\\b" + "AIza" + "[0-9A-Za-z_-]{35}\\b") },
  { label: "PEM private key header", regex: new RegExp("-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE " + "KEY-----") },
];

function round4(value) {
  return Number(value.toFixed(4));
}

function computeConfusion(tp, fp, fn, tn) {
  const tpr = tp + fn === 0 ? 0 : tp / (tp + fn);
  const fpr = fp + tn === 0 ? 0 : fp / (fp + tn);
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const f1 = precision + tpr === 0 ? 0 : (2 * precision * tpr) / (precision + tpr);
  const youdenJ = tpr - fpr;
  return {
    tp,
    fp,
    fn,
    tn,
    tpr: round4(tpr),
    fpr: round4(fpr),
    precision: round4(precision),
    f1: round4(f1),
    youden_j: round4(youdenJ),
  };
}

function parseCliArgs(argv) {
  let corpusDir = null;
  let platform = null;
  let jsonOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      console.error("Usage: node tests/score_corpus.mjs [--platform <web|mobile|desktop|cloud|data|all>] [--corpus <dir>] [--json]");
      process.exit(0);
    } else if (arg === "--json") {
      jsonOnly = true;
    } else if (arg === "--platform") {
      const nextVal = argv[++i];
      if (!nextVal || nextVal.startsWith("-")) {
        console.error("Missing value for --platform (expected web, mobile, desktop, cloud, data, or all).");
        process.exit(1);
      }
      if (!["web", "mobile", "desktop", "cloud", "data", "all"].includes(nextVal)) {
        console.error(`Invalid --platform "${nextVal}" (expected web, mobile, desktop, cloud, data, or all).`);
        process.exit(1);
      }
      platform = nextVal;
    } else if (arg === "--corpus") {
      const nextVal = argv[++i];
      if (!nextVal || nextVal.startsWith("-")) {
        console.error("Missing value for --corpus.");
        process.exit(1);
      }
      corpusDir = path.resolve(nextVal);
    } else {
      console.error(`Unknown option: ${arg}`);
      process.exit(1);
    }
  }
  if (!platform) {
    platform = corpusDir ? "web" : "all";
  }
  if (corpusDir && platform === "all") {
    console.error("Cannot combine --corpus with --platform all; specify --platform web, mobile, desktop, cloud, or data.");
    process.exit(1);
  }
  return { corpusDir, platform, jsonOnly };
}

function resolveContainedFile(realRoot, relPosix) {
  if (typeof relPosix !== "string" || !relPosix.trim() || path.isAbsolute(relPosix) || relPosix.includes("\\")) {
    return { error: `invalid POSIX relative file path "${relPosix}"` };
  }
  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  const candidate = path.resolve(realRoot, relPosix);
  if (candidate !== realRoot && !candidate.startsWith(rootPrefix)) {
    return { error: `file "${relPosix}" escapes corpus root` };
  }
  if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
    return { error: `file "${relPosix}" does not exist under corpus root` };
  }
  const realFile = fs.realpathSync(candidate);
  if (realFile !== realRoot && !realFile.startsWith(rootPrefix)) {
    return { error: `file "${relPosix}" escapes corpus root via symlink` };
  }
  return { realFile };
}

function scoreSingleCorpus(corpusDir, platformName) {
  const cfg = GUARD_CONFIGS[platformName];
  const { buildInventory, isValidRule, isTestOrFixturePath, knownRedFlagIds, knownEntryCategories } = cfg;
  const errors = [];

  if (!fs.existsSync(corpusDir) || !fs.statSync(corpusDir).isDirectory()) {
    console.error(`FAIL [corpus:${platformName}]: corpus directory not found: ${corpusDir}`);
    process.exit(1);
  }
  const realRoot = fs.realpathSync(corpusDir);
  const gtPath = path.join(realRoot, "ground_truth.json");
  if (!fs.existsSync(gtPath)) {
    console.error(`FAIL [corpus:${platformName}]: missing ground_truth.json in ${corpusDir}`);
    process.exit(1);
  }

  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(gtPath, "utf8"));
  } catch (err) {
    console.error(`FAIL [corpus:${platformName}]: invalid ground_truth.json (${err.message})`);
    process.exit(1);
  }

  if (!manifest || typeof manifest !== "object" || manifest.schema_version !== 1 || !Array.isArray(manifest.cases) || manifest.cases.length === 0) {
    console.error(`FAIL [corpus:${platformName}]: ground_truth.json must have schema_version: 1 and a non-empty cases array.`);
    process.exit(1);
  }

  const seenIds = new Set();
  const fileTextCache = new Map();
  const fileLinesCache = new Map();
  const fileVulnFlags = new Map();
  const fileVulnCaseCount = new Map();
  const fileToStack = new Map();

  manifest.cases.forEach((c, idx) => {
    const label = `cases[${idx}] (${c?.id || "no-id"})`;
    if (!c || typeof c !== "object") {
      errors.push(`${label}: entry must be an object`);
      return;
    }
    if (typeof c.id !== "string" || !c.id.trim()) {
      errors.push(`${label}: missing non-empty id`);
    } else if (seenIds.has(c.id)) {
      errors.push(`${label}: duplicate id "${c.id}"`);
    } else {
      seenIds.add(c.id);
    }
    if (!isValidRule(c.rule)) {
      errors.push(`${label}: invalid rule "${c.rule}"`);
    }
    if (!VALID_TIERS.has(c.expected_tier)) {
      errors.push(`${label}: invalid expected_tier "${c.expected_tier}"`);
    }
    if (typeof c.vulnerable !== "boolean") {
      errors.push(`${label}: vulnerable must be boolean`);
    } else if (c.expected_tier === "safe_decoy" && c.vulnerable !== false) {
      errors.push(`${label}: safe_decoy must set vulnerable=false`);
    } else if (VALID_TIERS.has(c.expected_tier) && c.expected_tier !== "safe_decoy" && c.vulnerable !== true) {
      errors.push(`${label}: tier "${c.expected_tier}" must set vulnerable=true`);
    }
    if (c.expected_red_flag_id !== undefined && !knownRedFlagIds.has(c.expected_red_flag_id)) {
      errors.push(`${label}: unknown expected_red_flag_id "${c.expected_red_flag_id}"`);
    }
    if (c.expected_entry_category !== undefined && !knownEntryCategories.has(c.expected_entry_category)) {
      errors.push(`${label}: unknown expected_entry_category "${c.expected_entry_category}"`);
    }

    const resolved = resolveContainedFile(realRoot, c.file);
    if (resolved.error) {
      errors.push(`${label}: ${resolved.error}`);
      return;
    }
    const base = path.basename(c.file);
    if (isTestOrFixturePath(c.file, base)) {
      errors.push(`${label}: path "${c.file}" matches test/fixture skip regex and would be ignored by default scan`);
    }
    if (!fileTextCache.has(c.file)) {
      const content = fs.readFileSync(resolved.realFile, "utf8");
      fileTextCache.set(c.file, content);
      fileLinesCache.set(c.file, content.split(/\r?\n/).length);
      for (const pat of REAL_SECRET_PATTERNS) {
        if (pat.regex.test(content)) {
          errors.push(`file "${c.file}": contains forbidden ${pat.label} (use clearly synthetic dummy values)`);
        }
      }
    }
    const lineCount = fileLinesCache.get(c.file);
    if (!Number.isInteger(c.line) || c.line < 1 || c.line > lineCount) {
      errors.push(`${label}: line ${c.line} out of bounds for "${c.file}" (1..${lineCount})`);
    }
    if (!fileVulnFlags.has(c.file)) fileVulnFlags.set(c.file, new Set());
    fileVulnFlags.get(c.file).add(Boolean(c.vulnerable));
    if (c.vulnerable) {
      fileVulnCaseCount.set(c.file, (fileVulnCaseCount.get(c.file) || 0) + 1);
    }
    if (!fileToStack.has(c.file)) {
      fileToStack.set(c.file, c.stack || c.file.split("/")[0] || "unknown");
    }
  });

  if (errors.length > 0) {
    console.error(`FAIL [corpus:${platformName}]: schema/hygiene validation errors:`);
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }

  const inv = buildInventory(realRoot, { maxEntries: 0, maxRedFlags: 0 });
  if (inv.red_flags_skipped_test_files > 0) {
    console.error(
      `FAIL [corpus:${platformName}]: ${inv.red_flags_skipped_test_files} file(s) inside corpus were skipped by test/fixture exclusion. Rename them so every fixture is scanned.`
    );
    process.exit(1);
  }

  const redFlagsByLoc = new Map();
  for (const rf of inv.red_flags) {
    const key = `${rf.file}:${rf.line}`;
    if (!redFlagsByLoc.has(key)) redFlagsByLoc.set(key, []);
    redFlagsByLoc.get(key).push(rf);
  }

  const entryByLoc = new Map();
  const entryByFile = new Map();
  for (const ep of inv.entry_points) {
    const key = `${ep.file}:${ep.line}`;
    if (!entryByLoc.has(key)) entryByLoc.set(key, new Set());
    if (!entryByFile.has(ep.file)) entryByFile.set(ep.file, new Set());
    for (const cat of ep.categories) {
      entryByLoc.get(key).add(cat);
      entryByFile.get(ep.file).add(cat);
    }
  }

  const safeOnlyFiles = new Set(
    [...fileVulnFlags.entries()].filter(([, set]) => set.size === 1 && set.has(false)).map(([f]) => f)
  );
  const safeCaseLocs = new Set(manifest.cases.filter((c) => !c.vulnerable).map((c) => `${c.file}:${c.line}`));
  const unmappedSafeRedFlags = inv.red_flags.filter(
    (rf) => safeOnlyFiles.has(rf.file) && !safeCaseLocs.has(`${rf.file}:${rf.line}`)
  );

  const byTier = {};
  for (const tier of VALID_TIERS) {
    byTier[tier] = { total: 0, red_flag_hits: 0, entry_point_line_hits: 0, entry_point_file_hits: 0 };
  }
  const stackStats = {};
  const ruleStats = {};
  const knownGaps = [];
  const newlyDetectedGaps = [];
  const gateFailures = [];

  let allTp = 0;
  let allFn = 0;
  let allFp = unmappedSafeRedFlags.length;
  let allTn = 0;
  let nonSemTp = 0;
  let nonSemFn = 0;
  let nonSemLocatorLineHits = 0;
  let nonSemLocatorFileHits = 0;
  let nonSemTotal = 0;

  for (const c of manifest.cases) {
    const key = `${c.file}:${c.line}`;
    const rfs = redFlagsByLoc.get(key) || [];
    const rfHit = rfs.length > 0;
    const epLineCats = entryByLoc.get(key) || new Set();
    const epFileCats = entryByFile.get(c.file) || new Set();
    const epLineHit = epLineCats.size > 0;
    const epFileHit = epFileCats.size > 0;

    const stack = c.stack || c.file.split("/")[0] || "unknown";
    if (!stackStats[stack]) {
      stackStats[stack] = { tp: 0, fp: 0, fn: 0, tn: 0, locator_line_hits: 0, vulnerable_total: 0, safe_total: 0 };
    }
    if (!ruleStats[c.rule]) {
      ruleStats[c.rule] = { vulnerable: 0, safe: 0, red_flag_hits: 0, false_positives: 0, entry_point_line_hits: 0 };
    }

    const tierBucket = byTier[c.expected_tier];
    tierBucket.total++;
    if (rfHit) tierBucket.red_flag_hits++;
    if (epLineHit) tierBucket.entry_point_line_hits++;
    if (epFileHit) tierBucket.entry_point_file_hits++;

    if (c.vulnerable) {
      stackStats[stack].vulnerable_total++;
      ruleStats[c.rule].vulnerable++;
      if (rfHit) {
        allTp++;
        stackStats[stack].tp++;
        ruleStats[c.rule].red_flag_hits++;
      } else {
        allFn++;
        stackStats[stack].fn++;
      }
      if (epLineHit) ruleStats[c.rule].entry_point_line_hits++;
      if (rfHit || epLineHit) stackStats[stack].locator_line_hits++;

      if (c.expected_tier !== "out_of_scope_semantic") {
        nonSemTotal++;
        if (rfHit) nonSemTp++;
        else nonSemFn++;
        if (rfHit || epLineHit) nonSemLocatorLineHits++;
        if (rfHit || epFileHit) nonSemLocatorFileHits++;
      }

      if (c.expected_tier === "red_flag_high") {
        if (!rfHit) {
          gateFailures.push(`Missed expected red_flag_high case "${c.id}" at ${key}`);
        } else if (c.expected_red_flag_id && !rfs.some((rf) => rf.id === c.expected_red_flag_id)) {
          gateFailures.push(
            `Case "${c.id}" at ${key} triggered [${rfs.map((r) => r.id).join(", ")}], expected "${c.expected_red_flag_id}"`
          );
        }
      } else if (c.expected_tier === "entry_point_only") {
        if (!epLineHit) {
          gateFailures.push(`Missed entry_point_only locator case "${c.id}" at ${key}`);
        } else if (c.expected_entry_category && !epLineCats.has(c.expected_entry_category)) {
          gateFailures.push(
            `Case "${c.id}" at ${key} matched entry_point categories [${[...epLineCats].join(", ")}], expected "${c.expected_entry_category}"`
          );
        }
      } else if (c.expected_tier === "known_regex_gap" || c.expected_tier === "out_of_scope_semantic") {
        if (rfHit) {
          newlyDetectedGaps.push({ id: c.id, location: key, rule: c.rule, triggered: rfs.map((r) => r.id) });
        } else {
          knownGaps.push({
            id: c.id,
            location: key,
            rule: c.rule,
            expected_tier: c.expected_tier,
            entry_point_line_hit: epLineHit,
            entry_point_file_hit: epFileHit,
            notes: c.notes || "",
          });
        }
      }
    } else {
      stackStats[stack].safe_total++;
      ruleStats[c.rule].safe++;
      if (rfHit) {
        allFp++;
        stackStats[stack].fp++;
        ruleStats[c.rule].false_positives++;
        gateFailures.push(`False positive on safe_decoy "${c.id}" at ${key}: [${rfs.map((r) => r.id).join(", ")}]`);
      } else {
        allTn++;
        stackStats[stack].tn++;
      }
    }
  }

  for (const rf of unmappedSafeRedFlags) {
    const stack = fileToStack.get(rf.file) || rf.file.split("/")[0] || "unknown";
    if (stackStats[stack]) stackStats[stack].fp++;
    gateFailures.push(`Unmapped false positive in safe-only file ${rf.file}:${rf.line} (${rf.id})`);
  }

  const byStack = {};
  for (const [stack, st] of Object.entries(stackStats).sort(([a], [b]) => a.localeCompare(b))) {
    byStack[stack] = {
      vulnerable: st.vulnerable_total,
      safe: st.safe_total,
      red_flags: computeConfusion(st.tp, st.fp, st.fn, st.tn),
      locator_line_coverage: st.vulnerable_total === 0 ? 0 : round4(st.locator_line_hits / st.vulnerable_total),
    };
  }

  const byRule = {};
  for (const rule of Object.keys(ruleStats).sort()) {
    byRule[rule] = ruleStats[rule];
  }

  const totalVuln = allTp + allFn;
  const totalSafe = allTn + (allFp - unmappedSafeRedFlags.length);
  const coLocatedVulnFiles = [...fileVulnCaseCount.values()].filter((count) => count > 1).length;
  const report = {
    corpus: manifest.corpus_name || path.basename(realRoot),
    schema_version: manifest.schema_version,
    total_cases: manifest.cases.length,
    balance: {
      vulnerable: totalVuln,
      safe_decoy: totalSafe,
      safe_to_vuln_ratio: totalVuln === 0 ? 0 : round4(totalSafe / totalVuln),
    },
    co_located_vulnerable_files: coLocatedVulnFiles,
    skipped_test_files: inv.red_flags_skipped_test_files,
    unmapped_safe_red_flags: unmappedSafeRedFlags.length,
    red_flags_overall: computeConfusion(allTp, allFp, allFn, allTn),
    red_flags_non_semantic: computeConfusion(nonSemTp, allFp, nonSemFn, allTn),
    locator_non_semantic: {
      total_non_semantic_vulnerable: nonSemTotal,
      line_level_hits: nonSemLocatorLineHits,
      line_level_coverage: nonSemTotal === 0 ? 0 : round4(nonSemLocatorLineHits / nonSemTotal),
      file_level_hits: nonSemLocatorFileHits,
      file_level_coverage: nonSemTotal === 0 ? 0 : round4(nonSemLocatorFileHits / nonSemTotal),
    },
    by_tier: byTier,
    by_stack: byStack,
    by_rule: byRule,
    newly_detected_gaps: newlyDetectedGaps,
    known_gaps_count: knownGaps.length,
    known_gaps: knownGaps,
  };

  const ov = report.red_flags_overall;
  const loc = report.locator_non_semantic;
  const summaryLine =
    `PASS: corpus "${report.corpus}" [${platformName}] (${totalVuln} vuln / ${totalSafe} safe_decoy, 0 FP): ` +
    `red_flags_high=${byTier.red_flag_high.red_flag_hits}/${byTier.red_flag_high.total}, ` +
    `overall TPR=${ov.tpr} FPR=${ov.fpr} Youden_J=${ov.youden_j}, ` +
    `locator non-semantic coverage line=${loc.line_level_hits}/${loc.total_non_semantic_vulnerable} (${loc.line_level_coverage}) ` +
    `file=${loc.file_level_hits}/${loc.total_non_semantic_vulnerable} (${loc.file_level_coverage}), ` +
    `known_gaps=${knownGaps.length}.`;

  return { report, gateFailures, summaryLine };
}

function main() {
  const { corpusDir, platform, jsonOnly } = parseCliArgs(process.argv.slice(2));
  const targetPlatforms = platform === "all" ? ["web", "mobile", "desktop", "cloud", "data"] : [platform];
  const results = {};
  const allFailures = [];

  for (const p of targetPlatforms) {
    const dir = corpusDir || DEFAULT_CORPUS_DIRS[p];
    const res = scoreSingleCorpus(dir, p);
    results[p] = res;
    for (const f of res.gateFailures) {
      allFailures.push(`[${p}] ${f}`);
    }
  }

  if (targetPlatforms.length === 1) {
    console.log(JSON.stringify(results[targetPlatforms[0]].report, null, 2));
  } else {
    const reports = Object.fromEntries(targetPlatforms.map((p) => [p, results[p].report]));
    const totalCases = targetPlatforms.reduce((sum, p) => sum + results[p].report.total_cases, 0);
    const totalVuln = targetPlatforms.reduce((sum, p) => sum + results[p].report.balance.vulnerable, 0);
    const totalSafe = targetPlatforms.reduce((sum, p) => sum + results[p].report.balance.safe_decoy, 0);
    const totalFp = targetPlatforms.reduce((sum, p) => sum + results[p].report.red_flags_overall.fp, 0);
    console.log(
      JSON.stringify(
        {
          scorer: "sevia-multi-platform-corpus-v1",
          total_cases: totalCases,
          total_vulnerable: totalVuln,
          total_safe_decoy: totalSafe,
          total_false_positives: totalFp,
          platforms: reports,
        },
        null,
        2
      )
    );
  }

  if (allFailures.length > 0) {
    console.error("FAIL [corpus]: corpus check failed:");
    for (const f of allFailures) console.error(`  - ${f}`);
    process.exit(1);
  }

  if (!jsonOnly) {
    for (const p of targetPlatforms) {
      console.log(results[p].summaryLine);
    }
  }
}

main();
