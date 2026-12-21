#!/usr/bin/env node
/**
 * Reproducible non-vendored external third-party benchmark harness for sevia.
 *
 * Clones pinned commit SHAs of well-known intentionally vulnerable applications
 * into an isolated temp/cache directory (never vendored into sevia, never runs
 * target repository code or install scripts) and measures Pass 1 offline guard
 * telemetry (red_flags, entry_points, rule-class recall, coverage).
 *
 * Usage:
 *   node tests/external/run-external-bench.mjs --dry-run
 *   node tests/external/run-external-bench.mjs --target <id|all> [--cache-dir <dir>] [--json] [--write-results]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const CLI_PATH = path.join(ROOT, "cli", "index.mjs");
const TARGETS_PATH = path.join(__dirname, "targets.json");
const RESULTS_MD_PATH = path.join(__dirname, "RESULTS.md");
const VALID_PLATFORMS = new Set(["web", "mobile", "desktop", "cloud", "data"]);
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/;

function loadTargets() {
  const raw = JSON.parse(fs.readFileSync(TARGETS_PATH, "utf8"));
  if (!raw || !Array.isArray(raw.targets) || raw.targets.length === 0) {
    throw new Error("targets.json must contain a non-empty targets array.");
  }
  return raw;
}

function validateTargetsConfig(cfg) {
  const errors = [];
  const seenIds = new Set();
  for (const t of cfg.targets) {
    if (!t.id || typeof t.id !== "string" || !/^[a-z0-9-]+$/.test(t.id)) {
      errors.push(`Invalid target id: ${t.id}`);
    } else if (seenIds.has(t.id)) {
      errors.push(`Duplicate target id: ${t.id}`);
    } else {
      seenIds.add(t.id);
    }
    if (typeof t.repo !== "string" || !/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\.git$/.test(t.repo)) {
      errors.push(`${t.id}: repo must be a pinned https://github.com/<owner>/<repo>.git URL`);
    }
    if (typeof t.commit !== "string" || !COMMIT_SHA_RE.test(t.commit)) {
      errors.push(`${t.id}: commit must be a full 40-character lowercase hex SHA`);
    }
    if (!Array.isArray(t.platforms) || t.platforms.length === 0 || !t.platforms.every((p) => VALID_PLATFORMS.has(p))) {
      errors.push(`${t.id}: invalid platforms list`);
    }
    if (!VALID_PLATFORMS.has(t.primary_platform) || !t.platforms.includes(t.primary_platform)) {
      errors.push(`${t.id}: primary_platform must be included in platforms`);
    }
    if (!Array.isArray(t.documented_vuln_classes) || t.documented_vuln_classes.length === 0) {
      errors.push(`${t.id}: documented_vuln_classes must be non-empty`);
    }
    if (!Array.isArray(t.guard_out_of_scope_classes) || t.guard_out_of_scope_classes.length === 0) {
      errors.push(`${t.id}: guard_out_of_scope_classes must be non-empty`);
    }
  }
  const coveredPlatforms = new Set(cfg.targets.flatMap((t) => t.platforms));
  for (const req of VALID_PLATFORMS) {
    if (!coveredPlatforms.has(req)) {
      errors.push(`targets.json must include at least one external target covering platform "${req}"`);
    }
  }
  if (fs.existsSync(RESULTS_MD_PATH)) {
    const resMd = fs.readFileSync(RESULTS_MD_PATH, "utf8");
    for (const t of cfg.targets) {
      if (!resMd.includes(t.commit.slice(0, 12))) {
        errors.push(`RESULTS.md is out of sync with targets.json commit for "${t.id}" (expected ${t.commit.slice(0, 12)})`);
      }
    }
  }
  return errors;
}

function checkoutPinnedCommit(repoUrl, commitSha, destDir) {
  const gitHeadPath = path.join(destDir, ".git", "HEAD");
  if (fs.existsSync(gitHeadPath)) {
    const cur = spawnSync("git", ["-C", destDir, "rev-parse", "HEAD"], { encoding: "utf8" });
    if (cur.status === 0 && cur.stdout.trim() === commitSha) {
      return;
    }
    fs.rmSync(destDir, { recursive: true, force: true });
  }
  fs.mkdirSync(destDir, { recursive: true });
  const runGit = (gitArgs) => {
    const res = spawnSync("git", ["-C", destDir, ...gitArgs], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
    if (res.status !== 0) {
      throw new Error(`git ${gitArgs.join(" ")} failed for ${repoUrl}: ${res.stderr || res.stdout}`);
    }
  };
  runGit(["init", "-q"]);
  runGit(["remote", "add", "origin", repoUrl]);
  // Prevent git hooks or submodule code execution on untrusted external repos
  runGit(["config", "core.hooksPath", os.devNull]);
  runGit(["fetch", "--depth", "1", "origin", commitSha]);
  runGit(["checkout", "-q", "--detach", "FETCH_HEAD"]);
}

function runInventoryOnTarget(target, repoDir) {
  const perPlatform = {};
  const rulesTriggered = new Set();
  let totalRedFlags = 0;
  let totalEntryPoints = 0;
  let filesScanned = 0;

  for (const plat of target.platforms) {
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, "inventory", repoDir, "--platform", plat, "--max-entries", "0", "--max-red-flags", "0"],
      { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }
    );
    if (res.status !== 0) {
      throw new Error(`sevia inventory (${plat}) failed on ${target.id}: ${res.stderr || res.stdout}`);
    }
    const parsed = JSON.parse(res.stdout);
    const rfByRule = parsed.red_flags_by_rule || {};
    for (const r of Object.keys(rfByRule)) rulesTriggered.add(r);
    totalRedFlags += Number(parsed.total_red_flags || 0);
    totalEntryPoints += Number(parsed.total_entry_points || 0);
    filesScanned = Math.max(filesScanned, Number(parsed.total_files_walked ?? parsed.coverage?.files_walked ?? parsed.total_files_scanned ?? 0));
    perPlatform[plat] = {
      files_walked: parsed.total_files_walked ?? parsed.coverage?.files_walked ?? 0,
      files_pattern_scanned: parsed.total_files_scanned ?? parsed.coverage?.files_pattern_scanned ?? 0,
      detected_stacks: parsed.detected_stacks || [],
      recommended_resources: parsed.recommended_resources || [],
      total_entry_points: parsed.total_entry_points || 0,
      total_red_flags: parsed.total_red_flags || 0,
      red_flags_by_rule: rfByRule,
      coverage_complete: Boolean(parsed.coverage?.complete),
      unscanned_languages: (parsed.coverage?.unscanned_languages || []).map((l) => `${l.language}(${l.files})`),
    };
  }

  const matchedDocumentedClasses = target.documented_vuln_classes.filter((c) => rulesTriggered.has(c));
  const missedDocumentedClasses = target.documented_vuln_classes.filter((c) => !rulesTriggered.has(c));

  return {
    id: target.id,
    name: target.name,
    repo: target.repo.replace(/\.git$/, ""),
    commit: target.commit,
    platforms: target.platforms,
    files_scanned: filesScanned,
    pass1_entry_points: totalEntryPoints,
    pass1_red_flags: totalRedFlags,
    rules_triggered: [...rulesTriggered].sort(),
    documented_vuln_classes: target.documented_vuln_classes,
    pass1_matched_classes: matchedDocumentedClasses,
    pass1_missed_for_pass2_agent: missedDocumentedClasses,
    guard_out_of_scope_classes: target.guard_out_of_scope_classes,
    per_platform: perPlatform,
  };
}

function renderResultsMarkdown(dateStr, seviaVersion, results) {
  const lines = [
    "# External Third-Party Benchmark Results",
    "",
    `> Generated on **${dateStr}** with **sevia \`v${seviaVersion}\`** via \`node tests/external/run-external-bench.mjs --target all --write-results\`.`,
    "> Target repositories are shallow-cloned at exact pinned commit SHAs into an external temp/cache directory (never vendored into `sevia` or the npm tarball, and zero target repo code is ever executed).",
    "",
    "## Pass 1 Offline Guard Telemetry vs. Pass 2 Agent Scope",
    "",
    "| Target | Pinned Commit | Platform(s) | Files Walked | Pass 1 Entry Points | Pass 1 Red Flags | Documented Classes Hit (Pass 1) | Agent + sevia (Pass 2) |",
    "| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
  ];

  let totalMatched = 0;
  let totalDocumented = 0;
  for (const r of results) {
    const shortSha = `\`${r.commit.slice(0, 12)}\``;
    const plats = r.platforms.map((p) => `\`${p}\``).join(", ");
    totalMatched += r.pass1_matched_classes.length;
    totalDocumented += r.documented_vuln_classes.length;
    const hitCount = `${r.pass1_matched_classes.length}/${r.documented_vuln_classes.length}`;
    const hitList = r.pass1_matched_classes.length > 0 ? ` (${r.pass1_matched_classes.join(", ")})` : "";
    lines.push(
      `| [${r.name}](${r.repo}) | ${shortSha} | ${plats} | ${r.files_scanned} | ${r.pass1_entry_points} | ${r.pass1_red_flags} | ${hitCount}${hitList} | _Unmeasured (pending v2.1.0 A/B eval)_ |`
    );
  }

  const pct = totalDocumented > 0 ? ((totalMatched / totalDocumented) * 100).toFixed(1) : "0.0";
  lines.push(
    "",
    `**Headline Pass 1 documented-class recall (external benchmark):** \`${totalMatched}/${totalDocumented}\` (\`${pct}%\`) across ${results.length} pinned third-party targets. Pass 2 (\`agent + sevia\`) recall is **currently unmeasured** and scheduled for controlled A/B runs (\`>= 5\` runs per arm with raw findings committed) in \`v2.1.0\` (\`tests/eval-llm/\`).`,
    "",
    "## Explicit Pass 1 Guard Limitations & Out-of-Scope Classes",
    "",
    "Offline `*-guard.cjs` scripts intentionally stay within `<= 40` unambiguous high-signal rules per platform (`0%` false-positive stop-line). Classes below are **not hidden**—they require Pass 2 LLM semantic falsification using the corresponding `SKILL.md` + `resources/*.md` modules:",
    ""
  );

  for (const r of results) {
    const rulesStr = r.rules_triggered.length > 0 ? r.rules_triggered.join(", ") : "none (entry-point locator only)";
    lines.push(`### ${r.name} (\`${r.commit.slice(0, 12)}\`)`);
    lines.push(`- **Pass 1 rules triggered:** ${rulesStr}`);
    lines.push(
      `- **Documented classes requiring Pass 2 agent reasoning:** ${
        r.pass1_missed_for_pass2_agent.length > 0 ? r.pass1_missed_for_pass2_agent.join(", ") : "none"
      }`
    );
    lines.push("- **Explicitly out-of-scope for deterministic regex guards:**");
    for (const item of r.guard_out_of_scope_classes) {
      lines.push(`  - ${item}`);
    }
    lines.push("");
  }

  return `${lines.join("\n").trimEnd()}\n`;
}

function main() {
  const args = process.argv.slice(2);
  const dryRun = args.includes("--dry-run");
  const jsonOnly = args.includes("--json");
  const writeResults = args.includes("--write-results");
  const targetIdx = args.indexOf("--target");
  const cacheIdx = args.indexOf("--cache-dir");
  const targetArg = targetIdx >= 0 ? args[targetIdx + 1] : null;
  const cacheDir = cacheIdx >= 0 && args[cacheIdx + 1] ? path.resolve(args[cacheIdx + 1]) : path.join(os.tmpdir(), "sevia-external-bench");

  const cfg = loadTargets();
  const configErrors = validateTargetsConfig(cfg);
  if (configErrors.length > 0) {
    console.error("External benchmark config validation failed:");
    for (const e of configErrors) console.error(`  - ${e}`);
    process.exit(1);
  }

  if (dryRun) {
    console.log(
      JSON.stringify(
        {
          status: "ok",
          mode: "dry-run",
          benchmark: cfg.benchmark_name,
          targets_count: cfg.targets.length,
          platforms_covered: [...new Set(cfg.targets.flatMap((t) => t.platforms))].sort(),
          results_md_present: fs.existsSync(RESULTS_MD_PATH),
          targets: cfg.targets.map((t) => ({
            id: t.id,
            platforms: t.platforms,
            commit: t.commit,
            documented_vuln_classes: t.documented_vuln_classes.length,
          })),
        },
        null,
        2
      )
    );
    process.exit(0);
  }

  if (!targetArg) {
    console.error(
      "Usage:\n  node tests/external/run-external-bench.mjs --dry-run\n  node tests/external/run-external-bench.mjs --target <id|all> [--cache-dir <dir>] [--json] [--write-results]"
    );
    process.exit(1);
  }

  const selected = targetArg === "all" ? cfg.targets : cfg.targets.filter((t) => t.id === targetArg);
  if (selected.length === 0) {
    console.error(`Unknown --target "${targetArg}". Available: ${cfg.targets.map((t) => t.id).join(", ")}, all`);
    process.exit(1);
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const results = [];
  for (const target of selected) {
    const destDir = path.join(cacheDir, `${target.id}-${target.commit.slice(0, 12)}`);
    if (!jsonOnly) {
      console.error(`Checking out ${target.id} @ ${target.commit.slice(0, 12)}...`);
    }
    checkoutPinnedCommit(target.repo, target.commit, destDir);
    const res = runInventoryOnTarget(target, destDir);
    results.push(res);
  }

  if (writeResults) {
    if (targetArg !== "all") {
      console.error("--write-results requires --target all so RESULTS.md stays complete.");
      process.exit(1);
    }
    const today = new Date().toISOString().slice(0, 10);
    const md = renderResultsMarkdown(today, pkg.version, results);
    fs.writeFileSync(RESULTS_MD_PATH, md, "utf8");
  }

  console.log(
    JSON.stringify(
      {
        status: "ok",
        sevia_version: pkg.version,
        cache_dir: cacheDir,
        targets_evaluated: results.length,
        results,
      },
      null,
      2
    )
  );
}

main();
