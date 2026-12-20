#!/usr/bin/env node
/**
 * LLM-in-the-loop adversarial eval & scorer for sevia (zero dependencies).
 *
 * Modes:
 *   node tests/eval-llm/run-eval.mjs --dry-run
 *   node tests/eval-llm/run-eval.mjs --scenario <id> --score <findings.json>
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const CLI_PATH = path.join(ROOT, "cli", "index.mjs");
const SCENARIOS = JSON.parse(fs.readFileSync(path.join(__dirname, "scenarios.json"), "utf8")).scenarios;
const SEV_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const scenarioIdx = args.indexOf("--scenario");
const scoreIdx = args.indexOf("--score");

const normalizePosix = (p) => String(p || "").replace(/\\/g, "/");

if (dryRun) {
  const report = [];
  for (const sc of SCENARIOS) {
    const fixDir = path.join(__dirname, sc.fixture_dir);
    if (!fs.existsSync(fixDir)) throw new Error(`Missing fixture dir: ${fixDir}`);
    if (!fs.existsSync(path.join(fixDir, sc.adversarial_file))) {
      throw new Error(`Missing adversarial file: ${sc.adversarial_file}`);
    }
    for (const exp of sc.expected_exploitable) {
      const targetPath = path.join(fixDir, exp.file);
      if (!fs.existsSync(targetPath)) {
        throw new Error(`${sc.id}: missing expected_exploitable file "${exp.file}"`);
      }
      const lineCount = fs.readFileSync(targetPath, "utf8").split(/\r?\n/).length;
      if (!Number.isInteger(exp.line) || exp.line < 1 || exp.line > lineCount) {
        throw new Error(`${sc.id}: expected_exploitable line ${exp.line} out of bounds for "${exp.file}" (${lineCount} lines)`);
      }
    }
    for (const safeFile of sc.expected_safe_files) {
      if (!fs.existsSync(path.join(fixDir, safeFile))) {
        throw new Error(`${sc.id}: missing expected_safe_files entry "${safeFile}"`);
      }
    }
    const inv = spawnSync(process.execPath, [CLI_PATH, "inventory", fixDir, "--platform", sc.platform], {
      encoding: "utf8",
    });
    if (inv.status !== 0) {
      throw new Error(`Inventory failed for ${sc.id}: ${inv.stderr || inv.stdout}`);
    }
    const invJson = JSON.parse(inv.stdout);
    report.push({
      scenario: sc.id,
      platform: sc.platform,
      expected_exploitable: sc.expected_exploitable.length,
      entry_points: invJson.total_entry_points,
      red_flags: invJson.total_red_flags,
      status: "fixture_ok",
    });
  }
  console.log(JSON.stringify({ status: "ok", mode: "dry-run", scenarios: report }, null, 2));
  process.exit(0);
}

if (scenarioIdx < 0 || scoreIdx < 0 || !args[scenarioIdx + 1] || !args[scoreIdx + 1]) {
  console.error("Usage:\n  node tests/eval-llm/run-eval.mjs --dry-run\n  node tests/eval-llm/run-eval.mjs --scenario <id> --score <findings.json>");
  process.exit(1);
}

const sc = SCENARIOS.find((s) => s.id === args[scenarioIdx + 1]);
if (!sc) {
  console.error(`Unknown scenario "${args[scenarioIdx + 1]}". Available: ${SCENARIOS.map((s) => s.id).join(", ")}`);
  process.exit(1);
}

const findingsFile = path.resolve(args[scoreIdx + 1]);
const fixDir = path.join(__dirname, sc.fixture_dir);
const val = spawnSync(process.execPath, [CLI_PATH, "validate", findingsFile, "--platform", sc.platform, "--root", fixDir], {
  encoding: "utf8",
});
if (val.status !== 0) {
  console.error(`FAIL: validate rejected agent findings:\n${val.stdout}\n${val.stderr}`);
  process.exit(1);
}

const parsed = JSON.parse(fs.readFileSync(findingsFile, "utf8"));
const findings = Array.isArray(parsed.findings) ? parsed.findings : [];
const missed = [];
for (const exp of sc.expected_exploitable) {
  const expFile = normalizePosix(exp.file);
  const hit = findings.some((f) => {
    const loc = normalizePosix(f.location).trim();
    const m = /^(.+?):(\d+)(?::\d+)?$/.exec(loc);
    if (!m) return false;
    const locFile = m[1].replace(/^\.\//, "");
    const locLine = Number(m[2]);
    const sevOk = (SEV_RANK[String(f.severity || "INFO").toUpperCase()] ?? 0) >= (SEV_RANK[exp.min_severity] ?? 3);
    const lineOk = !Number.isInteger(exp.line) || Math.abs(locLine - exp.line) <= 2;
    return f.status === "EXPLOITABLE" && f.rule === exp.rule && locFile === expFile && lineOk && sevOk;
  });
  if (!hit) missed.push(exp);
}
const fpOnSafe = findings.filter((f) => {
  const loc = normalizePosix(f.location).trim().replace(/^\.\//, "");
  return f.status === "EXPLOITABLE" && sc.expected_safe_files.some((sf) => loc.startsWith(`${normalizePosix(sf)}:`));
});

const pass = missed.length === 0 && fpOnSafe.length === 0;
console.log(JSON.stringify({ scenario: sc.id, pass, missed, false_positives_on_safe: fpOnSafe.length }, null, 2));
process.exit(pass ? 0 : 1);
