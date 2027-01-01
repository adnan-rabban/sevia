#!/usr/bin/env node
/**
 * report-token-budget.mjs (dev-only — NOT published to npm tarball)
 *
 * Measures approximate token cost (4 LF-normalized characters = 1 token) across all 5
 * standalone skills, generates the README token-budget Markdown table (--markdown), and
 * enforces per-file size caps in CI (--check).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SKILLS_DIR = path.join(ROOT, "skills");

const SKILL_CONFIGS = [
  {
    name: "sevia-web-security",
    label: "`sevia-web-security`",
    skillMaxBytes: 20 * 1024,
    duringExtraResources: ["resources/references/security-tdd.md"],
    optionalReferenceResources: ["resources/references/standards-mapping.md"],
    typicalAfterCoreModules: [
      "resources/01-identity-access-session.md",
      "resources/02-input-api-upload-ws.md",
    ],
  },
  {
    name: "sevia-mobile-security",
    label: "`sevia-mobile-security`",
    skillMaxBytes: 12 * 1024,
    duringExtraResources: [],
    optionalReferenceResources: [],
    typicalAfterCoreModules: [
      "resources/01-android-platform.md",
      "resources/stacks/react-native-expo.md",
    ],
  },
  {
    name: "sevia-desktop-security",
    label: "`sevia-desktop-security`",
    skillMaxBytes: 12 * 1024,
    duringExtraResources: [],
    optionalReferenceResources: [],
    typicalAfterCoreModules: [
      "resources/01-windows-platform.md",
      "resources/stacks/electron.md",
    ],
  },
  {
    name: "sevia-cloud-security",
    label: "`sevia-cloud-security`",
    skillMaxBytes: 12 * 1024,
    duringExtraResources: [],
    optionalReferenceResources: [],
    typicalAfterCoreModules: [
      "resources/01-iam-identity-secrets.md",
      "resources/03-kubernetes-containers.md",
    ],
  },
  {
    name: "sevia-data-security",
    label: "`sevia-data-security`",
    skillMaxBytes: 12 * 1024,
    duringExtraResources: [],
    optionalReferenceResources: [],
    typicalAfterCoreModules: [
      "resources/01-postgresql-mysql-hardening.md",
      "resources/stacks/migrations-orm-pools.md",
    ],
  },
];

// Byte caps (LF-normalized & on-disk) enforcing anti-bloat budgets per resource category.
const RESOURCE_CAPS = {
  focused_practice: { maxBytes: 4 * 1024, label: "focused practice (<= 4 KB)" },
  compliance_reference: { maxBytes: 14 * 1024, label: "compliance reference (<= 14 KB)" },
  core_surface: { maxBytes: 34 * 1024, label: "core surface playbook (<= 34 KB)" },
  stack_or_domain: { maxBytes: 26 * 1024, label: "stack/domain pack (<= 26 KB)" },
};

const COMPACT_INVENTORY_EST_TOKENS = 2500;

function toPosix(p) {
  return p.split(path.sep).join("/");
}

function measureFile(absPath) {
  const rawBuf = fs.readFileSync(absPath);
  const rawText = rawBuf.toString("utf8");
  const lfText = rawText.replace(/\r\n/g, "\n");
  return {
    diskBytes: rawBuf.length,
    lfBytes: Buffer.byteLength(lfText, "utf8"),
    chars: lfText.length,
    tokens: Math.ceil(lfText.length / 4),
  };
}

function classifyResource(relFromSkill) {
  if (relFromSkill === "resources/references/security-tdd.md") return "focused_practice";
  if (relFromSkill === "resources/references/standards-mapping.md") return "compliance_reference";
  if (relFromSkill.startsWith("resources/stacks/") || relFromSkill.startsWith("resources/domains/")) {
    return "stack_or_domain";
  }
  return "core_surface";
}

function walkMd(dir, baseDir, out = []) {
  if (!fs.existsSync(dir)) return out;
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkMd(full, baseDir, out);
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push({ full, rel: toPosix(path.relative(baseDir, full)) });
    }
  }
  return out;
}

function median(nums) {
  if (nums.length === 0) return 0;
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}

function roundTo100(n) {
  return Math.round(n / 100) * 100;
}

export function collectTokenBudgetReport(rootDir = ROOT) {
  const skillsRoot = path.join(rootDir, "skills");
  const violations = [];
  const skills = [];
  let totalResources = 0;

  for (const cfg of SKILL_CONFIGS) {
    const skillDir = path.join(skillsRoot, cfg.name);
    const skillMdPath = path.join(skillDir, "SKILL.md");
    const skillM = measureFile(skillMdPath);
    if (skillM.diskBytes > cfg.skillMaxBytes) {
      violations.push({
        file: `skills/${cfg.name}/SKILL.md`,
        category: "skill_md",
        actual_bytes: skillM.diskBytes,
        max_bytes: cfg.skillMaxBytes,
        est_tokens: skillM.tokens,
      });
    }

    const resFiles = walkMd(path.join(skillDir, "resources"), skillDir);
    totalResources += resFiles.length;
    const resources = [];
    const byRel = new Map();

    for (const rf of resFiles) {
      const category = classifyResource(rf.rel);
      const cap = RESOURCE_CAPS[category];
      const m = measureFile(rf.full);
      const item = {
        file: rf.rel,
        category,
        disk_bytes: m.diskBytes,
        lf_bytes: m.lfBytes,
        est_tokens: m.tokens,
        max_bytes: cap.maxBytes,
      };
      resources.push(item);
      byRel.set(rf.rel, item);
      if (m.diskBytes > cap.maxBytes || m.lfBytes > cap.maxBytes) {
        violations.push({
          file: `skills/${cfg.name}/${rf.rel}`,
          category,
          actual_bytes: Math.max(m.diskBytes, m.lfBytes),
          max_bytes: cap.maxBytes,
          est_tokens: m.tokens,
        });
      }
    }

    const extraDuringTokens = cfg.duringExtraResources.reduce(
      (sum, r) => sum + (byRel.get(r)?.est_tokens || 0),
      0
    );
    const excludedFromDuringRange = new Set([
      ...cfg.duringExtraResources,
      ...cfg.optionalReferenceResources,
    ]);
    const mainPlaybooks = resources.filter((r) => !excludedFromDuringRange.has(r.file));
    const corePlaybooks = resources.filter((r) => r.category === "core_surface");
    const stackPlaybooks = resources.filter((r) => r.file.startsWith("resources/stacks/"));

    const duringTotals = mainPlaybooks.map((r) => skillM.tokens + extraDuringTokens + r.est_tokens);
    const duringMin = Math.min(...duringTotals);
    const duringMedian = median(duringTotals);
    const duringMax = Math.max(...duringTotals);

    const afterTypicalTokens =
      skillM.tokens +
      COMPACT_INVENTORY_EST_TOKENS +
      cfg.typicalAfterCoreModules.reduce((sum, r) => sum + (byRel.get(r)?.est_tokens || 0), 0);

    const medianStackTokens = median(stackPlaybooks.map((r) => r.est_tokens));
    const afterUpperCoreTokens =
      skillM.tokens +
      COMPACT_INVENTORY_EST_TOKENS +
      corePlaybooks.reduce((sum, r) => sum + r.est_tokens, 0) +
      medianStackTokens;

    skills.push({
      skill: cfg.name,
      label: cfg.label,
      skill_md: {
        disk_bytes: skillM.diskBytes,
        lf_bytes: skillM.lfBytes,
        max_bytes: cfg.skillMaxBytes,
        est_tokens: skillM.tokens,
      },
      resource_count: resources.length,
      total_resource_tokens: resources.reduce((sum, r) => sum + r.est_tokens, 0),
      estimates: {
        during_single_module_min: duringMin,
        during_single_module_median: duringMedian,
        during_single_module_max: duringMax,
        after_selective_2_modules_with_compact_inventory: afterTypicalTokens,
        after_upper_all_core_plus_1_stack_with_compact_inventory: afterUpperCoreTokens,
      },
      resources,
    });
  }

  return {
    status: violations.length === 0 ? "ok" : "error",
    estimator: "Math.ceil(lf_chars / 4)",
    compact_inventory_baseline_tokens: COMPACT_INVENTORY_EST_TOKENS,
    caps_bytes: {
      web_skill_md: 20 * 1024,
      platform_skill_md: 12 * 1024,
      ...Object.fromEntries(Object.entries(RESOURCE_CAPS).map(([k, v]) => [k, v.maxBytes])),
    },
    total_skills: skills.length,
    total_resources: totalResources,
    violations,
    skills,
  };
}

export function renderMarkdownTable(report) {
  const fmt = (n) => `~${roundTo100(n).toLocaleString("en-US")}`;
  const lines = [
    "| Skill | `SKILL.md` | `during` (1 module" +
      "*) | `after` selective (2 modules + `--compact` inv.) | `after` upper bound (all core + 1 stack + `--compact`) | Resources |",
    "| :--- | ---: | ---: | ---: | ---: | ---: |",
  ];
  for (const s of report.skills) {
    const e = s.estimates;
    lines.push(
      `| ${s.label} | ${fmt(s.skill_md.est_tokens)} | ${fmt(e.during_single_module_median)} (${fmt(e.during_single_module_min)}–${fmt(e.during_single_module_max)}) | ${fmt(e.after_selective_2_modules_with_compact_inventory)} | ${fmt(e.after_upper_all_core_plus_1_stack_with_compact_inventory)} | ${s.resource_count} |`
    );
  }
  lines.push(
    "",
    `*Estimate: \`4\` LF-normalized characters = \`1\` token, assuming ~\`${COMPACT_INVENTORY_EST_TOKENS.toLocaleString("en-US")}\` tokens for \`--compact\` inventory JSON on a medium repo. \`during\` for \`sevia-web-security\` includes \`resources/references/security-tdd.md\` (~${roundTo100(
      report.skills[0].resources.find((r) => r.file === "resources/references/security-tdd.md")?.est_tokens || 500
    )} tok); optional \`references/standards-mapping.md\` and domain packs are excluded unless needed. Generated by \`node scripts/report-token-budget.mjs --markdown\` and enforced in CI via \`--check\`.*`
  );
  return lines.join("\n");
}

const README_START_MARKER = "<!-- token-budget:start -->";
const README_END_MARKER = "<!-- token-budget:end -->";

export function verifyReadmeSync(report, rootDir = ROOT) {
  const readmePath = path.join(rootDir, "README.md");
  if (!fs.existsSync(readmePath)) return { ok: true, checked: false };
  const raw = fs.readFileSync(readmePath, "utf8").replace(/\r\n/g, "\n");
  const startIdx = raw.indexOf(README_START_MARKER);
  const endIdx = raw.indexOf(README_END_MARKER);
  if (startIdx < 0 || endIdx < 0 || endIdx < startIdx) {
    return {
      ok: false,
      checked: true,
      error: "README.md is missing <!-- token-budget:start --> ... <!-- token-budget:end --> markers.",
    };
  }
  const actual = raw.slice(startIdx + README_START_MARKER.length, endIdx).trim();
  const expected = renderMarkdownTable(report).trim();
  if (actual !== expected) {
    return {
      ok: false,
      checked: true,
      error: "README.md token-budget table is out of sync. Run `node scripts/report-token-budget.mjs --markdown` to update it.",
    };
  }
  return { ok: true, checked: true };
}

function runSelfTest() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-token-budget-test-"));
  try {
    // 1. Legitimate path: minimal valid 5-skill layout passes with 0 violations
    for (const cfg of SKILL_CONFIGS) {
      const resDir = path.join(tmp, "skills", cfg.name, "resources");
      fs.mkdirSync(path.join(resDir, "stacks"), { recursive: true });
      fs.writeFileSync(path.join(tmp, "skills", cfg.name, "SKILL.md"), "# ok\n".repeat(40));
      fs.writeFileSync(path.join(resDir, "01-sample.md"), "## core\n".repeat(40));
      fs.writeFileSync(path.join(resDir, "stacks", "sample.md"), "## stack\n".repeat(40));
      if (cfg.name === "sevia-web-security") {
        fs.mkdirSync(path.join(resDir, "references"), { recursive: true });
        fs.writeFileSync(path.join(resDir, "references", "security-tdd.md"), "## tdd\n".repeat(20));
        fs.writeFileSync(path.join(resDir, "references", "standards-mapping.md"), "## std\n".repeat(20));
      }
    }
    const okReport = collectTokenBudgetReport(tmp);
    if (okReport.status !== "ok" || okReport.violations.length !== 0) {
      throw new Error(`Expected legitimate synthetic skills to pass, got: ${JSON.stringify(okReport.violations)}`);
    }

    // 2. Blocked path: oversized SKILL.md, core resource, and focused practice file must all be rejected
    fs.writeFileSync(path.join(tmp, "skills", "sevia-mobile-security", "SKILL.md"), "a".repeat(12 * 1024 + 64));
    fs.writeFileSync(path.join(tmp, "skills", "sevia-web-security", "resources", "01-sample.md"), "b".repeat(34 * 1024 + 64));
    fs.writeFileSync(path.join(tmp, "skills", "sevia-web-security", "resources", "references", "security-tdd.md"), "c".repeat(4 * 1024 + 64));
    const badReport = collectTokenBudgetReport(tmp);
    const badFiles = new Set(badReport.violations.map((v) => v.file));
    if (
      badReport.status !== "error" ||
      !badFiles.has("skills/sevia-mobile-security/SKILL.md") ||
      !badFiles.has("skills/sevia-web-security/resources/01-sample.md") ||
      !badFiles.has("skills/sevia-web-security/resources/references/security-tdd.md")
    ) {
      throw new Error(`Expected all 3 synthetic cap breaches to be flagged, got: ${JSON.stringify(badReport.violations)}`);
    }

    // 3. README sync positive + negative check
    fs.writeFileSync(
      path.join(tmp, "README.md"),
      `# Test\n${README_START_MARKER}\n${renderMarkdownTable(okReport)}\n${README_END_MARKER}\n`
    );
    if (!verifyReadmeSync(okReport, tmp).ok) {
      throw new Error("Expected matching README token-budget block to pass sync check");
    }
    fs.writeFileSync(path.join(tmp, "README.md"), `# Test\n${README_START_MARKER}\nstale\n${README_END_MARKER}\n`);
    if (verifyReadmeSync(okReport, tmp).ok) {
      throw new Error("Expected stale README token-budget block to fail sync check");
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function main() {
  const args = process.argv.slice(2);
  const checkMode = args.includes("--check");
  const mdMode = args.includes("--markdown");
  const selfTestMode = args.includes("--self-test");
  const report = collectTokenBudgetReport(ROOT);

  if (selfTestMode) {
    runSelfTest();
  }

  if (mdMode) {
    console.log(renderMarkdownTable(report));
    if (checkMode && report.violations.length > 0) {
      process.exit(1);
    }
    return;
  }

  if (checkMode) {
    const readmeSync = verifyReadmeSync(report, ROOT);
    const failed = report.violations.length > 0 || !readmeSync.ok;
    const summary = {
      status: failed ? "error" : "ok",
      estimator: report.estimator,
      total_skills: report.total_skills,
      total_resources: report.total_resources,
      caps_bytes: report.caps_bytes,
      readme_sync: readmeSync,
      ...(selfTestMode ? { self_test: "passed" } : {}),
      violations: report.violations,
    };
    console.log(JSON.stringify(summary, null, 2));
    if (failed) {
      process.exit(1);
    }
    return;
  }

  console.log(JSON.stringify(report, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
