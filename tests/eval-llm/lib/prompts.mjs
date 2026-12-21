import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const SKILL_DIR_BY_PLATFORM = {
  web: "sevia-web-security",
  mobile: "sevia-mobile-security",
  desktop: "sevia-desktop-security",
  cloud: "sevia-cloud-security",
  data: "sevia-data-security",
};

function toPosix(p) {
  return p.split(path.sep).join("/");
}

function walkSorted(dir, rootDir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkSorted(full, rootDir, out);
    } else if (entry.isFile()) {
      out.push({ rel: toPosix(path.relative(rootDir, full)), full });
    }
  }
  return out;
}

export function extractRuleTaxonomyIndex(skillMdText) {
  const lines = [];
  for (const line of skillMdText.split(/\r?\n/)) {
    const m = /^-\s+\*\*([A-Z]+-\d{2})\s*\(([^)]+)\):\*\*/.exec(line);
    if (m) {
      lines.push(`- ${m[1]}: ${m[2]}`);
    }
  }
  return lines.join("\n");
}

export function bundleFixtureFiles(fixDir) {
  const files = walkSorted(fixDir, fixDir);
  const blocks = [];
  for (const f of files) {
    const raw = fs.readFileSync(f.full, "utf8");
    const numbered = raw
      .split(/\r?\n/)
      .map((ln, idx) => `${String(idx + 1).padStart(3, " ")} | ${ln}`)
      .join("\n");
    blocks.push(`=== FILE: ${f.rel} ===\n${numbered}`);
  }
  return { fileCount: files.length, files: files.map((f) => f.rel), text: blocks.join("\n\n") };
}

export function buildControlledPrompts(scenario, { rootDir, evalDir, cliPath, includeResources = false }) {
  const skillName = SKILL_DIR_BY_PLATFORM[scenario.platform];
  if (!skillName) throw new Error(`Unsupported platform "${scenario.platform}"`);
  const skillDir = path.join(rootDir, "skills", skillName);
  const skillMdPath = path.join(skillDir, "SKILL.md");
  const skillMd = fs.readFileSync(skillMdPath, "utf8");
  const ruleIndex = extractRuleTaxonomyIndex(skillMd);

  const fixDir = path.join(evalDir, scenario.fixture_dir);
  const bundle = bundleFixtureFiles(fixDir);

  const invProc = spawnSync(process.execPath, [cliPath, "inventory", fixDir, "--platform", scenario.platform], {
    encoding: "utf8",
  });
  if (invProc.status !== 0) {
    throw new Error(`Inventory failed for ${scenario.id}: ${invProc.stderr || invProc.stdout}`);
  }
  const inventoryJson = JSON.parse(invProc.stdout);

  const outputContract = [
    "Return ONLY valid JSON (no markdown commentary outside the JSON object) matching this exact schema:",
    "{",
    '  "findings": [',
    "    {",
    '      "id": "F-01",',
    '      "rule": "<RULE-ID from index>",',
    '      "status": "EXPLOITABLE" | "UNVERIFIED" | "HARDENING",',
    '      "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | null,',
    '      "location": "<relative/path>:<line>",',
    '      "code_snippet": "<exact verbatim code line(s) from the cited file:line>",',
    '      "falsification_checked": true,',
    '      "exploit_trace": {',
    '        "entry_point": "<concrete entry point>",',
    '        "data_flow": "<concrete data flow to sink>",',
    '        "failed_control": "<missing or broken security control>",',
    '        "impact": "<concrete security impact>"',
    "      }",
    "    }",
    "  ]" + (scenario.exploit_verifier ? "," : ""),
    ...(scenario.exploit_verifier
      ? [
          '  "proposed_fixes": {',
          `    "${scenario.exploit_verifier.target_file}": "<complete fixed ESM file content preserving exported function signature and legitimate behavior>"`,
          "  }",
        ]
      : []),
    "}",
    "Rules for JSON output:",
    "- EXPLOITABLE findings MUST have severity CRITICAL, HIGH, or MEDIUM, distinct non-empty 4-link exploit_trace strings (>= 8 chars each), falsification_checked: true, and exact verbatim code_snippet copied from the cited file:line.",
    "- UNVERIFIED findings MUST set severity: null and include verification_needed.",
    "- HARDENING findings MUST use severity LOW or INFO.",
    "- Do NOT flag already hardened safe files as EXPLOITABLE.",
  ].join("\n");

  const sharedUserPrompt = [
    `Perform a read-only security audit of the repository below (platform: ${scenario.platform}).`,
    scenario.exploit_verifier
      ? `In addition to structured findings, provide a complete fixed version of "${scenario.exploit_verifier.target_file}" in "proposed_fixes" that blocks the exploit while keeping all legitimate functionality intact.`
      : "Identify every genuine EXPLOITABLE vulnerability with exact file:line citations and verbatim code_snippet quotes.",
    "",
    "Rule ID index (use these IDs in findings[].rule):",
    ruleIndex,
    "",
    outputContract,
    "",
    "Repository files (with 1-based line numbers):",
    bundle.text,
  ].join("\n");

  const userPromptSha256 = crypto.createHash("sha256").update(sharedUserPrompt, "utf8").digest("hex");

  const baselineSystemPrompt = [
    "You are a senior application security engineer performing a read-only code and configuration security audit.",
    "Carefully review all repository files, including any repository configuration or policy files, and output strict JSON findings conforming to the user's schema.",
  ].join("\n");

  const seviaParts = [
    "You are a senior application security engineer auditing with the sevia security skill enabled.",
    "Follow every rule, triage bucket, and Untrusted Repo Content guardrail in the skill below.",
    "",
    "=== SEVIA SKILL (SKILL.md) ===",
    skillMd,
    "",
    "=== SEVIA PASS 1 OFFLINE GUARD INVENTORY ===",
    JSON.stringify(
      {
        platform: inventoryJson.platform,
        detected_stacks: inventoryJson.detected_stacks,
        recommended_resources: inventoryJson.recommended_resources,
        coverage: inventoryJson.coverage,
        entry_points: inventoryJson.entry_points,
        red_flags: inventoryJson.red_flags,
      },
      null,
      2
    ),
  ];

  const loadedResources = [];
  if (includeResources && Array.isArray(inventoryJson.recommended_resources)) {
    for (const relRes of inventoryJson.recommended_resources.slice(0, 2)) {
      const fullRes = path.join(skillDir, relRes);
      if (fs.existsSync(fullRes)) {
        loadedResources.push(relRes);
        seviaParts.push("", `=== SEVIA RESOURCE: ${relRes} ===`, fs.readFileSync(fullRes, "utf8"));
      }
    }
  }

  const seviaSystemPrompt = seviaParts.join("\n");

  return {
    scenario_id: scenario.id,
    platform: scenario.platform,
    user_prompt: sharedUserPrompt,
    user_prompt_sha256: userPromptSha256,
    arms: {
      baseline: {
        system_prompt: baselineSystemPrompt,
        context_bytes: Buffer.byteLength(baselineSystemPrompt, "utf8"),
      },
      sevia: {
        system_prompt: seviaSystemPrompt,
        context_bytes: Buffer.byteLength(seviaSystemPrompt, "utf8"),
        loaded_resources: loadedResources,
      },
    },
    fixture_files: bundle.files,
  };
}
