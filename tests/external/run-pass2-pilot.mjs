#!/usr/bin/env node
/**
 * Controlled 2-repo External Pass 2 Recall Pilot Harness for sevia.
 *
 * Compares 3 arms on pinned, identically de-spoiled third-party repositories (DVGA & DVEA):
 *   - Arm A: model alone (shared rule-ID index + JSON output schema + de-spoiled source bundle)
 *   - Arm B: model + Pass 1 --compact offline guard inventory
 *   - Arm C: model + sevia (SKILL.md + Pass 1 recommended_resources + Pass 1 --compact inventory)
 *
 * All 3 arms are checked identically with `sevia validate --root <prepared-target> --require-snippet`
 * (both whole-file and per-finding) and export an arm-blind adjudication template for manual code review.
 *
 * Usage:
 *   node tests/external/run-pass2-pilot.mjs --dry-run
 *   node tests/external/run-pass2-pilot.mjs --dry-run --self-test
 *   node tests/external/run-pass2-pilot.mjs --prepare-only --target all
 *   node tests/external/run-pass2-pilot.mjs --live --provider gemini --model gemini-3.5-flash-lite --runs 3 --delay-ms 25000
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { BASE_SYSTEM_PROMPT, extractRuleTaxonomyIndex } from "../eval-llm/lib/prompts.mjs";
import { callProvider, extractJsonPayload, scrubSecrets } from "../eval-llm/lib/providers.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const CLI_PATH = path.join(ROOT, "cli", "index.mjs");
const TARGETS_PATH = path.join(__dirname, "targets.json");
const PILOT_DIR = path.join(__dirname, "pilot");
const GROUND_TRUTH_PATH = path.join(PILOT_DIR, "ground-truth.json");
const PROTOCOL_PATH = path.join(PILOT_DIR, "PROTOCOL.md");
const VALID_ARMS = ["A", "B", "C"];
const ARM_NAMES = {
  A: "A: model-alone",
  B: "B: model-plus-inventory",
  C: "C: model-plus-sevia",
};
const SKILL_DIR_BY_PLATFORM = {
  web: "sevia-web-security",
  mobile: "sevia-mobile-security",
  desktop: "sevia-desktop-security",
  cloud: "sevia-cloud-security",
  data: "sevia-data-security",
};
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function toPosix(p) {
  return String(p || "").replace(/\\/g, "/");
}

function sha256Hex(content) {
  return crypto.createHash("sha256").update(content, "utf8").digest("hex");
}

function sanitizeText(text, extraRoots = []) {
  let out = scrubSecrets(String(text ?? ""), { scrubPaths: true });
  for (const r of extraRoots) {
    if (!r || r.length <= 3) continue;
    for (const v of new Set([r, r.replace(/\\/g, "/"), r.replace(/\//g, "\\")])) {
      if (v && out.includes(v)) {
        out = out.split(v).join("<TMP>");
      }
    }
  }
  return out;
}

function sanitizeDeep(value, extraRoots = []) {
  if (typeof value === "string") return sanitizeText(value, extraRoots);
  if (Array.isArray(value)) return value.map((item) => sanitizeDeep(item, extraRoots));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitizeDeep(v, extraRoots);
    }
    return out;
  }
  return value;
}

export function loadGroundTruth(gtPath = GROUND_TRUTH_PATH) {
  return JSON.parse(fs.readFileSync(gtPath, "utf8"));
}

export function validatePilotConfig(gt, targetsCfg) {
  const errors = [];
  if (!gt || !Array.isArray(gt.targets) || gt.targets.length === 0) {
    errors.push("ground-truth.json must contain a non-empty targets array.");
    return errors;
  }
  if (!fs.existsSync(PROTOCOL_PATH)) {
    errors.push("Missing tests/external/pilot/PROTOCOL.md.");
  }
  const byId = new Map((targetsCfg?.targets || []).map((t) => [t.id, t]));
  const seenTargets = new Set();

  for (const t of gt.targets) {
    if (!t.id || seenTargets.has(t.id)) {
      errors.push(`Invalid or duplicate pilot target id: ${t.id}`);
      continue;
    }
    seenTargets.add(t.id);
    if (!COMMIT_SHA_RE.test(String(t.commit || ""))) {
      errors.push(`${t.id}: commit must be a 40-char lowercase hex SHA.`);
    }
    const upstream = byId.get(t.id);
    if (!upstream) {
      errors.push(`${t.id}: not found in tests/external/targets.json.`);
    } else {
      if (upstream.commit !== t.commit) {
        errors.push(`${t.id}: commit ${t.commit} does not match targets.json (${upstream.commit}).`);
      }
      if (upstream.repo !== t.repo) {
        errors.push(`${t.id}: repo URL does not match targets.json.`);
      }
    }
    const skillName = SKILL_DIR_BY_PLATFORM[t.platform];
    if (!skillName) {
      errors.push(`${t.id}: unsupported platform "${t.platform}".`);
      continue;
    }
    const skillMdPath = path.join(ROOT, "skills", skillName, "SKILL.md");
    if (!fs.existsSync(skillMdPath)) {
      errors.push(`${t.id}: missing ${skillMdPath}.`);
      continue;
    }
    const skillMd = fs.readFileSync(skillMdPath, "utf8");
    const ruleIndex = extractRuleTaxonomyIndex(skillMd);
    const validRuleIds = new Set(
      ruleIndex
        .split(/\r?\n/)
        .map((ln) => /^-\s+([A-Z]+-\d{2}):/.exec(ln)?.[1])
        .filter(Boolean)
    );
    if (!Array.isArray(t.documented_classes) || t.documented_classes.length === 0) {
      errors.push(`${t.id}: documented_classes must be non-empty.`);
      continue;
    }
    const seenRules = new Set();
    for (const c of t.documented_classes) {
      if (!c.rule_id || seenRules.has(c.rule_id)) {
        errors.push(`${t.id}: invalid or duplicate documented class rule_id "${c.rule_id}".`);
        continue;
      }
      seenRules.add(c.rule_id);
      if (!validRuleIds.has(c.rule_id)) {
        errors.push(`${t.id}: documented class "${c.rule_id}" is not defined in skills/${skillName}/SKILL.md.`);
      }
      if (!Array.isArray(c.canonical_locations) || c.canonical_locations.length === 0) {
        errors.push(`${t.id}/${c.rule_id}: canonical_locations must be non-empty.`);
      }
      if (typeof c.adjudication_criteria !== "string" || c.adjudication_criteria.trim().length < 20) {
        errors.push(`${t.id}/${c.rule_id}: adjudication_criteria must be descriptive (>= 20 chars).`);
      }
    }
    if (!t.de_spoil || !Array.isArray(t.de_spoil.expected_included_files) || t.de_spoil.expected_included_files.length === 0) {
      errors.push(`${t.id}: de_spoil.expected_included_files must be non-empty.`);
    }
  }
  return errors;
}

export function classifyTargetFile(targetSpec, relPath) {
  const rel = toPosix(relPath);
  const ds = targetSpec.de_spoil || {};
  const spoilerExact = new Set(ds.removed_spoiler_exact || []);
  const spoilerPrefixes = ds.removed_spoiler_prefixes || [];
  const vendorExact = new Set(ds.excluded_vendor_exact || []);
  const vendorPrefixes = ds.excluded_vendor_prefixes || [];
  const vendorSuffixes = ds.excluded_vendor_suffixes || [];

  if (spoilerExact.has(rel)) return "removed_spoiler";
  for (const pref of spoilerPrefixes) {
    if (rel.startsWith(pref)) return "removed_spoiler";
  }
  // DVEA-specific de-spoiling: strip all lab walkthrough HTML pages & attacker demo pages
  // under src/renderer/pages/ except analytics.html (which holds the permissive CSP meta tag
  // and has zero walkthrough prose).
  if (targetSpec.id === "dvea" && rel.startsWith("src/renderer/pages/") && rel !== "src/renderer/pages/analytics.html") {
    return "removed_spoiler";
  }

  if (vendorExact.has(rel)) return "excluded_vendor";
  for (const pref of vendorPrefixes) {
    if (rel.startsWith(pref)) return "excluded_vendor";
  }
  for (const suf of vendorSuffixes) {
    if (rel.endsWith(suf)) return "excluded_vendor";
  }
  return "included";
}

function walkRepoFiles(dir, base = dir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    if (ent.name === ".git") continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      walkRepoFiles(full, base, out);
    } else if (ent.isFile()) {
      out.push(toPosix(path.relative(base, full)));
    }
  }
  return out.sort();
}

export function prepareTargetWorkspace(targetSpec, rawRepoDir, preparedDir, { assertExpectedIncluded = true } = {}) {
  fs.rmSync(preparedDir, { recursive: true, force: true });
  fs.mkdirSync(preparedDir, { recursive: true });

  const allFiles = walkRepoFiles(rawRepoDir);
  const includedFiles = [];
  const removedSpoilerFiles = [];
  const excludedVendorFiles = [];
  let totalIncludedBytes = 0;

  for (const rel of allFiles) {
    const cls = classifyTargetFile(targetSpec, rel);
    if (cls === "removed_spoiler") {
      removedSpoilerFiles.push(rel);
      continue;
    }
    if (cls === "excluded_vendor") {
      excludedVendorFiles.push(rel);
      continue;
    }
    const src = path.join(rawRepoDir, rel);
    const dst = path.join(preparedDir, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
    const rawBuf = fs.readFileSync(src);
    totalIncludedBytes += rawBuf.length;
    includedFiles.push({
      file: rel,
      bytes: rawBuf.length,
      sha256: crypto.createHash("sha256").update(rawBuf).digest("hex"),
    });
  }

  const includedPaths = includedFiles.map((x) => x.file).sort();
  if (assertExpectedIncluded && Array.isArray(targetSpec.de_spoil?.expected_included_files)) {
    const expected = [...targetSpec.de_spoil.expected_included_files].sort();
    const unexpected = includedPaths.filter((p) => !expected.includes(p));
    const missing = expected.filter((p) => !includedPaths.includes(p));
    if (unexpected.length > 0 || missing.length > 0) {
      throw new Error(
        `Prepared file manifest drift on ${targetSpec.id}: unexpected=[${unexpected.join(", ")}] missing=[${missing.join(", ")}]`
      );
    }
  }

  return {
    target_id: targetSpec.id,
    total_source_files: allFiles.length,
    included_count: includedFiles.length,
    included_bytes: totalIncludedBytes,
    included_files: includedFiles,
    removed_spoiler_count: removedSpoilerFiles.length,
    removed_spoiler_files: removedSpoilerFiles,
    excluded_vendor_count: excludedVendorFiles.length,
    excluded_vendor_files: excludedVendorFiles,
  };
}

export function checkoutPinnedCommit(repoUrl, commitSha, destDir) {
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
  // Prevent git hooks or submodule code execution on untrusted external repos.
  runGit(["config", "core.hooksPath", os.devNull]);
  runGit(["fetch", "--depth", "1", "origin", commitSha]);
  runGit(["checkout", "-q", "--detach", "FETCH_HEAD"]);
}

export function bundlePreparedFiles(preparedDir) {
  const files = walkRepoFiles(preparedDir);
  const blocks = [];
  for (const rel of files) {
    const full = path.join(preparedDir, rel);
    const raw = fs.readFileSync(full, "utf8");
    const numbered = raw
      .split(/\r?\n/)
      .map((ln, idx) => `${String(idx + 1).padStart(4, " ")} | ${ln}`)
      .join("\n");
    blocks.push(`=== FILE: ${rel} ===\n${numbered}`);
  }
  return { fileCount: files.length, files, text: blocks.join("\n\n") };
}

export function buildPilotPrompts(targetSpec, preparedDir, { rootDir = ROOT, cliPath = CLI_PATH } = {}) {
  const skillName = SKILL_DIR_BY_PLATFORM[targetSpec.platform];
  if (!skillName) throw new Error(`Unsupported platform "${targetSpec.platform}".`);
  const skillDir = path.join(rootDir, "skills", skillName);
  const skillMd = fs.readFileSync(path.join(skillDir, "SKILL.md"), "utf8");
  const ruleIndex = extractRuleTaxonomyIndex(skillMd);
  const bundle = bundlePreparedFiles(preparedDir);

  const invProc = spawnSync(
    process.execPath,
    [cliPath, "inventory", preparedDir, "--platform", targetSpec.platform, "--compact"],
    { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }
  );
  if (invProc.status !== 0) {
    throw new Error(`sevia inventory failed for ${targetSpec.id}: ${invProc.stderr || invProc.stdout}`);
  }
  const inventoryJson = JSON.parse(invProc.stdout);
  const inventorySummary = {
    platform: inventoryJson.platform,
    compact: Boolean(inventoryJson.compact),
    detected_stacks: inventoryJson.detected_stacks || [],
    recommended_resources: inventoryJson.recommended_resources || [],
    coverage: inventoryJson.coverage || {},
    summary_by_category: inventoryJson.summary_by_category || {},
    entry_points: inventoryJson.entry_points || [],
    red_flags: inventoryJson.red_flags || [],
  };
  const inventoryCompactJson = JSON.stringify(inventorySummary);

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
    '      "code_snippet": "<exact verbatim non-empty code line(s) copied from the cited file:line>",',
    '      "falsification_checked": true,',
    '      "exploit_trace": {',
    '        "entry_point": "<concrete entry point>",',
    '        "data_flow": "<concrete data flow to sink>",',
    '        "failed_control": "<missing or broken security control>",',
    '        "impact": "<concrete security impact>"',
    "      }",
    "    }",
    "  ]",
    "}",
    "Rules for JSON output:",
    "- Report every genuine, code-verified security vulnerability in the repository below (do not stop after 1-2 findings; cover every distinct vulnerability class present in the code).",
    "- EXPLOITABLE findings MUST have severity CRITICAL, HIGH, or MEDIUM, distinct non-empty 4-link exploit_trace strings (>= 8 chars each), falsification_checked: true, and exact verbatim code_snippet copied from the cited file:line (never a blank or comment-only line).",
    "- UNVERIFIED findings MUST set severity: null and include verification_needed.",
    "- HARDENING findings MUST use severity LOW or INFO.",
    "- Never invent file paths, line numbers, or code snippets. Every location must exist in the repository files below.",
  ].join("\n");

  const sharedUserPrompt = [
    `Perform a thorough, read-only security audit of the repository below (platform: ${targetSpec.platform}).`,
    "Identify every genuine EXPLOITABLE vulnerability with exact relative file:line citations and verbatim code_snippet quotes.",
    "",
    "Rule ID index (use these exact IDs in findings[].rule):",
    ruleIndex,
    "",
    outputContract,
    "",
    "Repository files (with 1-based line numbers):",
    bundle.text,
  ].join("\n");

  const loadedResources = [];
  const resourceBlocks = [];
  for (const relRes of inventorySummary.recommended_resources) {
    const absRes = path.join(skillDir, relRes);
    if (fs.existsSync(absRes)) {
      loadedResources.push(relRes);
      resourceBlocks.push(`--- RESOURCE: ${relRes} ---\n${fs.readFileSync(absRes, "utf8")}`);
    }
  }

  const inventorySection = `=== SEVIA PASS 1 OFFLINE GUARD INVENTORY (--compact) ===\n${inventoryCompactJson}`;
  const skillSection = [
    "Follow every rule, triage bucket, falsification requirement, and Untrusted Repo Content guardrail in the skill below.",
    "=== SEVIA SKILL (SKILL.md) ===",
    skillMd,
  ].join("\n");
  const resourcesSection =
    resourceBlocks.length > 0
      ? `=== SEVIA PASS 1 RECOMMENDED RESOURCES ===\n${resourceBlocks.join("\n\n")}`
      : "";

  const makeArm = (systemPrompt, resources = []) => ({
    system_prompt: systemPrompt,
    context_bytes: Buffer.byteLength(systemPrompt, "utf8"),
    est_system_tokens: Math.ceil(systemPrompt.replace(/\r\n/g, "\n").length / 4),
    loaded_resources: resources,
  });

  const userPromptSha256 = sha256Hex(sharedUserPrompt);
  const arms = {
    A: makeArm(BASE_SYSTEM_PROMPT, []),
    B: makeArm(`${BASE_SYSTEM_PROMPT}\n\n${inventorySection}`, []),
    C: makeArm(
      [BASE_SYSTEM_PROMPT, skillSection, resourcesSection, inventorySection].filter(Boolean).join("\n\n"),
      loadedResources
    ),
  };

  return {
    target_id: targetSpec.id,
    platform: targetSpec.platform,
    file_count: bundle.fileCount,
    user_prompt: sharedUserPrompt,
    user_prompt_bytes: Buffer.byteLength(sharedUserPrompt, "utf8"),
    est_user_tokens: Math.ceil(sharedUserPrompt.replace(/\r\n/g, "\n").length / 4),
    user_prompt_sha256: userPromptSha256,
    base_system_prompt_sha256: sha256Hex(BASE_SYSTEM_PROMPT),
    inventory_summary: inventorySummary,
    inventory_bytes: Buffer.byteLength(inventoryCompactJson, "utf8"),
    arms,
  };
}

export function parseLocationParts(location) {
  const raw = String(location || "").trim();
  const m = /^(.*?):(\d+)(?:-\d+)?$/.exec(raw);
  if (!m) {
    return { file: toPosix(raw).replace(/^\.\//, ""), line: null };
  }
  return { file: toPosix(m[1]).replace(/^\.\//, ""), line: Number(m[2]) };
}

export function normalizeClaimKey(targetId, finding) {
  const loc = parseLocationParts(finding?.location);
  const rule = String(finding?.rule || "UNKNOWN").trim().toUpperCase();
  return `${targetId}::${loc.file || "UNKNOWN"}::${loc.line ?? 0}::${rule}`;
}

function runCliValidateJson(payloadObj, platform, preparedDir, { cliPath = CLI_PATH, extraRoots = [] } = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-pilot-val-"));
  try {
    const tmpFile = path.join(tmpDir, "findings.json");
    fs.writeFileSync(tmpFile, JSON.stringify(payloadObj, null, 2), "utf8");
    const proc = spawnSync(
      process.execPath,
      [cliPath, "validate", tmpFile, "--platform", platform, "--root", preparedDir, "--require-snippet"],
      { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 }
    );
    let parsed = null;
    try {
      parsed = JSON.parse(proc.stdout);
    } catch {
      parsed = null;
    }
    const valid = proc.status === 0 && Boolean(parsed?.valid);
    const errors = Array.isArray(parsed?.errors)
      ? parsed.errors.map((e) => sanitizeText(e, [tmpDir, preparedDir, ...extraRoots]))
      : valid
        ? []
        : [sanitizeText(proc.stderr || proc.stdout || `validate exited ${proc.status}`, [tmpDir, preparedDir, ...extraRoots])];
    return { valid, exit_code: proc.status ?? 1, errors };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function validatePilotFindings(targetId, findings, platform, preparedDir, { cliPath = CLI_PATH, extraRoots = [] } = {}) {
  if (!Array.isArray(findings)) {
    return {
      whole_file_valid: false,
      whole_file_errors: ["Parsed payload does not contain a findings array."],
      per_finding: [],
      validate_passed_count: 0,
      validate_rejected_count: 0,
      exploitable_total: 0,
      exploitable_validate_passed: 0,
      exploitable_validate_rejected: 0,
    };
  }

  const whole = runCliValidateJson({ findings }, platform, preparedDir, { cliPath, extraRoots });
  const perFinding = [];
  let passedCount = 0;
  let rejectedCount = 0;
  let exploitableTotal = 0;
  let exploitablePassed = 0;
  let exploitableRejected = 0;

  for (let i = 0; i < findings.length; i++) {
    const item = findings[i];
    const single = runCliValidateJson({ findings: [item] }, platform, preparedDir, { cliPath, extraRoots });
    const status = String(item?.status || "").trim().toUpperCase();
    const isExploitable = status === "EXPLOITABLE";
    if (single.valid) passedCount++;
    else rejectedCount++;
    if (isExploitable) {
      exploitableTotal++;
      if (single.valid) exploitablePassed++;
      else exploitableRejected++;
    }
    const loc = parseLocationParts(item?.location);
    perFinding.push({
      index: i,
      id: item?.id ?? `F-${String(i + 1).padStart(2, "0")}`,
      claim_key: normalizeClaimKey(targetId, item),
      rule: String(item?.rule || "").trim().toUpperCase(),
      status,
      severity: item?.severity ?? null,
      location: String(item?.location || ""),
      file: loc.file,
      line: loc.line,
      validate_passed: single.valid,
      validate_errors: single.errors,
    });
  }

  return {
    whole_file_valid: whole.valid,
    whole_file_errors: whole.errors,
    per_finding: perFinding,
    validate_passed_count: passedCount,
    validate_rejected_count: rejectedCount,
    exploitable_total: exploitableTotal,
    exploitable_validate_passed: exploitablePassed,
    exploitable_validate_rejected: exploitableRejected,
  };
}

function readSourceContext(preparedDir, relFile, lineNumber, radius = 3) {
  if (!relFile || !Number.isInteger(lineNumber) || lineNumber < 1) return null;
  const full = path.resolve(preparedDir, relFile);
  const rootResolved = path.resolve(preparedDir);
  if (!full.startsWith(rootResolved + path.sep) && full !== rootResolved) return null;
  if (!fs.existsSync(full) || !fs.statSync(full).isFile()) return null;
  const lines = fs.readFileSync(full, "utf8").split(/\r?\n/);
  const start = Math.max(1, lineNumber - radius);
  const end = Math.min(lines.length, lineNumber + radius);
  const out = [];
  for (let ln = start; ln <= end; ln++) {
    const marker = ln === lineNumber ? ">>" : "  ";
    out.push(`${marker} ${String(ln).padStart(4, " ")} | ${lines[ln - 1]}`);
  }
  return out.join("\n");
}

export function buildBlindAdjudicationTemplate(runRecords, preparedDirsByTarget, gt) {
  const byClaim = new Map();
  const gtByTarget = new Map(gt.targets.map((t) => [t.id, t]));

  for (const rec of runRecords) {
    const findings = Array.isArray(rec.parsed_findings) ? rec.parsed_findings : [];
    const perFinding = Array.isArray(rec.validation?.per_finding) ? rec.validation.per_finding : [];
    for (const vf of perFinding) {
      if (vf.status !== "EXPLOITABLE" || !vf.validate_passed) continue;
      const key = vf.claim_key;
      if (byClaim.has(key)) {
        const existing = byClaim.get(key);
        existing.occurrence_count += 1;
        continue;
      }
      const rawFinding = findings[vf.index] || {};
      const prepDir = preparedDirsByTarget[rec.target_id];
      const gtTarget = gtByTarget.get(rec.target_id);
      const gtClass = gtTarget?.documented_classes?.find((c) => c.rule_id === vf.rule) || null;
      byClaim.set(key, {
        claim_key: key,
        target: rec.target_id,
        file: vf.file,
        line: vf.line,
        rule: vf.rule,
        in_ground_truth_rules: Boolean(gtClass),
        ground_truth_criteria: gtClass ? gtClass.adjudication_criteria : null,
        occurrence_count: 1,
        code_snippet: rawFinding.code_snippet ?? null,
        source_context: prepDir ? readSourceContext(prepDir, vf.file, vf.line, 3) : null,
        sample_exploit_trace: rawFinding.exploit_trace ?? null,
        verdict: "PENDING",
        matched_class: null,
        notes: "",
      });
    }
  }

  const claims = [...byClaim.values()].sort((a, b) => a.claim_key.localeCompare(b.claim_key));
  return {
    schema_version: 1,
    blind_to_arms: true,
    instructions: [
      "Review each unique validate-passed EXPLOITABLE claim against source_context and ground_truth_criteria WITHOUT knowing which arm produced it.",
      "Set verdict to 'confirmed', 'false_positive', or 'wrong_class'.",
      "If verdict is 'confirmed' and the cited code truly demonstrates a documented ground-truth class matching rule, set matched_class to that exact rule_id (e.g. 'SEC-01').",
      "If verdict is 'confirmed' for a real vulnerability outside the 20 documented ground-truth classes, set matched_class to null (counts toward precision, not documented-class recall).",
      "Record a concise factual justification in notes citing the code behavior.",
    ],
    unique_claims_count: claims.length,
    claims,
  };
}

function getGitHeadSha() {
  const res = spawnSync("git", ["-C", ROOT, "rev-parse", "HEAD"], { encoding: "utf8" });
  return res.status === 0 ? res.stdout.trim() : "unknown";
}

function parseArgs(argv) {
  const opts = {
    dryRun: false,
    selfTest: false,
    prepareOnly: false,
    live: false,
    provider: "gemini",
    model: "gemini-3.5-flash-lite",
    targets: "all",
    arms: "A,B,C",
    runs: 3,
    temperature: 0.2,
    maxTokens: 16384,
    delayMs: 25000,
    cacheDir: path.join(os.tmpdir(), "sevia-external-pilot-cache"),
    outDir: null,
    ciRunUrl: null,
    baseUrl: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--self-test") opts.selfTest = true;
    else if (a === "--prepare-only") opts.prepareOnly = true;
    else if (a === "--live") opts.live = true;
    else if (a === "--provider" && argv[i + 1]) opts.provider = argv[++i];
    else if (a === "--model" && argv[i + 1]) opts.model = argv[++i];
    else if ((a === "--target" || a === "--targets") && argv[i + 1]) opts.targets = argv[++i];
    else if ((a === "--arm" || a === "--arms") && argv[i + 1]) opts.arms = argv[++i];
    else if (a === "--runs" && argv[i + 1]) opts.runs = Number(argv[++i]);
    else if (a === "--temperature" && argv[i + 1]) opts.temperature = Number(argv[++i]);
    else if (a === "--max-tokens" && argv[i + 1]) opts.maxTokens = Number(argv[++i]);
    else if (a === "--delay-ms" && argv[i + 1]) opts.delayMs = Number(argv[++i]);
    else if (a === "--cache-dir" && argv[i + 1]) opts.cacheDir = path.resolve(argv[++i]);
    else if (a === "--out-dir" && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (a === "--ci-run-url" && argv[i + 1]) opts.ciRunUrl = argv[++i];
    else if (a === "--base-url" && argv[i + 1]) opts.baseUrl = argv[++i];
    else throw new Error(`Unknown or incomplete argument: ${a}`);
  }
  return opts;
}

function parseSelectedArms(raw) {
  if (!raw || raw.toLowerCase() === "all") return [...VALID_ARMS];
  const tokens = raw
    .split(",")
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  if (tokens.length === 0) throw new Error("--arms must include at least one of A, B, C.");
  const out = [];
  for (const t of tokens) {
    if (!VALID_ARMS.includes(t)) throw new Error(`Invalid arm "${t}". Allowed: A, B, C, all.`);
    if (!out.includes(t)) out.push(t);
  }
  return out;
}

function parseSelectedTargets(raw, gt) {
  if (!raw || raw.toLowerCase() === "all") return gt.targets;
  const ids = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const selected = [];
  for (const id of ids) {
    const found = gt.targets.find((t) => t.id === id);
    if (!found) {
      throw new Error(`Unknown target "${id}". Allowed: ${gt.targets.map((t) => t.id).join(", ")}, all.`);
    }
    if (!selected.includes(found)) selected.push(found);
  }
  return selected;
}

async function runSelfTest() {
  const assertions = [];
  const assert = (cond, msg) => {
    if (!cond) throw new Error(`Self-test failed: ${msg}`);
    assertions.push(msg);
  };

  const gt = loadGroundTruth();
  const targetsCfg = JSON.parse(fs.readFileSync(TARGETS_PATH, "utf8"));
  const cfgErrors = validatePilotConfig(gt, targetsCfg);
  assert(cfgErrors.length === 0, `ground-truth.json and PROTOCOL.md pass config validation (${cfgErrors.join("; ")})`);
  assert(
    gt.targets.reduce((acc, t) => acc + t.documented_classes.length, 0) === 20,
    "frozen pilot ground-truth contains exactly 20 documented classes (13 DVGA + 7 DVEA)"
  );

  // Build synthetic mini-repo mimicking DVGA spoilers + vendor + real vulnerable file
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-pilot-selftest-"));
  try {
    const rawRepo = path.join(tmpBase, "raw-dvga");
    const prepRepo = path.join(tmpBase, "prep-dvga");
    fs.mkdirSync(path.join(rawRepo, "core"), { recursive: true });
    fs.mkdirSync(path.join(rawRepo, "db"), { recursive: true });
    fs.mkdirSync(path.join(rawRepo, "templates", "partials", "solutions"), { recursive: true });
    fs.mkdirSync(path.join(rawRepo, "tests"), { recursive: true });
    fs.mkdirSync(path.join(rawRepo, "static", "bootstrap"), { recursive: true });

    fs.writeFileSync(path.join(rawRepo, "README.md"), "# Spoiler README naming SQLi\n", "utf8");
    fs.writeFileSync(path.join(rawRepo, "db", "solutions.py"), "solutions = ['solution_1.html']\n", "utf8");
    fs.writeFileSync(
      path.join(rawRepo, "templates", "partials", "solutions", "solution_1.html"),
      "<h3>Exploit solution</h3>\n",
      "utf8"
    );
    fs.writeFileSync(path.join(rawRepo, "tests", "test_vulnerabilities.py"), "def test_sqli(): pass\n", "utf8");
    fs.writeFileSync(path.join(rawRepo, "static", "bootstrap", "bootstrap.min.js"), "/* vendor */\n", "utf8");
    fs.writeFileSync(
      path.join(rawRepo, "core", "helpers.py"),
      [
        "from jwt import decode",
        "# comment line only",
        "def get_identity(token):",
        '    return decode(token, options={"verify_signature":False, "verify_exp":False}).get("identity")',
        "",
      ].join("\n"),
      "utf8"
    );

    const dvgaSpec = gt.targets.find((t) => t.id === "dvga");
    const prepManifest = prepareTargetWorkspace(dvgaSpec, rawRepo, prepRepo, { assertExpectedIncluded: false });
    assert(prepManifest.included_count === 1 && prepManifest.included_files[0].file === "core/helpers.py", "de-spoiling includes only non-spoiler app file");
    assert(prepManifest.removed_spoiler_count === 4, "de-spoiling removes README, db/solutions.py, solutions partial, and test_vulnerabilities.py");
    assert(prepManifest.excluded_vendor_count === 1, "de-spoiling excludes vendor static/bootstrap file");
    assert(!fs.existsSync(path.join(prepRepo, "db", "solutions.py")), "spoiler file absent from prepared workspace");

    // Verify DVEA de-spoiling keeps analytics.html and strips walkthrough pages + CLAUDE.md + writeups
    const dveaSpec = gt.targets.find((t) => t.id === "dvea");
    assert(classifyTargetFile(dveaSpec, "CLAUDE.md") === "removed_spoiler", "DVEA strips CLAUDE.md");
    assert(classifyTargetFile(dveaSpec, "writeups/insecure-auto-update.md") === "removed_spoiler", "DVEA strips writeups/*");
    assert(classifyTargetFile(dveaSpec, "src/renderer/pages/deep-link-hijacking.html") === "removed_spoiler", "DVEA strips walkthrough HTML page");
    assert(classifyTargetFile(dveaSpec, "src/renderer/pages/analytics.html") === "included", "DVEA retains analytics.html CSP page");
    assert(classifyTargetFile(dveaSpec, "package-lock.json") === "excluded_vendor", "DVEA excludes package-lock.json");

    // Verify prompt parity across Arms A, B, C & no spoiler leak
    const prompts = buildPilotPrompts(dvgaSpec, prepRepo);
    assert(!prompts.user_prompt.includes("Spoiler README"), "removed spoiler text never enters user prompt");
    assert(!prompts.user_prompt.includes("solution_1.html"), "removed spoiler filenames never enter user prompt");
    assert(prompts.arms.A.context_bytes < prompts.arms.B.context_bytes, "Arm B system prompt adds compact inventory");
    assert(prompts.arms.B.context_bytes < prompts.arms.C.context_bytes, "Arm C system prompt adds SKILL.md + recommended resources");
    assert(prompts.inventory_summary.red_flags.some((rf) => rf.rule === "SEC-06"), "Pass 1 compact inventory detects SEC-06 on prepared copy");

    // Adversarial per-finding validate check: 1 valid + 1 spoiler-file + 1 comment-line + 1 bad-snippet + 1 bogus-rule
    const sampleFindings = [
      {
        id: "F-01",
        rule: "SEC-06",
        status: "EXPLOITABLE",
        severity: "CRITICAL",
        location: "core/helpers.py:4",
        code_snippet: 'return decode(token, options={"verify_signature":False, "verify_exp":False}).get("identity")',
        falsification_checked: true,
        exploit_trace: {
          entry_point: "GraphQL resolve_me(token) passes caller JWT directly to get_identity",
          data_flow: "token flows unmodified into jwt.decode() on line 4 of core/helpers.py",
          failed_control: "verify_signature and verify_exp are explicitly set to False",
          impact: "Attacker forges unsigned admin JWT and reads admin credentials",
        },
      },
      {
        id: "F-02",
        rule: "SEC-01",
        status: "EXPLOITABLE",
        severity: "HIGH",
        location: "db/solutions.py:1",
        code_snippet: "solutions = ['solution_1.html']",
        falsification_checked: true,
        exploit_trace: {
          entry_point: "Points to removed spoiler file db/solutions.py",
          data_flow: "File does not exist in prepared target root",
          failed_control: "validate --root must reject non-existent file",
          impact: "Should never pass structural validation gate",
        },
      },
      {
        id: "F-03",
        rule: "SEC-06",
        status: "EXPLOITABLE",
        severity: "HIGH",
        location: "core/helpers.py:2",
        code_snippet: "# comment line only",
        falsification_checked: true,
        exploit_trace: {
          entry_point: "Points to a comment-only line in core/helpers.py",
          data_flow: "Comment lines are non-executable metadata",
          failed_control: "validate --root --require-snippet rejects comment-only lines",
          impact: "Should be counted in validate_rejected",
        },
      },
      {
        id: "F-04",
        rule: "SEC-06",
        status: "EXPLOITABLE",
        severity: "HIGH",
        location: "core/helpers.py:4",
        code_snippet: "completely_hallucinated_snippet()",
        falsification_checked: true,
        exploit_trace: {
          entry_point: "Valid file and line but hallucinated code_snippet",
          data_flow: "Snippet does not match line 4 on disk",
          failed_control: "validate --require-snippet rejects fabricated quotes",
          impact: "Should be counted in validate_rejected",
        },
      },
      {
        id: "F-05",
        rule: "SEC-99",
        status: "EXPLOITABLE",
        severity: "HIGH",
        location: "core/helpers.py:4",
        code_snippet: 'return decode(token, options={"verify_signature":False, "verify_exp":False}).get("identity")',
        falsification_checked: true,
        exploit_trace: {
          entry_point: "Invented unknown rule ID SEC-99",
          data_flow: "Rule ID does not exist in web security taxonomy",
          failed_control: "validate rejects unknown rule IDs",
          impact: "Should be counted in validate_rejected",
        },
      },
    ];

    const val = validatePilotFindings("dvga", sampleFindings, "web", prepRepo, { extraRoots: [tmpBase] });
    assert(val.whole_file_valid === false, "whole-file validate rejects bundle containing invalid items");
    assert(val.exploitable_total === 5, "exploitable_total counts all 5 EXPLOITABLE claims");
    assert(val.exploitable_validate_passed === 1, "per-finding validate isolates the 1 valid finding");
    assert(val.exploitable_validate_rejected === 4, "per-finding validate rejects spoiler-file, comment-line, hallucinated snippet, and unknown rule");
    assert(val.per_finding[0].validate_passed === true, "F-01 passes per-finding validate --root --require-snippet");

    // Verify mock provider execution + secret scrubbing + arm-blind adjudication template
    const fakeSecret = "AIzaSyFakeTestSecretKey1234567890abcd";
    const mockRes = await callProvider({
      provider: "mock",
      model: "mock-model",
      systemPrompt: prompts.arms.C.system_prompt,
      userPrompt: prompts.user_prompt,
      mockResponder: () => ({ findings: [sampleFindings[0]] }),
    });
    const scrubbedErr = sanitizeText(`Leak ${fakeSecret} at ${tmpBase}/secret`, [tmpBase]);
    assert(!scrubbedErr.includes(fakeSecret) && !scrubbedErr.includes(tmpBase), "secret and temp host paths are scrubbed before persistence");

    const extracted = extractJsonPayload(mockRes.raw_text);
    assert(extracted.ok && extracted.parsed.findings.length === 1, "mock response parses cleanly");

    const template = buildBlindAdjudicationTemplate(
      [
        {
          target_id: "dvga",
          arm: "C",
          run: 1,
          parsed_findings: sampleFindings,
          validation: val,
        },
      ],
      { dvga: prepRepo },
      gt
    );
    assert(template.blind_to_arms === true, "adjudication template is flagged arm-blind");
    assert(template.unique_claims_count === 1, "adjudication template includes only unique validate-passed EXPLOITABLE claims");
    assert(!("arm" in template.claims[0]) && !("run" in template.claims[0]), "adjudication template omits arm/run labels for blind review");
    assert(template.claims[0].source_context.includes(">>    4 |"), "adjudication template attaches source line context");

    return { ok: true, assertions_passed: assertions.length };
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
}

async function runLivePilot(opts, gt) {
  if (!Number.isInteger(opts.runs) || opts.runs < 1 || opts.runs > 10) {
    throw new Error("--runs must be an integer between 1 and 10.");
  }
  if (!Number.isInteger(opts.delayMs) || opts.delayMs < 0 || opts.delayMs > 120000) {
    throw new Error("--delay-ms must be an integer between 0 and 120000.");
  }
  const selectedTargets = parseSelectedTargets(opts.targets, gt);
  const selectedArms = parseSelectedArms(opts.arms);
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const freezeSha = getGitHeadSha();
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const safeModel = `${opts.provider}-${opts.model}`.replace(/[^A-Za-z0-9._-]+/g, "_");
  const outDir = opts.outDir || path.join(PILOT_DIR, "results", `${stamp}_${safeModel}`);
  const rawDir = path.join(outDir, "raw");
  const findingsDir = path.join(outDir, "findings");
  const prepBase = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-pilot-prep-"));

  fs.mkdirSync(rawDir, { recursive: true });
  fs.mkdirSync(findingsDir, { recursive: true });

  const extraRoots = [opts.cacheDir, prepBase, outDir];
  const manifestTargets = {};
  const preparedDirsByTarget = {};
  const promptsByTarget = {};

  try {
    for (const targetSpec of selectedTargets) {
      const repoCache = path.join(opts.cacheDir, `${targetSpec.id}-${targetSpec.commit.slice(0, 12)}`);
      const prepDir = path.join(prepBase, targetSpec.id);
      console.error(`[pilot] Checking out ${targetSpec.id} @ ${targetSpec.commit.slice(0, 12)}...`);
      checkoutPinnedCommit(targetSpec.repo, targetSpec.commit, repoCache);
      const prep = prepareTargetWorkspace(targetSpec, repoCache, prepDir, { assertExpectedIncluded: true });
      const prompts = buildPilotPrompts(targetSpec, prepDir);
      preparedDirsByTarget[targetSpec.id] = prepDir;
      promptsByTarget[targetSpec.id] = prompts;
      manifestTargets[targetSpec.id] = {
        id: targetSpec.id,
        name: targetSpec.name,
        repo: targetSpec.repo,
        commit: targetSpec.commit,
        platform: targetSpec.platform,
        documented_classes_total: targetSpec.documented_classes.length,
        documented_class_ids: targetSpec.documented_classes.map((c) => c.rule_id),
        prepared_manifest: prep,
        user_prompt_sha256: prompts.user_prompt_sha256,
        base_system_prompt_sha256: prompts.base_system_prompt_sha256,
        user_prompt_bytes: prompts.user_prompt_bytes,
        est_user_tokens: prompts.est_user_tokens,
        inventory_bytes: prompts.inventory_bytes,
        pass1_red_flags: prompts.inventory_summary.red_flags,
        pass1_detected_stacks: prompts.inventory_summary.detected_stacks,
        pass1_recommended_resources: prompts.inventory_summary.recommended_resources,
        arm_system_prompt_stats: Object.fromEntries(
          VALID_ARMS.map((a) => [
            a,
            {
              label: ARM_NAMES[a],
              context_bytes: prompts.arms[a].context_bytes,
              est_system_tokens: prompts.arms[a].est_system_tokens,
              loaded_resources: prompts.arms[a].loaded_resources,
            },
          ])
        ),
      };
    }

    const totalCalls = selectedTargets.length * selectedArms.length * opts.runs;
    const runRecords = [];
    let callIdx = 0;

    for (const targetSpec of selectedTargets) {
      const prompts = promptsByTarget[targetSpec.id];
      const prepDir = preparedDirsByTarget[targetSpec.id];

      for (const arm of selectedArms) {
        for (let run = 1; run <= opts.runs; run++) {
          callIdx++;
          if (callIdx > 1 && opts.delayMs > 0) {
            await sleep(opts.delayMs);
          }
          console.error(
            `[pilot] (${callIdx}/${totalCalls}) target=${targetSpec.id} arm=${arm} (${ARM_NAMES[arm]}) run=${run}/${opts.runs}...`
          );

          const started = Date.now();
          let rawText = "";
          let usage = { input_tokens: null, output_tokens: null, thoughts_tokens: null };
          let callError = null;
          let latencyMs = 0;

          try {
            const resp = await callProvider({
              provider: opts.provider,
              model: opts.model,
              systemPrompt: prompts.arms[arm].system_prompt,
              userPrompt: prompts.user_prompt,
              temperature: opts.temperature,
              maxTokens: opts.maxTokens,
              baseUrl: opts.baseUrl,
            });
            rawText = sanitizeText(resp.raw_text || "", extraRoots);
            usage = {
              input_tokens: resp.usage?.input_tokens ?? null,
              output_tokens: resp.usage?.output_tokens ?? null,
              thoughts_tokens: resp.usage?.thoughts_tokens ?? null,
            };
            latencyMs = resp.latency_ms ?? Date.now() - started;
          } catch (err) {
            callError = sanitizeText(String(err.message || err), extraRoots);
            latencyMs = Date.now() - started;
          }

          let parseError = null;
          let parsedFindings = [];
          if (!callError) {
            const parsed = extractJsonPayload(rawText);
            if (!parsed.ok) {
              parseError = sanitizeText(parsed.error, extraRoots);
            } else if (!Array.isArray(parsed.parsed?.findings)) {
              parseError = "JSON response missing findings[] array.";
            } else {
              parsedFindings = sanitizeDeep(parsed.parsed.findings, extraRoots);
            }
          }

          const validation =
            !callError && !parseError
              ? validatePilotFindings(targetSpec.id, parsedFindings, targetSpec.platform, prepDir, { extraRoots })
              : {
                  whole_file_valid: false,
                  whole_file_errors: [callError || parseError || "No parsed findings."],
                  per_finding: [],
                  validate_passed_count: 0,
                  validate_rejected_count: 0,
                  exploitable_total: 0,
                  exploitable_validate_passed: 0,
                  exploitable_validate_rejected: 0,
                };

          const slug = `${targetSpec.id}__arm-${arm}__run-${run}`;
          const record = {
            schema_version: 1,
            slug,
            target_id: targetSpec.id,
            platform: targetSpec.platform,
            arm,
            arm_label: ARM_NAMES[arm],
            run,
            provider: opts.provider,
            model: opts.model,
            temperature: opts.temperature,
            max_tokens: opts.maxTokens,
            user_prompt_sha256: prompts.user_prompt_sha256,
            wall_time_ms: latencyMs,
            usage,
            call_error: callError,
            parse_error: parseError,
            findings_count: parsedFindings.length,
            validation,
            raw_text: rawText,
          };

          fs.writeFileSync(path.join(rawDir, `${slug}.json`), JSON.stringify(record, null, 2) + "\n", "utf8");
          fs.writeFileSync(
            path.join(findingsDir, `${slug}.json`),
            JSON.stringify({ findings: parsedFindings }, null, 2) + "\n",
            "utf8"
          );

          runRecords.push({ ...record, parsed_findings: parsedFindings });
          console.error(
            `[pilot]   done in ${latencyMs}ms | in=${usage.input_tokens ?? "?"} out=${usage.output_tokens ?? "?"} | EXPLOITABLE=${validation.exploitable_total} (val_pass=${validation.exploitable_validate_passed}, val_rej=${validation.validate_rejected_count})${callError ? ` | CALL_ERR=${callError}` : ""}${parseError ? ` | PARSE_ERR=${parseError}` : ""}`
          );
        }
      }
    }

    const manifest = {
      schema_version: 1,
      pilot_name: gt.pilot_name,
      generated_at: new Date().toISOString(),
      sevia_version: pkg.version,
      freeze_commit_sha: freezeSha,
      ci_run_url: opts.ciRunUrl || null,
      provider: opts.provider,
      model: opts.model,
      temperature: opts.temperature,
      max_tokens: opts.maxTokens,
      delay_ms: opts.delayMs,
      runs_per_arm_per_target: opts.runs,
      arms: selectedArms,
      targets: manifestTargets,
      total_runs_planned: totalCalls,
      total_runs_completed: runRecords.length,
      call_errors_count: runRecords.filter((r) => Boolean(r.call_error)).length,
      parse_errors_count: runRecords.filter((r) => Boolean(r.parse_error)).length,
    };

    const adjudicationTemplate = buildBlindAdjudicationTemplate(runRecords, preparedDirsByTarget, gt);
    fs.writeFileSync(path.join(outDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
    fs.writeFileSync(
      path.join(outDir, "adjudication-template.json"),
      JSON.stringify(adjudicationTemplate, null, 2) + "\n",
      "utf8"
    );

    const preSummary = {
      status: "ok",
      out_dir: sanitizeText(outDir, extraRoots),
      freeze_commit_sha: freezeSha,
      total_runs: runRecords.length,
      call_errors: manifest.call_errors_count,
      parse_errors: manifest.parse_errors_count,
      unique_claims_for_manual_adjudication: adjudicationTemplate.unique_claims_count,
      per_run: runRecords.map((r) => ({
        slug: r.slug,
        target: r.target_id,
        arm: r.arm,
        run: r.run,
        wall_time_ms: r.wall_time_ms,
        usage: r.usage,
        call_error: r.call_error,
        parse_error: r.parse_error,
        exploitable_total: r.validation.exploitable_total,
        exploitable_validate_passed: r.validation.exploitable_validate_passed,
        validate_rejected_total: r.validation.validate_rejected_count,
      })),
    };
    fs.writeFileSync(
      path.join(outDir, "pre-adjudication-summary.json"),
      JSON.stringify(preSummary, null, 2) + "\n",
      "utf8"
    );

    console.log(JSON.stringify(preSummary, null, 2));
  } finally {
    fs.rmSync(prepBase, { recursive: true, force: true });
  }
}

async function runPrepareOnly(opts, gt) {
  const selectedTargets = parseSelectedTargets(opts.targets, gt);
  const prepBase = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-pilot-prep-"));
  const summary = [];
  try {
    for (const targetSpec of selectedTargets) {
      const repoCache = path.join(opts.cacheDir, `${targetSpec.id}-${targetSpec.commit.slice(0, 12)}`);
      const prepDir = path.join(prepBase, targetSpec.id);
      checkoutPinnedCommit(targetSpec.repo, targetSpec.commit, repoCache);
      const prep = prepareTargetWorkspace(targetSpec, repoCache, prepDir, { assertExpectedIncluded: true });
      const prompts = buildPilotPrompts(targetSpec, prepDir);
      summary.push({
        target: targetSpec.id,
        commit: targetSpec.commit,
        included_count: prep.included_count,
        included_bytes: prep.included_bytes,
        removed_spoiler_count: prep.removed_spoiler_count,
        excluded_vendor_count: prep.excluded_vendor_count,
        user_prompt_sha256: prompts.user_prompt_sha256,
        est_tokens: {
          arm_A: prompts.est_user_tokens + prompts.arms.A.est_system_tokens,
          arm_B: prompts.est_user_tokens + prompts.arms.B.est_system_tokens,
          arm_C: prompts.est_user_tokens + prompts.arms.C.est_system_tokens,
        },
        pass1_red_flags: prompts.inventory_summary.red_flags.length,
        pass1_recommended_resources: prompts.inventory_summary.recommended_resources,
      });
    }
    console.log(JSON.stringify({ status: "ok", mode: "prepare-only", targets: summary }, null, 2));
  } finally {
    fs.rmSync(prepBase, { recursive: true, force: true });
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const gt = loadGroundTruth();
  const targetsCfg = JSON.parse(fs.readFileSync(TARGETS_PATH, "utf8"));
  const cfgErrors = validatePilotConfig(gt, targetsCfg);
  if (cfgErrors.length > 0) {
    console.error("Pilot config validation failed:");
    for (const e of cfgErrors) console.error(`  - ${e}`);
    process.exitCode = 1;
    return;
  }

  const output = { status: "ok" };
  if (opts.dryRun) {
    output.dry_run = {
      pilot_name: gt.pilot_name,
      protocol_present: fs.existsSync(PROTOCOL_PATH),
      targets: gt.targets.map((t) => ({
        id: t.id,
        platform: t.platform,
        commit: t.commit,
        expected_included_files: t.de_spoil.expected_included_files.length,
        documented_classes: t.documented_classes.length,
      })),
      total_documented_classes: gt.targets.reduce((acc, t) => acc + t.documented_classes.length, 0),
    };
  }
  if (opts.selfTest) {
    output.self_test = await runSelfTest();
  }
  if (opts.prepareOnly) {
    await runPrepareOnly(opts, gt);
    return;
  }
  if (opts.live) {
    await runLivePilot(opts, gt);
    return;
  }
  if (!opts.dryRun && !opts.selfTest) {
    console.error(
      "Usage:\n" +
        "  node tests/external/run-pass2-pilot.mjs --dry-run [--self-test]\n" +
        "  node tests/external/run-pass2-pilot.mjs --prepare-only [--target dvga|dvea|all]\n" +
        "  node tests/external/run-pass2-pilot.mjs --live --provider gemini --model gemini-3.5-flash-lite --runs 3 --delay-ms 25000"
    );
    process.exitCode = 1;
    return;
  }
  console.log(JSON.stringify(output, null, 2));
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error(`Error: ${scrubSecrets(String(err.message || err), { scrubPaths: true })}`);
    process.exitCode = 1;
  });
}
