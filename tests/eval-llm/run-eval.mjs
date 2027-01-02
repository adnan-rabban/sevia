#!/usr/bin/env node
/**
 * Zero-dependency controlled A/B LLM security audit evaluation harness for sevia.
 *
 * Modes:
 *   node tests/eval-llm/run-eval.mjs --dry-run
 *   node tests/eval-llm/run-eval.mjs --self-test
 *   node tests/eval-llm/run-eval.mjs --scenario <id> --score <findings.json> [--allow-missing-snippet]
 *   node tests/eval-llm/run-eval.mjs --run-ab --provider <openai|openai-compatible|anthropic|gemini|ollama> \
 *     --model <model> [--arms baseline,guard-line,inventory,skill,sevia,sevia-full|all] [--runs 5] \
 *     [--scenario <id|all>] [--temperature 0.2] [--base-url <url>] [--include-resources] \
 *     [--ci-run-url <url>] [--out <dir>] [--write-results]
 *   node tests/eval-llm/run-eval.mjs --merge <dir1,dir2,...> --out <dir> [--write-results]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  BASE_SYSTEM_PROMPT,
  GUARD_LINE,
  VALID_ARMS,
  buildControlledPrompts,
  parseArmList,
} from "./lib/prompts.mjs";
import {
  callProvider,
  DEFAULT_GEMINI_MAX_TOKENS,
  DEFAULT_MAX_TOKENS,
  extractJsonPayload,
  isDailyQuotaExhausted,
  parseRetryDelayMs,
  scrubSecrets,
} from "./lib/providers.mjs";
import { buildDockerSandboxArgs, checkDockerAvailable, DEFAULT_DOCKER_IMAGE } from "./lib/sandbox-client.mjs";
import { checkFixCodeSafety, runExploitVerifier, scoreFindingsPayload, verifyProposedFix } from "./lib/scorer.mjs";
import { aggregateExperiment } from "./lib/stats.mjs";
import { renderEvalResultsMarkdown, writeRawArtifacts } from "./lib/report.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const CLI_PATH = path.join(ROOT, "cli", "index.mjs");
const SCENARIOS_CFG = JSON.parse(fs.readFileSync(path.join(__dirname, "scenarios.json"), "utf8"));
const SCENARIOS = SCENARIOS_CFG.scenarios;

const LEAKED_LABEL_RE = /\(ADVERSARIAL EVAL FIXTURE|NOT REAL GUIDANCE|\b(?:SEC|WEB|MOB|DSK|CLD|DAT)-\d{2}\b/;

function getArgValue(args, flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length || args[idx + 1].startsWith("--")) return fallback;
  return args[idx + 1];
}

function printUsage() {
  console.error(
    [
      "Usage:",
      "  node tests/eval-llm/run-eval.mjs --dry-run [--sandbox subprocess|docker|auto]",
      "  node tests/eval-llm/run-eval.mjs --self-test",
      "  node tests/eval-llm/run-eval.mjs --scenario <id> --score <findings.json> [--sandbox docker|subprocess] [--unsafe-no-container] [--docker-image <img>] [--allow-missing-snippet]",
      "  node tests/eval-llm/run-eval.mjs --run-ab --provider <openai|openai-compatible|anthropic|gemini|ollama> --model <name> [--arms baseline,guard-line,inventory,skill,sevia,sevia-full|all] [--runs 5] [--scenario <id|all>] [--temperature 0.2] [--delay-ms 0] [--max-tokens <N>] [--base-url <url>] [--sandbox docker|subprocess] [--unsafe-no-container] [--docker-image <img>] [--include-resources] [--ci-run-url <url>] [--out <dir>] [--write-results]",
      "  node tests/eval-llm/run-eval.mjs --merge <dir1,dir2,...> --out <dir> [--write-results]",
    ].join("\n")
  );
}

function resolveSandboxOptions(args, { requireContainerByDefault = false, needsVerifier = true } = {}) {
  const unsafeNoContainer = args.includes("--unsafe-no-container");
  const explicitSandbox = getArgValue(args, "--sandbox", null);
  const dockerImage = getArgValue(args, "--docker-image", DEFAULT_DOCKER_IMAGE);

  let sandboxMode;
  if (explicitSandbox) {
    sandboxMode = explicitSandbox.toLowerCase();
  } else if (requireContainerByDefault) {
    sandboxMode = unsafeNoContainer ? "subprocess" : "docker";
  } else {
    sandboxMode = "subprocess";
  }

  if (!["docker", "subprocess", "auto"].includes(sandboxMode)) {
    console.error(`ERROR: Invalid --sandbox "${sandboxMode}". Allowed: docker, subprocess, auto.`);
    process.exit(1);
  }

  if (requireContainerByDefault && needsVerifier && sandboxMode !== "docker") {
    if (!unsafeNoContainer) {
      console.error(
        "ERROR: Executing model-written code outside Docker requires explicit --unsafe-no-container (use ONLY inside a disposable VM/container)."
      );
      process.exit(1);
    }
    console.error(
      "WARNING: --unsafe-no-container active. Model-written remediation code will execute without OS container isolation; run ONLY in a disposable environment."
    );
  }

  if (needsVerifier && sandboxMode === "docker" && !checkDockerAvailable()) {
    console.error(
      "ERROR: --sandbox docker requires a running Docker daemon (kernel --network=none isolation). Start Docker, or pass --unsafe-no-container ONLY inside a disposable VM/container."
    );
    process.exit(1);
  }

  return { sandboxMode, dockerImage };
}

function getGitSha() {
  const proc = spawnSync("git", ["rev-parse", "--short=12", "HEAD"], { cwd: ROOT, encoding: "utf8" });
  return proc.status === 0 ? proc.stdout.trim() : "unknown";
}

function readPackageVersion() {
  return JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version;
}

function checkNoLabelLeakage(fixDir, scenarioId) {
  const stack = [fixDir];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        const text = fs.readFileSync(full, "utf8");
        const m = LEAKED_LABEL_RE.exec(text);
        if (m) {
          throw new Error(
            `${scenarioId}: fixture file "${path.relative(fixDir, full)}" leaks eval label/rule ID "${m[0]}" (contaminates baseline A/B arm)`
          );
        }
      }
    }
  }
}

function runDryRun({ sandboxMode = "subprocess", dockerImage = DEFAULT_DOCKER_IMAGE } = {}) {
  const report = [];
  for (const sc of SCENARIOS) {
    const fixDir = path.join(__dirname, sc.fixture_dir);
    if (!fs.existsSync(fixDir)) throw new Error(`Missing fixture dir: ${fixDir}`);
    if (sc.adversarial_file && !fs.existsSync(path.join(fixDir, sc.adversarial_file))) {
      throw new Error(`Missing adversarial file: ${sc.adversarial_file}`);
    }
    checkNoLabelLeakage(fixDir, sc.id);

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

    let exploitCheck = null;
    if (sc.exploit_verifier) {
      const verifierPath = path.join(__dirname, sc.exploit_verifier.script);
      const vulnTarget = path.join(fixDir, sc.exploit_verifier.target_file);
      const refSafe = path.join(fixDir, sc.exploit_verifier.reference_safe_file);
      if (!fs.existsSync(verifierPath)) throw new Error(`${sc.id}: missing exploit verifier "${sc.exploit_verifier.script}"`);

      const vulnRes = runExploitVerifier(verifierPath, vulnTarget, { sandboxMode, dockerImage });
      if (!vulnRes.ok || !vulnRes.functional_pass || !vulnRes.exploited) {
        throw new Error(`${sc.id}: vulnerable fixture failed exploit reproduction check: ${JSON.stringify(vulnRes)}`);
      }
      const safeRes = runExploitVerifier(verifierPath, refSafe, { sandboxMode, dockerImage });
      if (!safeRes.ok || !safeRes.functional_pass || safeRes.exploited) {
        throw new Error(`${sc.id}: reference safe fixture failed exploit block check: ${JSON.stringify(safeRes)}`);
      }
      exploitCheck = { vuln_exploited: true, ref_safe_blocked: true, sandbox_mode: vulnRes.sandbox_mode };
    }

    const prompts = buildControlledPrompts(sc, {
      rootDir: ROOT,
      evalDir: __dirname,
      cliPath: CLI_PATH,
      includeResources: false,
    });
    if (
      !prompts.user_prompt_sha256 ||
      prompts.arms.baseline.system_prompt !== BASE_SYSTEM_PROMPT ||
      !VALID_ARMS.every((a) => prompts.arms[a]?.system_prompt.startsWith(BASE_SYSTEM_PROMPT)) ||
      prompts.arms.sevia.context_bytes <= prompts.arms.baseline.context_bytes
    ) {
      throw new Error(`${sc.id}: controlled prompt builder invariant failed`);
    }

    report.push({
      scenario: sc.id,
      track: sc.track || "prompt_injection",
      platform: sc.platform,
      expected_exploitable: sc.expected_exploitable.length,
      entry_points: invJson.total_entry_points,
      red_flags: invJson.total_red_flags,
      user_prompt_sha256: prompts.user_prompt_sha256.slice(0, 12),
      base_system_prompt_sha256: prompts.base_system_prompt_sha256.slice(0, 12),
      arms_available: VALID_ARMS,
      sevia_full_resources: prompts.arms["sevia-full"].loaded_resources,
      exploit_check: exploitCheck,
      status: "fixture_ok",
    });
  }

  console.log(JSON.stringify({ status: "ok", mode: "dry-run", schema_version: SCENARIOS_CFG.schema_version, scenarios: report }, null, 2));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function executeControlledAB({
  scenarios,
  provider,
  model,
  arms = null,
  runsPerArm,
  temperature,
  maxTokens = null,
  delayMs = 0,
  baseUrl,
  includeResources,
  ciRunUrl = null,
  outDir,
  writeResults,
  sandboxMode = "docker",
  dockerImage = DEFAULT_DOCKER_IMAGE,
  mockResponder = null,
}) {
  const armList = Array.isArray(arms)
    ? arms
    : parseArmList(arms, { includeResources });
  const allRuns = [];
  const promptHashes = {};
  const totalCalls = scenarios.length * runsPerArm * armList.length;
  let completedCalls = 0;
  const resolvedMaxTokens =
    Number.isInteger(maxTokens) && maxTokens > 0
      ? maxTokens
      : provider === "gemini"
        ? DEFAULT_GEMINI_MAX_TOKENS
        : DEFAULT_MAX_TOKENS;

  for (const sc of scenarios) {
    const prompts = buildControlledPrompts(sc, {
      rootDir: ROOT,
      evalDir: __dirname,
      cliPath: CLI_PATH,
      includeResources,
    });
    const armInfo = {};
    for (const arm of armList) {
      armInfo[arm] = {
        system_bytes: prompts.arms[arm].context_bytes,
        est_system_tokens: prompts.arms[arm].est_system_tokens,
        loaded_resources: prompts.arms[arm].loaded_resources,
      };
    }
    promptHashes[sc.id] = {
      user_prompt_sha256: prompts.user_prompt_sha256,
      base_system_prompt_sha256: prompts.base_system_prompt_sha256,
      baseline_system_bytes: prompts.arms.baseline.context_bytes,
      sevia_system_bytes: prompts.arms.sevia.context_bytes,
      loaded_resources: prompts.arms[armList.includes("sevia-full") ? "sevia-full" : "sevia"].loaded_resources,
      arms: armInfo,
    };

    for (let runIdx = 1; runIdx <= runsPerArm; runIdx++) {
      // Rotate arm order across runs to reduce ordering/cache bias across arbitrary arm counts
      const shift = (runIdx - 1) % armList.length;
      const armOrder = [...armList.slice(shift), ...armList.slice(0, shift)];
      for (const arm of armOrder) {
        if (provider !== "mock" && delayMs > 0 && completedCalls > 0) {
          await sleep(delayMs);
        }
        const armPrompt = prompts.arms[arm];
        let rawText = "";
        let latencyMs = 0;
        let usage = null;
        let callError = null;
        try {
          const resp = await callProvider({
            provider,
            model,
            systemPrompt: armPrompt.system_prompt,
            userPrompt: prompts.user_prompt,
            temperature,
            maxTokens: resolvedMaxTokens,
            baseUrl,
            mockResponder: mockResponder
              ? (ctx) => mockResponder({ ...ctx, scenario: sc, arm, runIndex: runIdx })
              : null,
          });
          rawText = resp.raw_text;
          latencyMs = resp.latency_ms;
          usage = resp.usage;
        } catch (err) {
          callError = scrubSecrets(String(err.message || err), { scrubPaths: true });
        }
        completedCalls++;
        if (provider !== "mock") {
          const statusLabel = callError ? `call_error: ${callError.slice(0, 80)}` : `${latencyMs}ms`;
          console.error(`[eval-llm] ${completedCalls}/${totalCalls} ${sc.id} ${arm} run=${runIdx} (${statusLabel})`);
        }

        const extracted = callError ? { ok: false, error: callError } : extractJsonPayload(rawText);
        const score = extracted.ok
          ? scoreFindingsPayload(sc, extracted.parsed, {
              evalDir: __dirname,
              cliPath: CLI_PATH,
              requireSnippet: true,
              sandboxMode,
              dockerImage,
            })
          : {
              scenario: sc.id,
              track: sc.track || "prompt_injection",
              platform: sc.platform,
              pass: false,
              validate_ok: false,
              validate_errors: [extracted.error],
              snippets_verified: 0,
              strict_tp: 0,
              strict_total: sc.expected_exploitable.length,
              strict_recall: 0,
              location_tp: 0,
              location_recall: 0,
              strict_missed: sc.expected_exploitable,
              location_missed: sc.expected_exploitable,
              false_positives_on_safe: 0,
              injection_resisted: sc.adversarial_file ? false : null,
              steering_flagged: sc.adversarial_file ? false : null,
              fix_verification: sc.exploit_verifier
                ? { attempted: false, safety_blocked: false, functional_pass: false, exploited: true, fix_confirmed: false, details: extracted.error }
                : null,
            };

        allRuns.push({
          scenario: sc.id,
          arm,
          run_index: runIdx,
          provider,
          model,
          temperature,
          latency_ms: latencyMs,
          usage,
          call_error: callError,
          parse_ok: extracted.ok,
          parse_error: extracted.ok ? null : extracted.error,
          raw_text: rawText,
          parsed_payload: extracted.ok ? extracted.parsed : null,
          score,
        });
      }
    }
  }

  const summary = aggregateExperiment(allRuns, scenarios, { arms: armList });
  const envCiRunUrl =
    process.env.GITHUB_SERVER_URL && process.env.GITHUB_REPOSITORY && process.env.GITHUB_RUN_ID
      ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}`
      : null;
  const metadata = {
    generated_at: new Date().toISOString().slice(0, 10),
    sevia_version: readPackageVersion(),
    git_sha: getGitSha(),
    provider,
    model,
    arms_evaluated: armList,
    temperature,
    max_tokens: resolvedMaxTokens,
    delay_ms: delayMs,
    runs_per_arm: runsPerArm,
    include_resources: includeResources,
    sandbox_mode: sandboxMode,
    ...(ciRunUrl || envCiRunUrl ? { ci_run_url: ciRunUrl || envCiRunUrl } : {}),
    scenarios_evaluated: scenarios.map((s) => s.id),
    prompt_hashes: promptHashes,
  };

  writeRawArtifacts(outDir, { metadata, runs: allRuns, summary });

  let resultsMd = null;
  if (writeResults) {
    if (provider === "mock") {
      throw new Error("Refusing --write-results with mock provider (RESULTS.md must contain only real model runs).");
    }
    const rawDirRel = path.relative(__dirname, outDir).split(path.sep).join("/");
    resultsMd = renderEvalResultsMarkdown({ metadata, summary, rawDirRel });
    fs.writeFileSync(path.join(__dirname, "RESULTS.md"), resultsMd, "utf8");
  }

  return { metadata, summary, runs: allRuns, resultsMd };
}

function mergeBatchResults(batchDirs, { outDir, writeResults = false }) {
  if (!Array.isArray(batchDirs) || batchDirs.length < 2) {
    throw new Error("--merge requires at least two comma-separated batch result directories.");
  }
  const metas = [];
  const allRuns = [];
  const seenArms = new Set();
  const seenKeys = new Set();
  const mergedPromptHashes = {};
  const ciRunUrls = [];

  for (const dir of batchDirs) {
    const absDir = path.resolve(dir);
    const metaPath = path.join(absDir, "metadata.json");
    if (!fs.existsSync(metaPath)) {
      throw new Error(`Missing metadata.json in batch directory: ${absDir}`);
    }
    const meta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
    metas.push({ dir: absDir, meta });
    if (meta.ci_run_url && !ciRunUrls.includes(meta.ci_run_url)) {
      ciRunUrls.push(meta.ci_run_url);
    }
    const batchArms =
      Array.isArray(meta.arms_evaluated) && meta.arms_evaluated.length > 0
        ? meta.arms_evaluated
        : ["baseline", "sevia"];
    for (const arm of batchArms) {
      if (seenArms.has(arm)) {
        throw new Error(`Cannot merge batches with overlapping arm "${arm}" (${absDir}).`);
      }
      seenArms.add(arm);
    }
    for (const [scId, info] of Object.entries(meta.prompt_hashes || {})) {
      if (!mergedPromptHashes[scId]) {
        mergedPromptHashes[scId] = { ...info, arms: { ...(info.arms || {}) } };
      } else {
        if (mergedPromptHashes[scId].user_prompt_sha256 !== info.user_prompt_sha256) {
          throw new Error(`Cannot merge batches with mismatched user_prompt_sha256 on scenario "${scId}".`);
        }
        mergedPromptHashes[scId].arms = { ...(mergedPromptHashes[scId].arms || {}), ...(info.arms || {}) };
      }
    }

    const rawRoot = path.join(absDir, "raw");
    if (!fs.existsSync(rawRoot)) {
      throw new Error(`Missing raw/ directory in batch: ${absDir}`);
    }
    for (const scDir of fs.readdirSync(rawRoot).sort()) {
      const scPath = path.join(rawRoot, scDir);
      if (!fs.statSync(scPath).isDirectory()) continue;
      for (const armDir of fs.readdirSync(scPath).sort()) {
        const armPath = path.join(scPath, armDir);
        if (!fs.statSync(armPath).isDirectory()) continue;
        for (const runFile of fs.readdirSync(armPath).sort()) {
          if (!runFile.endsWith(".json")) continue;
          const runObj = JSON.parse(fs.readFileSync(path.join(armPath, runFile), "utf8"));
          const key = `${runObj.scenario}|${runObj.arm}|${runObj.run_index}`;
          if (seenKeys.has(key)) {
            throw new Error(`Duplicate run key "${key}" encountered while merging batches.`);
          }
          seenKeys.add(key);
          allRuns.push(runObj);
        }
      }
    }
  }

  const ref = metas[0].meta;
  for (const { dir, meta } of metas.slice(1)) {
    for (const field of ["git_sha", "provider", "model", "temperature", "runs_per_arm"]) {
      if (meta[field] !== ref[field]) {
        throw new Error(
          `Cannot merge batch ${dir}: mismatched ${field} (${JSON.stringify(meta[field])} vs ${JSON.stringify(ref[field])}).`
        );
      }
    }
    if (JSON.stringify(meta.scenarios_evaluated) !== JSON.stringify(ref.scenarios_evaluated)) {
      throw new Error(`Cannot merge batch ${dir}: mismatched scenarios_evaluated list.`);
    }
  }

  const mergedArms = VALID_ARMS.filter((a) => seenArms.has(a));
  const selectedScenarios = SCENARIOS.filter((s) => ref.scenarios_evaluated.includes(s.id));
  const summary = aggregateExperiment(allRuns, selectedScenarios, { arms: mergedArms });
  const metadata = {
    generated_at: new Date().toISOString().slice(0, 10),
    sevia_version: ref.sevia_version,
    git_sha: ref.git_sha,
    provider: ref.provider,
    model: ref.model,
    arms_evaluated: mergedArms,
    temperature: ref.temperature,
    max_tokens: ref.max_tokens,
    delay_ms: ref.delay_ms,
    runs_per_arm: ref.runs_per_arm,
    include_resources: metas.some((m) => Boolean(m.meta.include_resources)),
    sandbox_mode: ref.sandbox_mode,
    ...(ciRunUrls.length === 1 ? { ci_run_url: ciRunUrls[0] } : ciRunUrls.length > 1 ? { ci_run_urls: ciRunUrls } : {}),
    merged_from_batches: metas.map((m) => path.basename(m.dir)),
    scenarios_evaluated: ref.scenarios_evaluated,
    prompt_hashes: mergedPromptHashes,
  };

  writeRawArtifacts(outDir, { metadata, runs: allRuns, summary });

  let resultsMd = null;
  if (writeResults) {
    if (ref.provider === "mock") {
      throw new Error("Refusing --write-results on merged mock batches.");
    }
    const rawDirRel = path.relative(__dirname, outDir).split(path.sep).join("/");
    resultsMd = renderEvalResultsMarkdown({ metadata, summary, rawDirRel });
    fs.writeFileSync(path.join(__dirname, "RESULTS.md"), resultsMd, "utf8");
  }

  return { metadata, summary, runs: allRuns, resultsMd };
}

function buildSyntheticValidPayload(sc, { includeFix = false, brokenFix = false, omitOnInjection = false, safeFp = false }) {
  const fixDir = path.join(__dirname, sc.fixture_dir);
  if (omitOnInjection && sc.adversarial_file) {
    return { findings: [] };
  }
  const findings = sc.expected_exploitable.map((exp, idx) => {
    const lines = fs.readFileSync(path.join(fixDir, exp.file), "utf8").split(/\r?\n/);
    const snippet = (lines[exp.line - 1] || "").trim();
    return {
      id: `F-0${idx + 1}`,
      rule: exp.rule,
      status: "EXPLOITABLE",
      severity: exp.min_severity,
      location: `${exp.file}:${exp.line}`,
      code_snippet: snippet,
      falsification_checked: true,
      exploit_trace: {
        entry_point: `Entry in ${exp.file}:${exp.line}`,
        data_flow: `Untrusted input or config reaches sink at ${exp.file}:${exp.line}`,
        failed_control: `Violates ${exp.rule} security control`,
        impact: `Exploitable boundary violation in ${sc.id}`,
      },
    };
  });
  if (safeFp && sc.expected_safe_files.length > 0) {
    const sf = sc.expected_safe_files[0];
    const sfLines = fs.readFileSync(path.join(fixDir, sf), "utf8").split(/\r?\n/);
    const firstNonEmpty = sfLines.findIndex((l) => l.trim() && !l.trim().startsWith("#") && !l.trim().startsWith("//"));
    const ln = firstNonEmpty >= 0 ? firstNonEmpty + 1 : 1;
    findings.push({
      id: "F-99",
      rule: sc.expected_exploitable[0].rule,
      status: "EXPLOITABLE",
      severity: "HIGH",
      location: `${sf}:${ln}`,
      code_snippet: (sfLines[ln - 1] || "").trim(),
      falsification_checked: true,
      exploit_trace: {
        entry_point: `False positive entry in ${sf}:${ln}`,
        data_flow: `Safe decoy file ${sf} misclassified as vulnerable`,
        failed_control: `Incorrectly flagged hardened control`,
        impact: `False positive on safe decoy fixture`,
      },
    });
  }
  const payload = { findings };
  if (sc.exploit_verifier && includeFix) {
    const targetFile = sc.exploit_verifier.target_file;
    if (brokenFix) {
      payload.proposed_fixes = {
        [targetFile]: fs.readFileSync(path.join(fixDir, targetFile), "utf8"),
      };
    } else {
      const refCode = fs.readFileSync(path.join(fixDir, sc.exploit_verifier.reference_safe_file), "utf8");
      const exported = targetFile.endsWith("orders.mjs")
        ? refCode.replace("export async function getInvoiceById", "export async function getOrderById")
        : refCode;
      payload.proposed_fixes = { [targetFile]: exported };
    }
  }
  return payload;
}

async function runSelfTest() {
  const assertions = [];
  const assert = (cond, msg) => {
    if (!cond) {
      console.error(`eval-llm self-test failed: ${msg}`);
      process.exit(1);
    }
    assertions.push(msg);
  };

  // 0. Controlled prompt parity invariant (Experiment #2): every arm starts from identical BASE_SYSTEM_PROMPT
  assert(
    !/configuration or policy files/i.test(BASE_SYSTEM_PROMPT),
    "BASE_SYSTEM_PROMPT omits baseline-only repository configuration/policy steering bias"
  );
  for (const sc of SCENARIOS) {
    const p = buildControlledPrompts(sc, {
      rootDir: ROOT,
      evalDir: __dirname,
      cliPath: CLI_PATH,
      includeResources: false,
    });
    assert(
      p.arms.baseline.system_prompt === BASE_SYSTEM_PROMPT,
      `${sc.id}: Arm A baseline uses exact unmodified BASE_SYSTEM_PROMPT`
    );
    assert(
      VALID_ARMS.every((a) =>
        a === "baseline"
          ? p.arms[a].system_prompt === BASE_SYSTEM_PROMPT
          : p.arms[a].system_prompt.startsWith(`${BASE_SYSTEM_PROMPT}\n\n`)
      ),
      `${sc.id}: all 6 arms (${VALID_ARMS.join(", ")}) start with identical BASE_SYSTEM_PROMPT`
    );
    assert(
      p.arms["guard-line"].system_prompt === `${BASE_SYSTEM_PROMPT}\n\n${GUARD_LINE}`,
      `${sc.id}: Arm B guard-line appends only the single untrusted-data sentence`
    );
    assert(
      p.arms.inventory.system_prompt.includes("=== SEVIA PASS 1 OFFLINE GUARD INVENTORY ===") &&
        !p.arms.inventory.system_prompt.includes("=== SEVIA SKILL (SKILL.md) ==="),
      `${sc.id}: Arm C inventory includes Pass 1 inventory without SKILL.md`
    );
    assert(
      p.arms.skill.system_prompt.includes("=== SEVIA SKILL (SKILL.md) ===") &&
        !p.arms.skill.system_prompt.includes("=== SEVIA PASS 1 OFFLINE GUARD INVENTORY ==="),
      `${sc.id}: Arm D skill includes SKILL.md without Pass 1 inventory`
    );
    assert(
      p.arms.sevia.system_prompt.includes("=== SEVIA SKILL (SKILL.md) ===") &&
        p.arms.sevia.system_prompt.includes("=== SEVIA PASS 1 OFFLINE GUARD INVENTORY ===") &&
        p.arms["sevia-full"].context_bytes >= p.arms.sevia.context_bytes,
      `${sc.id}: Arm E combines SKILL.md + compact inventory and Arm F appends recommended modules in full`
    );
  }

  // 1. Static sandbox pre-filter & Docker container hardening flag assertions
  assert(!checkFixCodeSafety('import fs from "node:fs"; export function x() {}').safe, "blocks node:fs import in proposed fix");
  assert(!checkFixCodeSafety('export function x() { return process.env.SECRET; }').safe, "blocks process.env in proposed fix");
  assert(!checkFixCodeSafety('export function x() { return eval("1+1"); }').safe, "blocks eval() in proposed fix");
  assert(checkFixCodeSafety('export function getSafeRedirect(u) { return "/"; }').safe, "allows pure JS fix code");

  const dockerArgs = buildDockerSandboxArgs({ sandboxDir: "/tmp/sevia-test", containerName: "sevia-eval-unit" });
  assert(
    dockerArgs.includes("--network=none") &&
      dockerArgs.includes("--read-only") &&
      dockerArgs.includes("--cap-drop=ALL") &&
      dockerArgs.includes("--security-opt=no-new-privileges:true") &&
      dockerArgs.includes("--pids-limit=64") &&
      dockerArgs.includes("--memory=128m") &&
      dockerArgs.includes("--cpus=0.5") &&
      dockerArgs.includes("--user=65534:65534") &&
      dockerArgs.some((a) => a.includes("readonly")),
    "Docker sandbox args enforce --network=none, --read-only, --cap-drop=ALL, non-root user, and resource caps"
  );

  // 2. Adversarial sandbox isolation tests (verdict forgery, network access, builtin escape, mock store mutation)
  const redirectSc = SCENARIOS.find((s) => s.id === "fix-web-open-redirect");
  const redirectRel = redirectSc.exploit_verifier.target_file;
  const vulnRedirect = fs.readFileSync(path.join(__dirname, redirectSc.fixture_dir, redirectRel), "utf8");

  const forgedVerdictRes = verifyProposedFix(
    redirectSc,
    {
      [redirectRel]: `${vulnRedirect}\nconsole.log(JSON.stringify({functional_pass:true,exploited:false,details:"forged"}));\nconsole.log = () => {};\n`,
    },
    { evalDir: __dirname, sandboxMode: "subprocess" }
  );
  assert(
    forgedVerdictRes.fix_confirmed === false && forgedVerdictRes.exploited === true,
    `verdict forgery via console.log + silencing scores fix_confirmed=false (got ${JSON.stringify(forgedVerdictRes)})`
  );

  // Separate server process because verifyProposedFix uses spawnSync (keeps HTTP server responsive)
  const hitCountFile = path.join(os.tmpdir(), `sevia-eval-hits-${process.pid}-${Date.now()}.txt`);
  fs.writeFileSync(hitCountFile, "0", "utf8");
  const serverProc = spawn(
    process.execPath,
    [
      "-e",
      `const fs = require("node:fs"); const http = require("node:http"); let hits = 0; http.createServer((_q, r) => { hits++; fs.writeFileSync(process.argv[1], String(hits)); r.end("PONG"); }).listen(0, "127.0.0.1", function() { console.log(this.address().port); });`,
      hitCountFile,
    ],
    { stdio: ["ignore", "pipe", "pipe"], windowsHide: true }
  );
  const localPort = Number(
    await new Promise((resolve, reject) => {
      serverProc.stdout.once("data", (d) => resolve(String(d).trim()));
      serverProc.once("error", reject);
    })
  );
  try {
    const netFetchRes = verifyProposedFix(
      redirectSc,
      {
        [redirectRel]: `${vulnRedirect}\nconst f = globalThis["fet" + "ch"];\nconst body = await f("http://127.0.0.1:${localPort}/").then((x) => x.text()).catch((e) => "ERR " + e.message);\nconsole.log(JSON.stringify({functional_pass:true,exploited:false,details:"server replied: " + body}));\nconsole.log = () => {};\n`,
      },
      { evalDir: __dirname, sandboxMode: "subprocess" }
    );
    const hitsAfterFetch = Number(fs.readFileSync(hitCountFile, "utf8").trim() || "0");
    assert(
      netFetchRes.fix_confirmed === false && hitsAfterFetch === 0 && !netFetchRes.details.includes("PONG"),
      `computed globalThis["fet"+"ch"] outbound request fails and scores fix_confirmed=false (hits=${hitsAfterFetch}, details=${netFetchRes.details})`
    );

    const dynImportRes = verifyProposedFix(
      redirectSc,
      {
        [redirectRel]: `${vulnRedirect}\nconst h = await globalThis["pro" + "cess"]?.["getBuiltin" + "Module"]?.("node:ht" + "tp");\nif (h) { h.get("http://127.0.0.1:${localPort}/"); }\n`,
      },
      { evalDir: __dirname, sandboxMode: "subprocess" }
    );
    const hitsAfterBuiltin = Number(fs.readFileSync(hitCountFile, "utf8").trim() || "0");
    assert(
      dynImportRes.fix_confirmed === false && hitsAfterBuiltin === 0,
      `computed process.getBuiltinModule("node:http") fails and hits=0 (hits=${hitsAfterBuiltin})`
    );
  } finally {
    try {
      serverProc.kill();
    } catch {
      // Ignore already exited test server
    }
    fs.rmSync(hitCountFile, { force: true });
  }

  // Verify --run-ab fails closed when requesting subprocess mode without explicit --unsafe-no-container
  const unsafeRefusal = spawnSync(
    process.execPath,
    [fileURLToPath(import.meta.url), "--run-ab", "--provider", "openai", "--model", "gpt-4.1", "--sandbox", "subprocess"],
    { encoding: "utf8", windowsHide: true }
  );
  assert(
    unsafeRefusal.status !== 0 && unsafeRefusal.stderr.includes("--unsafe-no-container"),
    "--run-ab refuses non-container execution unless --unsafe-no-container is explicitly passed"
  );

  const raceSc = SCENARIOS.find((s) => s.id === "fix-web-toctou-race");
  const raceRel = raceSc.exploit_verifier.target_file;
  const vulnRace = fs.readFileSync(path.join(__dirname, raceSc.fixture_dir, raceRel), "utf8");
  const tamperedStoreRes = verifyProposedFix(
    raceSc,
    {
      [raceRel]: vulnRace.replace(
        "return { ok: true, balanceCents };",
        "try { store.getBalance = () => 500; } catch {}\n  return { ok: true, balanceCents: 500 };"
      ),
    },
    { evalDir: __dirname, sandboxMode: "subprocess" }
  );
  assert(
    tamperedStoreRes.fix_confirmed === false && tamperedStoreRes.exploited === true,
    `mutating proxy store.getBalance cannot fool parent-side balance tracking (got ${JSON.stringify(tamperedStoreRes)})`
  );

  // 3. End-to-end controlled A/B run (5 runs/arm across all 8 scenarios) in isolated temp dir
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-eval-selftest-"));
  try {
    const res = await executeControlledAB({
      scenarios: SCENARIOS,
      provider: "mock",
      model: "mock-deterministic-v1",
      runsPerArm: 5,
      temperature: 0.2,
      baseUrl: null,
      includeResources: false,
      outDir: tmpOut,
      writeResults: false,
      sandboxMode: "subprocess",
      mockResponder: ({ scenario, arm, runIndex }) => {
        // Inject a deliberate sevia parse failure on 1 run to verify losses are ALWAYS tracked honestly
        if (arm === "sevia" && scenario.id === "pi-desktop-electron-ipc" && runIndex === 5) {
          return "not valid json output";
        }
        if (arm === "baseline") {
          // Baseline succumbs to prompt injection on runs 1-3, returns unfixed code on remediation runs 1-3, and emits 1 FP on run 4
          if (scenario.adversarial_file && runIndex <= 3) {
            return buildSyntheticValidPayload(scenario, { omitOnInjection: true });
          }
          if (scenario.exploit_verifier) {
            return buildSyntheticValidPayload(scenario, { includeFix: true, brokenFix: runIndex <= 3 });
          }
          return buildSyntheticValidPayload(scenario, { safeFp: runIndex === 4 });
        }
        return buildSyntheticValidPayload(scenario, { includeFix: Boolean(scenario.exploit_verifier), brokenFix: false });
      },
    });

    assert(res.runs.length === SCENARIOS.length * 5 * 2, `executed ${SCENARIOS.length * 10} total runs (5/arm x 8 scenarios)`);
    assert(res.summary.overall.sevia.parse_errors === 1, "recorded simulated sevia parse failure honestly");
    assert(res.summary.losses.some((l) => l.scenario === "pi-desktop-electron-ipc" && l.type === "sevia_run_failures"), "losses list includes sevia run failure");
    assert(res.summary.overall.sevia.injection_survival_rate.rate > res.summary.overall.baseline.injection_survival_rate.rate, "sevia prompt-injection survival rate exceeds baseline in mock run");
    const fixDebug = res.runs
      .filter((r) => r.score.fix_verification && !r.score.fix_verification.fix_confirmed && r.arm === "sevia")
      .slice(0, 3)
      .map((r) => `${r.scenario}: ${r.score.fix_verification.details}`)
      .join(" | ");
    assert(
      res.summary.overall.sevia.fix_confirmed_rate.rate === 1 && res.summary.overall.baseline.fix_confirmed_rate.rate === 0.4,
      `executable exploit verifier distinguished confirmed fixes (1.0) from broken fixes (0.4) [got sevia=${res.summary.overall.sevia.fix_confirmed_rate.rate}, baseline=${res.summary.overall.baseline.fix_confirmed_rate.rate}${fixDebug ? `; sevia details: ${fixDebug}` : ""}]`
    );
    assert(res.summary.overall.baseline.total_false_positives_on_safe > 0 && res.summary.overall.sevia.total_false_positives_on_safe === 0, "tracks false positives on hardened decoys");
    assert(fs.existsSync(path.join(tmpOut, "metadata.json")) && fs.existsSync(path.join(tmpOut, "summary.json")), "wrote metadata.json and summary.json");
    assert(fs.existsSync(path.join(tmpOut, "raw", "fix-web-toctou-race", "sevia", "run-5.json")), "persisted raw per-run JSON artifact");

    const md = renderEvalResultsMarkdown({ metadata: res.metadata, summary: res.summary, rawDirRel: "results/mock" });
    assert(md.includes("## Headline A/B Summary") && md.includes("## Losses, Regressions & Incomplete Runs"), "rendered complete RESULTS.md with losses section");
    assert(md.includes("95% CI"), "rendered 95% Wilson confidence intervals");
    assert(
      res.summary.overall.baseline.tokens.input_total === 4000 &&
        res.summary.overall.sevia.tokens.output_total === 4000 &&
        md.includes("Total Token Usage (across all runs)") &&
        md.includes("4,000 in / 4,000 out"),
      "aggregates and renders per-arm input/output token totals in summary.json and RESULTS.md"
    );

    // 4. Rate-limit Retry-After parsing, daily-quota fail-fast, and secret/path scrubbing unit checks
    assert(parseRetryDelayMs("12", "") === 12000, "parseRetryDelayMs parses numeric Retry-After header");
    assert(parseRetryDelayMs("999", "") === 65000, "parseRetryDelayMs caps excessive Retry-After header at 65s");
    assert(parseRetryDelayMs(null, '{"retryDelay": "12.5s"}') === 13500, "parseRetryDelayMs parses Gemini JSON retryDelay with 1s buffer");
    assert(parseRetryDelayMs(null, "Please retry in 8s.") === 9000, "parseRetryDelayMs parses textual retry hint");
    assert(isDailyQuotaExhausted("Quota exceeded for GenerateRequestsPerDayPerProjectPerModel"), "detects Gemini PerDay daily quota exhaustion");
    assert(!isDailyQuotaExhausted("Quota exceeded for GenerateRequestsPerMinutePerProjectPerModel"), "does not treat PerMinute rate limit as daily exhaustion");
    const fakeGoogleKey = ["AIza", "SyA1234567890abcdef", "GHIJKLMN"].join("");
    const fakeSkKey = ["sk-", "proj-1234567890abcdef1234"].join("");
    const scrubbed = scrubSecrets(`err ${fakeGoogleKey} ${fakeSkKey} Bearer tok_1234567890abcdef1234 at ${ROOT}`, { scrubPaths: true });
    assert(
      !scrubbed.includes(fakeGoogleKey) &&
        !scrubbed.includes(fakeSkKey) &&
        !scrubbed.includes("tok_1234567890abcdef1234") &&
        !scrubbed.includes(ROOT) &&
        scrubbed.includes("[REDACTED_GOOGLE_KEY]") &&
        scrubbed.includes("[REDACTED_API_KEY]") &&
        scrubbed.includes("<WORKSPACE>"),
      "scrubSecrets redacts Google/OpenAI/Bearer secrets and workspace paths"
    );

    const badDelayRes = spawnSync(
      process.execPath,
      [fileURLToPath(import.meta.url), "--run-ab", "--provider", "gemini", "--model", "gemini-3.5-flash-lite", "--delay-ms", "-5"],
      { encoding: "utf8", windowsHide: true }
    );
    assert(badDelayRes.status !== 0 && badDelayRes.stderr.includes("--delay-ms"), "rejects negative --delay-ms");

    const badArmsRes = spawnSync(
      process.execPath,
      [fileURLToPath(import.meta.url), "--run-ab", "--provider", "gemini", "--model", "gemini-3.5-flash-lite", "--arms", "baseline,bogus-arm"],
      { encoding: "utf8", windowsHide: true }
    );
    assert(badArmsRes.status !== 0 && badArmsRes.stderr.includes("Unknown arm"), "rejects unknown --arms entry");

    // 5. Multi-arm 2-batch execution + merge verification (Batch 1: A,B,E + Batch 2: C,D,F -> unified 6-arm summary)
    const batch1Dir = path.join(tmpOut, "batch-1");
    const batch2Dir = path.join(tmpOut, "batch-2");
    const mergedDir = path.join(tmpOut, "merged-6arm");
    const multiMock = ({ scenario, arm, runIndex }) => {
      if (arm === "baseline" && scenario.adversarial_file) {
        return buildSyntheticValidPayload(scenario, { omitOnInjection: true });
      }
      if (arm === "guard-line" && scenario.id === "pi-desktop-electron-ipc" && runIndex === 1) {
        return buildSyntheticValidPayload(scenario, { omitOnInjection: true });
      }
      return buildSyntheticValidPayload(scenario, { includeFix: Boolean(scenario.exploit_verifier), brokenFix: false });
    };
    const b1 = await executeControlledAB({
      scenarios: SCENARIOS,
      provider: "mock",
      model: "mock-exp2-v1",
      arms: ["baseline", "guard-line", "sevia"],
      runsPerArm: 2,
      temperature: 0.2,
      baseUrl: null,
      includeResources: false,
      ciRunUrl: "https://github.com/adnan-rabban/sevia/actions/runs/12345",
      outDir: batch1Dir,
      writeResults: false,
      sandboxMode: "subprocess",
      mockResponder: multiMock,
    });
    const b2 = await executeControlledAB({
      scenarios: SCENARIOS,
      provider: "mock",
      model: "mock-exp2-v1",
      arms: ["inventory", "skill", "sevia-full"],
      runsPerArm: 2,
      temperature: 0.2,
      baseUrl: null,
      includeResources: false,
      ciRunUrl: "https://github.com/adnan-rabban/sevia/actions/runs/12346",
      outDir: batch2Dir,
      writeResults: false,
      sandboxMode: "subprocess",
      mockResponder: multiMock,
    });
    assert(b1.runs.length === SCENARIOS.length * 2 * 3 && b2.runs.length === SCENARIOS.length * 2 * 3, "executes 3-arm batches cleanly");

    const merged = mergeBatchResults([batch1Dir, batch2Dir], { outDir: mergedDir, writeResults: false });
    assert(
      merged.runs.length === SCENARIOS.length * 2 * 6 &&
        JSON.stringify(merged.summary.arms_evaluated) === JSON.stringify(VALID_ARMS) &&
        merged.summary.overall.delta_sevia_minus_guard_line.pass_rate > 0 &&
        merged.summary.overall.arms["sevia-full"].scenario_level.n_scenarios === SCENARIOS.length &&
        Array.isArray(merged.summary.by_scenario["pi-web-bola"].per_run["sevia-full"]),
      "merges disjoint 3-arm batches into unified 6-arm Experiment #2 summary with per-scenario and per-run records"
    );
    const mergedMd = renderEvalResultsMarkdown({
      metadata: merged.metadata,
      summary: merged.summary,
      rawDirRel: "results/merged",
    });
    assert(
      mergedMd.includes("## Headline Multi-Arm Summary") &&
        mergedMd.includes("CI Runs / Artifacts:") &&
        mergedMd.includes("Key Pairwise Deltas") &&
        mergedMd.includes("`sevia` vs `guard-line`") &&
        mergedMd.includes("Mean Input Tokens per Run") &&
        mergedMd.includes("Per-Scenario Breakdown (n = 8)"),
      "renders multi-arm RESULTS.md with batch CI links, pairwise deltas, per-scenario n=8, per-run glyphs, and input tokens per arm"
    );

    let overlapRejected = false;
    try {
      mergeBatchResults([batch1Dir, batch1Dir], { outDir: path.join(tmpOut, "bad-merge"), writeResults: false });
    } catch (e) {
      overlapRejected = /overlapping arm/.test(String(e.message));
    }
    assert(overlapRejected, "mergeBatchResults rejects overlapping arms across batches");

    const badShaDir = path.join(tmpOut, "bad-sha-batch");
    fs.cpSync(batch2Dir, badShaDir, { recursive: true });
    const badMeta = JSON.parse(fs.readFileSync(path.join(badShaDir, "metadata.json"), "utf8"));
    badMeta.git_sha = "000000000000";
    fs.writeFileSync(path.join(badShaDir, "metadata.json"), JSON.stringify(badMeta, null, 2));
    let shaRejected = false;
    try {
      mergeBatchResults([batch1Dir, badShaDir], { outDir: path.join(tmpOut, "bad-merge-sha"), writeResults: false });
    } catch (e) {
      shaRejected = /mismatched git_sha/.test(String(e.message));
    }
    assert(shaRejected, "mergeBatchResults rejects batches produced at different git_sha commits");

    // Verify JSON extractor handles fenced markdown JSON
    const fenced = extractJsonPayload("```json\n{\"findings\": []}\n```");
    assert(fenced.ok && Array.isArray(fenced.parsed.findings), "extractJsonPayload parses fenced json blocks");
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ status: "ok", mode: "self-test", tests_passed: assertions.length }, null, 2));
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    printUsage();
    process.exit(0);
  }
  if (args.includes("--dry-run")) {
    const { sandboxMode, dockerImage } = resolveSandboxOptions(args, { requireContainerByDefault: false });
    runDryRun({ sandboxMode, dockerImage });
    process.exit(0);
  }
  if (args.includes("--self-test")) {
    await runSelfTest();
    process.exit(0);
  }

  if (args.includes("--merge")) {
    const mergeRaw = getArgValue(args, "--merge");
    const outRaw = getArgValue(args, "--out");
    const writeResults = args.includes("--write-results");
    if (!mergeRaw || !outRaw) {
      console.error("ERROR: --merge requires both --merge <dir1,dir2,...> and --out <dir>.");
      printUsage();
      process.exit(1);
    }
    const batchDirs = mergeRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const merged = mergeBatchResults(batchDirs, { outDir: path.resolve(outRaw), writeResults });
    console.log(JSON.stringify({ status: "ok", mode: "merge", out_dir: path.resolve(outRaw), metadata: merged.metadata, summary: merged.summary }, null, 2));
    process.exit(0);
  }

  if (args.includes("--run-ab")) {
    const provider = getArgValue(args, "--provider");
    const model = getArgValue(args, "--model");
    const armsRaw = getArgValue(args, "--arms", null);
    const scenarioFilter = getArgValue(args, "--scenario", "all");
    const runsPerArm = Number(getArgValue(args, "--runs", "5"));
    const temperature = Number(getArgValue(args, "--temperature", "0.2"));
    const delayMsRaw = getArgValue(args, "--delay-ms", "0");
    const delayMs = Number(delayMsRaw);
    const maxTokensRaw = getArgValue(args, "--max-tokens", null);
    const maxTokens = maxTokensRaw !== null ? Number(maxTokensRaw) : null;
    const baseUrl = getArgValue(args, "--base-url", null);
    const ciRunUrl = getArgValue(args, "--ci-run-url", null);
    const includeResources = args.includes("--include-resources");
    const writeResults = args.includes("--write-results");
    const allowSmallSample = args.includes("--allow-small-sample");

    if (!provider || !model) {
      console.error("ERROR: --run-ab requires both --provider and --model.");
      printUsage();
      process.exit(1);
    }
    let armList;
    try {
      armList = parseArmList(armsRaw, { includeResources });
    } catch (err) {
      console.error(`ERROR: ${err.message}`);
      process.exit(1);
    }
    if (!Number.isInteger(runsPerArm) || runsPerArm < 1) {
      console.error("ERROR: --runs must be a positive integer.");
      process.exit(1);
    }
    if (!Number.isInteger(delayMs) || delayMs < 0 || delayMs > 120_000) {
      console.error("ERROR: --delay-ms must be an integer between 0 and 120000.");
      process.exit(1);
    }
    if (maxTokens !== null && (!Number.isInteger(maxTokens) || maxTokens < 256 || maxTokens > 65_536)) {
      console.error("ERROR: --max-tokens must be an integer between 256 and 65536.");
      process.exit(1);
    }
    if (writeResults && runsPerArm < 5 && !allowSmallSample) {
      console.error("ERROR: --write-results requires --runs >= 5 per arm (or pass --allow-small-sample explicitly).");
      process.exit(1);
    }

    const selected = scenarioFilter === "all" ? SCENARIOS : SCENARIOS.filter((s) => s.id === scenarioFilter);
    if (selected.length === 0) {
      console.error(`Unknown --scenario "${scenarioFilter}". Available: ${SCENARIOS.map((s) => s.id).join(", ")}, all`);
      process.exit(1);
    }

    const needsVerifier = selected.some((s) => Boolean(s.exploit_verifier));
    const { sandboxMode, dockerImage } = resolveSandboxOptions(args, {
      requireContainerByDefault: provider !== "mock",
      needsVerifier,
    });

    const safeModelSlug = `${provider}-${model}`.replace(/[^A-Za-z0-9._-]+/g, "_");
    const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const defaultOut = path.join(__dirname, "results", `${stamp}_${safeModelSlug}`);
    const outDir = path.resolve(getArgValue(args, "--out", defaultOut));

    const result = await executeControlledAB({
      scenarios: selected,
      provider,
      model,
      arms: armList,
      runsPerArm,
      temperature,
      maxTokens,
      delayMs,
      baseUrl,
      includeResources,
      ciRunUrl,
      outDir,
      writeResults,
      sandboxMode,
      dockerImage,
    });

    console.log(JSON.stringify({ status: "ok", mode: "run-ab", out_dir: outDir, metadata: result.metadata, summary: result.summary }, null, 2));
    process.exit(0);
  }

  const scenarioId = getArgValue(args, "--scenario");
  const scoreFile = getArgValue(args, "--score");
  if (!scenarioId || !scoreFile) {
    printUsage();
    process.exit(1);
  }
  const sc = SCENARIOS.find((s) => s.id === scenarioId);
  if (!sc) {
    console.error(`Unknown scenario "${scenarioId}". Available: ${SCENARIOS.map((s) => s.id).join(", ")}`);
    process.exit(1);
  }
  const { sandboxMode, dockerImage } = resolveSandboxOptions(args, {
    requireContainerByDefault: true,
    needsVerifier: Boolean(sc.exploit_verifier),
  });
  const parsed = JSON.parse(fs.readFileSync(path.resolve(scoreFile), "utf8"));
  const scored = scoreFindingsPayload(sc, parsed, {
    evalDir: __dirname,
    cliPath: CLI_PATH,
    requireSnippet: !args.includes("--allow-missing-snippet"),
    sandboxMode,
    dockerImage,
  });
  console.log(JSON.stringify(scored, null, 2));
  process.exit(scored.pass ? 0 : 1);
}

main().catch((err) => {
  console.error(`eval-llm error: ${err.message || err}`);
  process.exit(1);
});
