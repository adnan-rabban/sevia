#!/usr/bin/env node
/**
 * verify-shared-contracts.mjs (dev-only — NOT published to npm tarball)
 *
 * Enforces cross-skill consistency across all standalone `skills/sevia-*` modules
 * without introducing any runtime cross-skill imports or shared dependencies.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { SKILLS } from "../cli/targets.mjs";
import { classifyCargoToml } from "../cli/doctor.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SKILLS_DIR = path.join(ROOT, "skills");
const require = createRequire(import.meta.url);

const errors = [];
let checksPassed = 0;

function check(cond, msg) {
  if (!cond) {
    errors.push(msg);
  } else {
    checksPassed++;
  }
}

function deepEqual(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

const SAMPLE_RULE_BY_SKILL = {
  "sevia-web-security": "SEC-03",
  "sevia-mobile-security": "MOB-03",
  "sevia-desktop-security": "DSK-03",
  "sevia-cloud-security": "CLD-03",
  "sevia-data-security": "DAT-03",
};

const ALL_STACKS_BY_SKILL = {
  "sevia-web-security": [
    "node",
    "nextjs",
    "ssr_metaframework",
    "supabase",
    "firebase",
    "payments",
    "frontend_web",
    "python",
    "go",
    "php",
    "rust",
    "java",
    "docker",
    "github_actions",
  ],
  "sevia-mobile-security": [
    "android",
    "ios",
    "react_native_expo",
    "flutter",
    "kotlin_multiplatform",
    "ionic_capacitor",
    "native_ffi",
    "tauri_mobile",
  ],
  "sevia-desktop-security": [
    "windows",
    "macos",
    "linux",
    "electron",
    "tauri",
    "rust_native",
    "dotnet_desktop",
    "qt",
    "wails",
    "python_jvm_desktop",
    "local_ai_mcp",
  ],
  "sevia-cloud-security": [
    "terraform",
    "aws",
    "gcp",
    "azure",
    "kubernetes",
    "docker",
    "github_actions",
    "gitlab_ci",
    "gitops",
  ],
  "sevia-data-security": [
    "postgresql",
    "mysql",
    "redis",
    "mongodb",
    "search_vector",
    "migrations_orm",
    "warehouses_streaming",
    "privacy_pii",
  ],
};

const ALL_WEB_CATEGORIES = {
  auth_or_session: 1,
  http_route_handler: 1,
  webhook_or_payment: 1,
  ai_or_mcp_tool: 1,
  ci_workflow: 1,
  frontend_secret_or_storage: 1,
};

const DOCTOR_TRACKED_EXTS = [
  ".js",
  ".ts",
  ".py",
  ".go",
  ".php",
  ".rs",
  ".java",
  ".kt",
  ".swift",
  ".dart",
  ".cs",
  ".c",
  ".cpp",
];

function discoverSkills() {
  const dirs = fs
    .readdirSync(SKILLS_DIR, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  check(dirs.length >= 3, `Expected at least 3 skill folders under skills/, found ${dirs.length}`);
  const skills = [];
  for (const name of dirs) {
    check(name.startsWith("sevia-"), `Skill folder "${name}" must use uniform "sevia-*" branding`);
    const skillDir = path.join(SKILLS_DIR, name);
    const skillMd = path.join(skillDir, "SKILL.md");
    check(fs.existsSync(skillMd), `${name}: missing SKILL.md`);
    const scriptsDir = path.join(skillDir, "scripts");
    const guardFiles = fs.existsSync(scriptsDir)
      ? fs.readdirSync(scriptsDir).filter((f) => f.endsWith("-guard.cjs"))
      : [];
    check(guardFiles.length === 1, `${name}: expected exactly 1 scripts/*-guard.cjs, found ${guardFiles.length}`);
    skills.push({
      name,
      dir: skillDir,
      skillMd,
      guardPath: guardFiles[0] ? path.join(scriptsDir, guardFiles[0]) : null,
      guardName: guardFiles[0] || null,
    });
  }
  return skills;
}

function stripJsStringsAndCommentsForRequireScan(src) {
  // Scan character-by-character tracking comments, strings, and JS regex literals to collect real code `require(<str>)` calls.
  const calls = [];
  const len = src.length;
  let i = 0;
  let inLineComment = false;
  let inBlockComment = false;
  let quote = null;
  let escaped = false;
  let prevTokenType = "op"; // "op" (regex allowed) | "value" (division)

  const REGEX_PREV_KEYWORDS = new Set([
    "return",
    "case",
    "throw",
    "typeof",
    "void",
    "delete",
    "in",
    "instanceof",
    "new",
    "of",
    "yield",
    "await",
    "else",
    "do",
  ]);
  const isIdentChar = (ch) => /[A-Za-z0-9_$]/.test(ch);

  while (i < len) {
    const ch = src[i];
    const next = src[i + 1];
    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      i++;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 2;
      } else {
        i++;
      }
      continue;
    }
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
        prevTokenType = "value";
      }
      i++;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 2;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 2;
      continue;
    }
    if (ch === "/" && prevTokenType === "op") {
      let j = i + 1;
      let inClass = false;
      let reEsc = false;
      while (j < len && src[j] !== "\n") {
        const c = src[j];
        if (reEsc) {
          reEsc = false;
        } else if (c === "\\") {
          reEsc = true;
        } else if (c === "[") {
          inClass = true;
        } else if (c === "]") {
          inClass = false;
        } else if (c === "/" && !inClass) {
          break;
        }
        j++;
      }
      if (j < len && src[j] === "/") {
        j++;
        while (j < len && /[a-z]/i.test(src[j])) j++;
        i = j;
        prevTokenType = "value";
        continue;
      }
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      i++;
      continue;
    }
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (isIdentChar(ch)) {
      let end = i + 1;
      while (end < len && isIdentChar(src[end])) end++;
      const word = src.slice(i, end);
      if (word === "require") {
        let j = end;
        while (j < len && /\s/.test(src[j])) j++;
        if (src[j] === "(") {
          j++;
          while (j < len && /\s/.test(src[j])) j++;
          const q = src[j];
          if (q === "'" || q === '"') {
            let k = j + 1;
            while (k < len && src[k] !== q && src[k] !== "\n") {
              if (src[k] === "\\") k += 2;
              else k++;
            }
            if (src[k] === q) {
              calls.push(src.slice(j + 1, k));
              i = k + 1;
              prevTokenType = "value";
              continue;
            }
          }
        }
      }
      prevTokenType = REGEX_PREV_KEYWORDS.has(word) ? "op" : "value";
      i = end;
      continue;
    }
    if (ch === ")" || ch === "]" || ch === "}") {
      prevTokenType = "value";
    } else {
      prevTokenType = "op";
    }
    i++;
  }
  return calls;
}

function checkStandaloneIsolation(skills) {
  const allNames = skills.map((s) => s.name);
  const legacyNames = ["web-security", "mobile-security", "desktop-security", "cloud-security", "data-security"];

  for (const skill of skills) {
    if (!skill.guardPath) continue;
    const raw = fs.readFileSync(skill.guardPath, "utf8");
    const reqs = stripJsStringsAndCommentsForRequireScan(raw);
    check(reqs.length >= 3, `${skill.name}/scripts/${skill.guardName}: expected built-in node:* requires`);
    for (const mod of reqs) {
      check(
        mod.startsWith("node:"),
        `${skill.name}/scripts/${skill.guardName}: non-builtin require("${mod}") violates zero-dep standalone invariant`
      );
    }

    const otherNames = [...allNames.filter((n) => n !== skill.name), ...legacyNames.filter((l) => `sevia-${l}` !== skill.name)];
    const checkDirFiles = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          checkDirFiles(full);
          continue;
        }
        if (!entry.name.endsWith(".md") && !entry.name.endsWith(".cjs")) continue;
        const txt = fs.readFileSync(full, "utf8");
        const rel = path.relative(ROOT, full).replace(/\\/g, "/");
        for (const other of otherNames) {
          check(
            !txt.includes(`../${other}`) && !txt.includes(`skills/${other}`),
            `${rel}: forbidden cross-skill path reference to "${other}"`
          );
        }
      }
    };
    checkDirFiles(skill.dir);
  }
}

function checkCliSync(skills) {
  const skillNames = skills.map((s) => s.name).sort();
  const cliSkillNames = Object.keys(SKILLS).sort();
  check(
    deepEqual(skillNames, cliSkillNames),
    `cli/targets.mjs SKILLS (${cliSkillNames.join(", ")}) must match skills/ folders (${skillNames.join(", ")})`
  );

  // Ensure cli/doctor.mjs classifies every core Rust desktop GUI crate consistently
  for (const crate of ["iced", "egui", "eframe", "slint", "gpui", "gtk4", "libadwaita", "floem", "dioxus-desktop", "wry", "tauri"]) {
    const info = classifyCargoToml(`[package]\nname = "app"\n[dependencies]\n${crate} = "1.0"\n`);
    check(info.hasDesktopGui, `cli/doctor.mjs classifyCargoToml must recognize Rust desktop crate "${crate}"`);
  }
}

function checkSkillMdContracts(skills) {
  for (const skill of skills) {
    const txt = fs.readFileSync(skill.skillMd, "utf8");
    const rel = `skills/${skill.name}/SKILL.md`;
    check(new RegExp(`^name:\\s*${skill.name}\\s*$`, "m").test(txt), `${rel}: frontmatter name must be "${skill.name}"`);
    check(txt.includes("Evidence Rule"), `${rel}: missing shared Evidence Rule clause`);
    check(
      txt.includes("EXPLOITABLE") && txt.includes("UNVERIFIED") && txt.includes("HARDENING"),
      `${rel}: missing EXPLOITABLE/UNVERIFIED/HARDENING status definitions`
    );
    check(txt.includes("4-Link Exploit Trace"), `${rel}: missing 4-Link Exploit Trace contract`);
    check(
      txt.includes("`coverage`") && /never as clean/i.test(txt),
      `${rel}: missing coverage gap transparency contract`
    );
    check(
      txt.includes("Untrusted Repo Content") &&
        txt.includes("strictly as data") &&
        /redact/i.test(txt) &&
        /never run repo code\/commands/i.test(txt),
      `${rel}: missing Untrusted Repo Content (anti-prompt-injection, secret redaction, no-exec) contract`
    );
    check(txt.includes("validate <findings.json> --root"), `${rel}: validate example must pass --root <target_path>`);
  }
}

function checkGuardContracts(skills) {
  const loaded = skills.map((s) => {
    const resolvedGuard = path.resolve(s.guardPath);
    delete require.cache[resolvedGuard];
    const before = new Set(Object.keys(require.cache));
    const mod = require(resolvedGuard);
    const added = Object.keys(require.cache).filter((k) => !before.has(k));
    check(
      added.length === 1 && path.resolve(added[0]) === resolvedGuard,
      `${s.name}: guard loaded unexpected external/relative modules at require time: ${added.join(", ")}`
    );
    return { ...s, mod };
  });
  const baseline = loaded[0];
  const baseContract = baseline.mod.SHARED_CONTRACT;

  check(Boolean(baseContract), `${baseline.name}: missing SHARED_CONTRACT export`);
  if (!baseContract) return;

  check(baseContract.MAX_FILE_BYTES === 2 * 1024 * 1024, `SHARED_CONTRACT.MAX_FILE_BYTES must be 2 MB`);
  check(baseContract.MAX_LINE_LENGTH === 4096, `SHARED_CONTRACT.MAX_LINE_LENGTH must be 4096`);
  check(baseContract.DEFAULT_MAX_FILES === 15000, `SHARED_CONTRACT.DEFAULT_MAX_FILES must be 15000`);
  check(baseContract.MIN_TRACE_LINK_CHARS === 8, `SHARED_CONTRACT.MIN_TRACE_LINK_CHARS must be 8`);
  check(baseContract.MIN_CODE_SNIPPET_CHARS === 4, `SHARED_CONTRACT.MIN_CODE_SNIPPET_CHARS must be 4`);
  check(baseContract.MAX_COVERAGE_LIST === 50, `SHARED_CONTRACT.MAX_COVERAGE_LIST must be 50`);
  check(
    deepEqual(baseContract.BINARY_CREDENTIAL_EXTS, [".jks", ".kdbx", ".keystore", ".p12", ".pfx"]),
    `SHARED_CONTRACT.BINARY_CREDENTIAL_EXTS mismatch`
  );
  check(
    deepEqual(baseContract.TRACE_LINKS, ["entry_point", "data_flow", "failed_control", "impact"]),
    `SHARED_CONTRACT.TRACE_LINKS mismatch`
  );

  // Every language stack detected by cli/doctor.mjs must exist in UNSCANNED_LANGUAGE_EXTS
  for (const ext of DOCTOR_TRACKED_EXTS) {
    check(
      Boolean(baseContract.UNSCANNED_LANGUAGE_EXTS && baseContract.UNSCANNED_LANGUAGE_EXTS[ext]),
      `UNSCANNED_LANGUAGE_EXTS missing doctor-tracked language extension "${ext}"`
    );
  }

  // Exact constant parity across all standalone guards
  for (const entry of loaded) {
    const c = entry.mod.SHARED_CONTRACT;
    check(Boolean(c), `${entry.name}: missing SHARED_CONTRACT export`);
    if (!c) continue;
    for (const key of [
      "MAX_FILE_BYTES",
      "MAX_LINE_LENGTH",
      "DEFAULT_MAX_FILES",
      "MIN_TRACE_LINK_CHARS",
      "MIN_CODE_SNIPPET_CHARS",
      "MAX_COVERAGE_LIST",
      "QUIET_IGNORE_DIRS",
      "BINARY_CREDENTIAL_EXTS",
      "TRACE_LINKS",
      "COVERAGE_NOTE",
      "UNSCANNED_LANGUAGE_EXTS",
    ]) {
      check(
        deepEqual(c[key], baseContract[key]),
        `${entry.name}: SHARED_CONTRACT.${key} drifted from ${baseline.name}`
      );
    }

    // Required exports
    for (const fnName of [
      "buildInventory",
      "scanRedFlags",
      "validateFindings",
      "computeRecommendedResources",
      "isTestOrFixturePath",
      "isNonProdStackPath",
      "compactEntryPoints",
      "stripInlineComment",
      "maskMultilineBlockComments",
      "maskDiagnosticMessageStrings",
      "maskDiagnosticLines",
      "sanitizeOutputPath",
      "selectPrioritizedRedFlags",
      "checkTraceQuality",
    ]) {
      check(typeof entry.mod[fnName] === "function", `${entry.name}: missing exported function ${fnName}`);
    }

    // Verify every recommended_resources path exists on disk under skills/<skill>/
    const sampleStacks = ALL_STACKS_BY_SKILL[entry.name] || [];
    const recs =
      entry.name === "sevia-web-security"
        ? entry.mod.computeRecommendedResources(sampleStacks, ALL_WEB_CATEGORIES)
        : entry.mod.computeRecommendedResources(sampleStacks);
    check(Array.isArray(recs) && recs.length > 0, `${entry.name}: computeRecommendedResources returned empty list`);
    for (const relRes of recs) {
      const fullRes = path.join(entry.dir, relRes);
      check(fs.existsSync(fullRes), `${entry.name}: recommended_resources path does not exist on disk: ${relRes}`);
    }
    const emptyRecs = entry.mod.computeRecommendedResources([]);
    check(Array.isArray(emptyRecs) && emptyRecs.length === 0, `${entry.name}: empty stacks must return [] recommended_resources`);
  }

  // Behavioral parity across all guards on shared temp fixtures
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-contracts-"));
  const SSL_DISABLE = "ssl" + "mode=disable";
  const REJECT_UNAUTH = "reject" + "Unauthorized: false";
  const CONSOLE_LOG = "console" + ".log";
  const PASS_WORD = "pass" + "word";
  const PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----";
  const SYNTH_AWS_ID = "AKIA" + "Q3EXAMPL" + "7K2M9TXB";
  try {
    const sampleJs = path.join(tmpDir, "app.js");
    fs.writeFileSync(
      sampleJs,
      [
        "const liveCode = true;",
        "",
        "// single-line comment only",
        "/* multi-line block comment start",
        "   inside block comment",
        "*/ const afterBlock = 1;",
        `const b = a + 1; // ${REJECT_UNAUTH}`,
      ].join("\n") + "\n",
      "utf8"
    );

    for (const entry of loaded) {
      const m = entry.mod;
      const sampleRule = SAMPLE_RULE_BY_SKILL[entry.name] || "SEC-03";

      // 1. Test-dir skip parity (tests_* skipped; contests/, app/api/spec/, src/mocks/ preserved)
      check(m.isTestOrFixturePath("tests_integration/auth.js", "auth.js") === true, `${entry.name}: must skip tests_* dirs`);
      check(m.isTestOrFixturePath("src/contests/submit.js", "submit.js") === false, `${entry.name}: must not skip contests/`);
      check(m.isTestOrFixturePath("app/api/spec/route.ts", "route.ts") === false, `${entry.name}: must not skip app/api/spec/`);
      check(m.isTestOrFixturePath("src/mocks/client.ts", "client.ts") === false, `${entry.name}: must not skip src/mocks/`);

      // 2. Rust lifetime, JS regex URL literal, JSX closing tag, and shell/batch inline comment parity
      const rustStripped = m.stripInlineComment("fn f<'a>(b: &'a [u8]) // danger_accept_invalid_certs(true)", ".rs");
      check(
        rustStripped.includes("&'a [u8]") && !rustStripped.includes("danger_accept_invalid_certs"),
        `${entry.name}: stripInlineComment must preserve Rust lifetimes while stripping trailing comments`
      );
      const jsUrlRxStripped = m.stripInlineComment("const r = /https:\\/\\/example\\.com/; // trailing note", ".js");
      check(
        jsUrlRxStripped.includes("/https:\\/\\/example\\.com/") && !jsUrlRxStripped.includes("trailing note"),
        `${entry.name}: stripInlineComment must preserve // inside JS regex literals while stripping trailing comments`
      );
      const jsxCloseStripped = m.stripInlineComment("const el = <div>ok</div>; // trailing note", ".tsx");
      check(
        jsxCloseStripped.includes("<div>ok</div>") && !jsxCloseStripped.includes("trailing note"),
        `${entry.name}: stripInlineComment must not treat JSX </div> closing tag as a JS regex literal`
      );
      check(
        !m.stripInlineComment("echo ok # secret note", ".sh").includes("secret note") &&
          !m.stripInlineComment("echo ok # secret note", ".bash").includes("secret note") &&
          !m.stripInlineComment("Write-Host ok # secret note", ".ps1").includes("secret note") &&
          m.stripInlineComment("REM secret note", ".bat").trim() === "" &&
          m.stripInlineComment(":: secret note", ".cmd").trim() === "",
        `${entry.name}: stripInlineComment must handle shell (#) and batch (REM/::) comments`
      );

      // 3. Multi-line block comment & template-literal masking parity
      const masked = m.maskMultilineBlockComments(["const a = 1; /* start", "hidden_sink()", "end */ const b = 2;"], ".js");
      check(
        masked[0].includes("const a = 1;") && !masked[1].includes("hidden_sink") && masked[2].includes("const b = 2;"),
        `${entry.name}: maskMultilineBlockComments parity check`
      );
      const maskedBacktick = m.maskMultilineBlockComments(["const css = `", "/*", "`;", "const after = true;"], ".ts");
      check(
        maskedBacktick[3].includes("const after = true;"),
        `${entry.name}: multi-line backtick template literal containing /* must not blind subsequent lines`
      );

      // 3a. Diagnostic/error message string masking parity
      check(
        !m.maskDiagnosticMessageStrings(`throw new Error("${SSL_DISABLE} is forbidden in prod");`, ".ts").includes(SSL_DISABLE),
        `${entry.name}: maskDiagnosticMessageStrings must mask error message strings (sslmode disable)`
      );
      check(
        !m.maskDiagnosticMessageStrings(`throw new Error("${REJECT_UNAUTH} is forbidden");`, ".js").includes("rejectUnauthorized"),
        `${entry.name}: maskDiagnosticMessageStrings must mask error message strings (rejectUnauthorized)`
      );
      const multiDiag = m.maskDiagnosticLines(
        ["throw new Error(", `  "${SSL_DISABLE} is forbidden"`, ");", `const keep = "${SSL_DISABLE}";`],
        ".ts"
      );
      check(
        !multiDiag[1].includes(SSL_DISABLE) && multiDiag[3].includes(SSL_DISABLE),
        `${entry.name}: maskDiagnosticLines must mask multi-line Error() strings without blinding subsequent config strings`
      );
      const consoleMixed = m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}("Invalid ${PASS_WORD}", user.${PASS_WORD});`, ".ts");
      check(
        !consoleMixed.includes(`Invalid ${PASS_WORD}`) && consoleMixed.includes(`user.${PASS_WORD}`),
        `${entry.name}: maskDiagnosticMessageStrings must mask log message literals while preserving variable arguments`
      );
      const tplDiag = m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(\`${PASS_WORD}=\${user.${PASS_WORD}}\`);`, ".ts");
      check(
        !tplDiag.includes(`${PASS_WORD}=`) && tplDiag.includes(`\${user.${PASS_WORD}}`),
        `${entry.name}: maskDiagnosticMessageStrings must mask static template text while preserving \${expr}`
      );
      const nestedSink = m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(execSync("rm -rf /"));`, ".js");
      check(
        nestedSink.includes('execSync("rm -rf /")'),
        `${entry.name}: maskDiagnosticMessageStrings must preserve nested function call arguments at depth >= 2`
      );
      check(
        m.maskDiagnosticMessageStrings(`const PG_URL = "postgresql://app@db.prod/app?${SSL_DISABLE}";`, ".ts").includes(SSL_DISABLE),
        `${entry.name}: maskDiagnosticMessageStrings must never mask non-diagnostic config strings`
      );
      check(
        !m.maskDiagnosticMessageStrings("fn f<'a>() { panic!(\"danger_accept_invalid_certs(true)\"); }", ".rs").includes("danger_accept_invalid_certs"),
        `${entry.name}: maskDiagnosticMessageStrings must handle Rust lifetimes before panic!()`
      );
      check(
        !m.maskDiagnosticMessageStrings('raise ValueError("verify=False is forbidden")', ".py").includes("verify=False"),
        `${entry.name}: maskDiagnosticMessageStrings must mask Python raise exception strings`
      );
      check(
        !m.maskDiagnosticMessageStrings('return fmt.Errorf("InsecureSkipVerify: true not allowed")', ".go").includes("InsecureSkipVerify"),
        `${entry.name}: maskDiagnosticMessageStrings must mask Go fmt.Errorf strings`
      );
      check(
        !m.maskDiagnosticMessageStrings('  error_message = "http_tokens = optional is forbidden"', ".tf").includes("http_tokens"),
        `${entry.name}: maskDiagnosticMessageStrings must mask Terraform validation error_message strings`
      );

      // 3a-ii. JS regex-literal awareness in diagnostic call masking (no diagDepth desync, division/JSX preserved)
      const regexParenLines = m.maskDiagnosticLines(
        [`${CONSOLE_LOG}(/\\(/.test(s));`, `const keep = "${SSL_DISABLE}";`],
        ".js"
      );
      check(
        regexParenLines[1].includes(SSL_DISABLE),
        `${entry.name}: JS regex literal /\\(/ inside diagnostic call must not blind subsequent lines`
      );
      const regexClassLines = m.maskDiagnosticLines(
        [`${CONSOLE_LOG}(/[(]/.test(s), /[/]/.test(s), /\\)/gi.test(s));`, `const keep = "${SSL_DISABLE}";`],
        ".ts"
      );
      check(
        regexClassLines[1].includes(SSL_DISABLE),
        `${entry.name}: JS regex char classes /[(]/ and /[/]/ inside diagnostic call must not desync diagDepth`
      );
      const regexMultiLines = m.maskDiagnosticLines(
        [`${CONSOLE_LOG}(`, "  /\\(/.test(s)", ");", `const keep = "${SSL_DISABLE}";`],
        ".js"
      );
      check(
        regexMultiLines[3].includes(SSL_DISABLE),
        `${entry.name}: multi-line diagnostic call containing JS regex literal /\\(/ must close cleanly`
      );
      const regexKeywordLines = m.maskDiagnosticLines(
        [`${CONSOLE_LOG}(typeof /\\(/ === "object");`, `const keep = "${SSL_DISABLE}";`],
        ".js"
      );
      check(
        regexKeywordLines[1].includes(SSL_DISABLE),
        `${entry.name}: JS regex literal after prefix keyword (typeof /\\(/) must not desync diagDepth`
      );
      check(
        !m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(a / b, "${SSL_DISABLE} is forbidden");`, ".js").includes(SSL_DISABLE) &&
          !m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(a++ / 2, "${SSL_DISABLE}");`, ".js").includes(SSL_DISABLE) &&
          !m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(obj.return / 2, "${SSL_DISABLE}");`, ".js").includes(SSL_DISABLE),
        `${entry.name}: JS division operators inside diagnostic calls must not suppress message string masking`
      );
      check(
        !m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(<div>(a)</div>, "${SSL_DISABLE}");`, ".tsx").includes(SSL_DISABLE) &&
          !m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(<Box />, "${SSL_DISABLE}");`, ".tsx").includes(SSL_DISABLE) &&
          !m.maskDiagnosticMessageStrings(`${CONSOLE_LOG}(<div>(a)</div>, "${SSL_DISABLE}");`, ".astro").includes(SSL_DISABLE),
        `${entry.name}: JSX/Astro closing and self-closing tags inside diagnostic calls must not be misread as regex literals`
      );
      const tplBraceLines = m.maskDiagnosticLines(
        [`${CONSOLE_LOG}(\`err \${s.includes('{')} \${/\\{/.test(s)}\`);`, `const keep = "${SSL_DISABLE}";`],
        ".ts"
      );
      check(
        tplBraceLines[1].includes(SSL_DISABLE),
        `${entry.name}: template interpolation containing '{' string or /\\{/ regex inside diagnostic call must not blind subsequent lines`
      );
      const tsxRegexGtLines = m.maskDiagnosticLines(
        [`${CONSOLE_LOG}(/>\\s*\\(/.test(s));`, `const keep = "${SSL_DISABLE}";`],
        ".tsx"
      );
      check(
        tsxRegexGtLines[1].includes(SSL_DISABLE),
        `${entry.name}: JS regex />\\s*\\(/ inside .tsx diagnostic call must not be confused with JSX self-closing />`
      );
      check(
        !m.maskDiagnosticMessageStrings(`if (/"/.test(x)) throw new Error("${SSL_DISABLE}");`, ".js").includes(SSL_DISABLE) &&
          !m.maskDiagnosticMessageStrings(`var p = @"C:\\dir\\"; throw new Exception("${SSL_DISABLE}");`, ".cs").includes(SSL_DISABLE),
        `${entry.name}: pre-call JS regex with quote and C# verbatim string ending in backslash must not disable diagnostic masking`
      );
      if (entry.name === "sevia-web-security") {
        const rxDir = path.join(tmpDir, "web-regex-diag");
        fs.mkdirSync(rxDir, { recursive: true });
        const algNone = "no" + "ne";
        fs.writeFileSync(
          path.join(rxDir, "auth.js"),
          `${CONSOLE_LOG}(/\\(/.test(s));\njwt.verify(tok, secret, { algorithms: ['${algNone}'] });\n`,
          "utf8"
        );
        const rxInv = m.buildInventory(rxDir);
        check(
          rxInv.red_flags.some((rf) => rf.id === "jwt_alg_none" && rf.line === 2),
          `${entry.name}: buildInventory must still flag jwt_alg_none on the line after console.log(/\\(/.test(s))`
        );
      }

      // 3a-iii. Severity-tiered round-robin red_flags truncation fairness parity
      const decoyFlags = [];
      for (let d = 0; d < 100; d++) {
        decoyFlags.push({
          id: "decoy_low_rule",
          rule: "ZZZ-99",
          file: `a${String(d).padStart(3, "0")}_decoy.js`,
          line: 1,
        });
      }
      const critRuleBySkill = {
        "sevia-web-security": "SEC-02",
        "sevia-mobile-security": "MOB-01",
        "sevia-desktop-security": "DSK-01",
        "sevia-cloud-security": "CLD-01",
        "sevia-data-security": "DAT-01",
      };
      const critFlag = {
        id: "real_critical_finding",
        rule: critRuleBySkill[entry.name] || "SEC-02",
        file: "zzz_real.js",
        line: 1,
      };
      const prioritized = m.selectPrioritizedRedFlags([...decoyFlags, critFlag], 100);
      check(
        prioritized.length === 100 &&
          prioritized[0].file === "zzz_real.js" &&
          prioritized.some((rf) => rf.id === "decoy_low_rule"),
        `${entry.name}: selectPrioritizedRedFlags must retain late critical finding at front ahead of 100 early decoys`
      );
      const sameTierFair = m.selectPrioritizedRedFlags(
        [
          ...decoyFlags,
          { id: "second_same_tier", rule: "ZZZ-98", file: "zzz_peer.js", line: 1 },
        ],
        2
      );
      check(
        sameTierFair.length === 2 &&
          sameTierFair.some((rf) => rf.id === "decoy_low_rule") &&
          sameTierFair.some((rf) => rf.id === "second_same_tier"),
        `${entry.name}: selectPrioritizedRedFlags must interleave distinct rules round-robin so no single rule starves peers`
      );
      const critBurst = [];
      for (let d = 0; d < 60; d++) {
        critBurst.push({
          id: "real_critical_finding",
          rule: critRuleBySkill[entry.name] || "SEC-02",
          file: `zzz_crit_${String(d).padStart(2, "0")}.js`,
          line: 1,
        });
      }
      const lowBurst = [];
      for (let d = 0; d < 120; d++) {
        lowBurst.push({
          id: "decoy_low_rule",
          rule: "ZZZ-99",
          file: `a${String(d).padStart(3, "0")}_low.js`,
          line: 1,
        });
      }
      const twoPhasePriority = m.selectPrioritizedRedFlags([...lowBurst, ...critBurst], 100);
      check(
        twoPhasePriority.length === 100 &&
          twoPhasePriority.filter((rf) => rf.id === "real_critical_finding").length === 60,
        `${entry.name}: selectPrioritizedRedFlags must keep all 60 Tier-0 critical findings ahead of 120 lower-tier decoys`
      );
      if (entry.name === "sevia-web-security") {
        const fairDir = path.join(tmpDir, "web-fair-truncation");
        fs.mkdirSync(fairDir, { recursive: true });
        const postMsgCall = "post" + "Message";
        for (let d = 0; d < 100; d++) {
          fs.writeFileSync(
            path.join(fairDir, `a${String(d).padStart(3, "0")}_decoy.js`),
            `export function d${d}(w, m) { w.${postMsgCall}(m, "*"); }\n`,
            "utf8"
          );
        }
        fs.writeFileSync(
          path.join(fairDir, "zzz_real.js"),
          `const agent = new https.Agent({ ${REJECT_UNAUTH} });\n`,
          "utf8"
        );
        const fairInv = m.buildInventory(fairDir, { maxRedFlags: 100 });
        check(
          fairInv.total_red_flags === 101 &&
            fairInv.returned_red_flags === 100 &&
            fairInv.red_flags_truncated === true &&
            fairInv.red_flags[0]?.file === "zzz_real.js" &&
            fairInv.red_flags[0]?.rule === "SEC-08",
          `${entry.name}: 100 early WEB-05 decoys must not push late SEC-08 finding out of truncated red_flags`
        );
      }

      // 3a-iv. Unicode invisible/format & C1 control sanitization parity
      const dirtyPath =
        "src/\u200bzwsp-\u200elrm-\u200frlm-\u202erlo-\u2028ls-\u2029ps-\u00adshy-\u{E0041}\u{E0042}tag-\x7f\x85\x9bcafé.js";
      check(
        m.sanitizeOutputPath(dirtyPath) === "src/zwsp-lrm-rlm-rlo-ls-ps-shy-tag-café.js",
        `${entry.name}: sanitizeOutputPath must strip ZWSP/LRM/RLM/RLO/LS/PS/SHY/TAG/C1 while preserving printable Unicode`
      );
      const uniDir = path.join(tmpDir, `uni-path-${entry.name}`);
      fs.mkdirSync(uniDir, { recursive: true });
      const uniFileName = "zwsp-\u200b-lrm-\u200e-shy-\u00ad-test.rb";
      fs.writeFileSync(path.join(uniDir, uniFileName), "puts 'ok'\n", "utf8");
      const uniSubDir = path.join(uniDir, "dir-\u200b-lrm-\u200e");
      fs.mkdirSync(uniSubDir, { recursive: true });
      fs.writeFileSync(path.join(uniSubDir, "worker.rb"), "puts 'ok'\n", "utf8");
      const uniInv = m.buildInventory(uniDir);
      const serializedUni = JSON.stringify(uniInv);
      check(
        !/[\u200b\u200e\u200f\u2028\u2029\u00ad\u{E0041}\x7f-\x9f]/u.test(serializedUni),
        `${entry.name}: buildInventory output must never emit invisible Unicode format or C1 control characters in paths`
      );

      // 3a-v. Extension coverage honesty parity (.mts, .cts, .astro, .sh, .ps1 never silently drop with complete=true)
      const extHonestySpecs = [
        { ext: ".mts", name: "mod.mts", body: "export const ok = 1;\n", scannedBy: new Set(["sevia-web-security", "sevia-mobile-security", "sevia-desktop-security", "sevia-data-security"]) },
        { ext: ".cts", name: "mod.cts", body: "export const ok = 1;\n", scannedBy: new Set(["sevia-web-security", "sevia-mobile-security", "sevia-desktop-security", "sevia-data-security"]) },
        { ext: ".astro", name: "page.astro", body: "---\nconst ok = 1;\n---\n<p>ok</p>\n", scannedBy: new Set(["sevia-web-security"]) },
        { ext: ".tsx", name: "App.tsx", body: "export const App = () => null;\n", scannedBy: new Set(["sevia-web-security", "sevia-mobile-security", "sevia-desktop-security", "sevia-data-security"]) },
        { ext: ".vue", name: "App.vue", body: "<template><p>ok</p></template>\n", scannedBy: new Set(["sevia-web-security"]) },
        { ext: ".svelte", name: "App.svelte", body: "<p>ok</p>\n", scannedBy: new Set(["sevia-web-security"]) },
        { ext: ".sh", name: "helper.sh", body: "#!/bin/sh\necho ok\n", scannedBy: new Set(["sevia-data-security"]) },
        { ext: ".ps1", name: "helper.ps1", body: "Write-Output 'ok'\n", scannedBy: new Set() },
      ];
      for (const spec of extHonestySpecs) {
        const extDir = path.join(tmpDir, `ext-honesty-${entry.name}-${spec.ext.slice(1)}`);
        fs.mkdirSync(extDir, { recursive: true });
        fs.writeFileSync(path.join(extDir, spec.name), spec.body, "utf8");
        const extInv = m.buildInventory(extDir);
        if (spec.scannedBy.has(entry.name)) {
          check(
            extInv.total_files_scanned === 1,
            `${entry.name}: ${spec.ext} must be pattern-scanned (got scanned=${extInv.total_files_scanned})`
          );
        } else {
          check(
            extInv.coverage?.complete === false &&
              extInv.coverage.unscanned_languages.some((l) => l.extensions.includes(spec.ext)),
            `${entry.name}: unscanned ${spec.ext} must set coverage.complete=false and appear in coverage.unscanned_languages`
          );
        }
      }

      // 3b. Missing/unreadable inventory target & unscanned_languages directories coverage parity
      const missingDir = path.join(tmpDir, "missing-target-dir");
      const missingInv = m.buildInventory(missingDir);
      check(
        missingInv.coverage &&
          missingInv.coverage.complete === false &&
          missingInv.coverage.skipped_dirs.some((d) => d.path === "." && d.reason === "unreadable"),
        `${entry.name}: missing/unreadable inventory target must set coverage.complete=false and record skipped_dirs`
      );
      const unscannedDir = path.join(tmpDir, "unscanned-lang-check", "legacy_rb");
      fs.mkdirSync(unscannedDir, { recursive: true });
      fs.writeFileSync(path.join(unscannedDir, "worker.rb"), "puts 'ok'\n", "utf8");
      const unscannedInv = m.buildInventory(path.join(tmpDir, "unscanned-lang-check"));
      const rubyCov = unscannedInv.coverage?.unscanned_languages?.find((l) => l.language === "Ruby");
      check(
        Boolean(rubyCov && Array.isArray(rubyCov.directories) && rubyCov.directories.includes("legacy_rb")),
        `${entry.name}: coverage.unscanned_languages must list affected directories`
      );
      check(
        unscannedInv.total_files_walked === 1 &&
          unscannedInv.total_files_scanned === 0 &&
          unscannedInv.total_files_scanned === unscannedInv.coverage?.files_pattern_scanned,
        `${entry.name}: total_files_walked (1) must be separated from total_files_scanned (0) when no files are pattern-scanned`
      );

      // 3c. Binary & text credential file coverage honesty parity
      const credDir = path.join(tmpDir, "cred-coverage-check");
      fs.mkdirSync(path.join(credDir, ".aws"), { recursive: true });
      fs.writeFileSync(path.join(credDir, "cert.p12"), Buffer.from([0x30, 0x82, 0x01, 0x00]));
      fs.writeFileSync(path.join(credDir, "jwt.pem"), `${PEM_HEADER}\nMIIEowIBAAKCAQEA\n`, "utf8");
      fs.writeFileSync(
        path.join(credDir, ".aws", "credentials"),
        `[default]\naws_access_key_id = ${SYNTH_AWS_ID}\naws_secret_access_key = prodSecretKeyValue991122334455\n`,
        "utf8"
      );
      const credInv = m.buildInventory(credDir);
      check(
        credInv.coverage?.complete === false &&
          credInv.coverage.skipped_files.some((f) => f.file === "cert.p12" && f.reason === "binary_credential_file") &&
          credInv.entry_points.some((ep) => ep.file === "cert.p12" && ep.categories.includes("committed_credential_file")),
        `${entry.name}: binary credential file (.p12) must set coverage.complete=false and emit committed_credential_file entry`
      );
      if (entry.name === "sevia-web-security" || entry.name === "sevia-cloud-security") {
        check(
          credInv.red_flags.some((rf) => rf.file === "jwt.pem") &&
            credInv.red_flags.some((rf) => rf.file === ".aws/credentials"),
          `${entry.name}: must pattern-scan and flag committed .pem and .aws/credentials files`
        );
      } else {
        check(
          credInv.coverage.skipped_files.some((f) => f.file === "jwt.pem" && f.reason === "unsupported_credential_file") &&
            credInv.coverage.skipped_files.some(
              (f) => f.file === ".aws/credentials" && f.reason === "unsupported_credential_file"
            ),
          `${entry.name}: unscanned sensitive credential files must be recorded as unsupported_credential_file (never silent complete=true)`
        );
      }

      // 4. validateFindings behavioral parity
      const mkPayload = (overrides = {}) => ({
        findings: [
          Object.assign(
            {
              id: "C-01",
              rule: sampleRule,
              status: "EXPLOITABLE",
              severity: "HIGH",
              location: "app.js:1",
              falsification_checked: true,
              exploit_trace: {
                entry_point: "Public API route accepts untrusted parameter",
                data_flow: "Untrusted parameter flows directly into sensitive sink",
                failed_control: "Missing validation and authorization boundary check",
                impact: "Unauthorized access to protected resource or secret",
              },
            },
            overrides
          ),
        ],
      });

      check(m.validateFindings(mkPayload(), { rootDir: tmpDir }).valid, `${entry.name}: valid finding passes with rootDir`);
      // 4b. code_snippet on-disk verification & --require-snippet parity
      const withValidSnippet = m.validateFindings(mkPayload({ code_snippet: "const liveCode = true;" }), {
        rootDir: tmpDir,
        requireSnippet: true,
      });
      check(
        withValidSnippet.valid && withValidSnippet.snippets_verified === 1 && !withValidSnippet.warnings,
        `${entry.name}: valid matching code_snippet passes --require-snippet with snippets_verified=1 and no warnings`
      );
      const withWrongSnippet = m.validateFindings(
        mkPayload({ location: "app.js:7", code_snippet: REJECT_UNAUTH }),
        { rootDir: tmpDir }
      );
      check(
        !withWrongSnippet.valid && withWrongSnippet.errors.some((e) => e.includes("code_snippet does not match")),
        `${entry.name}: rejects fabricated or comment-only code_snippet that does not match actual executable code on disk`
      );
      const withShortSnippet = m.validateFindings(mkPayload({ code_snippet: ";" }), { rootDir: tmpDir });
      check(
        !withShortSnippet.valid && withShortSnippet.errors.some((e) => e.includes("code_snippet")),
        `${entry.name}: rejects trivial short code_snippet (< 4 non-whitespace chars)`
      );
      const omittedSnippetWarn = m.validateFindings(mkPayload(), { rootDir: tmpDir });
      check(
        omittedSnippetWarn.valid &&
          omittedSnippetWarn.snippets_verified === 0 &&
          Array.isArray(omittedSnippetWarn.warnings) &&
          omittedSnippetWarn.warnings.some((w) => w.includes("code_snippet")),
        `${entry.name}: warns when EXPLOITABLE finding omits code_snippet with --root`
      );
      const omittedSnippetStrict = m.validateFindings(mkPayload(), { rootDir: tmpDir, requireSnippet: true });
      check(
        !omittedSnippetStrict.valid && omittedSnippetStrict.errors.some((e) => e.includes("--require-snippet")),
        `${entry.name}: requireSnippet rejects EXPLOITABLE finding without code_snippet`
      );
      check(!m.validateFindings(mkPayload({ location: "app.js:2" }), { rootDir: tmpDir }).valid, `${entry.name}: rejects blank line`);
      check(!m.validateFindings(mkPayload({ location: "app.js:3" }), { rootDir: tmpDir }).valid, `${entry.name}: rejects // comment EXPLOITABLE`);
      check(!m.validateFindings(mkPayload({ location: "app.js:5" }), { rootDir: tmpDir }).valid, `${entry.name}: rejects /* */ comment EXPLOITABLE`);
      check(
        m.validateFindings(
          mkPayload({ location: "app.js:3", status: "HARDENING", severity: "LOW", exploit_trace: undefined, falsification_checked: undefined }),
          { rootDir: tmpDir }
        ).valid,
        `${entry.name}: allows HARDENING on comment line`
      );
      check(
        !m.validateFindings(mkPayload({ exploit_trace: { entry_point: "a", data_flow: "b", failed_control: "c", impact: "d" } })).valid,
        `${entry.name}: rejects short exploit_trace links`
      );
      check(!m.validateFindings(mkPayload(), { requireRoot: true }).valid, `${entry.name}: requireRoot fails without rootDir`);
      const badRootEmpty = m.validateFindings({ findings: [] }, { rootDir: missingDir, requireRoot: true });
      check(
        !badRootEmpty.valid && badRootEmpty.locations_verified === false,
        `${entry.name}: nonexistent --root must fail validation even when findings array is empty`
      );

      // 5. CLI default --require-root, --allow-unverified-locations, and inventory target validation parity
      const badInvTarget = spawnSync(process.execPath, [entry.guardPath, "inventory", missingDir], { encoding: "utf8" });
      check(badInvTarget.status !== 0, `${entry.name}: CLI inventory must reject nonexistent target directory`);
      const extraInvArg = spawnSync(process.execPath, [entry.guardPath, "inventory", tmpDir, "extra-arg"], {
        encoding: "utf8",
      });
      check(extraInvArg.status !== 0, `${entry.name}: CLI inventory must reject unexpected extra positional arguments`);

      const findingsFile = path.join(tmpDir, `${entry.name}-findings.json`);
      fs.writeFileSync(findingsFile, JSON.stringify(mkPayload(), null, 2), "utf8");

      const defaultNoRoot = spawnSync(process.execPath, [entry.guardPath, "validate", findingsFile], { encoding: "utf8" });
      check(
        defaultNoRoot.status !== 0 && defaultNoRoot.stdout.includes("--allow-unverified-locations"),
        `${entry.name}: CLI validate must require --root by default and mention --allow-unverified-locations`
      );

      const allowUnverified = spawnSync(
        process.execPath,
        [entry.guardPath, "validate", findingsFile, "--allow-unverified-locations"],
        { encoding: "utf8" }
      );
      const parsedUnverified = allowUnverified.status === 0 ? JSON.parse(allowUnverified.stdout) : null;
      check(
        allowUnverified.status === 0 &&
          parsedUnverified?.valid === true &&
          parsedUnverified?.locations_verified === false &&
          Array.isArray(parsedUnverified?.warnings),
        `${entry.name}: CLI validate --allow-unverified-locations must pass with warnings`
      );

      const withRoot = spawnSync(process.execPath, [entry.guardPath, "validate", findingsFile, "--root", tmpDir], {
        encoding: "utf8",
      });
      const parsedWithRoot = withRoot.status === 0 ? JSON.parse(withRoot.stdout) : null;
      check(
        withRoot.status === 0 && parsedWithRoot?.valid === true && parsedWithRoot?.locations_verified === true,
        `${entry.name}: CLI validate --root must pass with locations_verified=true`
      );

      const cliRequireSnippetFail = spawnSync(
        process.execPath,
        [entry.guardPath, "validate", findingsFile, "--root", tmpDir, "--require-snippet"],
        { encoding: "utf8" }
      );
      check(
        cliRequireSnippetFail.status !== 0 && cliRequireSnippetFail.stdout.includes("--require-snippet"),
        `${entry.name}: CLI validate --require-snippet rejects EXPLOITABLE finding without code_snippet`
      );

      const snippetFindingsFile = path.join(tmpDir, `${entry.name}-findings-snippet.json`);
      fs.writeFileSync(snippetFindingsFile, JSON.stringify(mkPayload({ code_snippet: "const liveCode = true;" }), null, 2), "utf8");
      const cliRequireSnippetPass = spawnSync(
        process.execPath,
        [entry.guardPath, "validate", snippetFindingsFile, "--root", tmpDir, "--require-snippet"],
        { encoding: "utf8" }
      );
      const parsedSnippetPass = cliRequireSnippetPass.status === 0 ? JSON.parse(cliRequireSnippetPass.stdout) : null;
      check(
        cliRequireSnippetPass.status === 0 && parsedSnippetPass?.valid === true && parsedSnippetPass?.snippets_verified === 1,
        `${entry.name}: CLI validate --require-snippet passes when code_snippet matches disk`
      );

      // 6. UTF-8 BOM JSON findings parity (common on Windows PowerShell)
      const bomFindingsFile = path.join(tmpDir, `${entry.name}-findings-bom.json`);
      fs.writeFileSync(
        bomFindingsFile,
        `\uFEFF${JSON.stringify(mkPayload({ code_snippet: "const liveCode = true;" }), null, 2)}`,
        "utf8"
      );
      const cliBomPass = spawnSync(
        process.execPath,
        [entry.guardPath, "validate", bomFindingsFile, "--root", tmpDir, "--require-snippet"],
        { encoding: "utf8" }
      );
      const parsedBomPass = cliBomPass.status === 0 ? JSON.parse(cliBomPass.stdout) : null;
      check(
        cliBomPass.status === 0 && parsedBomPass?.valid === true && parsedBomPass?.snippets_verified === 1,
        `${entry.name}: CLI validate must accept UTF-8 BOM JSON files cleanly`
      );

      // 7. isNonProdStackPath, excluded_stack_signals & --compact parity across all 5 guards
      check(
        m.isNonProdStackPath("test/files/foo.py", "foo.py") === true &&
          m.isNonProdStackPath("examples/demo/app.py", "app.py") === true &&
          m.isNonProdStackPath("example/app.py", "app.py") === true &&
          m.isNonProdStackPath("src/example_helper.py", "example_helper.py") === false &&
          m.isNonProdStackPath("src/my_examples/app.py", "app.py") === false,
        `${entry.name}: isNonProdStackPath must skip test/fixture/example dirs while preserving legitimate example_* names`
      );

      const compactDir = path.join(tmpDir, `compact-${entry.name}`);
      fs.mkdirSync(path.join(compactDir, "src"), { recursive: true });
      fs.mkdirSync(path.join(compactDir, "test", "files"), { recursive: true });
      fs.mkdirSync(path.join(compactDir, "examples", "demo"), { recursive: true });
      if (entry.name === "sevia-web-security") {
        fs.writeFileSync(path.join(compactDir, "package.json"), '{"name":"c","dependencies":{"express":"^5.0.0"}}\n');
        fs.writeFileSync(
          path.join(compactDir, "src", "api.ts"),
          "app.get('/a', fn);\napp.post('/b', fn);\napp.delete('/c', fn);\n"
        );
        fs.writeFileSync(path.join(compactDir, "test", "files", "t.py"), "print(1)\n");
        fs.writeFileSync(path.join(compactDir, "examples", "demo", "e.go"), "package main\n");
      } else if (entry.name === "sevia-mobile-security") {
        fs.writeFileSync(path.join(compactDir, "pubspec.yaml"), "name: demo\ndependencies:\n  flutter:\n    sdk: flutter\n");
        fs.writeFileSync(
          path.join(compactDir, "src", "net.dart"),
          "final a = WebView();\nfinal b = FlutterSecureStorage();\nfinal c = badCertificateCallback;\n"
        );
        fs.writeFileSync(path.join(compactDir, "test", "files", "Main.kt"), "class Main\n");
        fs.writeFileSync(path.join(compactDir, "examples", "demo", "App.swift"), "import UIKit\n");
      } else if (entry.name === "sevia-desktop-security") {
        fs.writeFileSync(path.join(compactDir, "package.json"), '{"dependencies":{"electron":"^45.0.0"}}\n');
        fs.writeFileSync(
          path.join(compactDir, "src", "main.ts"),
          "const w = new BrowserWindow({});\nipcMain.handle('a', fn);\nshell.openExternal(u);\n"
        );
        fs.writeFileSync(path.join(compactDir, "test", "files", "wails.json"), "{}\n");
        fs.writeFileSync(path.join(compactDir, "examples", "demo", "snapcraft.yaml"), "name: demo\n");
      } else if (entry.name === "sevia-cloud-security") {
        fs.writeFileSync(
          path.join(compactDir, "main.tf"),
          'resource "aws_s3_bucket" "a" {}\nresource "aws_iam_policy" "b" {}\nresource "aws_security_group" "c" {}\n'
        );
        fs.writeFileSync(path.join(compactDir, "test", "files", "Chart.yaml"), "apiVersion: v2\nname: t\n");
        fs.writeFileSync(path.join(compactDir, "examples", "demo", "Dockerfile"), "FROM scratch\n");
      } else if (entry.name === "sevia-data-security") {
        fs.writeFileSync(
          path.join(compactDir, "pg_hba.conf"),
          "hostssl app app_dml 10.0.0.0/24 scram-sha-256\nhost all all all reject\n"
        );
        fs.writeFileSync(
          path.join(compactDir, "src", "db.sql"),
          "ALTER TABLE t ENABLE ROW LEVEL SECURITY;\nALTER TABLE t FORCE ROW LEVEL SECURITY;\n"
        );
        fs.writeFileSync(path.join(compactDir, "test", "files", "redis.conf"), "protected-mode yes\n");
        fs.writeFileSync(path.join(compactDir, "examples", "demo", "mongod.conf"), "security:\n  authorization: enabled\n");
      }
      const fullInv = m.buildInventory(compactDir);
      const compactInv = m.buildInventory(compactDir, { compact: true });
      const compactCli = spawnSync(process.execPath, [entry.guardPath, "inventory", compactDir, "--compact"], {
        encoding: "utf8",
      });
      const fullCli = spawnSync(process.execPath, [entry.guardPath, "inventory", compactDir], {
        encoding: "utf8",
      });
      const compactParsed = compactCli.status === 0 ? JSON.parse(compactCli.stdout) : null;
      const expectedExcluded = {
        "sevia-web-security": ["go", "python"],
        "sevia-mobile-security": ["android", "ios"],
        "sevia-desktop-security": ["linux", "wails"],
        "sevia-cloud-security": ["docker", "kubernetes"],
        "sevia-data-security": ["mongodb", "redis"],
      }[entry.name];
      const detectedSet = new Set(fullInv.detected_stacks);
      const excludedMap = new Map((fullInv.coverage.excluded_stack_signals || []).map((s) => [s.stack, s.directories]));
      check(
        expectedExcluded.every((st) => !detectedSet.has(st) && excludedMap.has(st)),
        `${entry.name}: must exclude test/example-only stacks (${expectedExcluded.join(", ")}) and report them in coverage.excluded_stack_signals`
      );
      const withTestsInv = m.buildInventory(compactDir, { includeTests: true });
      check(
        expectedExcluded.every((st) => withTestsInv.detected_stacks.includes(st)),
        `${entry.name}: --include-tests must include test/example stacks`
      );
      check(
        compactInv.compact === true &&
          compactInv.total_entry_points === fullInv.total_entry_points &&
          compactInv.returned_entry_points === fullInv.total_entry_points &&
          compactInv.total_entry_files > 0 &&
          compactInv.returned_entry_files === compactInv.entry_points.length &&
          compactInv.entry_points.every(
            (ep) => typeof ep.file === "string" && Array.isArray(ep.categories) && Array.isArray(ep.lines) && ep.line === undefined
          ) &&
          compactInv.total_red_flags === fullInv.total_red_flags &&
          compactCli.status === 0 &&
          compactParsed?.compact === true &&
          !compactCli.stdout.trim().includes("\n") &&
          compactCli.stdout.length < fullCli.stdout.length,
        `${entry.name}: --compact groups entry_points by file, emits minified single-line JSON, and reduces payload size`
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const skills = discoverSkills();
checkStandaloneIsolation(skills);
checkCliSync(skills);
checkSkillMdContracts(skills);
checkGuardContracts(skills);

if (errors.length > 0) {
  console.error(`Shared contract verification FAILED (${errors.length} error(s)):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  JSON.stringify(
    {
      status: "ok",
      skills_verified: skills.map((s) => s.name),
      checks_passed: checksPassed,
    },
    null,
    2
  )
);
