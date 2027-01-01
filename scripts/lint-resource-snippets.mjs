#!/usr/bin/env node
/**
 * lint-resource-snippets.mjs (dev-only, zero dependencies, Node.js >= 22)
 *
 * Validates fenced code blocks inside skills/sevia-* /resources/** /*.md:
 *   1. Balanced code fences (rejects unclosed markdown fences).
 *   2. Strict JSON syntax on ```json blocks (rejects // or /* comments and syntax errors).
 *   3. Dedented syntax checks on JavaScript (`node --check`),
 *      Python (ast.parse), XML (ElementTree), and YAML (PyYAML when available), plus
 *      mislabeled DSL checks (e.g., Firestore rules tagged as javascript/ts).
 *   4. Regression guards against known dangerous anti-patterns inside hardened snippets
 *      (e.g., AES-GCM createDecipheriv without authTagLength, non-constant-time Bearer ===,
 *      bare codesign --verify without -R, SECURITY DEFINER without search_path, TLS bypasses).
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SKILLS_DIR = path.join(ROOT, "skills");
const PYTHON_CMD = process.platform === "win32" ? "python" : "python3";

function walkMarkdown(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkMarkdown(full, out);
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push(full);
    }
  }
  return out;
}

function dedentLines(lines) {
  const nonEmpty = lines.filter((l) => l.trim().length > 0);
  if (nonEmpty.length === 0) return lines.join("\n");
  const minIndent = Math.min(...nonEmpty.map((l) => (l.match(/^ */) || [""])[0].length));
  return lines.map((l) => l.slice(minIndent)).join("\n");
}

function extractCodeFences(text) {
  const lines = text.split(/\r?\n/);
  const blocks = [];
  const unclosed = [];
  let inFence = false;
  let lang = "";
  let startLine = 0;
  let bodyLines = [];
  let precedingHeading = "";

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!inFence) {
      if (/^#{1,6}\s+/.test(line)) precedingHeading = line.trim();
      const open = /^\s*```([A-Za-z0-9_+-]*)\s*$/.exec(line);
      if (open) {
        inFence = true;
        lang = (open[1] || "").toLowerCase();
        startLine = i + 1;
        bodyLines = [];
      }
    } else if (/^\s*```\s*$/.test(line)) {
      blocks.push({
        lang,
        startLine,
        endLine: i + 1,
        heading: precedingHeading,
        body: bodyLines.join("\n"),
        dedentedBody: dedentLines(bodyLines),
        lines: bodyLines,
      });
      inFence = false;
      lang = "";
      bodyLines = [];
    } else {
      bodyLines.push(line);
    }
  }
  if (inFence) {
    unclosed.push({ startLine, lang });
  }
  return { blocks, unclosed };
}

function stripCommentLines(lines, lang) {
  return lines.filter((line) => {
    const t = line.trim();
    if (!t) return false;
    if (lang === "sql" && (t.startsWith("--") || t.startsWith("/*"))) return false;
    if (["python", "py", "bash", "sh", "yaml", "yml", "ini", "conf", "toml", "ruby", "rb", "properties"].includes(lang) && t.startsWith("#")) {
      return false;
    }
    if (t.startsWith("//") || t.startsWith("/*") || t.startsWith("* ") || t.startsWith("<!--")) return false;
    return true;
  });
}

function stripInlineTailComment(line, lang) {
  if (lang === "sql") return line.replace(/--.*$/, "");
  if (["python", "py", "bash", "sh", "yaml", "yml", "ruby", "rb"].includes(lang)) {
    return line.replace(/\s+#.*$/, "");
  }
  return line.replace(/\s+\/\/.*$/, "");
}

function isIntentionalBadExample(block) {
  const first = (block.lines[0] || "").toLowerCase();
  return /\b(?:vulnerable|bad example|anti-pattern|do not copy|insecure example)\b/.test(first);
}

function hasEllipsisPlaceholder(body) {
  return /^\s*\.\.\./m.test(body) || /\(\.\.\.\)/.test(body) || /\{\.\.\.\}/.test(body) || /\[\.\.\.\]/.test(body);
}

function validateJsSnippet(body, lang) {
  const isModule = /^\s*(?:import|export)\s/m.test(body) || lang === "mjs";
  const res = spawnSync(
    process.execPath,
    [`--input-type=${isModule ? "module" : "commonjs"}`, "--check"],
    {
      input: body,
      encoding: "utf8",
    }
  );
  if (res.status !== 0) {
    return (res.stderr || `invalid ${isModule ? "ESM" : "CommonJS"} syntax`)
      .trim()
      .split(/\r?\n/)
      .slice(0, 3)
      .join(" | ");
  }
  return null;
}

function runBatchedPythonChecks(items) {
  if (items.length === 0) {
    return { pyValidated: 0, xmlValidated: 0, yamlValidated: 0, yamlAvailable: false, errors: [] };
  }
  const pyScript = [
    "import ast, json, re, sys, xml.etree.ElementTree as ET",
    "try:",
    "    import yaml",
    "except ImportError:",
    "    yaml = None",
    "items = json.load(sys.stdin)",
    "errs = []",
    "counts = {'py': 0, 'xml': 0, 'yaml': 0}",
    "for item in items:",
    "    kind, loc, code = item['kind'], item['loc'], item['code']",
    "    if kind == 'py':",
    "        counts['py'] += 1",
    "        try:",
    "            ast.parse(code)",
    "        except SyntaxError as exc:",
    "            errs.append(f'{loc}: invalid Python syntax ({exc.msg} at line {exc.lineno})')",
    "    elif kind == 'xml':",
    "        counts['xml'] += 1",
    "        cleaned = re.sub(r'<\\?xml[^>]*\\?>', '', code)",
    "        try:",
    "            ET.fromstring('<sevia_root>' + cleaned + '</sevia_root>')",
    "        except ET.ParseError as exc:",
    "            errs.append(f'{loc}: invalid XML syntax ({exc})')",
    "    elif kind == 'yaml' and yaml is not None:",
    "        counts['yaml'] += 1",
    "        try:",
    "            list(yaml.safe_load_all(code))",
    "        except Exception as exc:",
    "            first = str(exc).splitlines()[0] if str(exc) else 'YAML error'",
    "            errs.append(f'{loc}: invalid YAML syntax ({first})')",
    "print(json.dumps({'counts': counts, 'yaml_available': yaml is not None, 'errors': errs}))",
  ].join("\n");
  const res = spawnSync(PYTHON_CMD, ["-c", pyScript], {
    input: JSON.stringify(items),
    encoding: "utf8",
  });
  if (res.status !== 0) {
    return {
      pyValidated: 0,
      xmlValidated: 0,
      yamlValidated: 0,
      yamlAvailable: false,
      errors: [`batched Python snippet validator failed: ${(res.stderr || res.error?.message || "unknown error").trim()}`],
    };
  }
  const parsed = JSON.parse(res.stdout);
  return {
    pyValidated: parsed.counts.py || 0,
    xmlValidated: parsed.counts.xml || 0,
    yamlValidated: parsed.counts.yaml || 0,
    yamlAvailable: Boolean(parsed.yaml_available),
    errors: parsed.errors || [],
  };
}

const errors = [];
const pythonBatch = [];
let filesScanned = 0;
let snippetsChecked = 0;
let jsonBlocksValidated = 0;
let jsBlocksValidated = 0;

for (const skillEntry of fs.readdirSync(SKILLS_DIR, { withFileTypes: true })) {
  if (!skillEntry.isDirectory()) continue;
  const resDir = path.join(SKILLS_DIR, skillEntry.name, "resources");
  if (!fs.existsSync(resDir)) continue;
  for (const mdPath of walkMarkdown(resDir)) {
    filesScanned++;
    const rel = path.relative(ROOT, mdPath).replace(/\\/g, "/");
    const text = fs.readFileSync(mdPath, "utf8");
    const { blocks, unclosed } = extractCodeFences(text);

    for (const u of unclosed) {
      errors.push(`${rel}:${u.startLine}: unclosed \`\`\`${u.lang} code fence`);
    }

    for (const block of blocks) {
      snippetsChecked++;
      if (isIntentionalBadExample(block)) continue;
      const loc = `${rel}:${block.startLine}`;
      const dedented = block.dedentedBody;

      // 1. Strict JSON check on ```json fences (must not contain comments or invalid syntax)
      if (block.lang === "json") {
        const trimmed = dedented.trim();
        const withoutStrings = trimmed.replace(/"(?:\\.|[^"\\])*"/g, '""');
        if (/(?:^|\s)\/\/|\/\*/m.test(withoutStrings)) {
          errors.push(`${loc}: \`\`\`json block contains comments (remove comments or use jsonc/json5)`);
        } else if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && !withoutStrings.includes("...")) {
          jsonBlocksValidated++;
          try {
            JSON.parse(trimmed);
          } catch (err) {
            errors.push(`${loc}: invalid JSON inside \`\`\`json block (${err.message})`);
          }
        }
      }

      // 1a. Reject mislabeled Firestore/Firebase Security Rules tagged as JS/TS
      if (
        ["js", "javascript", "mjs", "cjs", "ts", "typescript"].includes(block.lang) &&
        /(?:^|\n)\s*(?:rules_version\s*=\s*['"]2['"]|service\s+cloud\.(?:firestore|firebase\.storage)|match\s+\/[A-Za-z0-9_{}/-]+\s*\{)/.test(
          dedented
        )
      ) {
        errors.push(`${loc}: Firebase/Firestore rules block must not use \`\`\`${block.lang} tag (use \`\`\`text)`);
      }

      // 1b. Dedented JS syntax validation
      if (["js", "javascript", "mjs", "cjs"].includes(block.lang) && !hasEllipsisPlaceholder(dedented)) {
        jsBlocksValidated++;
        const jsErr = validateJsSnippet(dedented, block.lang);
        if (jsErr) {
          errors.push(`${loc}: invalid JavaScript inside \`\`\`${block.lang} block (${jsErr})`);
        }
      }

      // 1c. Queue dedented Python / XML / YAML blocks for single-process validation
      if (["python", "py"].includes(block.lang) && !hasEllipsisPlaceholder(dedented)) {
        pythonBatch.push({ kind: "py", loc, code: dedented });
      } else if (block.lang === "xml" && !hasEllipsisPlaceholder(dedented)) {
        pythonBatch.push({ kind: "xml", loc, code: dedented });
      } else if (["yaml", "yml"].includes(block.lang) && !hasEllipsisPlaceholder(dedented)) {
        pythonBatch.push({ kind: "yaml", loc, code: dedented });
      }

      const activeLines = stripCommentLines(block.lines, block.lang).map((l) => stripInlineTailComment(l, block.lang));
      const activeText = activeLines.join("\n");

      // 2. AES-GCM createDecipheriv without explicit authTagLength (CWE-347)
      if (/\bcreateDecipheriv\s*\(\s*['"]aes-(?:128|192|256)-gcm['"]/i.test(activeText) && !/\bauthTagLength\b/.test(activeText)) {
        errors.push(`${loc}: AES-GCM createDecipheriv() missing explicit { authTagLength: 16 } (CWE-347)`);
      }

      // 3. Non-constant-time Bearer token comparison via === / !==
      if (/(?:===|!==)\s*`Bearer\s+\$\{/.test(activeText) || /`Bearer\s+\$\{[^`]*`\s*(?:===|!==)/.test(activeText)) {
        errors.push(`${loc}: non-constant-time Bearer token comparison via ===/!== (use timingSafeEqual)`);
      }

      // 4. Bare `codesign --verify` without Designated Requirement `-R`
      if (/\bcodesign\s+--verify\b/.test(activeText) && !/\s-R\s*=|\s-R\s+/.test(activeText)) {
        errors.push(`${loc}: codesign --verify missing strict -R Designated Requirement (accepts ad-hoc signatures)`);
      }

      // 5. SQL SECURITY DEFINER without SET search_path
      if (block.lang === "sql" && /\bSECURITY\s+DEFINER\b/i.test(activeText) && !/\bSET\s+search_path\b/i.test(activeText)) {
        errors.push(`${loc}: SQL SECURITY DEFINER snippet missing explicit SET search_path`);
      }

      // 6. Active TLS verification disablers inside hardened snippets
      if (
        /\brejectUnauthorized\s*:\s*false\b/.test(activeText) ||
        /\bInsecureSkipVerify\s*:\s*true\b/.test(activeText) ||
        /\bdanger_accept_invalid_certs\s*\(\s*true\s*\)/.test(activeText) ||
        /\bverify\s*=\s*False\b/.test(activeText)
      ) {
        errors.push(`${loc}: hardened snippet disables TLS certificate verification`);
      }
    }
  }
}

const pyRes = runBatchedPythonChecks(pythonBatch);
for (const e of pyRes.errors) errors.push(e);

if (errors.length > 0) {
  console.error(`SNIPPET LINT FAILED (${errors.length} error(s)):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  JSON.stringify(
    {
      status: "ok",
      files_scanned: filesScanned,
      snippets_checked: snippetsChecked,
      json_blocks_validated: jsonBlocksValidated,
      js_blocks_validated: jsBlocksValidated,
      python_blocks_validated: pyRes.pyValidated,
      xml_blocks_validated: pyRes.xmlValidated,
      yaml_blocks_validated: pyRes.yamlValidated,
      yaml_parser: pyRes.yamlAvailable ? "pyyaml" : "unavailable",
      errors: 0,
    },
    null,
    2
  )
);
