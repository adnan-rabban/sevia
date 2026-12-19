#!/usr/bin/env node
/**
 * lint-resource-snippets.mjs (dev-only, zero dependencies, Node.js >= 22)
 *
 * Validates fenced code blocks inside skills/sevia-* /resources/** /*.md:
 *   1. Strict JSON syntax on ```json blocks (rejects // or /* comments and syntax errors).
 *   2. Regression guards against known dangerous anti-patterns inside hardened snippets
 *      (e.g., AES-GCM createDecipheriv without authTagLength, non-constant-time Bearer ===,
 *      bare codesign --verify without -R, SECURITY DEFINER without search_path, TLS bypasses).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SKILLS_DIR = path.join(ROOT, "skills");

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

function extractCodeFences(text) {
  const lines = text.split(/\r?\n/);
  const blocks = [];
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
        lines: bodyLines,
      });
      inFence = false;
      lang = "";
      bodyLines = [];
    } else {
      bodyLines.push(line);
    }
  }
  return blocks;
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

const errors = [];
let filesScanned = 0;
let snippetsChecked = 0;
let jsonBlocksValidated = 0;

for (const skillEntry of fs.readdirSync(SKILLS_DIR, { withFileTypes: true })) {
  if (!skillEntry.isDirectory()) continue;
  const resDir = path.join(SKILLS_DIR, skillEntry.name, "resources");
  if (!fs.existsSync(resDir)) continue;
  for (const mdPath of walkMarkdown(resDir)) {
    filesScanned++;
    const rel = path.relative(ROOT, mdPath).replace(/\\/g, "/");
    const text = fs.readFileSync(mdPath, "utf8");
    const blocks = extractCodeFences(text);

    for (const block of blocks) {
      snippetsChecked++;
      if (isIntentionalBadExample(block)) continue;

      // 1. Strict JSON check on ```json fences (must not contain comments or invalid syntax)
      if (block.lang === "json") {
        const trimmed = block.body.trim();
        const withoutStrings = trimmed.replace(/"(?:\\.|[^"\\])*"/g, '""');
        if (/(?:^|\s)\/\/|\/\*/m.test(withoutStrings)) {
          errors.push(`${rel}:${block.startLine}: \`\`\`json block contains comments (remove comments or use jsonc/json5)`);
        } else if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && !withoutStrings.includes("...")) {
          jsonBlocksValidated++;
          try {
            JSON.parse(trimmed);
          } catch (err) {
            errors.push(`${rel}:${block.startLine}: invalid JSON inside \`\`\`json block (${err.message})`);
          }
        }
      }

      const activeLines = stripCommentLines(block.lines, block.lang).map((l) => stripInlineTailComment(l, block.lang));
      const activeText = activeLines.join("\n");

      // 2. AES-GCM createDecipheriv without explicit authTagLength (CWE-347)
      if (/\bcreateDecipheriv\s*\(\s*['"]aes-(?:128|192|256)-gcm['"]/i.test(activeText) && !/\bauthTagLength\b/.test(activeText)) {
        errors.push(`${rel}:${block.startLine}: AES-GCM createDecipheriv() missing explicit { authTagLength: 16 } (CWE-347)`);
      }

      // 3. Non-constant-time Bearer token comparison via === / !==
      if (/(?:===|!==)\s*`Bearer\s+\$\{/.test(activeText) || /`Bearer\s+\$\{[^`]*`\s*(?:===|!==)/.test(activeText)) {
        errors.push(`${rel}:${block.startLine}: non-constant-time Bearer token comparison via ===/!== (use timingSafeEqual)`);
      }

      // 4. Bare `codesign --verify` without Designated Requirement `-R`
      if (/\bcodesign\s+--verify\b/.test(activeText) && !/\s-R\s*=|\s-R\s+/.test(activeText)) {
        errors.push(`${rel}:${block.startLine}: codesign --verify missing strict -R Designated Requirement (accepts ad-hoc signatures)`);
      }

      // 5. SQL SECURITY DEFINER without SET search_path
      if (block.lang === "sql" && /\bSECURITY\s+DEFINER\b/i.test(activeText) && !/\bSET\s+search_path\b/i.test(activeText)) {
        errors.push(`${rel}:${block.startLine}: SQL SECURITY DEFINER snippet missing explicit SET search_path`);
      }

      // 6. Active TLS verification disablers inside hardened snippets
      if (
        /\brejectUnauthorized\s*:\s*false\b/.test(activeText) ||
        /\bInsecureSkipVerify\s*:\s*true\b/.test(activeText) ||
        /\bdanger_accept_invalid_certs\s*\(\s*true\s*\)/.test(activeText) ||
        /\bverify\s*=\s*False\b/.test(activeText)
      ) {
        errors.push(`${rel}:${block.startLine}: hardened snippet disables TLS certificate verification`);
      }
    }
  }
}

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
      errors: 0,
    },
    null,
    2
  )
);
