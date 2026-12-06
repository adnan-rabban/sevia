#!/usr/bin/env node
/**
 * Cross-OS CLI syntax, install/update/uninstall, and tilde-expansion smoke tests.
 * Runs cleanly on Linux, macOS, and Windows (PowerShell or bash).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

for (const f of fs.readdirSync(path.join(ROOT, "cli")).filter((n) => n.endsWith(".mjs")).sort()) {
  execFileSync(process.execPath, ["--check", path.join(ROOT, "cli", f)], { stdio: "inherit" });
}
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "check-baselines.mjs")], {
  stdio: "inherit",
});

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-ci-"));
const fakeHome = path.join(tmp, "fakehome");
const workDir = path.join(tmp, "work");
fs.mkdirSync(fakeHome, { recursive: true });
fs.mkdirSync(workDir, { recursive: true });

const run = (args, extraEnv = {}) =>
  execFileSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), ...args], {
    stdio: "inherit",
    env: { ...process.env, ...extraEnv },
  });

const assert = (cond, msg) => {
  if (!cond) {
    console.error(`Smoke test failed: ${msg}`);
    process.exit(1);
  }
};

try {
  run(["--skill", "web-security", "--target", "agents", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".agents", "skills", "web-security", "SKILL.md")), "web-security installed");
  assert(fs.existsSync(path.join(workDir, ".agents", "skills", "web-security", "baselines.json")), "baselines.json installed");
  assert(!fs.existsSync(path.join(workDir, ".agents", "skills", "mobile-security")), "unselected mobile-security absent");

  const staleFile = path.join(workDir, ".agents", "skills", "web-security", "scripts", "legacy.js");
  fs.writeFileSync(staleFile, "// stale\n", "utf8");
  run(["--skill", "web-security", "--target", "agents", "--dir", workDir, "--update"]);
  assert(!fs.existsSync(staleFile), "--update removes stale files");

  run(["--skill", "all", "--target", "claude", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "mobile-security", "SKILL.md")), "claude mobile-security installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "desktop-security", "SKILL.md")), "claude desktop-security installed");

  run(["--skill", "desktop-security", "--custom-dir", "./.hermes/skills", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".hermes", "skills", "desktop-security", "SKILL.md")), "relative custom-dir installed");

  run(
    ["--skill", "desktop-security", "--custom-dir", "~/.my-agent/skills", "--dir", workDir],
    { HOME: fakeHome, USERPROFILE: fakeHome }
  );
  assert(
    fs.existsSync(path.join(fakeHome, ".my-agent", "skills", "desktop-security", "SKILL.md")),
    "tilde custom-dir expands to home directory"
  );
  assert(!fs.existsSync(path.join(workDir, "~")), "tilde custom-dir does not create literal ~ folder");

  run(["--doctor", "--dir", workDir]);
  const invRes = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", workDir], {
    encoding: "utf8",
  });
  assert(invRes.status === 0, "inventory exits cleanly");
  const invJson = JSON.parse(invRes.stdout);
  assert(invJson.total_red_flags === 0, "inventory ignores installed agent skill directories (.agents/skills, .claude/skills)");
  run(["inventory", workDir, "--include-tests"]);
  run(["inventory", "--help"]);

  const findingsFile = path.join(tmp, "findings.json");
  fs.writeFileSync(findingsFile, JSON.stringify({ findings: [] }), "utf8");
  const missingRoot = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "validate", findingsFile, "--root"], {
    stdio: "pipe",
  });
  assert(missingRoot.status !== 0, "validate rejects missing --root value");
  const unknownFlag = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", "--bogus"], {
    stdio: "pipe",
  });
  assert(unknownFlag.status !== 0, "inventory rejects unknown flag");

  const agentsDoc = path.join(workDir, "AGENTS.md");
  fs.writeFileSync(
    agentsDoc,
    "# Custom Rules\n\n<!-- sevia:start -->\n## Security Skills (sevia)\n\n1. Apply: `web-security`.\n<!-- sevia:end -->\n",
    "utf8"
  );

  run(["--skill", "all", "--target", "agents", "--dir", workDir, "--uninstall"]);
  const afterUninstallDoc = fs.readFileSync(agentsDoc, "utf8");
  assert(!afterUninstallDoc.includes("<!-- sevia:start -->"), "--uninstall cleans up managed sevia pointer block");
  assert(afterUninstallDoc.includes("# Custom Rules"), "--uninstall preserves surrounding AGENTS.md content");
  run(["--skill", "all", "--target", "claude", "--dir", workDir, "--uninstall"]);
  run(["--skill", "desktop-security", "--custom-dir", "./.hermes/skills", "--dir", workDir, "--uninstall"]);
  run(
    ["--skill", "desktop-security", "--custom-dir", "~/.my-agent/skills", "--dir", workDir, "--uninstall"],
    { HOME: fakeHome, USERPROFILE: fakeHome }
  );
  assert(!fs.existsSync(path.join(workDir, ".agents", "skills", "web-security")), "agents web-security uninstalled");
  assert(!fs.existsSync(path.join(fakeHome, ".my-agent", "skills", "desktop-security")), "tilde custom-dir uninstalled");
  console.log("PASS: Cross-OS CLI smoke tests succeeded.");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
