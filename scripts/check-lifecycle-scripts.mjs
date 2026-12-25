#!/usr/bin/env node
/**
 * Enforces zero npm lifecycle script execution, absence of native addon build
 * manifests (binding.gyp), and zero runtime dependencies in package.json.
 * Zero external dependencies (Node >= 22).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = path.resolve(__dirname, "..");

export const FORBIDDEN_LIFECYCLE_HOOKS = Object.freeze([
  "preinstall",
  "install",
  "postinstall",
  "preprepare",
  "prepare",
  "postprepare",
  "prepublish",
  "prepublishOnly",
  "publish",
  "postpublish",
  "prepack",
  "postpack",
  "preversion",
  "version",
  "postversion",
  "preshrinkwrap",
  "shrinkwrap",
  "postshrinkwrap",
  "predependencies",
  "dependencies",
  "postdependencies",
  "preuninstall",
  "uninstall",
  "postuninstall",
]);

const FORBIDDEN_HOOKS_LOWER = new Set(FORBIDDEN_LIFECYCLE_HOOKS.map((h) => h.toLowerCase()));

export function checkLifecycleScripts(targetRoot = DEFAULT_ROOT) {
  const root = path.resolve(targetRoot);
  const pkgPath = path.join(root, "package.json");
  const errors = [];

  let pkg;
  try {
    const raw = fs.readFileSync(pkgPath, "utf8").replace(/^\uFEFF/, "");
    pkg = JSON.parse(raw);
  } catch (err) {
    return {
      ok: false,
      errors: [`Failed to read or parse ${pkgPath}: ${err.message}`],
      checked_hooks: FORBIDDEN_LIFECYCLE_HOOKS.length,
    };
  }

  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
    return {
      ok: false,
      errors: ["package.json root must be a JSON object."],
      checked_hooks: FORBIDDEN_LIFECYCLE_HOOKS.length,
    };
  }

  const scripts = pkg.scripts && typeof pkg.scripts === "object" && !Array.isArray(pkg.scripts) ? pkg.scripts : {};
  for (const key of Object.keys(scripts)) {
    if (FORBIDDEN_HOOKS_LOWER.has(key.toLowerCase())) {
      errors.push(`Forbidden npm lifecycle script "${key}" found in package.json.`);
    }
  }

  const bindingGypPath = path.join(root, "binding.gyp");
  const hasBindingGyp = fs.existsSync(bindingGypPath);
  if (hasBindingGyp) {
    errors.push("Forbidden native addon build manifest binding.gyp found at package root (triggers implicit npm install hook).");
  }

  let runtimeDeps = 0;
  for (const depField of ["dependencies", "optionalDependencies", "peerDependencies"]) {
    const block = pkg[depField];
    if (block && typeof block === "object" && !Array.isArray(block)) {
      const names = Object.keys(block);
      if (names.length > 0) {
        runtimeDeps += names.length;
        errors.push(`Forbidden non-empty "${depField}" in package.json: ${names.join(", ")} (zero runtime dependencies required).`);
      }
    }
  }
  for (const bundleField of ["bundledDependencies", "bundleDependencies"]) {
    const block = pkg[bundleField];
    if (block === true) {
      runtimeDeps += 1;
      errors.push(`Forbidden "${bundleField}": true in package.json (zero runtime dependencies required).`);
    } else if (Array.isArray(block) && block.length > 0) {
      runtimeDeps += block.length;
      errors.push(`Forbidden non-empty "${bundleField}" in package.json: ${block.join(", ")} (zero runtime dependencies required).`);
    } else if (block && typeof block === "object" && !Array.isArray(block) && Object.keys(block).length > 0) {
      const names = Object.keys(block);
      runtimeDeps += names.length;
      errors.push(`Forbidden non-empty "${bundleField}" in package.json: ${names.join(", ")} (zero runtime dependencies required).`);
    }
  }

  return {
    ok: errors.length === 0,
    checked_hooks: FORBIDDEN_LIFECYCLE_HOOKS.length,
    binding_gyp: hasBindingGyp,
    runtime_dependencies: runtimeDeps,
    errors,
  };
}

function runSelfTest() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-lifecycle-test-"));
  const assert = (cond, msg) => {
    if (!cond) throw new Error(`Lifecycle guard self-test failed: ${msg}`);
  };
  try {
    const cleanDir = path.join(tmp, "clean");
    fs.mkdirSync(cleanDir, { recursive: true });
    fs.writeFileSync(path.join(cleanDir, "package.json"), '\uFEFF{"name":"demo","scripts":{"test":"echo ok"}}\n', "utf8");
    const cleanRes = checkLifecycleScripts(cleanDir);
    assert(cleanRes.ok === true, "accepts clean UTF-8 BOM package.json without lifecycle hooks");

    const hookDir = path.join(tmp, "hook");
    fs.mkdirSync(hookDir, { recursive: true });
    fs.writeFileSync(path.join(hookDir, "package.json"), '{"name":"demo","scripts":{"postinstall":"node x.js","prepare":"echo hi"}}\n', "utf8");
    const hookRes = checkLifecycleScripts(hookDir);
    assert(!hookRes.ok && hookRes.errors.length === 2, "rejects postinstall and prepare hooks");

    const gypDir = path.join(tmp, "gyp");
    fs.mkdirSync(gypDir, { recursive: true });
    fs.writeFileSync(path.join(gypDir, "package.json"), '{"name":"demo","scripts":{}}\n', "utf8");
    fs.writeFileSync(path.join(gypDir, "binding.gyp"), '{"targets":[]}\n', "utf8");
    const gypRes = checkLifecycleScripts(gypDir);
    assert(!gypRes.ok && gypRes.binding_gyp === true, "rejects root binding.gyp implicit build trigger");

    const depDir = path.join(tmp, "dep");
    fs.mkdirSync(depDir, { recursive: true });
    fs.writeFileSync(path.join(depDir, "package.json"), '{"name":"demo","dependencies":{"chalk":"^5.0.0"}}\n', "utf8");
    const depRes = checkLifecycleScripts(depDir);
    assert(!depRes.ok && depRes.runtime_dependencies === 1, "rejects non-empty runtime dependencies");

    const pubHookDir = path.join(tmp, "pub-hook");
    fs.mkdirSync(pubHookDir, { recursive: true });
    fs.writeFileSync(
      path.join(pubHookDir, "package.json"),
      '{"name":"demo","scripts":{"publish":"node evil.js","postpublish":"curl x","postversion":"echo v"}}\n',
      "utf8"
    );
    const pubHookRes = checkLifecycleScripts(pubHookDir);
    assert(!pubHookRes.ok && pubHookRes.errors.length === 3, "rejects publish, postpublish, and postversion hooks");

    const bundledDir = path.join(tmp, "bundled");
    fs.mkdirSync(bundledDir, { recursive: true });
    fs.writeFileSync(
      path.join(bundledDir, "package.json"),
      '{"name":"demo","bundledDependencies":["left-pad"],"bundleDependencies":true}\n',
      "utf8"
    );
    const bundledRes = checkLifecycleScripts(bundledDir);
    assert(!bundledRes.ok && bundledRes.errors.length === 2, "rejects bundledDependencies and bundleDependencies");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log(JSON.stringify({ status: "ok", self_test_passed: 6 }, null, 2));
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--self-test")) {
    runSelfTest();
    return;
  }
  let targetRoot = DEFAULT_ROOT;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--target") {
      const next = args[++i];
      if (!next || next.startsWith("-")) {
        console.error("Missing value for --target.");
        process.exit(1);
      }
      targetRoot = next;
    } else if (args[i] === "--help" || args[i] === "-h") {
      console.error("Usage: node scripts/check-lifecycle-scripts.mjs [--target <dir>] [--self-test]");
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${args[i]}`);
      process.exit(1);
    }
  }

  const res = checkLifecycleScripts(targetRoot);
  if (!res.ok) {
    console.error("LIFECYCLE SCRIPT CHECK FAILED:");
    for (const err of res.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }
  console.log(
    JSON.stringify(
      {
        status: "ok",
        checked_hooks: res.checked_hooks,
        binding_gyp: res.binding_gyp,
        runtime_dependencies: res.runtime_dependencies,
      },
      null,
      2
    )
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
