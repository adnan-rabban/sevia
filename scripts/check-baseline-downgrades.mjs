#!/usr/bin/env node
/**
 * CI floor-downgrade guard for all 5 standalone platform baselines.json files.
 * Fails non-zero if any tracked runtime, bundled, or package minimum version floor
 * is lowered or if last_updated moves backwards relative to a base git ref or baseline file.
 * Zero external dependencies (Node >= 22).
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const IS_GH_ACTIONS = process.env.GITHUB_ACTIONS === "true";

export const PLATFORM_BASELINE_RELS = Object.freeze([
  "skills/sevia-web-security/baselines.json",
  "skills/sevia-mobile-security/baselines.json",
  "skills/sevia-desktop-security/baselines.json",
  "skills/sevia-cloud-security/baselines.json",
  "skills/sevia-data-security/baselines.json",
]);

const FLOOR_SECTIONS = Object.freeze(["runtime_baselines", "bundled_baselines", "packages"]);

export function parseFlexVersion(raw) {
  const m = String(raw ?? "")
    .trim()
    .replace(/^v/i, "")
    .match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?$/);
  if (!m) return null;
  return [
    Number.parseInt(m[1], 10),
    m[2] !== undefined ? Number.parseInt(m[2], 10) : 0,
    m[3] !== undefined ? Number.parseInt(m[3], 10) : 0,
    m[4] !== undefined ? Number.parseInt(m[4], 10) : 0,
  ];
}

export function cmpFlexVersion(a, b) {
  const pa = parseFlexVersion(a);
  const pb = parseFlexVersion(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 4; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

export function diffBaselineObjects(beforeObj, afterObj, label = "baselines.json") {
  const downgrades = [];
  const upgrades = [];
  const removals = [];
  const additions = [];
  const errors = [];

  if (!afterObj || typeof afterObj !== "object" || Array.isArray(afterObj)) {
    return {
      ok: false,
      downgrades,
      upgrades,
      removals,
      additions,
      errors: [`${label}: after baseline must be a JSON object.`],
    };
  }

  const beforeDate = typeof beforeObj?.last_updated === "string" ? beforeObj.last_updated : null;
  const afterDate = typeof afterObj?.last_updated === "string" ? afterObj.last_updated : null;
  if (
    beforeDate &&
    afterDate &&
    /^\d{4}-\d{2}-\d{2}$/.test(beforeDate) &&
    /^\d{4}-\d{2}-\d{2}$/.test(afterDate) &&
    afterDate < beforeDate
  ) {
    downgrades.push({
      target: `${label}:last_updated`,
      from: beforeDate,
      to: afterDate,
    });
  }

  const beforeEcos = beforeObj?.ecosystems && typeof beforeObj.ecosystems === "object" ? beforeObj.ecosystems : {};
  const afterEcos = afterObj?.ecosystems && typeof afterObj.ecosystems === "object" ? afterObj.ecosystems : {};
  const ecoNames = new Set([...Object.keys(beforeEcos), ...Object.keys(afterEcos)]);

  for (const ecoName of [...ecoNames].sort()) {
    const bEco = beforeEcos[ecoName] || {};
    const aEco = afterEcos[ecoName] || {};

    for (const section of FLOOR_SECTIONS) {
      const bMap = bEco?.[section] && typeof bEco[section] === "object" ? bEco[section] : {};
      const aMap = aEco?.[section] && typeof aEco[section] === "object" ? aEco[section] : {};
      const keys = new Set([...Object.keys(bMap), ...Object.keys(aMap)]);

      for (const key of [...keys].sort()) {
        const target = `${label}:${ecoName}.${section}.${key}`;
        const hasBefore = Object.prototype.hasOwnProperty.call(bMap, key);
        const hasAfter = Object.prototype.hasOwnProperty.call(aMap, key);

        if (hasBefore && !hasAfter) {
          removals.push({ target, previous: String(bMap[key]) });
          continue;
        }
        if (!hasBefore && hasAfter) {
          const parsedNew = parseFlexVersion(aMap[key]);
          if (!parsedNew) {
            errors.push(`${target}: invalid version string "${aMap[key]}"`);
          } else {
            additions.push({ target, version: String(aMap[key]) });
          }
          continue;
        }

        const fromVal = String(bMap[key]);
        const toVal = String(aMap[key]);
        if (fromVal === toVal) continue;

        const cmp = cmpFlexVersion(toVal, fromVal);
        if (cmp === null) {
          errors.push(`${target}: cannot compare version change "${fromVal}" -> "${toVal}"`);
        } else if (cmp < 0) {
          downgrades.push({ target, from: fromVal, to: toVal });
        } else if (cmp > 0) {
          upgrades.push({ target, from: fromVal, to: toVal });
        }
      }
    }
  }

  return {
    ok: downgrades.length === 0 && errors.length === 0,
    downgrades,
    upgrades,
    removals,
    additions,
    errors,
  };
}

function readGitJson(ref, relPath) {
  if (!ref || typeof ref !== "string" || ref.startsWith("-")) {
    throw new Error(`Invalid git ref: "${ref}"`);
  }
  try {
    const raw = execFileSync("git", ["show", `${ref}:${relPath}`], {
      cwd: ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return JSON.parse(raw.replace(/^\uFEFF/, ""));
  } catch (err) {
    const stderr = String(err?.stderr || "");
    if (/exists on disk, but not in|does not exist in|path .* does not exist/i.test(stderr)) {
      return null;
    }
    throw new Error(`Failed to read ${ref}:${relPath} via git show: ${stderr.trim() || err.message}`);
  }
}

function readDiskJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, ""));
}

function runSelfTest() {
  const assert = (cond, msg) => {
    if (!cond) throw new Error(`Baseline downgrade guard self-test failed: ${msg}`);
  };
  const base = {
    last_updated: "2026-12-20",
    ecosystems: {
      node: {
        runtime_baselines: { "22_lts": "22.24.0" },
        packages: { next_16: "16.5.2" },
      },
      database_engines: {
        runtime_baselines: { postgresql_18: "18.7", postgresql_14: "14.22" },
      },
      mobile_os: {
        runtime_baselines: { android_active_min: "14" },
      },
    },
  };

  const upgraded = structuredClone(base);
  upgraded.last_updated = "2026-12-21";
  upgraded.ecosystems.node.packages.next_16 = "16.5.3";
  upgraded.ecosystems.database_engines.runtime_baselines.postgresql_18 = "18.10";
  const upRes = diffBaselineObjects(base, upgraded, "test");
  assert(upRes.ok && upRes.upgrades.length === 2 && upRes.downgrades.length === 0, "accepts clean 3-part and 2-part upgrades");

  const unchangedRes = diffBaselineObjects(base, structuredClone(base), "test");
  assert(unchangedRes.ok && unchangedRes.upgrades.length === 0, "accepts unchanged baselines");

  const semverDown = structuredClone(base);
  semverDown.ecosystems.node.packages.next_16 = "16.5.1";
  const semverDownRes = diffBaselineObjects(base, semverDown, "test");
  assert(!semverDownRes.ok && semverDownRes.downgrades.length === 1, "rejects 3-part semver downgrade");

  const twoPartDown = structuredClone(base);
  twoPartDown.ecosystems.database_engines.runtime_baselines.postgresql_18 = "18.6";
  const twoPartRes = diffBaselineObjects(base, twoPartDown, "test");
  assert(!twoPartRes.ok && twoPartRes.downgrades.length === 1, "rejects 2-part version floor downgrade (18.7 -> 18.6)");

  const onePartDown = structuredClone(base);
  onePartDown.ecosystems.mobile_os.runtime_baselines.android_active_min = "13";
  const onePartRes = diffBaselineObjects(base, onePartDown, "test");
  assert(!onePartRes.ok && onePartRes.downgrades.length === 1, "rejects 1-part OS floor downgrade (14 -> 13)");

  const dateBack = structuredClone(base);
  dateBack.last_updated = "2026-12-19";
  const dateBackRes = diffBaselineObjects(base, dateBack, "test");
  assert(!dateBackRes.ok && dateBackRes.downgrades.some((d) => d.target.endsWith(":last_updated")), "rejects last_updated rollback");

  const eolRemoved = structuredClone(base);
  delete eolRemoved.ecosystems.database_engines.runtime_baselines.postgresql_14;
  const eolRes = diffBaselineObjects(base, eolRemoved, "test");
  assert(eolRes.ok && eolRes.removals.length === 1, "records EOL key removal as warning without failing");

  console.log(JSON.stringify({ status: "ok", self_test_passed: 7 }, null, 2));
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    console.error(
      "Usage:\n  node scripts/check-baseline-downgrades.mjs --base <git-ref>\n  node scripts/check-baseline-downgrades.mjs --before <fileA> --after <fileB>\n  node scripts/check-baseline-downgrades.mjs --self-test"
    );
    process.exit(0);
  }
  if (args.includes("--self-test")) {
    runSelfTest();
    return;
  }

  let baseRef = null;
  let beforeFile = null;
  let afterFile = null;
  const takeValue = (flag, idx) => {
    const val = args[idx];
    if (!val || val.startsWith("-")) {
      console.error(`Missing or invalid value for ${flag}.`);
      process.exit(1);
    }
    return val;
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--base") {
      baseRef = takeValue(a, ++i);
    } else if (a === "--before") {
      beforeFile = takeValue(a, ++i);
    } else if (a === "--after") {
      afterFile = takeValue(a, ++i);
    } else {
      console.error(`Unknown argument: ${a}`);
      process.exit(1);
    }
  }

  if (beforeFile || afterFile) {
    if (!beforeFile || !afterFile) {
      console.error("Both --before and --after must be provided together.");
      process.exit(1);
    }
    const res = diffBaselineObjects(readDiskJson(beforeFile), readDiskJson(afterFile), path.basename(afterFile));
    for (const rem of res.removals) {
      const msg = `Baseline key removed: ${rem.target} (was ${rem.previous})`;
      console.warn(`Warning: ${msg}`);
      if (IS_GH_ACTIONS) console.log(`::warning title=Baseline Key Removed::${msg}`);
    }
    if (!res.ok) {
      console.error("BASELINE DOWNGRADE GUARD FAILED:");
      for (const d of res.downgrades) console.error(`  - DOWNGRADE ${d.target}: ${d.from} -> ${d.to}`);
      for (const e of res.errors) console.error(`  - ERROR ${e}`);
      process.exit(1);
    }
    console.log(
      JSON.stringify(
        {
          status: "ok",
          upgrades: res.upgrades.length,
          additions: res.additions.length,
          removals: res.removals.length,
        },
        null,
        2
      )
    );
    return;
  }

  const ref = baseRef || "HEAD";
  const allDowngrades = [];
  const allUpgrades = [];
  const allRemovals = [];
  const allAdditions = [];
  const allErrors = [];

  for (const rel of PLATFORM_BASELINE_RELS) {
    const diskPath = path.join(ROOT, rel);
    if (!fs.existsSync(diskPath)) {
      allErrors.push(`Missing baseline file on disk: ${rel}`);
      continue;
    }
    const beforeObj = readGitJson(ref, rel);
    if (!beforeObj) continue;
    const afterObj = readDiskJson(diskPath);
    const res = diffBaselineObjects(beforeObj, afterObj, rel);
    allDowngrades.push(...res.downgrades);
    allUpgrades.push(...res.upgrades);
    allRemovals.push(...res.removals);
    allAdditions.push(...res.additions);
    allErrors.push(...res.errors);
  }

  for (const rem of allRemovals) {
    const msg = `Baseline key removed relative to ${ref}: ${rem.target} (was ${rem.previous})`;
    console.warn(`Warning: ${msg}`);
    if (IS_GH_ACTIONS) console.log(`::warning title=Baseline Key Removed::${msg}`);
  }

  if (allDowngrades.length > 0 || allErrors.length > 0) {
    console.error(`BASELINE DOWNGRADE GUARD FAILED (vs ${ref}):`);
    for (const d of allDowngrades) {
      const msg = `DOWNGRADE ${d.target}: ${d.from} -> ${d.to}`;
      console.error(`  - ${msg}`);
      if (IS_GH_ACTIONS) console.log(`::error title=Baseline Floor Downgrade::${msg}`);
    }
    for (const e of allErrors) {
      console.error(`  - ERROR ${e}`);
    }
    process.exit(1);
  }

  console.log(
    JSON.stringify(
      {
        status: "ok",
        base_ref: ref,
        files_checked: PLATFORM_BASELINE_RELS.length,
        upgrades: allUpgrades.length,
        additions: allAdditions.length,
        removals: allRemovals.length,
      },
      null,
      2
    )
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
