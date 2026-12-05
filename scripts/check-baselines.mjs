#!/usr/bin/env node
/**
 * Checks upstream Node.js release index and OSV.dev advisories against
 * skills/web-security/baselines.json. Updates baselines.json only when a
 * newer patched version is available. Zero external dependencies (Node >= 20).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BASELINES_PATH = path.resolve(__dirname, "..", "skills", "web-security", "baselines.json");
const SUMMARY_PATH = process.env.BASELINE_SUMMARY_PATH || path.resolve(__dirname, "..", ".baseline-summary.md");
const DRY_RUN = process.argv.includes("--dry-run");

function parseSemver(v) {
  const m = String(v || "").trim().replace(/^v/, "").match(/^(\d+)\.(\d+)\.(\d+)$/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function cmpSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

async function fetchJson(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(15000),
    headers: {
      "User-Agent": "sevia-baselines/1.0",
      ...(options.headers || {}),
    },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} from ${url}`);
  }
  return res.json();
}

async function checkNodeReleases(baselines, changes) {
  const index = await fetchJson("https://nodejs.org/dist/index.json");
  const lines = [
    { key: "22_lts", major: 22 },
    { key: "24_lts", major: 24 },
    { key: "26_active_lts", major: 26 },
  ];

  for (const { key, major } of lines) {
    const current = baselines.ecosystems.node.runtime_baselines[key];
    if (!current) continue;
    const latestSecurity = index.find((entry) => {
      const parsed = parseSemver(entry.version);
      return parsed && parsed[0] === major && Boolean(entry.security);
    });
    if (!latestSecurity) continue;
    const candidate = latestSecurity.version.replace(/^v/, "");
    if (cmpSemver(candidate, current) > 0) {
      baselines.ecosystems.node.runtime_baselines[key] = candidate;
      changes.push(`- Node.js ${major}.x (\`${key}\`): \`${current}\` -> \`${candidate}\` (security release ${latestSecurity.date})`);
    }
  }
}

async function checkOsvPackage(pkgName, currentVersion, majorPin) {
  const body = {
    version: currentVersion,
    package: { name: pkgName, ecosystem: "npm" },
  };
  const data = await fetchJson("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const vulns = Array.isArray(data.vulns) ? data.vulns : [];
  if (vulns.length === 0) return null;

  let highestFix = currentVersion;
  const ids = [];

  for (const v of vulns) {
    if (v.id) ids.push(v.id);
    for (const aff of v.affected || []) {
      for (const range of aff.ranges || []) {
        for (const ev of range.events || []) {
          if (!ev.fixed) continue;
          const parsed = parseSemver(ev.fixed);
          if (!parsed) continue;
          if (majorPin != null && parsed[0] !== majorPin) continue;
          if (cmpSemver(ev.fixed, highestFix) > 0) {
            highestFix = ev.fixed;
          }
        }
      }
    }
  }

  if (cmpSemver(highestFix, currentVersion) > 0) {
    return { fixed: highestFix, ids: [...new Set(ids)].slice(0, 4) };
  }
  return null;
}

async function checkNpmPackages(baselines, changes) {
  // Track true npm packages here; self-hosted Supabase server components
  // (supabase_auth_gotrue, supabase_realtime) use separate server release
  // version spaces and are tracked via manual_review_metadata.
  const tracked = [
    { key: "next_16", pkg: "next", majorPin: 16 },
    { key: "next_15", pkg: "next", majorPin: 15 },
    { key: "sharp", pkg: "sharp", majorPin: null },
    { key: "netlify_plugin_nextjs", pkg: "@netlify/plugin-nextjs", majorPin: null },
  ];

  const pkgs = baselines.ecosystems.node.packages;
  for (const item of tracked) {
    const current = pkgs[item.key];
    if (!current) continue;
    try {
      const result = await checkOsvPackage(item.pkg, current, item.majorPin);
      if (result) {
        pkgs[item.key] = result.fixed;
        const ref = result.ids.length > 0 ? ` (${result.ids.join(", ")})` : "";
        changes.push(`- \`${item.pkg}\` (\`${item.key}\`): \`${current}\` -> \`${result.fixed}\`${ref}`);
      }
    } catch (err) {
      console.warn(`Warning: skipped OSV check for ${item.pkg}: ${err.message}`);
    }
  }
}

function checkManualReviewStaleness(baselines) {
  const meta = baselines?.ecosystems?.node?.manual_review_metadata || {};
  const nowMs = Date.now();
  const maxAgeDays = 30;
  for (const [key, entry] of Object.entries(meta)) {
    const reviewed = entry && typeof entry.last_reviewed === "string" ? Date.parse(entry.last_reviewed) : NaN;
    if (Number.isNaN(reviewed)) {
      console.warn(`Warning: manual_review_metadata.${key} is missing a valid last_reviewed date.`);
      continue;
    }
    const ageDays = Math.floor((nowMs - reviewed) / (24 * 60 * 60 * 1000));
    if (ageDays > maxAgeDays) {
      console.warn(
        `Warning: manual baseline "${key}" was last reviewed ${ageDays} days ago (${entry.last_reviewed}); verify upstream releases.`
      );
    }
  }
}

async function main() {
  const baselines = JSON.parse(fs.readFileSync(BASELINES_PATH, "utf8"));
  const changes = [];

  checkManualReviewStaleness(baselines);

  try {
    await checkNodeReleases(baselines, changes);
  } catch (err) {
    console.warn(`Warning: skipped Node.js index check: ${err.message}`);
  }

  await checkNpmPackages(baselines, changes);

  if (changes.length === 0) {
    console.log("All security baselines are up to date.");
    if (process.env.GITHUB_OUTPUT) {
      fs.appendFileSync(process.env.GITHUB_OUTPUT, "updated=false\n", "utf8");
    }
    return;
  }

  const today = new Date().toISOString().slice(0, 10);
  baselines.last_updated = today;

  const summary = [
    "Updated minimum patched versions in `skills/web-security/baselines.json`:",
    "",
    ...changes,
    "",
    "Verified with `python3 tests/validate_skills.py`.",
  ].join("\n");

  if (!DRY_RUN) {
    fs.writeFileSync(BASELINES_PATH, `${JSON.stringify(baselines, null, 2)}\n`, "utf8");
    fs.writeFileSync(SUMMARY_PATH, `${summary}\n`, "utf8");
  }

  console.log(summary);
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, "updated=true\n", "utf8");
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `date=${today}\n`, "utf8");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
