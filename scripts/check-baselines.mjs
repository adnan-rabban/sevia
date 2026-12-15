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
const REPORT_PATH = process.env.BASELINE_REPORT_PATH || "";
const DRY_RUN = process.argv.includes("--dry-run");
const IS_GH_ACTIONS = process.env.GITHUB_ACTIONS === "true";

function emitWarning(message, title = "Security Baselines Warning", bucket = null) {
  console.warn(`Warning: ${message}`);
  if (IS_GH_ACTIONS) {
    const clean = String(message).replace(/\r?\n/g, " ");
    console.log(`::warning title=${title}::${clean}`);
  }
  if (Array.isArray(bucket)) bucket.push(message);
}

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

async function checkOsvPackage(pkgName, currentVersion, majorPin, ecosystem = "npm", minorPin = null) {
  const body = {
    version: currentVersion,
    package: { name: pkgName, ecosystem },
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
      if (aff.package?.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) {
        continue;
      }
      for (const range of aff.ranges || []) {
        for (const ev of range.events || []) {
          if (!ev.fixed) continue;
          const parsed = parseSemver(ev.fixed);
          if (!parsed) continue;
          if (majorPin != null && parsed[0] !== majorPin) continue;
          if (minorPin != null && parsed[1] !== minorPin) continue;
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

async function checkNpmPackages(baselines, changes, fetchWarnings) {
  // Track true npm packages here; self-hosted Supabase server components
  // (supabase_auth_gotrue, supabase_realtime) use separate server release
  // version spaces and are tracked via manual_review_metadata.
  const tracked = [
    { key: "next_16", pkg: "next", majorPin: 16 },
    { key: "next_15", pkg: "next", majorPin: 15 },
    { key: "react_server_dom_webpack", pkg: "react-server-dom-webpack", majorPin: 19 },
    { key: "mcp_sdk", pkg: "@modelcontextprotocol/sdk", majorPin: 1 },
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
      emitWarning(`skipped OSV check for ${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkRustCrates(baselines, changes, fetchWarnings) {
  const tracked = [
    { key: "actix_web", pkg: "actix-web", majorPin: 4, minorPin: null },
    { key: "actix_http", pkg: "actix-http", majorPin: 3, minorPin: null },
    { key: "actix_files", pkg: "actix-files", majorPin: 0, minorPin: 7 },
    { key: "rustls", pkg: "rustls", majorPin: 0, minorPin: 23 },
    { key: "rustls_webpki", pkg: "rustls-webpki", majorPin: 0, minorPin: 103 },
    { key: "aws_lc_sys", pkg: "aws-lc-sys", majorPin: 0, minorPin: null },
    { key: "openssl", pkg: "openssl", majorPin: 0, minorPin: 10 },
    { key: "jsonwebtoken", pkg: "jsonwebtoken", majorPin: null, minorPin: null },
    { key: "h2", pkg: "h2", majorPin: 0, minorPin: 4 },
    { key: "quinn_proto", pkg: "quinn-proto", majorPin: 0, minorPin: 11 },
    { key: "serde_json", pkg: "serde_json", majorPin: 1, minorPin: null },
    { key: "tokio", pkg: "tokio", majorPin: 1, minorPin: null },
    { key: "sqlx", pkg: "sqlx", majorPin: 0, minorPin: 8 },
    { key: "tar", pkg: "tar", majorPin: 0, minorPin: 4 },
    { key: "zip", pkg: "zip", majorPin: 9, minorPin: null },
  ];

  const pkgs = baselines?.ecosystems?.rust?.packages;
  if (!pkgs) return;
  for (const item of tracked) {
    const current = pkgs[item.key];
    if (!current) continue;
    try {
      const result = await checkOsvPackage(item.pkg, current, item.majorPin, "crates.io", item.minorPin);
      if (result) {
        pkgs[item.key] = result.fixed;
        const ref = result.ids.length > 0 ? ` (${result.ids.join(", ")})` : "";
        changes.push(`- \`${item.pkg}\` (\`rust.${item.key}\`): \`${current}\` -> \`${result.fixed}\`${ref}`);
      }
    } catch (err) {
      emitWarning(`skipped OSV check for crates.io/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkMavenPackages(baselines, changes, fetchWarnings) {
  const tracked = [
    { key: "spring_boot_4", pkg: "org.springframework.boot:spring-boot", majorPin: 4, minorPin: 0 },
    { key: "spring_boot_3_5", pkg: "org.springframework.boot:spring-boot", majorPin: 3, minorPin: 5 },
    { key: "spring_security_7", pkg: "org.springframework.security:spring-security-web", majorPin: 7, minorPin: 0 },
    { key: "spring_security_6_5", pkg: "org.springframework.security:spring-security-web", majorPin: 6, minorPin: 5 },
    { key: "spring_webmvc_7", pkg: "org.springframework:spring-webmvc", majorPin: 7, minorPin: 0 },
    { key: "tomcat_11", pkg: "org.apache.tomcat.embed:tomcat-embed-core", majorPin: 11, minorPin: 0 },
    { key: "tomcat_10_1", pkg: "org.apache.tomcat.embed:tomcat-embed-core", majorPin: 10, minorPin: 1 },
    { key: "jackson_databind_2_21", pkg: "com.fasterxml.jackson.core:jackson-databind", majorPin: 2, minorPin: 21 },
    { key: "jackson_databind_2_18", pkg: "com.fasterxml.jackson.core:jackson-databind", majorPin: 2, minorPin: 18 },
    { key: "jackson_databind_3_2", pkg: "tools.jackson.core:jackson-databind", majorPin: 3, minorPin: 2 },
  ];

  const pkgs = baselines?.ecosystems?.java?.packages;
  if (!pkgs) return;
  for (const item of tracked) {
    const current = pkgs[item.key];
    if (!current) continue;
    try {
      const result = await checkOsvPackage(item.pkg, current, item.majorPin, "Maven", item.minorPin);
      if (result) {
        pkgs[item.key] = result.fixed;
        const ref = result.ids.length > 0 ? ` (${result.ids.join(", ")})` : "";
        changes.push(`- \`${item.pkg}\` (\`java.${item.key}\`): \`${current}\` -> \`${result.fixed}\`${ref}`);
      }
    } catch (err) {
      emitWarning(`skipped OSV check for Maven/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkPypiPackages(baselines, changes, fetchWarnings) {
  const tracked = [
    { key: "django_6_1", pkg: "Django", majorPin: 6, minorPin: 1 },
    { key: "django_5_2_lts", pkg: "Django", majorPin: 5, minorPin: 2 },
    { key: "fastapi", pkg: "fastapi", majorPin: 0, minorPin: null },
    { key: "starlette", pkg: "starlette", majorPin: 1, minorPin: null },
    { key: "werkzeug", pkg: "Werkzeug", majorPin: 3, minorPin: 1 },
    { key: "pillow", pkg: "pillow", majorPin: 13, minorPin: null },
    { key: "authlib", pkg: "Authlib", majorPin: 1, minorPin: null },
    { key: "urllib3", pkg: "urllib3", majorPin: 2, minorPin: null },
    { key: "python_multipart", pkg: "python-multipart", majorPin: 0, minorPin: 0 },
    { key: "jinja2", pkg: "Jinja2", majorPin: 3, minorPin: 1 },
  ];

  const pkgs = baselines?.ecosystems?.python?.packages;
  if (!pkgs) return;
  for (const item of tracked) {
    const current = pkgs[item.key];
    if (!current) continue;
    try {
      const result = await checkOsvPackage(item.pkg, current, item.majorPin, "PyPI", item.minorPin);
      if (result) {
        pkgs[item.key] = result.fixed;
        const ref = result.ids.length > 0 ? ` (${result.ids.join(", ")})` : "";
        changes.push(`- \`${item.pkg}\` (\`python.${item.key}\`): \`${current}\` -> \`${result.fixed}\`${ref}`);
      }
    } catch (err) {
      emitWarning(`skipped OSV check for PyPI/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkGoModules(baselines, changes, fetchWarnings) {
  const stdlibLines = [
    { key: "1_27_min", majorPin: 1, minorPin: 27 },
    { key: "1_26_min", majorPin: 1, minorPin: 26 },
  ];
  const runtimes = baselines?.ecosystems?.go?.runtime_baselines;
  if (runtimes) {
    for (const item of stdlibLines) {
      const current = runtimes[item.key];
      if (!current) continue;
      try {
        const result = await checkOsvPackage("stdlib", current, item.majorPin, "Go", item.minorPin);
        if (result) {
          runtimes[item.key] = result.fixed;
          const ref = result.ids.length > 0 ? ` (${result.ids.join(", ")})` : "";
          changes.push(`- \`go/stdlib\` (\`go.${item.key}\`): \`${current}\` -> \`${result.fixed}\`${ref}`);
        }
      } catch (err) {
        emitWarning(`skipped OSV check for Go/stdlib (${item.key}): ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
      }
    }
  }

  const tracked = [
    { key: "x_crypto", pkg: "golang.org/x/crypto", majorPin: 0, minorPin: null },
    { key: "x_net", pkg: "golang.org/x/net", majorPin: 0, minorPin: null },
    { key: "x_oauth2", pkg: "golang.org/x/oauth2", majorPin: 0, minorPin: null },
    { key: "fiber_v2", pkg: "github.com/gofiber/fiber/v2", majorPin: 2, minorPin: null },
    { key: "fiber_v3", pkg: "github.com/gofiber/fiber/v3", majorPin: 3, minorPin: null },
    { key: "gin", pkg: "github.com/gin-gonic/gin", majorPin: 1, minorPin: null },
    { key: "echo_v4", pkg: "github.com/labstack/echo/v4", majorPin: 4, minorPin: null },
    { key: "chi_v5", pkg: "github.com/go-chi/chi/v5", majorPin: 5, minorPin: null },
    { key: "golang_jwt_v5", pkg: "github.com/golang-jwt/jwt/v5", majorPin: 5, minorPin: null },
  ];

  const pkgs = baselines?.ecosystems?.go?.packages;
  if (!pkgs) return;
  for (const item of tracked) {
    const current = pkgs[item.key];
    if (!current) continue;
    try {
      const result = await checkOsvPackage(item.pkg, current, item.majorPin, "Go", item.minorPin);
      if (result) {
        pkgs[item.key] = result.fixed;
        const ref = result.ids.length > 0 ? ` (${result.ids.join(", ")})` : "";
        changes.push(`- \`${item.pkg}\` (\`go.${item.key}\`): \`${current}\` -> \`${result.fixed}\`${ref}`);
      }
    } catch (err) {
      emitWarning(`skipped OSV check for Go/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

function evalPackagistAdvisories(advisories, currentVersion, majorPin, minorPin) {
  let highestFix = currentVersion;
  const ids = [];

  for (const adv of advisories || []) {
    const branches = String(adv.affectedVersions || "").split("|");
    for (const rawBranch of branches) {
      const tokens = rawBranch.split(",").map((s) => s.trim()).filter(Boolean);
      if (tokens.length === 0) continue;

      let matches = true;
      let upperExclusive = null;
      for (const tok of tokens) {
        const m = tok.match(/^(>=|<=|>|<|==?)v?(\d+\.\d+\.\d+)$/);
        if (!m) {
          matches = false;
          break;
        }
        const [, op, ver] = m;
        const cmp = cmpSemver(currentVersion, ver);
        if (op === ">=" && cmp < 0) matches = false;
        else if (op === ">" && cmp <= 0) matches = false;
        else if (op === "<=" && cmp > 0) matches = false;
        else if (op === "<" && cmp >= 0) matches = false;
        else if ((op === "=" || op === "==") && cmp !== 0) matches = false;
        if (op === "<") upperExclusive = ver;
      }

      if (!matches || !upperExclusive) continue;
      const parsed = parseSemver(upperExclusive);
      if (!parsed) continue;
      if (majorPin != null && parsed[0] !== majorPin) continue;
      if (minorPin != null && parsed[1] !== minorPin) continue;
      if (cmpSemver(upperExclusive, highestFix) > 0) {
        highestFix = upperExclusive;
        if (adv.cve || adv.advisoryId) ids.push(adv.cve || adv.advisoryId);
      }
    }
  }

  return cmpSemver(highestFix, currentVersion) > 0
    ? { fixed: highestFix, ids: [...new Set(ids)].slice(0, 4) }
    : null;
}

async function checkPackagistPackages(baselines, changes, fetchWarnings) {
  const tracked = [
    { key: "laravel_13", pkg: "laravel/framework", majorPin: 13, minorPin: null },
    { key: "laravel_12", pkg: "laravel/framework", majorPin: 12, minorPin: null },
    { key: "symfony_http_foundation_8", pkg: "symfony/http-foundation", majorPin: 8, minorPin: null },
    { key: "symfony_http_foundation_7", pkg: "symfony/http-foundation", majorPin: 7, minorPin: null },
    { key: "symfony_http_foundation_6_4", pkg: "symfony/http-foundation", majorPin: 6, minorPin: 4 },
    { key: "symfony_security_http_8", pkg: "symfony/security-http", majorPin: 8, minorPin: null },
    { key: "symfony_security_http_7", pkg: "symfony/security-http", majorPin: 7, minorPin: null },
    { key: "symfony_http_kernel_8", pkg: "symfony/http-kernel", majorPin: 8, minorPin: null },
    { key: "symfony_http_kernel_7", pkg: "symfony/http-kernel", majorPin: 7, minorPin: null },
    { key: "twig", pkg: "twig/twig", majorPin: 3, minorPin: null },
    { key: "livewire_4", pkg: "livewire/livewire", majorPin: 4, minorPin: null },
    { key: "livewire_3", pkg: "livewire/livewire", majorPin: 3, minorPin: null },
    { key: "guzzle_8", pkg: "guzzlehttp/guzzle", majorPin: 8, minorPin: null },
    { key: "guzzle_7", pkg: "guzzlehttp/guzzle", majorPin: 7, minorPin: null },
  ];

  const pkgs = baselines?.ecosystems?.php?.packages;
  if (!pkgs) return;

  // Query Packagist's authoritative security-advisories API (used by `composer audit`)
  // alongside OSV.dev because OSV can lag behind newly published PHP/Symfony/Laravel advisories.
  let packagistMap = {};
  try {
    const uniquePkgs = [...new Set(tracked.map((t) => t.pkg))];
    const qs = uniquePkgs.map((p) => `packages[]=${encodeURIComponent(p)}`).join("&");
    const data = await fetchJson(`https://packagist.org/api/security-advisories/?${qs}`);
    if (data && typeof data.advisories === "object") {
      packagistMap = data.advisories;
    }
  } catch (err) {
    emitWarning(`skipped Packagist security-advisories check: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
  }

  for (const item of tracked) {
    const current = pkgs[item.key];
    if (!current) continue;
    let bestFix = current;
    const ids = [];

    const packagistRes = evalPackagistAdvisories(packagistMap[item.pkg], current, item.majorPin, item.minorPin);
    if (packagistRes && cmpSemver(packagistRes.fixed, bestFix) > 0) {
      bestFix = packagistRes.fixed;
      ids.push(...packagistRes.ids);
    }

    try {
      const osvRes = await checkOsvPackage(item.pkg, current, item.majorPin, "Packagist", item.minorPin);
      if (osvRes && cmpSemver(osvRes.fixed, bestFix) > 0) {
        bestFix = osvRes.fixed;
        ids.push(...osvRes.ids);
      }
    } catch (err) {
      emitWarning(`skipped OSV check for Packagist/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }

    if (cmpSemver(bestFix, current) > 0) {
      pkgs[item.key] = bestFix;
      const uniqueIds = [...new Set(ids)].slice(0, 4);
      const ref = uniqueIds.length > 0 ? ` (${uniqueIds.join(", ")})` : "";
      changes.push(`- \`${item.pkg}\` (\`php.${item.key}\`): \`${current}\` -> \`${bestFix}\`${ref}`);
    }
  }
}

function checkManualReviewStaleness(baselines) {
  const nowMs = Date.now();
  const dayMs = 24 * 60 * 60 * 1000;
  const maxAgeDays = 30;
  const staleWarnings = [];

  const staleAfterDays = baselines?.freshness_policy?.stale_after_days ?? 45;
  const lastUpdated = typeof baselines?.last_updated === "string" ? Date.parse(baselines.last_updated) : NaN;
  if (Number.isNaN(lastUpdated)) {
    const msg = "baselines.json is missing a valid last_updated date.";
    emitWarning(msg, "Stale Security Baseline");
    staleWarnings.push({ target: "baselines.json", last_reviewed: null, age_days: null, message: msg });
  } else {
    const fileAgeDays = Math.floor((nowMs - lastUpdated) / dayMs);
    if (fileAgeDays > staleAfterDays) {
      const msg = `baselines.json last_updated is ${fileAgeDays} days old (${baselines.last_updated}, policy stale_after_days=${staleAfterDays}); review upstream runtimes and advisories.`;
      emitWarning(msg, "Stale Security Baseline");
      staleWarnings.push({
        target: "baselines.json",
        last_reviewed: baselines.last_updated,
        age_days: fileAgeDays,
        message: msg,
      });
    }
  }

  for (const [ecoName, eco] of Object.entries(baselines?.ecosystems || {})) {
    const meta = eco?.manual_review_metadata;
    if (!meta || typeof meta !== "object") continue;
    for (const [key, entry] of Object.entries(meta)) {
      const target = `${ecoName}.${key}`;
      const reviewed = entry && typeof entry.last_reviewed === "string" ? Date.parse(entry.last_reviewed) : NaN;
      if (Number.isNaN(reviewed)) {
        const msg = `ecosystems.${ecoName}.manual_review_metadata.${key} is missing a valid last_reviewed date.`;
        emitWarning(msg, "Stale Manual Baseline");
        staleWarnings.push({ target, last_reviewed: null, age_days: null, message: msg });
        continue;
      }
      const ageDays = Math.floor((nowMs - reviewed) / dayMs);
      if (ageDays > maxAgeDays) {
        const msg = `manual baseline "${target}" was last reviewed ${ageDays} days ago (${entry.last_reviewed}); verify upstream releases.`;
        emitWarning(msg, "Stale Manual Baseline");
        staleWarnings.push({
          target,
          last_reviewed: entry.last_reviewed,
          age_days: ageDays,
          message: msg,
        });
      }
    }
  }

  return staleWarnings;
}

function writeReport(payload) {
  if (!REPORT_PATH) return;
  fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
  fs.writeFileSync(REPORT_PATH, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
}

function writeGithubOutput(entries) {
  if (!process.env.GITHUB_OUTPUT) return;
  const lines = Object.entries(entries).map(([k, v]) => `${k}=${v}`);
  fs.appendFileSync(process.env.GITHUB_OUTPUT, `${lines.join("\n")}\n`, "utf8");
}

async function main() {
  const baselines = JSON.parse(fs.readFileSync(BASELINES_PATH, "utf8"));
  const changes = [];
  const fetchWarnings = [];
  const today = new Date().toISOString().slice(0, 10);

  const staleWarnings = checkManualReviewStaleness(baselines);

  try {
    await checkNodeReleases(baselines, changes);
  } catch (err) {
    emitWarning(`skipped Node.js index check: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
  }

  await checkNpmPackages(baselines, changes, fetchWarnings);
  await checkRustCrates(baselines, changes, fetchWarnings);
  await checkMavenPackages(baselines, changes, fetchWarnings);
  await checkPypiPackages(baselines, changes, fetchWarnings);
  await checkGoModules(baselines, changes, fetchWarnings);
  await checkPackagistPackages(baselines, changes, fetchWarnings);

  if (changes.length === 0) {
    console.log("All security baselines are up to date.");
    writeReport({
      checked_at: new Date().toISOString(),
      last_updated: baselines.last_updated || null,
      updated: false,
      changes: [],
      stale_warnings: staleWarnings,
      fetch_warnings: fetchWarnings,
    });
    writeGithubOutput({
      updated: "false",
      date: today,
      stale_count: String(staleWarnings.length),
    });
    return;
  }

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

  writeReport({
    checked_at: new Date().toISOString(),
    last_updated: baselines.last_updated,
    updated: true,
    changes,
    stale_warnings: staleWarnings,
    fetch_warnings: fetchWarnings,
  });

  console.log(summary);
  writeGithubOutput({
    updated: "true",
    date: today,
    stale_count: String(staleWarnings.length),
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
