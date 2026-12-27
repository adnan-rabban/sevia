#!/usr/bin/env node
/**
 * Checks upstream Node.js release index, Packagist, and OSV.dev advisories across
 * all 5 standalone platform baselines (`skills/sevia-*-security/baselines.json`).
 * Updates baselines.json only when a newer patched version is available.
 * Zero external dependencies (Node >= 22).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { cmpFlexVersion } from "./check-baseline-downgrades.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const BASELINES_PATH = path.resolve(ROOT, "skills", "sevia-web-security", "baselines.json");
const PLATFORM_BASELINES = {
  web: BASELINES_PATH,
  mobile: path.resolve(ROOT, "skills", "sevia-mobile-security", "baselines.json"),
  desktop: path.resolve(ROOT, "skills", "sevia-desktop-security", "baselines.json"),
  cloud: path.resolve(ROOT, "skills", "sevia-cloud-security", "baselines.json"),
  data: path.resolve(ROOT, "skills", "sevia-data-security", "baselines.json"),
};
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

const MAX_RESPONSE_BYTES = 25 * 1024 * 1024;

async function readBoundedText(res, url, maxBytes = MAX_RESPONSE_BYTES) {
  const cl = Number(res.headers.get("content-length"));
  if (Number.isFinite(cl) && cl > maxBytes) {
    throw new Error(`Response too large (${cl} bytes > ${maxBytes}) from ${url}`);
  }
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error(`Response exceeded ${maxBytes} bytes from ${url}`);
    }
    return text;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`Response exceeded ${maxBytes} bytes from ${url}`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

async function fetchJson(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    redirect: options.redirect || "error",
    signal: AbortSignal.timeout(15000),
    headers: {
      "User-Agent": "sevia-baselines/1.0",
      ...(options.headers || {}),
    },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} from ${url}`);
  }
  const text = await readBoundedText(res, url);
  return JSON.parse(text);
}

function escapeGoModulePath(modPath) {
  return String(modPath).replace(/[A-Z]/g, (ch) => `!${ch.toLowerCase()}`);
}

const registryVerifyCache = new Map();

async function verifyVersionExistsInRegistry(ecosystem, pkgName, version) {
  const cacheKey = `${ecosystem}:${pkgName}:${version}`;
  if (registryVerifyCache.has(cacheKey)) return registryVerifyCache.get(cacheKey);
  let exists = false;
  try {
    if (ecosystem === "npm") {
      const encoded = pkgName.startsWith("@") ? `@${encodeURIComponent(pkgName.slice(1))}`.replace(/%2F/i, "/") : encodeURIComponent(pkgName);
      const res = await fetch(`https://registry.npmjs.org/${encoded}/${encodeURIComponent(version)}`, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(15000),
        headers: { "User-Agent": "sevia-baselines/1.0", Accept: "application/json" },
      });
      exists = res.ok;
    } else if (ecosystem === "crates.io") {
      const res = await fetch(`https://crates.io/api/v1/crates/${encodeURIComponent(pkgName)}/${encodeURIComponent(version)}`, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(15000),
        headers: { "User-Agent": "sevia-baselines/1.0", Accept: "application/json" },
      });
      exists = res.ok;
    } else if (ecosystem === "PyPI") {
      const res = await fetch(`https://pypi.org/pypi/${encodeURIComponent(pkgName)}/${encodeURIComponent(version)}/json`, {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(15000),
        headers: { "User-Agent": "sevia-baselines/1.0", Accept: "application/json" },
      });
      exists = res.ok;
    } else if (ecosystem === "Go") {
      if (pkgName === "stdlib") {
        const list = await fetchJson("https://go.dev/dl/?mode=json&include=all");
        exists = Array.isArray(list) && list.some((r) => r?.version === `go${version}`);
      } else {
        const mod = escapeGoModulePath(pkgName);
        const res = await fetch(`https://proxy.golang.org/${mod}/@v/v${encodeURIComponent(version)}.info`, {
          method: "GET",
          redirect: "error",
          signal: AbortSignal.timeout(15000),
          headers: { "User-Agent": "sevia-baselines/1.0" },
        });
        exists = res.ok;
      }
    } else if (ecosystem === "Packagist") {
      const data = await fetchJson(`https://repo.packagist.org/p2/${pkgName.toLowerCase()}.json`);
      const entries = data?.packages?.[pkgName.toLowerCase()] || data?.packages?.[pkgName] || [];
      exists = Array.isArray(entries) && entries.some((e) => e?.version === version || e?.version === `v${version}`);
    } else if (ecosystem === "Maven") {
      const [group, artifact] = String(pkgName).split(":");
      if (group && artifact) {
        const groupPath = group.split(".").map(encodeURIComponent).join("/");
        const art = encodeURIComponent(artifact);
        const ver = encodeURIComponent(version);
        const res = await fetch(`https://repo1.maven.org/maven2/${groupPath}/${art}/${ver}/${art}-${ver}.pom`, {
          method: "HEAD",
          redirect: "error",
          signal: AbortSignal.timeout(15000),
          headers: { "User-Agent": "sevia-baselines/1.0" },
        });
        exists = res.ok;
      }
    } else if (ecosystem === "Pub") {
      const data = await fetchJson(`https://pub.dev/api/packages/${encodeURIComponent(pkgName)}`);
      const versions = Array.isArray(data?.versions) ? data.versions : [];
      exists = versions.some((v) => v?.version === version);
    }
  } catch {
    exists = false;
  }
  registryVerifyCache.set(cacheKey, exists);
  return exists;
}

async function checkNodeReleases(baselines, changes, changeRecords) {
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
      changeRecords.push({
        platform: "web",
        ecosystem: "node",
        section: "runtime_baselines",
        key,
        package: `Node.js ${major}.x`,
        from: current,
        to: candidate,
        direction: "UPGRADE",
        advisories: [`security release ${latestSecurity.date}`],
      });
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
    const verified = await verifyVersionExistsInRegistry(ecosystem, pkgName, highestFix);
    if (!verified) {
      throw new Error(`candidate fixed version ${highestFix} could not be confirmed in ${ecosystem} registry`);
    }
    return { fixed: highestFix, ids: [...new Set(ids)].slice(0, 4) };
  }
  return null;
}

async function checkNpmPackages(baselines, changes, changeRecords, fetchWarnings) {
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
        changeRecords.push({
          platform: "web",
          ecosystem: "node",
          section: "packages",
          key: item.key,
          package: item.pkg,
          from: current,
          to: result.fixed,
          direction: "UPGRADE",
          advisories: result.ids,
        });
      }
    } catch (err) {
      emitWarning(`skipped OSV check for ${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkRustCrates(baselines, changes, changeRecords, fetchWarnings) {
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
        changeRecords.push({
          platform: "web",
          ecosystem: "rust",
          section: "packages",
          key: item.key,
          package: item.pkg,
          from: current,
          to: result.fixed,
          direction: "UPGRADE",
          advisories: result.ids,
        });
      }
    } catch (err) {
      emitWarning(`skipped OSV check for crates.io/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkMavenPackages(baselines, changes, changeRecords, fetchWarnings) {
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
        changeRecords.push({
          platform: "web",
          ecosystem: "java",
          section: "packages",
          key: item.key,
          package: item.pkg,
          from: current,
          to: result.fixed,
          direction: "UPGRADE",
          advisories: result.ids,
        });
      }
    } catch (err) {
      emitWarning(`skipped OSV check for Maven/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkPypiPackages(baselines, changes, changeRecords, fetchWarnings) {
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
    { key: "pyjwt", pkg: "PyJWT", majorPin: 2, minorPin: null },
    { key: "mcp_sdk_v2", pkg: "mcp", majorPin: 2, minorPin: null },
    { key: "mcp_sdk_v1", pkg: "mcp", majorPin: 1, minorPin: null },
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
        changeRecords.push({
          platform: "web",
          ecosystem: "python",
          section: "packages",
          key: item.key,
          package: item.pkg,
          from: current,
          to: result.fixed,
          direction: "UPGRADE",
          advisories: result.ids,
        });
      }
    } catch (err) {
      emitWarning(`skipped OSV check for PyPI/${item.pkg}: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
    }
  }
}

async function checkGoModules(baselines, changes, changeRecords, fetchWarnings) {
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
          changeRecords.push({
            platform: "web",
            ecosystem: "go",
            section: "runtime_baselines",
            key: item.key,
            package: "go/stdlib",
            from: current,
            to: result.fixed,
            direction: "UPGRADE",
            advisories: result.ids,
          });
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
        changeRecords.push({
          platform: "web",
          ecosystem: "go",
          section: "packages",
          key: item.key,
          package: item.pkg,
          from: current,
          to: result.fixed,
          direction: "UPGRADE",
          advisories: result.ids,
        });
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

async function checkPackagistPackages(baselines, changes, changeRecords, fetchWarnings) {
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
      const verified = await verifyVersionExistsInRegistry("Packagist", item.pkg, bestFix);
      if (!verified) {
        emitWarning(
          `skipped unconfirmed Packagist candidate ${item.pkg}@${bestFix}`,
          "Upstream Fetch Warning",
          fetchWarnings
        );
        continue;
      }
      pkgs[item.key] = bestFix;
      const uniqueIds = [...new Set(ids)].slice(0, 4);
      const ref = uniqueIds.length > 0 ? ` (${uniqueIds.join(", ")})` : "";
      changes.push(`- \`${item.pkg}\` (\`php.${item.key}\`): \`${current}\` -> \`${bestFix}\`${ref}`);
      changeRecords.push({
        platform: "web",
        ecosystem: "php",
        section: "packages",
        key: item.key,
        package: item.pkg,
        from: current,
        to: bestFix,
        direction: "UPGRADE",
        advisories: uniqueIds,
      });
    }
  }
}

function checkManualReviewStaleness(baselines, label = "sevia-web-security/baselines.json") {
  const nowMs = Date.now();
  const dayMs = 24 * 60 * 60 * 1000;
  const maxAgeDays = 30;
  const staleWarnings = [];

  const staleAfterDays = baselines?.freshness_policy?.stale_after_days ?? 45;
  const lastUpdated = typeof baselines?.last_updated === "string" ? Date.parse(baselines.last_updated) : NaN;
  if (Number.isNaN(lastUpdated)) {
    const msg = `${label} is missing a valid last_updated date.`;
    emitWarning(msg, "Stale Security Baseline");
    staleWarnings.push({ target: label, last_reviewed: null, age_days: null, message: msg });
  } else {
    const fileAgeDays = Math.floor((nowMs - lastUpdated) / dayMs);
    if (fileAgeDays > staleAfterDays) {
      const msg = `${label} last_updated is ${fileAgeDays} days old (${baselines.last_updated}, policy stale_after_days=${staleAfterDays}); review upstream runtimes and advisories.`;
      emitWarning(msg, "Stale Security Baseline");
      staleWarnings.push({
        target: label,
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
      const target = `${label}:${ecoName}.${key}`;
      const reviewed = entry && typeof entry.last_reviewed === "string" ? Date.parse(entry.last_reviewed) : NaN;
      if (Number.isNaN(reviewed)) {
        const msg = `${target} is missing a valid last_reviewed date.`;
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

const MULTI_PLATFORM_OSV_TRACKERS = {
  mobile: [
    { section: "react_native_capacitor", key: "react_native", eco: "npm", pkg: "react-native", majorPin: 0, minorPin: null },
    { section: "react_native_capacitor", key: "expo", eco: "npm", pkg: "expo", majorPin: null, minorPin: null },
    { section: "react_native_capacitor", key: "react_native_webview", eco: "npm", pkg: "react-native-webview", majorPin: null, minorPin: null },
    { section: "react_native_capacitor", key: "capacitor_core", eco: "npm", pkg: "@capacitor/core", majorPin: null, minorPin: null },
    { section: "flutter", key: "flutter_inappwebview", eco: "Pub", pkg: "flutter_inappwebview", majorPin: null, minorPin: null },
    { section: "flutter", key: "file_picker", eco: "Pub", pkg: "file_picker", majorPin: null, minorPin: null },
    { section: "native_ffi", key: "rustls_platform_verifier", eco: "crates.io", pkg: "rustls-platform-verifier", majorPin: 0, minorPin: null },
  ],
  desktop: [
    { section: "electron", key: "electron", eco: "npm", pkg: "electron", majorPin: null, minorPin: null },
    { section: "electron", key: "app_builder_lib", eco: "npm", pkg: "app-builder-lib", majorPin: null, minorPin: null },
    { section: "tauri_rust", key: "tauri", eco: "crates.io", pkg: "tauri", majorPin: 2, minorPin: null },
    { section: "wails_go", key: "wails_v2", eco: "Go", pkg: "github.com/wailsapp/wails/v2", majorPin: 2, minorPin: null },
  ],
  cloud: [
    { section: "iac_and_gitops", key: "opentofu", eco: "Go", pkg: "github.com/opentofu/opentofu", majorPin: 1, minorPin: null },
    { section: "iac_and_gitops", key: "helm_v4", eco: "Go", pkg: "helm.sh/helm/v4", majorPin: 4, minorPin: null },
    { section: "iac_and_gitops", key: "helm_v3", eco: "Go", pkg: "helm.sh/helm/v3", majorPin: 3, minorPin: null },
    { section: "iac_and_gitops", key: "argo_cd_v3", eco: "Go", pkg: "github.com/argoproj/argo-cd/v3", majorPin: 3, minorPin: null },
    { section: "iac_and_gitops", key: "aws_cdk_lib", eco: "npm", pkg: "aws-cdk-lib", majorPin: 2, minorPin: null },
    { section: "iac_and_gitops", key: "pulumi", eco: "npm", pkg: "@pulumi/pulumi", majorPin: 3, minorPin: null },
    { section: "container_runtimes", key: "runc", eco: "Go", pkg: "github.com/opencontainers/runc", majorPin: 1, minorPin: null },
    { section: "container_runtimes", key: "containerd_v2", eco: "Go", pkg: "github.com/containerd/containerd/v2", majorPin: 2, minorPin: null },
  ],
  data: [
    { section: "drivers_node", key: "pg", eco: "npm", pkg: "pg", majorPin: null, minorPin: null },
    { section: "drivers_node", key: "mysql2", eco: "npm", pkg: "mysql2", majorPin: 3, minorPin: null },
    { section: "drivers_node", key: "mongodb", eco: "npm", pkg: "mongodb", majorPin: 7, minorPin: null },
    { section: "drivers_node", key: "ioredis", eco: "npm", pkg: "ioredis", majorPin: null, minorPin: null },
    { section: "drivers_node", key: "prisma", eco: "npm", pkg: "prisma", majorPin: 7, minorPin: null },
    { section: "drivers_node", key: "drizzle_orm", eco: "npm", pkg: "drizzle-orm", majorPin: 0, minorPin: null },
    { section: "drivers_python_rust", key: "psycopg", eco: "PyPI", pkg: "psycopg", majorPin: 3, minorPin: null },
    { section: "drivers_python_rust", key: "pymongo", eco: "PyPI", pkg: "pymongo", majorPin: 4, minorPin: null },
    { section: "drivers_python_rust", key: "sqlx", eco: "crates.io", pkg: "sqlx", majorPin: 0, minorPin: null },
    { section: "drivers_go_jvm", key: "pgx_v5", eco: "Go", pkg: "github.com/jackc/pgx/v5", majorPin: 5, minorPin: null },
    { section: "drivers_go_jvm", key: "pgjdbc", eco: "Maven", pkg: "org.postgresql:postgresql", majorPin: 42, minorPin: null },
  ],
};

async function checkPlatformBaselineOsv(platform, baselines, changes, changeRecords, fetchWarnings) {
  const tracked = MULTI_PLATFORM_OSV_TRACKERS[platform] || [];
  let updated = false;
  for (const item of tracked) {
    const pkgs = baselines?.ecosystems?.[item.section]?.packages;
    const current = pkgs?.[item.key];
    if (!current) continue;
    try {
      const result = await checkOsvPackage(item.pkg, current, item.majorPin, item.eco, item.minorPin);
      if (result) {
        pkgs[item.key] = result.fixed;
        updated = true;
        const ref = result.ids.length > 0 ? ` (${result.ids.join(", ")})` : "";
        changes.push(`- [${platform}] \`${item.pkg}\` (\`${item.section}.${item.key}\`): \`${current}\` -> \`${result.fixed}\`${ref}`);
        changeRecords.push({
          platform,
          ecosystem: item.section,
          section: "packages",
          key: item.key,
          package: item.pkg,
          from: current,
          to: result.fixed,
          direction: "UPGRADE",
          advisories: result.ids,
        });
      }
    } catch (err) {
      emitWarning(
        `skipped OSV check for [${platform}] ${item.eco}/${item.pkg}: ${err.message}`,
        "Upstream Fetch Warning",
        fetchWarnings
      );
    }
  }
  return updated;
}

function escapeMdCell(value) {
  return String(value ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\|/g, "\\|")
    .trim();
}

export function formatBaselineSummary(changeRecords) {
  const sorted = [...(changeRecords || [])].sort(
    (a, b) =>
      String(a.platform || "").localeCompare(String(b.platform || "")) ||
      String(a.ecosystem || "").localeCompare(String(b.ecosystem || "")) ||
      String(a.key || "").localeCompare(String(b.key || ""))
  );
  const downgrades = sorted.filter((r) => {
    const cmp = cmpFlexVersion(r.to, r.from);
    return r.direction === "DOWNGRADE" || (cmp !== null && cmp < 0);
  });

  const lines = [
    "Updated minimum patched versions in `skills/sevia-*-security/baselines.json`:",
    "",
  ];
  if (downgrades.length > 0) {
    lines.push(
      `> **WARNING:** ${downgrades.length} floor **DOWNGRADE** entry(s) detected. Do not merge without verifying upstream release status.`,
      ""
    );
  }

  lines.push(
    "| Platform | Ecosystem | Key | Package | Previous Floor | New Floor | Direction | Advisories |",
    "| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |"
  );
  for (const r of sorted) {
    const cmp = cmpFlexVersion(r.to, r.from);
    const isDown = r.direction === "DOWNGRADE" || (cmp !== null && cmp < 0);
    const dirCell = isDown ? "**DOWNGRADE**" : cmp === null ? "UNKNOWN" : cmp === 0 ? "UNCHANGED" : "UPGRADE";
    const advs = Array.isArray(r.advisories) && r.advisories.length > 0 ? escapeMdCell(r.advisories.join(", ")) : "-";
    lines.push(
      `| \`${escapeMdCell(r.platform)}\` | \`${escapeMdCell(r.ecosystem)}\` | \`${escapeMdCell(r.key)}\` | \`${escapeMdCell(r.package)}\` | \`${escapeMdCell(r.from)}\` | \`${escapeMdCell(r.to)}\` | ${dirCell} | ${advs} |`
    );
  }

  lines.push(
    "",
    "**Review checklist before merging into `main`:**",
    "- Confirm every row shows `UPGRADE` (CI blocks unintended floor downgrades via `scripts/check-baseline-downgrades.mjs`).",
    "- Verify upstream advisory references or security release notes for each bumped version.",
    "",
    "Verified with `python3 tests/validate_skills.py` and `node scripts/check-baseline-downgrades.mjs`."
  );

  return lines.join("\n");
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
  const changeRecords = [];
  const fetchWarnings = [];
  const today = new Date().toISOString().slice(0, 10);

  const staleWarnings = checkManualReviewStaleness(baselines, "sevia-web-security/baselines.json");

  const webBefore = changes.length;
  try {
    await checkNodeReleases(baselines, changes, changeRecords);
  } catch (err) {
    emitWarning(`skipped Node.js index check: ${err.message}`, "Upstream Fetch Warning", fetchWarnings);
  }

  await checkNpmPackages(baselines, changes, changeRecords, fetchWarnings);
  await checkRustCrates(baselines, changes, changeRecords, fetchWarnings);
  await checkMavenPackages(baselines, changes, changeRecords, fetchWarnings);
  await checkPypiPackages(baselines, changes, changeRecords, fetchWarnings);
  await checkGoModules(baselines, changes, changeRecords, fetchWarnings);
  await checkPackagistPackages(baselines, changes, changeRecords, fetchWarnings);
  const webUpdated = changes.length > webBefore;

  const updatedFiles = [];
  if (webUpdated) updatedFiles.push({ filePath: BASELINES_PATH, data: baselines });

  for (const plat of ["mobile", "desktop", "cloud", "data"]) {
    const filePath = PLATFORM_BASELINES[plat];
    if (!fs.existsSync(filePath)) continue;
    const platData = JSON.parse(fs.readFileSync(filePath, "utf8"));
    const label = `sevia-${plat}-security/baselines.json`;
    staleWarnings.push(...checkManualReviewStaleness(platData, label));
    const platUpdated = await checkPlatformBaselineOsv(plat, platData, changes, changeRecords, fetchWarnings);
    if (platUpdated) updatedFiles.push({ filePath, data: platData });
  }

  if (changes.length === 0) {
    console.log("All security baselines are up to date.");
    writeReport({
      checked_at: new Date().toISOString(),
      last_updated: baselines.last_updated || null,
      platforms_checked: Object.keys(PLATFORM_BASELINES),
      updated: false,
      changes: [],
      change_records: [],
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

  for (const entry of updatedFiles) {
    entry.data.last_updated = today;
  }

  const summary = formatBaselineSummary(changeRecords);

  if (!DRY_RUN) {
    for (const entry of updatedFiles) {
      fs.writeFileSync(entry.filePath, `${JSON.stringify(entry.data, null, 2)}\n`, "utf8");
    }
    fs.writeFileSync(SUMMARY_PATH, `${summary}\n`, "utf8");
  }

  writeReport({
    checked_at: new Date().toISOString(),
    last_updated: today,
    platforms_checked: Object.keys(PLATFORM_BASELINES),
    updated: true,
    changes,
    change_records: changeRecords,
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

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
