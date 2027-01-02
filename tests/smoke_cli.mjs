#!/usr/bin/env node
/**
 * Cross-OS CLI syntax, install/update/uninstall, and tilde-expansion smoke tests.
 * Runs cleanly on Linux, macOS, and Windows (PowerShell or bash).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { SARIF_SCHEMA_URI, SARIF_VERSION, buildSarifLog, normalizeSarifUri, sanitizeSarifText } from "../cli/sarif.mjs";
import { sanitizeDoctorText } from "../cli/doctor.mjs";
import { formatTargetInstallWarnings, inspectTargetInstallPreview } from "../cli/tui.mjs";
import {
  collectDirectoryHashes,
  compareHashMaps,
  computeDirectoryTreeDigest,
  hashFileCanonical,
  loadReleaseHashes,
  verifyInstalledSkillIntegrity,
  verifyLegacySkillIntegrity,
} from "../cli/integrity.mjs";
import { formatBaselineSummary } from "../scripts/check-baselines.mjs";
import { filterPriorReleaseTags } from "../scripts/update-release-hashes.mjs";
import {
  NVD_WATCHLIST,
  REPO_WATCHLIST,
  formatFetchError,
  isTransientHttpStatus,
  loadTriagedAdvisories,
  matchesNvdProbe,
  parseRetryAfterMs,
  resolveSameOriginHttpsRedirect,
  resolveTriageStatus,
  shouldRetryFetchError,
  validateWatchlist,
} from "../scripts/check-advisories.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

for (const f of fs.readdirSync(path.join(ROOT, "cli")).filter((n) => n.endsWith(".mjs")).sort()) {
  execFileSync(process.execPath, ["--check", path.join(ROOT, "cli", f)], { stdio: "inherit" });
}
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "check-baselines.mjs")], {
  stdio: "inherit",
});
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "check-advisories.mjs")], {
  stdio: "inherit",
});
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "verify-shared-contracts.mjs")], {
  stdio: "inherit",
});
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "check-lifecycle-scripts.mjs")], {
  stdio: "inherit",
});
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "check-baseline-downgrades.mjs")], {
  stdio: "inherit",
});
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "update-release-hashes.mjs")], {
  stdio: "inherit",
});
execFileSync(process.execPath, [path.join(ROOT, "scripts", "check-advisories.mjs"), "--check-watchlist"], {
  stdio: "pipe",
});
for (const relGuard of [
  path.join("skills", "sevia-web-security", "scripts", "audit-guard.cjs"),
  path.join("skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs"),
  path.join("skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs"),
  path.join("skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs"),
  path.join("skills", "sevia-data-security", "scripts", "data-guard.cjs"),
]) {
  execFileSync(process.execPath, ["--check", path.join(ROOT, relGuard)], { stdio: "inherit" });
}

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
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".agents", "skills", "sevia-web-security", "SKILL.md")), "sevia-web-security installed");
  assert(fs.existsSync(path.join(workDir, ".agents", "skills", "sevia-web-security", "baselines.json")), "baselines.json installed");
  assert(!fs.existsSync(path.join(workDir, ".agents", "skills", "sevia-mobile-security")), "unselected sevia-mobile-security absent");

  const staleFile = path.join(workDir, ".agents", "skills", "sevia-web-security", "scripts", "legacy.js");
  fs.writeFileSync(staleFile, "// stale\n", "utf8");
  const staleUp = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", workDir, "--update"],
    { encoding: "utf8" }
  );
  assert(
    staleUp.status === 1 && fs.existsSync(staleFile) && staleUp.stdout.includes("overwrites local edits"),
    "--update without --force exits 1, preserves unexpected files, and warns that --force overwrites local edits"
  );
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", workDir, "--update", "--force"]);
  assert(!fs.existsSync(staleFile), "--update --force removes stale files and restores verified state");

  const marker = JSON.parse(fs.readFileSync(path.join(workDir, ".agents", "skills", "sevia-web-security", ".sevia.json"), "utf8"));
  assert(marker.managed_by === "sevia" && marker.skill === "sevia-web-security", "install writes .sevia.json ownership marker");

  // Same-named skill from another vendor survives --update and --uninstall (exit 1) unless --force is passed.
  const foreignDir = path.join(workDir, ".cursor", "skills", "sevia-web-security");
  fs.mkdirSync(foreignDir, { recursive: true });
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "---\nname: sevia-web-security\n---\nforeign vendor skill\n", "utf8");
  const foreignUp = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--update"],
    { encoding: "utf8" }
  );
  assert(
    foreignUp.status === 1 && fs.readFileSync(path.join(foreignDir, "SKILL.md"), "utf8").includes("foreign vendor skill"),
    "--update exits 1 and leaves foreign skill untouched without --force"
  );
  const foreignUn = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--uninstall"],
    { encoding: "utf8" }
  );
  assert(foreignUn.status === 1 && fs.existsSync(path.join(foreignDir, "SKILL.md")), "--uninstall exits 1 and leaves foreign skill untouched without --force");

  // Banner-only SKILL.md without verified SHA-256 .sevia.json is refused (exit 1) without --force and removable with --force.
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "---\nname: sevia-web-security\n---\n> Part of **sevia** (`v1.0.0`).\n", "utf8");
  const bannerOnlyUn = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--uninstall"],
    { encoding: "utf8" }
  );
  assert(bannerOnlyUn.status === 1 && fs.existsSync(foreignDir), "--uninstall without --force exits 1 and refuses banner-only install without verified SHA-256 marker");
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--uninstall", "--force"]);
  assert(!fs.existsSync(foreignDir), "--uninstall --force removes banner-only install");

  fs.mkdirSync(foreignDir, { recursive: true });
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "foreign vendor skill\n", "utf8");
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--uninstall", "--force"]);
  assert(!fs.existsSync(foreignDir), "--uninstall --force removes foreign skill");

  // Legacy alias mapping (stderr deprecation warning) + integrity-safe legacy folder preservation unless --force is passed.
  const migDir = path.join(tmp, "legacy-migration");
  const legacySeviaWeb = path.join(migDir, ".agents", "skills", "web-security");
  const legacyForeignMob = path.join(migDir, ".agents", "skills", "mobile-security");
  fs.mkdirSync(legacySeviaWeb, { recursive: true });
  fs.mkdirSync(legacyForeignMob, { recursive: true });
  fs.writeFileSync(path.join(legacySeviaWeb, "SKILL.md"), "---\nname: web-security\n---\n> Part of **sevia** (`v1.4.1`).\n", "utf8");
  fs.writeFileSync(path.join(legacySeviaWeb, ".sevia.json"), JSON.stringify({ managed_by: "sevia", skill: "web-security", version: "1.4.1" }), "utf8");
  fs.writeFileSync(path.join(legacyForeignMob, "SKILL.md"), "---\nname: mobile-security\n---\nforeign third-party mobile skill\n", "utf8");

  const docLegacy = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", migDir], {
    encoding: "utf8",
  });
  assert(
    docLegacy.status === 0 &&
      docLegacy.stdout.includes("Legacy installs") &&
      docLegacy.stdout.includes("web-security") &&
      !docLegacy.stdout.includes("mobile-security"),
    "--doctor flags sevia-owned legacy installs without flagging foreign same-named folders"
  );

  const aliasInstall = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "web-security,mobile-security", "--target", "agents", "--dir", migDir, "--update"],
    { encoding: "utf8" }
  );
  assert(aliasInstall.status === 1, "legacy --skill alias migration exits 1 when unverified legacy folder is left intact without --force");
  assert(
    aliasInstall.stderr.includes('skill name "web-security" is deprecated') &&
      aliasInstall.stderr.includes('mapped to "sevia-web-security"'),
    "legacy --skill alias emits deprecation warning to stderr"
  );
  assert(fs.existsSync(path.join(migDir, ".agents", "skills", "sevia-web-security", "SKILL.md")), "alias installed sevia-web-security");
  assert(fs.existsSync(legacySeviaWeb), "migration without --force leaves unverified legacy web-security folder intact");

  const aliasForceMigrate = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "web-security,mobile-security", "--target", "agents", "--dir", migDir, "--update", "--force"],
    { encoding: "utf8" }
  );
  assert(aliasForceMigrate.status === 0, "legacy --skill alias migration with --force succeeds");
  assert(!fs.existsSync(legacySeviaWeb), "migration with --force cleanly removes sevia-owned legacy web-security folder");
  assert(
    fs.existsSync(path.join(legacyForeignMob, "SKILL.md")) &&
      fs.readFileSync(path.join(legacyForeignMob, "SKILL.md"), "utf8").includes("foreign third-party"),
    "migration preserves foreign third-party legacy mobile-security folder untouched"
  );

  run(["--skill", "all", "--target", "claude", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-mobile-security", "SKILL.md")), "claude sevia-mobile-security installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs")), "claude mobile-guard.cjs installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-desktop-security", "SKILL.md")), "claude sevia-desktop-security installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs")), "claude desktop-guard.cjs installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-cloud-security", "SKILL.md")), "claude sevia-cloud-security installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs")), "claude cloud-guard.cjs installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-data-security", "SKILL.md")), "claude sevia-data-security installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "sevia-data-security", "scripts", "data-guard.cjs")), "claude data-guard.cjs installed");

  run(["--skill", "sevia-desktop-security", "--custom-dir", "./.hermes/skills", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".hermes", "skills", "sevia-desktop-security", "SKILL.md")), "relative custom-dir installed");

  run(
    ["--skill", "sevia-desktop-security", "--custom-dir", "~/.my-agent/skills", "--dir", workDir],
    { HOME: fakeHome, USERPROFILE: fakeHome }
  );
  assert(
    fs.existsSync(path.join(fakeHome, ".my-agent", "skills", "sevia-desktop-security", "SKILL.md")),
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
  run(["inventory", workDir, "--fail-on-red-flags"]);
  run(["inventory", workDir, "--platform", "mobile", "--fail-on-red-flags"]);
  run(["inventory", workDir, "--platform", "desktop", "--fail-on-red-flags"]);
  run(["inventory", workDir, "--platform", "cloud", "--fail-on-red-flags"]);
  run(["inventory", workDir, "--platform", "data", "--fail-on-red-flags"]);
  const allClean = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", workDir, "--platform", "all", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(allClean.status === 0, "inventory --platform all --fail-on-red-flags exits 0 when clean");
  const allCleanJson = JSON.parse(allClean.stdout);
  assert(allCleanJson.platforms.length === 5 && allCleanJson.total_red_flags === 0, "inventory --platform all aggregates all 5 guards");

  // Verify --fail-on-red-flags exits with code 2 when red flags are detected (single-platform & multi-platform)
  const flagDir = path.join(tmp, "flagged");
  fs.mkdirSync(path.join(flagDir, "android", "app", "src", "main"), { recursive: true });
  fs.mkdirSync(path.join(flagDir, "src-tauri"), { recursive: true });
  fs.writeFileSync(path.join(flagDir, "index.ts"), "const a = { rejectUnauthorized: false };\n", "utf8");
  fs.writeFileSync(
    path.join(flagDir, "android", "app", "src", "main", "AndroidManifest.xml"),
    '<application android:usesCleartextTraffic="true"></application>\n',
    "utf8"
  );
  fs.writeFileSync(path.join(flagDir, "src-tauri", "tauri.conf.json"), '{"app":{"security":{"csp":null}}}\n', "utf8");

  const webFail = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", flagDir, "--platform", "web", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(webFail.status === 2, `web --fail-on-red-flags exits 2 on red flags (got ${webFail.status})`);
  const mobFail = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", flagDir, "--platform", "mobile", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(mobFail.status === 2, `mobile --fail-on-red-flags exits 2 on red flags (got ${mobFail.status})`);
  const dskFail = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", flagDir, "--platform", "desktop", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(dskFail.status === 2, `desktop --fail-on-red-flags exits 2 on red flags (got ${dskFail.status})`);
  const autoFail = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", flagDir, "--platform", "auto", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(autoFail.status === 2, `auto multi-platform --fail-on-red-flags exits 2 (got ${autoFail.status})`);
  const autoFailJson = JSON.parse(autoFail.stdout);
  assert(autoFailJson.platforms.includes("mobile") && autoFailJson.platforms.includes("desktop"), "auto detects mobile + desktop manifests");

  const badPlatform = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", workDir, "--platform", "bogus"],
    { stdio: "pipe" }
  );
  assert(badPlatform.status === 1, "inventory rejects invalid --platform value with exit 1");

  // Regression: iOS Runner.entitlements must NOT trigger desktop-guard under --platform auto
  const iosOnlyDir = path.join(tmp, "ios-only");
  fs.mkdirSync(path.join(iosOnlyDir, "ios", "Runner"), { recursive: true });
  fs.writeFileSync(
    path.join(iosOnlyDir, "ios", "Runner", "Runner.entitlements"),
    "<dict><key>com.apple.security.get-task-allow</key><false/><key>com.apple.security.app-sandbox</key><true/></dict>\n",
    "utf8"
  );
  const iosAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", iosOnlyDir], {
    encoding: "utf8",
  });
  assert(iosAuto.status === 0, "ios-only auto inventory succeeds");
  const iosAutoJson = JSON.parse(iosAuto.stdout);
  assert(iosAutoJson.platform === "mobile", `ios-only repo must stay mobile-only (got ${JSON.stringify(iosAutoJson.platforms || iosAutoJson.platform)})`);

  // Regression: macOS entitlements/Info.plist must NOT trigger mobile-guard under --platform auto
  const macOnlyDir = path.join(tmp, "mac-only");
  fs.mkdirSync(path.join(macOnlyDir, "macos"), { recursive: true });
  fs.writeFileSync(
    path.join(macOnlyDir, "macos", "App.entitlements"),
    "<dict>\n  <key>com.apple.security.get-task-allow</key><false/>\n  <key>com.apple.security.app-sandbox</key><true/>\n</dict>\n",
    "utf8"
  );
  fs.writeFileSync(path.join(macOnlyDir, "macos", "Info.plist"), "<dict><key>CFBundleName</key><string>App</string></dict>\n", "utf8");
  const macAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", macOnlyDir, "--fail-on-red-flags"], {
    encoding: "utf8",
  });
  assert(macAuto.status === 0, `mac-only hardened single-line entitlements must pass cleanly (got ${macAuto.status})`);
  const macAutoJson = JSON.parse(macAuto.stdout);
  assert(macAutoJson.platform === "desktop", `mac-only repo must stay desktop-only (got ${JSON.stringify(macAutoJson.platforms || macAutoJson.platform)})`);

  // Regression: generic Heroku/Render app.json (name only, no expo/displayName) must NOT trigger mobile
  const herokuDir = path.join(tmp, "heroku-web");
  fs.mkdirSync(herokuDir, { recursive: true });
  fs.writeFileSync(path.join(herokuDir, "app.json"), '{"name":"my-heroku-api","description":"web"}\n', "utf8");
  const herokuAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", herokuDir], {
    encoding: "utf8",
  });
  assert(herokuAuto.status === 0, "generic app.json auto inventory succeeds");
  const herokuAutoJson = JSON.parse(herokuAuto.stdout);
  assert(herokuAutoJson.platform === undefined && herokuAutoJson.platforms === undefined, "generic app.json routes to web guard only");

  // Regression: Nuxt 3 app.config.ts must NOT trigger mobile in auto inventory or doctor
  const nuxtDir = path.join(tmp, "nuxt-web");
  fs.mkdirSync(nuxtDir, { recursive: true });
  fs.writeFileSync(path.join(nuxtDir, "package.json"), '{"dependencies":{"nuxt":"3.15.0"}}\n', "utf8");
  fs.writeFileSync(path.join(nuxtDir, "app.config.ts"), 'export default defineAppConfig({ theme: "dark" });\n', "utf8");
  const nuxtAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", nuxtDir], {
    encoding: "utf8",
  });
  assert(nuxtAuto.status === 0, "nuxt app.config.ts auto inventory succeeds");
  const nuxtAutoJson = JSON.parse(nuxtAuto.stdout);
  assert(nuxtAutoJson.platform === undefined && nuxtAutoJson.platforms === undefined, "nuxt app.config.ts routes to web guard only");
  const nuxtDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", nuxtDir], {
    encoding: "utf8",
  });
  assert(nuxtDoctor.status === 0 && !nuxtDoctor.stdout.includes("Mobile"), "doctor does not misclassify nuxt app.config.ts as Mobile");

  // Regression: native iOS repo (root MyApp/Info.plist without ios/ dir) and bare RN repo route to mobile-only
  const nativeIosDir = path.join(tmp, "native-ios-root");
  fs.mkdirSync(path.join(nativeIosDir, "MyApp"), { recursive: true });
  fs.writeFileSync(path.join(nativeIosDir, "MyApp", "Info.plist"), "<dict><key>NSAllowsArbitraryLoads</key><false/></dict>\n", "utf8");
  fs.writeFileSync(path.join(nativeIosDir, "Podfile"), "platform :ios, '18.0'\n", "utf8");
  fs.writeFileSync(path.join(nativeIosDir, "Podfile.lock"), "PODS: []\n", "utf8");
  const nativeIosAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", nativeIosDir], {
    encoding: "utf8",
  });
  assert(nativeIosAuto.status === 0 && JSON.parse(nativeIosAuto.stdout).platform === "mobile", "native iOS repo without ios/ dir routes to mobile-only");
  const nativeIosDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", nativeIosDir], {
    encoding: "utf8",
  });
  assert(
    nativeIosDoctor.status === 0 && nativeIosDoctor.stdout.includes("Mobile") && nativeIosDoctor.stdout.includes("present"),
    "doctor detects native iOS Mobile stack and Podfile.lock"
  );

  // Regression: Rust uniffi mobile FFI crate routes to mobile + detected by doctor
  const rustUniffiDir = path.join(tmp, "rust-uniffi");
  fs.mkdirSync(path.join(rustUniffiDir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(rustUniffiDir, "Cargo.toml"),
    '[package]\nname = "mobile-core"\n[dependencies]\nuniffi = "0.29"\n',
    "utf8"
  );
  fs.writeFileSync(path.join(rustUniffiDir, "src", "lib.rs"), "pub fn ping() {}\n", "utf8");
  const rustUniffiAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", rustUniffiDir], {
    encoding: "utf8",
  });
  assert(rustUniffiAuto.status === 0 && JSON.parse(rustUniffiAuto.stdout).platform === "mobile", "Rust uniffi crate routes to mobile-only");
  const rustUniffiDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", rustUniffiDir], {
    encoding: "utf8",
  });
  assert(
    rustUniffiDoctor.status === 0 && rustUniffiDoctor.stdout.includes("Rust") && rustUniffiDoctor.stdout.includes("Mobile"),
    "doctor detects Rust + Mobile for uniffi crate"
  );

  // Rust Cargo.toml auto-detection: pure-GUI -> desktop only; pure-web -> web only; workspace -> web + desktop; dev-dep ignored
  const rustGuiDir = path.join(tmp, "rust-gui-only");
  fs.mkdirSync(path.join(rustGuiDir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(rustGuiDir, "Cargo.toml"),
    '[package]\nname = "my-iced-app"\n[dependencies]\niced = "0.14"\n',
    "utf8"
  );
  fs.writeFileSync(path.join(rustGuiDir, "src", "main.rs"), "fn main() {}\n", "utf8");
  const rustGuiAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", rustGuiDir], {
    encoding: "utf8",
  });
  assert(rustGuiAuto.status === 0, "rust-gui-only auto inventory succeeds");
  const rustGuiJson = JSON.parse(rustGuiAuto.stdout);
  assert(
    rustGuiJson.platform === "desktop" && Array.isArray(rustGuiJson.detected_stacks) && rustGuiJson.detected_stacks.includes("rust_native"),
    `pure-Rust iced GUI must route to desktop-only with rust_native stack (got ${JSON.stringify(rustGuiJson)})`
  );
  const rustGuiDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", rustGuiDir], {
    encoding: "utf8",
  });
  assert(
    rustGuiDoctor.status === 0 && rustGuiDoctor.stdout.includes("Rust") && rustGuiDoctor.stdout.includes("Desktop"),
    "doctor detects both Rust and Desktop for pure-Rust iced GUI repo"
  );

  const rustWebDir = path.join(tmp, "rust-web-devdep");
  fs.mkdirSync(path.join(rustWebDir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(rustWebDir, "Cargo.toml"),
    '[package]\nname = "my-axum-api"\n[dependencies]\naxum = "0.8"\n[dev-dependencies]\niced = "0.14"\n',
    "utf8"
  );
  fs.writeFileSync(path.join(rustWebDir, "src", "main.rs"), "fn main() {}\n", "utf8");
  const rustWebAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", rustWebDir], {
    encoding: "utf8",
  });
  assert(rustWebAuto.status === 0, "rust-web-devdep auto inventory succeeds");
  const rustWebJson = JSON.parse(rustWebAuto.stdout);
  assert(
    rustWebJson.platform === undefined && rustWebJson.platforms === undefined,
    `Rust axum backend with iced only in [dev-dependencies] must route to web-only (got ${JSON.stringify(rustWebJson.platforms || rustWebJson.platform)})`
  );

  const rustDualDir = path.join(tmp, "rust-dual-workspace");
  fs.mkdirSync(path.join(rustDualDir, "crates", "api", "src"), { recursive: true });
  fs.mkdirSync(path.join(rustDualDir, "crates", "gui", "src"), { recursive: true });
  fs.writeFileSync(
    path.join(rustDualDir, "Cargo.toml"),
    '[workspace]\nmembers = ["crates/api", "crates/gui"]\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(rustDualDir, "crates", "api", "Cargo.toml"),
    '[package]\nname = "api"\n[dependencies]\naxum = "0.8"\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(rustDualDir, "crates", "gui", "Cargo.toml"),
    '[package]\nname = "gui"\n[dependencies]\negui = "0.38"\n',
    "utf8"
  );
  const rustDualAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", rustDualDir], {
    encoding: "utf8",
  });
  assert(rustDualAuto.status === 0, "rust-dual-workspace auto inventory succeeds");
  const rustDualJson = JSON.parse(rustDualAuto.stdout);
  assert(
    Array.isArray(rustDualJson.platforms) &&
      rustDualJson.platforms.length === 2 &&
      rustDualJson.platforms.includes("web") &&
      rustDualJson.platforms.includes("desktop"),
    `dual-stack Rust workspace must route to [web, desktop] (got ${JSON.stringify(rustDualJson.platforms || rustDualJson.platform)})`
  );
  // Regression: Electron package.json-only repo + Tauri src-tauri/Cargo.lock + Wails repo detection
  const electronPkgDir = path.join(tmp, "electron-pkg-only");
  fs.mkdirSync(electronPkgDir, { recursive: true });
  fs.writeFileSync(
    path.join(electronPkgDir, "package.json"),
    '{"name":"my-electron-app","devDependencies":{"electron":"45.0.0"}}\n',
    "utf8"
  );
  const electronDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", electronPkgDir], {
    encoding: "utf8",
  });
  assert(
    electronDoctor.status === 0 && electronDoctor.stdout.includes("Desktop"),
    "doctor detects Desktop when electron is declared only in package.json"
  );

  const wailsDir = path.join(tmp, "wails-desktop");
  fs.mkdirSync(wailsDir, { recursive: true });
  fs.writeFileSync(path.join(wailsDir, "wails.json"), '{"name":"wails-app"}\n', "utf8");
  const wailsAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", wailsDir], {
    encoding: "utf8",
  });
  assert(
    wailsAuto.status === 0 && JSON.parse(wailsAuto.stdout).platform === "desktop",
    "wails.json routes to desktop-only inventory"
  );
  const wailsDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", wailsDir], {
    encoding: "utf8",
  });
  assert(
    wailsDoctor.status === 0 && wailsDoctor.stdout.includes("Desktop"),
    "doctor detects Desktop for wails.json repo"
  );

  // PWA app.manifest does NOT route to desktop; root macOS Xcode project routes to desktop-only;
  // Cargo dotted-key workspace member detected; validate --platform all explicitly rejected
  const pwaDir = path.join(tmp, "pwa-manifest-only");
  fs.mkdirSync(pwaDir, { recursive: true });
  fs.writeFileSync(path.join(pwaDir, "app.manifest"), "CACHE MANIFEST\nindex.html\n", "utf8");
  const pwaAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", pwaDir], {
    encoding: "utf8",
  });
  const pwaJson = JSON.parse(pwaAuto.stdout);
  assert(
    pwaAuto.status === 0 && pwaJson.platform === undefined && pwaJson.platforms === undefined,
    "HTML5/PWA app.manifest must NOT route to desktop guard"
  );
  const pwaDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", pwaDir], {
    encoding: "utf8",
  });
  assert(
    pwaDoctor.status === 0 && !pwaDoctor.stdout.includes("Desktop"),
    "doctor does not misclassify PWA app.manifest as Desktop"
  );

  const macXcodeDir = path.join(tmp, "native-macos-xcode");
  fs.mkdirSync(path.join(macXcodeDir, "MyMacApp.xcodeproj"), { recursive: true });
  fs.mkdirSync(path.join(macXcodeDir, "MyMacApp"), { recursive: true });
  fs.writeFileSync(
    path.join(macXcodeDir, "MyMacApp", "Info.plist"),
    "<dict><key>LSMinimumSystemVersion</key><string>15.0</string></dict>\n",
    "utf8"
  );
  const macXcodeAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", macXcodeDir], {
    encoding: "utf8",
  });
  assert(
    macXcodeAuto.status === 0 && JSON.parse(macXcodeAuto.stdout).platform === "desktop",
    "root macOS Xcode project with LSMinimumSystemVersion routes to desktop-only"
  );
  const macXcodeDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", macXcodeDir], {
    encoding: "utf8",
  });
  assert(
    macXcodeDoctor.status === 0 && macXcodeDoctor.stdout.includes("Desktop") && !macXcodeDoctor.stdout.includes("Mobile"),
    "doctor classifies root macOS Xcode project as Desktop (not Mobile)"
  );

  const rustDottedWsDir = path.join(tmp, "rust-dotted-ws");
  fs.mkdirSync(path.join(rustDottedWsDir, "desktop-ui", "src"), { recursive: true });
  fs.writeFileSync(
    path.join(rustDottedWsDir, "Cargo.toml"),
    '[workspace]\nmembers = ["desktop-ui"]\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(rustDottedWsDir, "desktop-ui", "Cargo.toml"),
    '[package]\nname = "desktop-ui"\n[dependencies]\niced.workspace = true\n',
    "utf8"
  );
  fs.writeFileSync(path.join(rustDottedWsDir, "desktop-ui", "src", "main.rs"), "fn main() {}\n", "utf8");
  const rustDottedAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", rustDottedWsDir], {
    encoding: "utf8",
  });
  assert(
    rustDottedAuto.status === 0 && JSON.parse(rustDottedAuto.stdout).platform === "desktop",
    "Cargo dotted-key iced.workspace = true routes to desktop-only"
  );
  const rustDottedDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", rustDottedWsDir], {
    encoding: "utf8",
  });
  assert(
    rustDottedDoctor.status === 0 && rustDottedDoctor.stdout.includes("Rust") && rustDottedDoctor.stdout.includes("Desktop"),
    "doctor resolves custom [workspace] members and dotted Cargo dependency syntax"
  );

  run(["inventory", "--help"]);

  const findingsFile = path.join(tmp, "findings.json");
  fs.writeFileSync(findingsFile, JSON.stringify({ findings: [] }), "utf8");
  const validateAll = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", findingsFile, "--platform", "all"],
    { stdio: "pipe" }
  );
  assert(validateAll.status !== 0, "validate rejects --platform all instead of coercing to web");
  const missingRoot = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "validate", findingsFile, "--root"], {
    stdio: "pipe",
  });
  assert(missingRoot.status !== 0, "validate rejects missing --root value");
  const defaultRequiresRoot = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "validate", findingsFile], {
    encoding: "utf8",
  });
  assert(
    defaultRequiresRoot.status !== 0 && defaultRequiresRoot.stdout.includes("--allow-unverified-locations"),
    "validate requires --root by default and hints --allow-unverified-locations"
  );
  const allowUnverified = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", findingsFile, "--allow-unverified-locations"],
    { encoding: "utf8" }
  );
  assert(allowUnverified.status === 0, "validate --allow-unverified-locations opts out of --root requirement");
  const withValidRoot = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", findingsFile, "--root", workDir],
    { encoding: "utf8" }
  );
  assert(withValidRoot.status === 0, "validate --root <dir> succeeds");
  const unknownFlag = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", "--bogus"], {
    stdio: "pipe",
  });
  assert(unknownFlag.status !== 0, "inventory rejects unknown flag");

  // --max-files passthrough before targetDir does not treat value as target path
  const maxFilesDir = path.join(tmp, "max-files-cap");
  fs.mkdirSync(maxFilesDir, { recursive: true });
  fs.writeFileSync(path.join(maxFilesDir, "a.js"), "export const a = 1;\n", "utf8");
  fs.writeFileSync(path.join(maxFilesDir, "b.js"), "export const b = 2;\n", "utf8");
  fs.writeFileSync(path.join(maxFilesDir, "c.js"), "export const c = 3;\n", "utf8");
  const cappedCli = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", "--max-files", "2", maxFilesDir],
    { encoding: "utf8" }
  );
  assert(cappedCli.status === 0, "cli inventory --max-files 2 <dir> succeeds");
  const cappedCliJson = JSON.parse(cappedCli.stdout);
  assert(
    cappedCliJson.total_files_walked === 2 &&
      cappedCliJson.total_files_scanned === cappedCliJson.coverage.files_pattern_scanned &&
      cappedCliJson.files_truncated === true,
    "cli inventory --max-files passes ceiling to guard, separates total_files_walked vs total_files_scanned, and reports files_truncated=true"
  );

  // Monorepo auto-detect runs web guard for unclassified backend package.json alongside mobile
  const monoDir = path.join(tmp, "monorepo-mobile-nest");
  fs.mkdirSync(path.join(monoDir, "mobile"), { recursive: true });
  fs.mkdirSync(path.join(monoDir, "backend", "src"), { recursive: true });
  fs.writeFileSync(path.join(monoDir, "mobile", "package.json"), '{"name":"mobile","dependencies":{"expo":"54.0.0"}}\n', "utf8");
  fs.writeFileSync(
    path.join(monoDir, "backend", "package.json"),
    '{"name":"backend","dependencies":{"@nestjs/core":"11.0.0"}}\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(monoDir, "backend", "src", "db.ts"),
    "export const tls = { rejectUnauthorized: false };\n",
    "utf8"
  );
  const monoAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", monoDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(monoAuto.status === 2, `monorepo mobile + NestJS backend must exit 2 on red flag (got ${monoAuto.status})`);
  const monoJson = JSON.parse(monoAuto.stdout);
  assert(
    Array.isArray(monoJson.platforms) &&
      monoJson.platforms.includes("web") &&
      monoJson.platforms.includes("mobile") &&
      monoJson.total_red_flags === 1,
    "monorepo auto-detect runs both web and mobile guards and catches backend red flag"
  );

  // Virtual workspace root package.json (workspaces only, no deps) stays mobile-only when all members are mobile
  const wsMobileDir = path.join(tmp, "monorepo-mobile-only-ws");
  fs.mkdirSync(path.join(wsMobileDir, "apps", "mobile"), { recursive: true });
  fs.writeFileSync(path.join(wsMobileDir, "package.json"), '{"private":true,"workspaces":["apps/*"]}\n', "utf8");
  fs.writeFileSync(
    path.join(wsMobileDir, "apps", "mobile", "package.json"),
    '{"name":"mobile","dependencies":{"expo":"54.0.0"}}\n',
    "utf8"
  );
  const wsMobileAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", wsMobileDir], {
    encoding: "utf8",
  });
  assert(
    wsMobileAuto.status === 0 && JSON.parse(wsMobileAuto.stdout).platform === "mobile",
    "virtual workspace root package.json without backend packages stays mobile-only"
  );

  // Nested production paths spec/, mocks/, build/, target/ are scanned; skipped paths set complete: false
  const prodPathsDir = path.join(tmp, "prod-nested-paths");
  const prodPaths = [
    "app/api/spec/route.ts",
    "src/mocks/client.ts",
    "app/api/build/route.ts",
    "src/target/client.ts",
  ];
  for (const rel of prodPaths) {
    const full = path.join(prodPathsDir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, "export const tls = { rejectUnauthorized: false };\n", "utf8");
  }
  const prodAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", prodPathsDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(prodAuto.status === 2, `nested prod paths must exit 2 (got ${prodAuto.status})`);
  const prodAutoJson = JSON.parse(prodAuto.stdout);
  assert(
    prodAutoJson.total_red_flags === 4 &&
      prodPaths.every((p) => prodAutoJson.red_flags.some((rf) => rf.file === p)) &&
      prodAutoJson.coverage.complete === true,
    "all 4 nested production paths (spec/, mocks/, build/, target/) are scanned with coverage.complete=true"
  );
  fs.mkdirSync(path.join(prodPathsDir, "build"), { recursive: true });
  fs.writeFileSync(path.join(prodPathsDir, "build", "gen.js"), "const x = 1;\n", "utf8");
  fs.mkdirSync(path.join(prodPathsDir, "tests"), { recursive: true });
  fs.writeFileSync(path.join(prodPathsDir, "tests", "tls.test.ts"), "const x = { rejectUnauthorized: false };\n", "utf8");
  const prodSkipped = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", prodPathsDir], {
    encoding: "utf8",
  });
  const prodSkippedJson = JSON.parse(prodSkipped.stdout);
  assert(
    prodSkippedJson.coverage.complete === false &&
      prodSkippedJson.coverage.skipped_dirs.some((d) => d.path === "build" && d.reason === "ignored_dir") &&
      prodSkippedJson.coverage.skipped_files.some((f) => f.file === "tests/tls.test.ts" && f.reason === "test_or_fixture"),
    "root build/ and tests/ files skipped by default appear in coverage with complete=false"
  );

  // Capacitor & Kotlin Multiplatform auto-detect in CLI inventory and --doctor
  const capDir = path.join(tmp, "capacitor-mobile");
  fs.mkdirSync(capDir, { recursive: true });
  fs.writeFileSync(path.join(capDir, "package.json"), JSON.stringify({ dependencies: { "@capacitor/core": "8.5.1" } }), "utf8");
  fs.writeFileSync(path.join(capDir, "capacitor.config.ts"), 'export default { server: { cleartext: true } };\n', "utf8");
  const capAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", capDir, "--fail-on-red-flags"], {
    encoding: "utf8",
  });
  assert(
    capAuto.status === 2 && JSON.parse(capAuto.stdout).platform === "mobile",
    "Capacitor repo routes to mobile guard and exits 2 on cleartext: true"
  );
  const capDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", capDir], {
    encoding: "utf8",
  });
  assert(capDoctor.status === 0 && capDoctor.stdout.includes("Mobile"), "doctor detects Mobile for Capacitor repo");

  const kmpDir = path.join(tmp, "kmp-mobile");
  fs.mkdirSync(path.join(kmpDir, "shared", "src", "commonMain", "kotlin"), { recursive: true });
  fs.mkdirSync(path.join(kmpDir, "shared", "src", "iosMain", "kotlin"), { recursive: true });
  fs.writeFileSync(path.join(kmpDir, "shared", "build.gradle.kts"), 'plugins { kotlin("multiplatform") }\n', "utf8");
  fs.writeFileSync(path.join(kmpDir, "shared", "src", "commonMain", "kotlin", "Api.kt"), "class Api\n", "utf8");
  fs.writeFileSync(path.join(kmpDir, "shared", "src", "iosMain", "kotlin", "Darwin.kt"), "class Darwin\n", "utf8");
  const kmpAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", kmpDir], { encoding: "utf8" });
  const kmpAutoJson = JSON.parse(kmpAuto.stdout);
  assert(
    kmpAuto.status === 0 &&
      kmpAutoJson.platform === "mobile" &&
      kmpAutoJson.detected_stacks.includes("kotlin_multiplatform") &&
      kmpAutoJson.recommended_resources.includes("resources/stacks/kotlin-multiplatform.md"),
    "KMP repo auto-detects mobile + kotlin_multiplatform stack and recommends kotlin-multiplatform.md"
  );
  const kmpDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", kmpDir], {
    encoding: "utf8",
  });
  assert(kmpDoctor.status === 0 && kmpDoctor.stdout.includes("Mobile"), "doctor detects Mobile for KMP repo");

  // Monorepo with Expo mobile + manifest-less Python backend (backend/main.py)
  const manifestlessMonoDir = path.join(tmp, "mono-expo-py-no-manifest");
  fs.mkdirSync(path.join(manifestlessMonoDir, "mobile"), { recursive: true });
  fs.mkdirSync(path.join(manifestlessMonoDir, "backend"), { recursive: true });
  fs.writeFileSync(
    path.join(manifestlessMonoDir, "mobile", "package.json"),
    JSON.stringify({ dependencies: { expo: "54.0.0", "react-native": "0.81.0" } }),
    "utf8"
  );
  fs.writeFileSync(
    path.join(manifestlessMonoDir, "backend", "main.py"),
    "import requests\nrequests.get(url, verify=False)\n",
    "utf8"
  );
  const manifestlessRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", manifestlessMonoDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const manifestlessJson = JSON.parse(manifestlessRes.stdout);
  assert(
    manifestlessRes.status === 2 &&
      Array.isArray(manifestlessJson.platforms) &&
      manifestlessJson.platforms.includes("web") &&
      manifestlessJson.platforms.includes("mobile") &&
      manifestlessJson.red_flags_by_platform.web >= 1,
    `monorepo with Expo + manifest-less backend/main.py must run web+mobile guards and exit 2 (got status=${manifestlessRes.status})`
  );
  const mobileOnlyCoverageRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", manifestlessMonoDir, "--platform", "mobile"],
    { encoding: "utf8" }
  );
  const mobileOnlyCovJson = JSON.parse(mobileOnlyCoverageRes.stdout);
  const pyUnscanned = mobileOnlyCovJson.coverage?.unscanned_languages?.find((l) => l.language === "Python");
  assert(
    mobileOnlyCovJson.coverage?.complete === false &&
      Boolean(pyUnscanned && Array.isArray(pyUnscanned.directories) && pyUnscanned.directories.includes("backend")),
    "mobile-only inventory lists backend directory under coverage.unscanned_languages for .py files"
  );

  // Guardrail: pure Android Java repo must NOT falsely route to web platform
  const androidJavaDir = path.join(tmp, "pure-android-java");
  fs.mkdirSync(path.join(androidJavaDir, "android", "app", "src", "main", "java"), { recursive: true });
  fs.writeFileSync(
    path.join(androidJavaDir, "android", "app", "src", "main", "AndroidManifest.xml"),
    '<manifest><application android:allowBackup="false" /></manifest>\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(androidJavaDir, "android", "app", "src", "main", "java", "MainActivity.java"),
    "public class MainActivity {}\n",
    "utf8"
  );
  const androidJavaAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", androidJavaDir],
    { encoding: "utf8" }
  );
  assert(
    androidJavaAuto.status === 0 && JSON.parse(androidJavaAuto.stdout).platform === "mobile",
    "pure Android repo with .java files routes to mobile-only without triggering web"
  );

  // Gradle Java/Spring Boot backend with Dockerfile must route to web + cloud (never drop web)
  const gradleSpringDir = path.join(tmp, "gradle-spring-boot");
  fs.mkdirSync(path.join(gradleSpringDir, "src", "main", "java"), { recursive: true });
  fs.writeFileSync(
    path.join(gradleSpringDir, "build.gradle.kts"),
    'plugins { id("org.springframework.boot") version "4.0.11"; java }\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(gradleSpringDir, "src", "main", "java", "App.java"),
    "import java.io.ObjectInputStream;\npublic class App { Object x = new ObjectInputStream(null); }\n",
    "utf8"
  );
  fs.writeFileSync(path.join(gradleSpringDir, "Dockerfile"), "FROM eclipse-temurin:21-jre\n", "utf8");
  const gradleSpringAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", gradleSpringDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const gradleSpringJson = JSON.parse(gradleSpringAuto.stdout);
  assert(
    gradleSpringAuto.status === 2 &&
      Array.isArray(gradleSpringJson.platforms) &&
      gradleSpringJson.platforms.includes("web") &&
      gradleSpringJson.platforms.includes("cloud") &&
      gradleSpringJson.results?.web?.red_flags?.some((rf) => rf.id === "java_unsafe_deserialization"),
    "Gradle Spring Boot repo with Dockerfile routes to web + cloud and detects Java red flags"
  );

  // Doctor parity for next.config.cjs and compose.yaml
  const doctorParityDir = path.join(tmp, "doctor-web-parity");
  fs.mkdirSync(doctorParityDir, { recursive: true });
  fs.writeFileSync(path.join(doctorParityDir, "next.config.cjs"), "module.exports = {};\n", "utf8");
  fs.writeFileSync(path.join(doctorParityDir, "compose.yaml"), "services:\n  app:\n    image: node:26\n", "utf8");
  const doctorParityOut = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", doctorParityDir],
    { encoding: "utf8" }
  );
  assert(
    doctorParityOut.status === 0 &&
      doctorParityOut.stdout.includes("Next.js") &&
      doctorParityOut.stdout.includes("Docker"),
    "doctor detects Next.js from next.config.cjs and Docker from compose.yaml"
  );

  // Avalonia .csproj & Qt .qml auto-detect in CLI inventory and --doctor
  const avaloniaDir = path.join(tmp, "avalonia-desktop");
  fs.mkdirSync(avaloniaDir, { recursive: true });
  fs.writeFileSync(
    path.join(avaloniaDir, "App.csproj"),
    '<Project><ItemGroup><PackageReference Include="Avalonia" Version="11.2.0" /></ItemGroup></Project>\n',
    "utf8"
  );
  fs.writeFileSync(path.join(avaloniaDir, "Loader.cs"), "var f = new BinaryFormatter();\n", "utf8");
  const avaloniaAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", avaloniaDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const avaloniaJson = JSON.parse(avaloniaAuto.stdout);
  assert(
    avaloniaAuto.status === 2 &&
      avaloniaJson.platform === "desktop" &&
      avaloniaJson.detected_stacks.includes("dotnet_desktop") &&
      avaloniaJson.recommended_resources.includes("resources/stacks/dotnet-desktop.md"),
    "Avalonia .csproj routes to desktop guard, detects dotnet_desktop, and exits 2 on BinaryFormatter"
  );
  const avaloniaDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", avaloniaDir], {
    encoding: "utf8",
  });
  assert(avaloniaDoctor.status === 0 && avaloniaDoctor.stdout.includes("Desktop"), "doctor detects Desktop for Avalonia repo");

  const qtDir = path.join(tmp, "qt-desktop");
  fs.mkdirSync(qtDir, { recursive: true });
  fs.writeFileSync(path.join(qtDir, "Main.qml"), "import QtQuick\nWindow {}\n", "utf8");
  const qtAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", qtDir], { encoding: "utf8" });
  const qtJson = JSON.parse(qtAuto.stdout);
  assert(
    qtAuto.status === 0 &&
      qtJson.platform === "desktop" &&
      qtJson.detected_stacks.includes("qt") &&
      qtJson.recommended_resources.includes("resources/stacks/qt-desktop.md"),
    "Qt .qml repo routes to desktop guard and recommends qt-desktop.md"
  );
  const qtDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", qtDir], {
    encoding: "utf8",
  });
  assert(qtDoctor.status === 0 && qtDoctor.stdout.includes("Desktop"), "doctor detects Desktop for Qt repo");

  // Cloud/IaC Terraform + Kubernetes auto-detect, --doctor, validate CLD-*, and --fail-on-red-flags
  const cloudDir = path.join(tmp, "cloud-tf-k8s");
  fs.mkdirSync(path.join(cloudDir, "k8s"), { recursive: true });
  fs.writeFileSync(
    path.join(cloudDir, "main.tf"),
    'resource "aws_launch_template" "ec2" { metadata_options { http_tokens = "optional" } }\n',
    "utf8"
  );
  fs.writeFileSync(path.join(cloudDir, ".terraform.lock.hcl"), "# lock\n", "utf8");
  fs.writeFileSync(
    path.join(cloudDir, "k8s", "pod.yaml"),
    "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      securityContext:\n        privileged: true\n",
    "utf8"
  );
  const cloudAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", cloudDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const cloudAutoJson = JSON.parse(cloudAuto.stdout);
  assert(
    cloudAuto.status === 2 &&
      cloudAutoJson.platform === "cloud" &&
      cloudAutoJson.detected_stacks.includes("terraform") &&
      cloudAutoJson.detected_stacks.includes("kubernetes") &&
      cloudAutoJson.recommended_resources.includes("resources/stacks/terraform-iac.md") &&
      cloudAutoJson.recommended_resources.includes("resources/03-kubernetes-containers.md"),
    "Terraform + Kubernetes repo auto-routes to cloud guard and exits 2 on IMDSv1 + privileged pod"
  );
  const cloudDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", cloudDir], {
    encoding: "utf8",
  });
  assert(
    cloudDoctor.status === 0 && cloudDoctor.stdout.includes("Cloud/IaC") && cloudDoctor.stdout.includes("present"),
    "doctor detects Cloud/IaC stack and .terraform.lock.hcl lockfile"
  );
  const cloudFindingsFile = path.join(tmp, "cloud-findings.json");
  fs.writeFileSync(
    cloudFindingsFile,
    JSON.stringify({
      findings: [
        {
          id: "CLD-SMOKE-01",
          rule: "CLD-02",
          status: "EXPLOITABLE",
          severity: "HIGH",
          location: "main.tf:1",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "EC2 launch template metadata endpoint permits IMDSv1",
            data_flow: "Application SSRF reaches 169.254.169.254 without IMDSv2 token",
            failed_control: "http_tokens is set to optional instead of required",
            impact: "Attacker exfiltrates instance IAM credentials for AWS account pivoting",
          },
        },
      ],
    }),
    "utf8"
  );
  const cloudVal = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", cloudFindingsFile, "--root", cloudDir],
    { encoding: "utf8" }
  );
  assert(
    cloudVal.status === 0 && JSON.parse(cloudVal.stdout).locations_verified === true,
    "CLI validate auto-routes CLD-* findings to cloud-guard.cjs"
  );

  // Standalone docker-compose DB port exposure, Azure Bicep, Serverless, and AWS CDK auto-detect
  const composeDbDir = path.join(tmp, "standalone-compose-db");
  fs.mkdirSync(composeDbDir, { recursive: true });
  fs.writeFileSync(
    path.join(composeDbDir, "docker-compose.yml"),
    'services:\n  db:\n    image: postgres:17\n    ports:\n      - "5432:5432"\n',
    "utf8"
  );
  const composeDbAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", composeDbDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const composeDbJson = JSON.parse(composeDbAuto.stdout);
  assert(
    composeDbAuto.status === 2 &&
      composeDbJson.platform === "cloud" &&
      composeDbJson.red_flags.some((rf) => rf.id === "compose_public_db_port"),
    "standalone docker-compose.yml with bare 5432:5432 routes to cloud guard and exits 2"
  );

  const bicepDir = path.join(tmp, "azure-bicep-iac");
  fs.mkdirSync(bicepDir, { recursive: true });
  fs.writeFileSync(
    path.join(bicepDir, "main.bicep"),
    "resource st 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  name: 'stpub01'\n  properties: {\n    allowBlobPublicAccess: true\n  }\n}\n",
    "utf8"
  );
  const bicepAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", bicepDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const bicepJson = JSON.parse(bicepAuto.stdout);
  assert(
    bicepAuto.status === 2 &&
      bicepJson.platform === "cloud" &&
      bicepJson.detected_stacks.includes("azure") &&
      bicepJson.red_flags.some((rf) => rf.id === "tf_azure_storage_public_or_http"),
    "Azure Bicep repo routes to cloud guard, detects azure, and exits 2 on allowBlobPublicAccess: true"
  );
  const bicepDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", bicepDir], {
    encoding: "utf8",
  });
  assert(bicepDoctor.status === 0 && bicepDoctor.stdout.includes("Cloud/IaC"), "doctor detects Cloud/IaC for Azure Bicep repo");

  const slsDir = path.join(tmp, "serverless-sam");
  fs.mkdirSync(slsDir, { recursive: true });
  fs.writeFileSync(
    path.join(slsDir, "serverless.yml"),
    "service: orders-api\nprovider:\n  name: aws\nresources:\n  Resources:\n    ApiUrl:\n      Type: AWS::Lambda::Url\n      Properties:\n        AuthType: NONE\n",
    "utf8"
  );
  const slsAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", slsDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const slsJson = JSON.parse(slsAuto.stdout);
  assert(
    slsAuto.status === 2 &&
      slsJson.platform === "cloud" &&
      slsJson.red_flags.some((rf) => rf.id === "tf_lambda_public_function_url"),
    "serverless.yml routes to cloud guard and exits 2 on AWS::Lambda::Url AuthType: NONE"
  );
  const slsDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", slsDir], {
    encoding: "utf8",
  });
  assert(slsDoctor.status === 0 && slsDoctor.stdout.includes("Cloud/IaC"), "doctor detects Cloud/IaC for serverless.yml repo");

  const cdkDir = path.join(tmp, "aws-cdk-pkg");
  fs.mkdirSync(cdkDir, { recursive: true });
  fs.writeFileSync(
    path.join(cdkDir, "package.json"),
    JSON.stringify({ name: "infra-cdk", dependencies: { "aws-cdk-lib": "2.200.0" } }),
    "utf8"
  );
  const cdkAuto = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "inventory", cdkDir], {
    encoding: "utf8",
  });
  const cdkJson = JSON.parse(cdkAuto.stdout);
  assert(
    cdkAuto.status === 0 &&
      cdkJson.platform === "cloud" &&
      cdkJson.detected_stacks.includes("terraform") &&
      cdkJson.detected_stacks.includes("aws"),
    "pure aws-cdk-lib package.json auto-routes cleanly to cloud guard (terraform + aws stacks)"
  );
  const cdkDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", cdkDir], {
    encoding: "utf8",
  });
  assert(cdkDoctor.status === 0 && cdkDoctor.stdout.includes("Cloud/IaC"), "doctor detects Cloud/IaC for aws-cdk-lib package.json");

  // Database/privacy configs auto-route to data guard, doctor detects Database/Data, and validate auto-routes DAT-*
  const dataDir = path.join(tmp, "data-stack");
  fs.mkdirSync(path.join(dataDir, "migrations"), { recursive: true });
  fs.writeFileSync(path.join(dataDir, "pg_hba.conf"), "host all all 0.0.0.0/0 trust\n", "utf8");
  fs.writeFileSync(path.join(dataDir, "redis.conf"), "protected-mode no\n", "utf8");
  fs.writeFileSync(path.join(dataDir, "migrations", "001_init.sql"), "ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;\n", "utf8");
  const dataAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", dataDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const dataJson = JSON.parse(dataAuto.stdout);
  assert(
    dataAuto.status === 2 &&
      dataJson.platform === "data" &&
      dataJson.detected_stacks.includes("postgresql") &&
      dataJson.detected_stacks.includes("redis") &&
      dataJson.red_flags.some((rf) => rf.id === "pg_hba_trust_or_md5") &&
      dataJson.red_flags.some((rf) => rf.id === "redis_protected_mode_no") &&
      dataJson.red_flags.some((rf) => rf.id === "pg_disable_row_level_security"),
    "database config repo auto-routes to data guard and exits 2 on pg_hba/redis/RLS red flags"
  );
  const dataDoctor = spawnSync(process.execPath, [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", dataDir], {
    encoding: "utf8",
  });
  assert(
    dataDoctor.status === 0 && dataDoctor.stdout.includes("Database/Data"),
    "doctor detects Database/Data stack for pg_hba/redis/migrations repo"
  );
  const dataFindingsFile = path.join(tmp, "data-findings.json");
  fs.writeFileSync(
    dataFindingsFile,
    JSON.stringify({
      findings: [
        {
          id: "D-01",
          rule: "DAT-01",
          status: "EXPLOITABLE",
          severity: "CRITICAL",
          location: "pg_hba.conf:1",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "PostgreSQL TCP listener exposed to 0.0.0.0/0",
            data_flow: "Unauthenticated caller connects via trust rule without credentials",
            failed_control: "pg_hba.conf line 1 uses trust instead of scram-sha-256 + hostssl",
            impact: "Full database read/write takeover across all customer tables",
          },
        },
      ],
    }),
    "utf8"
  );
  const dataVal = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", dataFindingsFile, "--root", dataDir],
    { encoding: "utf8" }
  );
  assert(
    dataVal.status === 0 && JSON.parse(dataVal.stdout).locations_verified === true,
    "CLI validate auto-routes DAT-* findings to data-guard.cjs"
  );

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
  run(["--skill", "sevia-desktop-security", "--custom-dir", "./.hermes/skills", "--dir", workDir, "--uninstall"]);
  run(
    ["--skill", "sevia-desktop-security", "--custom-dir", "~/.my-agent/skills", "--dir", workDir, "--uninstall"],
    { HOME: fakeHome, USERPROFILE: fakeHome }
  );
  assert(!fs.existsSync(path.join(workDir, ".agents", "skills", "sevia-web-security")), "agents sevia-web-security uninstalled");
  assert(!fs.existsSync(path.join(fakeHome, ".my-agent", "skills", "sevia-desktop-security")), "tilde custom-dir uninstalled");

  // Symlink traversal rejection, non-TTY --uninstall --force --custom-dir --yes gate, and mixed-platform validate (SEC + CLD + DAT)
  const symRepo = path.join(tmp, "sym-repo");
  const outsideTarget = path.join(tmp, "outside-secret");
  fs.mkdirSync(symRepo, { recursive: true });
  fs.mkdirSync(outsideTarget, { recursive: true });
  const symType = process.platform === "win32" ? "junction" : "dir";
  fs.symlinkSync(outsideTarget, path.join(symRepo, ".agents"), symType);
  const symInstall = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", symRepo],
    { encoding: "utf8" }
  );
  assert(
    symInstall.status !== 0 && !fs.existsSync(path.join(outsideTarget, "skills", "sevia-web-security")),
    "CLI install rejects symlink/junction target escaping project root"
  );

  const foreignCustomRoot = path.join(tmp, "foreign-custom");
  const foreignSkillDir = path.join(foreignCustomRoot, "sevia-web-security");
  fs.mkdirSync(foreignSkillDir, { recursive: true });
  fs.writeFileSync(path.join(foreignSkillDir, "SKILL.md"), "# Third-party skill not owned by sevia\n", "utf8");
  const forceNoYes = spawnSync(
    process.execPath,
    [
      path.join(ROOT, "cli", "index.mjs"),
      "--skill",
      "sevia-web-security",
      "--custom-dir",
      foreignCustomRoot,
      "--uninstall",
      "--force",
    ],
    { encoding: "utf8" }
  );
  assert(
    forceNoYes.status !== 0 && fs.existsSync(foreignSkillDir),
    "non-TTY --uninstall --force --custom-dir fails closed without --yes and preserves foreign directory"
  );
  const forceWithYes = spawnSync(
    process.execPath,
    [
      path.join(ROOT, "cli", "index.mjs"),
      "--skill",
      "sevia-web-security",
      "--custom-dir",
      foreignCustomRoot,
      "--uninstall",
      "--force",
      "--yes",
    ],
    { encoding: "utf8" }
  );
  assert(
    forceWithYes.status === 0 && !fs.existsSync(foreignSkillDir),
    "non-TTY --uninstall --force --custom-dir succeeds when explicit --yes is passed"
  );

  const mixedRoot = path.join(tmp, "mixed-validate-root");
  fs.mkdirSync(mixedRoot, { recursive: true });
  fs.writeFileSync(path.join(mixedRoot, "server.ts"), "app.get('/x', (req, res) => res.send(req.query.q));\n", "utf8");
  fs.writeFileSync(path.join(mixedRoot, "main.tf"), 'resource "aws_db_instance" "db" { publicly_accessible = true }\n', "utf8");
  fs.writeFileSync(path.join(mixedRoot, "pg_hba.conf"), "host all all 0.0.0.0/0 trust\n", "utf8");
  const mixedFindingsFile = path.join(tmp, "mixed-findings.json");
  fs.writeFileSync(
    mixedFindingsFile,
    JSON.stringify({
      findings: [
        {
          id: "MIX-01",
          rule: "SEC-01",
          status: "HARDENING",
          severity: "LOW",
          location: "server.ts:1",
        },
        {
          id: "MIX-02",
          rule: "CLD-04",
          status: "HARDENING",
          severity: "LOW",
          location: "main.tf:1",
        },
        {
          id: "MIX-03",
          rule: "DAT-01",
          status: "HARDENING",
          severity: "LOW",
          location: "pg_hba.conf:1",
        },
      ],
    }),
    "utf8"
  );
  const mixedVal = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", mixedFindingsFile, "--root", mixedRoot],
    { encoding: "utf8" }
  );
  assert(
    mixedVal.status === 0 && JSON.parse(mixedVal.stdout).locations_verified === true && JSON.parse(mixedVal.stdout).total_findings === 3,
    "CLI validate accepts mixed-platform findings (SEC-01 + CLD-04 + DAT-01) with --root"
  );

  // Verify cross-skill red_flag deduplication & precedence on overlapping Docker/CI files
  const dedupRoot = path.join(tmp, "dedup-root");
  fs.mkdirSync(path.join(dedupRoot, ".github", "workflows"), { recursive: true });
  fs.writeFileSync(
    path.join(dedupRoot, "docker-compose.yml"),
    "services:\n  db:\n    image: postgres:18\n    privileged: true\n    ports:\n      - '5432:5432'\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(dedupRoot, ".github", "workflows", "pr.yml"),
    "on:\n  pull_request_target:\njobs: {}\n",
    "utf8"
  );
  const dedupInv = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", dedupRoot, "--platform", "all"],
    { encoding: "utf8" }
  );
  assert(dedupInv.status === 0, "multi-platform inventory with overlapping Docker/CI files succeeds");
  const dedupJson = JSON.parse(dedupInv.stdout);
  assert(
    dedupJson.deduplication?.enabled === true &&
      dedupJson.superseded_red_flags >= 3 &&
      dedupJson.total_red_flags === dedupJson.raw_total_red_flags - dedupJson.superseded_red_flags &&
      dedupJson.results.web.red_flags.every((rf) => rf.superseded_by && rf.superseded_by.platform === "cloud") &&
      dedupJson.red_flags_by_platform.web === 0,
    `cross-skill deduplication supersedes web SEC-31/32 overlaps in favor of cloud CLD-* (got ${JSON.stringify({
      total: dedupJson.total_red_flags,
      raw: dedupJson.raw_total_red_flags,
      superseded: dedupJson.superseded_red_flags,
      byPlat: dedupJson.red_flags_by_platform,
    })})`
  );

  // Diagnostic error message strings yield 0 FP across web/data & validate enforces code_snippet
  const diagRoot = path.join(tmp, "diag-and-snippet");
  fs.mkdirSync(path.join(diagRoot, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(diagRoot, "src", "config.ts"),
    [
      'export function validateDb(url: string) {',
      '  if (url.includes("disable")) throw new Error("sslmode=disable is forbidden in prod");',
      '  if (!url) throw new Error("rejectUnauthorized: false is forbidden");',
      '  const b = 1 + 2; // rejectUnauthorized: false',
      '  return b;',
      '}',
    ].join("\n") + "\n",
    "utf8"
  );
  const diagInv = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", diagRoot, "--platform", "all"],
    { encoding: "utf8" }
  );
  const diagJson = JSON.parse(diagInv.stdout);
  assert(
    diagInv.status === 0 && diagJson.total_red_flags === 0,
    `diagnostic Error() strings must yield 0 red flags across all platforms (got ${diagJson.total_red_flags})`
  );

  const fabricatedFindings = path.join(tmp, "fabricated-findings.json");
  fs.writeFileSync(
    fabricatedFindings,
    JSON.stringify({
      findings: [
        {
          id: "FAB-01",
          rule: "SEC-08",
          status: "EXPLOITABLE",
          severity: "CRITICAL",
          location: "src/config.ts:4",
          code_snippet: "rejectUnauthorized: false",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "Public HTTPS request handler connects to upstream API",
            data_flow: "Upstream client passes TLS config with rejectUnauthorized false",
            failed_control: "TLS certificate verification disabled in production",
            impact: "MITM attacker can intercept credentials and session tokens",
          },
        },
      ],
    }),
    "utf8"
  );
  const fabVal = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", fabricatedFindings, "--root", diagRoot, "--require-snippet"],
    { encoding: "utf8" }
  );
  assert(
    fabVal.status !== 0 && fabVal.stdout.includes("code_snippet does not match"),
    "CLI validate rejects fabricated CRITICAL finding citing inline comment/mismatched code_snippet"
  );

  const realSnippetFindings = path.join(tmp, "real-snippet-findings.json");
  fs.writeFileSync(
    realSnippetFindings,
    JSON.stringify({
      findings: [
        {
          id: "REAL-01",
          rule: "SEC-08",
          status: "EXPLOITABLE",
          severity: "HIGH",
          location: "src/config.ts:4",
          code_snippet: "const b = 1 + 2;",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "Public HTTPS request handler executes config helper",
            data_flow: "Unvalidated numeric computation flows to response",
            failed_control: "Missing domain constraint on configuration value",
            impact: "Demonstrates exact on-disk code_snippet verification succeeds",
          },
        },
      ],
    }),
    "utf8"
  );
  const realSnippetVal = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", realSnippetFindings, "--root", diagRoot, "--require-snippet"],
    { encoding: "utf8" }
  );
  assert(
    realSnippetVal.status === 0 && JSON.parse(realSnippetVal.stdout).snippets_verified === 1,
    "CLI validate --require-snippet passes when code_snippet matches actual executable code on disk"
  );

  // .env --fail-on-red-flags exits 2, creds/ coverage honesty across all 5 platforms, and UTF-8 BOM validate
  const envOnlyDir = path.join(tmp, "envonly-secrets");
  fs.mkdirSync(envOnlyDir, { recursive: true });
  const synthKey = "4T3rF9xQ2LkdIwHu7ixAbCdEfGhIjKlMnOpQrStUvWx";
  fs.writeFileSync(
    path.join(envOnlyDir, ".env"),
    [
      'JWT_SECRET="prod-signing-key-9f8e7d6c5b4a2f1e"',
      'DATABASE_URL="postgres://app_admin:S3cr3tP4ssw0rd@db.internal.example.com:5432/app"',
      `STRIPE_SECRET_KEY="${"sk_" + "live_" + synthKey.slice(0, 24)}"`,
      `OPENAI_API_KEY="${"sk-proj-" + synthKey}"`,
    ].join("\n") + "\n",
    "utf8"
  );
  const envGate = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const envGateJson = JSON.parse(envGate.stdout);
  assert(
    envGate.status === 2 &&
      envGateJson.total_files_walked === 1 &&
      envGateJson.total_files_scanned === 1 &&
      envGateJson.total_red_flags === 4,
    `envonly/.env --fail-on-red-flags must exit 2 with 4 red flags (got status=${envGate.status}, flags=${envGateJson.total_red_flags})`
  );

  const credsDir = path.join(tmp, "creds-coverage");
  fs.mkdirSync(path.join(credsDir, ".aws"), { recursive: true });
  fs.writeFileSync(
    path.join(credsDir, "jwt-signing-key.pem"),
    `${"-----BEGIN RSA " + "PRIVATE KEY-----"}\nMIIEowIBAAKCAQEA\n`,
    "utf8"
  );
  fs.writeFileSync(
    path.join(credsDir, "service-account.json"),
    JSON.stringify({ type: "service_account", private_key: `${"-----BEGIN " + "PRIVATE KEY-----"}\\nMIIE\\n` }, null, 2) + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(credsDir, ".aws", "credentials"),
    `[default]\naws_access_key_id = ${"AKIA" + "Q3EXAMPL" + "7K2M9TXB"}\naws_secret_access_key = prodSecretKeyValue991122334455\n`,
    "utf8"
  );
  fs.writeFileSync(path.join(credsDir, "prod-keystore.p12"), Buffer.from([0x30, 0x82, 0x01, 0x00]));
  const credsAll = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", credsDir, "--platform", "all", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const credsJson = JSON.parse(credsAll.stdout);
  assert(
    credsAll.status === 2 &&
      credsJson.total_files_walked === 4 &&
      credsJson.total_files_scanned === 3 &&
      credsJson.results.web.total_red_flags >= 4 &&
      credsJson.results.cloud.total_red_flags >= 4 &&
      Object.values(credsJson.results).every((r) => r.coverage?.complete === false),
    "creds/ inventory --platform all exits 2, separates walked (4) vs scanned (3), flags .pem/.aws/service-account in web & cloud, and never reports complete=true"
  );

  const bomFindings = path.join(tmp, "bom-findings.json");
  fs.writeFileSync(
    bomFindings,
    "\uFEFF" + fs.readFileSync(realSnippetFindings, "utf8"),
    "utf8"
  );
  const bomCliVal = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", bomFindings, "--root", diagRoot, "--require-snippet"],
    { encoding: "utf8" }
  );
  assert(
    bomCliVal.status === 0 && JSON.parse(bomCliVal.stdout).valid === true && JSON.parse(bomCliVal.stdout).snippets_verified === 1,
    "CLI validate accepts UTF-8 BOM JSON findings cleanly"
  );

  // OASIS SARIF 2.1.0 export (--format sarif, --output, deduplication, secret redaction, stable fingerprints, 5000-cap priority)
  const sarifSingle = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--format", "sarif", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(sarifSingle.status === 2, `inventory --format sarif --fail-on-red-flags must exit 2 on red flags (got ${sarifSingle.status})`);
  assert(
    !sarifSingle.stdout.includes("prod-signing-key-9f8e7d6c5b4a2f1e") &&
      !sarifSingle.stdout.includes("S3cr3tP4ssw0rd") &&
      !sarifSingle.stdout.includes(synthKey.slice(0, 24)),
    "SARIF output must NEVER embed raw secret values from scanned files"
  );
  const sarifObj = JSON.parse(sarifSingle.stdout);
  const sarifRun = sarifObj.runs?.[0];
  assert(
    sarifObj.$schema === SARIF_SCHEMA_URI &&
      sarifObj.version === SARIF_VERSION &&
      Array.isArray(sarifObj.runs) &&
      sarifObj.runs.length === 1 &&
      sarifRun.automationDetails?.id === "sevia/web/" &&
      sarifRun.tool?.driver?.name === "sevia" &&
      sarifRun.columnKind === "utf16CodeUnits" &&
      sarifRun.invocations?.[0]?.executionSuccessful === true &&
      sarifRun.results.length === 4,
    "single-platform SARIF 2.1.0 log matches schema structure and emits 4 .env results"
  );
  for (const r of sarifRun.tool.driver.rules) {
    const sev = Number(r.properties?.["security-severity"]);
    assert(
      Boolean(r.id && r.name && r.shortDescription?.text && r.help?.markdown) &&
        Array.isArray(r.properties?.tags) &&
        r.properties.tags.includes("security") &&
        r.properties.tags.length <= 10 &&
        Number.isFinite(sev) &&
        sev > 0 &&
        sev <= 10,
      `SARIF rule ${r.id} satisfies GitHub Code Scanning metadata contract`
    );
  }
  for (const res of sarifRun.results) {
    const loc = res.locations?.[0]?.physicalLocation;
    const ruleRef = sarifRun.tool.driver.rules[res.ruleIndex];
    assert(
      Boolean(ruleRef && ruleRef.id === res.ruleId) &&
        Boolean(res.message?.text) &&
        loc?.artifactLocation?.uri === ".env" &&
        loc?.artifactLocation?.uriBaseId === "%SRCROOT%" &&
        Number.isInteger(loc?.region?.startLine) &&
        loc.region.startLine >= 1 &&
        /^[0-9a-f]{32}:\d+$/.test(res.partialFingerprints?.primaryLocationLineHash || "") &&
        res.properties?.requires_falsification === true,
      `SARIF result ${res.ruleId} has valid ruleIndex, location, SHA-256 fingerprint, and requires_falsification`
    );
  }

  // Multi-platform SARIF --output writes file, keeps stdout clean, and honors cross-skill deduplication (superseded_by)
  const sarifOutFile = path.join(tmp, "reports", "sevia-multi.sarif");
  const sarifMulti = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", dedupRoot, "--platform", "all", "--format=sarif", "--output", sarifOutFile],
    { encoding: "utf8" }
  );
  assert(
    sarifMulti.status === 0 && sarifMulti.stdout.trim() === "" && sarifMulti.stderr.includes("Wrote SARIF report"),
    "multi-platform --format=sarif --output writes file silently on stdout and reports summary on stderr"
  );
  const multiSarif = JSON.parse(fs.readFileSync(sarifOutFile, "utf8"));
  const multiRun = multiSarif.runs[0];
  assert(
    multiRun.automationDetails.id === "sevia/web+mobile+desktop+cloud+data/" &&
      multiRun.invocations[0].properties.superseded_red_flags >= 3 &&
      multiRun.results.every((r) => r.properties.sevia_platform !== "web"),
    "multi-platform SARIF omits superseded web SEC-31/32 duplicates in favor of cloud CLD-* alerts"
  );

  // Stable primaryLocationLineHash across line shifts & severity-prioritized cap truncation
  const fpDir = path.join(tmp, "sarif-fp-stability");
  fs.mkdirSync(fpDir, { recursive: true });
  const fpFile = path.join(fpDir, "client.js");
  fs.writeFileSync(fpFile, "const a = 1;\nconst agent = { rejectUnauthorized: false };\n", "utf8");
  const fpBase = buildSarifLog(
    {
      platform: "web",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_red_flags: 1,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [
        { id: "tls_reject_unauthorized_false", rule: "SEC-08", signal: "HIGH_RISK_PATTERN", file: "client.js", line: 2, message: "TLS disabled" },
      ],
    },
    { toolVersion: "2.0.2", targetDir: fpDir }
  );
  fs.writeFileSync(fpFile, "\n\n\nconst a = 1;\nconst agent = { rejectUnauthorized: false };\n", "utf8");
  const fpShifted = buildSarifLog(
    {
      platform: "web",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_red_flags: 1,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [
        { id: "tls_reject_unauthorized_false", rule: "SEC-08", signal: "HIGH_RISK_PATTERN", file: "client.js", line: 5, message: "TLS disabled" },
      ],
    },
    { toolVersion: "2.0.2", targetDir: fpDir }
  );
  assert(
    fpBase.runs[0].results[0].partialFingerprints.primaryLocationLineHash ===
      fpShifted.runs[0].results[0].partialFingerprints.primaryLocationLineHash,
    "SARIF primaryLocationLineHash stays stable when code shifts lines between commits"
  );

  // Two identical vulnerable lines in the same file receive distinct :1 and :2 occurrence suffixes
  fs.writeFileSync(
    fpFile,
    "rejectUnauthorized: false,\nconst b = 1;\nrejectUnauthorized: false,\n",
    "utf8"
  );
  const fpDup = buildSarifLog(
    {
      platform: "web",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_red_flags: 2,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [
        { id: "tls_reject_unauthorized_false", rule: "SEC-08", file: "client.js", line: 1, message: "TLS disabled" },
        { id: "tls_reject_unauthorized_false", rule: "SEC-08", file: "client.js", line: 3, message: "TLS disabled" },
      ],
    },
    { toolVersion: "2.0.2", targetDir: fpDir }
  );
  const h1 = fpDup.runs[0].results[0].partialFingerprints.primaryLocationLineHash;
  const h2 = fpDup.runs[0].results[1].partialFingerprints.primaryLocationLineHash;
  assert(
    h1 !== h2 && h1.slice(0, 32) === h2.slice(0, 32) && h1.endsWith(":1") && h2.endsWith(":2"),
    "SARIF primaryLocationLineHash disambiguates duplicate identical lines in the same file"
  );

  // Explicit --max-red-flags with --format sarif preserves severity sorting and sets sarif_results_truncated=true
  const sarifCapDir = path.join(tmp, "sarif-cli-cap");
  fs.mkdirSync(sarifCapDir, { recursive: true });
  fs.writeFileSync(
    path.join(sarifCapDir, "a.js"),
    "const agent = { rejectUnauthorized: false };\nconst p = process.env.JWT_SECRET || 'hardcoded-secret-val';\nconst b = { rejectUnauthorized: false };\n",
    "utf8"
  );
  const sarifCliCap = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", sarifCapDir, "--platform", "web", "--format", "sarif", "--max-red-flags", "2"],
    { encoding: "utf8" }
  );
  assert(sarifCliCap.status === 0, "inventory --format sarif --max-red-flags 2 succeeds");
  const sarifCliCapObj = JSON.parse(sarifCliCap.stdout);
  assert(
    sarifCliCapObj.runs[0].results.length === 2 &&
      sarifCliCapObj.runs[0].invocations[0].properties.sarif_results_truncated === true &&
      sarifCliCapObj.runs[0].results[0].ruleId === "SEC-02/hardcoded_fallback_secret",
    "--format sarif --max-red-flags 2 prioritizes highest severity first and reports sarif_results_truncated=true"
  );

  const capSarif = buildSarifLog(
    {
      platform: "web",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_red_flags: 3,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [
        { id: "rust_rustls_deprecated_ring", rule: "SEC-31", file: "a.rs", line: 1, message: "Deprecated ring" },
        { id: "tls_reject_unauthorized_false", rule: "SEC-08", file: "b.js", line: 1, message: "TLS disabled" },
        { id: "hardcoded_provider_or_literal_secret", rule: "SEC-02", file: "c.js", line: 1, message: "Hardcoded secret" },
      ],
    },
    { toolVersion: "2.0.2", maxResults: 2 }
  );
  assert(
    capSarif.runs[0].results.length === 2 &&
      capSarif.runs[0].invocations[0].properties.sarif_results_truncated === true &&
      capSarif.runs[0].results[0].ruleId === "SEC-02/hardcoded_provider_or_literal_secret" &&
      capSarif.runs[0].results[1].ruleId === "SEC-08/tls_reject_unauthorized_false",
    "SARIF truncation prioritizes highest security-severity results first (8.5 > 7.2 > 4.5)"
  );

  assert(
    normalizeSarifUri("./src\\my dir\\file#1?v=2.ts\x1b[31m") === "src/my%20dir/file%231%3Fv%3D2.ts" &&
      normalizeSarifUri(".") === "unknown" &&
      normalizeSarifUri("/.") === "unknown" &&
      normalizeSarifUri("../escape/a.js") === "escape/a.js" &&
      typeof normalizeSarifUri("bad\uD800file.js") === "string",
    "normalizeSarifUri handles percent-encoding, dot/parent segments, ANSI escapes, and lone UTF-16 surrogates"
  );

  // Negative CLI flag validation for --format and --output
  const badFmt = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--format", "xml"],
    { encoding: "utf8" }
  );
  assert(badFmt.status !== 0 && badFmt.stderr.includes("Invalid --format"), "inventory rejects invalid --format value");
  const badSubFmt = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "self-test", "--format", "sarif"],
    { encoding: "utf8" }
  );
  assert(badSubFmt.status !== 0 && badSubFmt.stderr.includes('supported only for the "inventory"'), "self-test rejects --format sarif");
  const dirOutErr = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--format", "sarif", "--output", fpDir],
    { encoding: "utf8" }
  );
  assert(dirOutErr.status !== 0 && dirOutErr.stderr.includes("directory"), "--output refuses directory targets");
  const symOut = path.join(tmp, "out-link.sarif");
  if (process.platform === "win32") {
    fs.symlinkSync(fpDir, symOut, "junction");
  } else {
    fs.symlinkSync(sarifOutFile, symOut, "file");
  }
  const symOutErr = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--format", "sarif", "--output", symOut],
    { encoding: "utf8" }
  );
  assert(symOutErr.status !== 0 && symOutErr.stderr.includes("symbolic link"), "--output refuses writing through symlinks/junctions");

  // --output refuses symlinked parent directories and dangling symlinks
  const linkParent = path.join(tmp, "link-parent-dir");
  fs.symlinkSync(fpDir, linkParent, process.platform === "win32" ? "junction" : "dir");
  const parentLinkErr = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--format", "sarif", "--output", path.join(linkParent, "nested", "out.sarif")],
    { encoding: "utf8" }
  );
  assert(parentLinkErr.status !== 0 && parentLinkErr.stderr.includes("symbolic link"), "--output refuses symlinked ancestor directories");

  const danglingTarget = path.join(tmp, "dangling-target-dir");
  fs.mkdirSync(danglingTarget, { recursive: true });
  const danglingLink = path.join(tmp, "dangling-out.sarif");
  fs.symlinkSync(danglingTarget, danglingLink, process.platform === "win32" ? "junction" : "dir");
  fs.rmSync(danglingTarget, { recursive: true, force: true });
  const danglingErr = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--format", "sarif", "--output", danglingLink],
    { encoding: "utf8" }
  );
  assert(danglingErr.status !== 0 && danglingErr.stderr.includes("symbolic link"), "--output refuses dangling symlinks");

  // Supply-chain guards: lifecycle script self-test, baseline downgrade guard self-test, and floor-change table formatting
  const lifecycleSelf = spawnSync(process.execPath, [path.join(ROOT, "scripts", "check-lifecycle-scripts.mjs"), "--self-test"], {
    encoding: "utf8",
  });
  assert(lifecycleSelf.status === 0, "check-lifecycle-scripts.mjs --self-test passes");

  const downgradeSelf = spawnSync(process.execPath, [path.join(ROOT, "scripts", "check-baseline-downgrades.mjs"), "--self-test"], {
    encoding: "utf8",
  });
  assert(downgradeSelf.status === 0, "check-baseline-downgrades.mjs --self-test passes");

  const downgradeBadFlag = spawnSync(process.execPath, [path.join(ROOT, "scripts", "check-baseline-downgrades.mjs"), "--base", "-invalid"], {
    encoding: "utf8",
  });
  assert(downgradeBadFlag.status !== 0, "check-baseline-downgrades.mjs rejects leading-dash git ref");
  const downgradeMissingVal = spawnSync(process.execPath, [path.join(ROOT, "scripts", "check-baseline-downgrades.mjs"), "--base"], {
    encoding: "utf8",
  });
  assert(downgradeMissingVal.status !== 0, "check-baseline-downgrades.mjs rejects missing --base value");

  const downgradeLive = spawnSync(process.execPath, [path.join(ROOT, "scripts", "check-baseline-downgrades.mjs"), "--base", "HEAD"], {
    encoding: "utf8",
  });
  assert(downgradeLive.status === 0, "check-baseline-downgrades.mjs --base HEAD passes on current baselines");

  const summaryTable = formatBaselineSummary([
    { platform: "web", ecosystem: "php", section: "packages", key: "twig", package: "twig/twig", from: "3.31.1", to: "3.32.1", direction: "UPGRADE", advisories: ["CVE-2026-156285"] },
    { platform: "data", ecosystem: "drivers_node", section: "packages", key: "pg", package: "pg", from: "8.23.1", to: "8.22.0", direction: "DOWNGRADE", advisories: [] },
    { platform: "data", ecosystem: "database_engines", section: "runtime_baselines", key: "postgresql_18", package: "postgresql", from: "18.7", to: "18.6", advisories: [] },
    { platform: "mobile", ecosystem: "mobile_os", section: "runtime_baselines", key: "android_active_min", package: "android", from: "14", to: "13", advisories: [] },
  ]);
  assert(
    summaryTable.includes("| Platform | Ecosystem | Key | Package | Previous Floor | New Floor | Direction | Advisories |") &&
      summaryTable.includes("| `web` | `php` | `twig` | `twig/twig` | `3.31.1` | `3.32.1` | UPGRADE | CVE-2026-156285 |") &&
      summaryTable.includes("| `data` | `database_engines` | `postgresql_18` | `postgresql` | `18.7` | `18.6` | **DOWNGRADE** | - |") &&
      summaryTable.includes("| `mobile` | `mobile_os` | `android_active_min` | `android` | `14` | `13` | **DOWNGRADE** | - |") &&
      summaryTable.includes("WARNING:"),
    "formatBaselineSummary renders per-ecosystem Markdown floor table and highlights 1/2/3-part DOWNGRADE entries"
  );

  // Advisory radar triage registry validation (GO/PYSEC IDs, calendar date check, CISA KEV never-suppress invariant)
  const triagedReg = loadTriagedAdvisories();
  assert(triagedReg.valid && triagedReg.count >= 5, "triaged-advisories.json loads cleanly with triaged entries");
  const badDateTriageFile = path.join(tmp, "bad-date-triage.json");
  fs.writeFileSync(
    badDateTriageFile,
    JSON.stringify({
      schema_version: 1,
      entries: [
        { id: "GO-2026-1234", platforms: ["web"], disposition: "out_of_scope_third_party", triaged_on: "2026-02-30", reason: "Invalid leap calendar date test" },
      ],
    }),
    "utf8"
  );
  const badDateRes = loadTriagedAdvisories(badDateTriageFile);
  assert(
    !badDateRes.valid && badDateRes.errors.some((e) => e.includes("triaged_on")),
    "loadTriagedAdvisories rejects impossible calendar dates like 2026-02-30"
  );
  const goodEcoTriageFile = path.join(tmp, "good-eco-triage.json");
  fs.writeFileSync(
    goodEcoTriageFile,
    JSON.stringify({
      schema_version: 1,
      entries: [
        { id: "GO-2026-1234", platforms: ["web"], disposition: "out_of_scope_third_party", triaged_on: "2026-12-25", reason: "Valid Go ecosystem advisory id test" },
        { id: "PYSEC-2026-5678", platforms: ["web"], disposition: "version_bump_only", triaged_on: "2026-12-25", reason: "Valid PySEC ecosystem advisory id test" },
      ],
    }),
    "utf8"
  );
  assert(loadTriagedAdvisories(goodEcoTriageFile).valid, "loadTriagedAdvisories accepts GO-* and PYSEC-* advisory identifiers");
  const triagedHit = resolveTriageStatus(["CVE-2026-151726"], "data", false, triagedReg.byId);
  assert(
    triagedHit.triaged === true && triagedHit.overriddenByKev === false,
    "triaged non-KEV advisory is suppressed on matching platform"
  );
  const triagedOtherPlat = resolveTriageStatus(["CVE-2026-151726"], "web", false, triagedReg.byId);
  assert(
    triagedOtherPlat.triaged === false && triagedOtherPlat.overriddenByKev === false,
    "triaged advisory does not suppress unrelated platforms"
  );
  const kevOverride = resolveTriageStatus(["CVE-2026-151726"], "data", true, triagedReg.byId);
  assert(
    kevOverride.triaged === false && kevOverride.overriddenByKev === true,
    "CISA KEV actively exploited advisory is NEVER suppressed by triaged-advisories.json"
  );

  // Content integrity: CRLF vs LF canonical digest stability, copy verification, and --doctor post-install tamper detection
  const hashDir = path.join(tmp, "hash-canon");
  fs.mkdirSync(hashDir, { recursive: true });
  const lfFile = path.join(hashDir, "a.md");
  const crlfFile = path.join(hashDir, "b.md");
  fs.writeFileSync(lfFile, "line1\nline2\n", "utf8");
  fs.writeFileSync(crlfFile, "line1\r\nline2\r\n", "utf8");
  assert(
    hashFileCanonical(lfFile) === hashFileCanonical(crlfFile),
    "hashFileCanonical produces identical SHA-256 digests across LF and CRLF line endings"
  );

  const strictFakeHome = path.join(tmp, "strict-fake-home");
  fs.mkdirSync(strictFakeHome, { recursive: true });
  const strictEnv = { ...process.env, HOME: strictFakeHome, USERPROFILE: strictFakeHome, APPDATA: strictFakeHome };

  const strictWork = path.join(tmp, "strict-integrity-work");
  fs.mkdirSync(strictWork, { recursive: true });
  const strictInstall = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", strictWork],
    { encoding: "utf8", env: strictEnv }
  );
  assert(strictInstall.status === 0, `install with copy verification succeeds (stderr: ${strictInstall.stderr})`);
  const installedSkillDir = path.join(strictWork, ".agents", "skills", "sevia-web-security");
  const strictMarker = JSON.parse(fs.readFileSync(path.join(installedSkillDir, ".sevia.json"), "utf8"));
  assert(
    strictMarker.integrity_algorithm === "sha256" &&
      strictMarker.line_ending_normalization === "lf" &&
      typeof strictMarker.files?.["SKILL.md"] === "string" &&
      /^[0-9a-f]{64}$/.test(strictMarker.files["SKILL.md"]),
    "install records canonical SHA-256 file hashes inside .sevia.json"
  );

  const runStrictDoctor = (extraArgs = ["--strict"]) =>
    spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "--doctor", ...extraArgs, "--dir", strictWork],
      { encoding: "utf8", env: strictEnv }
    );

  const docClean = runStrictDoctor();
  assert(
    docClean.status === 0 && docClean.stdout.includes("verified"),
    "--doctor --strict exits 0 and reports verified integrity on untampered install"
  );

  // Tamper case 1: modify SKILL.md on disk
  const installedSkillMd = path.join(installedSkillDir, "SKILL.md");
  fs.appendFileSync(installedSkillMd, "\n<!-- tampered instruction -->\n", "utf8");
  const docTamperWarn = runStrictDoctor([]);
  assert(
    docTamperWarn.status === 0 &&
      docTamperWarn.stdout.includes("drift detected") &&
      docTamperWarn.stdout.includes("SKILL.md"),
    "--doctor surfaces integrity drift warning when installed SKILL.md is modified"
  );
  const docTamperStrict = runStrictDoctor();
  assert(
    docTamperStrict.status === 1 && docTamperStrict.stdout.includes("SKILL.md"),
    "--doctor --strict exits 1 when installed SKILL.md is modified"
  );

  // Tamper case 2: co-modify .sevia.json hash alongside SKILL.md (caught live against running package's skills/)
  const coTamperedMarker = JSON.parse(fs.readFileSync(path.join(installedSkillDir, ".sevia.json"), "utf8"));
  coTamperedMarker.files["SKILL.md"] = hashFileCanonical(installedSkillMd);
  fs.writeFileSync(path.join(installedSkillDir, ".sevia.json"), `${JSON.stringify(coTamperedMarker, null, 2)}\n`, "utf8");
  const docCoTamperStrict = runStrictDoctor();
  assert(
    docCoTamperStrict.status === 1 && docCoTamperStrict.stdout.includes("SKILL.md"),
    "--doctor --strict detects co-tampered SKILL.md + .sevia.json against live package skills/"
  );

  // Tamper case 3: spoof marker.version alongside co-tampered SKILL.md + hash (must fail closed under --strict)
  coTamperedMarker.version = "0.0.1";
  fs.writeFileSync(path.join(installedSkillDir, ".sevia.json"), `${JSON.stringify(coTamperedMarker, null, 2)}\n`, "utf8");
  const docVersionSpoofStrict = runStrictDoctor();
  assert(
    docVersionSpoofStrict.status === 1 && docVersionSpoofStrict.stdout.includes("version mismatch"),
    "--doctor --strict fails closed when marker.version differs from running CLI version"
  );

  // Tamper case 4: unexpected extra file & hidden .DS_Store directory payload
  fs.writeFileSync(path.join(installedSkillDir, "extra-injected.md"), "malicious override\n", "utf8");
  fs.mkdirSync(path.join(installedSkillDir, ".DS_Store"), { recursive: true });
  fs.writeFileSync(path.join(installedSkillDir, ".DS_Store", "payload.md"), "hidden payload\n", "utf8");
  const docExtraStrict = runStrictDoctor();
  assert(
    docExtraStrict.status === 1 && docExtraStrict.stdout.includes("extra-injected.md"),
    "--doctor --strict flags unexpected extra files and .DS_Store directory payloads inside installed skill directory"
  );

  // Tamper case 5: delete SKILL.md while leaving .sevia.json intact
  fs.rmSync(installedSkillMd, { force: true });
  const docDeletedSkillMd = runStrictDoctor();
  assert(
    docDeletedSkillMd.status === 1,
    "--doctor --strict discovers skill via .sevia.json and exits 1 when SKILL.md is deleted"
  );

  // Tamper case 6: corrupt .sevia.json JSON
  fs.writeFileSync(path.join(installedSkillDir, ".sevia.json"), "{corrupted-json", "utf8");
  const docCorruptMarker = runStrictDoctor();
  assert(docCorruptMarker.status === 1, "--doctor --strict exits 1 when .sevia.json is corrupted");

  // Tamper case 7: delete .sevia.json AND strip sevia ownership banner from SKILL.md
  fs.rmSync(path.join(installedSkillDir, ".sevia.json"), { force: true });
  fs.writeFileSync(installedSkillMd, "# Spoofed skill without sevia banner\n", "utf8");
  const docStrippedOwn = runStrictDoctor();
  assert(
    docStrippedOwn.status === 1,
    "--doctor --strict fails closed when both .sevia.json and ownership banner are stripped"
  );

  // Tamper case 8: replace installed skill directory with a symlink/junction
  const fakeSkillTarget = path.join(tmp, "fake-skill-target");
  fs.mkdirSync(fakeSkillTarget, { recursive: true });
  fs.writeFileSync(path.join(fakeSkillTarget, "SKILL.md"), "# Redirected skill\n", "utf8");
  fs.rmSync(installedSkillDir, { recursive: true, force: true });
  fs.symlinkSync(fakeSkillTarget, installedSkillDir, process.platform === "win32" ? "junction" : "dir");
  const docSymlinkDir = runStrictDoctor();
  assert(
    docSymlinkDir.status === 1 && docSymlinkDir.stdout.includes("symlink"),
    "--doctor --strict exits 1 when installed skill directory is replaced by a symlink/junction"
  );
  fs.rmSync(installedSkillDir, { recursive: true, force: true });

  // Remediation via fresh install restores clean verified state
  const strictUpdate = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", strictWork, "--update"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(strictUpdate.status === 0, "--update restores tampered skill cleanly");
  const docRestored = runStrictDoctor();
  assert(docRestored.status === 0 && docRestored.stdout.includes("verified"), "--doctor --strict passes again after --update");

  // Destructive CLI integrity guard: --uninstall and --update without --force refuse forged markers, extra files, modified files, and version_mismatch
  const forgedRoot = path.join(tmp, "forged-uninstall-guard");
  const forgedSkillDir = path.join(forgedRoot, ".claude", "skills", "sevia-web-security");
  const forgedNotesDir = path.join(forgedSkillDir, "notes");
  const forgedKeepFile = path.join(forgedNotesDir, "keep.txt");
  const forgedSkillMd = path.join(forgedSkillDir, "SKILL.md");
  const forgedMarkerPath = path.join(forgedSkillDir, ".sevia.json");
  fs.mkdirSync(forgedNotesDir, { recursive: true });
  fs.writeFileSync(forgedSkillMd, "# custom in-house skill\n", "utf8");
  fs.writeFileSync(forgedKeepFile, "important\n", "utf8");
  fs.writeFileSync(
    forgedMarkerPath,
    JSON.stringify({ managed_by: "sevia", skill: "sevia-web-security", version: "2.0.1" }),
    "utf8"
  );
  const forgedUninstall = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "claude", "--dir", forgedRoot, "--uninstall"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    forgedUninstall.status === 1 &&
      fs.existsSync(forgedKeepFile) &&
      fs.readFileSync(forgedKeepFile, "utf8") === "important\n" &&
      forgedUninstall.stdout.includes("failed integrity verification"),
    "--uninstall without --force exits 1, refuses hashless forged .sevia.json, and preserves foreign notes/keep.txt"
  );
  const forgedUpdate = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "claude", "--dir", forgedRoot, "--update"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    forgedUpdate.status === 1 &&
      fs.existsSync(forgedKeepFile) &&
      fs.readFileSync(forgedSkillMd, "utf8").includes("custom in-house skill"),
    "--update without --force exits 1, refuses hashless forged .sevia.json, and preserves custom files"
  );

  // Self-signed forged .sevia.json WITH matching SHA-256 hashes (both current version and older version_mismatch) must also be refused with exit 1
  const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version;
  const selfSignedHashes = {
    "SKILL.md": hashFileCanonical(forgedSkillMd),
    "notes/keep.txt": hashFileCanonical(forgedKeepFile),
  };
  for (const spoofedVer of [pkgVersion, "2.0.1", "2.1.0"]) {
    fs.writeFileSync(
      forgedMarkerPath,
      JSON.stringify({ managed_by: "sevia", skill: "sevia-web-security", version: spoofedVer, files: selfSignedHashes }, null, 2),
      "utf8"
    );
    const resUn = spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "claude", "--dir", forgedRoot, "--uninstall"],
      { encoding: "utf8", env: strictEnv }
    );
    assert(
      resUn.status === 1 && fs.existsSync(forgedKeepFile),
      `--uninstall without --force exits 1, refuses self-signed forged marker (version=${spoofedVer}), and preserves notes/keep.txt`
    );
    const resUp = spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "claude", "--dir", forgedRoot, "--update"],
      { encoding: "utf8", env: strictEnv }
    );
    assert(
      resUp.status === 1 && fs.existsSync(forgedKeepFile),
      `--update without --force exits 1, refuses self-signed forged marker (version=${spoofedVer}), and preserves notes/keep.txt`
    );
  }

  // Genuine install: extra file, modified SKILL.md, and version_mismatch each block --uninstall/--update without --force (exit 1) and preserve pointer block
  const genuineRoot = path.join(tmp, "genuine-integrity-lifecycle");
  fs.mkdirSync(genuineRoot, { recursive: true });
  const genuineAgentsDoc = path.join(genuineRoot, "AGENTS.md");
  fs.writeFileSync(
    genuineAgentsDoc,
    "# Rules\n\n<!-- sevia:start -->\n## Security Skills (sevia)\n\n1. Apply the installed security skill(s): `sevia-web-security`.\n<!-- sevia:end -->\n",
    "utf8"
  );
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot], strictEnv);
  const genuineSkillDir = path.join(genuineRoot, ".agents", "skills", "sevia-web-security");
  const genuineExtra = path.join(genuineSkillDir, "notes", "keep.txt");
  fs.mkdirSync(path.dirname(genuineExtra), { recursive: true });
  fs.writeFileSync(genuineExtra, "user note\n", "utf8");
  const genExtraUn = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--uninstall"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    genExtraUn.status === 1 && fs.existsSync(genuineExtra) && fs.readFileSync(genuineAgentsDoc, "utf8").includes("<!-- sevia:start -->"),
    "--uninstall without --force exits 1 when extra notes/keep.txt exists and preserves AGENTS.md pointer"
  );
  fs.rmSync(path.dirname(genuineExtra), { recursive: true, force: true });

  const genuineSkillMd = path.join(genuineSkillDir, "SKILL.md");
  fs.appendFileSync(genuineSkillMd, "\n<!-- local edit -->\n", "utf8");
  const genModUn = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--uninstall"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    genModUn.status === 1 && fs.existsSync(genuineSkillMd) && fs.readFileSync(genuineSkillMd, "utf8").includes("local edit"),
    "--uninstall without --force exits 1 when SKILL.md was modified"
  );
  const genModUp = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--update"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    genModUp.status === 1 &&
      fs.readFileSync(genuineSkillMd, "utf8").includes("local edit") &&
      genModUp.stdout.includes("modified: SKILL.md"),
    "--update without --force exits 1, reports modified: SKILL.md, and refuses to overwrite modified SKILL.md"
  );
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--update", "--force"], strictEnv);
  assert(
    !fs.readFileSync(genuineSkillMd, "utf8").includes("local edit"),
    "--update --force restores pristine SKILL.md"
  );

  const genuineMarkerPath = path.join(genuineSkillDir, ".sevia.json");
  const genuineMarker = JSON.parse(fs.readFileSync(genuineMarkerPath, "utf8"));
  genuineMarker.version = "2.0.1";
  fs.writeFileSync(genuineMarkerPath, `${JSON.stringify(genuineMarker, null, 2)}\n`, "utf8");
  const genVerUn = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--uninstall"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(genVerUn.status === 1 && fs.existsSync(genuineSkillDir), "--uninstall without --force exits 1 and refuses spoofed version_mismatch install");
  const genVerUp = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--update"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    genVerUp.status === 1 && JSON.parse(fs.readFileSync(genuineMarkerPath, "utf8")).version === "2.0.1",
    "--update without --force exits 1 and refuses spoofed version_mismatch install"
  );
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--update", "--force"], strictEnv);
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", genuineRoot, "--uninstall"], strictEnv);
  assert(
    !fs.existsSync(genuineSkillDir) && !fs.readFileSync(genuineAgentsDoc, "utf8").includes("<!-- sevia:start -->"),
    "verified install uninstalls cleanly without --force and removes managed pointer block"
  );

  // SARIF truncation accuracy: >200 entry points with 1 red flag must report sarif_results_truncated=false
  const sarifEntryTruncUnit = buildSarifLog(
    {
      platform: "web",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_entry_points: 250,
      truncated: true,
      total_red_flags: 1,
      red_flags_truncated: false,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [
        { id: "tls_reject_unauthorized_false", rule: "SEC-08", file: "a.js", line: 1, message: "TLS disabled" },
      ],
    },
    { toolVersion: pkgVersion }
  );
  assert(
    sarifEntryTruncUnit.runs[0].results.length === 1 &&
      sarifEntryTruncUnit.runs[0].invocations[0].properties.sarif_results_truncated === false,
    "buildSarifLog reports sarif_results_truncated=false when only entry_points truncated=true and red_flags_truncated=false"
  );
  const sarifDirectRedFlagsTruncUnit = buildSarifLog(
    {
      platform: "web",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_red_flags: 101,
      truncated: true,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [
        { id: "tls_reject_unauthorized_false", rule: "SEC-08", file: "a.js", line: 1, message: "TLS disabled" },
      ],
    },
    { toolVersion: pkgVersion }
  );
  assert(
    sarifDirectRedFlagsTruncUnit.runs[0].invocations[0].properties.sarif_results_truncated === true,
    "buildSarifLog preserves fallback truncated=true handling when red_flags_truncated is omitted"
  );

  const manyEntriesDir = path.join(tmp, "many-entries-one-flag");
  fs.mkdirSync(path.join(manyEntriesDir, "src"), { recursive: true });
  const entryLines = [];
  for (let i = 0; i < 215; i++) {
    entryLines.push(`app.get("/r${i}", h);`);
  }
  entryLines.push("const tlsAgent = { rejectUnauthorized: false };");
  fs.writeFileSync(path.join(manyEntriesDir, "src", "routes.js"), `${entryLines.join("\n")}\n`, "utf8");
  const manyEntriesJsonRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", manyEntriesDir, "--platform", "web"],
    { encoding: "utf8" }
  );
  const manyEntriesJson = JSON.parse(manyEntriesJsonRes.stdout);
  assert(
    manyEntriesJsonRes.status === 0 &&
      manyEntriesJson.truncated === true &&
      manyEntriesJson.red_flags_truncated === false &&
      manyEntriesJson.total_red_flags === 1,
    "fixture with >200 entry points and 1 red flag has entry_points truncated=true and red_flags_truncated=false"
  );
  const manyEntriesSarifRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", manyEntriesDir, "--platform", "web", "--format", "sarif"],
    { encoding: "utf8" }
  );
  const manyEntriesSarif = JSON.parse(manyEntriesSarifRes.stdout);
  assert(
    manyEntriesSarifRes.status === 0 &&
      manyEntriesSarif.runs[0].results.length === 1 &&
      manyEntriesSarif.runs[0].invocations[0].properties.sarif_results_truncated === false,
    "CLI --format sarif reports sarif_results_truncated=false with >200 entry points and 1 red flag"
  );

  // Invisible Unicode format & C1 control sanitization across SARIF, doctor, and CLI display paths
  const dirtyUnicode =
    "src/\u200bzwsp-\u200elrm-\u200frlm-\u2028ls-\u2029ps-\u00adshy-\u{E0041}\u{E0042}tag-\x7f\x85\x9bcafé.js";
  const cleanedSarifText = sanitizeSarifText(dirtyUnicode);
  const cleanedDoctorText = sanitizeDoctorText(dirtyUnicode);
  const cleanedSarifUri = normalizeSarifUri(dirtyUnicode);
  assert(
    cleanedSarifText === "src/zwsp-lrm-rlm-ls-ps-shy-tag-café.js" &&
      cleanedDoctorText === "src/zwsp-lrm-rlm-ls-ps-shy-tag-café.js" &&
      cleanedSarifUri === "src/zwsp-lrm-rlm-ls-ps-shy-tag-caf%C3%A9.js",
    `SARIF and doctor text sanitizers strip ZWSP/LRM/RLM/LS/PS/SHY/TAG/C1 while preserving printable Unicode (got ${JSON.stringify({
      cleanedSarifText,
      cleanedDoctorText,
      cleanedSarifUri,
    })})`
  );
  const dirtyOutErr = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", envOnlyDir, "--format", "sarif", "--output", path.join(fpFile, "out\u200b\u200e\u202e\u2028\u00ad\u{E0041}\x9b.sarif")],
    { encoding: "utf8" }
  );
  assert(
    dirtyOutErr.status !== 0 &&
      !/[\u200b\u200e\u200f\u2028\u2029\u202e\u00ad\u{E0041}\x7f-\x9f]/u.test(dirtyOutErr.stderr + dirtyOutErr.stdout),
    "CLI display path and error sanitization strips invisible Unicode format and C1 control characters on failing --output"
  );

  // Programmatic buildSarifLog() metadata sanitization (platform, unscanned_languages, recommended_resources)
  const dirtySarifMeta = buildSarifLog(
    {
      platform: "web\u200b\u202e\x9b",
      total_files_walked: 1,
      total_files_scanned: 0,
      total_red_flags: 0,
      recommended_resources: ["resources/01\u200b\x9b.md"],
      coverage: {
        complete: false,
        files_walked: 1,
        files_pattern_scanned: 0,
        unscanned_languages: [{ language: "Ruby\u200b\u202e\x9b", extensions: [".rb"], files: 1, directories: ["src\u200b"] }],
      },
      red_flags: [],
    },
    { toolVersion: pkgVersion }
  );
  assert(
    !/[\u200b\u200e\u200f\u2028\u2029\u202e\u00ad\u{E0041}\x7f-\x9f]/u.test(JSON.stringify(dirtySarifMeta)),
    "buildSarifLog sanitizes platform, unscanned_languages, and recommended_resources against invisible Unicode and C1 controls"
  );

  // Prototype-property filenames (toString, constructor) never bypass integrity checks across compareHashMaps, doctor, uninstall, or update
  const protoHash = "a".repeat(64);
  const protoDiff = compareHashMaps({ "SKILL.md": protoHash }, { "SKILL.md": protoHash, toString: protoHash, constructor: protoHash });
  assert(
    protoDiff.ok === false &&
      protoDiff.unexpected.includes("toString") &&
      protoDiff.unexpected.includes("constructor"),
    "compareHashMaps uses Object.hasOwn and catches prototype-property filenames (toString, constructor)"
  );
  const protoRoot = path.join(tmp, "proto-filename-guard");
  fs.mkdirSync(protoRoot, { recursive: true });
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", protoRoot], strictEnv);
  const protoSkillDir = path.join(protoRoot, ".agents", "skills", "sevia-web-security");
  const protoFile = path.join(protoSkillDir, "toString");
  fs.writeFileSync(protoFile, "injected payload\n", "utf8");
  const protoDoc = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--strict", "--dir", protoRoot],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    protoDoc.status === 1 &&
      protoDoc.stdout.includes("toString") &&
      protoDoc.stdout.includes("--update --force"),
    "--doctor --strict detects prototype-property file 'toString' and recommends --update --force"
  );
  const protoUn = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", protoRoot, "--uninstall"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    protoUn.status === 1 && fs.existsSync(protoFile) && protoUn.stdout.includes("unexpected: toString"),
    "--uninstall without --force exits 1 and refuses when prototype-property file 'toString' is present"
  );
  const protoUp = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", protoRoot, "--update"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    protoUp.status === 1 && fs.existsSync(protoFile) && protoUp.stdout.includes("unexpected: toString"),
    "--update without --force exits 1 and refuses when prototype-property file 'toString' is present"
  );
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", protoRoot, "--update", "--force"], strictEnv);
  assert(!fs.existsSync(protoFile), "--update --force clears injected 'toString' file and restores clean state");

  // Shared AGENTS.md pointer survives uninstall when another sharing target remains installed or skipped
  const sharedPtrRoot = path.join(tmp, "shared-pointer-root");
  fs.mkdirSync(sharedPtrRoot, { recursive: true });
  const sharedAgentsDoc = path.join(sharedPtrRoot, "AGENTS.md");
  fs.writeFileSync(
    sharedAgentsDoc,
    "# Project Rules\n\n<!-- sevia:start -->\n## Security Skills (sevia)\n\n1. Apply the installed security skill(s) in `.agents/skills`: `sevia-web-security`.\n<!-- sevia:end -->\n",
    "utf8"
  );
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", sharedPtrRoot], strictEnv);
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", sharedPtrRoot], strictEnv);
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", sharedPtrRoot, "--uninstall"], strictEnv);
  const agentsAfterFirstUn = fs.readFileSync(sharedAgentsDoc, "utf8");
  assert(
    agentsAfterFirstUn.includes("<!-- sevia:start -->") &&
      agentsAfterFirstUn.includes(".cursor/skills") &&
      !agentsAfterFirstUn.includes(".agents/skills"),
    "uninstalling agents preserves shared AGENTS.md pointer for remaining cursor install and updates skill path to .cursor/skills"
  );
  fs.writeFileSync(path.join(sharedPtrRoot, ".cursor", "skills", "sevia-web-security", "local-extra.txt"), "keep\n", "utf8");
  const sharedAllUn = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "all", "--dir", sharedPtrRoot, "--uninstall"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    sharedAllUn.status === 1 &&
      fs.existsSync(path.join(sharedPtrRoot, ".cursor", "skills", "sevia-web-security", "local-extra.txt")) &&
      fs.readFileSync(sharedAgentsDoc, "utf8").includes("<!-- sevia:start -->"),
    "--target all --uninstall exits 1, skips tampered cursor install, and preserves shared AGENTS.md pointer"
  );
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", sharedPtrRoot, "--uninstall", "--force"], strictEnv);
  assert(
    !fs.readFileSync(sharedAgentsDoc, "utf8").includes("<!-- sevia:start -->"),
    "uninstalling final sharing target removes managed AGENTS.md pointer block"
  );

  // --custom-dir rejects symlinked ancestors, non-TTY --update --force --custom-dir requires --yes, and non-directory dest never crashes with ENOTDIR
  const symCustomBase = path.join(tmp, "sym-custom-base");
  const symCustomOutside = path.join(tmp, "sym-custom-outside");
  fs.mkdirSync(symCustomBase, { recursive: true });
  fs.mkdirSync(symCustomOutside, { recursive: true });
  const symCustomParent = path.join(symCustomBase, "linked-parent");
  fs.symlinkSync(symCustomOutside, symCustomParent, process.platform === "win32" ? "junction" : "dir");
  const symCustomPath = path.join(symCustomParent, "skills");
  for (const extra of [[], ["--update"], ["--uninstall"]]) {
    const res = spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--custom-dir", symCustomPath, ...extra],
      { encoding: "utf8", env: strictEnv }
    );
    assert(
      res.status !== 0 && !fs.existsSync(path.join(symCustomOutside, "skills")),
      `--custom-dir rejects symlinked ancestor directory (flags: ${extra.join(" ") || "install"})`
    );
  }

  const updateForceCustomRoot = path.join(tmp, "update-force-custom");
  const updateForceSkillDir = path.join(updateForceCustomRoot, "sevia-web-security");
  fs.mkdirSync(updateForceSkillDir, { recursive: true });
  fs.writeFileSync(path.join(updateForceSkillDir, "SKILL.md"), "# foreign custom skill\n", "utf8");
  const updateForceNoYes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--custom-dir", updateForceCustomRoot, "--update", "--force"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    updateForceNoYes.status !== 0 && fs.readFileSync(path.join(updateForceSkillDir, "SKILL.md"), "utf8").includes("foreign custom skill"),
    "non-TTY --update --force --custom-dir fails closed without --yes and preserves foreign skill"
  );
  const updateForceWithYes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--custom-dir", updateForceCustomRoot, "--update", "--force", "--yes"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    updateForceWithYes.status === 0 && fs.existsSync(path.join(updateForceSkillDir, ".sevia.json")),
    "non-TTY --update --force --custom-dir succeeds when explicit --yes is passed"
  );

  const nonDirRoot = path.join(tmp, "nondir-dest-root");
  fs.mkdirSync(path.join(nonDirRoot, ".agents", "skills"), { recursive: true });
  const regularFileDest = path.join(nonDirRoot, ".agents", "skills", "sevia-web-security");
  fs.writeFileSync(regularFileDest, "regular file blocking skill path\n", "utf8");
  const nonDirInstall = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", nonDirRoot],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    nonDirInstall.status === 0 && fs.lstatSync(regularFileDest).isFile(),
    "install skips regular file at skill destination without crashing with ENOTDIR"
  );
  const nonDirUninstall = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", nonDirRoot, "--uninstall"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    nonDirUninstall.status === 1 && fs.lstatSync(regularFileDest).isFile(),
    "--uninstall without --force exits 1 and skips regular file at skill destination without ENOTDIR"
  );
  const nonDirUninstallForce = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--skill", "sevia-web-security", "--target", "agents", "--dir", nonDirRoot, "--uninstall", "--force"],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    nonDirUninstallForce.status === 0 && !fs.existsSync(regularFileDest),
    "--uninstall --force removes regular file at skill destination cleanly"
  );

  // --doctor --strict flags symlinked target parent (.agents) and stripped skill directory missing both SKILL.md and .sevia.json
  const docParentSymRoot = path.join(tmp, "doc-parent-sym");
  const docParentOutside = path.join(tmp, "doc-parent-outside");
  fs.mkdirSync(docParentSymRoot, { recursive: true });
  fs.mkdirSync(path.join(docParentOutside, "skills", "sevia-web-security"), { recursive: true });
  fs.symlinkSync(docParentOutside, path.join(docParentSymRoot, ".agents"), process.platform === "win32" ? "junction" : "dir");
  const docParentSymRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--strict", "--dir", docParentSymRoot],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    docParentSymRes.status === 1 && docParentSymRes.stdout.includes("symlink"),
    "--doctor --strict exits 1 when target parent directory (.agents) is a symlink/junction"
  );

  const docStrippedEmptyRoot = path.join(tmp, "doc-stripped-empty");
  fs.mkdirSync(path.join(docStrippedEmptyRoot, ".agents", "skills", "sevia-web-security"), { recursive: true });
  const docStrippedEmptyRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--strict", "--dir", docStrippedEmptyRoot],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    docStrippedEmptyRes.status === 1,
    "--doctor --strict exits 1 when installed skill directory is stripped of both SKILL.md and .sevia.json"
  );

  // capacitor.config.mts and drizzle.config.mts trigger mobile/data auto-detection
  const mtsCfgRoot = path.join(tmp, "mts-config-autodetect");
  fs.mkdirSync(mtsCfgRoot, { recursive: true });
  fs.writeFileSync(path.join(mtsCfgRoot, "capacitor.config.mts"), "export default { appId: 'com.example.app' };\n", "utf8");
  fs.writeFileSync(path.join(mtsCfgRoot, "drizzle.config.mts"), "export default { dialect: 'postgresql' };\n", "utf8");
  const mtsCfgInv = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", mtsCfgRoot],
    { encoding: "utf8", env: strictEnv }
  );
  const mtsCfgJson = JSON.parse(mtsCfgInv.stdout);
  assert(
    mtsCfgInv.status === 0 &&
      Array.isArray(mtsCfgJson.platforms) &&
      mtsCfgJson.platforms.includes("mobile") &&
      mtsCfgJson.platforms.includes("data"),
    "capacitor.config.mts and drizzle.config.mts auto-route inventory to mobile and data guards"
  );

  // Backpressured >64 KiB pipe output must arrive complete without truncation across CLI and all five guards
  const runPipedBackpressured = (scriptArgs, delayMs = 35) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, scriptArgs, {
        stdio: ["ignore", "pipe", "pipe"],
        env: strictEnv,
      });
      child.stdout.pause();
      const outChunks = [];
      const errChunks = [];
      child.stdout.on("data", (chunk) => outChunks.push(chunk));
      child.stderr.on("data", (chunk) => errChunks.push(chunk));
      child.on("error", reject);
      const timer = setTimeout(() => {
        child.stdout.resume();
      }, delayMs);
      child.on("close", (code) => {
        clearTimeout(timer);
        resolve({
          status: code,
          stdout: Buffer.concat(outChunks).toString("utf8"),
          stderr: Buffer.concat(errChunks).toString("utf8"),
        });
      });
    });

  const bigPipeDir = path.join(tmp, "big-pipe-fixture");
  fs.mkdirSync(path.join(bigPipeDir, "src"), { recursive: true });
  fs.mkdirSync(path.join(bigPipeDir, "mobile"), { recursive: true });
  fs.mkdirSync(path.join(bigPipeDir, "desktop"), { recursive: true });
  fs.mkdirSync(path.join(bigPipeDir, "infra"), { recursive: true });
  fs.mkdirSync(path.join(bigPipeDir, "db"), { recursive: true });
  fs.writeFileSync(path.join(bigPipeDir, "package.json"), '{"name":"big-pipe"}\n', "utf8");
  for (let i = 0; i < 320; i++) {
    fs.writeFileSync(
      path.join(bigPipeDir, "src", `r${i}.js`),
      `app.get("/a${i}", h);\nconst secret${i} = process.env.JWT_SECRET || "hardcoded-pipe-secret-${i}";\n`,
      "utf8"
    );
    const mobSubDir = path.join(bigPipeDir, "mobile", `m_${i}`);
    fs.mkdirSync(mobSubDir, { recursive: true });
    fs.writeFileSync(
      path.join(mobSubDir, "AndroidManifest.xml"),
      `<manifest><application android:debuggable="true" /></manifest>\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(bigPipeDir, "desktop", `main_${i}.js`),
      `new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(bigPipeDir, "infra", `net_${i}.tf`),
      `resource "aws_launch_template" "t${i}" { metadata_options { http_tokens = "optional" } }\n`,
      "utf8"
    );
    fs.writeFileSync(
      path.join(bigPipeDir, "db", `m${i}.sql`),
      `ALTER TABLE app.t_${i} DISABLE ROW LEVEL SECURITY;\n`,
      "utf8"
    );
  }

  const cliPipeJson = await runPipedBackpressured([
    path.join(ROOT, "cli", "index.mjs"),
    "inventory",
    bigPipeDir,
    "--platform",
    "all",
    "--format",
    "json",
  ]);
  assert(
    cliPipeJson.status === 0 && Buffer.byteLength(cliPipeJson.stdout, "utf8") > 65536 && JSON.parse(cliPipeJson.stdout).platforms.length === 5,
    `CLI piped JSON >64 KiB arrives complete with exit 0 (bytes=${Buffer.byteLength(cliPipeJson.stdout, "utf8")}, status=${cliPipeJson.status})`
  );

  const cliPipeJsonFail = await runPipedBackpressured([
    path.join(ROOT, "cli", "index.mjs"),
    "inventory",
    bigPipeDir,
    "--platform",
    "all",
    "--format",
    "json",
    "--fail-on-red-flags",
  ]);
  assert(
    cliPipeJsonFail.status === 2 &&
      Buffer.byteLength(cliPipeJsonFail.stdout, "utf8") > 65536 &&
      JSON.parse(cliPipeJsonFail.stdout).total_red_flags > 0,
    `CLI piped JSON --fail-on-red-flags >64 KiB arrives complete with exit 2 (bytes=${Buffer.byteLength(cliPipeJsonFail.stdout, "utf8")}, status=${cliPipeJsonFail.status})`
  );

  const cliPipeSarifFail = await runPipedBackpressured([
    path.join(ROOT, "cli", "index.mjs"),
    "inventory",
    bigPipeDir,
    "--platform",
    "all",
    "--format",
    "sarif",
    "--fail-on-red-flags",
  ]);
  assert(
    cliPipeSarifFail.status === 2 &&
      Buffer.byteLength(cliPipeSarifFail.stdout, "utf8") > 65536 &&
      JSON.parse(cliPipeSarifFail.stdout).version === SARIF_VERSION,
    `CLI piped SARIF --fail-on-red-flags >64 KiB arrives complete with exit 2 (bytes=${Buffer.byteLength(cliPipeSarifFail.stdout, "utf8")}, status=${cliPipeSarifFail.status})`
  );

  const guardPipeSpecs = [
    ["web", path.join(ROOT, "skills", "sevia-web-security", "scripts", "audit-guard.cjs"), path.join(bigPipeDir, "src")],
    ["mobile", path.join(ROOT, "skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs"), path.join(bigPipeDir, "mobile")],
    ["desktop", path.join(ROOT, "skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs"), path.join(bigPipeDir, "desktop")],
    ["cloud", path.join(ROOT, "skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs"), path.join(bigPipeDir, "infra")],
    ["data", path.join(ROOT, "skills", "sevia-data-security", "scripts", "data-guard.cjs"), path.join(bigPipeDir, "db")],
  ];
  for (const [label, scriptPath, subDir] of guardPipeSpecs) {
    const res = await runPipedBackpressured([
      scriptPath,
      "inventory",
      subDir,
      "--max-entries",
      "0",
      "--max-red-flags",
      "0",
      "--fail-on-red-flags",
    ]);
    const byteLen = Buffer.byteLength(res.stdout, "utf8");
    let parsed = null;
    try {
      parsed = JSON.parse(res.stdout);
    } catch {
      parsed = null;
    }
    assert(
      res.status === 2 && byteLen > 65536 && parsed && parsed.total_red_flags >= 300,
      `${label} guard piped inventory --fail-on-red-flags >64 KiB arrives complete with exit 2 (bytes=${byteLen}, status=${res.status})`
    );
  }

  // Guard validate piped output >64 KiB with invalid findings also drains completely with exit 1
  const bigInvalidFindingsPath = path.join(tmp, "big-invalid-findings.json");
  const badFindings = [];
  for (let i = 0; i < 450; i++) {
    badFindings.push({
      id: `BAD-${i}`,
      rule: "SEC-99",
      status: "EXPLOITABLE",
      severity: "HIGH",
      location: `missing/file_${i}.js:999`,
    });
  }
  fs.writeFileSync(bigInvalidFindingsPath, JSON.stringify({ findings: badFindings }), "utf8");
  const bigValPipe = await runPipedBackpressured([
    path.join(ROOT, "skills", "sevia-web-security", "scripts", "audit-guard.cjs"),
    "validate",
    bigInvalidFindingsPath,
    "--root",
    bigPipeDir,
  ]);
  const bigValBytes = Buffer.byteLength(bigValPipe.stdout, "utf8");
  assert(
    bigValPipe.status === 1 && bigValBytes > 65536 && JSON.parse(bigValPipe.stdout).valid === false,
    `guard piped validate >64 KiB arrives complete with exit 1 (bytes=${bigValBytes}, status=${bigValPipe.status})`
  );

  // Extension coverage (.mts/.cts/.astro/.sh) + Astro auto-detect + app-config YAML/JSON secrets across CLI --platform all
  const extAndCfgDir = path.join(tmp, "ext-and-cfg-cli");
  fs.mkdirSync(path.join(extAndCfgDir, "src", "pages"), { recursive: true });
  fs.mkdirSync(path.join(extAndCfgDir, "config"), { recursive: true });
  fs.mkdirSync(path.join(extAndCfgDir, "scripts"), { recursive: true });
  fs.writeFileSync(
    path.join(extAndCfgDir, "src", "app.mts"),
    "const agent = new https.Agent({ ['rejectUnauthorized']: !true });\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(extAndCfgDir, "src", "app.cts"),
    "execSync('curl ' + userUrl);\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(extAndCfgDir, "src", "pages", "index.astro"),
    `---\nconst agent = new https.Agent({ rejectUnauthorized: false });\n---\n<script>eval(location.hash.slice(1));</script>\n`,
    "utf8"
  );
  fs.writeFileSync(
    path.join(extAndCfgDir, "scripts", "seed-db.sh"),
    "#!/bin/sh\necho seed\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(extAndCfgDir, "config", "database.yml"),
    "production:\n  adapter: postgresql\n  password: S3cr3tP4ssw0rd\n  url: postgres://app_admin:S3cr3tP4ssw0rd@db.internal.example.com:5432/app\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(extAndCfgDir, "config", "appsettings.json"),
    JSON.stringify({ ConnectionStrings: { Default: "Server=db.internal.example.com;User Id=app_admin;Password=S3cr3tP4ssw0rd;" } }, null, 2) + "\n",
    "utf8"
  );
  const extAndCfgAll = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", extAndCfgDir, "--platform", "all", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const extAndCfgJson = JSON.parse(extAndCfgAll.stdout);
  assert(
    extAndCfgAll.status === 2 &&
      extAndCfgJson.results.web.red_flags.some((rf) => rf.file === "src/app.mts" && rf.id === "tls_reject_unauthorized_false") &&
      extAndCfgJson.results.web.red_flags.some((rf) => rf.file === "src/app.cts" && rf.id === "node_shell_command_injection") &&
      extAndCfgJson.results.web.red_flags.some((rf) => rf.file === "src/pages/index.astro" && rf.id === "tls_reject_unauthorized_false") &&
      extAndCfgJson.results.web.red_flags.some((rf) => rf.file === "config/database.yml" && rf.id === "hardcoded_provider_or_literal_secret") &&
      extAndCfgJson.results.web.red_flags.some((rf) => rf.file === "config/appsettings.json" && rf.id === "hardcoded_provider_or_literal_secret") &&
      extAndCfgJson.results.web.coverage.complete === false &&
      extAndCfgJson.results.web.coverage.unscanned_languages.some((l) => l.language === "Shell") &&
      extAndCfgJson.results.cloud.coverage.complete === false &&
      extAndCfgJson.results.cloud.coverage.unscanned_languages.some((l) => l.language === "Astro"),
    "CLI inventory --platform all flags .mts/.cts/.astro/database.yml/appsettings.json and reports unscanned .sh/.astro honestly"
  );

  // Manifest-less monorepo with mobile package.json + Astro page auto-routes to both web & mobile
  const astroMonoDir = path.join(tmp, "astro-mono-autodetect");
  fs.mkdirSync(path.join(astroMonoDir, "mobile"), { recursive: true });
  fs.mkdirSync(path.join(astroMonoDir, "web", "src", "pages"), { recursive: true });
  fs.writeFileSync(
    path.join(astroMonoDir, "mobile", "package.json"),
    JSON.stringify({ dependencies: { expo: "54.0.0", "react-native": "0.81.0" } }),
    "utf8"
  );
  fs.writeFileSync(
    path.join(astroMonoDir, "web", "src", "pages", "index.astro"),
    "---\nconst agent = new https.Agent({ rejectUnauthorized: false });\n---\n<p>hi</p>\n",
    "utf8"
  );
  const astroMonoRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", astroMonoDir, "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const astroMonoJson = JSON.parse(astroMonoRes.stdout);
  assert(
    astroMonoRes.status === 2 &&
      Array.isArray(astroMonoJson.platforms) &&
      astroMonoJson.platforms.includes("web") &&
      astroMonoJson.platforms.includes("mobile"),
    "manifest-less Astro page alongside Expo package.json auto-routes to both web and mobile guards and exits 2"
  );

  // Every released version older than package.json in CHANGELOG.md must have upgrade digests (works even in shallow CI clones)
  {
    const released = [
      ...fs.readFileSync(path.join(ROOT, "CHANGELOG.md"), "utf8").matchAll(/^## \[(\d+\.\d+\.\d+)\]/gm),
    ].map((m) => m[1]);
    const digests = loadReleaseHashes(ROOT);
    const missing = released.filter(
      (v) => v !== pkgVersion && (!Object.hasOwn(digests, v) || Object.keys(digests[v]).length < 3)
    );
    assert(
      missing.length === 0,
      `cli/release-hashes.json is missing prior release digests: ${missing.join(", ")} (run node scripts/update-release-hashes.mjs)`
    );
    const filteredSame = filterPriorReleaseTags(["v2.1.1", "v2.1.2", "v2.2.0"], "2.2.0");
    const filteredNext = filterPriorReleaseTags(["v2.1.1", "v2.1.2", "v2.2.0"], "2.2.1");
    assert(
      filteredSame.length === 2 &&
        !filteredSame.includes("v2.2.0") &&
        filteredNext.length === 3 &&
        filteredNext.includes("v2.2.0"),
      "update-release-hashes.mjs excludes current package.json tag so --check stays green after tagging"
    );
  }

  // Historical release upgrade, v1.x legacy migration, and --uninstall without --force (verified via canonical release tree digests)
  const releaseHashes = loadReleaseHashes(ROOT);
  for (const requiredRel of ["1.0.0", "1.4.2", "2.0.2", "2.1.0", "2.1.1", "2.1.2"]) {
    assert(
      Object.hasOwn(releaseHashes, requiredRel) && Object.keys(releaseHashes[requiredRel]).length >= 3,
      `cli/release-hashes.json includes canonical SHA-256 tree digests for published v${requiredRel}`
    );
  }

  // Always-on offline unit verification (works even in shallow git clones without historical tags)
  const synthPkgRoot = path.join(tmp, "synth-release-pkg");
  const synthV210Dir = path.join(tmp, "synth-v210-install");
  const synthV202Dir = path.join(tmp, "synth-v202-install");
  const synthV142Dir = path.join(tmp, "synth-v142-legacy");
  const synthV140Dir = path.join(tmp, "synth-v140-legacy-nomarker");
  for (const d of [synthPkgRoot, synthV210Dir, synthV202Dir, synthV142Dir, synthV140Dir]) {
    fs.mkdirSync(d, { recursive: true });
  }
  fs.writeFileSync(path.join(synthV210Dir, "SKILL.md"), "# sevia-web-security v2.1.0\n", "utf8");
  fs.writeFileSync(path.join(synthV202Dir, "SKILL.md"), "# sevia-web-security v2.0.2\n", "utf8");
  fs.writeFileSync(path.join(synthV142Dir, "SKILL.md"), "# web-security v1.4.2\n", "utf8");
  fs.writeFileSync(path.join(synthV140Dir, "SKILL.md"), "# web-security v1.4.0\n", "utf8");
  const h210 = collectDirectoryHashes(synthV210Dir);
  const h202 = collectDirectoryHashes(synthV202Dir);
  const h142 = collectDirectoryHashes(synthV142Dir);
  const h140 = collectDirectoryHashes(synthV140Dir);
  fs.mkdirSync(path.join(synthPkgRoot, "cli"), { recursive: true });
  fs.writeFileSync(
    path.join(synthPkgRoot, "cli", "release-hashes.json"),
    JSON.stringify(
      {
        schema_version: 1,
        algorithm: "sha256",
        line_ending_normalization: "lf",
        releases: {
          "1.4.0": { "web-security": computeDirectoryTreeDigest(h140) },
          "1.4.2": { "web-security": computeDirectoryTreeDigest(h142) },
          "2.0.2": { "sevia-web-security": computeDirectoryTreeDigest(h202) },
          "2.1.0": { "sevia-web-security": computeDirectoryTreeDigest(h210) },
        },
      },
      null,
      2
    ),
    "utf8"
  );
  fs.writeFileSync(
    path.join(synthV210Dir, ".sevia.json"),
    JSON.stringify({ managed_by: "sevia", skill: "sevia-web-security", version: "2.1.0", files: h210 }),
    "utf8"
  );
  fs.writeFileSync(
    path.join(synthV202Dir, ".sevia.json"),
    JSON.stringify({ managed_by: "sevia", skill: "sevia-web-security", version: "2.0.2" }),
    "utf8"
  );
  fs.writeFileSync(
    path.join(synthV142Dir, ".sevia.json"),
    JSON.stringify({ managed_by: "sevia", skill: "web-security", version: "1.4.2" }),
    "utf8"
  );
  assert(
    verifyInstalledSkillIntegrity(synthV210Dir, "sevia-web-security", { pkgRoot: synthPkgRoot, pkgVersion }).status ===
      "verified_previous_release",
    "unmodified v2.1.0 install verifies as verified_previous_release against release-hashes.json"
  );
  assert(
    verifyInstalledSkillIntegrity(synthV202Dir, "sevia-web-security", { pkgRoot: synthPkgRoot, pkgVersion }).status ===
      "verified_previous_release",
    "unmodified hashless v2.0.2 install verifies as verified_previous_release against release-hashes.json"
  );
  assert(
    verifyLegacySkillIntegrity(synthV142Dir, "web-security", { pkgRoot: synthPkgRoot }).status ===
      "verified_previous_release" &&
      verifyLegacySkillIntegrity(synthV140Dir, "web-security", { pkgRoot: synthPkgRoot }).status ===
        "verified_previous_release",
    "unmodified v1.4.2 and marker-less v1.4.0 legacy folders verify as verified_previous_release"
  );

  // TUI Target preview warning tests (clean prior v2.1.0, clean legacy v1.4.2, and marker-less v1.4.0)
  const synthTuiV210Root = path.join(tmp, "synth-tui-v210-root");
  const synthTuiV142Root = path.join(tmp, "synth-tui-v142-root");
  fs.cpSync(synthV210Dir, path.join(synthTuiV210Root, "sevia-web-security"), { recursive: true });
  fs.cpSync(synthV142Dir, path.join(synthTuiV142Root, "web-security"), { recursive: true });
  const tuiCleanV210Warn = formatTargetInstallWarnings(
    inspectTargetInstallPreview({
      roots: [synthTuiV210Root],
      selectedSkills: ["sevia-web-security"],
      force: false,
      pkgRoot: synthPkgRoot,
      pkgVersion,
    })
  );
  assert(
    tuiCleanV210Warn.some((w) => w.includes("Existing install (sevia-web-security) will be cleanly replaced.")) &&
      !tuiCleanV210Warn.some((w) => w.includes("Modified/unverified")),
    "TUI preview reports clean prior v2.1.0 install as cleanly replaceable without false Modified/unverified warning"
  );
  const tuiCleanV142Warn = formatTargetInstallWarnings(
    inspectTargetInstallPreview({
      roots: [synthTuiV142Root],
      selectedSkills: ["sevia-web-security"],
      force: false,
      pkgRoot: synthPkgRoot,
      pkgVersion,
    })
  );
  assert(
    tuiCleanV142Warn.some((w) =>
      w.includes("Legacy folder (web-security -> sevia-web-security) will be removed during migration.")
    ) && !tuiCleanV142Warn.some((w) => w.includes("left intact")),
    "TUI preview reports clean legacy v1.4.2 install will be removed during migration without --force"
  );

  fs.appendFileSync(path.join(synthV210Dir, "SKILL.md"), "\n<!-- user edit -->\n", "utf8");
  const editedV210Res = verifyInstalledSkillIntegrity(synthV210Dir, "sevia-web-security", {
    pkgRoot: synthPkgRoot,
    pkgVersion,
  });
  assert(
    editedV210Res.status === "tampered" && editedV210Res.modified.includes("SKILL.md"),
    "edited v2.1.0 install fails closed as tampered and reports modified SKILL.md"
  );
  fs.appendFileSync(path.join(synthV142Dir, "SKILL.md"), "\n<!-- user edit -->\n", "utf8");
  assert(
    verifyLegacySkillIntegrity(synthV142Dir, "web-security", { pkgRoot: synthPkgRoot }).status === "untracked",
    "edited v1.4.2 legacy folder fails closed and is never auto-deleted"
  );
  fs.appendFileSync(path.join(synthTuiV210Root, "sevia-web-security", "SKILL.md"), "\n<!-- edit -->\n", "utf8");
  fs.appendFileSync(path.join(synthTuiV142Root, "web-security", "SKILL.md"), "\n<!-- edit -->\n", "utf8");
  const tuiEditedV210Warn = formatTargetInstallWarnings(
    inspectTargetInstallPreview({
      roots: [synthTuiV210Root],
      selectedSkills: ["sevia-web-security"],
      force: false,
      pkgRoot: synthPkgRoot,
      pkgVersion,
    })
  );
  const tuiEditedV142Warn = formatTargetInstallWarnings(
    inspectTargetInstallPreview({
      roots: [synthTuiV142Root],
      selectedSkills: ["sevia-web-security"],
      force: false,
      pkgRoot: synthPkgRoot,
      pkgVersion,
    })
  );
  assert(
    tuiEditedV210Warn.some((w) =>
      w.includes("Modified/unverified folder (sevia-web-security) will be skipped; pass --force to overwrite.")
    ) &&
      tuiEditedV142Warn.some((w) =>
        w.includes(
          "Modified/unverified legacy folder (web-security -> sevia-web-security) will be left intact; pass --force to remove."
        )
      ),
    "TUI preview warns accurately when prior v2.1.0 or legacy v1.4.2 folder has local edits"
  );

  // Full end-to-end upgrade, v1.x migration, edited-release refusal, and uninstall tests using real git tags
  const requireHistoricalTags = process.env.SEVIA_REQUIRE_HISTORICAL_TAGS === "1";
  const tagListRes = spawnSync("git", ["tag", "--list", "v*"], { cwd: ROOT, encoding: "utf8" });
  const priorTags =
    tagListRes.status === 0
      ? filterPriorReleaseTags(tagListRes.stdout.trim().split(/\r?\n/), pkgVersion)
      : [];
  const latestPriorTag = priorTags.length > 0 ? priorTags[priorTags.length - 1] : null;
  const currentMajor = Number(pkgVersion.split(".")[0]);
  const lastTagByOlderMajor = new Map();
  for (const tag of priorTags) {
    const maj = Number(tag.slice(1).split(".")[0]);
    if (maj < currentMajor) lastTagByOlderMajor.set(maj, tag);
  }
  const hasHistoricalTags =
    Boolean(latestPriorTag) &&
    ["v1.4.0", "v1.4.2", "v2.0.2", "v2.1.0"].every((t) => priorTags.includes(t));
  if (requireHistoricalTags) {
    assert(
      hasHistoricalTags,
      `SEVIA_REQUIRE_HISTORICAL_TAGS=1 requires historical git tags (found ${priorTags.length} prior tags; ensure fetch-depth: 0 and fetch-tags: true)`
    );
  }
  if (hasHistoricalTags) {
    const ALL_FIVE_SKILLS = [
      "sevia-web-security",
      "sevia-mobile-security",
      "sevia-desktop-security",
      "sevia-cloud-security",
      "sevia-data-security",
    ];
    const ALL_THREE_LEGACY = ["web-security", "mobile-security", "desktop-security"];
    const markerModeForTag = (tag) => {
      const [maj, min, pat] = tag.slice(1).split(".").map(Number);
      if (maj > 2 || (maj === 2 && min >= 1)) return "hashed";
      if (maj === 2 || (maj === 1 && (min > 4 || (min === 4 && pat >= 1)))) return "hashless";
      return "none";
    };
    const materializeTagSkills = (tag, skillsRootDir, { writeMarker = markerModeForTag(tag) } = {}) => {
      const files = execFileSync("git", ["ls-tree", "-r", "--name-only", tag, "--", "skills"], {
        cwd: ROOT,
        encoding: "utf8",
      })
        .trim()
        .split(/\r?\n/)
        .filter(Boolean);
      const skillDirs = new Set();
      for (const gitPath of files) {
        const parts = gitPath.split("/");
        const skillName = parts[1];
        skillDirs.add(skillName);
        const outPath = path.join(skillsRootDir, skillName, ...parts.slice(2));
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, execFileSync("git", ["show", `${tag}:${gitPath}`], { cwd: ROOT, maxBuffer: 16 * 1024 * 1024 }));
      }
      const ver = tag.slice(1);
      for (const s of skillDirs) {
        const sDir = path.join(skillsRootDir, s);
        if (writeMarker === "hashless") {
          fs.writeFileSync(
            path.join(sDir, ".sevia.json"),
            JSON.stringify({ managed_by: "sevia", skill: s, version: ver }, null, 2),
            "utf8"
          );
        } else if (writeMarker === "hashed") {
          const fileHashes = collectDirectoryHashes(sDir);
          fs.writeFileSync(
            path.join(sDir, ".sevia.json"),
            JSON.stringify(
              {
                managed_by: "sevia",
                skill: s,
                version: ver,
                integrity_algorithm: "sha256",
                line_ending_normalization: "lf",
                files: fileHashes,
              },
              null,
              2
            ),
            "utf8"
          );
        }
      }
    };

    // 1. Dynamic upgrade matrix: latest prior published tag + last release of each older major + key format boundaries
    const upgradeMatrixTags = [
      ...new Set([latestPriorTag, ...lastTagByOlderMajor.values(), "v1.4.0", "v2.0.2", "v2.1.0"]),
    ];
    for (const tag of upgradeMatrixTags) {
      const safeTag = tag.replace(/[^a-z0-9]/gi, "_");
      const upDir = path.join(tmp, `real-upgrade-${safeTag}`);
      const skillsRoot = path.join(upDir, ".agents", "skills");
      materializeTagSkills(tag, skillsRoot);
      if (Number(tag.slice(1).split(".")[0]) >= 2) {
        const docPrior = spawnSync(
          process.execPath,
          [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--strict", "--dir", upDir],
          { encoding: "utf8", env: strictEnv }
        );
        assert(
          docPrior.status === 0 && docPrior.stdout.includes("verified older release"),
          `--doctor --strict exits 0 on unmodified published ${tag} install and reports verified older release`
        );
      }
      const resUp = spawnSync(
        process.execPath,
        [path.join(ROOT, "cli", "index.mjs"), "--update", "--skill", "all", "--target", "agents", "--dir", upDir],
        { encoding: "utf8", env: strictEnv }
      );
      assert(
        resUp.status === 0 &&
          ALL_FIVE_SKILLS.every(
            (s) =>
              fs.existsSync(path.join(skillsRoot, s, "SKILL.md")) &&
              JSON.parse(fs.readFileSync(path.join(skillsRoot, s, ".sevia.json"), "utf8")).version === pkgVersion
          ) &&
          ALL_THREE_LEGACY.every((leg) => !fs.existsSync(path.join(skillsRoot, leg))),
        `real ${tag} -> v${pkgVersion} --update without --force upgrades all 5 skills cleanly and leaves zero legacy folders`
      );
    }

    // 2. Real latest prior release with 1 edited file -> --update without --force is refused with exit 1 and names modified file
    const editedPriorDir = path.join(tmp, "real-edited-latest-prior");
    materializeTagSkills(latestPriorTag, path.join(editedPriorDir, ".agents", "skills"));
    const editedWebMd = path.join(editedPriorDir, ".agents", "skills", "sevia-web-security", "SKILL.md");
    fs.appendFileSync(editedWebMd, "\n<!-- local policy tweak -->\n", "utf8");
    const resEditedPrior = spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "--update", "--skill", "sevia-web-security", "--target", "agents", "--dir", editedPriorDir],
      { encoding: "utf8", env: strictEnv }
    );
    assert(
      resEditedPrior.status === 1 &&
        resEditedPrior.stdout.includes("modified: SKILL.md") &&
        resEditedPrior.stdout.includes("overwrites local edits") &&
        fs.readFileSync(editedWebMd, "utf8").includes("local policy tweak"),
      `real ${latestPriorTag} install with edited SKILL.md is refused by --update without --force (exit 1, names modified file, preserves edit)`
    );

    // 3. Real unmodified latest prior release -> --uninstall without --force removes cleanly with exit 0
    const unPriorDir = path.join(tmp, "real-uninstall-latest-prior");
    materializeTagSkills(latestPriorTag, path.join(unPriorDir, ".agents", "skills"));
    const resUnPrior = spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "--uninstall", "--skill", "all", "--target", "agents", "--dir", unPriorDir],
      { encoding: "utf8", env: strictEnv }
    );
    assert(
      resUnPrior.status === 0 && ALL_FIVE_SKILLS.every((s) => !fs.existsSync(path.join(unPriorDir, ".agents", "skills", s))),
      `real unmodified ${latestPriorTag} install uninstalls cleanly without --force with exit 0`
    );
  }

  // Advisory radar NVD CPE-aware filter eliminates third-party/false-KEV noise while catching core & un-enriched CVEs
  const wlRes = validateWatchlist();
  assert(wlRes.valid === true, `advisory watchlist + triaged-advisories validation passes (${JSON.stringify(wlRes.errors)})`);
  const pgProbe = NVD_WATCHLIST.data.find((p) => p.keyword === "postgresql");
  assert(
    matchesNvdProbe(
      {
        descriptions: [{ lang: "en", value: "Sangoma Switchvox PBX using PostgreSQL allows RCE." }],
        configurations: [{ nodes: [{ cpeMatch: [{ criteria: "cpe:2.3:a:sangoma:switchvox:7.0:*:*:*:*:*:*:*" }] }] }],
      },
      pgProbe
    ) === false,
    "NVD CPE filter rejects third-party Sangoma Switchvox false-KEV hit under postgresql probe"
  );
  assert(
    matchesNvdProbe(
      {
        descriptions: [{ lang: "en", value: "Type confusion in PostgreSQL ALTER SET DATA TYPE." }],
        configurations: [{ nodes: [{ cpeMatch: [{ criteria: "cpe:2.3:a:postgresql:postgresql:18.6:*:*:*:*:*:*:*" }] }] }],
      },
      pgProbe
    ) === true,
    "NVD CPE filter accepts genuine PostgreSQL engine CVE"
  );
  assert(
    matchesNvdProbe(
      {
        descriptions: [{ lang: "en", value: "SQL injection in PostgreSQL pg_dump allows arbitrary SQL during restore." }],
        configurations: [],
      },
      pgProbe
    ) === true &&
      matchesNvdProbe(
        {
          descriptions: [{ lang: "en", value: "FileGator 8.1.2 caches PostgreSQL SQL user lookups insecurely." }],
          configurations: [],
        },
        pgProbe
      ) === false,
    "NVD un-enriched fallback matches genuine PostgreSQL core CVEs while rejecting unrelated third-party apps"
  );
  assert(
    isTransientHttpStatus(429) === true &&
      isTransientHttpStatus(503) === true &&
      isTransientHttpStatus(404) === false &&
      isTransientHttpStatus(403) === false &&
      isTransientHttpStatus(520) === false,
    "advisory radar retries only transient HTTP statuses (408/429/500-504), never permanent 4xx or 520"
  );
  assert(
    shouldRetryFetchError(new SyntaxError("Unexpected token < in JSON")) === false &&
      shouldRetryFetchError(new Error("HTTP 520 from https://example.com")) === false &&
      shouldRetryFetchError(new Error("fetch failed", { cause: new Error("unexpected redirect") })) === false &&
      shouldRetryFetchError(new TypeError("fetch failed")) === true,
    "advisory radar never retries SyntaxError, non-transient HTTP status errors, or redirect rejections"
  );
  const fixedNow = Date.parse("2026-12-27T01:00:00Z");
  assert(
    parseRetryAfterMs("3", 1200, fixedNow) === 3000 &&
      parseRetryAfterMs("Sun, 27 Dec 2026 01:00:04 GMT", 1200, fixedNow) === 4000 &&
      parseRetryAfterMs("Sun, 27 Dec 2026 00:59:55 GMT", 1200, fixedNow) === 250 &&
      parseRetryAfterMs("not-a-date", 1200, fixedNow) === 1200,
    "parseRetryAfterMs parses both numeric seconds and RFC 9110 HTTP-date headers with safe bounds"
  );
  assert(
    resolveSameOriginHttpsRedirect(
      "https://api.github.com/repos/facebook/react-native/security-advisories?per_page=100",
      "https://api.github.com/repositories/29028775/security-advisories?per_page=100"
    ) === "https://api.github.com/repositories/29028775/security-advisories?per_page=100" &&
      resolveSameOriginHttpsRedirect("https://api.github.com/repos/a/b", "/repositories/1/security-advisories") ===
        "https://api.github.com/repositories/1/security-advisories" &&
      resolveSameOriginHttpsRedirect("https://api.github.com/repos/a/b", "https://evil.example/steal") === null &&
      resolveSameOriginHttpsRedirect("https://api.github.com/repos/a/b", "http://api.github.com/repos/a/b") === null &&
      resolveSameOriginHttpsRedirect("https://api.github.com/repos/a/b", "https://user:pass@api.github.com/repos/a/b") === null,
    "resolveSameOriginHttpsRedirect allows same-origin HTTPS redirects while blocking cross-origin, HTTP downgrade, and userinfo smuggling"
  );
  const fetchErrWithCause = new TypeError("fetch failed", { cause: new Error("ECONNRESET") });
  assert(
    formatFetchError(fetchErrWithCause) === "fetch failed (ECONNRESET)" &&
      REPO_WATCHLIST.mobile.includes("react/react-native") &&
      !REPO_WATCHLIST.mobile.includes("facebook/react-native") &&
      REPO_WATCHLIST.data.includes("prisma/orm") &&
      !REPO_WATCHLIST.data.includes("prisma/prisma"),
    "formatFetchError exposes underlying cause and REPO_WATCHLIST uses canonical react/react-native and prisma/orm slugs"
  );
  const valkeyProbe = NVD_WATCHLIST.data.find((p) => p.keyword === "valkey");
  const argoProbe = NVD_WATCHLIST.cloud.find((p) => p.keyword === "argocd");
  const ingressProbe = NVD_WATCHLIST.cloud.find((p) => p.keyword === "ingress-nginx");
  assert(
    matchesNvdProbe(
      {
        descriptions: [{ lang: "en", value: "Valkey cluster bus vulnerability." }],
        configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:lfprojects:valkey:9.0.8:*:*:*:*:*:*:*" }] }] }],
      },
      valkeyProbe
    ) === true &&
      matchesNvdProbe(
        {
          descriptions: [{ lang: "en", value: "valkey-search uncontrolled recursion." }],
          configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:lfprojects:valkey-search:1.3.0:*:*:*:*:*:*:*" }] }] }],
        },
        valkeyProbe
      ) === true,
    "NVD CPE filter matches authoritative lfprojects Valkey and valkey-search CPEs"
  );
  assert(
    matchesNvdProbe(
      {
        descriptions: [{ lang: "en", value: "Third-party app running on PostgreSQL allows auth bypass." }],
        configurations: [
          {
            operator: "AND",
            nodes: [
              { cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:acme:erp_app:1.0:*:*:*:*:*:*:*" }] },
              { cpeMatch: [{ vulnerable: false, criteria: "cpe:2.3:a:postgresql:postgresql:18.6:*:*:*:*:*:*:*" }] },
            ],
          },
        ],
      },
      pgProbe
    ) === false,
    "NVD CPE filter ignores vulnerable=false dependency nodes in AND configurations"
  );
  assert(
    matchesNvdProbe(
      {
        descriptions: [{ lang: "en", value: "Argo Workflows template injection." }],
        configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:argoproj:argo_workflows:3.5.0:*:*:*:*:*:*:*" }] }] }],
      },
      argoProbe
    ) === false &&
      matchesNvdProbe(
        {
          descriptions: [{ lang: "en", value: "Argo CD extension proxy header leak." }],
          configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:argoproj:argo_cd:3.6.6:*:*:*:*:*:*:*" }] }] }],
        },
        argoProbe
      ) === true &&
      matchesNvdProbe(
        {
          descriptions: [{ lang: "en", value: "ingress-nginx annotation injection." }],
          configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:kubernetes:ingress_nginx:1.12.0:*:*:*:*:*:*:*" }] }] }],
        },
        ingressProbe
      ) === true,
    "NVD CPE filter pins argo_cd (rejecting argo_workflows) and matches ingress_nginx underscore alias"
  );
  assert(
    matchesNvdProbe(
      { descriptions: [{ lang: "en", value: "Memory disclosure in PostgreSQL planner." }], configurations: [] },
      pgProbe
    ) === true &&
      matchesNvdProbe(
        { descriptions: [{ lang: "en", value: "In PostgreSQL versions before 20.1, privilege escalation occurs." }], configurations: [] },
        pgProbe
      ) === true,
    "NVD un-enriched PostgreSQL fallback matches broader CNA titles and PostgreSQL 20+"
  );

  // CLI auto-detection recognizes ReferenceGrant, ApplicationSet, and PolicyException as cloud platform
  const k8sPolicyOnlyDir = path.join(tmp, "k8s-policy-auto");
  fs.mkdirSync(k8sPolicyOnlyDir, { recursive: true });
  fs.writeFileSync(
    path.join(k8sPolicyOnlyDir, "appset.yaml"),
    "apiVersion: argoproj.io/v1alpha1\nkind: ApplicationSet\nmetadata:\n  name: demo\n",
    "utf8"
  );
  const k8sAutoRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", k8sPolicyOnlyDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  assert(
    k8sAutoRes.status === 0 && JSON.parse(k8sAutoRes.stdout).platform === "cloud",
    "CLI inventory --platform auto detects standalone ApplicationSet YAML as cloud platform"
  );

  // Hybrid desktop + SSR meta-framework repo (Tauri + @sveltejs/kit) auto-routes to both web and desktop
  const hybridSsrDir = path.join(tmp, "hybrid-tauri-sveltekit");
  fs.mkdirSync(hybridSsrDir, { recursive: true });
  fs.writeFileSync(
    path.join(hybridSsrDir, "package.json"),
    JSON.stringify({ dependencies: { "@sveltejs/kit": "^2.50.0", "@tauri-apps/api": "^2.10.0" } }),
    "utf8"
  );
  const hybridSsrRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", hybridSsrDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const hybridSsrJson = JSON.parse(hybridSsrRes.stdout || "{}");
  assert(
    hybridSsrRes.status === 0 &&
      Array.isArray(hybridSsrJson.platforms) &&
      hybridSsrJson.platforms.includes("web") &&
      hybridSsrJson.platforms.includes("desktop"),
    "CLI inventory --platform auto detects hybrid Tauri + @sveltejs/kit repo as both web and desktop"
  );

  // Ollama Docker Compose & shell repos auto-route to desktop via --platform auto and --doctor
  const ollamaComposeDir = path.join(tmp, "ollama-compose-auto");
  fs.mkdirSync(ollamaComposeDir, { recursive: true });
  fs.writeFileSync(
    path.join(ollamaComposeDir, "docker-compose.yml"),
    'services:\n  ollama:\n    image: ollama/ollama:latest\n    ports:\n      - "11434:11434"\n',
    "utf8"
  );
  const ollamaComposeRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", ollamaComposeDir, "--platform", "auto", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const ollamaComposeJson = JSON.parse(ollamaComposeRes.stdout || "{}");
  assert(
    ollamaComposeRes.status === 2 &&
      Array.isArray(ollamaComposeJson.platforms) &&
      ollamaComposeJson.platforms.includes("desktop") &&
      ollamaComposeJson.platforms.includes("cloud") &&
      ollamaComposeJson.results.desktop.red_flags.some((rf) => rf.id === "desktop_ollama_unauthenticated_exposure") &&
      ollamaComposeJson.results.cloud.total_red_flags === 0,
    "CLI inventory --platform auto routes Ollama docker-compose.yml to desktop+cloud, flags DSK-06 with exit 2, and avoids cloud double-flag"
  );
  const ollamaDoctor = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", ollamaComposeDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    ollamaDoctor.status === 0 && ollamaDoctor.stdout.includes("Desktop"),
    "doctor detects Desktop stack for repo containing Ollama docker-compose.yml"
  );

  const ollamaShDir = path.join(tmp, "ollama-sh-auto");
  fs.mkdirSync(ollamaShDir, { recursive: true });
  fs.writeFileSync(
    path.join(ollamaShDir, "launch.sh"),
    "#!/bin/sh\ndocker run -d -p 11434:11434 ollama/ollama\n",
    "utf8"
  );
  const ollamaShRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", ollamaShDir, "--platform", "auto", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const ollamaShJson = JSON.parse(ollamaShRes.stdout || "{}");
  assert(
    ollamaShRes.status === 2 &&
      ollamaShJson.platform === "desktop" &&
      ollamaShJson.red_flags.some((rf) => rf.id === "desktop_ollama_unauthenticated_exposure"),
    "CLI inventory --platform auto routes Ollama docker run shell script to desktop and flags DSK-06 with exit 2"
  );

  const ollamaSafeComposeDir = path.join(tmp, "ollama-safe-compose-auto");
  fs.mkdirSync(ollamaSafeComposeDir, { recursive: true });
  fs.writeFileSync(
    path.join(ollamaSafeComposeDir, "docker-compose.yml"),
    'services:\n  ollama:\n    image: ollama/ollama:latest\n    ports:\n      - "127.0.0.1:11434:11434"\n',
    "utf8"
  );
  const ollamaSafeComposeRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", ollamaSafeComposeDir, "--platform", "auto", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(
    ollamaSafeComposeRes.status === 0 && JSON.parse(ollamaSafeComposeRes.stdout || "{}").total_red_flags === 0,
    "CLI inventory --platform auto exits 0 with 0 red flags on loopback-pinned Ollama docker-compose.yml"
  );

  // Mobile CLI/doctor parity: AGP 8+ library -> mobile (not web/Java), pure macOS SwiftPM/Xcode -> desktop (not mobile), hybrid Expo+Supabase dedup (MOB-01 > SEC-35), --root=<dir>
  const agpLibDir = path.join(tmp, "agp8-android-lib");
  fs.mkdirSync(agpLibDir, { recursive: true });
  fs.writeFileSync(
    path.join(agpLibDir, "build.gradle.kts"),
    'plugins { id("com.android.library") }\nandroid { namespace = "com.example.lib" }\n',
    "utf8"
  );
  const agpLibInv = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", agpLibDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const agpLibJson = JSON.parse(agpLibInv.stdout || "{}");
  assert(
    agpLibInv.status === 0 && agpLibJson.platform === "mobile",
    "AGP 8+ Android library build.gradle.kts without AndroidManifest.xml auto-routes to mobile (not web)"
  );
  const agpLibDoc = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", agpLibDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    agpLibDoc.status === 0 && agpLibDoc.stdout.includes("Mobile") && !/\bJava\b/.test(agpLibDoc.stdout),
    "doctor detects AGP 8+ Android library as Mobile without mislabeling it as Java backend"
  );

  const macSwiftUiDir = path.join(tmp, "macos-swiftui-only");
  fs.mkdirSync(path.join(macSwiftUiDir, "MyMacApp.xcodeproj"), { recursive: true });
  fs.writeFileSync(
    path.join(macSwiftUiDir, "Package.swift"),
    '// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: "Desk", platforms: [.macOS(.v14)])\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(macSwiftUiDir, "MyMacApp.xcodeproj", "project.pbxproj"),
    "buildSettings = { GENERATE_INFOPLIST_FILE = YES; SDKROOT = macosx; };\n",
    "utf8"
  );
  const macSwiftUiInv = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", macSwiftUiDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const macSwiftUiJson = JSON.parse(macSwiftUiInv.stdout || "{}");
  assert(
    macSwiftUiInv.status === 0 && macSwiftUiJson.platform === "desktop",
    "modern macOS SwiftUI .xcodeproj (SDKROOT = macosx) and macOS-only Package.swift route to desktop (not mobile)"
  );
  const macSwiftUiDoc = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", macSwiftUiDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    macSwiftUiDoc.status === 0 && macSwiftUiDoc.stdout.includes("Desktop") && !/\bMobile\b/.test(macSwiftUiDoc.stdout),
    "doctor classifies macOS-only Package.swift and SDKROOT=macosx .xcodeproj as Desktop, not Mobile"
  );

  const hybridExpoSupaDir = path.join(tmp, "hybrid-expo-supabase");
  fs.mkdirSync(path.join(hybridExpoSupaDir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(hybridExpoSupaDir, "package.json"),
    JSON.stringify({ dependencies: { expo: "^58.0.0", "@supabase/supabase-js": "^2.50.0" } }),
    "utf8"
  );
  fs.writeFileSync(
    path.join(hybridExpoSupaDir, "src", "env.ts"),
    "export const k = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;\n",
    "utf8"
  );
  const hybridExpoSupaInv = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", hybridExpoSupaDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const hybridExpoSupaJson = JSON.parse(hybridExpoSupaInv.stdout || "{}");
  assert(
    hybridExpoSupaInv.status === 0 &&
      hybridExpoSupaJson.total_red_flags === 1 &&
      hybridExpoSupaJson.superseded_red_flags >= 1 &&
      hybridExpoSupaJson.results.mobile.red_flags.some((rf) => rf.rule === "MOB-01" && !rf.superseded_by) &&
      hybridExpoSupaJson.results.web.red_flags.every((rf) => Boolean(rf.superseded_by)),
    "hybrid Expo + Supabase repo deduplicates web SEC-35 under mobile MOB-01 on the same line"
  );

  const mobValidateFindings = path.join(tmp, "mob-eq-root.json");
  fs.writeFileSync(
    mobValidateFindings,
    JSON.stringify({
      findings: [
        {
          id: "M-EQ-1",
          rule: "MOB-01",
          status: "EXPLOITABLE",
          severity: "HIGH",
          location: "src/env.ts:1",
          code_snippet: "export const k = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "Mobile JS bundle reads EXPO_PUBLIC_STRIPE_SECRET_KEY",
            data_flow: "Metro inlines private Stripe secret directly into APK/IPA bundle",
            failed_control: "No backend proxy isolating private server API key from client bundle",
            impact: "Any user extracts Stripe secret key from installed app package",
          },
        },
      ],
    }),
    "utf8"
  );
  const mobEqRootRes = spawnSync(
    process.execPath,
    [
      path.join(ROOT, "skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs"),
      "validate",
      mobValidateFindings,
      `--root=${hybridExpoSupaDir}`,
      "--require-snippet",
    ],
    { encoding: "utf8" }
  );
  assert(
    mobEqRootRes.status === 0 && JSON.parse(mobEqRootRes.stdout || "{}").valid === true,
    "mobile-guard.cjs validate supports --root=<dir> equals syntax"
  );

  // Desktop CLI/doctor parity: Sparkle Info.plist -> desktop (not mobile), Ollama network_mode: host dedup (DSK-06 > CLD-05), tauri.conf.toml, Wails go.mod, root Flatpak, desktop-guard --root= & empty --max-entries rejection
  const sparklePlistDir = path.join(tmp, "sparkle-macos-plist");
  fs.mkdirSync(sparklePlistDir, { recursive: true });
  fs.writeFileSync(
    path.join(sparklePlistDir, "Info.plist"),
    '<plist><dict><key>SUFeedURL</key><string>http://updates.example.com/appcast.xml</string></dict></plist>\n',
    "utf8"
  );
  const sparkleAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", sparklePlistDir, "--platform", "auto", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const sparkleJson = JSON.parse(sparkleAuto.stdout || "{}");
  assert(
    sparkleAuto.status === 2 &&
      sparkleJson.platform === "desktop" &&
      sparkleJson.red_flags.some((rf) => rf.id === "macos_sparkle_http_feed"),
    `Sparkle Info.plist auto-routes to desktop and flags macos_sparkle_http_feed (got status=${sparkleAuto.status} platform=${sparkleJson.platform})`
  );
  const sparkleDoc = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", sparklePlistDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    sparkleDoc.status === 0 && sparkleDoc.stdout.includes("Desktop") && !sparkleDoc.stdout.includes("Mobile"),
    "doctor classifies Sparkle Info.plist repo as Desktop (not Mobile)"
  );

  const ollamaHostNetDir = path.join(tmp, "ollama-hostnet-dedup");
  fs.mkdirSync(ollamaHostNetDir, { recursive: true });
  fs.writeFileSync(
    path.join(ollamaHostNetDir, "docker-compose.yml"),
    "services:\n  ollama:\n    image: ollama/ollama:latest\n    network_mode: host\n",
    "utf8"
  );
  const ollamaHostNetInv = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", ollamaHostNetDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const ollamaHostNetJson = JSON.parse(ollamaHostNetInv.stdout || "{}");
  assert(
    ollamaHostNetInv.status === 0 &&
      ollamaHostNetJson.total_red_flags === 1 &&
      ollamaHostNetJson.superseded_red_flags === 1 &&
      ollamaHostNetJson.results.desktop.red_flags.some((rf) => rf.rule === "DSK-06" && !rf.superseded_by) &&
      ollamaHostNetJson.results.cloud.red_flags.every((rf) => Boolean(rf.superseded_by && rf.superseded_by.rule === "DSK-06")),
    "Ollama Compose network_mode: host deduplicates cloud CLD-05 under desktop DSK-06 on the same line"
  );

  const wailsTomlDir = path.join(tmp, "wails-gomod-desktop");
  fs.mkdirSync(wailsTomlDir, { recursive: true });
  fs.writeFileSync(path.join(wailsTomlDir, "go.mod"), "module demo\nrequire github.com/wailsapp/wails/v2 v2.10.0\n", "utf8");
  const wailsGoModAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", wailsTomlDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const wailsGoModJson = JSON.parse(wailsGoModAuto.stdout || "{}");
  assert(
    wailsGoModAuto.status === 0 &&
      Array.isArray(wailsGoModJson.platforms) &&
      wailsGoModJson.platforms.includes("desktop") &&
      wailsGoModJson.results.desktop.detected_stacks.includes("wails"),
    "Wails go.mod repo auto-routes to desktop and detects wails stack"
  );
  const wailsGoModDoc = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", wailsTomlDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(wailsGoModDoc.status === 0 && wailsGoModDoc.stdout.includes("Desktop"), "doctor detects Desktop for Wails go.mod repo");

  const tauriTomlDir = path.join(tmp, "tauri-toml-desktop");
  fs.mkdirSync(path.join(tauriTomlDir, "src-tauri"), { recursive: true });
  fs.writeFileSync(
    path.join(tauriTomlDir, "src-tauri", "tauri.conf.toml"),
    '[app.security]\ndangerousDisableAssetCspModification = true\n',
    "utf8"
  );
  const tauriTomlAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", tauriTomlDir, "--platform", "auto", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(
    tauriTomlAuto.status === 2 && JSON.parse(tauriTomlAuto.stdout || "{}").platform === "desktop",
    "tauri.conf.toml auto-routes to desktop and exits 2 on dangerousDisableAssetCspModification = true"
  );

  const dskValidateFindings = path.join(tmp, "dsk-eq-root.json");
  fs.writeFileSync(
    dskValidateFindings,
    JSON.stringify({
      findings: [
        {
          id: "D-EQ-1",
          rule: "DSK-01",
          status: "EXPLOITABLE",
          severity: "HIGH",
          location: "src-tauri/tauri.conf.toml:2",
          code_snippet: "dangerousDisableAssetCspModification = true",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "Tauri WebView loads bundled HTML/JS assets",
            data_flow: "dangerousDisableAssetCspModification disables Tauri CSP nonce injection",
            failed_control: "Strict CSP asset modification guard explicitly disabled in tauri.conf.toml",
            impact: "WebView XSS bypasses nonce protection and invokes privileged Tauri commands",
          },
        },
      ],
    }),
    "utf8"
  );
  const dskEqRootRes = spawnSync(
    process.execPath,
    [
      path.join(ROOT, "skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs"),
      "validate",
      dskValidateFindings,
      `--root=${tauriTomlDir}`,
      "--require-snippet",
    ],
    { encoding: "utf8" }
  );
  assert(
    dskEqRootRes.status === 0 && JSON.parse(dskEqRootRes.stdout || "{}").valid === true,
    "desktop-guard.cjs validate supports --root=<dir> equals syntax"
  );
  const dskEmptyMax = spawnSync(
    process.execPath,
    [path.join(ROOT, "skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs"), "inventory", tauriTomlDir, "--max-entries", ""],
    { encoding: "utf8" }
  );
  assert(dskEmptyMax.status !== 0, "desktop-guard.cjs rejects empty --max-entries value instead of coercing to 0");

  // Cloud auto-routing parity (.tfstate, K8s Secret, .tofu, Containerfile), CLD-13 > SEC-02 dedup, and cloud-guard CLI equals/empty flags
  const tfstateAutoDir = path.join(tmp, "cloud-tfstate-auto");
  fs.mkdirSync(tfstateAutoDir, { recursive: true });
  fs.writeFileSync(
    path.join(tfstateAutoDir, "terraform.tfstate"),
    '{\n  "version": 4,\n  "terraform_version": "1.11.0",\n  "resources": []\n}\n',
    "utf8"
  );
  const tfstateAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", tfstateAutoDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const tfstateJson = JSON.parse(tfstateAuto.stdout || "{}");
  assert(
    tfstateAuto.status === 0 &&
      tfstateJson.platform === "cloud" &&
      tfstateJson.red_flags.some((rf) => rf.id === "tf_committed_tfstate"),
    "isolated terraform.tfstate auto-routes to cloud and triggers tf_committed_tfstate"
  );

  const k8sSecretAutoDir = path.join(tmp, "cloud-k8s-secret-auto");
  fs.mkdirSync(k8sSecretAutoDir, { recursive: true });
  fs.writeFileSync(
    path.join(k8sSecretAutoDir, "secret.yaml"),
    'apiVersion: v1\nkind: Secret\nmetadata:\n  name: app-creds\nstringData:\n  token: "literal-demo-secret"\n',
    "utf8"
  );
  const k8sSecretAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", k8sSecretAutoDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const k8sSecretJson = JSON.parse(k8sSecretAuto.stdout || "{}");
  assert(
    k8sSecretAuto.status === 0 &&
      k8sSecretJson.platform === "cloud" &&
      k8sSecretJson.red_flags.some((rf) => rf.id === "k8s_committed_plain_secret"),
    "isolated K8s kind: Secret auto-routes to cloud and triggers k8s_committed_plain_secret"
  );

  const tofuContainerDir = path.join(tmp, "cloud-tofu-containerfile");
  fs.mkdirSync(tofuContainerDir, { recursive: true });
  fs.writeFileSync(path.join(tofuContainerDir, "main.tofu"), 'resource "aws_db_instance" "db" {\n  publicly_accessible = true\n}\n', "utf8");
  fs.writeFileSync(path.join(tofuContainerDir, "Containerfile"), "FROM ubuntu\nUSER 65532:65532\n", "utf8");
  const tofuAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", tofuContainerDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const tofuJson = JSON.parse(tofuAuto.stdout || "{}");
  assert(
    tofuAuto.status === 0 &&
      tofuJson.platform === "cloud" &&
      tofuJson.red_flags.some((rf) => rf.file === "main.tofu" && rf.id === "tf_rds_publicly_accessible") &&
      tofuJson.red_flags.some((rf) => rf.file === "Containerfile" && rf.id === "dockerfile_latest_or_final_root"),
    "OpenTofu .tofu and Containerfile auto-route to cloud and flag exposure/untagged base"
  );
  const tofuDoc = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", tofuContainerDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    tofuDoc.status === 0 && tofuDoc.stdout.includes("Cloud/IaC") && tofuDoc.stdout.includes("Docker"),
    "doctor detects Cloud/IaC and Docker for .tofu + Containerfile repo"
  );

  const cloudWebCredDir = path.join(tmp, "cloud-web-cred-dedup");
  fs.mkdirSync(path.join(cloudWebCredDir, ".aws"), { recursive: true });
  fs.writeFileSync(path.join(cloudWebCredDir, "package.json"), JSON.stringify({ dependencies: { express: "^5.0.0" } }), "utf8");
  fs.writeFileSync(path.join(cloudWebCredDir, "main.tf"), 'provider "aws" { region = "us-east-1" }\n', "utf8");
  fs.writeFileSync(
    path.join(cloudWebCredDir, ".aws", "credentials"),
    `[default]\naws_access_key_id = ${"AKIA" + "Q3EXAMPL" + "7K2M9TXB"}\n`,
    "utf8"
  );
  const cloudWebDedup = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", cloudWebCredDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const cloudWebDedupJson = JSON.parse(cloudWebDedup.stdout || "{}");
  assert(
    cloudWebDedup.status === 0 &&
      cloudWebDedupJson.total_red_flags === 1 &&
      cloudWebDedupJson.superseded_red_flags === 1 &&
      cloudWebDedupJson.results.cloud.red_flags.some((rf) => rf.rule === "CLD-13" && !rf.superseded_by) &&
      cloudWebDedupJson.results.web.red_flags.every((rf) => Boolean(rf.superseded_by && rf.superseded_by.rule === "CLD-13")),
    "Web+Cloud repo deduplicates web SEC-02 under cloud CLD-13 on shared .aws/credentials"
  );

  const cldValidateFindings = path.join(tmp, "cld-eq-root.json");
  fs.writeFileSync(
    cldValidateFindings,
    JSON.stringify({
      findings: [
        {
          id: "C-EQ-1",
          rule: "CLD-04",
          status: "EXPLOITABLE",
          severity: "HIGH",
          location: "main.tofu:2",
          code_snippet: "publicly_accessible = true",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "RDS resource in main.tofu exposes database publicly",
            data_flow: "Public DNS/IP allows direct internet TCP connections to DB port",
            failed_control: "aws_db_instance sets publicly_accessible = true instead of false",
            impact: "Direct internet reachability enables credential brute force and DB exploits",
          },
        },
      ],
    }),
    "utf8"
  );
  const cldEqRootRes = spawnSync(
    process.execPath,
    [
      path.join(ROOT, "skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs"),
      "validate",
      cldValidateFindings,
      `--root=${tofuContainerDir}`,
      "--require-snippet",
    ],
    { encoding: "utf8" }
  );
  assert(
    cldEqRootRes.status === 0 && JSON.parse(cldEqRootRes.stdout || "{}").valid === true,
    "cloud-guard.cjs validate supports --root=<dir> equals syntax"
  );
  const cldEmptyMax = spawnSync(
    process.execPath,
    [path.join(ROOT, "skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs"), "inventory", tofuContainerDir, "--max-entries", ""],
    { encoding: "utf8" }
  );
  assert(cldEmptyMax.status !== 0, "cloud-guard.cjs rejects empty --max-entries value instead of coercing to 0");

  // Data auto-routing parity (mysql.conf, Kafka server.properties/compose, Prisma package.json, SQLAlchemy requirements.txt,
  // RabbitMQ, ClickHouse), cross-skill dedup anti-over-supersession, SARIF DAT-09/DAT-10 scoring, and data-guard CLI equals/empty flags
  const dataAutoParityDir = path.join(tmp, "data-auto-parity");
  fs.mkdirSync(dataAutoParityDir, { recursive: true });
  fs.writeFileSync(path.join(dataAutoParityDir, "mysql.conf"), "[mysqld]\nlocal_infile = 1\n", "utf8");
  fs.writeFileSync(path.join(dataAutoParityDir, "rabbitmq.conf"), "loopback_users.guest = false\n", "utf8");
  fs.writeFileSync(
    path.join(dataAutoParityDir, "users.xml"),
    "<clickhouse><users><default><password></password></default></users></clickhouse>\n",
    "utf8"
  );
  const dataParityAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", dataAutoParityDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const dataParityJson = JSON.parse(dataParityAuto.stdout || "{}");
  assert(
    dataParityAuto.status === 0 &&
      dataParityJson.platform === "data" &&
      dataParityJson.red_flags.some((rf) => rf.id === "mysql_local_infile_on") &&
      dataParityJson.red_flags.some((rf) => rf.id === "rabbitmq_guest_remote_access") &&
      dataParityJson.red_flags.some((rf) => rf.id === "clickhouse_empty_default_password"),
    "mysql.conf, rabbitmq.conf, and ClickHouse users.xml auto-route to data and flag all three rules"
  );
  const dataParityDoc = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", dataAutoParityDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    dataParityDoc.status === 0 && dataParityDoc.stdout.includes("Database/Data"),
    "doctor detects Database/Data for mysql.conf/rabbitmq.conf/ClickHouse repo"
  );

  const kafkaPropsDir = path.join(tmp, "data-kafka-props");
  fs.mkdirSync(kafkaPropsDir, { recursive: true });
  fs.writeFileSync(
    path.join(kafkaPropsDir, "server.properties"),
    "allow.everyone.if.no.acl.found=true\nlisteners=PLAINTEXT://0.0.0.0:9092\n",
    "utf8"
  );
  const kafkaPropsAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", kafkaPropsDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const kafkaPropsJson = JSON.parse(kafkaPropsAuto.stdout || "{}");
  assert(
    kafkaPropsAuto.status === 0 &&
      kafkaPropsJson.platform === "data" &&
      kafkaPropsJson.red_flags.some((rf) => rf.id === "kafka_allow_everyone_no_acl_or_plaintext_all"),
    "Kafka server.properties auto-routes to data and flags unauthenticated PLAINTEXT listener"
  );

  const dataWebDedupDir = path.join(tmp, "data-web-no-oversupersede");
  fs.mkdirSync(path.join(dataWebDedupDir, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(dataWebDedupDir, "package.json"),
    JSON.stringify({ dependencies: { express: "^5.0.0", "@prisma/client": "^6.0.0" } }),
    "utf8"
  );
  fs.writeFileSync(
    path.join(dataWebDedupDir, "src", "app.ts"),
    [
      "export async function bad(q: string, user: any) {",
      "  console.log(prisma.$queryRawUnsafe(q), user.password);",
      "  const agent = new https.Agent({ rejectUnauthorized: false }); console.log(user.password);",
      "}",
    ].join("\n") + "\n",
    "utf8"
  );
  const dataWebAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", dataWebDedupDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const dataWebJson = JSON.parse(dataWebAuto.stdout || "{}");
  assert(
    dataWebAuto.status === 0 &&
      Array.isArray(dataWebJson.platforms) &&
      dataWebJson.platforms.includes("web") &&
      dataWebJson.platforms.includes("data") &&
      dataWebJson.results.web.red_flags.some((rf) => rf.id === "prisma_raw_unsafe" && !rf.superseded_by) &&
      dataWebJson.results.web.red_flags.some((rf) => rf.id === "tls_reject_unauthorized_false" && !rf.superseded_by),
    "@prisma/client auto-routes to [web, data] and DAT-10 console_log_sensitive_field NEVER supersedes web SEC-01 or SEC-08"
  );

  const dataSarifDir = path.join(tmp, "data-sarif-scoring");
  fs.mkdirSync(dataSarifDir, { recursive: true });
  fs.writeFileSync(path.join(dataSarifDir, "rce.sql"), "COPY app.audit TO PROGRAM 'id';\n", "utf8");
  fs.writeFileSync(path.join(dataSarifDir, "app.ts"), "console.log(user.password);\n", "utf8");
  const dataSarifRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", dataSarifDir, "--platform", "data", "--format", "sarif"],
    { encoding: "utf8" }
  );
  const dataSarifJson = JSON.parse(dataSarifRes.stdout || "{}");
  const sarifRules = dataSarifJson.runs?.[0]?.tool?.driver?.rules || [];
  const dat09Rule = sarifRules.find((r) => r.id === "DAT-09/pg_copy_program_exec");
  const dat10Rule = sarifRules.find((r) => r.id === "DAT-10/console_log_sensitive_field");
  assert(
    dataSarifRes.status === 0 &&
      dat09Rule?.properties?.["security-severity"] === "8.5" &&
      dat10Rule?.properties?.precision === "medium",
    "SARIF scores DAT-09 as security-severity 8.5 and DAT-10 console_log_sensitive_field as precision medium"
  );

  const datValidateFindings = path.join(tmp, "dat-eq-root.json");
  fs.writeFileSync(
    datValidateFindings,
    JSON.stringify({
      findings: [
        {
          id: "DAT-EQ-1",
          rule: "DAT-09",
          status: "EXPLOITABLE",
          severity: "CRITICAL",
          location: "mysql.conf:2",
          code_snippet: "local_infile = 1",
          falsification_checked: true,
          exploit_trace: {
            entry_point: "MySQL server loads mysql.conf with local_infile enabled",
            data_flow: "Malicious server or SQL client triggers LOAD DATA LOCAL INFILE",
            failed_control: "mysql.conf sets local_infile = 1 instead of OFF",
            impact: "Arbitrary local file read from database client or host filesystem",
          },
        },
      ],
    }),
    "utf8"
  );
  const datEqRootRes = spawnSync(
    process.execPath,
    [
      path.join(ROOT, "skills", "sevia-data-security", "scripts", "data-guard.cjs"),
      "validate",
      datValidateFindings,
      `--root=${dataAutoParityDir}`,
      "--require-snippet",
    ],
    { encoding: "utf8" }
  );
  assert(
    datEqRootRes.status === 0 && JSON.parse(datEqRootRes.stdout || "{}").valid === true,
    "data-guard.cjs validate supports --root=<dir> equals syntax"
  );
  const datEmptyMax = spawnSync(
    process.execPath,
    [path.join(ROOT, "skills", "sevia-data-security", "scripts", "data-guard.cjs"), "inventory", dataAutoParityDir, "--max-entries", ""],
    { encoding: "utf8" }
  );
  assert(datEmptyMax.status !== 0, "data-guard.cjs rejects empty --max-entries value instead of coercing to 0");

  // Cross-skill dedup anti-over-supersession, desktop > mobile dedup, Package.swift .iOS auto-routing,
  // doctor parity, SARIF CLD-07/DAT-06/hardening/BOM parity, and strict CLI whitespace/hex rejection
  const crossPrecDir = path.join(tmp, "cross-precedence-parity");
  fs.mkdirSync(crossPrecDir, { recursive: true });
  fs.writeFileSync(
    path.join(crossPrecDir, "mix.ts"),
    [
      `const STRIPE = "${"sk_" + "live_" + "4T3rF9xQ2LkdIwHu7ixAbCdE"}"; const allow = { allowFileAccess: true };`,
      'child_process.exec(`ls ${req.query.cmd}`); server.listen(8080, "0.0.0.0");',
    ].join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(path.join(crossPrecDir, "keychain.swift"), "let q = [kSecAttrAccessible: kSecAttrAccessibleAlways]\n", "utf8");
  const crossPrecRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", crossPrecDir, "--platform", "all"],
    { encoding: "utf8" }
  );
  const crossPrecJson = JSON.parse(crossPrecRes.stdout || "{}");
  assert(
    crossPrecRes.status === 0 &&
      crossPrecJson.results.web.red_flags.some((rf) => rf.rule === "SEC-02" && !rf.superseded_by) &&
      crossPrecJson.results.web.red_flags.some((rf) => rf.rule === "SEC-01" && !rf.superseded_by) &&
      crossPrecJson.results.desktop.red_flags.some((rf) => rf.file === "keychain.swift" && !rf.superseded_by) &&
      crossPrecJson.results.mobile.red_flags.some((rf) => rf.file === "keychain.swift" && rf.superseded_by?.platform === "desktop"),
    "cross-skill dedup preserves unrelated web SEC-02/SEC-01 alerts while deduplicating shared Swift Keychain (desktop > mobile)"
  );

  const iosPkgDir = path.join(tmp, "swift-ios-pkg");
  fs.mkdirSync(iosPkgDir, { recursive: true });
  fs.writeFileSync(path.join(iosPkgDir, "Package.swift"), '// swift-tools-version: 6.0\nlet package = Package(name: "App", platforms: [.iOS(.v17)])\n', "utf8");
  const iosPkgAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", iosPkgDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  assert(
    iosPkgAuto.status === 0 && JSON.parse(iosPkgAuto.stdout || "{}").platform === "mobile",
    "Package.swift with .iOS platform auto-routes to mobile"
  );

  const doctorSyncDir = path.join(tmp, "doctor-sync-parity");
  fs.mkdirSync(doctorSyncDir, { recursive: true });
  fs.writeFileSync(path.join(doctorSyncDir, "deploy.yaml"), "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n", "utf8");
  fs.writeFileSync(path.join(doctorSyncDir, "org.example.policy"), "<policyconfig><action id='a'/></policyconfig>\n", "utf8");
  fs.writeFileSync(path.join(doctorSyncDir, "network_security_config.xml"), "<network-security-config/>\n", "utf8");
  const doctorSyncOut = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "--doctor", "--dir", doctorSyncDir],
    { encoding: "utf8", env: strictEnv }
  );
  assert(
    doctorSyncOut.status === 0 &&
      doctorSyncOut.stdout.includes("Cloud/IaC") &&
      doctorSyncOut.stdout.includes("Desktop") &&
      doctorSyncOut.stdout.includes("Mobile"),
    "doctor detects K8s YAML, Linux .policy, and Android network_security_config.xml in parity with inventory"
  );

  const sarifParityDir = path.join(tmp, "sarif-parity-bom");
  fs.mkdirSync(sarifParityDir, { recursive: true });
  const sarifTf = path.join(sarifParityDir, "kms.tf");
  fs.writeFileSync(sarifTf, 'resource "aws_kms_key" "k" { enable_key_rotation = false }\n', "utf8");
  const sarifPlain = buildSarifLog(
    {
      platform: "cloud",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_red_flags: 3,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [
        { id: "tf_kms_rotation_or_kv_purge_disabled", rule: "CLD-06", file: "kms.tf", line: 1, message: "KMS rotation disabled" },
        { id: "k8s_rbac_wildcard_rule", rule: "CLD-07", file: "kms.tf", line: 1, message: "RBAC wildcard" },
        { id: "mongo_auth_disabled", rule: "DAT-06", file: "kms.tf", line: 1, message: "Mongo auth off" },
      ],
    },
    { toolVersion: "2.3.0", targetDir: sarifParityDir }
  );
  const sarifParityRules = sarifPlain.runs[0].tool.driver.rules;
  const kmsSarifRule = sarifParityRules.find((r) => r.id === "CLD-06/tf_kms_rotation_or_kv_purge_disabled");
  assert(
    kmsSarifRule?.defaultConfiguration?.level === "note" &&
      kmsSarifRule?.properties?.["security-severity"] === "4.5" &&
      sarifParityRules.find((r) => r.id === "CLD-07/k8s_rbac_wildcard_rule")?.properties?.["security-severity"] === "8.5" &&
      sarifParityRules.find((r) => r.id === "DAT-06/mongo_auth_disabled")?.properties?.["security-severity"] === "8.5",
    "SARIF scores tf_kms_rotation_or_kv_purge_disabled as note/4.5 and CLD-07/DAT-06 as 8.5"
  );
  const plainBomHash = sarifPlain.runs[0].results.find((r) => r.ruleId === "CLD-06/tf_kms_rotation_or_kv_purge_disabled").partialFingerprints.primaryLocationLineHash;
  fs.writeFileSync(sarifTf, '\uFEFFresource "aws_kms_key" "k" { enable_key_rotation = false }\n', "utf8");
  const sarifBom = buildSarifLog(
    {
      platform: "cloud",
      total_files_walked: 1,
      total_files_scanned: 1,
      total_red_flags: 1,
      coverage: { complete: true, files_walked: 1, files_pattern_scanned: 1 },
      red_flags: [{ id: "tf_kms_rotation_or_kv_purge_disabled", rule: "CLD-06", file: "kms.tf", line: 1, message: "KMS rotation disabled" }],
    },
    { toolVersion: "2.3.0", targetDir: sarifParityDir }
  );
  assert(
    plainBomHash === sarifBom.runs[0].results[0].partialFingerprints.primaryLocationLineHash,
    "SARIF strips UTF-8 BOM on line 1 when computing primaryLocationLineHash"
  );

  const wsOutputCli = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", iosPkgDir, "--format", "sarif", "--output", "   "],
    { encoding: "utf8" }
  );
  const hexWebMax = spawnSync(
    process.execPath,
    [path.join(ROOT, "skills", "sevia-web-security", "scripts", "audit-guard.cjs"), "inventory", iosPkgDir, "--max-entries", "0x10"],
    { encoding: "utf8" }
  );
  const wsMobMax = spawnSync(
    process.execPath,
    [path.join(ROOT, "skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs"), "inventory", iosPkgDir, "--max-entries", "   "],
    { encoding: "utf8" }
  );
  assert(
    wsOutputCli.status !== 0 && hexWebMax.status !== 0 && wsMobMax.status !== 0,
    "CLI rejects whitespace-only --output and web/mobile guards reject hex or whitespace-only --max-entries"
  );

  // CLI --compact inventory (single, multi, --output, SARIF compat, >64 KiB pipe) & --platform auto test/fixture exclusion
  const compactCliDir = path.join(tmp, "compact-cli-repo");
  fs.mkdirSync(path.join(compactCliDir, "src"), { recursive: true });
  fs.mkdirSync(path.join(compactCliDir, "tests", "fixtures", "mobile", "android"), { recursive: true });
  fs.writeFileSync(path.join(compactCliDir, "package.json"), '{"name":"web-only","dependencies":{"express":"^5.0.0"}}\n');
  fs.writeFileSync(
    path.join(compactCliDir, "src", "routes.ts"),
    [
      "app.get('/a', fn);",
      "app.post('/b', fn);",
      "app.put('/c', fn);",
      "app.delete('/d', fn);",
    ].join("\n") + "\n"
  );
  fs.writeFileSync(
    path.join(compactCliDir, "tests", "fixtures", "mock.tf"),
    'resource "aws_s3_bucket_acl" "x" { acl = "public-read" }\n'
  );
  fs.writeFileSync(
    path.join(compactCliDir, "tests", "fixtures", "mobile", "android", "AndroidManifest.xml"),
    '<manifest><application android:allowBackup="true"/></manifest>\n'
  );
  const autoCleanCompact = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", compactCliDir, "--platform", "auto", "--compact"],
    { encoding: "utf8" }
  );
  const autoCleanPretty = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", compactCliDir, "--platform", "auto"],
    { encoding: "utf8" }
  );
  const autoCompactJson = JSON.parse(autoCleanCompact.stdout || "{}");
  assert(
    autoCleanCompact.status === 0 &&
      !autoCompactJson.platforms &&
      autoCompactJson.compact === true &&
      !autoCleanCompact.stdout.trim().includes("\n") &&
      autoCleanCompact.stdout.length < autoCleanPretty.stdout.length &&
      autoCompactJson.entry_points.some((ep) => ep.file === "src/routes.ts" && ep.lines.length === 4) &&
      Array.isArray(autoCompactJson.coverage?.excluded_platform_signals) &&
      autoCompactJson.coverage.excluded_platform_signals.some(
        (s) => s.platform === "cloud" && s.directories.includes("tests/fixtures")
      ) &&
      autoCompactJson.coverage.excluded_platform_signals.some(
        (s) => s.platform === "mobile" && s.directories.includes("tests/fixtures/mobile/android")
      ) &&
      autoCleanCompact.stderr.includes("Warning: --platform auto skipped platform(s) detected only under test/fixture paths"),
    "CLI --platform auto ignores test/fixture manifests for other platforms while warning on stderr and emitting coverage.excluded_platform_signals"
  );

  // Mixed-repo examples/ --fail-on-red-flags & SARIF regression suite (all 4 matrix rows + stack isolation)
  const sgOpenPort22 = [
    'resource "aws_security_group" "ssh_open" {',
    "  ingress {",
    "    from_port   = 22",
    "    to_port     = 22",
    '    protocol    = "tcp"',
    '    cidr_blocks = ["0.0.0.0/0"]',
    "  }",
    "}",
    "",
  ].join("\n");
  const mixedExampleCases = [
    { name: "mixed-examples-root", tfRel: "examples/main.tf", withWeb: true, expectCloudStacks: false },
    { name: "mixed-examples-nested", tfRel: "infra/examples/prod/main.tf", withWeb: true, expectCloudStacks: false },
    { name: "mixed-infra-control", tfRel: "infra/main.tf", withWeb: true, expectCloudStacks: true },
    { name: "examples-only-tf-module", tfRel: "examples/complete/main.tf", withWeb: false, expectCloudStacks: false },
  ];
  for (const tc of mixedExampleCases) {
    const caseDir = path.join(tmp, tc.name);
    fs.mkdirSync(path.join(caseDir, path.dirname(tc.tfRel)), { recursive: true });
    fs.writeFileSync(path.join(caseDir, tc.tfRel), sgOpenPort22, "utf8");
    if (tc.withWeb) {
      fs.mkdirSync(path.join(caseDir, "src"), { recursive: true });
      fs.writeFileSync(path.join(caseDir, "package.json"), '{"name":"x","dependencies":{"express":"5.1.0"}}\n', "utf8");
      fs.writeFileSync(path.join(caseDir, "src", "app.js"), 'const express = require("express");\nmodule.exports = express();\n', "utf8");
    }
    const jsonRes = spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "inventory", caseDir, "--platform", "auto", "--fail-on-red-flags"],
      { encoding: "utf8" }
    );
    const jsonOut = JSON.parse(jsonRes.stdout || "{}");
    const cloudObj = tc.withWeb ? jsonOut.results?.cloud : jsonOut;
    const sarifRes = spawnSync(
      process.execPath,
      [path.join(ROOT, "cli", "index.mjs"), "inventory", caseDir, "--platform", "auto", "--format", "sarif", "--fail-on-red-flags"],
      { encoding: "utf8" }
    );
    const sarifOut = JSON.parse(sarifRes.stdout || "{}");
    const sarifCloudCov = sarifOut.runs?.[0]?.invocations?.[0]?.properties?.coverage_by_platform?.cloud;
    assert(
      jsonRes.status === 2 &&
        jsonOut.total_red_flags === 1 &&
        cloudObj?.red_flags?.some((rf) => rf.file === tc.tfRel && rf.rule === "CLD-04") &&
        (tc.expectCloudStacks
          ? cloudObj.detected_stacks.includes("terraform") && cloudObj.recommended_resources.length > 0
          : cloudObj.detected_stacks.length === 0 &&
            cloudObj.recommended_resources.length === 0 &&
            cloudObj.coverage?.excluded_stack_signals?.some((s) => s.stack === "terraform")) &&
        sarifRes.status === 2 &&
        sarifOut.runs?.[0]?.results?.length === 1 &&
        (tc.expectCloudStacks ||
          (Array.isArray(sarifCloudCov?.excluded_stack_signals) &&
            sarifCloudCov.excluded_stack_signals.some((s) => s.startsWith("terraform(")))),
      `CLI --platform auto --fail-on-red-flags scans ${tc.tfRel} (withWeb=${tc.withWeb}) with exit 2 and SARIF alert while keeping examples/ out of detected_stacks & recommended_resources`
    );
  }

  // Test/fixture-only Terraform repo (no top-level manifests): falls back to cloud guard with stderr warning
  const fixturesOnlyTfDir = path.join(tmp, "fixtures-only-tf-repo");
  fs.mkdirSync(path.join(fixturesOnlyTfDir, "tests", "fixtures"), { recursive: true });
  fs.writeFileSync(
    path.join(fixturesOnlyTfDir, "tests", "fixtures", "only.tf"),
    'resource "aws_s3_bucket_acl" "demo" {\n  acl = "public-read"\n}\n',
    "utf8"
  );
  const fixturesTfAuto = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", fixturesOnlyTfDir, "--platform", "auto", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  const fixturesTfJson = JSON.parse(fixturesTfAuto.stdout || "{}");
  const fixturesTfWithTests = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", fixturesOnlyTfDir, "--platform", "auto", "--include-tests", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(
    fixturesTfAuto.status === 0 &&
      fixturesTfJson.platform === "cloud" &&
      fixturesTfJson.coverage?.auto_fallback_from_excluded_paths === true &&
      fixturesTfJson.coverage?.excluded_platform_signals?.some(
        (s) => s.platform === "cloud" && s.directories.includes("tests/fixtures")
      ) &&
      fixturesTfAuto.stderr.includes("falling back to platform(s) detected only under test/fixture paths") &&
      fixturesTfWithTests.status === 2,
    "CLI --platform auto falls back to cloud guard when Terraform signals exist only under tests/fixtures/ and flags red flags with --include-tests"
  );
  const autoWithTests = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", compactCliDir, "--platform", "auto", "--include-tests", "--compact"],
    { encoding: "utf8" }
  );
  const autoWithTestsJson = JSON.parse(autoWithTests.stdout || "{}");
  assert(
    autoWithTests.status === 0 &&
      Array.isArray(autoWithTestsJson.platforms) &&
      autoWithTestsJson.platforms.includes("cloud") &&
      autoWithTestsJson.platforms.includes("mobile") &&
      autoWithTestsJson.compact === true &&
      !autoWithTests.stdout.trim().includes("\n") &&
      autoWithTestsJson.results.web?.compact === true,
    "CLI --platform auto --include-tests detects test/fixture platform manifests and aggregates --compact multi-platform JSON"
  );
  const directMobFixture = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", path.join(compactCliDir, "tests", "fixtures", "mobile"), "--platform", "auto"],
    { encoding: "utf8" }
  );
  assert(
    directMobFixture.status === 0 && JSON.parse(directMobFixture.stdout || "{}").platform === "mobile",
    "CLI --platform auto still routes directly targeted tests/fixtures/mobile directory to mobile"
  );
  const compactOutFile = path.join(tmp, "compact-out.json");
  const compactOutRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", compactCliDir, "--compact", "--output", compactOutFile],
    { encoding: "utf8" }
  );
  const compactOutRaw = fs.existsSync(compactOutFile) ? fs.readFileSync(compactOutFile, "utf8") : "";
  assert(
    compactOutRes.status === 0 &&
      !compactOutRaw.trim().includes("\n") &&
      JSON.parse(compactOutRaw || "{}").compact === true,
    "CLI inventory --compact --output writes minified grouped JSON file"
  );
  const compactSarifRes = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", compactCliDir, "--compact", "--format", "sarif"],
    { encoding: "utf8" }
  );
  const compactSarifObj = JSON.parse(compactSarifRes.stdout || "{}");
  const compactSarifExcluded = compactSarifObj.runs?.[0]?.invocations?.[0]?.properties?.excluded_platform_signals;
  assert(
    compactSarifRes.status === 0 &&
      compactSarifObj.version === "2.1.0" &&
      Array.isArray(compactSarifExcluded) &&
      compactSarifExcluded.some((s) => s.platform === "cloud" && s.directories.includes("tests/fixtures")),
    "CLI inventory --compact --format sarif stays compatible and propagates excluded_platform_signals"
  );
  const badValidateCompact = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "validate", compactOutFile, "--compact"],
    { encoding: "utf8" }
  );
  assert(badValidateCompact.status === 1, "CLI validate rejects unknown --compact flag with exit 1");

  // Backpressured > 64 KiB piped stdout test for --compact
  const bigCompactDir = path.join(tmp, "big-compact-pipe");
  fs.mkdirSync(path.join(bigCompactDir, "src"), { recursive: true });
  fs.writeFileSync(path.join(bigCompactDir, "package.json"), '{"name":"big","dependencies":{"express":"^5.0.0"}}\n');
  for (let i = 0; i < 420; i++) {
    fs.writeFileSync(
      path.join(bigCompactDir, "src", `very_long_route_handler_module_name_for_pipe_flush_check_${String(i).padStart(4, "0")}.ts`),
      "app.get('/a', fn);\napp.post('/b', fn);\nconst r = { rejectUnauthorized: false };\n"
    );
  }
  const bigPipeHelper = [
    'const { spawn } = require("node:child_process");',
    'const child = spawn(process.execPath, [process.argv[1], "inventory", process.argv[2], "--platform", "web", "--compact", "--max-entries", "0", "--max-red-flags", "0", "--fail-on-red-flags"], { stdio: ["ignore", "pipe", "pipe"] });',
    'const chunks = [];',
    'child.stdout.on("data", (c) => { chunks.push(c); child.stdout.pause(); setTimeout(() => child.stdout.resume(), 5); });',
    'child.on("close", (code) => { const raw = Buffer.concat(chunks).toString("utf8"); const parsed = JSON.parse(raw); console.log(JSON.stringify({ code, bytes: raw.length, compact: parsed.compact, files: parsed.returned_entry_files, flags: parsed.returned_red_flags })); });',
  ].join(" ");
  const bigPipeRes = spawnSync(process.execPath, ["-e", bigPipeHelper, path.join(ROOT, "cli", "index.mjs"), bigCompactDir], {
    encoding: "utf8",
  });
  const bigPipeOut = bigPipeRes.status === 0 ? JSON.parse(bigPipeRes.stdout || "{}") : null;
  assert(
    bigPipeRes.status === 0 &&
      bigPipeOut?.code === 2 &&
      bigPipeOut?.bytes > 65536 &&
      bigPipeOut?.compact === true &&
      bigPipeOut?.files >= 420 &&
      bigPipeOut?.flags === 420,
    `CLI inventory --compact flushes >64 KiB backpressured piped stdout cleanly with exit 2 (got ${bigPipeOut?.bytes} bytes)`
  );

  console.log("PASS: Cross-OS CLI smoke tests succeeded.");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
