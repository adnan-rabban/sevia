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
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "check-advisories.mjs")], {
  stdio: "inherit",
});
execFileSync(process.execPath, ["--check", path.join(ROOT, "scripts", "verify-shared-contracts.mjs")], {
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
  run(["--skill", "sevia-web-security", "--target", "agents", "--dir", workDir, "--update"]);
  assert(!fs.existsSync(staleFile), "--update removes stale files");

  const marker = JSON.parse(fs.readFileSync(path.join(workDir, ".agents", "skills", "sevia-web-security", ".sevia.json"), "utf8"));
  assert(marker.managed_by === "sevia" && marker.skill === "sevia-web-security", "install writes .sevia.json ownership marker");

  // Same-named skill from another vendor survives --update and --uninstall unless --force is passed.
  const foreignDir = path.join(workDir, ".cursor", "skills", "sevia-web-security");
  fs.mkdirSync(foreignDir, { recursive: true });
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "---\nname: sevia-web-security\n---\nforeign vendor skill\n", "utf8");
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--update"]);
  assert(fs.readFileSync(path.join(foreignDir, "SKILL.md"), "utf8").includes("foreign vendor skill"), "--update leaves foreign skill untouched without --force");
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--uninstall"]);
  assert(fs.existsSync(path.join(foreignDir, "SKILL.md")), "--uninstall leaves foreign skill untouched without --force");

  // Pre-marker sevia install is still recognized via the sevia banner in SKILL.md.
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "---\nname: sevia-web-security\n---\n> Part of **sevia** (`v1.0.0`).\n", "utf8");
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--uninstall"]);
  assert(!fs.existsSync(foreignDir), "--uninstall removes banner-only sevia install without marker");

  fs.mkdirSync(foreignDir, { recursive: true });
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "foreign vendor skill\n", "utf8");
  run(["--skill", "sevia-web-security", "--target", "cursor", "--dir", workDir, "--uninstall", "--force"]);
  assert(!fs.existsSync(foreignDir), "--uninstall --force removes foreign skill");

  // Legacy alias mapping (stderr deprecation warning) + .sevia.json-safe automatic migration & foreign legacy protection.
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
  assert(aliasInstall.status === 0, "legacy --skill alias install succeeds");
  assert(
    aliasInstall.stderr.includes('skill name "web-security" is deprecated') &&
      aliasInstall.stderr.includes('mapped to "sevia-web-security"'),
    "legacy --skill alias emits deprecation warning to stderr"
  );
  assert(fs.existsSync(path.join(migDir, ".agents", "skills", "sevia-web-security", "SKILL.md")), "alias installed sevia-web-security");
  assert(!fs.existsSync(legacySeviaWeb), "migration cleanly removed sevia-owned legacy web-security folder");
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

  // Regression (Fase 66.5): PWA app.manifest does NOT route to desktop; root macOS Xcode project routes to desktop-only;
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

  // Regression (Fase 67.0): --max-files passthrough before targetDir does not treat value as target path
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

  // Regression (v1.4.2): monorepo auto-detect runs web guard for unclassified backend package.json alongside mobile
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

  // Regression (v1.4.2): nested production paths spec/, mocks/, build/, target/ are scanned; skipped paths set complete: false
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

  // Regression (Fase 68B): Capacitor & Kotlin Multiplatform auto-detect in CLI inventory and --doctor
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

  // Regression (Fase 68B.5): monorepo with Expo mobile + manifest-less Python backend (backend/main.py)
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

  // Regression (Fase 68C): Avalonia .csproj & Qt .qml auto-detect in CLI inventory and --doctor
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

  // Regression (Fase 69): Cloud/IaC Terraform + Kubernetes auto-detect, --doctor, validate CLD-*, and --fail-on-red-flags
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

  // Regression (Fase 69.0A): standalone docker-compose DB port exposure, Azure Bicep, Serverless, and AWS CDK auto-detect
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

  // Regression (Fase 70): database/privacy configs auto-route to data guard, doctor detects Database/Data, and validate auto-routes DAT-*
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

  // Regression (Fase 2): symlink traversal rejection, non-TTY --uninstall --force --custom-dir --yes gate, and mixed-platform validate (SEC + CLD + DAT)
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

  // Regression (Fase 72): diagnostic error message strings yield 0 FP across web/data & validate enforces code_snippet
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

  // Regression (Fase 77): .env --fail-on-red-flags exits 2 (F-02), creds/ coverage honesty across all 5 platforms (F-01/F-05), UTF-8 BOM validate (F-06)
  const envOnlyDir = path.join(tmp, "envonly-fase77");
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

  const credsDir = path.join(tmp, "creds-fase77");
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

  console.log("PASS: Cross-OS CLI smoke tests succeeded.");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
