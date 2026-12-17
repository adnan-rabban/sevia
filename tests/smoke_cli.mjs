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
execFileSync(process.execPath, [path.join(ROOT, "scripts", "check-advisories.mjs"), "--check-watchlist"], {
  stdio: "pipe",
});
for (const relGuard of [
  path.join("skills", "web-security", "scripts", "audit-guard.cjs"),
  path.join("skills", "mobile-security", "scripts", "mobile-guard.cjs"),
  path.join("skills", "desktop-security", "scripts", "desktop-guard.cjs"),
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
  run(["--skill", "web-security", "--target", "agents", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".agents", "skills", "web-security", "SKILL.md")), "web-security installed");
  assert(fs.existsSync(path.join(workDir, ".agents", "skills", "web-security", "baselines.json")), "baselines.json installed");
  assert(!fs.existsSync(path.join(workDir, ".agents", "skills", "mobile-security")), "unselected mobile-security absent");

  const staleFile = path.join(workDir, ".agents", "skills", "web-security", "scripts", "legacy.js");
  fs.writeFileSync(staleFile, "// stale\n", "utf8");
  run(["--skill", "web-security", "--target", "agents", "--dir", workDir, "--update"]);
  assert(!fs.existsSync(staleFile), "--update removes stale files");

  const marker = JSON.parse(fs.readFileSync(path.join(workDir, ".agents", "skills", "web-security", ".sevia.json"), "utf8"));
  assert(marker.managed_by === "sevia" && marker.skill === "web-security", "install writes .sevia.json ownership marker");

  // Same-named skill from another vendor survives --update and --uninstall unless --force is passed.
  const foreignDir = path.join(workDir, ".cursor", "skills", "web-security");
  fs.mkdirSync(foreignDir, { recursive: true });
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "---\nname: web-security\n---\nforeign vendor skill\n", "utf8");
  run(["--skill", "web-security", "--target", "cursor", "--dir", workDir, "--update"]);
  assert(fs.readFileSync(path.join(foreignDir, "SKILL.md"), "utf8").includes("foreign vendor skill"), "--update leaves foreign skill untouched without --force");
  run(["--skill", "web-security", "--target", "cursor", "--dir", workDir, "--uninstall"]);
  assert(fs.existsSync(path.join(foreignDir, "SKILL.md")), "--uninstall leaves foreign skill untouched without --force");

  // Legacy installs (no .sevia.json) are still recognized via the sevia banner in SKILL.md.
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "---\nname: web-security\n---\n> Part of **sevia** (`v1.0.0`).\n", "utf8");
  run(["--skill", "web-security", "--target", "cursor", "--dir", workDir, "--uninstall"]);
  assert(!fs.existsSync(foreignDir), "--uninstall removes legacy sevia install without marker");

  fs.mkdirSync(foreignDir, { recursive: true });
  fs.writeFileSync(path.join(foreignDir, "SKILL.md"), "foreign vendor skill\n", "utf8");
  run(["--skill", "web-security", "--target", "cursor", "--dir", workDir, "--uninstall", "--force"]);
  assert(!fs.existsSync(foreignDir), "--uninstall --force removes foreign skill");

  run(["--skill", "all", "--target", "claude", "--dir", workDir]);
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "mobile-security", "SKILL.md")), "claude mobile-security installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "mobile-security", "scripts", "mobile-guard.cjs")), "claude mobile-guard.cjs installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "desktop-security", "SKILL.md")), "claude desktop-security installed");
  assert(fs.existsSync(path.join(workDir, ".claude", "skills", "desktop-security", "scripts", "desktop-guard.cjs")), "claude desktop-guard.cjs installed");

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
  run(["inventory", workDir, "--fail-on-red-flags"]);
  run(["inventory", workDir, "--platform", "mobile", "--fail-on-red-flags"]);
  run(["inventory", workDir, "--platform", "desktop", "--fail-on-red-flags"]);
  const allClean = spawnSync(
    process.execPath,
    [path.join(ROOT, "cli", "index.mjs"), "inventory", workDir, "--platform", "all", "--fail-on-red-flags"],
    { encoding: "utf8" }
  );
  assert(allClean.status === 0, "inventory --platform all --fail-on-red-flags exits 0 when clean");
  const allCleanJson = JSON.parse(allClean.stdout);
  assert(allCleanJson.platforms.length === 3 && allCleanJson.total_red_flags === 0, "inventory --platform all aggregates all 3 guards");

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
    cappedCliJson.total_files_scanned === 2 && cappedCliJson.files_truncated === true,
    "cli inventory --max-files passes ceiling to guard and reports files_truncated=true"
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
