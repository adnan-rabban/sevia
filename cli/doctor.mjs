import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { LEGACY_SKILL_ALIASES, SKILLS, TARGETS, isSeviaOwned } from "./targets.mjs";
import { verifyInstalledSkillIntegrity } from "./integrity.mjs";
import { createPalette } from "./theme.mjs";
import { getSymbols, renderInlineHeader, renderNoteBox, renderOutro } from "./ui.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const SKILLS_ROOT = path.join(PKG_ROOT, "skills");
const BASELINES_PATHS = {
  web: path.join(SKILLS_ROOT, "sevia-web-security", "baselines.json"),
  mobile: path.join(SKILLS_ROOT, "sevia-mobile-security", "baselines.json"),
  desktop: path.join(SKILLS_ROOT, "sevia-desktop-security", "baselines.json"),
  cloud: path.join(SKILLS_ROOT, "sevia-cloud-security", "baselines.json"),
  data: path.join(SKILLS_ROOT, "sevia-data-security", "baselines.json"),
};

const RUST_DESKTOP_GUI_DEPS = new Set([
  "iced",
  "egui",
  "eframe",
  "slint",
  "gpui",
  "gtk4",
  "libadwaita",
  "floem",
  "dioxus-desktop",
  "wry",
  "tauri",
]);

const RUST_WEB_BACKEND_DEPS = new Set([
  "axum",
  "actix-web",
  "rocket",
  "tonic",
  "warp",
  "poem",
  "salvo",
  "tower-http",
  "sqlx",
  "diesel",
  "sea-orm",
  "leptos",
  "dioxus-web",
  "dioxus-fullstack",
]);

const RUST_MOBILE_FFI_DEPS = new Set(["flutter_rust_bridge", "uniffi", "jni"]);

function stripTomlComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\" && quote === '"') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "#") return line.slice(0, i);
  }
  return line;
}

export function classifyCargoToml(raw) {
  const deps = new Set();
  const workspaceMembers = [];
  let hasWorkspace = false;
  let hasPackage = false;
  let inWorkspace = false;
  let inMembersArray = false;
  let inActiveDeps = false;
  let inSubDepTable = false;

  const extractQuoted = (segment) => {
    const re = /["']([^"']+)["']/g;
    let m;
    while ((m = re.exec(segment)) !== null) {
      workspaceMembers.push(m[1]);
    }
  };

  for (const rawLine of String(raw || "").split(/\r?\n/)) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;

    if (inMembersArray) {
      const closeIdx = line.indexOf("]");
      extractQuoted(closeIdx >= 0 ? line.slice(0, closeIdx) : line);
      if (closeIdx >= 0) inMembersArray = false;
      continue;
    }

    if (line.startsWith("[") && !line.startsWith("[[")) {
      const end = line.indexOf("]");
      if (end > 1) {
        const header = line.slice(1, end).trim();
        inWorkspace = false;
        inActiveDeps = false;
        inSubDepTable = false;
        if (header === "workspace") {
          hasWorkspace = true;
          inWorkspace = true;
          continue;
        }
        if (header === "package") {
          hasPackage = true;
          continue;
        }
        if (
          header === "dependencies" ||
          header === "workspace.dependencies" ||
          /^target\.[^[\]]+\.dependencies$/.test(header)
        ) {
          inActiveDeps = true;
          continue;
        }
        const subDep =
          /^(?:workspace\.)?dependencies\.([A-Za-z0-9_-]+)$/.exec(header) ||
          /^target\.[^[\]]+\.dependencies\.([A-Za-z0-9_-]+)$/.exec(header);
        if (subDep) {
          deps.add(subDep[1].toLowerCase());
          inSubDepTable = true;
          continue;
        }
      }
      continue;
    }

    if (inWorkspace) {
      const memMatch = /^members\s*=\s*\[(.*)$/.exec(line);
      if (memMatch) {
        const rest = memMatch[1];
        const closeIdx = rest.indexOf("]");
        extractQuoted(closeIdx >= 0 ? rest.slice(0, closeIdx) : rest);
        if (closeIdx < 0) inMembersArray = true;
      }
      continue;
    }

    if (inActiveDeps) {
      const keyMatch = /^([A-Za-z0-9_-]+)(?:\.[A-Za-z0-9_-]+)*\s*=/.exec(line);
      if (keyMatch) {
        deps.add(keyMatch[1].toLowerCase());
        const pkgAlias = /\bpackage\s*=\s*["']([A-Za-z0-9_-]+)["']/.exec(line);
        if (pkgAlias) deps.add(pkgAlias[1].toLowerCase());
      }
    } else if (inSubDepTable) {
      const pkgAlias = /^package\s*=\s*["']([A-Za-z0-9_-]+)["']/.exec(line);
      if (pkgAlias) deps.add(pkgAlias[1].toLowerCase());
    }
  }

  const hasDesktopGui = [...deps].some((d) => RUST_DESKTOP_GUI_DEPS.has(d));
  const hasWebBackend = [...deps].some((d) => RUST_WEB_BACKEND_DEPS.has(d));
  const hasMobileFfi = [...deps].some((d) => RUST_MOBILE_FFI_DEPS.has(d));
  return {
    deps,
    workspaceMembers,
    hasDesktopGui,
    hasWebBackend,
    hasMobileFfi,
    isVirtualWorkspace: hasWorkspace && !hasPackage,
  };
}

const WIN_MANIFEST_CONTENT_RE = /(?:requestedExecutionLevel|schemas-microsoft-com:asm|<assembly\b)/i;
const CSPROJ_DESKTOP_RE = /<(?:UseWPF|UseWinUI|UseWindowsForms)>\s*true\s*<\/(?:UseWPF|UseWinUI|UseWindowsForms)>|<PackageReference\b[^>]*Include\s*=\s*["']Avalonia(?:\.[^"']*)?["']/i;
const QT_CMAKE_RE = /find_package\s*\(\s*Qt[56]\b|\bQt[56]::(?:Widgets|Quick|WebEngineWidgets|Qml)\b/i;
const QT_PRO_RE = /^\s*QT\s*\+=/m;

const MAX_DOCTOR_FILE_BYTES = 2 * 1024 * 1024;

function readSmallRegularFile(filePath, maxBytes = MAX_DOCTOR_FILE_BYTES, realRoot = null) {
  try {
    const st = fs.lstatSync(filePath);
    if (!st.isFile() || st.isSymbolicLink() || st.size > maxBytes) return null;
    if (realRoot) {
      const realFile = fs.realpathSync(filePath);
      const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
      if (realFile !== realRoot && !realFile.startsWith(prefix)) return null;
    }
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function classifyInfoPlist(filePath, realRoot = null) {
  const plist = readSmallRegularFile(filePath, MAX_DOCTOR_FILE_BYTES, realRoot);
  if (!plist) return "unknown";
  const hasIos =
    plist.includes("LSRequiresIPhoneOS") ||
    plist.includes("UIRequiredDeviceCapabilities") ||
    plist.includes("UILaunchStoryboardName");
  const hasMacos =
    plist.includes("LSMinimumSystemVersion") ||
    plist.includes("NSMainNibFile") ||
    plist.includes("NSPrincipalClass");
  if (hasMacos && !hasIos) return "macos";
  if (hasIos && !hasMacos) return "ios";
  return "unknown";
}

function resolveCargoWorkspaceMembers(dir, patterns) {
  const rootAbs = path.resolve(dir);
  let realRoot = rootAbs;
  try {
    realRoot = fs.realpathSync(rootAbs);
  } catch {
    return [];
  }
  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  const cargoPaths = [];
  const seen = new Set();
  const addCargo = (candidateDir) => {
    const cargo = path.join(path.resolve(candidateDir), "Cargo.toml");
    try {
      const st = fs.lstatSync(cargo);
      if (!st.isFile() || st.isSymbolicLink() || st.size > MAX_DOCTOR_FILE_BYTES) return;
      const realCargo = fs.realpathSync(cargo);
      if (realCargo !== realRoot && !realCargo.startsWith(rootPrefix)) return;
      if (!seen.has(realCargo)) {
        seen.add(realCargo);
        cargoPaths.push(realCargo);
      }
    } catch {
      // ignore missing or unreadable Cargo.toml
    }
  };
  const effectivePatterns = patterns.length > 0 ? patterns : ["crates/*", "apps/*", "packages/*"];
  for (const rawPat of effectivePatterns) {
    const pat = rawPat.replace(/\\/g, "/").replace(/\/+$/, "");
    if (!pat || pat.startsWith("/") || pat.includes("..")) continue;
    if (pat.endsWith("/*")) {
      const parent = path.resolve(realRoot, pat.slice(0, -2));
      if ((parent === realRoot || parent.startsWith(rootPrefix)) && fs.existsSync(parent)) {
        try {
          const parentReal = fs.realpathSync(parent);
          if (parentReal !== realRoot && !parentReal.startsWith(rootPrefix)) continue;
          for (const entry of fs.readdirSync(parentReal, { withFileTypes: true })) {
            if (entry.isDirectory() && !entry.isSymbolicLink()) addCargo(path.join(parentReal, entry.name));
          }
        } catch {
          // ignore unreadable workspace dir
        }
      }
    } else if (!pat.includes("*")) {
      addCargo(path.resolve(realRoot, pat));
    }
  }
  return cargoPaths;
}

function detectStacks(dir) {
  const stacks = [];
  let realRoot = path.resolve(dir);
  try {
    realRoot = fs.realpathSync(realRoot);
  } catch {
    return stacks;
  }
  const exists = (rel) => fs.existsSync(path.join(realRoot, rel));
  const readText = (rel) => readSmallRegularFile(path.join(realRoot, rel), MAX_DOCTOR_FILE_BYTES, realRoot);

  if (exists("package.json")) stacks.push("Node.js");
  if (exists("next.config.js") || exists("next.config.mjs") || exists("next.config.ts") || exists("next.config.mts")) stacks.push("Next.js");
  if (exists("supabase")) stacks.push("Supabase");
  if (exists("firebase.json") || exists("firestore.rules")) stacks.push("Firebase");
  if (exists("pyproject.toml") || exists("requirements.txt")) stacks.push("Python");
  if (exists("go.mod")) stacks.push("Go");
  if (exists("composer.json")) stacks.push("PHP");
  let rustDesktopGui = false;
  let rustMobileFfi = false;
  if (exists("Cargo.toml")) {
    stacks.push("Rust");
    try {
      const rootCargo = readText("Cargo.toml");
      if (rootCargo) {
        const rootInfo = classifyCargoToml(rootCargo);
        if (rootInfo.hasDesktopGui) rustDesktopGui = true;
        if (rootInfo.hasMobileFfi) rustMobileFfi = true;
        if ((!rustDesktopGui || !rustMobileFfi) && rootInfo.isVirtualWorkspace) {
          for (const memberCargo of resolveCargoWorkspaceMembers(realRoot, rootInfo.workspaceMembers)) {
            const memberRaw = readSmallRegularFile(memberCargo, MAX_DOCTOR_FILE_BYTES, realRoot);
            if (!memberRaw) continue;
            const memberInfo = classifyCargoToml(memberRaw);
            if (memberInfo.hasDesktopGui) rustDesktopGui = true;
            if (memberInfo.hasMobileFfi) rustMobileFfi = true;
            if (rustDesktopGui && rustMobileFfi) break;
          }
        }
      }
    } catch {
      // ignore malformed Cargo.toml
    }
  }
  if (exists("pom.xml") || exists("build.gradle") || exists("build.gradle.kts")) stacks.push("Java");
  if (exists("Dockerfile") || exists("docker-compose.yml") || exists("compose.yml")) stacks.push("Docker");
  let hasMobileAppJson = false;
  if (exists("app.json")) {
    try {
      const rawApp = readText("app.json");
      const parsed = rawApp ? JSON.parse(rawApp) : null;
      hasMobileAppJson = Boolean(parsed && (parsed.expo || parsed.displayName));
    } catch {
      hasMobileAppJson = false;
    }
  }
  let hasExpoAppConfig = false;
  for (const cfg of ["app.config.js", "app.config.ts", "app.config.mjs", "app.config.cjs", "app.config.mts", "app.config.cts"]) {
    if (!exists(cfg)) continue;
    const rawCfg = readText(cfg);
    if (rawCfg && /\b(?:expo|ExpoConfig|ConfigContext|react-native|eas)\b/i.test(rawCfg)) {
      hasExpoAppConfig = true;
      break;
    }
  }
  let hasRnOrExpoPkg = false;
  let hasCapacitorPkg = false;
  let hasDesktopPkg = false;
  let hasCloudPkg = false;
  if (exists("package.json")) {
    try {
      const rawPkg = readText("package.json");
      const pkg = rawPkg ? JSON.parse(rawPkg) : null;
      if (pkg) {
        const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        const depKeys = Object.keys(deps);
        hasRnOrExpoPkg = Boolean(deps.expo || deps["react-native"]);
        hasCapacitorPkg = Boolean(
          deps["@capacitor/core"] || deps["@capacitor/android"] || deps["@capacitor/ios"]
        );
        hasDesktopPkg = Boolean(
          deps.electron ||
            deps["@electron/fuses"] ||
            deps["@electron-forge/cli"] ||
            deps["electron-builder"] ||
            deps["electron-updater"] ||
            depKeys.some((k) => k.startsWith("@tauri-apps/"))
        );
        hasCloudPkg = Boolean(
          deps["aws-cdk-lib"] ||
            deps.cdktf ||
            depKeys.some((k) => k.startsWith("@aws-cdk/") || k.startsWith("@pulumi/"))
        );
      }
    } catch {
      hasRnOrExpoPkg = false;
      hasCapacitorPkg = false;
      hasDesktopPkg = false;
      hasCloudPkg = false;
    }
  }
  const hasCapacitorConfig =
    exists("capacitor.config.ts") ||
    exists("capacitor.config.js") ||
    exists("capacitor.config.mjs") ||
    exists("capacitor.config.cjs") ||
    exists("capacitor.config.mts") ||
    exists("capacitor.config.cts") ||
    exists("capacitor.config.json");
  let hasKmpMobile =
    exists("shared/src/commonMain") ||
    exists("composeApp/src/commonMain") ||
    exists("src/commonMain");
  if (!hasKmpMobile) {
    for (const gf of ["build.gradle.kts", "build.gradle", "shared/build.gradle.kts", "composeApp/build.gradle.kts"]) {
      if (!exists(gf)) continue;
      const rawG = readText(gf);
      if (
        rawG &&
        /\bkotlin\s*\(\s*["']multiplatform["']\s*\)|org\.jetbrains\.kotlin\.multiplatform|kotlin\.multiplatform|com\.android\.kotlin\.multiplatform\.library/.test(
          rawG
        )
      ) {
        hasKmpMobile = true;
        break;
      }
    }
  }
  let hasRootXcodeProj = false;
  let hasRootDesktopInstaller = false;
  let hasRootEntitlements = false;
  let hasMacosInfoPlist = false;
  let hasIosInfoPlist = false;
  let hasRootCloudIac = false;
  let hasRootDataConfig = false;
  try {
    const rootEntries = fs.readdirSync(realRoot, { withFileTypes: true });
    hasRootCloudIac = rootEntries.some(
      (e) =>
        e.isFile() &&
        !e.isSymbolicLink() &&
        (e.name.endsWith(".tf") ||
          e.name.endsWith(".tfvars") ||
          e.name.endsWith(".bicep") ||
          e.name === "terragrunt.hcl" ||
          e.name === ".terraform.lock.hcl" ||
          e.name === "serverless.yml" ||
          e.name === "serverless.yaml" ||
          e.name === "samconfig.toml")
    );
    hasRootDataConfig = rootEntries.some(
      (e) =>
        e.isFile() &&
        !e.isSymbolicLink() &&
        (e.name.endsWith(".sql") ||
          e.name.endsWith(".acl") ||
          /^pg_hba[^/]*\.conf$/i.test(e.name) ||
          /^postgresql[^/]*\.conf$/i.test(e.name) ||
          /^pgbouncer[^/]*\.ini$/i.test(e.name) ||
          /^(?:my|mysql|mysqld|mariadb)[^/]*\.(?:cnf|ini)$/i.test(e.name) ||
          /^(?:redis|valkey)[^/]*\.conf$/i.test(e.name) ||
          /^mongod[^/]*\.(?:conf|ya?ml)$/i.test(e.name) ||
          /^(?:elasticsearch|opensearch)[^/]*\.ya?ml$/i.test(e.name) ||
          /^drizzle\.config\.(?:ts|js|mjs|cjs|mts|cts)$/i.test(e.name))
    );
    hasRootXcodeProj = rootEntries.some(
      (e) => e.isDirectory() && !e.isSymbolicLink() && (e.name.endsWith(".xcodeproj") || e.name.endsWith(".xcworkspace"))
    );
    hasRootEntitlements = rootEntries.some((e) => e.isFile() && !e.isSymbolicLink() && e.name.endsWith(".entitlements"));
    hasRootDesktopInstaller = rootEntries.some((e) => {
      if (!e.isFile() || e.isSymbolicLink()) return false;
      if (
        e.name.endsWith(".wixproj") ||
        e.name.endsWith(".nsi") ||
        /^electron-builder\./i.test(e.name) ||
        /^forge\.config\./i.test(e.name)
      ) {
        return true;
      }
      if (e.name.endsWith(".manifest")) {
        const raw = readText(e.name);
        return Boolean(raw && WIN_MANIFEST_CONTENT_RE.test(raw));
      }
      if (e.name.endsWith(".csproj")) {
        const raw = readText(e.name);
        return Boolean(raw && CSPROJ_DESKTOP_RE.test(raw));
      }
      if (e.name.endsWith(".qml")) return true;
      if (e.name === "CMakeLists.txt") {
        const raw = readText(e.name);
        return Boolean(raw && QT_CMAKE_RE.test(raw));
      }
      if (e.name.endsWith(".pro")) {
        const raw = readText(e.name);
        return Boolean(raw && QT_PRO_RE.test(raw));
      }
      if (/^(?:\.?mcp\.json|claude_desktop_config\.json)$/i.test(e.name)) return true;
      if (
        /^(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml$/i.test(e.name) ||
        e.name.endsWith(".sh") ||
        e.name.endsWith(".bash")
      ) {
        const raw = readText(e.name);
        return Boolean(
          raw &&
            /\b(?:OLLAMA_HOST|OLLAMA_ORIGINS)\b|(?:^|[\s'"=])(?:(?:(?:index\.|registry-1\.)?docker\.io\/)?ollama\/ollama)(?=$|[\s'":@,;}\)\]])/i.test(
              raw
            )
        );
      }
      return false;
    });
    const plistCandidates = [];
    if (exists("Info.plist")) plistCandidates.push(path.join(realRoot, "Info.plist"));
    for (const e of rootEntries) {
      if (!e.isDirectory() || e.isSymbolicLink() || e.name === "ios" || e.name === "android" || e.name === "node_modules" || e.name.startsWith(".")) {
        continue;
      }
      const nestedPlist = path.join(realRoot, e.name, "Info.plist");
      if (fs.existsSync(nestedPlist)) plistCandidates.push(nestedPlist);
    }
    for (const plistPath of plistCandidates) {
      const kind = classifyInfoPlist(plistPath, realRoot);
      if (kind === "macos") hasMacosInfoPlist = true;
      else if (kind === "ios") hasIosInfoPlist = true;
    }
  } catch {
    hasRootXcodeProj = false;
    hasRootDesktopInstaller = false;
  }
  const hasRootIosMarkers = exists("PrivacyInfo.xcprivacy") || exists("Podfile") || hasIosInfoPlist;
  const rootInfoPlistIsMacos = hasMacosInfoPlist && !hasIosInfoPlist;
  if (
    hasMobileAppJson ||
    hasExpoAppConfig ||
    hasRnOrExpoPkg ||
    hasCapacitorPkg ||
    hasCapacitorConfig ||
    hasKmpMobile ||
    rustMobileFfi ||
    exists("eas.json") ||
    exists("pubspec.yaml") ||
    exists("android") ||
    exists("AndroidManifest.xml") ||
    exists("app/src/main/AndroidManifest.xml") ||
    exists("ios") ||
    (exists("Info.plist") && !rootInfoPlistIsMacos) ||
    exists("PrivacyInfo.xcprivacy") ||
    exists("Podfile") ||
    exists("Package.swift") ||
    (hasRootXcodeProj && !rootInfoPlistIsMacos) ||
    exists("src-tauri/gen/android") ||
    exists("src-tauri/gen/apple")
  ) {
    stacks.push("Mobile");
  }
  if (
    rustDesktopGui ||
    hasDesktopPkg ||
    hasRootDesktopInstaller ||
    (hasRootEntitlements && !hasRootIosMarkers) ||
    hasMacosInfoPlist ||
    exists("src-tauri/tauri.conf.json") ||
    exists("src-tauri/Cargo.toml") ||
    exists("flatpak") ||
    exists("snapcraft.yaml") ||
    exists("snap/snapcraft.yaml") ||
    exists("macos") ||
    exists("windows/CMakeLists.txt") ||
    exists("linux/CMakeLists.txt") ||
    exists("wails.json") ||
    exists("neutralino.config.json")
  ) {
    stacks.push("Desktop");
  }

  if (
    hasRootCloudIac ||
    hasCloudPkg ||
    exists("Chart.yaml") ||
    exists("kustomization.yaml") ||
    exists("kustomization.yml") ||
    exists("helmfile.yaml") ||
    exists("Pulumi.yaml") ||
    exists("Pulumi.yml") ||
    exists("cdk.json") ||
    exists(".gitlab-ci.yml") ||
    exists(".github/workflows") ||
    exists("terraform") ||
    exists("k8s")
  ) {
    stacks.push("Cloud/IaC");
  }

  if (
    hasRootDataConfig ||
    exists("schema.prisma") ||
    exists("prisma/schema.prisma") ||
    exists("alembic.ini") ||
    exists("flyway.conf") ||
    exists("liquibase.properties") ||
    exists("dbt_project.yml") ||
    exists("dbt_project.yaml") ||
    exists("migrations")
  ) {
    stacks.push("Database/Data");
  }

  return stacks;
}

function readBaselinesDates() {
  const dates = {};
  for (const [plat, filePath] of Object.entries(BASELINES_PATHS)) {
    try {
      const data = JSON.parse(fs.readFileSync(filePath, "utf8"));
      dates[plat] = data.last_updated || "unknown";
    } catch {
      dates[plat] = "unavailable";
    }
  }
  return dates;
}

export function collectDoctorInfo(dir, { pkgVersion = null } = {}) {
  const stacks = detectStacks(dir);
  const baselinesDates = readBaselinesDates();
  const validDates = Object.values(baselinesDates).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d)).sort();
  const baselinesDate = validDates.length > 0 ? validDates[0] : "unavailable";
  const hasLockfile = [
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
    "composer.lock",
    "Cargo.lock",
    "src-tauri/Cargo.lock",
    "pubspec.lock",
    "Podfile.lock",
    "ios/Podfile.lock",
    "Package.resolved",
    "gradle.lockfile",
    "android/gradle.lockfile",
    ".terraform.lock.hcl",
  ].some((f) => fs.existsSync(path.join(dir, f)));

  const projectInstalled = [];
  const globalInstalled = [];
  const legacyProjectInstalled = [];
  const legacyGlobalInstalled = [];
  const tamperedSkills = [];
  const outdatedSkills = [];
  const versionMismatchSkills = [];
  const untrackedSkills = [];
  const foreignSkills = [];
  let verifiedCount = 0;
  const legacyKeys = Object.keys(LEGACY_SKILL_ALIASES);

  const pathExistsNoFollow = (p) => {
    try {
      fs.lstatSync(p);
      return true;
    } catch {
      return false;
    }
  };

  const hasSkillPresence = (baseDir, skillKey) => {
    const skillDir = path.join(baseDir, skillKey);
    try {
      fs.lstatSync(skillDir);
      return true;
    } catch {
      return false;
    }
  };

  const hasSymlinkParent = (boundaryRoot, targetDir) => {
    const absBound = path.resolve(boundaryRoot);
    const absTarget = path.resolve(targetDir);
    const normBound = process.platform === "win32" || process.platform === "darwin" ? absBound.toLowerCase() : absBound;
    const normTarget = process.platform === "win32" || process.platform === "darwin" ? absTarget.toLowerCase() : absTarget;
    const prefix = normBound.endsWith(path.sep) ? normBound : normBound + path.sep;
    if (normTarget !== normBound && !normTarget.startsWith(prefix)) return false;
    const rel = path.relative(absBound, absTarget);
    const segs = rel ? rel.split(path.sep).filter(Boolean) : [];
    let cur = absBound;
    for (const seg of segs) {
      cur = path.join(cur, seg);
      if (process.platform === "darwin" && /^\/(?:var|tmp|etc)$/.test(cur)) continue;
      try {
        if (fs.lstatSync(cur).isSymbolicLink()) return true;
      } catch {
        break;
      }
    }
    return false;
  };

  const inspectIntegrity = (baseDir, skillList, scope, targetKey, locationLabel, parentSymlinked = false) => {
    const integrity = {};
    for (const s of skillList) {
      if (parentSymlinked) {
        const res = {
          status: "tampered",
          installed_version: null,
          bundled_checked: false,
          reason: "symlink_parent_target_dir",
          modified: [],
          missing: [],
          unexpected: [],
          file_count: 0,
        };
        integrity[s] = res;
        tamperedSkills.push({
          scope,
          target: targetKey,
          skill: s,
          location: locationLabel,
          modified: [],
          missing: [],
          unexpected: [],
          reason: res.reason,
        });
        continue;
      }
      const skillDir = path.join(baseDir, s);
      let dirStat = null;
      try {
        dirStat = fs.lstatSync(skillDir);
      } catch {
        dirStat = null;
      }
      if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        const res = {
          status: "tampered",
          installed_version: null,
          bundled_checked: false,
          reason: "symlink_or_non_directory_skill_dir",
          modified: [],
          missing: [],
          unexpected: [],
          file_count: 0,
        };
        integrity[s] = res;
        tamperedSkills.push({
          scope,
          target: targetKey,
          skill: s,
          location: locationLabel,
          modified: [],
          missing: [],
          unexpected: [],
          reason: res.reason,
        });
        continue;
      }

      const hasMarkerPath = pathExistsNoFollow(path.join(skillDir, ".sevia.json"));
      if (!hasMarkerPath && !isSeviaOwned(skillDir)) {
        integrity[s] = { status: "foreign", reason: "missing_marker_and_ownership_banner" };
        foreignSkills.push({
          scope,
          target: targetKey,
          skill: s,
          location: locationLabel,
          reason: "missing_marker_and_ownership_banner",
        });
        continue;
      }

      const res = verifyInstalledSkillIntegrity(skillDir, s, { pkgRoot: PKG_ROOT, pkgVersion });
      integrity[s] = res;
      if (res.status === "verified") {
        verifiedCount++;
      } else if (res.status === "verified_previous_release") {
        outdatedSkills.push({
          scope,
          target: targetKey,
          skill: s,
          location: locationLabel,
          installed_version: res.installed_version,
          expected_version: res.expected_version,
          matched_release: res.matched_release,
          reason: res.reason,
        });
      } else if (res.status === "tampered") {
        tamperedSkills.push({
          scope,
          target: targetKey,
          skill: s,
          location: locationLabel,
          modified: res.modified,
          missing: res.missing,
          unexpected: res.unexpected,
          reason: res.reason,
        });
      } else if (res.status === "version_mismatch") {
        versionMismatchSkills.push({
          scope,
          target: targetKey,
          skill: s,
          location: locationLabel,
          installed_version: res.installed_version,
          expected_version: res.expected_version,
          reason: res.reason,
        });
      } else if (res.status === "untracked") {
        untrackedSkills.push({
          scope,
          target: targetKey,
          skill: s,
          location: locationLabel,
          reason: res.reason,
        });
      }
    }
    return integrity;
  };

  for (const [key, info] of Object.entries(TARGETS)) {
    const projectBase = path.join(dir, info.rel);
    const projectParentSym = hasSymlinkParent(dir, projectBase);
    const pFound = Object.keys(SKILLS).filter((s) => hasSkillPresence(projectBase, s));
    if (pFound.length > 0) {
      const integrity = inspectIntegrity(projectBase, pFound, "project", key, `${info.rel}/`, projectParentSym);
      projectInstalled.push({ key, skills: pFound, location: `${info.rel}/`, integrity });
    }
    const pLegacy = legacyKeys.filter((s) => {
      const legacyDir = path.join(projectBase, s);
      return fs.existsSync(path.join(legacyDir, "SKILL.md")) && isSeviaOwned(legacyDir);
    });
    if (pLegacy.length > 0) {
      legacyProjectInstalled.push({ key, skills: pLegacy, location: `${info.rel}/` });
    }
    const gDir = info.globalDir();
    const globalBoundary =
      process.platform === "win32" && process.env.APPDATA && path.resolve(gDir).toLowerCase().startsWith(path.resolve(process.env.APPDATA).toLowerCase())
        ? process.env.APPDATA
        : os.homedir();
    const globalParentSym = hasSymlinkParent(globalBoundary, gDir);
    const gFound = Object.keys(SKILLS).filter((s) => hasSkillPresence(gDir, s));
    if (gFound.length > 0) {
      const integrity = inspectIntegrity(gDir, gFound, "global", key, gDir, globalParentSym);
      globalInstalled.push({ key, skills: gFound, location: gDir, integrity });
    }
    const gLegacy = legacyKeys.filter((s) => {
      const legacyDir = path.join(gDir, s);
      return fs.existsSync(path.join(legacyDir, "SKILL.md")) && isSeviaOwned(legacyDir);
    });
    if (gLegacy.length > 0) {
      legacyGlobalInstalled.push({ key, skills: gLegacy, location: gDir });
    }
  }

  return {
    dir,
    stacks,
    hasLockfile,
    baselinesDate,
    baselinesDates,
    projectInstalled,
    globalInstalled,
    legacyProjectInstalled,
    legacyGlobalInstalled,
    integritySummary: {
      verified: verifiedCount,
      outdated: outdatedSkills.length,
      tampered: tamperedSkills.length,
      version_mismatch: versionMismatchSkills.length,
      untracked: untrackedSkills.length,
      foreign: foreignSkills.length,
    },
    tamperedSkills,
    outdatedSkills,
    versionMismatchSkills,
    untrackedSkills,
    foreignSkills,
  };
}

export function sanitizeDoctorText(text) {
  return String(text ?? "")
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/[\x00-\x1f\x7f-\x9f\u00ad\u2028\u2029\p{Default_Ignorable_Code_Point}]/gu, "");
}

function summarizeDrift(item) {
  const parts = [];
  if (item.modified?.length) parts.push(`modified: ${item.modified.slice(0, 3).map(sanitizeDoctorText).join(", ")}`);
  if (item.missing?.length) parts.push(`missing: ${item.missing.slice(0, 3).map(sanitizeDoctorText).join(", ")}`);
  if (item.unexpected?.length) parts.push(`unexpected: ${item.unexpected.slice(0, 3).map(sanitizeDoctorText).join(", ")}`);
  if (parts.length === 0 && item.reason) parts.push(sanitizeDoctorText(item.reason));
  return parts.join("; ") || "integrity mismatch";
}

export function formatDoctorLines(info, palette) {
  const sym = getSymbols(palette);
  const lines = [];

  lines.push(
    info.stacks.length > 0
      ? `${sym.ok}  Detected stack  ${palette.fg(info.stacks.join(", "))}`
      : `${sym.done}  Detected stack  ${palette.muted("none detected in current directory")}`
  );
  lines.push(
    info.hasLockfile
      ? `${sym.ok}  Lockfile        ${palette.green("present")}`
      : `${sym.warn}  Lockfile        ${palette.amber("not found in root")}`
  );
  const allBaselineDates = Object.entries(info.baselinesDates || {});
  const uniqueDates = [...new Set(allBaselineDates.map(([, d]) => d))];
  const baselineLabel =
    uniqueDates.length === 1
      ? `updated ${uniqueDates[0]} (5/5 platforms)`
      : allBaselineDates.map(([p, d]) => `${p}:${d}`).join(", ");
  lines.push(`${sym.ok}  Baselines       ${palette.fg(baselineLabel)}`);

  const intSum = info.integritySummary || {
    verified: 0,
    outdated: 0,
    tampered: 0,
    version_mismatch: 0,
    untracked: 0,
    foreign: 0,
  };
  const totalTracked =
    intSum.verified +
    (intSum.outdated || 0) +
    intSum.tampered +
    (intSum.version_mismatch || 0) +
    intSum.untracked +
    (intSum.foreign || 0);
  if (totalTracked > 0) {
    if (intSum.tampered > 0) {
      lines.push(
        `${sym.warn}  Integrity       ${palette.amber(`drift detected in ${intSum.tampered}/${totalTracked} installed skill(s)`)}`
      );
    } else if ((intSum.version_mismatch || 0) > 0) {
      lines.push(
        `${sym.warn}  Integrity       ${palette.amber(`${intSum.verified} verified, ${intSum.version_mismatch} version mismatch (run --update --force to re-verify against current CLI)`)}`
      );
    } else if (intSum.untracked > 0 || (intSum.foreign || 0) > 0) {
      const detailParts = [];
      if (intSum.untracked > 0) detailParts.push(`${intSum.untracked} untracked`);
      if (intSum.foreign > 0) detailParts.push(`${intSum.foreign} unowned`);
      lines.push(
        `${sym.warn}  Integrity       ${palette.amber(`${intSum.verified} verified, ${detailParts.join(", ")} (run --update --force to record SHA-256 hashes)`)}`
      );
    } else if ((intSum.outdated || 0) > 0) {
      lines.push(
        `${sym.ok}  Integrity       ${palette.amber(`${intSum.outdated}/${totalTracked} verified older release(s) (run --update to upgrade)`)}`
      );
    } else {
      lines.push(
        `${sym.ok}  Integrity       ${palette.green(`verified (${intSum.verified}/${totalTracked} installed skill(s))`)}`
      );
    }
  }

  lines.push("");
  lines.push(palette.boldFg("Project skills"));
  if (info.projectInstalled.length > 0) {
    for (const item of info.projectInstalled) {
      lines.push(
        `${sym.ok}  ${item.key.padEnd(10)} ${palette.fg(item.skills.join(", "))} ${palette.muted(`(${sanitizeDoctorText(item.location)})`)}`
      );
    }
  } else {
    lines.push(`${sym.done}  ${palette.muted("none installed in current directory")}`);
  }

  lines.push("");
  lines.push(palette.boldFg("Global skills"));
  if (info.globalInstalled.length > 0) {
    for (const item of info.globalInstalled) {
      lines.push(
        `${sym.ok}  ${item.key.padEnd(10)} ${palette.fg(item.skills.join(", "))} ${palette.muted(`(${sanitizeDoctorText(item.location)})`)}`
      );
    }
  } else {
    lines.push(`${sym.done}  ${palette.muted("none installed globally")}`);
  }

  if (Array.isArray(info.tamperedSkills) && info.tamperedSkills.length > 0) {
    lines.push("");
    lines.push(palette.boldFg("Integrity drift warnings"));
    for (const item of info.tamperedSkills) {
      const scopeTag = item.scope === "global" ? "global:" : "";
      lines.push(
        `${sym.warn}  ${palette.amber(`${scopeTag}${item.target}/${item.skill}`)} ${palette.muted(`(${summarizeDrift(item)})`)}`
      );
    }
  }

  if (Array.isArray(info.outdatedSkills) && info.outdatedSkills.length > 0) {
    lines.push("");
    lines.push(palette.boldFg("Verified older installs (upgrade available)"));
    for (const item of info.outdatedSkills) {
      const scopeTag = item.scope === "global" ? "global:" : "";
      const inst = sanitizeDoctorText(item.matched_release || item.installed_version || "unknown");
      const exp = sanitizeDoctorText(item.expected_version || "unknown");
      lines.push(
        `${sym.ok}  ${palette.amber(`${scopeTag}${item.target}/${item.skill}`)} ${palette.muted(`(verified v${inst} -> v${exp} available)`)}`
      );
    }
  }

  if (Array.isArray(info.versionMismatchSkills) && info.versionMismatchSkills.length > 0) {
    lines.push("");
    lines.push(palette.boldFg("Version mismatch warnings (unverified against current CLI)"));
    for (const item of info.versionMismatchSkills) {
      const scopeTag = item.scope === "global" ? "global:" : "";
      const inst = sanitizeDoctorText(item.installed_version || "unknown");
      const exp = sanitizeDoctorText(item.expected_version || "unknown");
      lines.push(
        `${sym.warn}  ${palette.amber(`${scopeTag}${item.target}/${item.skill}`)} ${palette.muted(`(installed v${inst} != CLI v${exp})`)}`
      );
    }
  }

  if (Array.isArray(info.untrackedSkills) && info.untrackedSkills.length > 0) {
    lines.push("");
    lines.push(palette.boldFg("Untracked installs (missing SHA-256 marker)"));
    for (const item of info.untrackedSkills) {
      const scopeTag = item.scope === "global" ? "global:" : "";
      lines.push(
        `${sym.warn}  ${palette.amber(`${scopeTag}${item.target}/${item.skill}`)} ${palette.muted(`(${sanitizeDoctorText(item.reason || "untracked")})`)}`
      );
    }
  }

  if (Array.isArray(info.foreignSkills) && info.foreignSkills.length > 0) {
    lines.push("");
    lines.push(palette.boldFg("Unowned sevia-* directories"));
    for (const item of info.foreignSkills) {
      const scopeTag = item.scope === "global" ? "global:" : "";
      lines.push(
        `${sym.warn}  ${palette.amber(`${scopeTag}${item.target}/${item.skill}`)} ${palette.muted(`(${sanitizeDoctorText(item.reason || "foreign")})`)}`
      );
    }
  }

  if (info.legacyProjectInstalled.length > 0 || info.legacyGlobalInstalled.length > 0) {
    lines.push("");
    lines.push(palette.boldFg("Legacy installs (migrate to sevia-*)"));
    for (const item of info.legacyProjectInstalled) {
      lines.push(
        `${sym.warn}  ${item.key.padEnd(10)} ${palette.amber(item.skills.join(", "))} ${palette.muted(`(${sanitizeDoctorText(item.location)})`)}`
      );
    }
    for (const item of info.legacyGlobalInstalled) {
      lines.push(
        `${sym.warn}  ${item.key.padEnd(10)} ${palette.amber(item.skills.join(", "))} ${palette.muted(`(global: ${sanitizeDoctorText(item.location)})`)}`
      );
    }
  }

  return lines;
}

export function runDoctor(dir, pkg, themeMode = "dark", { strict = false } = {}) {
  const palette = createPalette(themeMode);
  const info = collectDoctorInfo(dir, { pkgVersion: pkg?.version || null });
  renderInlineHeader(pkg.name, pkg.version, palette);
  renderNoteBox("Diagnostics", formatDoctorLines(info, palette), palette);
  const hasTampered = info.tamperedSkills.length > 0;
  const hasOutdated = (info.outdatedSkills?.length || 0) > 0;
  const hasVersionMismatch = (info.versionMismatchSkills?.length || 0) > 0;
  const hasUntracked = (info.untrackedSkills?.length || 0) > 0;
  const hasForeign = (info.foreignSkills?.length || 0) > 0;
  const hasStrictFailure = hasTampered || hasVersionMismatch || hasUntracked || hasForeign;
  const hasLegacy = info.legacyProjectInstalled.length > 0 || info.legacyGlobalInstalled.length > 0;
  const anyFound = info.projectInstalled.length > 0 || info.globalInstalled.length > 0 || hasLegacy;
  if (hasTampered) {
    const first = info.tamperedSkills[0];
    const scopeFlag = first.scope === "global" ? " --global" : "";
    renderOutro(
      `Integrity drift detected${strict ? " (--strict failing)" : ""}. Inspect modified files or run ${palette.accent(`npx ${pkg.name} --skill ${first.skill} --target ${first.target}${scopeFlag} --update --force`)} to restore.`,
      palette
    );
  } else if (strict && hasStrictFailure) {
    const first =
      info.versionMismatchSkills[0] || info.untrackedSkills[0] || info.foreignSkills[0];
    const scopeFlag = first.scope === "global" ? " --global" : "";
    renderOutro(
      `Strict integrity check failed (unverified, version-mismatched, or unowned skill). Run ${palette.accent(`npx ${pkg.name} --skill ${first.skill} --target ${first.target}${scopeFlag} --update --force`)} to verify.`,
      palette
    );
  } else if (hasVersionMismatch) {
    const first = info.versionMismatchSkills[0];
    const scopeFlag = first.scope === "global" ? " --global" : "";
    renderOutro(
      `Installed skill version differs from running CLI and does not match a published release. Run ${palette.accent(`npx ${pkg.name} --skill ${first.skill} --target ${first.target}${scopeFlag} --update --force`)} to restore (overwrites local edits).`,
      palette
    );
  } else if (hasOutdated) {
    const first = info.outdatedSkills[0];
    const scopeFlag = first.scope === "global" ? " --global" : "";
    renderOutro(
      `Verified older release installed. Run ${palette.accent(`npx ${pkg.name} --skill all --target ${first.target}${scopeFlag} --update`)} to upgrade cleanly.`,
      palette
    );
  } else if (hasLegacy) {
    const firstTarget = info.legacyProjectInstalled[0]?.key || info.legacyGlobalInstalled[0]?.key || "agents";
    const scopeFlag = info.legacyProjectInstalled.length === 0 ? " --global" : "";
    renderOutro(
      `Legacy sevia skills found. Run ${palette.accent(`npx ${pkg.name} --skill all --target ${firstTarget}${scopeFlag} --update`)} to migrate unmodified installs to sevia-*.`,
      palette
    );
  } else if (!anyFound) {
    renderOutro(`Run ${palette.accent(`npx ${pkg.name}`)} to install skills interactively.`, palette);
  } else {
    renderOutro(palette.muted("Read-only check completed."), palette);
  }
  return { hasTampered, hasStrictFailure, info };
}
