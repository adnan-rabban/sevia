import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { LEGACY_SKILL_ALIASES, SKILLS, TARGETS, isSeviaOwned } from "./targets.mjs";
import { createPalette } from "./theme.mjs";
import { getSymbols, renderInlineHeader, renderNoteBox, renderOutro } from "./ui.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SKILLS_ROOT = path.resolve(__dirname, "..", "skills");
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
  if (exists("next.config.js") || exists("next.config.mjs") || exists("next.config.ts")) stacks.push("Next.js");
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
  for (const cfg of ["app.config.js", "app.config.ts", "app.config.mjs", "app.config.cjs"]) {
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
          /^drizzle\.config\.(?:ts|js|mjs|cjs)$/i.test(e.name))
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

export function collectDoctorInfo(dir) {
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
  const legacyKeys = Object.keys(LEGACY_SKILL_ALIASES);

  for (const [key, info] of Object.entries(TARGETS)) {
    const pFound = Object.keys(SKILLS).filter((s) =>
      fs.existsSync(path.join(dir, info.rel, s, "SKILL.md"))
    );
    if (pFound.length > 0) {
      projectInstalled.push({ key, skills: pFound, location: `${info.rel}/` });
    }
    const pLegacy = legacyKeys.filter((s) => {
      const legacyDir = path.join(dir, info.rel, s);
      return fs.existsSync(path.join(legacyDir, "SKILL.md")) && isSeviaOwned(legacyDir);
    });
    if (pLegacy.length > 0) {
      legacyProjectInstalled.push({ key, skills: pLegacy, location: `${info.rel}/` });
    }
    const gDir = info.globalDir();
    const gFound = Object.keys(SKILLS).filter((s) =>
      fs.existsSync(path.join(gDir, s, "SKILL.md"))
    );
    if (gFound.length > 0) {
      globalInstalled.push({ key, skills: gFound, location: gDir });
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
  };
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

  lines.push("");
  lines.push(palette.boldFg("Project skills"));
  if (info.projectInstalled.length > 0) {
    for (const item of info.projectInstalled) {
      lines.push(
        `${sym.ok}  ${item.key.padEnd(10)} ${palette.fg(item.skills.join(", "))} ${palette.muted(`(${item.location})`)}`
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
        `${sym.ok}  ${item.key.padEnd(10)} ${palette.fg(item.skills.join(", "))} ${palette.muted(`(${item.location})`)}`
      );
    }
  } else {
    lines.push(`${sym.done}  ${palette.muted("none installed globally")}`);
  }

  if (info.legacyProjectInstalled.length > 0 || info.legacyGlobalInstalled.length > 0) {
    lines.push("");
    lines.push(palette.boldFg("Legacy installs (migrate to sevia-*)"));
    for (const item of info.legacyProjectInstalled) {
      lines.push(
        `${sym.warn}  ${item.key.padEnd(10)} ${palette.amber(item.skills.join(", "))} ${palette.muted(`(${item.location})`)}`
      );
    }
    for (const item of info.legacyGlobalInstalled) {
      lines.push(
        `${sym.warn}  ${item.key.padEnd(10)} ${palette.amber(item.skills.join(", "))} ${palette.muted(`(global: ${item.location})`)}`
      );
    }
  }

  return lines;
}

export function runDoctor(dir, pkg, themeMode = "dark") {
  const palette = createPalette(themeMode);
  const info = collectDoctorInfo(dir);
  renderInlineHeader(pkg.name, pkg.version, palette);
  renderNoteBox("Diagnostics", formatDoctorLines(info, palette), palette);
  const hasLegacy = info.legacyProjectInstalled.length > 0 || info.legacyGlobalInstalled.length > 0;
  const anyFound = info.projectInstalled.length > 0 || info.globalInstalled.length > 0 || hasLegacy;
  if (hasLegacy) {
    const firstTarget = info.legacyProjectInstalled[0]?.key || info.legacyGlobalInstalled[0]?.key || "agents";
    const scopeFlag = info.legacyProjectInstalled.length === 0 ? " --global" : "";
    renderOutro(
      `Legacy sevia skills found. Run ${palette.accent(`npx ${pkg.name} --skill all --target ${firstTarget}${scopeFlag} --update`)} to migrate to sevia-*.`,
      palette
    );
  } else if (!anyFound) {
    renderOutro(`Run ${palette.accent(`npx ${pkg.name}`)} to install skills interactively.`, palette);
  } else {
    renderOutro(palette.muted("Read-only check completed."), palette);
  }
}
