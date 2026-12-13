import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SKILLS, TARGETS } from "./targets.mjs";
import { createPalette } from "./theme.mjs";
import { getSymbols, renderInlineHeader, renderNoteBox, renderOutro } from "./ui.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BASELINES_PATH = path.resolve(__dirname, "..", "skills", "web-security", "baselines.json");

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
  let hasWorkspace = false;
  let hasPackage = false;
  let inActiveDeps = false;

  for (const rawLine of String(raw || "").split(/\r?\n/)) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;

    if (line.startsWith("[") && !line.startsWith("[[")) {
      const end = line.indexOf("]");
      if (end > 1) {
        const header = line.slice(1, end).trim();
        if (header === "workspace") {
          hasWorkspace = true;
          inActiveDeps = false;
          continue;
        }
        if (header === "package") {
          hasPackage = true;
          inActiveDeps = false;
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
          inActiveDeps = false;
          continue;
        }
        inActiveDeps = false;
      }
      continue;
    }

    if (inActiveDeps) {
      const keyMatch = /^([A-Za-z0-9_-]+)\s*=/.exec(line);
      if (keyMatch) {
        deps.add(keyMatch[1].toLowerCase());
        const pkgAlias = /\bpackage\s*=\s*["']([A-Za-z0-9_-]+)["']/.exec(line);
        if (pkgAlias) deps.add(pkgAlias[1].toLowerCase());
      }
    }
  }

  const hasDesktopGui = [...deps].some((d) => RUST_DESKTOP_GUI_DEPS.has(d));
  const hasWebBackend = [...deps].some((d) => RUST_WEB_BACKEND_DEPS.has(d));
  const hasMobileFfi = [...deps].some((d) => RUST_MOBILE_FFI_DEPS.has(d));
  return {
    deps,
    hasDesktopGui,
    hasWebBackend,
    hasMobileFfi,
    isVirtualWorkspace: hasWorkspace && !hasPackage,
  };
}

function detectStacks(dir) {
  const stacks = [];
  const exists = (rel) => fs.existsSync(path.join(dir, rel));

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
      const rootInfo = classifyCargoToml(fs.readFileSync(path.join(dir, "Cargo.toml"), "utf8"));
      if (rootInfo.hasDesktopGui) rustDesktopGui = true;
      if (rootInfo.hasMobileFfi) rustMobileFfi = true;
      if ((!rustDesktopGui || !rustMobileFfi) && rootInfo.isVirtualWorkspace) {
        for (const sub of ["crates", "apps", "packages"]) {
          const subDir = path.join(dir, sub);
          if (!fs.existsSync(subDir)) continue;
          for (const entry of fs.readdirSync(subDir, { withFileTypes: true })) {
            if (!entry.isDirectory()) continue;
            const memberCargo = path.join(subDir, entry.name, "Cargo.toml");
            if (fs.existsSync(memberCargo)) {
              const memberInfo = classifyCargoToml(fs.readFileSync(memberCargo, "utf8"));
              if (memberInfo.hasDesktopGui) rustDesktopGui = true;
              if (memberInfo.hasMobileFfi) rustMobileFfi = true;
              if (rustDesktopGui && rustMobileFfi) break;
            }
          }
          if (rustDesktopGui && rustMobileFfi) break;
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
      const parsed = JSON.parse(fs.readFileSync(path.join(dir, "app.json"), "utf8"));
      hasMobileAppJson = Boolean(parsed && (parsed.expo || parsed.displayName));
    } catch {
      hasMobileAppJson = false;
    }
  }
  let hasExpoAppConfig = false;
  for (const cfg of ["app.config.js", "app.config.ts", "app.config.mjs", "app.config.cjs"]) {
    if (!exists(cfg)) continue;
    try {
      const rawCfg = fs.readFileSync(path.join(dir, cfg), "utf8");
      if (/\b(?:expo|ExpoConfig|ConfigContext|react-native|eas)\b/i.test(rawCfg)) {
        hasExpoAppConfig = true;
        break;
      }
    } catch {
      // ignore unreadable app.config.*
    }
  }
  let hasRnOrExpoPkg = false;
  if (exists("package.json")) {
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      hasRnOrExpoPkg = Boolean(deps.expo || deps["react-native"]);
    } catch {
      hasRnOrExpoPkg = false;
    }
  }
  let hasRootXcodeProj = false;
  try {
    hasRootXcodeProj = fs
      .readdirSync(dir, { withFileTypes: true })
      .some((e) => e.isDirectory() && (e.name.endsWith(".xcodeproj") || e.name.endsWith(".xcworkspace")));
  } catch {
    hasRootXcodeProj = false;
  }
  if (
    hasMobileAppJson ||
    hasExpoAppConfig ||
    hasRnOrExpoPkg ||
    rustMobileFfi ||
    exists("eas.json") ||
    exists("pubspec.yaml") ||
    exists("android") ||
    exists("AndroidManifest.xml") ||
    exists("app/src/main/AndroidManifest.xml") ||
    exists("ios") ||
    exists("Info.plist") ||
    exists("PrivacyInfo.xcprivacy") ||
    exists("Podfile") ||
    exists("Package.swift") ||
    hasRootXcodeProj ||
    exists("src-tauri/gen/android") ||
    exists("src-tauri/gen/apple")
  ) {
    stacks.push("Mobile");
  }
  if (
    rustDesktopGui ||
    exists("src-tauri/tauri.conf.json") ||
    exists("electron-builder.yml") ||
    exists("electron-builder.json") ||
    exists("forge.config.js") ||
    exists("forge.config.ts") ||
    exists("forge.config.cjs") ||
    exists("forge.config.mjs")
  ) {
    stacks.push("Desktop");
  }

  return stacks;
}

function readBaselinesDate() {
  try {
    const data = JSON.parse(fs.readFileSync(BASELINES_PATH, "utf8"));
    return data.last_updated || "unknown";
  } catch {
    return "unavailable";
  }
}

export function collectDoctorInfo(dir) {
  const stacks = detectStacks(dir);
  const baselinesDate = readBaselinesDate();
  const hasLockfile = [
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
    "composer.lock",
    "Cargo.lock",
    "pubspec.lock",
    "Podfile.lock",
    "ios/Podfile.lock",
    "Package.resolved",
    "gradle.lockfile",
    "android/gradle.lockfile",
  ].some((f) => fs.existsSync(path.join(dir, f)));

  const projectInstalled = [];
  const globalInstalled = [];

  for (const [key, info] of Object.entries(TARGETS)) {
    const pFound = Object.keys(SKILLS).filter((s) =>
      fs.existsSync(path.join(dir, info.rel, s, "SKILL.md"))
    );
    if (pFound.length > 0) {
      projectInstalled.push({ key, skills: pFound, location: `${info.rel}/` });
    }
    const gDir = info.globalDir();
    const gFound = Object.keys(SKILLS).filter((s) =>
      fs.existsSync(path.join(gDir, s, "SKILL.md"))
    );
    if (gFound.length > 0) {
      globalInstalled.push({ key, skills: gFound, location: gDir });
    }
  }

  return {
    dir,
    stacks,
    hasLockfile,
    baselinesDate,
    projectInstalled,
    globalInstalled,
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
  lines.push(`${sym.ok}  Baselines       ${palette.fg(`updated ${info.baselinesDate}`)}`);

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

  return lines;
}

export function runDoctor(dir, pkg, themeMode = "dark") {
  const palette = createPalette(themeMode);
  const info = collectDoctorInfo(dir);
  renderInlineHeader(pkg.name, pkg.version, palette);
  renderNoteBox("Diagnostics", formatDoctorLines(info, palette), palette);
  const anyFound = info.projectInstalled.length > 0 || info.globalInstalled.length > 0;
  if (!anyFound) {
    renderOutro(`Run ${palette.accent(`npx ${pkg.name}`)} to install skills interactively.`, palette);
  } else {
    renderOutro(palette.muted("Read-only check completed."), palette);
  }
}
