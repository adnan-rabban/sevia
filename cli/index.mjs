#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { TARGETS, resolvePointerFile, resolveSkills, resolveTargets } from "./targets.mjs";
import { createPalette, detectTheme } from "./theme.mjs";
import { getSymbols, renderError, renderInlineHeader, renderNoteBox, renderOutro } from "./ui.mjs";
import { classifyCargoToml, runDoctor } from "./doctor.mjs";
import { runTui } from "./tui.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const SKILLS_ROOT = path.join(PKG_ROOT, "skills");
const GUARD_SCRIPTS = {
  web: path.join(SKILLS_ROOT, "web-security", "scripts", "audit-guard.cjs"),
  mobile: path.join(SKILLS_ROOT, "mobile-security", "scripts", "mobile-guard.cjs"),
  desktop: path.join(SKILLS_ROOT, "desktop-security", "scripts", "desktop-guard.cjs"),
};
const GUARD_ORDER = ["web", "mobile", "desktop"];
const VALID_PLATFORMS = new Set(["auto", "web", "mobile", "desktop", "all"]);
const PKG = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, "package.json"), "utf8"));

const GUARD_SUBCOMMANDS = new Set(["inventory", "validate", "self-test"]);
const DETECT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".expo",
  ".dart_tool",
  ".gradle",
  "Pods",
  "DerivedData",
  "coverage",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
]);
const DETECT_BUILD_OUTPUT_DIRS = new Set(["dist", "build", "out", "target"]);
const DETECT_MANIFEST_NAMES = new Set([
  "package.json",
  "Cargo.toml",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "settings.gradle",
  "settings.gradle.kts",
  "pyproject.toml",
  "setup.py",
  "go.mod",
  "composer.json",
  "CMakeLists.txt",
  "Makefile",
  "pubspec.yaml",
  "tsconfig.json",
  "build.sbt",
  "wails.json",
  "tauri.conf.json",
]);
function isDetectManifestEntry(entry) {
  if (DETECT_MANIFEST_NAMES.has(entry.name)) return true;
  if (entry.isFile() && /\.(?:csproj|fsproj|vbproj|sln|wixproj)$/i.test(entry.name)) return true;
  if (entry.isDirectory() && /\.(?:xcodeproj|xcworkspace)$/i.test(entry.name)) return true;
  return false;
}
const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;
const IOS_PATH_RE = /(?:^|\/)(?:ios|src-tauri\/gen\/apple)\//i;
const MACOS_PATH_RE = /(?:^|\/)macos\//i;
const WIN_MANIFEST_CONTENT_RE = /(?:requestedExecutionLevel|schemas-microsoft-com:asm|<assembly\b)/i;
const CSPROJ_DESKTOP_RE = /<(?:UseWPF|UseWinUI|UseWindowsForms)>\s*true\s*<\/(?:UseWPF|UseWinUI|UseWindowsForms)>/i;
const IOS_PLIST_CONTENT_RE = /<key>\s*(?:LSRequiresIPhoneOS|UIRequiredDeviceCapabilities|UILaunchStoryboardName)\s*<\/key>/i;
const MACOS_PLIST_CONTENT_RE = /<key>\s*(?:LSMinimumSystemVersion|NSMainNibFile|NSPrincipalClass)\s*<\/key>/i;
const TAURI_CONF_RE = /^tauri(?:\.[a-z0-9_-]+)?\.conf\.json5?$/i;
const GUARD_MAX_BUFFER = 16 * 1024 * 1024;

function printHelp(themeMode) {
  const palette = createPalette(themeMode);
  renderInlineHeader(PKG.name, PKG.version, palette);
  renderNoteBox(
    "Usage",
    [
      `${palette.fg(`npx ${PKG.name}`)} ${palette.muted("[options | subcommand]")}`,
      "",
      palette.boldFg("Installer Options"),
      `${palette.accent("--skill <list>")}       web-security, mobile-security, desktop-security, or all`,
      `${palette.accent("--target <name>")}      agents | claude | cursor | gemini | devin |`,
      `                     kiro | qoder | windsurf | copilot | all`,
      `${palette.accent("--custom-dir <path>")}  Install into a custom skills root directory`,
      `${palette.accent("--global")}             Install into user home global skills directory`,
      `${palette.accent("--dir <path>")}         Target project directory (default: cwd)`,
      `${palette.accent("--theme <mode>")}       Color theme: auto | dark | light`,
      `${palette.accent("--update")}             Cleanly replace existing installed skill files`,
      `${palette.accent("--uninstall")}          Remove selected skill(s) from target directory`,
      `${palette.accent("--force")}              Overwrite/remove skill folders not installed by sevia`,
      `${palette.accent("--doctor")}             Read-only stack & installed skills diagnostics`,
      `${palette.accent("--version, -v")}        Print version`,
      `${palette.accent("--help, -h")}           Show this help`,
      "",
      palette.boldFg("Audit Guard Subcommands"),
      `${palette.accent("inventory [path]")}     Map entry points & red flags (--platform, --fail-on-red-flags, --include-tests)`,
      `${palette.accent("validate <file>")}      Validate structured findings JSON (--platform, --root <dir>, --require-root)`,
      `${palette.accent("self-test")}            Run built-in unit tests across web, mobile, and desktop guards`,
      `${palette.accent("--platform <mode>")}    Guard target: auto | web | mobile | desktop | all (default: auto)`,
    ],
    palette
  );
  renderOutro(
    `Examples: ${palette.muted(`npx ${PKG.name}  ·  npx ${PKG.name} inventory .  ·  npx ${PKG.name} --doctor`)}`,
    palette
  );
}

function expandHome(rawPath) {
  if (typeof rawPath !== "string") return rawPath;
  if (rawPath === "~") return os.homedir();
  if (rawPath.startsWith("~/") || rawPath.startsWith("~\\")) {
    return path.join(os.homedir(), rawPath.slice(2));
  }
  return rawPath;
}

function parseArgs(argv) {
  const opts = {
    skill: null,
    target: null,
    customDir: null,
    global: false,
    dir: process.cwd(),
    theme: "auto",
    update: false,
    uninstall: false,
    force: false,
    doctor: false,
    help: false,
    version: false,
  };
  const takeValue = (flag, idx) => {
    const val = argv[idx];
    if (val === undefined || val.startsWith("--")) {
      renderError(`Missing value for ${flag}.`);
      process.exit(1);
    }
    return val;
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") opts.help = true;
    else if (arg === "--version" || arg === "-v") opts.version = true;
    else if (arg === "--doctor") opts.doctor = true;
    else if (arg === "--global" || arg === "-g") opts.global = true;
    else if (arg === "--update") opts.update = true;
    else if (arg === "--uninstall") opts.uninstall = true;
    else if (arg === "--force") opts.force = true;
    else if (arg === "--skill" || arg === "--skills") opts.skill = takeValue(arg, ++i);
    else if (arg === "--target") opts.target = takeValue(arg, ++i);
    else if (arg === "--custom-dir") opts.customDir = takeValue(arg, ++i);
    else if (arg === "--theme") opts.theme = takeValue(arg, ++i);
    else if (arg === "--dir") opts.dir = path.resolve(expandHome(takeValue(arg, ++i)));
    else {
      renderError(`Unknown option: ${arg}`);
      process.exit(1);
    }
  }
  if (!["auto", "dark", "light"].includes(opts.theme.toLowerCase())) {
    renderError(`Invalid --theme "${opts.theme}". Allowed: auto, dark, light.`);
    process.exit(1);
  }
  return opts;
}

function copyDir(src, dest, cleanReplace = false) {
  const parent = path.dirname(dest);
  fs.mkdirSync(parent, { recursive: true });
  if (!cleanReplace || !fs.existsSync(dest)) {
    fs.cpSync(src, dest, { recursive: true, force: true });
    return;
  }
  const stamp = `${process.pid}-${Date.now()}`;
  const tmp = path.join(parent, `.${path.basename(dest)}.tmp-${stamp}`);
  const backup = path.join(parent, `.${path.basename(dest)}.bak-${stamp}`);
  let movedDestToBackup = false;
  try {
    fs.cpSync(src, tmp, { recursive: true, force: true });
    try {
      fs.renameSync(dest, backup);
      movedDestToBackup = true;
    } catch (err) {
      if (err && (err.code === "EPERM" || err.code === "EBUSY" || err.code === "EXDEV")) {
        fs.rmSync(dest, { recursive: true, force: true });
      } else {
        throw err;
      }
    }
    const restoreBackup = () => {
      if (movedDestToBackup && fs.existsSync(backup)) {
        try {
          if (fs.existsSync(dest)) fs.rmSync(dest, { recursive: true, force: true });
          fs.renameSync(backup, dest);
          movedDestToBackup = false;
        } catch {
          // Preserve backup on disk if restore fails
        }
      }
    };
    try {
      fs.renameSync(tmp, dest);
    } catch (err) {
      if (err && (err.code === "EPERM" || err.code === "EBUSY" || err.code === "EXDEV")) {
        try {
          fs.cpSync(tmp, dest, { recursive: true, force: true });
        } catch (cpErr) {
          restoreBackup();
          throw cpErr;
        }
      } else {
        restoreBackup();
        throw err;
      }
    }
    if (movedDestToBackup && fs.existsSync(backup)) {
      fs.rmSync(backup, { recursive: true, force: true });
    }
  } finally {
    if (fs.existsSync(tmp)) {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
}

const KNOWN_SKILL_ORDER = ["web-security", "mobile-security", "desktop-security"];
const POINTER_START = "<!-- sevia:start -->";
const POINTER_END = "<!-- sevia:end -->";

const SKILL_GUARD_SCRIPT = {
  "web-security": "web-security/scripts/audit-guard.cjs",
  "mobile-security": "mobile-security/scripts/mobile-guard.cjs",
  "desktop-security": "desktop-security/scripts/desktop-guard.cjs",
};

function buildPointerBlock(skillKeys, relRoot = null) {
  const ordered = KNOWN_SKILL_ORDER.filter((s) => skillKeys.includes(s));
  const finalList = ordered.length > 0 ? ordered : [...new Set(skillKeys)];
  const guardCmds = relRoot
    ? finalList
        .filter((s) => SKILL_GUARD_SCRIPT[s])
        .map((s) => `\`node ${relRoot.replace(/\\/g, "/")}/${SKILL_GUARD_SCRIPT[s]} inventory .\``)
    : ["`npx sevia inventory .`"];
  const auditGuardLine =
    guardCmds.length > 0
      ? `\n2. Run ${guardCmds.join(" / ")} during read-only audits to map entry points and heuristic red flags deterministically.`
      : "";
  return `${POINTER_START}\n## Security Skills (sevia)\n\nWhen designing, writing, editing, or auditing web, mobile, or desktop code:\n1. Apply the installed security skill(s): ${finalList.map((s) => `\`${s}\``).join(", ")}.${auditGuardLine}\n${POINTER_END}`;
}

function appendPointerIfMissing(dir, pointerFile, skillKeys, relRoot, palette) {
  const sym = getSymbols(palette);
  const fullPath = path.join(dir, pointerFile);
  if (fs.existsSync(fullPath)) {
    const existing = fs.readFileSync(fullPath, "utf8");
    const managedRe = /<!-- sevia:start -->[\s\S]*?<!-- sevia:end -->/;
    const legacyRe = /## Security Skills \(sevia\)[\s\S]*?(?=\r?\n##\s|$)/;
    const match = managedRe.exec(existing) || legacyRe.exec(existing);
    if (match) {
      const currentBlock = match[0];
      const existingSkills = KNOWN_SKILL_ORDER.filter((s) => currentBlock.includes(`\`${s}\``));
      const merged = [...new Set([...existingSkills, ...skillKeys])];
      const updatedBlock = buildPointerBlock(merged, relRoot);
      if (currentBlock === updatedBlock) {
        return `${sym.done}  ${pointerFile} ${palette.muted("already references selected sevia skills")}`;
      }
      const nextContent =
        existing.slice(0, match.index) + updatedBlock + existing.slice(match.index + currentBlock.length);
      fs.writeFileSync(fullPath, nextContent, "utf8");
      return `${sym.ok}  Updated sevia pointer in ${palette.fg(pointerFile)}`;
    }
    const sep = existing.endsWith("\n") ? "\n" : "\n\n";
    fs.appendFileSync(fullPath, `${sep}${buildPointerBlock(skillKeys, relRoot)}\n`, "utf8");
    return `${sym.ok}  Appended pointer to ${palette.fg(pointerFile)}`;
  }
  fs.writeFileSync(fullPath, `# Agent Instructions\n\n${buildPointerBlock(skillKeys, relRoot)}\n`, "utf8");
  return `${sym.ok}  Created ${palette.fg(pointerFile)} with skill pointer`;
}

function cleanupPointerOnUninstall(dir, pointerFile, removedSkillKeys, relRoot, palette) {
  const sym = getSymbols(palette);
  const fullPath = path.join(dir, pointerFile);
  if (!fs.existsSync(fullPath)) return null;
  const existing = fs.readFileSync(fullPath, "utf8");
  const managedRe = /<!-- sevia:start -->[\s\S]*?<!-- sevia:end -->/;
  const match = managedRe.exec(existing);
  if (!match) return null;

  const currentBlock = match[0];
  const existingSkills = KNOWN_SKILL_ORDER.filter((s) => currentBlock.includes(`\`${s}\``));
  const remaining = existingSkills.filter((s) => !removedSkillKeys.includes(s));
  if (remaining.length === existingSkills.length) return null;

  if (remaining.length > 0) {
    const updatedBlock = buildPointerBlock(remaining, relRoot);
    const nextContent =
      existing.slice(0, match.index) + updatedBlock + existing.slice(match.index + currentBlock.length);
    fs.writeFileSync(fullPath, nextContent, "utf8");
    return `${sym.ok}  Updated sevia pointer in ${palette.fg(pointerFile)}`;
  }

  const before = existing.slice(0, match.index).replace(/\r?\n+$/, "");
  const after = existing.slice(match.index + currentBlock.length).replace(/^\r?\n+/, "");
  const nextContent = before && after ? `${before}\n\n${after}` : before || after;
  fs.writeFileSync(fullPath, nextContent ? `${nextContent.trimEnd()}\n` : "", "utf8");
  return `${sym.warn}  Removed sevia pointer block from ${palette.fg(pointerFile)}`;
}

const OWNERSHIP_MARKER = ".sevia.json";

function isSeviaOwned(skillDir) {
  try {
    const marker = JSON.parse(fs.readFileSync(path.join(skillDir, OWNERSHIP_MARKER), "utf8"));
    if (marker && marker.managed_by === "sevia") return true;
  } catch {
    // Fall through to legacy banner check for pre-marker installs
  }
  try {
    return /Part of \*\*sevia\*\*/.test(fs.readFileSync(path.join(skillDir, "SKILL.md"), "utf8"));
  } catch {
    return false;
  }
}

function writeOwnershipMarker(skillDir, skillKey) {
  const marker = { managed_by: "sevia", skill: skillKey, version: PKG.version };
  fs.writeFileSync(path.join(skillDir, OWNERSHIP_MARKER), `${JSON.stringify(marker, null, 2)}\n`, "utf8");
}

function executeAction({ dir, skillKeys, target, customDir, isGlobal, update, uninstall, force = false, appendPointer, palette }) {
  const sym = getSymbols(palette);
  const destinations = customDir
    ? [{ label: "custom", root: path.resolve(dir, expandHome(customDir)), relRoot: null, pointer: null }]
    : resolveTargets(target).map((key) => ({
        label: key,
        root: isGlobal ? TARGETS[key].globalDir() : path.join(dir, TARGETS[key].rel),
        relRoot: isGlobal ? null : TARGETS[key].rel,
        pointer: isGlobal ? null : resolvePointerFile(dir, key),
      }));

  const summaryLines = [];
  for (const destInfo of destinations) {
    for (const skillKey of skillKeys) {
      const src = path.join(SKILLS_ROOT, skillKey);
      const dest = path.join(destInfo.root, skillKey);
      if (uninstall) {
        if (fs.existsSync(dest)) {
          if (!fs.existsSync(path.join(dest, "SKILL.md"))) {
            summaryLines.push(`${sym.warn}  Skipped ${palette.fg(skillKey)} ${palette.muted(`(no SKILL.md found in ${dest})`)}`);
          } else if (!force && !isSeviaOwned(dest)) {
            summaryLines.push(`${sym.warn}  Skipped ${palette.fg(skillKey)} ${palette.muted(`(${dest} was not installed by sevia; pass --force to remove)`)}`);
          } else {
            fs.rmSync(dest, { recursive: true, force: true });
            summaryLines.push(`${sym.warn}  Removed ${palette.fg(skillKey)} ${palette.muted(`(${dest})`)}`);
          }
        } else {
          summaryLines.push(`${sym.done}  Not found ${palette.muted(`${skillKey} (${dest})`)}`);
        }
        continue;
      }
      if (!fs.existsSync(src)) {
        throw new Error(`Skill source folder not found: ${src}`);
      }
      const existed = fs.existsSync(dest);
      if (existed && !update) {
        summaryLines.push(`${sym.done}  Exists ${palette.muted(`${skillKey} (pass --update to overwrite)`)}`);
        continue;
      }
      if (existed && update && !force && !isSeviaOwned(dest)) {
        summaryLines.push(`${sym.warn}  Skipped ${palette.fg(skillKey)} ${palette.muted(`(${dest} was not installed by sevia; pass --force to overwrite)`)}`);
        continue;
      }
      copyDir(src, dest, existed && update);
      writeOwnershipMarker(dest, skillKey);
      const verb = existed ? "Updated" : "Installed";
      summaryLines.push(`${sym.ok}  ${verb} ${palette.fg(skillKey)} ${palette.muted(`-> ${dest}`)}`);
    }
  }

  if (uninstall && !isGlobal) {
    const cleanedPointers = new Set();
    for (const destInfo of destinations) {
      if (!destInfo.pointer || cleanedPointers.has(destInfo.pointer)) continue;
      cleanedPointers.add(destInfo.pointer);
      const note = cleanupPointerOnUninstall(dir, destInfo.pointer, skillKeys, destInfo.relRoot, palette);
      if (note) summaryLines.push(note);
    }
  }

  if (appendPointer && !uninstall && !isGlobal && destinations.length === 1 && destinations[0].pointer) {
    summaryLines.push(appendPointerIfMissing(dir, destinations[0].pointer, skillKeys, destinations[0].relRoot, palette));
  }

  return summaryLines;
}

function printGuardHelp() {
  console.error(
    [
      "Usage:",
      "  npx sevia inventory [targetDir] [--platform auto|web|mobile|desktop|all] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--include-tests] [--fail-on-red-flags]",
      "  npx sevia validate <findings.json> [--platform auto|web|mobile|desktop] [--root <dir>] [--require-root]",
      "  npx sevia self-test [--platform auto|web|mobile|desktop|all]",
    ].join("\n")
  );
}

function parseGuardInvocation(rawArgs) {
  const subcommand = rawArgs[0];
  let platform = "auto";
  const rest = [];
  for (let i = 1; i < rawArgs.length; i++) {
    const arg = rawArgs[i];
    if (arg === "--platform") {
      const val = rawArgs[++i];
      if (!val || val.startsWith("-")) {
        console.error("Missing value for --platform (expected auto|web|mobile|desktop|all).");
        process.exit(1);
      }
      platform = val.toLowerCase();
    } else if (arg.startsWith("--platform=")) {
      platform = arg.slice("--platform=".length).toLowerCase();
    } else {
      rest.push(arg);
    }
  }
  if (!VALID_PLATFORMS.has(platform)) {
    console.error(`Invalid --platform "${platform}". Allowed: auto, web, mobile, desktop, all.`);
    process.exit(1);
  }
  return { subcommand, platform, rest };
}

function detectTargetPlatforms(targetDir) {
  const root = path.resolve(targetDir || ".");
  const found = { web: false, mobile: false, desktop: false };
  let hasNonMacosXcodeProj = false;
  let hasMacosPlist = false;
  let hasIosPlist = false;
  let hasRootIosLock = false;
  let hasNonIosEntitlements = false;

  function scan(dir, depth) {
    if (depth > 6) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const isProjectRoot = dir === root || entries.some((e) => isDetectManifestEntry(e));
    for (const entry of entries) {
      if (entry.isDirectory() && DETECT_IGNORE_DIRS.has(entry.name)) continue;
      if (entry.isDirectory() && isProjectRoot && DETECT_BUILD_OUTPUT_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      const inMacosDir = MACOS_PATH_RE.test(rel);
      if (entry.isDirectory()) {
        if (INSTALLED_SKILLS_DIR_RE.test(rel)) continue;
        if (entry.name === "src-tauri" || entry.name === "flatpak" || entry.name === "macos") found.desktop = true;
        if (entry.name === "supabase") found.web = true;
        if (
          entry.name === "android" ||
          entry.name === "ios" ||
          (entry.name === "apple" && /(?:^|\/)gen\/apple$/i.test(rel))
        ) {
          found.mobile = true;
        }
        if (entry.name.endsWith(".xcodeproj") && !inMacosDir) {
          hasNonMacosXcodeProj = true;
        }
        scan(full, depth + 1);
        continue;
      }
      const name = entry.name;
      const inIos = IOS_PATH_RE.test(rel);
      const inMacos = inMacosDir;
      const inTauriNonApple = /(?:^|\/)src-tauri\//i.test(rel) && !/(?:^|\/)gen\/apple\//i.test(rel);
      if (
        name === "AndroidManifest.xml" ||
        name === "network_security_config.xml" ||
        name === "pubspec.yaml" ||
        name === "eas.json"
      ) {
        found.mobile = true;
      }
      if ((name === "PrivacyInfo.xcprivacy" || name === "Podfile") && !inMacos) {
        hasRootIosLock = true;
        found.mobile = true;
      }
      if (/(?:^|-)Info\.plist$/i.test(name) && !inTauriNonApple) {
        if (inMacos) {
          hasMacosPlist = true;
          found.desktop = true;
        } else if (inIos) {
          hasIosPlist = true;
          found.mobile = true;
        } else {
          try {
            const rawPlist = fs.readFileSync(full, "utf8");
            if (MACOS_PLIST_CONTENT_RE.test(rawPlist) && !IOS_PLIST_CONTENT_RE.test(rawPlist)) {
              hasMacosPlist = true;
              found.desktop = true;
            } else {
              hasIosPlist = true;
              found.mobile = true;
            }
          } catch {
            found.mobile = true;
          }
        }
      }
      if (/^app\.config\.(?:js|ts|mjs|cjs)$/i.test(name)) {
        try {
          const rawCfg = fs.readFileSync(full, "utf8");
          if (/\b(?:expo|ExpoConfig|ConfigContext|react-native|eas)\b/i.test(rawCfg)) {
            found.mobile = true;
          }
        } catch {
          // ignore unreadable app.config.*
        }
      }
      if (name.endsWith(".entitlements") && !inIos) {
        if (inMacos) found.desktop = true;
        else hasNonIosEntitlements = true;
      }
      if (name.endsWith(".manifest")) {
        try {
          const rawManifest = fs.readFileSync(full, "utf8");
          if (WIN_MANIFEST_CONTENT_RE.test(rawManifest)) found.desktop = true;
        } catch {
          // ignore unreadable manifest
        }
      }
      if (name.endsWith(".csproj")) {
        try {
          const rawCsproj = fs.readFileSync(full, "utf8");
          if (CSPROJ_DESKTOP_RE.test(rawCsproj)) found.desktop = true;
        } catch {
          // ignore unreadable csproj
        }
      }
      if (
        TAURI_CONF_RE.test(name) ||
        name === "snapcraft.yaml" ||
        name === "wails.json" ||
        name === "neutralino.config.json" ||
        name.startsWith("forge.config.") ||
        name.startsWith("electron-builder.") ||
        name.endsWith(".policy") ||
        name.endsWith(".desktop") ||
        name.endsWith(".wixproj") ||
        name.endsWith(".nsi") ||
        /(?:^|\/)(?:windows|linux)\/CMakeLists\.txt$/i.test(rel) ||
        /(?:^|\/)flatpak\/.+\.(?:json|ya?ml)$|(?:^|\/)flatpak[^/]*\.(?:json|ya?ml)$/i.test(rel)
      ) {
        found.desktop = true;
      }
      if (
        name.startsWith("next.config.") ||
        name === "firebase.json" ||
        name === "firestore.rules" ||
        name === "pyproject.toml" ||
        /^requirements.*\.txt$/i.test(name) ||
        name === "go.mod" ||
        name === "composer.json" ||
        name === "pom.xml" ||
        name.startsWith("Dockerfile") ||
        name.endsWith(".Dockerfile") ||
        name.startsWith("docker-compose") ||
        /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel)
      ) {
        found.web = true;
      }
      if (name === "Cargo.toml" && !/(?:^|\/)src-tauri\//i.test(rel)) {
        try {
          const info = classifyCargoToml(fs.readFileSync(full, "utf8"));
          if (info.hasDesktopGui) found.desktop = true;
          if (info.hasWebBackend) found.web = true;
          if (info.hasMobileFfi) found.mobile = true;
          if (!info.hasDesktopGui && !info.hasWebBackend && !info.hasMobileFfi && !info.isVirtualWorkspace) {
            found.web = true;
          }
        } catch {
          found.web = true;
        }
      }
      if (name === "app.json") {
        try {
          const parsed = JSON.parse(fs.readFileSync(full, "utf8"));
          if (parsed && (parsed.expo || parsed.displayName)) found.mobile = true;
        } catch {
          // ignore malformed app.json
        }
      }
      if (name === "package.json") {
        try {
          const pkg = JSON.parse(fs.readFileSync(full, "utf8"));
          const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
          const depKeys = Object.keys(deps);
          const isRnOrExpo = Boolean(deps.expo || deps["react-native"]);
          const isDesktopPkg = Boolean(
            deps.electron ||
              deps["@electron/fuses"] ||
              deps["@electron-forge/cli"] ||
              deps["electron-builder"] ||
              deps["electron-updater"] ||
              depKeys.some((k) => k.startsWith("@tauri-apps/"))
          );
          if (isRnOrExpo) found.mobile = true;
          if (isDesktopPkg) found.desktop = true;
          const isExplicitWeb = Boolean(
            deps.next ||
              deps.express ||
              deps.fastify ||
              deps.hono ||
              deps.koa ||
              deps["react-dom"] ||
              (deps.react && !isRnOrExpo) ||
              deps.vue ||
              deps.svelte ||
              deps.astro ||
              deps["@angular/core"] ||
              deps["solid-js"] ||
              deps.preact ||
              deps.nuxt ||
              deps.stripe ||
              depKeys.some((k) => k.startsWith("@supabase/"))
          );
          const isWorkspaceContainer =
            Boolean(pkg.workspaces || fs.existsSync(path.join(dir, "pnpm-workspace.yaml"))) &&
            !pkg.main &&
            !pkg.exports &&
            !pkg.bin &&
            Object.keys(pkg.dependencies || {}).length === 0;
          if (isExplicitWeb || (!isRnOrExpo && !isDesktopPkg && !isWorkspaceContainer)) {
            found.web = true;
          }
        } catch {
          found.web = true;
        }
      }
    }
  }

  scan(root, 0);
  if (hasNonMacosXcodeProj && !hasMacosPlist) found.mobile = true;
  if (hasNonIosEntitlements && (hasMacosPlist || !(hasIosPlist || hasRootIosLock))) {
    found.desktop = true;
  }
  const selected = GUARD_ORDER.filter((p) => found[p]);
  return selected.length > 0 ? selected : ["web"];
}

function extractInventoryTarget(rest) {
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--max-entries" || arg === "--max-red-flags" || arg === "--max-files") {
      i++;
      continue;
    }
    if (!arg.startsWith("-")) return arg;
  }
  return ".";
}

function detectValidatePlatform(rest) {
  let findingsPath = null;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--root") {
      i++;
      continue;
    }
    if (!arg.startsWith("-")) {
      findingsPath = arg;
      break;
    }
  }
  if (!findingsPath) return "web";
  try {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(findingsPath), "utf8"));
    const items = Array.isArray(parsed?.findings) ? parsed.findings : [];
    if (items.length === 0) return "web";
    const rules = items.map((f) => String(f?.rule || ""));
    if (rules.every((r) => r.startsWith("MOB-"))) return "mobile";
    if (rules.every((r) => r.startsWith("DSK-"))) return "desktop";
  } catch {
    // Let web guard surface standard JSON error message
  }
  return "web";
}

function runGuardSubcommand(rawArgs) {
  const { subcommand, platform, rest } = parseGuardInvocation(rawArgs);
  if (rest.includes("--help") || rest.includes("-h")) {
    printGuardHelp();
    process.exit(0);
  }

  if (subcommand === "self-test") {
    if (platform !== "auto" && platform !== "all") {
      const res = spawnSync(process.execPath, [GUARD_SCRIPTS[platform], "self-test", ...rest], { stdio: "inherit" });
      process.exit(res.status ?? 1);
    }
    const platforms = {};
    let totalPassed = 0;
    for (const p of GUARD_ORDER) {
      const res = spawnSync(process.execPath, [GUARD_SCRIPTS[p], "self-test", ...rest], {
        encoding: "utf8",
        maxBuffer: GUARD_MAX_BUFFER,
      });
      if (res.error) {
        console.error(`Failed to run ${p} guard self-test: ${res.error.message}`);
        process.exit(1);
      }
      if (res.status !== 0) {
        if (res.stdout) process.stdout.write(res.stdout);
        if (res.stderr) process.stderr.write(res.stderr);
        process.exit(res.status ?? 1);
      }
      const parsed = JSON.parse(res.stdout);
      platforms[p] = parsed;
      totalPassed += Number(parsed.tests_passed || 0);
    }
    console.log(JSON.stringify({ status: "ok", platforms, total_tests_passed: totalPassed }, null, 2));
    process.exit(0);
  }

  if (subcommand === "validate") {
    if (platform === "all") {
      console.error('Invalid --platform "all" for validate. Allowed: auto, web, mobile, desktop.');
      process.exit(1);
    }
    const targetPlatform = platform === "auto" ? detectValidatePlatform(rest) : platform;
    const res = spawnSync(process.execPath, [GUARD_SCRIPTS[targetPlatform], "validate", ...rest], { stdio: "inherit" });
    process.exit(res.status ?? 1);
  }

  // inventory
  const targetDir = extractInventoryTarget(rest);
  const activePlatforms =
    platform === "all" ? GUARD_ORDER : platform === "auto" ? detectTargetPlatforms(targetDir) : [platform];

  if (activePlatforms.length === 1) {
    const res = spawnSync(process.execPath, [GUARD_SCRIPTS[activePlatforms[0]], "inventory", ...rest], {
      stdio: "inherit",
    });
    process.exit(res.status ?? 1);
  }

  const failOnRedFlags = rest.includes("--fail-on-red-flags");
  const childArgs = rest.filter((a) => a !== "--fail-on-red-flags");
  const results = {};
  const redFlagsByPlatform = {};
  let totalFiles = 0;
  let totalEntries = 0;
  let totalRedFlags = 0;

  for (const p of activePlatforms) {
    const res = spawnSync(process.execPath, [GUARD_SCRIPTS[p], "inventory", ...childArgs], {
      encoding: "utf8",
      maxBuffer: GUARD_MAX_BUFFER,
    });
    if (res.error) {
      console.error(`Failed to run ${p} guard inventory: ${res.error.message}`);
      process.exit(1);
    }
    if (res.status !== 0) {
      if (res.stderr) process.stderr.write(res.stderr);
      if (res.stdout) process.stdout.write(res.stdout);
      process.exit(res.status ?? 1);
    }
    const parsed = JSON.parse(res.stdout);
    results[p] = parsed;
    redFlagsByPlatform[p] = Number(parsed.total_red_flags || 0);
    totalFiles = Math.max(totalFiles, Number(parsed.total_files_scanned || 0));
    totalEntries += Number(parsed.total_entry_points || 0);
    totalRedFlags += Number(parsed.total_red_flags || 0);
  }

  console.log(
    JSON.stringify(
      {
        target: path.resolve(targetDir || "."),
        platforms: activePlatforms,
        total_files_scanned: totalFiles,
        total_entry_points: totalEntries,
        total_red_flags: totalRedFlags,
        red_flags_by_platform: redFlagsByPlatform,
        results,
      },
      null,
      2
    )
  );
  if (failOnRedFlags && totalRedFlags > 0) process.exit(2);
  process.exit(0);
}

async function main() {
  const rawArgs = process.argv.slice(2);

  // Direct subcommand orchestration across standalone web, mobile, and desktop guards
  if (rawArgs.length > 0 && GUARD_SUBCOMMANDS.has(rawArgs[0])) {
    runGuardSubcommand(rawArgs);
    return;
  }

  const opts = parseArgs(rawArgs);
  if (opts.version) {
    console.log(`${PKG.name} v${PKG.version}`);
    return;
  }

  const needsInteractive = !opts.help && !opts.doctor && (!opts.skill || (!opts.target && !opts.customDir));
  const themeMode = await detectTheme(opts.theme, { probeOsc11: needsInteractive });

  if (opts.help) {
    printHelp(themeMode);
    return;
  }
  if (opts.doctor) {
    runDoctor(opts.dir, PKG, themeMode);
    return;
  }

  if (needsInteractive) {
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
      renderError("Non-interactive shell detected. Pass --skill <list|all> and --target <preset|all> (or --custom-dir <path>).");
      process.exit(1);
    }
    const tuiResult = await runTui({
      pkg: PKG,
      dir: opts.dir,
      initialTheme: themeMode,
      initialGlobal: opts.global,
      onExecuteInstall: ({ skillKeys, target, customDir, isGlobal, appendPointer, palette }) =>
        executeAction({
          dir: opts.dir,
          skillKeys,
          target,
          customDir,
          isGlobal,
          update: true,
          uninstall: false,
          appendPointer,
          palette,
        }),
    });
    if (tuiResult && tuiResult.error) {
      renderError(tuiResult.error.message || String(tuiResult.error));
      process.exit(1);
    }
    return;
  }

  try {
    const palette = createPalette(themeMode);
    const skillKeys = resolveSkills(opts.skill);
    renderInlineHeader(PKG.name, PKG.version, palette);
    const summaryLines = executeAction({
      dir: opts.dir,
      skillKeys,
      target: opts.target,
      customDir: opts.customDir,
      isGlobal: opts.global,
      update: opts.update,
      uninstall: opts.uninstall,
      force: opts.force,
      appendPointer: false,
      palette,
    });
    renderNoteBox(opts.uninstall ? "Uninstall Summary" : "Install Summary", summaryLines, palette);
    renderOutro(
      opts.uninstall
        ? palette.muted("Done.")
        : `Ready. Start a new agent session or run ${palette.accent(`npx ${PKG.name} --doctor`)}.`,
      palette
    );
  } catch (err) {
    renderError(err.message || String(err));
    process.exit(1);
  }
}

main();
