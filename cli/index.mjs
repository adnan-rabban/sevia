#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { TARGETS, resolvePointerFile, resolveSkills, resolveTargets } from "./targets.mjs";
import { createPalette, detectTheme } from "./theme.mjs";
import { getSymbols, renderError, renderInlineHeader, renderNoteBox, renderOutro } from "./ui.mjs";
import { runDoctor } from "./doctor.mjs";
import { runTui } from "./tui.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const SKILLS_ROOT = path.join(PKG_ROOT, "skills");
const AUDIT_GUARD_PATH = path.join(SKILLS_ROOT, "web-security", "scripts", "audit-guard.cjs");
const PKG = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, "package.json"), "utf8"));

const GUARD_SUBCOMMANDS = new Set(["inventory", "validate", "self-test"]);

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
      `${palette.accent("--doctor")}             Read-only stack & installed skills diagnostics`,
      `${palette.accent("--version, -v")}        Print version`,
      `${palette.accent("--help, -h")}           Show this help`,
      "",
      palette.boldFg("Audit Guard Subcommands"),
      `${palette.accent("inventory [path]")}     Map entry points & heuristic red flags (--include-tests)`,
      `${palette.accent("validate <file>")}      Validate structured findings JSON against evidence rules`,
      `${palette.accent("self-test")}            Run built-in audit-guard unit tests`,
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

function buildPointerBlock(skillKeys, relRoot = null) {
  const ordered = KNOWN_SKILL_ORDER.filter((s) => skillKeys.includes(s));
  const finalList = ordered.length > 0 ? ordered : [...new Set(skillKeys)];
  const guardCmd = relRoot
    ? `node ${relRoot.replace(/\\/g, "/")}/web-security/scripts/audit-guard.cjs inventory .`
    : "npx sevia inventory .";
  const auditGuardLine = finalList.includes("web-security")
    ? `\n2. Run \`${guardCmd}\` during read-only web audits to map entry points deterministically.`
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

function executeAction({ dir, skillKeys, target, customDir, isGlobal, update, uninstall, appendPointer, palette }) {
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
      copyDir(src, dest, existed && update);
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

async function main() {
  const rawArgs = process.argv.slice(2);

  // Direct subcommand pass-through to audit-guard.cjs
  if (rawArgs.length > 0 && GUARD_SUBCOMMANDS.has(rawArgs[0])) {
    const res = spawnSync(process.execPath, [AUDIT_GUARD_PATH, ...rawArgs], {
      stdio: "inherit",
    });
    process.exit(res.status ?? 1);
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
