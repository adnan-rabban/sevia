import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SKILLS, TARGETS } from "./targets.mjs";
import { createPalette } from "./theme.mjs";
import { getSymbols, renderInlineHeader, renderNoteBox, renderOutro } from "./ui.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BASELINES_PATH = path.resolve(__dirname, "..", "skills", "web-security", "baselines.json");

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
  if (exists("Cargo.toml")) stacks.push("Rust");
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
  if (hasMobileAppJson || exists("app.config.js") || exists("app.config.ts") || exists("pubspec.yaml")) {
    stacks.push("Mobile");
  }
  if (exists("src-tauri/tauri.conf.json") || exists("electron-builder.yml") || exists("electron-builder.json")) {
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
