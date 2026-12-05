import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const SKILLS = {
  "web-security": "44-rule backend & web filter + audit-guard + baselines",
  "mobile-security": "16-rule iOS, Android, React Native, Expo & Flutter",
  "desktop-security": "16-rule Electron, Tauri & OS-level desktop hardening",
};

function getDevinGlobalDir() {
  if (process.platform === "win32" && process.env.APPDATA) {
    return path.join(process.env.APPDATA, "devin", "skills");
  }
  return path.join(os.homedir(), ".config", "devin", "skills");
}

export const TARGETS = {
  agents: {
    rel: ".agents/skills",
    globalDir: () => path.join(os.homedir(), ".agents", "skills"),
    label: "Universal (.agents/skills/)",
    hint: "Zed, Devin, Codex, OpenCode, Antigravity, Kimi, Hermes, Pi",
    pointer: "AGENTS.md",
  },
  claude: {
    rel: ".claude/skills",
    globalDir: () => path.join(os.homedir(), ".claude", "skills"),
    label: "Claude Code (.claude/skills/)",
    hint: "Claude Code CLI & IDE",
    pointer: "CLAUDE.md",
  },
  cursor: {
    rel: ".cursor/skills",
    globalDir: () => path.join(os.homedir(), ".cursor", "skills"),
    label: "Cursor (.cursor/skills/)",
    hint: "Cursor Agent",
    pointer: "AGENTS.md",
  },
  gemini: {
    rel: ".gemini/skills",
    globalDir: () => path.join(os.homedir(), ".gemini", "skills"),
    label: "Gemini CLI (.gemini/skills/)",
    hint: "Gemini CLI",
    pointer: "GEMINI.md",
  },
  devin: {
    rel: ".devin/skills",
    globalDir: getDevinGlobalDir,
    label: "Devin (.devin/skills/)",
    hint: "Devin CLI & Desktop",
    pointer: "AGENTS.md",
  },
  kiro: {
    rel: ".kiro/skills",
    globalDir: () => path.join(os.homedir(), ".kiro", "skills"),
    label: "Kiro (.kiro/skills/)",
    hint: "Kiro IDE",
    pointer: "AGENTS.md",
  },
  qoder: {
    rel: ".qoder/skills",
    globalDir: () => path.join(os.homedir(), ".qoder", "skills"),
    label: "Qoder (.qoder/skills/)",
    hint: "Qoder CLI & IDE",
    pointer: "AGENTS.md",
  },
  windsurf: {
    rel: ".windsurf/skills",
    globalDir: () => path.join(os.homedir(), ".codeium", "windsurf", "skills"),
    label: "Windsurf (.windsurf/skills/)",
    hint: "Windsurf Cascade",
    pointer: "AGENTS.md",
  },
  copilot: {
    rel: ".github/skills",
    globalDir: () => path.join(os.homedir(), ".copilot", "skills"),
    label: "GitHub Copilot (.github/skills/)",
    hint: "GitHub Copilot CLI & VS Code",
    pointer: "AGENTS.md",
  },
};

export function resolveSkills(raw) {
  if (raw === "all") return Object.keys(SKILLS);
  const items = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (items.length === 0) {
    throw new Error(`No skills specified. Allowed: ${Object.keys(SKILLS).join(", ")}, all.`);
  }
  for (const name of items) {
    if (!SKILLS[name]) {
      throw new Error(`Unknown skill "${name}". Allowed: ${Object.keys(SKILLS).join(", ")}, all.`);
    }
  }
  return [...new Set(items)];
}

export function resolveTargets(targetName) {
  if (targetName === "all") return Object.keys(TARGETS);
  if (TARGETS[targetName]) return [targetName];
  throw new Error(`Invalid --target "${targetName}". Allowed: ${Object.keys(TARGETS).join(", ")}, all.`);
}

const PROJECT_MARKERS = {
  claude: [".claude", "CLAUDE.md"],
  cursor: [".cursor", ".cursorrules"],
  gemini: [".gemini", "GEMINI.md"],
  devin: [".devin"],
  kiro: [".kiro"],
  qoder: [".qoder"],
  windsurf: [".windsurf", ".windsurfrules"],
  copilot: [".github/copilot-instructions.md", ".github/skills"],
  agents: [".agents", "AGENTS.md"],
};

export function detectTargets(dir, isGlobal = false) {
  const found = [];
  if (isGlobal) {
    for (const [key, info] of Object.entries(TARGETS)) {
      const parent = path.dirname(info.globalDir());
      if (fs.existsSync(parent)) {
        found.push(key);
      }
    }
    return found;
  }

  for (const [key, markers] of Object.entries(PROJECT_MARKERS)) {
    if (markers.some((rel) => fs.existsSync(path.join(dir, rel)))) {
      found.push(key);
    }
  }
  return found;
}

export function resolvePointerFile(dir, targetKey) {
  const info = TARGETS[targetKey];
  if (!info || !info.pointer) return null;
  if (targetKey === "agents") {
    const privateAgents = path.join(dir, ".agents", "AGENTS.md");
    if (fs.existsSync(privateAgents)) {
      return ".agents/AGENTS.md";
    }
  }
  return info.pointer;
}
