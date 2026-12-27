import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { LEGACY_NAME_FOR_SKILL, SKILLS, TARGETS, detectTargets, isSeviaOwned, resolvePointerFile } from "./targets.mjs";
import { createPalette, paintBottomAuraRow, truncateVisual, visualLength } from "./theme.mjs";
import { renderWordmark, WORDMARK_WIDTH } from "./wordmark.mjs";
import {
  formatCardBottom,
  formatCardDivider,
  formatCardLine,
  formatCardTop,
  getSymbols,
} from "./ui.mjs";
import { collectDoctorInfo, formatDoctorLines } from "./doctor.mjs";
import { DEFAULT_PKG_ROOT, verifyInstalledSkillIntegrity, verifyLegacySkillIntegrity } from "./integrity.mjs";

export function inspectTargetInstallPreview({
  roots,
  selectedSkills,
  force = false,
  pkgRoot = DEFAULT_PKG_ROOT,
  pkgVersion = null,
}) {
  const existingVerified = new Set();
  const existingProtected = new Set();
  const existingLegacyVerified = new Set();
  const existingLegacyProtected = new Set();
  for (const root of roots) {
    for (const sk of selectedSkills) {
      const skillPath = path.join(root, sk);
      if (fs.existsSync(skillPath)) {
        const check = verifyInstalledSkillIntegrity(skillPath, sk, {
          pkgRoot,
          pkgVersion,
        });
        if (force || check.status === "verified" || check.status === "verified_previous_release") {
          existingVerified.add(sk);
        } else {
          existingProtected.add(sk);
        }
      }
      const legacy = LEGACY_NAME_FOR_SKILL[sk];
      if (legacy) {
        const legacyPath = path.join(root, legacy);
        if (fs.existsSync(legacyPath)) {
          const legacyCheck = verifyLegacySkillIntegrity(legacyPath, legacy, { pkgRoot });
          if (legacyCheck.status === "verified_previous_release") {
            existingLegacyVerified.add(`${legacy} -> ${sk}`);
          } else if (isSeviaOwned(legacyPath)) {
            if (force) existingLegacyVerified.add(`${legacy} -> ${sk}`);
            else existingLegacyProtected.add(`${legacy} -> ${sk}`);
          }
        }
      }
    }
  }
  return {
    existingVerified: [...existingVerified],
    existingProtected: [...existingProtected],
    existingLegacyVerified: [...existingLegacyVerified],
    existingLegacyProtected: [...existingLegacyProtected],
  };
}

export function formatTargetInstallWarnings(preview, { force = false } = {}) {
  const warnings = [];
  if (preview.existingVerified.length > 0) {
    warnings.push(
      `Existing install (${preview.existingVerified.join(", ")}) will be cleanly replaced.`
    );
  }
  if (preview.existingProtected.length > 0) {
    warnings.push(
      `Modified/unverified folder (${preview.existingProtected.join(", ")}) will be skipped; pass --force to overwrite.`
    );
  }
  if (preview.existingLegacyVerified.length > 0) {
    warnings.push(
      `Legacy folder (${preview.existingLegacyVerified.join(", ")}) will be removed during migration.`
    );
  }
  if (preview.existingLegacyProtected.length > 0) {
    warnings.push(
      force
        ? `Legacy folder (${preview.existingLegacyProtected.join(", ")}) will be removed during migration.`
        : `Modified/unverified legacy folder (${preview.existingLegacyProtected.join(", ")}) will be left intact; pass --force to remove.`
    );
  }
  return warnings;
}

function centerBlock(text, cols) {
  const pad = Math.max(0, Math.floor((cols - visualLength(text)) / 2));
  return " ".repeat(pad) + text;
}

export function runTui({ pkg, dir, initialTheme = "dark", initialGlobal = false, initialForce = false, onExecuteInstall }) {
  return new Promise((resolve) => {
    const skillKeysAll = Object.keys(SKILLS);
    const targetOptions = [
      ...Object.entries(TARGETS).map(([key, info]) => ({
        key,
        label: info.label,
        hint: info.hint,
      })),
      { key: "all", label: "All preset IDEs", hint: "install to all 9 preset locations" },
      { key: "__custom__", label: "Custom directory…", hint: "enter any agent skills path" },
    ];

    const state = {
      screen: "skills", // skills | target | custom | pointer | done | doctor
      prevScreen: "skills",
      themeMode: initialTheme,
      isGlobal: Boolean(initialGlobal),
      selectedSkills: new Set(["sevia-web-security"]),
      skillCursor: 0,
      targetCursor: 0,
      detectedTargets: new Set(),
      customInput: "",
      pointerCursor: 1,
      chosenTarget: null,
      chosenCustomDir: null,
      pointerFile: null,
      summaryLines: [],
      warnMsg: "",
      auraPhase: 0,
      lastScreenLines: [],
      lastCardBottomIdx: 0,
      lastAuraHeight: 0,
      lastCols: 80,
    };

    function refreshDetectedTargets(moveCursor = true) {
      const detected = detectTargets(dir, state.isGlobal);
      state.detectedTargets = new Set(detected);
      if (moveCursor) {
        if (detected.length > 0) {
          const idx = targetOptions.findIndex((o) => o.key === detected[0]);
          state.targetCursor = idx >= 0 ? idx : 0;
        } else {
          state.targetCursor = 0;
        }
      }
    }
    refreshDetectedTargets(true);

    const wasRaw = process.stdin.isRaw;
    readline.emitKeypressEvents(process.stdin);
    if (process.stdin.isTTY) process.stdin.setRawMode(true);
    process.stdin.resume();

    process.stdout.write("\x1b[?1049h\x1b[?25l");

    function buildStepper(palette) {
      const sym = getSymbols(palette);
      if (state.screen === "doctor") {
        return `${sym.active} ${palette.boldFg("Doctor")} ${palette.dim("· read-only diagnostics")}`;
      }
      const stepIdx =
        state.screen === "skills"
          ? 0
          : state.screen === "target" || state.screen === "custom" || state.screen === "pointer"
          ? 1
          : 2;

      const steps = ["1. Skills", "2. Target", "3. Done"];
      const rendered = steps.map((label, idx) => {
        if (idx < stepIdx) return `${sym.ok} ${palette.muted(label)}`;
        if (idx === stepIdx) return `${sym.active} ${palette.boldFg(label)}`;
        return `${sym.done} ${palette.dim(label)}`;
      });
      const connector = ` ${palette.border("───")} `;
      return rendered.join(connector);
    }

    function buildShortcuts(palette, compact) {
      const k = (key, label) => `${palette.boldFg(key)} ${palette.muted(label)}`;
      if (state.screen === "skills") {
        return compact
          ? [k("space", "toggle"), k("tab", "scope"), k("enter", "next"), k("q", "quit")].join("  ")
          : [k("↑/↓", "move"), k("space", "toggle"), k("a", "all"), k("tab", "scope"), k("d", "doctor"), k("enter", "next")].join("  ");
      }
      if (state.screen === "target") {
        return compact
          ? [k("↑/↓", "move"), k("enter", "install"), k("bksp", "back"), k("q", "quit")].join("  ")
          : [k("↑/↓", "move"), k("tab", "scope"), k("d", "doctor"), k("bksp", "back"), k("enter", "install")].join("  ");
      }
      if (state.screen === "custom") {
        return [k("enter", "install"), k("esc", "back")].join("  ");
      }
      if (state.screen === "pointer") {
        return [k("↑/↓", "choose"), k("enter", "confirm"), k("esc", "skip")].join("  ");
      }
      if (state.screen === "doctor") {
        return [k("esc", "back")].join("  ");
      }
      return [k("d", "doctor"), k("enter", "exit")].join("  ");
    }

    function buildCardBody(palette, rows, isMinimal) {
      const sym = getSymbols(palette);
      const scopeBadge = state.isGlobal ? palette.boldAccent("Global") : palette.boldAccent("Project");
      const metaLine = `${palette.muted("Scope:")} ${scopeBadge}  ${palette.border("·")}  ${palette.muted("Selected:")} ${palette.fg(`${state.selectedSkills.size}/${skillKeysAll.length}`)}`;

      const body = [];

      if (state.screen === "skills") {
        body.push({ text: palette.boldFg("Select security skills to install"), active: false });
        body.push({ text: "", active: false });
        skillKeysAll.forEach((key, idx) => {
          const isCur = idx === state.skillCursor;
          const checked = state.selectedSkills.has(key);
          const mark = isCur ? sym.pointer : " ";
          const box = checked ? sym.checked : sym.unchecked;
          const name = isCur ? palette.boldFg(key) : checked ? palette.fg(key) : palette.muted(key);
          const desc = isMinimal ? "" : `  ${palette.dim(SKILLS[key])}`;
          body.push({ text: `${mark} ${box} ${name}${desc}`, active: isCur });
        });
        if (state.warnMsg) {
          body.push({ text: "", active: false });
          body.push({ text: `${sym.warn} ${palette.amber(state.warnMsg)}`, active: false });
        }
        body.push({ text: "", active: false });
        body.push({ text: metaLine, active: false });
      } else if (state.screen === "target") {
        body.push({ text: palette.boldFg("Choose target agent / IDE"), active: false });
        body.push({ text: "", active: false });

        const pickedOpt = targetOptions[state.targetCursor];
        const checkRoots = [];
        if (pickedOpt && pickedOpt.key !== "__custom__") {
          const checkKeys = pickedOpt.key === "all" ? Object.keys(TARGETS) : [pickedOpt.key];
          for (const tk of checkKeys) {
            if (!TARGETS[tk]) continue;
            checkRoots.push(state.isGlobal ? TARGETS[tk].globalDir() : path.join(dir, TARGETS[tk].rel));
          }
        }
        const preview = inspectTargetInstallPreview({
          roots: checkRoots,
          selectedSkills: state.selectedSkills,
          force: initialForce,
          pkgRoot: DEFAULT_PKG_ROOT,
          pkgVersion: pkg?.version || null,
        });
        const previewWarnings = formatTargetInstallWarnings(preview, { force: initialForce });
        const warnExtra = previewWarnings.length * 2;
        const maxVisible = Math.max(3, Math.min(targetOptions.length, rows - (isMinimal ? 11 : 18) - warnExtra));
        let start = Math.max(0, state.targetCursor - Math.floor(maxVisible / 2));
        if (start + maxVisible > targetOptions.length) {
          start = Math.max(0, targetOptions.length - maxVisible);
        }
        const end = Math.min(targetOptions.length, start + maxVisible);

        if (start > 0) {
          body.push({ text: `  ${palette.dim(`↑ ${start} more`)}`, active: false });
        }
        for (let i = start; i < end; i++) {
          const opt = targetOptions[i];
          const isCur = i === state.targetCursor;
          const mark = isCur ? sym.pointer : " ";
          const radio = isCur ? sym.radioOn : sym.radioOff;
          const label = isCur ? palette.boldFg(opt.label) : palette.muted(opt.label);
          const badge = state.detectedTargets.has(opt.key) ? ` ${palette.green("detected")}` : "";
          const hint = isMinimal ? "" : `  ${palette.dim(opt.hint)}`;
          body.push({ text: `${mark} ${radio} ${label}${badge}${hint}`, active: isCur });
        }
        if (end < targetOptions.length) {
          body.push({ text: `  ${palette.dim(`↓ ${targetOptions.length - end} more`)}`, active: false });
        }
        for (const msg of previewWarnings) {
          body.push({ text: "", active: false });
          body.push({
            text: `${sym.warn} ${palette.amber(msg)}`,
            active: false,
          });
        }

        body.push({ text: "", active: false });
        body.push({ text: metaLine, active: false });
      } else if (state.screen === "custom") {
        body.push({ text: palette.boldFg("Custom skills root directory"), active: false });
        body.push({ text: palette.muted("Example: ./.hermes/skills or ~/.my-agent/skills"), active: false });
        body.push({ text: "", active: false });
        const cursorBlock = palette.enabled ? "\x1b[7m \x1b[0m" : "_";
        const typed = state.customInput
          ? `${palette.fg(state.customInput)}${cursorBlock}`
          : `${cursorBlock}${palette.dim("./.hermes/skills")}`;
        body.push({ text: `${sym.pointer} ${typed}`, active: true });
        if (state.warnMsg) {
          body.push({ text: "", active: false });
          body.push({ text: `${sym.warn} ${palette.amber(state.warnMsg)}`, active: false });
        }
        body.push({ text: "", active: false });
        body.push({ text: metaLine, active: false });
      } else if (state.screen === "pointer") {
        body.push({ text: palette.boldFg(`Add short skill pointer to ${state.pointerFile}?`), active: false });
        body.push({ text: palette.muted("Helps your agent auto-load installed security skills."), active: false });
        body.push({ text: "", active: false });
        ["Yes, add pointer", "No, skip"].forEach((label, idx) => {
          const isCur = idx === state.pointerCursor;
          const mark = isCur ? sym.pointer : " ";
          const radio = isCur ? sym.radioOn : sym.radioOff;
          const txt = isCur ? palette.boldFg(label) : palette.muted(label);
          body.push({ text: `${mark} ${radio} ${txt}`, active: isCur });
        });
        body.push({ text: "", active: false });
        body.push({ text: metaLine, active: false });
      } else if (state.screen === "doctor") {
        const docLines = formatDoctorLines(collectDoctorInfo(dir, { pkgVersion: pkg?.version || null }), palette);
        const cap = Math.max(5, rows - 13);
        for (const l of docLines.slice(0, cap)) {
          body.push({ text: l, active: false });
        }
      } else if (state.screen === "done") {
        body.push({ text: `${sym.ok} ${palette.boldFg("Installation complete")}`, active: false });
        body.push({ text: "", active: false });
        for (const l of state.summaryLines) {
          body.push({ text: l, active: false });
        }
        body.push({ text: "", active: false });
        body.push({ text: palette.muted("Start a new agent session or run: npx sevia inventory"), active: false });
      }

      return body;
    }

    function render() {
      const cols = Math.max(30, process.stdout.columns || 80);
      const rows = Math.max(12, process.stdout.rows || 24);
      const palette = createPalette(state.themeMode);

      const isMinimal = cols < 44 || rows < 16;
      const isCompact = !isMinimal && (cols < 62 || rows < 24);
      const showBigLogo = !isMinimal && !isCompact && cols >= WORDMARK_WIDTH + 6;

      const cardWidth = isMinimal
        ? Math.max(28, cols - 2)
        : Math.min(76, Math.max(42, cols - 6));
      const leftPad = isMinimal ? 1 : Math.max(0, Math.floor((cols - cardWidth) / 2));
      const padStr = " ".repeat(leftPad);

      const logoLines = showBigLogo
        ? renderWordmark(palette, false)
        : renderWordmark(palette, true);

      const stepperLine = buildStepper(palette);
      const bodyRows = buildCardBody(palette, rows, isMinimal);

      const cardRendered = [
        padStr + formatCardTop(palette, cardWidth),
        padStr + formatCardLine(palette, stepperLine, cardWidth),
        padStr + formatCardDivider(palette, cardWidth),
        padStr + formatCardLine(palette, "", cardWidth),
        ...bodyRows.map((row) => padStr + formatCardLine(palette, row.text, cardWidth, { active: row.active })),
        padStr + formatCardLine(palette, "", cardWidth),
        padStr + formatCardBottom(palette, cardWidth),
      ];

      const shortcutLine = centerBlock(
        truncateVisual(buildShortcuts(palette, isMinimal || isCompact), Math.max(24, cols - 4)),
        cols
      );

      const block = [];
      for (const l of logoLines) block.push(centerBlock(l, cols));
      block.push("");
      block.push(...cardRendered);
      block.push("");
      block.push(shortcutLine);

      const contentHeight = block.length;
      const availForCenter = Math.max(0, rows - 1);
      const topPad = isMinimal || contentHeight >= availForCenter
        ? 0
        : Math.max(0, Math.floor((availForCenter - contentHeight) / 2));

      const screenLines = [];
      for (let i = 0; i < topPad; i++) screenLines.push("");
      screenLines.push(...block);

      while (screenLines.length > rows - 1) screenLines.pop();
      while (screenLines.length < rows - 1) screenLines.push("");

      const rightFooter = palette.muted(`v${pkg.version}`);
      const leftGap = Math.max(0, cols - 2 - visualLength(rightFooter));
      screenLines.push(`${" ".repeat(leftGap)}${rightFooter}  `);

      // Paint animated radial Arctic Cyan bottom ambient aura on rows below the card
      const cardBottomIdx = topPad + logoLines.length + 1 + cardRendered.length;
      const auraHeight = isMinimal ? 3 : Math.min(7, Math.max(4, Math.floor(rows * 0.28)));
      const totalRows = screenLines.length;
      state.lastScreenLines = screenLines;
      state.lastCardBottomIdx = cardBottomIdx;
      state.lastAuraHeight = auraHeight;
      state.lastCols = cols;

      const renderedScreen = screenLines.map((line, idx) => {
        const distFromBottom = totalRows - 1 - idx;
        if (idx >= cardBottomIdx && distFromBottom < auraHeight) {
          return paintBottomAuraRow(line, distFromBottom, auraHeight, cols, palette, state.auraPhase);
        }
        return line;
      });

      process.stdout.write("\x1b[H\x1b[2J" + renderedScreen.join("\n"));
    }

    function renderAuraTick() {
      const palette = createPalette(state.themeMode);
      if (!palette.enabled || state.lastScreenLines.length === 0) return;
      state.auraPhase = (state.auraPhase + 0.07) % (Math.PI * 200);
      const totalRows = state.lastScreenLines.length;
      let patch = "";
      for (let idx = state.lastCardBottomIdx; idx < totalRows; idx++) {
        const distFromBottom = totalRows - 1 - idx;
        if (distFromBottom < state.lastAuraHeight) {
          const painted = paintBottomAuraRow(
            state.lastScreenLines[idx],
            distFromBottom,
            state.lastAuraHeight,
            state.lastCols,
            palette,
            state.auraPhase
          );
          patch += `\x1b[${idx + 1};1H${painted}`;
        }
      }
      if (patch) process.stdout.write(patch);
    }

    function finish(result) {
      if (auraTimer) {
        clearInterval(auraTimer);
        auraTimer = null;
      }
      process.stdout.off("resize", render);
      process.stdin.off("keypress", onKeypress);
      process.stdout.write("\x1b[?25h\x1b[?1049l");
      try {
        if (process.stdin.isTTY) process.stdin.setRawMode(Boolean(wasRaw));
        process.stdin.pause();
        if (typeof process.stdin.unref === "function") process.stdin.unref();
      } catch {
        // ignore
      }
      resolve(result);
    }

    function executeNow(appendPointer) {
      const palette = createPalette(state.themeMode);
      try {
        state.summaryLines = onExecuteInstall({
          skillKeys: skillKeysAll.filter((k) => state.selectedSkills.has(k)),
          target: state.chosenTarget,
          customDir: state.chosenCustomDir,
          isGlobal: state.isGlobal,
          appendPointer,
          palette,
        });
      } catch (err) {
        finish({ cancelled: true, error: err });
        return;
      }
      state.screen = "done";
      render();
    }

    function onKeypress(str, key = {}) {
      if (key.ctrl && key.name === "c") {
        finish({ cancelled: true });
        return;
      }

      if (state.screen === "custom") {
        if (key.name === "escape") {
          state.warnMsg = "";
          state.screen = "target";
          render();
          return;
        }
        if (key.name === "backspace") {
          state.customInput = state.customInput.slice(0, -1);
          state.warnMsg = "";
          render();
          return;
        }
        if (key.name === "return") {
          const val = state.customInput.trim();
          if (!val) {
            state.warnMsg = "Directory path cannot be empty.";
            render();
            return;
          }
          state.chosenCustomDir = val;
          state.chosenTarget = null;
          executeNow(false);
          return;
        }
        if (str && !key.ctrl && !key.meta && str.length === 1 && str >= " ") {
          state.customInput += str;
          state.warnMsg = "";
          render();
        }
        return;
      }

      if (str === "d") {
        if (state.screen === "doctor") {
          state.screen = state.prevScreen;
        } else {
          state.prevScreen = state.screen;
          state.screen = "doctor";
        }
        render();
        return;
      }
      if (key.name === "tab" && (state.screen === "skills" || state.screen === "target")) {
        state.isGlobal = !state.isGlobal;
        refreshDetectedTargets(true);
        render();
        return;
      }

      if (state.screen === "doctor") {
        if (key.name === "escape" || key.name === "backspace" || str === "q" || key.name === "return") {
          state.screen = state.prevScreen;
          render();
        }
        return;
      }

      if (state.screen === "done") {
        if (key.name === "return" || key.name === "escape" || str === "q") {
          finish({ cancelled: false });
        }
        return;
      }

      if (key.name === "escape" || str === "q") {
        if (state.screen === "pointer") {
          executeNow(false);
          return;
        }
        finish({ cancelled: true });
        return;
      }

      if (state.screen === "skills") {
        if (key.name === "up" || str === "k") {
          state.skillCursor = (state.skillCursor - 1 + skillKeysAll.length) % skillKeysAll.length;
          render();
        } else if (key.name === "down" || str === "j") {
          state.skillCursor = (state.skillCursor + 1) % skillKeysAll.length;
          render();
        } else if (key.name === "space") {
          const k = skillKeysAll[state.skillCursor];
          if (state.selectedSkills.has(k)) state.selectedSkills.delete(k);
          else state.selectedSkills.add(k);
          state.warnMsg = "";
          render();
        } else if (str === "a") {
          if (state.selectedSkills.size === skillKeysAll.length) state.selectedSkills.clear();
          else skillKeysAll.forEach((k) => state.selectedSkills.add(k));
          state.warnMsg = "";
          render();
        } else if (key.name === "return") {
          if (state.selectedSkills.size === 0) {
            state.warnMsg = "Select at least one skill (press space to toggle).";
            render();
            return;
          }
          state.warnMsg = "";
          state.screen = "target";
          render();
        }
        return;
      }

      if (state.screen === "target") {
        if (key.name === "up" || str === "k") {
          state.targetCursor = (state.targetCursor - 1 + targetOptions.length) % targetOptions.length;
          render();
        } else if (key.name === "down" || str === "j") {
          state.targetCursor = (state.targetCursor + 1) % targetOptions.length;
          render();
        } else if (key.name === "backspace") {
          state.screen = "skills";
          render();
        } else if (key.name === "return") {
          const picked = targetOptions[state.targetCursor];
          if (picked.key === "__custom__") {
            state.screen = "custom";
            render();
            return;
          }
          state.chosenTarget = picked.key;
          state.chosenCustomDir = null;
          const pointerFile = !state.isGlobal ? resolvePointerFile(dir, picked.key) : null;
          if (pointerFile) {
            state.pointerFile = pointerFile;
            state.pointerCursor = 1;
            state.screen = "pointer";
            render();
          } else {
            executeNow(false);
          }
        }
        return;
      }

      if (state.screen === "pointer") {
        if (key.name === "up" || key.name === "down" || str === "k" || str === "j") {
          state.pointerCursor = state.pointerCursor === 0 ? 1 : 0;
          render();
        } else if (key.name === "backspace") {
          state.screen = "target";
          render();
        } else if (key.name === "return") {
          executeNow(state.pointerCursor === 0);
        }
      }
    }

    let auraTimer = setInterval(renderAuraTick, 100);
    if (typeof auraTimer.unref === "function") auraTimer.unref();
    process.stdout.on("resize", render);
    process.stdin.on("keypress", onKeypress);
    render();
  });
}
