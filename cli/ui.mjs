import { createPalette, padVisual, stripAnsi, truncateVisual, visualLength } from "./theme.mjs";

export function getSymbols(palette) {
  return {
    bar: palette.border("│"),
    barEnd: palette.border("╰"),
    active: palette.accent("●"),
    done: palette.muted("○"),
    ok: palette.green("✓"),
    warn: palette.amber("▲"),
    err: palette.red("✕"),
    pointer: palette.accent("▸"),
    checked: palette.accent("◼"),
    unchecked: palette.muted("◻"),
    radioOn: palette.accent("●"),
    radioOff: palette.muted("○"),
  };
}

export function renderInlineHeader(name, version, palette = createPalette("dark")) {
  const sym = getSymbols(palette);
  const subText = "security skills · web · mobile · desktop · cloud · data";
  const inner = Math.max(54, subText.length + 6);
  const top = palette.border(`╭${"─".repeat(inner)}╮`);
  const bottom = palette.border(`╰${"─".repeat(inner)}╯`);

  const titleLeft = palette.boldAccent(name.toUpperCase());
  const verRight = palette.muted(`v${version}`);
  const gap = Math.max(2, inner - 4 - visualLength(titleLeft) - visualLength(verRight));
  const line1 = `${palette.border("│")}  ${titleLeft}${" ".repeat(gap)}${verRight}  ${palette.border("│")}`;
  const line2 = `${palette.border("│")}  ${padVisual(palette.muted(subText), inner - 4)}  ${palette.border("│")}`;

  console.log("");
  console.log(top);
  console.log(line1);
  console.log(line2);
  console.log(bottom);
  console.log(sym.bar);
}

export function renderNoteBox(title, lines, palette = createPalette("dark")) {
  const sym = getSymbols(palette);
  const contentWidth = Math.max(
    50,
    stripAnsi(title).length + 4,
    ...lines.map((l) => visualLength(l))
  );
  const inner = contentWidth + 4;
  const titleText = ` ${palette.boldFg(title)} `;
  const topDash = Math.max(1, inner - 1 - visualLength(titleText));

  console.log(`${palette.border("├")}─${titleText}${palette.border("─".repeat(topDash) + "╮")}`);
  for (const line of lines) {
    console.log(`${sym.bar}  ${padVisual(line, contentWidth)}  ${palette.border("│")}`);
  }
  console.log(`${sym.barEnd}${palette.border("─".repeat(inner) + "╯")}`);
}

export function renderOutro(message, palette = createPalette("dark")) {
  const sym = getSymbols(palette);
  console.log(`${sym.barEnd}  ${message}`);
  console.log("");
}

export function renderError(message, palette = createPalette("dark")) {
  const sym = getSymbols(palette);
  console.error(`${sym.err}  ${palette.red(message)}`);
}

export function formatCardTop(palette, cardWidth, headerLabel = "") {
  const inner = Math.max(8, cardWidth - 2);
  if (!headerLabel) {
    return palette.border(`╭${"─".repeat(inner)}╮`);
  }
  const clipped = truncateVisual(` ${headerLabel} `, inner - 2);
  const rem = Math.max(1, inner - 1 - visualLength(clipped));
  return `${palette.border("╭─")}${clipped}${palette.border("─".repeat(rem) + "╮")}`;
}

export function formatCardBottom(palette, cardWidth) {
  const inner = Math.max(8, cardWidth - 2);
  return palette.border(`╰${"─".repeat(inner)}╯`);
}

export function formatCardDivider(palette, cardWidth) {
  const inner = Math.max(8, cardWidth - 2);
  return palette.border(`├${"─".repeat(inner)}┤`);
}

export function formatCardLine(palette, content, cardWidth, { active = false } = {}) {
  const innerWidth = Math.max(8, cardWidth - 6);
  const clipped = truncateVisual(content, innerWidth);
  const padCount = Math.max(0, innerWidth - visualLength(clipped));
  const bg = active ? palette.raw.activeBg : palette.raw.cardBg;

  if (!palette.enabled) {
    return `│  ${clipped}${" ".repeat(padCount)}  │`;
  }

  const recolored = clipped.replaceAll("\x1b[0m", `\x1b[0m${bg}`);
  return `${palette.raw.border}│\x1b[0m${bg}  ${recolored}${" ".repeat(padCount)}  \x1b[0m${palette.raw.border}│\x1b[0m`;
}
