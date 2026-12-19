// Uppercase geometric SEVIA wordmark with Cool Arctic Cyan / Ice Blue gradient per letter
// Automatically adapts contrast for Dark and Light terminal themes.
const LETTERS = [
  ["█████", "█    ", "█████", "    █", "█████"], // S
  ["█████", "█    ", "████ ", "█    ", "█████"], // E
  ["█   █", "█   █", "█   █", " █ █ ", "  █  "], // V
  ["███", " █ ", " █ ", " █ ", "███"],         // I
  ["█████", "█   █", "█████", "█   █", "█   █"], // A
];

const DARK_GRADIENT = [
  "\x1b[38;2;236;254;255m", // S - cyan-50 (icy frost)
  "\x1b[38;2;165;243;252m", // E - cyan-200
  "\x1b[38;2;56;189;248m",  // V - sky-400
  "\x1b[38;2;14;165;233m",  // I - sky-500
  "\x1b[38;2;59;130;246m",  // A - blue-500
];

const LIGHT_GRADIENT = [
  "\x1b[38;2;12;74;110m",   // S - sky-900
  "\x1b[38;2;7;89;133m",    // E - sky-800
  "\x1b[38;2;3;105;161m",   // V - sky-700
  "\x1b[38;2;2;132;199m",   // I - sky-600
  "\x1b[38;2;14;165;233m",  // A - sky-500
];

export const WORDMARK_WIDTH =
  LETTERS.reduce((acc, l) => acc + l[0].length, 0) + (LETTERS.length - 1) * 2;

export function renderWordmark(palette, compact = false) {
  const colors = palette.mode === "light" ? LIGHT_GRADIENT : DARK_GRADIENT;

  if (compact) {
    const chars = "SEVIA".split("");
    const colored = palette.enabled
      ? chars.map((ch, i) => `\x1b[1m${colors[i]}${ch}\x1b[0m`).join("")
      : "SEVIA";
    return [colored];
  }

  const logoRows = [];
  for (let r = 0; r < 5; r++) {
    const row = LETTERS.map((letter, idx) =>
      palette.enabled ? `${colors[idx]}${letter[r]}\x1b[0m` : letter[r]
    ).join("  ");
    logoRows.push(row);
  }

  const tagline = palette.muted("security skills · web · mobile · desktop · cloud · data");
  return [...logoRows, "", tagline];
}
