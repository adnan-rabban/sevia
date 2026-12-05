const ANSI_RE = /\x1b\[[0-9;?]*[a-zA-Z]/g;

export function stripAnsi(str) {
  return String(str).replace(ANSI_RE, "");
}

export function visualLength(str) {
  return stripAnsi(str).length;
}

export function truncateVisual(str, maxWidth) {
  if (maxWidth <= 0) return "";
  if (visualLength(str) <= maxWidth) return str;
  if (maxWidth === 1) return "…";

  let out = "";
  let vis = 0;
  let i = 0;
  const target = maxWidth - 1;
  while (i < str.length && vis < target) {
    if (str[i] === "\x1b" && str[i + 1] === "[") {
      const m = str.slice(i).match(/^\x1b\[[0-9;?]*[a-zA-Z]/);
      if (m) {
        out += m[0];
        i += m[0].length;
        continue;
      }
    }
    out += str[i];
    vis += 1;
    i += 1;
  }
  return out + "…\x1b[0m";
}

export function padVisual(str, width) {
  const clipped = truncateVisual(str, width);
  const len = visualLength(clipped);
  return len >= width ? clipped : clipped + " ".repeat(width - len);
}

let detectedTermBg = null;

function queryOsc11(timeoutMs = 60) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
      resolve(null);
      return;
    }
    const wasRaw = process.stdin.isRaw;
    let buf = "";
    let done = false;

    const finish = (val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      process.stdin.off("data", onData);
      try {
        process.stdin.setRawMode(Boolean(wasRaw));
        process.stdin.pause();
      } catch {
        // ignore
      }
      resolve(val);
    };

    const onData = (chunk) => {
      buf += chunk.toString("utf8");
      const m = buf.match(/rgb:([0-9a-fA-F]+)\/([0-9a-fA-F]+)\/([0-9a-fA-F]+)/);
      if (m) {
        const parseChannel = (hex) => {
          const max = (1 << (hex.length * 4)) - 1;
          return parseInt(hex, 16) / max;
        };
        const r = parseChannel(m[1]);
        const g = parseChannel(m[2]);
        const b = parseChannel(m[3]);
        detectedTermBg = [Math.round(r * 255), Math.round(g * 255), Math.round(b * 255)];
        const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        finish(lum > 0.5 ? "light" : "dark");
      }
    };

    const timer = setTimeout(() => finish(null), timeoutMs);
    try {
      process.stdin.setRawMode(true);
      process.stdin.resume();
      process.stdin.on("data", onData);
      process.stdout.write("\x1b]11;?\x07");
    } catch {
      finish(null);
    }
  });
}

export async function detectTheme(requested = "auto", { probeOsc11 = true } = {}) {
  const norm = (requested || process.env.SEVIA_THEME || "auto").toLowerCase();
  if (norm === "dark" || norm === "light") return norm;

  const colorfgbg = process.env.COLORFGBG || "";
  if (colorfgbg.includes(";")) {
    const bg = parseInt(colorfgbg.split(";").pop(), 10);
    if (!Number.isNaN(bg)) {
      if (bg >= 7 && bg !== 8) return "light";
      return "dark";
    }
  }

  if (!probeOsc11) return "dark";
  const probed = await queryOsc11(60);
  return probed || "dark";
}

function fgRgb(r, g, b) {
  return `\x1b[38;2;${r};${g};${b}m`;
}

function bgRgb(r, g, b) {
  return `\x1b[48;2;${r};${g};${b}m`;
}

// Cool Arctic Cyan / Glacier Blue palette for sevia (adaptive Dark & Light)
export function createPalette(mode = "dark") {
  const enabled =
    process.env.FORCE_COLOR !== "0" &&
    !process.env.NO_COLOR &&
    Boolean(process.stdout.isTTY);

  const isLight = mode === "light";

  const raw = isLight
    ? {
        fg: fgRgb(15, 23, 42),             // slate-900
        muted: fgRgb(71, 85, 105),         // slate-600
        dim: fgRgb(100, 116, 139),         // slate-500
        accent: fgRgb(3, 105, 161),        // sky-700 (crisp cool accent on light)
        green: fgRgb(13, 148, 136),        // teal-600
        amber: fgRgb(180, 83, 9),
        red: fgRgb(220, 38, 38),
        logo: fgRgb(15, 23, 42),
        cardBg: bgRgb(241, 245, 249),      // slate-100
        activeBg: bgRgb(224, 242, 254),    // sky-100
        border: fgRgb(203, 213, 225),      // slate-300
      }
    : {
        fg: fgRgb(241, 245, 249),          // slate-100
        muted: fgRgb(148, 163, 184),       // slate-400
        dim: fgRgb(100, 116, 139),         // slate-500
        accent: fgRgb(56, 189, 248),       // sky-400 (cool cyan-blue glow)
        green: fgRgb(45, 212, 191),        // teal-400
        amber: fgRgb(251, 191, 36),
        red: fgRgb(248, 113, 113),
        logo: fgRgb(248, 250, 252),
        cardBg: bgRgb(15, 21, 31),         // deep cool obsidian slate
        activeBg: bgRgb(20, 38, 56),       // icy cyan-slate active highlight
        border: fgRgb(51, 65, 85),         // slate-700
      };

  const paint = (code) => (text) => (enabled ? `${code}${text}\x1b[0m` : String(text));
  const bold = (text) => (enabled ? `\x1b[1m${text}\x1b[0m` : String(text));

  return {
    mode: isLight ? "light" : "dark",
    enabled,
    raw: enabled
      ? raw
      : Object.fromEntries(Object.keys(raw).map((k) => [k, ""])),
    fg: paint(raw.fg),
    muted: paint(raw.muted),
    dim: paint(raw.dim),
    accent: paint(raw.accent),
    green: paint(raw.green),
    amber: paint(raw.amber),
    red: paint(raw.red),
    logo: paint(raw.logo),
    border: paint(raw.border),
    bold,
    boldFg: (text) => (enabled ? `\x1b[1m${raw.fg}${text}\x1b[0m` : String(text)),
    boldAccent: (text) => (enabled ? `\x1b[1m${raw.accent}${text}\x1b[0m` : String(text)),
  };
}

// Renders an animated radial Arctic Cyan / Glacier Blue horizon aura across the bottom rows.
export function paintBottomAuraRow(line, distFromBottom, auraHeight, cols, palette, phase = 0) {
  if (!palette.enabled || distFromBottom >= auraHeight || auraHeight <= 0) {
    return line;
  }

  const vFactor = Math.pow(1 - distFromBottom / auraHeight, 1.45);
  const isLight = palette.mode === "light";

  const cells = [];
  let activeSgr = "";
  let i = 0;
  while (i < line.length && cells.length < cols) {
    if (line[i] === "\x1b" && line[i + 1] === "[") {
      const m = line.slice(i).match(/^\x1b\[[0-9;?]*[a-zA-Z]/);
      if (m) {
        activeSgr = m[0] === "\x1b[0m" ? "" : activeSgr + m[0];
        i += m[0].length;
        continue;
      }
    }
    cells.push({ ch: line[i], sgr: activeSgr });
    i += 1;
  }
  while (cells.length < cols) {
    cells.push({ ch: " ", sgr: "" });
  }

  // Wide, calm Arctic Cyan bottom glow (refined full-width aurora without jitter or hard steps)
  const driftCenter = (cols - 1) * (0.5 + 0.16 * Math.sin(phase));
  const half = Math.max(1, cols * 0.62);
  const pulse = 0.90 + 0.10 * Math.sin(phase * 0.65);
  let out = "";

  for (let x = 0; x < cols; x++) {
    // Keep wide horizon presence; gently taper only the outermost 4 columns so scrollbar edge stays clean
    const distEdge = Math.min(x, cols - 1 - x);
    const edgeTaper = distEdge >= 4 ? 1 : distEdge / 4;

    const d = Math.abs(x - driftCenter) / half;
    const lobe = Math.max(0, Math.cos(Math.min(1, d) * (Math.PI / 2)));
    const hWave = 0.30 + 0.70 * lobe * lobe;
    const intensity = Math.min(1, vFactor * hWave * pulse * edgeTaper);

    let bg = "";
    if (intensity > 0.03) {
      const t = (intensity - 0.03) / 0.97;
      if (isLight) {
        const [br, bg0, bb] = detectedTermBg && detectedTermBg[0] > 128 ? detectedTermBg : [255, 255, 255];
        const r = Math.round(br + (212 - br) * t);
        const g = Math.round(bg0 + (238 - bg0) * t);
        const b = Math.round(bb + (252 - bb) * t);
        bg = bgRgb(r, g, b);
      } else {
        // Blend smoothly FROM the terminal's actual dark background (never darker than terminal bg)
        const [br, bg0, bb] = detectedTermBg && detectedTermBg[0] <= 128 ? detectedTermBg : [12, 12, 12];
        const r = Math.round(br + (Math.max(br, 14) - br) * t);
        const g = Math.round(bg0 + (Math.max(bg0 + 36, 48) - bg0) * t);
        const b = Math.round(bb + (Math.max(bb + 58, 72) - bb) * t);
        bg = bgRgb(r, g, b);
      }
    }

    const cell = cells[x];
    if (cell.sgr) {
      out += `${bg}${cell.sgr}${cell.ch}\x1b[0m`;
    } else if (bg) {
      out += `${bg}${cell.ch}\x1b[0m`;
    } else {
      out += cell.ch;
    }
  }

  return out;
}
