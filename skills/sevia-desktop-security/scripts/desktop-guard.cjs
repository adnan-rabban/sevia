/**
 * desktop-guard.cjs (sevia v2.4.1)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency desktop attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node desktop-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--compact] [--include-tests] [--fail-on-red-flags]
 *   node desktop-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]
 *   node desktop-guard.cjs self-test
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'coverage',
  'Pods',
  'DerivedData',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
  '.dart_tool',
  '.gradle',
]);
const BUILD_OUTPUT_DIRS = new Set(['dist', 'build', 'out', 'target', 'bin', 'obj']);
const PROJECT_MANIFEST_NAMES = new Set([
  'package.json',
  'Cargo.toml',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'settings.gradle',
  'settings.gradle.kts',
  'pyproject.toml',
  'setup.py',
  'go.mod',
  'composer.json',
  'CMakeLists.txt',
  'Makefile',
  'pubspec.yaml',
  'tsconfig.json',
  'build.sbt',
  'wails.json',
  'tauri.conf.json',
  'tauri.conf.toml',
]);
function isProjectManifestEntry(entry) {
  if (PROJECT_MANIFEST_NAMES.has(entry.name)) return true;
  if (entry.isFile() && /\.(?:csproj|fsproj|vbproj|sln|wixproj)$/i.test(entry.name)) return true;
  if (entry.isDirectory() && /\.(?:xcodeproj|xcworkspace)$/i.test(entry.name)) return true;
  return false;
}

const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_LINE_LENGTH = 4096;
const DEFAULT_MAX_FILES = 15000;

const CODE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.rs',
  '.cs',
  '.c',
  '.cc',
  '.cpp',
  '.cxx',
  '.h',
  '.hpp',
  '.hxx',
  '.swift',
  '.m',
  '.mm',
  '.go',
  '.dart',
  '.qml',
  '.py',
  '.java',
  '.kt',
  '.kts',
  '.entitlements',
  '.plist',
  '.policy',
  '.desktop',
  '.manifest',
  '.nsi',
  '.wxs',
]);

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);
const BACKTICK_MULTILINE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.go']);
const C_STYLE_COMMENT_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.json5',
  '.rs',
  '.cs',
  '.c',
  '.cc',
  '.cpp',
  '.cxx',
  '.h',
  '.hpp',
  '.hxx',
  '.swift',
  '.m',
  '.mm',
  '.go',
  '.dart',
  '.qml',
  '.java',
  '.kt',
  '.kts',
]);
const NATIVE_WIN_EXTS = new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.hxx', '.cs', '.rs']);
const APPLE_DESKTOP_EXTS = new Set(['.entitlements', '.plist', '.swift', '.m', '.mm']);
const XML_COMMENT_EXTS = new Set(['.entitlements', '.plist', '.policy', '.manifest', '.wxs', '.wixproj', '.xml', '.csproj', '.xaml', '.config']);
const HASH_COMMENT_EXTS = new Set(['.yml', '.yaml', '.py', '.toml', '.pro', '.spec', '.conf', '.cfg']);
const NO_SPACE_HASH_EXTS = new Set(['.py', '.toml', '.pro', '.spec']);
const FLATPAK_MANIFEST_RE = /(?:^|\/)flatpak\/.+\.(?:json|ya?ml)$|flatpak[^/]*\.(?:json|ya?ml)$/i;
const REVERSE_DNS_FLATPAK_RE = /^[a-z]{2,12}\.[a-z0-9_-]+\.[a-z0-9_.-]+\.(?:json|ya?ml)$/i;
const FLATPAK_ID_KEY_RE = /["']?(?:app-id|id)["']?\s*:/;
const FLATPAK_FINISH_ARGS_RE = /["']?finish-args["']?\s*:/;

function hasFlatpakManifestContent(raw) {
  return Boolean(raw && FLATPAK_ID_KEY_RE.test(raw) && FLATPAK_FINISH_ARGS_RE.test(raw));
}
const TAURI_CONF_RE = /^tauri(?:\.[a-z0-9_-]+)?\.conf\.(?:json5?|toml)$/i;
const TAURI_CAP_RE = /(?:^|\/)(?:capabilities|permissions)\/.+\.(?:json|toml)$/i;
const IOS_PATH_RE = /(?:^|\/)(?:ios|src-tauri\/gen\/apple)\//i;
const WIN_MANIFEST_CONTENT_RE = /(?:requestedExecutionLevel|schemas-microsoft-com:asm|<assembly\b)/i;
const CSPROJ_DESKTOP_RE = /<(?:UseWPF|UseWinUI|UseWindowsForms)>\s*true\s*<\/(?:UseWPF|UseWinUI|UseWindowsForms)>|<PackageReference\b[^>]*Include\s*=\s*["']Avalonia(?:\.[^"']*)?["']/i;
const QT_CMAKE_RE = /find_package\s*\(\s*Qt[56]\b|\bQt[56]::(?:Widgets|Quick|WebEngineWidgets|Qml)\b/i;
const QT_PRO_RE = /^\s*QT\s*\+=/m;
const QT_PY_DEP_RE = /\b(?:PySide6|PyQt6|PySide2|PyQt5)\b/i;
const PY_DESKTOP_RE = /\b(?:PySide6|PyQt6|PySide2|PyQt5|tkinter|customtkinter|PyInstaller|_MEIPASS|wxPython|kivy|flet)\b/i;
const JVM_DESKTOP_RE = /\b(?:javafx|javax\.swing|org\.jetbrains\.compose|compose\.desktop|org\.cef\.|jcef|jpackage|JSObject)\b/;
const MCP_DESKTOP_CONFIG_RE = /^(?:\.?mcp\.json|claude_desktop_config\.json)$/i;
const COMPOSE_FILE_RE = /^(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml$/i;
const OLLAMA_IMAGE_REF_RE =
  /^(?:(?:(?:index\.|registry-1\.)?docker\.io\/)?ollama\/ollama)(?::[A-Za-z0-9._$:?+={}-]{1,128})?(?:@sha256:[0-9a-fA-F]{8,64})?$/i;
const OLLAMA_ANY_MARKER_RE =
  /\b(?:OLLAMA_HOST|OLLAMA_ORIGINS)\b|(?:^|[\s'"=])(?:(?:(?:index\.|registry-1\.)?docker\.io\/)?ollama\/ollama)(?=$|[\s'":@,;}\)\]])/i;
const OLLAMA_LOOPBACK_HOST_RE =
  /(?:['"]OLLAMA_HOST['"]|\bOLLAMA_HOST)\s*[:=]\s*['"]?(?:https?:\/\/)?(?:127(?:\.\d{1,3}){3}|\[::1\]|::1|localhost)(?::\d+)?\/?['"]?(?=$|[\s,;}\)\]])/i;
const VAR_DEFAULT_RE = /(?<!\$)\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}${]{0,128})\}/g;
const SHELL_LEADING_KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{']);
const PLAIN_TEXT_HEREDOC_CMDS = new Set(['cat', 'echo', 'printf', 'read']);
const PLAIN_TEXT_DOC_EXT_RE = /\.(?:md|markdown|txt|rst)$/i;
const MAX_SHELL_NESTING = 32;
const MAX_HEREDOC_SCAN_DEPTH = 4;
const COMPOSE_TOP_NON_SERVICE_KEYS = new Set(['version', 'name', 'networks', 'volumes', 'configs', 'secrets', 'include']);
const DOCKER_RUN_VALUE_FLAGS = new Set([
  '-e', '--env', '--env-file', '-v', '--volume', '--mount', '--name', '-h', '--hostname',
  '-u', '--user', '-w', '--workdir', '-l', '--label', '--label-file', '--entrypoint',
  '--gpus', '--device', '--restart', '-m', '--memory', '--memory-swap', '--memory-reservation',
  '--cpus', '--cpuset-cpus', '--platform', '--pull', '--add-host', '--dns', '--dns-search',
  '--dns-opt', '--log-driver', '--log-opt', '--cap-add', '--cap-drop', '--security-opt',
  '--pid', '--ipc', '--uts', '--userns', '--cgroupns', '--shm-size', '--tmpfs', '--ulimit',
  '--health-cmd', '--health-interval', '--health-timeout', '--health-retries', '--stop-signal',
  '--stop-timeout', '--expose', '--ip', '--ip6', '--link', '--mac-address', '--network-alias',
  '--runtime', '--sysctl', '--volumes-from', '--cidfile', '--device-cgroup-rule', '--group-add',
  '--isolation', '--kernel-memory', '--pids-limit', '--storage-opt', '--domainname', '--annotation',
]);
const MAX_SHELL_CONT_LINES = 25;

function isOllamaConfigFile(ext, base) {
  if (ENV_TEMPLATE_FILE_RE.test(base)) return false;
  return (
    MCP_DESKTOP_CONFIG_RE.test(base) ||
    base.startsWith('.env') ||
    COMPOSE_FILE_RE.test(base) ||
    ext === '.service' ||
    ext === '.sh' ||
    ext === '.bash'
  );
}

function unquoteScalar(raw) {
  const s = String(raw || '').trim();
  if (s.length >= 2 && ((s[0] === '"' && s[s.length - 1] === '"') || (s[0] === "'" && s[s.length - 1] === "'"))) {
    return s.slice(1, -1).trim();
  }
  return s;
}

function isOllamaImageRef(raw) {
  return OLLAMA_IMAGE_REF_RE.test(unquoteScalar(raw));
}

function isLoopbackHostIp(raw) {
  let host = unquoteScalar(raw).toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (!host) return false;
  if (host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1') return true;
  return /^127(?:\.\d{1,3}){3}$/.test(host);
}

function portMatches11434(rawPort) {
  const p = unquoteScalar(rawPort);
  if (!p || p.includes('$')) return false;
  if (p === '11434') return true;
  const range = /^(\d{1,5})-(\d{1,5})$/.exec(p);
  if (!range) return false;
  const lo = Number(range[1]);
  const hi = Number(range[2]);
  return lo <= 11434 && 11434 <= hi;
}

function resolveVarDefaults(raw) {
  const s = String(raw || '');
  if (!s.includes('${')) return s;
  return s.replace(VAR_DEFAULT_RE, '$1');
}

function isExposedOllamaPortSpec(rawSpec) {
  let spec = resolveVarDefaults(unquoteScalar(rawSpec));
  if (!spec || spec.includes('$')) return false;
  spec = spec.replace(/\/(?:tcp|udp|sctp)$/i, '').trim();
  if (!spec) return false;
  if (spec.startsWith('[')) {
    const close = spec.indexOf(']');
    if (close < 1 || spec[close + 1] !== ':') return false;
    const hostIp = spec.slice(1, close);
    if (isLoopbackHostIp(hostIp)) return false;
    const restParts = spec.slice(close + 2).split(':');
    if (restParts.length === 1) return portMatches11434(restParts[0]);
    if (restParts.length === 2) return portMatches11434(restParts[1]);
    return false;
  }
  const parts = spec.split(':');
  if (parts.length === 1) return portMatches11434(parts[0]);
  if (parts.length === 2) {
    if (isLoopbackHostIp(parts[0])) return false;
    return portMatches11434(parts[1]);
  }
  if (parts.length === 3) {
    if (isLoopbackHostIp(parts[0])) return false;
    return portMatches11434(parts[2]);
  }
  const lower = spec.toLowerCase();
  if (lower.startsWith('::1:')) return false;
  if (lower.startsWith(':::')) return portMatches11434(parts[parts.length - 1]);
  return false;
}

function isExposedOllamaLongPort(targetVal, hostIpVal) {
  if (targetVal === null || targetVal === undefined) return false;
  const target = resolveVarDefaults(unquoteScalar(targetVal));
  if (!target || target.includes('$') || !portMatches11434(target)) return false;
  if (hostIpVal !== null && hostIpVal !== undefined) {
    const hostIp = resolveVarDefaults(unquoteScalar(hostIpVal));
    if (hostIp.includes('$')) return false;
    if (hostIp && isLoopbackHostIp(hostIp)) return false;
  }
  return true;
}

function splitYamlFlowItems(raw) {
  const items = [];
  let cur = '';
  let quote = null;
  let braceDepth = 0;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      cur += ch;
      if (escaped) escaped = false;
      else if (ch === '\\' && quote === '"') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '{') braceDepth++;
    else if (ch === '}' && braceDepth > 0) braceDepth--;
    else if (ch === ',' && braceDepth === 0) {
      if (cur.trim()) items.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) items.push(cur.trim());
  return items;
}

function isExposedOllamaFlowObject(rawObj) {
  const inner = rawObj.trim().replace(/^\{/, '').replace(/\}$/, '');
  let targetVal = null;
  let hostIpVal = null;
  for (const pair of splitYamlFlowItems(inner)) {
    const colon = pair.indexOf(':');
    if (colon < 1) continue;
    const k = unquoteScalar(pair.slice(0, colon)).toLowerCase();
    const v = pair.slice(colon + 1).trim();
    if (k === 'target') targetVal = v;
    else if (k === 'host_ip') hostIpVal = v;
  }
  return isExposedOllamaLongPort(targetVal, hostIpVal);
}

function indentOfLine(line) {
  let n = 0;
  while (n < line.length && (line[n] === ' ' || line[n] === '\t')) n++;
  return n;
}

function scanComposeOllamaExposure(codeLines) {
  const hits = [];
  const blocks = [];
  let servicesIdx = -1;
  let servicesIndent = 0;
  for (let i = 0; i < codeLines.length; i++) {
    const trimmed = codeLines[i].trim();
    if (!trimmed) continue;
    if (/^services\s*:\s*$/i.test(trimmed) && indentOfLine(codeLines[i]) === 0) {
      servicesIdx = i;
      servicesIndent = 0;
      break;
    }
  }
  if (servicesIdx >= 0) {
    let serviceIndent = -1;
    let cur = null;
    for (let i = servicesIdx + 1; i < codeLines.length; i++) {
      const line = codeLines[i];
      const trimmed = line.trim();
      if (!trimmed) continue;
      const ind = indentOfLine(line);
      if (ind <= servicesIndent) {
        if (cur) cur.end = i;
        cur = null;
        break;
      }
      if (serviceIndent < 0) serviceIndent = ind;
      if (ind === serviceIndent && /^[A-Za-z0-9._-]+\s*:\s*(?:&[A-Za-z0-9._-]+)?\s*$/.test(trimmed)) {
        if (cur) cur.end = i;
        cur = { start: i, end: codeLines.length, serviceIndent };
        blocks.push(cur);
      }
    }
    if (cur && cur.end === codeLines.length) cur.end = codeLines.length;
  } else {
    let cur = null;
    for (let i = 0; i < codeLines.length; i++) {
      const line = codeLines[i];
      const trimmed = line.trim();
      if (!trimmed) continue;
      const ind = indentOfLine(line);
      if (ind === 0) {
        if (cur) cur.end = i;
        cur = null;
        const m = /^([A-Za-z0-9._-]+)\s*:\s*$/.exec(trimmed);
        if (m && !COMPOSE_TOP_NON_SERVICE_KEYS.has(m[1].toLowerCase())) {
          cur = { start: i, end: codeLines.length, serviceIndent: 0 };
          blocks.push(cur);
        }
      }
    }
  }

  for (const blk of blocks) {
    let propIndent = -1;
    let hasOllamaImage = false;
    let hasLoopbackHost = false;
    let hasNoneNetwork = false;
    for (let i = blk.start + 1; i < blk.end; i++) {
      const line = codeLines[i];
      const trimmed = line.trim();
      if (!trimmed) continue;
      const ind = indentOfLine(line);
      if (propIndent < 0 && ind > blk.serviceIndent) propIndent = ind;
      if (ind === propIndent) {
        const imgM = /^image\s*:\s*(.+)$/i.exec(trimmed);
        if (imgM && isOllamaImageRef(imgM[1])) hasOllamaImage = true;
        const netModeM = /^network_mode\s*:\s*(.+)$/i.exec(trimmed);
        if (netModeM && unquoteScalar(netModeM[1]).toLowerCase() === 'none') hasNoneNetwork = true;
      }
      if (OLLAMA_LOOPBACK_HOST_RE.test(line)) hasLoopbackHost = true;
    }
    if (!hasOllamaImage || propIndent < 0) continue;

    for (let i = blk.start + 1; i < blk.end; i++) {
      const line = codeLines[i];
      const trimmed = line.trim();
      if (!trimmed) continue;
      const ind = indentOfLine(line);
      if (ind !== propIndent) continue;

      const netM = /^network_mode\s*:\s*(.+)$/i.exec(trimmed);
      if (netM) {
        if (unquoteScalar(netM[1]).toLowerCase() === 'host' && !hasLoopbackHost) {
          hits.push({
            line: i + 1,
            message:
              'Ollama Docker Compose service uses network_mode: host without loopback OLLAMA_HOST, exposing unauthenticated port 11434 on all host interfaces',
          });
        }
        continue;
      }

      const portsM = /^ports\s*:\s*(.*)$/i.exec(trimmed);
      if (!portsM || hasNoneNetwork) continue;
      const inlineVal = portsM[1].trim();
      if (inlineVal.startsWith('[')) {
        let flowText = inlineVal;
        let flowEndLine = i;
        if (!flowText.includes(']')) {
          const maxFlowEnd = Math.min(blk.end, i + 12);
          for (let f = i + 1; f < maxFlowEnd; f++) {
            flowText += ` ${codeLines[f].trim()}`;
            flowEndLine = f;
            if (codeLines[f].includes(']')) break;
          }
        }
        const closeIdx = flowText.lastIndexOf(']');
        const listBody = closeIdx > 0 ? flowText.slice(1, closeIdx) : flowText.slice(1);
        for (const item of splitYamlFlowItems(listBody)) {
          const exposed = item.startsWith('{') ? isExposedOllamaFlowObject(item) : isExposedOllamaPortSpec(item);
          if (exposed) {
            hits.push({
              line: i + 1,
              message:
                'Ollama Docker Compose service publishes port 11434 without a loopback host IP (image defaults to OLLAMA_HOST=0.0.0.0:11434), exposing unauthenticated API on all interfaces',
            });
            break;
          }
        }
        i = flowEndLine;
        continue;
      }

      let j = i + 1;
      while (j < blk.end) {
        const subLine = codeLines[j];
        const subTrim = subLine.trim();
        if (!subTrim) {
          j++;
          continue;
        }
        const subInd = indentOfLine(subLine);
        if (subInd < propIndent || (subInd === propIndent && !subTrim.startsWith('-'))) break;
        const dashM = /^-\s*(.*)$/.exec(subTrim);
        if (!dashM) {
          j++;
          continue;
        }
        const dashInd = subInd;
        const rest = dashM[1].trim();
        let itemEnd = j + 1;
        while (itemEnd < blk.end) {
          const nextLine = codeLines[itemEnd];
          const nextTrim = nextLine.trim();
          if (!nextTrim) {
            itemEnd++;
            continue;
          }
          const nextInd = indentOfLine(nextLine);
          if (nextInd < dashInd || (nextInd === dashInd && nextTrim.startsWith('-')) || nextInd <= propIndent) {
            if (nextInd < propIndent || (nextInd === propIndent && !nextTrim.startsWith('-')) || nextInd <= dashInd) {
              break;
            }
          }
          itemEnd++;
        }

        if (rest.startsWith('{')) {
          if (isExposedOllamaFlowObject(rest)) {
            hits.push({
              line: j + 1,
              message:
                'Ollama Docker Compose service publishes port 11434 without a loopback host IP (image defaults to OLLAMA_HOST=0.0.0.0:11434), exposing unauthenticated API on all interfaces',
            });
          }
        } else if (
          rest === '' ||
          /^(?:target|published|host_ip|protocol|mode|name|app_protocol)\s*:/i.test(rest)
        ) {
          let targetVal = null;
          let targetLine = j + 1;
          let hostIpVal = null;
          const inspectKv = (kvText, lineNum) => {
            const tM = /^target\s*:\s*(.+)$/i.exec(kvText);
            if (tM) {
              targetVal = tM[1].trim();
              targetLine = lineNum;
            }
            const hM = /^host_ip\s*:\s*(.+)$/i.exec(kvText);
            if (hM) hostIpVal = hM[1].trim();
          };
          if (rest) inspectKv(rest, j + 1);
          for (let k = j + 1; k < itemEnd; k++) {
            const kt = codeLines[k].trim();
            if (kt) inspectKv(kt, k + 1);
          }
          if (isExposedOllamaLongPort(targetVal, hostIpVal)) {
            hits.push({
              line: targetLine,
              message:
                'Ollama Docker Compose service publishes port 11434 without a loopback host_ip (image defaults to OLLAMA_HOST=0.0.0.0:11434), exposing unauthenticated API on all interfaces',
            });
          }
        } else if (isExposedOllamaPortSpec(rest)) {
          hits.push({
            line: j + 1,
            message:
              'Ollama Docker Compose service publishes port 11434 without a loopback host IP (image defaults to OLLAMA_HOST=0.0.0.0:11434), exposing unauthenticated API on all interfaces',
          });
        }
        j = itemEnd;
      }
      i = j - 1;
    }
  }
  return hits;
}

function hasTrailingBackslashContinuation(line) {
  let end = line.length - 1;
  while (end >= 0 && (line[end] === ' ' || line[end] === '\t')) end--;
  if (end < 0 || line[end] !== '\\') return false;
  let slashes = 0;
  while (end >= 0 && line[end] === '\\') {
    slashes++;
    end--;
  }
  return slashes % 2 === 1;
}

function readShellClauseWord(text, startIdx) {
  let i = startIdx;
  while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n')) i++;
  let word = '';
  let quote = null;
  while (i < text.length) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < text.length) {
        word += text[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
        i++;
        continue;
      }
      word += ch;
      i++;
      continue;
    }
    if (
      ch === ' ' ||
      ch === '\t' ||
      ch === '\n' ||
      ch === ';' ||
      ch === '|' ||
      ch === '&' ||
      ch === '(' ||
      ch === ')' ||
      ch === '<' ||
      ch === '>'
    ) {
      break;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '\\' && i + 1 < text.length) {
      word += text[i + 1];
      i += 2;
      continue;
    }
    word += ch;
    i++;
  }
  return { word, nextIdx: i };
}

function isPlainTextHeredocClause(clauseText, hasTrailingPipe) {
  if (hasTrailingPipe || !clauseText) return false;
  const words = [];
  let i = 0;
  while (i < clauseText.length) {
    while (i < clauseText.length && (clauseText[i] === ' ' || clauseText[i] === '\t' || clauseText[i] === '\n')) i++;
    if (i >= clauseText.length) break;

    const ch = clauseText[i];
    // Input redirects (<, <<, <<-, <<<, optional single-digit fd prefix like 0<)
    if (ch === '<' || (/^[0-9]$/.test(ch) && clauseText[i + 1] === '<')) {
      let j = ch === '<' ? i : i + 1;
      if (clauseText[j + 1] === '<') {
        j += clauseText[j + 2] === '<' || clauseText[j + 2] === '-' ? 3 : 2;
      } else {
        j += clauseText[j + 1] === '&' || clauseText[j + 1] === '>' ? 2 : 1;
      }
      i = readShellClauseWord(clauseText, j).nextIdx;
      continue;
    }

    // Output redirects (>, >>, >|, >&, &>, &>>, or fd-prefixed 1>, 2>, 2>&1)
    const isAmpOut = ch === '&' && clauseText[i + 1] === '>';
    const isFdOut = /^[0-9]$/.test(ch) && clauseText[i + 1] === '>';
    if (ch === '>' || isAmpOut || isFdOut) {
      let j = ch === '>' ? i : i + 1;
      const isBothAmp = isAmpOut;
      let isFdDup = false;
      if (clauseText[j + 1] === '>' || clauseText[j + 1] === '|') {
        j += 2;
      } else if (!isBothAmp && clauseText[j + 1] === '&') {
        isFdDup = true;
        j += 2;
      } else {
        j += 1;
      }
      const { word: target, nextIdx } = readShellClauseWord(clauseText, j);
      i = nextIdx;
      if (!target) return false;
      if (isFdDup && (target === '1' || target === '2' || target === '-')) continue;
      if (target === '/dev/null' || target === '/dev/stderr' || target === '/dev/stdout') continue;
      if (!target.includes('$') && PLAIN_TEXT_DOC_EXT_RE.test(target)) continue;
      return false;
    }

    if (ch === '&') {
      i++;
      continue;
    }

    const { word, nextIdx } = readShellClauseWord(clauseText, i);
    if (nextIdx === i) {
      i++;
      continue;
    }
    if (word) words.push(word);
    i = nextIdx;
  }

  let idx = 0;
  while (idx < words.length) {
    const w = words[idx];
    if (SHELL_LEADING_KEYWORDS.has(w) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      idx++;
      continue;
    }
    break;
  }
  if (idx >= words.length) return false;
  const baseCmd = words[idx].split('/').pop().toLowerCase();
  return PLAIN_TEXT_HEREDOC_CMDS.has(baseCmd);
}

function splitShellClausesForHeredocs(text) {
  const clauses = [];
  let start = 0;
  let quote = null;
  let arithDepth = 0;
  let i = 0;
  const pushClause = (endIdx, hasTrailingPipe) => {
    const slice = text.slice(start, endIdx);
    if (slice.trim()) clauses.push({ text: slice, hasTrailingPipe });
  };
  while (i < text.length) {
    const ch = text[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < text.length) {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === '\\' && i + 1 < text.length) {
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '(' && text[i + 1] === '(') {
      arithDepth++;
      i += 2;
      continue;
    }
    if (arithDepth > 0 && ch === ')' && text[i + 1] === ')') {
      arithDepth--;
      i += 2;
      continue;
    }
    if (arithDepth === 0) {
      if (ch === '&' && text[i + 1] === '&') {
        pushClause(i, false);
        i += 2;
        start = i;
        continue;
      }
      if (ch === '|' && text[i + 1] === '|') {
        pushClause(i, false);
        i += 2;
        start = i;
        continue;
      }
      if (ch === '|') {
        pushClause(i, true);
        i += text[i + 1] === '&' ? 2 : 1;
        start = i;
        continue;
      }
      if (ch === ';' || ch === '(' || ch === ')' || ch === '`') {
        let pipedAfterGroup = false;
        if (ch === ')') {
          let k = i + 1;
          while (k < text.length && (text[k] === ' ' || text[k] === '\t' || text[k] === '\n')) k++;
          if (text[k] === '|' && text[k + 1] !== '|') pipedAfterGroup = true;
        }
        pushClause(i, pipedAfterGroup);
        i++;
        start = i;
        continue;
      }
    }
    i++;
  }
  pushClause(text.length, false);
  return clauses;
}

function extractHeredocDelimitersFromClause(clauseText, skipBody) {
  if (!clauseText || !clauseText.includes('<<')) return [];
  const delims = [];
  let quote = null;
  let arithDepth = 0;
  let i = 0;
  while (i < clauseText.length) {
    const ch = clauseText[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < clauseText.length) {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === '\\' && i + 1 < clauseText.length) {
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '(' && clauseText[i + 1] === '(') {
      arithDepth++;
      i += 2;
      continue;
    }
    if (arithDepth > 0 && ch === ')' && clauseText[i + 1] === ')') {
      arithDepth--;
      i += 2;
      continue;
    }
    if (arithDepth === 0 && ch === '<' && clauseText[i + 1] === '<') {
      if (clauseText[i + 2] === '<') {
        i += 3;
        continue;
      }
      let j = i + 2;
      let stripTabs = false;
      if (clauseText[j] === '-') {
        stripTabs = true;
        j++;
      }
      while (j < clauseText.length && (clauseText[j] === ' ' || clauseText[j] === '\t')) j++;
      let delim = '';
      let wasQuoted = false;
      let dQuote = null;
      while (j < clauseText.length) {
        const dc = clauseText[j];
        if (dQuote) {
          if (dQuote === '"' && dc === '\\' && j + 1 < clauseText.length) {
            delim += clauseText[j + 1];
            j += 2;
            continue;
          }
          if (dc === dQuote) {
            dQuote = null;
            j++;
            continue;
          }
          delim += dc;
          j++;
          continue;
        }
        if (
          dc === ' ' ||
          dc === '\t' ||
          dc === '\n' ||
          dc === ';' ||
          dc === '|' ||
          dc === '&' ||
          dc === '(' ||
          dc === ')' ||
          dc === '<' ||
          dc === '>'
        ) {
          break;
        }
        if (dc === "'" || dc === '"') {
          dQuote = dc;
          wasQuoted = true;
          j++;
          continue;
        }
        if (dc === '\\' && j + 1 < clauseText.length) {
          wasQuoted = true;
          delim += clauseText[j + 1];
          j += 2;
          continue;
        }
        delim += dc;
        j++;
      }
      if (!dQuote && delim && (wasQuoted || !/^\d+$/.test(delim))) {
        delims.push({ delim, stripTabs, skipBody });
      }
      i = j;
      continue;
    }
    i++;
  }
  return delims;
}

function extractHeredocDelimiters(lineText) {
  if (!lineText || !lineText.includes('<<')) return [];
  const delims = [];
  for (const clause of splitShellClausesForHeredocs(lineText)) {
    if (!clause.text.includes('<<')) continue;
    const skipBody = isPlainTextHeredocClause(clause.text, clause.hasTrailingPipe);
    for (const hd of extractHeredocDelimitersFromClause(clause.text, skipBody)) {
      delims.push(hd);
    }
  }
  return delims;
}

function buildHeredocLineIndex(codeLines) {
  const exact = new Map();
  const tabStripped = new Map();
  for (let idx = 0; idx < codeLines.length; idx++) {
    const line = codeLines[idx];
    if (!line) continue;
    let list = exact.get(line);
    if (!list) {
      list = [];
      exact.set(line, list);
    }
    list.push(idx);
    const stripped = line.replace(/^\t+/, '');
    if (stripped !== line) {
      let sList = tabStripped.get(stripped);
      if (!sList) {
        sList = [];
        tabStripped.set(stripped, sList);
      }
      sList.push(idx);
    }
  }
  return { exact, tabStripped };
}

function findNextLineIndex(indices, minIdx) {
  if (!indices || indices.length === 0) return -1;
  let lo = 0;
  let hi = indices.length - 1;
  let ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (indices[mid] >= minIdx) {
      ans = indices[mid];
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  return ans;
}

function tokenizeShellCommandGroup(text, lineNumbers) {
  const rootStream = [];
  const streams = [rootStream];
  const frames = [{ stream: rootStream, quote: null, curVal: '', curLineIdx: -1, inWord: false, kind: 'root' }];
  let linePos = 0;
  const currentLine = () => lineNumbers[Math.min(linePos, lineNumbers.length - 1)];
  const flushFrameWord = (frame) => {
    if (frame.inWord) {
      frame.stream.push({ sep: false, val: frame.curVal, lineIdx: frame.curLineIdx >= 0 ? frame.curLineIdx : currentLine() });
      frame.curVal = '';
      frame.curLineIdx = -1;
      frame.inWord = false;
    }
  };

  let pos = 0;
  while (pos < text.length) {
    const top = frames[frames.length - 1];
    const ch = text[pos];
    if (ch === '\n') {
      if (!top.quote) flushFrameWord(top);
      linePos++;
      pos++;
      continue;
    }
    const lineIdx = currentLine();
    if (top.quote) {
      if (top.quote === '"' && ch === '$' && text[pos + 1] === '(' && text[pos + 2] !== '(') {
        if (!top.inWord) top.curLineIdx = lineIdx;
        top.inWord = true;
        top.curVal += '$(...)';
        if (frames.length < MAX_SHELL_NESTING) {
          const subStream = [];
          streams.push(subStream);
          frames.push({ stream: subStream, quote: null, curVal: '', curLineIdx: -1, inWord: false, kind: 'cmdsub' });
        }
        pos += 2;
        continue;
      }
      if (top.quote === '"' && ch === '\\' && pos + 1 < text.length) {
        if (text[pos + 1] === '\n') {
          linePos++;
        } else {
          if (!top.inWord) top.curLineIdx = lineIdx;
          top.inWord = true;
          top.curVal += text[pos + 1];
        }
        pos += 2;
        continue;
      }
      if (ch === top.quote) {
        top.quote = null;
        pos++;
        continue;
      }
      if (!top.inWord) top.curLineIdx = lineIdx;
      top.inWord = true;
      top.curVal += ch;
      pos++;
      continue;
    }

    if (ch === ' ' || ch === '\t') {
      flushFrameWord(top);
      pos++;
      continue;
    }
    if (ch === ';') {
      flushFrameWord(top);
      top.stream.push({ sep: true, val: ';', lineIdx });
      pos++;
      continue;
    }
    if ((ch === '&' && text[pos + 1] === '&') || (ch === '|' && text[pos + 1] === '|')) {
      flushFrameWord(top);
      top.stream.push({ sep: true, val: text.slice(pos, pos + 2), lineIdx });
      pos += 2;
      continue;
    }
    if (ch === '|') {
      flushFrameWord(top);
      top.stream.push({ sep: true, val: '|', lineIdx });
      pos++;
      continue;
    }
    if (ch === '$' && text[pos + 1] === '(' && text[pos + 2] !== '(') {
      if (!top.inWord) top.curLineIdx = lineIdx;
      top.inWord = true;
      top.curVal += '$(...)';
      if (frames.length < MAX_SHELL_NESTING) {
        const subStream = [];
        streams.push(subStream);
        frames.push({ stream: subStream, quote: null, curVal: '', curLineIdx: -1, inWord: false, kind: 'cmdsub' });
      }
      pos += 2;
      continue;
    }
    if (ch === '(') {
      flushFrameWord(top);
      top.stream.push({ sep: true, val: '(', lineIdx });
      if (frames.length < MAX_SHELL_NESTING) {
        frames.push({ stream: top.stream, quote: null, curVal: '', curLineIdx: -1, inWord: false, kind: 'paren' });
      }
      pos++;
      continue;
    }
    if (ch === ')') {
      flushFrameWord(top);
      if (frames.length > 1) {
        const popped = frames.pop();
        if (popped.kind === 'paren') popped.stream.push({ sep: true, val: ')', lineIdx });
      } else {
        top.stream.push({ sep: true, val: ')', lineIdx });
      }
      pos++;
      continue;
    }
    if (ch === '`') {
      if (top.kind === 'backtick' && frames.length > 1) {
        flushFrameWord(top);
        frames.pop();
      } else {
        if (!top.inWord) top.curLineIdx = lineIdx;
        top.inWord = true;
        top.curVal += '`...`';
        if (frames.length < MAX_SHELL_NESTING) {
          const subStream = [];
          streams.push(subStream);
          frames.push({ stream: subStream, quote: null, curVal: '', curLineIdx: -1, inWord: false, kind: 'backtick' });
        }
      }
      pos++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      if (!top.inWord) top.curLineIdx = lineIdx;
      top.inWord = true;
      top.quote = ch;
      pos++;
      continue;
    }
    if (ch === '\\' && pos + 1 < text.length) {
      if (text[pos + 1] === '\n') {
        linePos++;
      } else {
        if (!top.inWord) top.curLineIdx = lineIdx;
        top.inWord = true;
        top.curVal += text[pos + 1];
      }
      pos += 2;
      continue;
    }
    if (!top.inWord) top.curLineIdx = lineIdx;
    top.inWord = true;
    top.curVal += ch;
    pos++;
  }
  while (frames.length > 0) {
    flushFrameWord(frames.pop());
  }
  return streams;
}

function analyzeShellCommandTokens(cmdTokens, hits) {
  if (cmdTokens.length < 3) return;
  let idx = 0;
  let hasLoopbackHost = false;
  while (idx < cmdTokens.length) {
    const t = cmdTokens[idx].val;
    if (SHELL_LEADING_KEYWORDS.has(t)) {
      idx++;
      continue;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
      if (OLLAMA_LOOPBACK_HOST_RE.test(t)) hasLoopbackHost = true;
      idx++;
      continue;
    }
    const baseCmd = t.split('/').pop().toLowerCase();
    if (
      baseCmd === 'sudo' ||
      baseCmd === 'env' ||
      baseCmd === 'exec' ||
      baseCmd === 'nohup' ||
      baseCmd === 'command' ||
      baseCmd === 'time'
    ) {
      idx++;
      while (idx < cmdTokens.length && cmdTokens[idx].val.startsWith('-')) {
        const flag = cmdTokens[idx].val;
        idx++;
        if ((baseCmd === 'sudo' && (flag === '-u' || flag === '-g' || flag === '-C')) || (baseCmd === 'env' && flag === '-u')) {
          idx++;
        }
      }
      continue;
    }
    break;
  }
  if (idx >= cmdTokens.length) return;
  const bin = cmdTokens[idx].val.split('/').pop().toLowerCase();
  if (bin !== 'docker' && bin !== 'podman') return;
  idx++;
  if (idx < cmdTokens.length && cmdTokens[idx].val === 'container') idx++;
  if (idx >= cmdTokens.length || cmdTokens[idx].val !== 'run') return;
  idx++;

  const publishedPorts = [];
  let hostNetLine = null;
  let networkMode = null;
  let imageToken = null;
  while (idx < cmdTokens.length) {
    const tok = cmdTokens[idx];
    const t = tok.val;
    if (t === '--') {
      if (idx + 1 < cmdTokens.length) imageToken = cmdTokens[idx + 1].val;
      break;
    }
    if (!t.startsWith('-') || t === '-') {
      imageToken = t;
      break;
    }
    if (t === '-p' || t === '--publish' || /^-[ditP]+p$/.test(t)) {
      if (idx + 1 < cmdTokens.length) {
        publishedPorts.push({ val: cmdTokens[idx + 1].val, lineIdx: tok.lineIdx });
        idx += 2;
        continue;
      }
      idx++;
      continue;
    }
    if (t.startsWith('--publish=')) {
      publishedPorts.push({ val: t.slice('--publish='.length), lineIdx: tok.lineIdx });
      idx++;
      continue;
    }
    if (t.startsWith('-p=')) {
      publishedPorts.push({ val: t.slice(3), lineIdx: tok.lineIdx });
      idx++;
      continue;
    }
    if (/^-p(?:\d|\[|:|\$)/.test(t)) {
      publishedPorts.push({ val: t.slice(2), lineIdx: tok.lineIdx });
      idx++;
      continue;
    }
    if (t === '--network' || t === '--net') {
      if (idx + 1 < cmdTokens.length) {
        networkMode = cmdTokens[idx + 1].val.toLowerCase();
        hostNetLine = networkMode === 'host' ? tok.lineIdx + 1 : null;
        idx += 2;
        continue;
      }
      idx++;
      continue;
    }
    if (/^--(?:network|net)=/i.test(t)) {
      networkMode = t.slice(t.indexOf('=') + 1).toLowerCase();
      hostNetLine = networkMode === 'host' ? tok.lineIdx + 1 : null;
      idx++;
      continue;
    }
    if (t === '-e' || t === '--env') {
      if (idx + 1 < cmdTokens.length) {
        if (OLLAMA_LOOPBACK_HOST_RE.test(cmdTokens[idx + 1].val)) hasLoopbackHost = true;
        idx += 2;
        continue;
      }
      idx++;
      continue;
    }
    if (t.startsWith('-e=') || t.startsWith('--env=')) {
      const envVal = t.slice(t.indexOf('=') + 1);
      if (OLLAMA_LOOPBACK_HOST_RE.test(envVal)) hasLoopbackHost = true;
      idx++;
      continue;
    }
    if (t.includes('=')) {
      idx++;
      continue;
    }
    if (DOCKER_RUN_VALUE_FLAGS.has(t)) {
      idx += 2;
      continue;
    }
    idx++;
  }

  if (!imageToken || !isOllamaImageRef(imageToken)) return;
  if (networkMode !== 'none') {
    for (const p of publishedPorts) {
      if (isExposedOllamaPortSpec(p.val)) {
        hits.push({
          line: p.lineIdx + 1,
          message:
            'Docker/Podman publishes Ollama container port 11434 without a loopback host IP (image defaults to OLLAMA_HOST=0.0.0.0:11434), exposing unauthenticated API on all interfaces',
        });
      }
    }
  }
  if (hostNetLine !== null && !hasLoopbackHost) {
    hits.push({
      line: hostNetLine,
      message:
        'Docker/Podman runs Ollama container with --network host without loopback OLLAMA_HOST, exposing unauthenticated port 11434 on all host interfaces',
    });
  }
}

function scanShellRange(codeLines, startIdx, endIdx, hits, heredocIndexRef, depth, passiveLines = null) {
  let i = startIdx;
  while (i < endIdx) {
    const raw = codeLines[i];
    if (!raw || !raw.trim()) {
      i++;
      continue;
    }
    const joinedParts = [];
    const lineNumbers = [];
    let span = 0;
    let curIdx = i;
    while (curIdx < endIdx && span < MAX_SHELL_CONT_LINES) {
      const seg = codeLines[curIdx];
      const continued = hasTrailingBackslashContinuation(seg);
      const cleanSeg = continued ? seg.replace(/\\\s*$/, '') : seg;
      joinedParts.push(cleanSeg);
      lineNumbers.push(curIdx);
      curIdx++;
      span++;
      if (!continued) break;
    }
    i = curIdx;

    const joinedText = joinedParts.join('\n');
    const pendingHeredocs = extractHeredocDelimiters(joinedText);

    if (hits) {
      const streams = tokenizeShellCommandGroup(joinedText, lineNumbers);
      for (const tokens of streams) {
        let cmd = [];
        for (const tk of tokens) {
          if (tk.sep) {
            if (cmd.length > 0) analyzeShellCommandTokens(cmd, hits);
            cmd = [];
          } else {
            cmd.push(tk);
          }
        }
        if (cmd.length > 0) analyzeShellCommandTokens(cmd, hits);
      }
    }

    for (const hd of pendingHeredocs) {
      if (i >= endIdx) break;
      if (!heredocIndexRef.index) heredocIndexRef.index = buildHeredocLineIndex(codeLines);
      const exactHit = findNextLineIndex(heredocIndexRef.index.exact.get(hd.delim), i);
      const tabHit = hd.stripTabs ? findNextLineIndex(heredocIndexRef.index.tabStripped.get(hd.delim), i) : -1;
      let closeIdx = exactHit;
      if (tabHit >= 0 && (closeIdx < 0 || tabHit < closeIdx)) closeIdx = tabHit;
      if (closeIdx >= i && closeIdx < endIdx) {
        if (hd.skipBody) {
          if (passiveLines) {
            for (let p = i; p < closeIdx; p++) passiveLines.add(p);
          }
        } else if (depth < MAX_HEREDOC_SCAN_DEPTH) {
          scanShellRange(codeLines, i, closeIdx, hits, heredocIndexRef, depth + 1, passiveLines);
        }
        i = closeIdx + 1;
      }
    }
  }
}

function getPassiveShellHeredocLines(codeLines, fileCtx) {
  if (fileCtx && fileCtx.passiveShellHeredocLines) return fileCtx.passiveShellHeredocLines;
  const passiveLines = new Set();
  scanShellRange(codeLines, 0, codeLines.length, null, { index: null }, 0, passiveLines);
  if (fileCtx) fileCtx.passiveShellHeredocLines = passiveLines;
  return passiveLines;
}

function scanShellOllamaExposure(codeLines) {
  const hits = [];
  scanShellRange(codeLines, 0, codeLines.length, hits, { index: null }, 0, null);
  return hits;
}

function scanOllamaDockerExposure(codeLines, ext, base) {
  if (COMPOSE_FILE_RE.test(base)) return scanComposeOllamaExposure(codeLines);
  if (ext === '.sh' || ext === '.bash') return scanShellOllamaExposure(codeLines);
  return [];
}
const INFO_PLIST_RE = /(?:^|[-_A-Za-z0-9])Info(?:-[A-Za-z0-9_.]+)?\.plist$/i;
const IOS_PLIST_CONTENT_RE = /<key>\s*(?:LSRequiresIPhoneOS|UIRequiredDeviceCapabilities|UILaunchStoryboardName)\s*<\/key>/i;
const MACOS_PLIST_CONTENT_RE =
  /<key>\s*(?:LSMinimumSystemVersion|NSMainNibFile|NSPrincipalClass|SUFeedURL|SUPublicEDKey|LSUIElement|LSApplicationCategoryType|NSAppleScriptEnabled)\s*<\/key>/i;
const ELECTRON_CONTEXT_RE =
  /\b(?:BrowserWindow|WebContentsView|webPreferences|electron|webviewTag|contextIsolation|nodeIntegration|webSecurity|allowRunningInsecureContent|ipcMain|ipcRenderer|contextBridge)\b|\bpreload\s*:/;
const JS_REGEX_PREV_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'of',
  'typeof',
  'void',
  'delete',
  'new',
  'else',
  'do',
  'yield',
  'await',
]);
const TEST_DIR_RE = /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const EXAMPLE_DIR_RE = /(?:^|\/)examples?(?:\/|$)/i;
const XCODE_TEST_DIR_RE = /(?:^|\/)[^/]+(?:Tests|UITests)(?:\/|$)/;
const TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|_test\.(?:rs|go)$|(?:Test|Tests)\.(?:cs|swift)$)/;
const BINARY_CREDENTIAL_EXTS = new Set(['.p12', '.pfx', '.jks', '.keystore', '.kdbx']);
const SENSITIVE_CREDENTIAL_EXTS = new Set(['.pem', '.key']);
const SENSITIVE_CREDENTIAL_BASENAME_RE =
  /^(?:credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials|service[-_]?account(?:[._-][a-z0-9_-]+)?\.json|gcp[-_]?credentials(?:[._-][a-z0-9_-]+)?\.json|firebase[-_]?adminsdk(?:[._-][a-z0-9_-]+)?\.json)$/i;
const ENV_TEMPLATE_FILE_RE = /\.(?:example|sample|template|dist)$/i;

function isBinaryCredentialFile(ext) {
  return BINARY_CREDENTIAL_EXTS.has(ext);
}

function isSensitiveCredentialFile(ext, base) {
  if (SENSITIVE_CREDENTIAL_EXTS.has(ext)) return true;
  if (SENSITIVE_CREDENTIAL_BASENAME_RE.test(base)) return true;
  if (base.startsWith('.env') && !ENV_TEMPLATE_FILE_RE.test(base)) return true;
  return false;
}

const RED_FLAGS_NOTE =
  'Heuristic single-line/plist-key/bounded-lookahead pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for AST/taint SAST or desktop binary/entitlement inspection.';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'desktop_ipc_or_preload',
    regex: /\b(?:ipcMain\.(?:handle|handleOnce|on|once)|ipcRenderer\.(?:invoke|send|sendSync|postMessage|on|once)|contextBridge\.exposeInMainWorld|utilityProcess|senderFrame|executeJavaScript|NSXPCConnection|setCodeSigningRequirement|LOCAL_PEERTOKEN|LOCAL_PEERPID|NSDistributedNotificationCenter|CreateNamedPipe[AW]?|NamedPipeServerStream(?:Acl)?|UnixListener::bind|QLocalServer|SO_PEERCRED|send_destination|AddHostObjectToScript|SetVirtualHostNameToFolderMapping|WKScriptMessageHandler|with_ipc_handler|with_custom_protocol|register_(?:asynchronous_)?uri_scheme_protocol|TcpListener::bind|BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|TypeNameHandling|XamlReader\.Load|UseShellExecute|QWebChannel|QProcess|QSettings|QQmlApplicationEngine|AssetServer|BrowserOpenURL|mcpServers|bincode::deserialize|JSObject\.setMember|ObjectInputStream|XMLDecoder|CefMessageRouter|pickle\.loads?|yaml\.load)\b|#\[tauri::command\]|\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked(?:_mut)?\b/,
  },
  {
    type: 'desktop_webview_or_window',
    regex: /\b(?:BrowserWindow|WebContentsView|nodeIntegration|contextIsolation|webSecurity|webviewTag|commandLineSwitches|appendSwitch|appendArgument|onHeadersReceived|will-navigate|will-redirect|will-attach-webview|setWindowOpenHandler|setPermissionRequestHandler|setPermissionCheckHandler|setCertificateVerifyProc|certificate-error|WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS|WEBVIEW2_BROWSER_EXECUTABLE_FOLDER|WEBVIEW2_USER_DATA_FOLDER|WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS|CoreWebView2|assetProtocol|withGlobalTauri|scopeRedirects|WebViewBuilder|with_navigation_handler|with_new_window_req_handler|with_devtools|eframe::run_native|QtWebEngine|QWebEngineView|QWebEngineSettings|QWebEngineUrlSchemeHandler|QDataStream|LocalContentCanAccessRemoteUrls|QTWEBENGINE_DISABLE_SANDBOX|QTWEBENGINE_CHROMIUM_FLAGS|ignoreSslErrors)\b|\.starts_with\(\s*"(?:https?:\/\/[a-z0-9_-]+\.localhost|app:\/\/|tauri:\/\/|wails:\/\/)/,
  },
  {
    type: 'desktop_credential_or_storage',
    regex: /\b(?:safeStorage|getSelectedStorageBackend|CryptProtectData|ProtectedData\.Protect|CRYPTPROTECT_LOCAL_MACHINE|DataProtectionScope|SecItemAdd|SecItemCopyMatching|kSecUseDataProtectionKeychain|kSecAttrAccessible|plugin-store|tauri_plugin_store|keyring::Entry|ChainerBackend|java\.util\.prefs\.Preferences|arboard::Clipboard|PR_SET_DUMPABLE|RLIMIT_CORE|x-kde-passwordManagerHint|ExcludeClipboardContentFromMonitorProcessing|ConcealedType|WDA_EXCLUDEFROMCAPTURE)\b/,
  },
  {
    type: 'desktop_protocol_or_updater',
    regex: /\b(?:protocol\.handle|protocol\.registerSource|setAsDefaultProtocolClient|shell\.openExternal|shell\.openPath|ShellExecute(?:Ex)?[AW]?|NSWorkspace\.shared\.open|setSavePath|xdg-open|second-instance|open-url|moveToApplicationsFolder|setLoginItemSettings|autoUpdater|electron-updater|updateManifestPublicKey|allowDowngrades?|dangerousInsecureTransportProtocol|SUFeedURL|SUPublicEDKey|LSFileQuarantineEnabled|authorization_endpoint|open::that(?:_detached)?|webbrowser::open|self_update::backends|(?:astral_)?tokio_tar::Archive|ZipArchive::extract|ZipStreamReader::extract)\b|opener:allow-open-path/,
  },
  {
    type: 'desktop_os_sandbox_or_privilege',
    regex: /\b(?:FuseV1Options|EnableEmbeddedAsarIntegrityValidation|SetDefaultDllDirectories|LOAD_LIBRARY_SEARCH_SYSTEM32|ProcessImageLoadPolicy|FILE_FLAG_OPEN_REPARSE_POINT|GetFinalPathNameByHandleW|ImpersonateLoggedOnUser|CustomAction|SetWindowDisplayAffinity|SMAppService|SMJobBless|LaunchAgents|com\.apple\.security\.|allow_any|allow_inactive|libloading::Library::new|wasmtime::Engine|cap_std::fs::Dir|Command::new|ProcessStartInfo|OLLAMA_HOST|OLLAMA_ORIGINS|_MEIPASS|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|runFullTrust)\b|org\.a11y\.Bus/,
  },
];

function hasUnclosedTernaryBefore(lineText, matchIdx) {
  let quote = null;
  let escaped = false;
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let qMarks = 0;
  let colons = 0;
  for (let i = matchIdx - 1; i >= 0; i--) {
    const ch = lineText[i];
    if (quote) {
      if (ch === quote) {
        let bs = 0;
        for (let b = i - 1; b >= 0 && lineText[b] === '\\'; b--) bs++;
        if (bs % 2 === 0) quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === ')') {
      parenDepth++;
      continue;
    }
    if (ch === ']') {
      bracketDepth++;
      continue;
    }
    if (ch === '}') {
      braceDepth++;
      continue;
    }
    if (ch === '(') {
      if (parenDepth > 0) {
        parenDepth--;
        continue;
      }
      break;
    }
    if (ch === '[') {
      if (bracketDepth > 0) {
        bracketDepth--;
        continue;
      }
      break;
    }
    if (ch === '{') {
      if (braceDepth > 0) {
        braceDepth--;
        continue;
      }
      break;
    }
    if (parenDepth > 0 || bracketDepth > 0 || braceDepth > 0) continue;
    if (ch === ';' || ch === ',') break;
    if (ch === ':' && lineText[i - 1] !== ':' && lineText[i + 1] !== ':') {
      colons++;
    } else if (ch === '?') {
      const next = lineText[i + 1];
      const prev = lineText[i - 1];
      // Ignore optional chaining (?.) and nullish coalescing (??)
      if (next === '.' || next === '?' || prev === '?') continue;
      if (colons > 0) colons--;
      else qMarks++;
    }
  }
  return qMarks > 0;
}

function isNotTernaryColon(codeLines, idx, match) {
  if (!match[0].includes(':')) return true;
  return !hasUnclosedTernaryBefore(codeLines[idx], match.index);
}

function checkElectronCommandLineSwitches(codeLines, idx, match) {
  const line = codeLines[idx];
  if (hasUnclosedTernaryBefore(line, match.index)) return false;
  const before = line.slice(0, match.index).trim();
  if (/\b(?:interface|type)\b/.test(before)) return false;
  const after = line.slice(match.index + match[0].length).trim();
  // Skip TypeScript type annotations (string[], readonly string[], Array<string>) and empty arrays []
  if (/^(?:readonly\s+)?(?:string\s*\[\]|Array\s*<|unknown\b|any\b|\[\s*\](?:\s*[,;}\)]|$))/.test(after)) return false;
  return true;
}

function checkElectronCertErrorBypass(codeLines, idx, match, fileCtx) {
  const line = codeLines[idx];
  const matched = match[0];
  if (/setCertificateVerifyProc/.test(matched)) {
    // Check unconditional 0 approval in callback
    const end = Math.min(codeLines.length, idx + 8);
    const braceState = { depth: 0, sawOpen: false };
    for (let look = idx; look < end; look++) {
      const seg = look === idx ? codeLines[look].slice(match.index + matched.length) : codeLines[look];
      if (!seg.trim()) continue;
      if (/=>\s*0\b|\b[A-Za-z_$][A-Za-z0-9_$]*\s*\(\s*0\s*\)/.test(seg)) return true;
      updateBraceDepth(seg, braceState);
      if ((braceState.sawOpen && braceState.depth <= 0) || (!braceState.sawOpen && (braceState.depth < 0 || /;\s*$/.test(seg)))) {
        return false;
      }
    }
    return false;
  }

  // Must be attached to .on / .once / .addListener (avoids FP on plain event-name string arrays)
  const prefix = line.slice(Math.max(0, match.index - 40), match.index);
  if (!/\.(?:on|once|addListener|prependListener)\s*\(\s*$/.test(prefix)) return false;

  const cacheKey = `cert_miss:${idx}`;
  if (fileCtx && fileCtx.failedLookaheadLines.has(cacheKey)) return false;

  const tail = line.slice(match.index + matched.length);
  // Extract 6th callback parameter name if declared inline: (e, wc, u, err, cert, allowCb) =>
  let dynamicParam = null;
  const sigMatch = /^\s*,\s*(?:async\s+)?(?:function\s*[A-Za-z0-9_$]*\s*)?\(([^)\n]{1,256})\)/.exec(tail);
  if (sigMatch) {
    const params = sigMatch[1].split(',').map((p) => p.trim().replace(/^\.\.\./, '').split(/[:=\s]/)[0]).filter(Boolean);
    if (params.length >= 6 && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(params[5])) {
      dynamicParam = params[5];
    }
  }
  const cbNames = dynamicParam
    ? new RegExp(`\\b(?:${dynamicParam.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}|cb|callback)\\s*\\(\\s*true\\s*\\)`)
    : /\b(?:cb|callback|verify|done|allow|approve|accept|trust)\s*\(\s*true\s*\)/;

  const end = Math.min(codeLines.length, idx + 8);
  const braceState = { depth: 0, sawOpen: false };
  let stoppedEarly = false;
  let scannedChars = 0;
  for (let look = idx; look < end; look++) {
    const seg = look === idx ? tail : codeLines[look];
    if (!seg.trim()) continue;
    scannedChars += seg.length;
    if (scannedChars > 16384) break;
    if (cbNames.test(seg)) return true;
    updateBraceDepth(seg, braceState);
    if ((braceState.sawOpen && braceState.depth <= 0) || (!braceState.sawOpen && braceState.depth < 0)) {
      stoppedEarly = true;
      break;
    }
    if (look === idx && !braceState.sawOpen && /(?:;\s*$|(?:\}\s*\)|=>\s*[^{][^;]*\))\s*;?\s*$)/.test(seg)) {
      stoppedEarly = true;
      break;
    }
  }
  if (!stoppedEarly && !dynamicParam && fileCtx) fileCtx.failedLookaheadLines.add(cacheKey);
  return false;
}

function checkPolkitAllowAny(codeLines, idx, match) {
  const sameLineTail = codeLines[idx].slice(match.index + match[0].length);
  const closeOnSame = sameLineTail.indexOf('</allow_');
  if (closeOnSame >= 0) {
    return /^\s*yes\s*$/i.test(sameLineTail.slice(0, closeOnSame));
  }
  const chunks = [sameLineTail];
  for (let look = idx + 1; look < Math.min(codeLines.length, idx + 4); look++) {
    const seg = codeLines[look];
    const closeIdx = seg.indexOf('</allow_');
    if (closeIdx >= 0) {
      chunks.push(seg.slice(0, closeIdx));
      return /^\s*yes\s*$/i.test(chunks.join(' '));
    }
    chunks.push(seg);
  }
  return false;
}

function checkWebkitSandboxNotScrub(codeLines, idx, match) {
  const line = codeLines[idx];
  const before = line.slice(0, match.index);
  const after = line.slice(match.index + match[0].length);
  // Skip defensive scrubbing/clearing or explicitly disabling (= "0" / = false / = "")
  if (/\b(?:remove_var|unsetenv|unset|delete|del)\s*\(?\s*['"]?$/.test(before) || /\.(?:pop|delete|unset)\s*\(\s*['"]?$/.test(before)) {
    return false;
  }
  if (/^['"]?\s*(?:\]\s*)?(?:[:=]|,\s*)(?:['"]?\s*(?:0|false)\s*['"]?|""|''|\bNone\b|\bnull\b|\bundefined\b)(?=$|[\s,;}\)\]])/i.test(after)) {
    return false;
  }
  return true;
}

function checkLoopbackBind(codeLines, idx, match) {
  const matched = match[0];
  if (!/\.listen\s*\(\s*\{/.test(matched)) return true;
  // Multiline .listen({ host: '0.0.0.0', ... })
  const end = Math.min(codeLines.length, idx + 6);
  const braceState = { depth: 1, sawOpen: true };
  for (let look = idx; look < end; look++) {
    const seg = look === idx ? codeLines[look].slice(match.index + matched.length) : codeLines[look];
    if (/\b(?:host|hostname)\s*:\s*['"](?:0\.0\.0\.0|::)['"]/.test(seg)) return true;
    updateBraceDepth(seg, braceState);
    if (braceState.depth <= 0) return false;
  }
  return false;
}

function checkRustlsRingContext(codeLines, idx, match, fileCtx) {
  if (/rustls::/.test(match[0])) return true;
  if (fileCtx) {
    if (fileCtx.hasRustlsImport === undefined) {
      fileCtx.hasRustlsImport = codeLines.some((l) => l && /\brustls\b/.test(l));
    }
    return fileCtx.hasRustlsImport;
  }
  return codeLines.some((l) => l && /\brustls\b/.test(l));
}

function checkOllamaNotPassiveHeredoc(codeLines, idx, _match, fileCtx) {
  if (!fileCtx || (fileCtx.ext !== '.sh' && fileCtx.ext !== '.bash')) return true;
  const passive = getPassiveShellHeredocLines(codeLines, fileCtx);
  return !passive.has(idx);
}

const RED_FLAG_RULES = [
  {
    id: 'electron_node_integration',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /(?:(?:['"]nodeIntegration(?:InWorker|InSubFrames)?['"]|\bnodeIntegration(?:InWorker|InSubFrames)?)\s*:\s*true\b|\.\s*nodeIntegration(?:InWorker|InSubFrames)?\s*=\s*true\b)/,
    customCheck: isNotTernaryColon,
    message: 'Electron renderer enables nodeIntegration/nodeIntegrationInWorker/nodeIntegrationInSubFrames (must be false)',
  },
  {
    id: 'electron_context_isolation_false',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /(?:(?:['"]contextIsolation['"]|\bcontextIsolation)\s*:\s*false\b|\.\s*contextIsolation\s*=\s*false\b)/,
    customCheck: isNotTernaryColon,
    message: 'Electron disables contextIsolation (must be true)',
  },
  {
    id: 'electron_sandbox_false',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    requiresElectronContext: true,
    regex: /(?:(?:['"]sandbox['"]|\bsandbox)\s*:\s*false\b|\.\s*sandbox\s*=\s*false\b)/,
    customCheck: isNotTernaryColon,
    message: 'Electron disables Chromium renderer sandbox (must be true in webPreferences)',
  },
  {
    id: 'electron_web_security_false',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /(?:(?:['"]webSecurity['"]|\bwebSecurity)\s*:\s*false\b|\.\s*webSecurity\s*=\s*false\b)/,
    customCheck: isNotTernaryColon,
    message: 'Electron disables webSecurity / Same-Origin Policy (must be true)',
  },
  {
    id: 'electron_allow_insecure_content',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /(?:(?:['"]allowRunningInsecureContent['"]|\ballowRunningInsecureContent)\s*:\s*true\b|\.\s*allowRunningInsecureContent\s*=\s*true\b)/,
    customCheck: isNotTernaryColon,
    message: 'Electron enables allowRunningInsecureContent (permits mixed active HTTP content)',
  },
  {
    id: 'electron_webview_tag_enabled',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /(?:(?:['"]webviewTag['"]|\bwebviewTag)\s*:\s*true\b|\.\s*webviewTag\s*=\s*true\b)/,
    customCheck: isNotTernaryColon,
    message: 'Electron enables legacy <webview> tag (keep webviewTag: false)',
  },
  {
    id: 'electron_webprefs_command_line_switches',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    requiresElectronRepoOrContext: true,
    regex: /(?:(?:['"]commandLineSwitches['"]|\bcommandLineSwitches)\s*:|\.\s*commandLineSwitches\s*=\s*)/,
    customCheck: checkElectronCommandLineSwitches,
    message: 'Electron webPreferences sets undocumented commandLineSwitches (CVE-2026-34769 renderer sandbox risk)',
  },
  {
    id: 'electron_insecure_cli_switch',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\b(?:appendSwitch|appendArgument)\s*\(\s*['"`](?:--)?(?:ignore-certificate-errors|no-sandbox|disable-web-security|allow-running-insecure-content|disable-site-isolation-trials|allow-file-access-from-files|unsafely-treat-insecure-origin-as-secure|remote-allow-origins|remote-debugging-(?:port(?:=\d+)?|pipe))['"`]/,
    message: 'Electron appends security-weakening Chromium command-line switch/argument',
  },
  {
    id: 'electron_insecure_fuse',
    rule: 'DSK-13',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /FuseV1Options\.(?:RunAsNode|EnableNodeOptionsEnvironmentVariable|EnableNodeCliInspectArguments|GrantFileProtocolExtraPrivileges)\s*\]\s*(?::|=(?!=))\s*true\b|FuseV1Options\.(?:EnableEmbeddedAsarIntegrityValidation|OnlyLoadAppFromAsar|EnableCookieEncryption)\s*\]\s*(?::|=(?!=))\s*false\b/,
    message: 'Electron production Fuse config weakens binary/ASAR/cookie isolation (flip RunAsNode/NodeOptions/CliInspect/GrantFileProtocol false and ASAR/CookieEncryption fuses true)',
  },
  {
    id: 'electron_cert_error_bypass',
    rule: 'DSK-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /['"`]certificate-error['"`]|\bsetCertificateVerifyProc\s*\(/,
    customCheck: checkElectronCertErrorBypass,
    message: 'Electron certificate-error or setCertificateVerifyProc handler approves untrusted TLS certificate (verify dev-only !app.isPackaged guard in Pass 2)',
  },
  {
    id: 'tauri_csp_null',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /(?:['"]csp['"]|\bcsp)\s*:\s*null\b/,
    message: 'Tauri disables Content-Security-Policy ("csp": null)',
  },
  {
    id: 'tauri_csp_data_blob_script',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /(?:['"]csp['"]|\bcsp)\s*[:=]\s*(?:"[^"]*"|'[^']*')|(?:['"](?:script-src|default-src)['"]|\b(?:script-src|default-src))\s*[:=]\s*(?:"[^"]*"|'[^']*'|\[)/i,
    customCheck: (codeLines, idx, match, fileCtx) => checkTauriCspDataBlob(codeLines, idx, match, fileCtx),
    message: 'Tauri CSP script-src (or default-src fallback) includes data: or blob:, bypassing automatic CSP nonce hardening (CVE-2026-95626)',
  },
  {
    id: 'tauri_disable_asset_csp',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /(?:['"]dangerousDisableAssetCspModification['"]|\bdangerousDisableAssetCspModification)\s*[:=]\s*true\b/,
    message: 'Tauri disables asset CSP modification protection',
  },
  {
    id: 'tauri_updater_insecure_http',
    rule: 'DSK-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /(?:['"]dangerousInsecureTransportProtocol['"]|\bdangerousInsecureTransportProtocol)\s*[:=]\s*true\b/,
    message: 'Tauri updater permits insecure HTTP transport protocol',
  },
  {
    id: 'tauri_wildcard_asset_scope',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /(?:['"]scope['"]|\bscope)\s*[:=]\s*(?:\[|\{)/,
    customCheck: (codeLines, idx, match, fileCtx) => checkTauriWildcardAssetScope(codeLines, idx, match, fileCtx),
    message: 'Tauri assetProtocol/fs scope uses unrestricted wildcard "**"',
  },
  {
    id: 'tauri_capability_wildcard_scope',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => TAURI_CAP_RE.test(posixRel),
    regex: /(?:['"](?:path|url)['"]|\b(?:path|url))\s*[:=]\s*['"](?:\/?\*\*|file:\/\/\*\*|\*(?::\/\/\*{1,2})?|https?:\/\/\*{1,2})['"]|['"](?:shell:allow-open|fs:allow-read-file-all|fs:allow-write-file-all)['"]|(?:^|[\[,])\s*['"](?:\/?\*\*|file:\/\/\*\*|https?:\/\/\*{1,2})['"]/,
    customCheck: (codeLines, idx, match, fileCtx) => checkTauriCapabilityWildcard(codeLines, idx, match, fileCtx),
    message: 'Tauri capability grants wildcard filesystem/URL scope or legacy shell:allow-open (use narrow paths and tauri-plugin-opener)',
  },
  {
    id: 'tauri_capability_shell_interpreter',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => TAURI_CAP_RE.test(posixRel),
    regex: /(?:['"]cmd['"]|\bcmd)\s*[:=]\s*['"](?:\/(?:usr\/(?:local\/)?|opt\/homebrew\/)?bin\/|[A-Za-z]:\\\\(?:Windows\\\\System32\\\\(?:WindowsPowerShell\\\\v1\.0\\\\)?)?)?(?:sh|bash|zsh|dash|ash|fish|env|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|python3?(?:\.exe)?|node(?:\.exe)?|ruby(?:\.exe)?|perl(?:\.exe)?|deno(?:\.exe)?|bun(?:\.exe)?)['"]/i,
    message: 'Tauri capability exposes generic shell/script interpreter via shell:allow-execute (CVE-2026-17497)',
  },
  {
    id: 'tauri_updater_allow_downgrades',
    rule: 'DSK-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /(?:['"]allowDowngrades?['"]|\ballowDowngrades?)\s*(?::|=(?!=))\s*true\b/,
    customCheck: isNotTernaryColon,
    message: 'Updater config enables allowDowngrades/allowDowngrade (CVE-2026-95624 rollback risk)',
  },
  {
    id: 'windows_dpapi_local_machine',
    rule: 'DSK-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => NATIVE_WIN_EXTS.has(ext),
    regex: /\b(?:CRYPTPROTECT_LOCAL_MACHINE|DataProtectionScope\.LocalMachine)\b/,
    message: 'Windows DPAPI uses machine-wide scope (use per-user CurrentUser scope instead)',
  },
  {
    id: 'windows_uac_require_admin',
    rule: 'DSK-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.manifest',
    requiresWinManifestContent: true,
    regex: /level\s*=\s*["']requireAdministrator["']/,
    message: 'Windows app manifest requests requireAdministrator (run desktop apps asInvoker)',
  },
  {
    id: 'dotnet_tls_cert_bypass',
    rule: 'DSK-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.cs',
    regex:
      /\bDangerousAcceptAnyServerCertificateValidator\b|\b(?:ServerCertificate(?:Custom)?ValidationCallback|RemoteCertificateValidationCallback)\s*(?:\+?=)\s*(?:(?:\([^)\n]{0,256}\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>\s*(?:true\b|\{\s*return\s+true\s*;\s*\})|delegate\s*(?:\([^)\n]{0,256}\))?\s*\{\s*return\s+true\s*;\s*\})/,
    message: '.NET desktop HTTP client disables TLS certificate validation (DangerousAcceptAnyServerCertificateValidator or unconditional true callback)',
  },
  {
    id: 'dotnet_unsafe_deserialization',
    rule: 'DSK-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.cs',
    regex: /\b(?:new\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\s*\(|(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*new\s*\(|new\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)*JavaScriptSerializer\s*\(\s*new\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)*SimpleTypeResolver\s*\(|TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b)/,
    message: '.NET desktop uses unsafe polymorphic/binary deserializer (use System.Text.Json with strict DTOs or allowlisted ISerializationBinder)',
  },
  {
    id: 'macos_dangerous_entitlement',
    rule: 'DSK-15',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => (ext === '.entitlements' || ext === '.plist') && !IOS_PATH_RE.test(posixRel),
    regex: /com\.apple\.security\.(?:get-task-allow|cs\.debugger|cs\.disable-library-validation|cs\.allow-dyld-environment-variables)/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'macOS release entitlements enable dangerous hardened-runtime weakening flag',
  },
  {
    id: 'macos_ats_arbitrary_loads',
    rule: 'DSK-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => ext === '.plist' && !IOS_PATH_RE.test(posixRel),
    regex: /<key>\s*(?:NSAllowsArbitraryLoads(?:InWebContent)?|NS(?:ThirdParty)?ExceptionAllowsInsecureHTTPLoads)\s*<\/key>/i,
    nextLineRegex: /<true\s*\/>/i,
    message: 'macOS Info.plist disables App Transport Security (NSAllowsArbitraryLoads* / insecure HTTP exception = true)',
  },
  {
    id: 'macos_sparkle_http_feed',
    rule: 'DSK-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => ext === '.plist' && !IOS_PATH_RE.test(posixRel),
    regex: /<key>\s*SUFeedURL\s*<\/key>/i,
    nextLineRegex: /<string>\s*http:\/\//i,
    message: 'macOS Sparkle SUFeedURL uses plain HTTP instead of HTTPS',
  },
  {
    id: 'macos_keychain_accessible_always',
    rule: 'DSK-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => (ext === '.swift' || ext === '.m' || ext === '.mm') && !IOS_PATH_RE.test(posixRel),
    regex: /\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b/,
    message: 'macOS Keychain item uses deprecated kSecAttrAccessibleAlways* (use AfterFirstUnlockThisDeviceOnly or WhenUnlockedThisDeviceOnly)',
  },
  {
    id: 'linux_flatpak_sandbox_hole',
    rule: 'DSK-14',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => FLATPAK_MANIFEST_RE.test(posixRel) || REVERSE_DNS_FLATPAK_RE.test(base),
    requiresFlatpakContent: true,
    regex: /--(?:filesystem=(?:host(?:-os|-etc)?|home|xdg-config(?:\/autostart)?|\/|~)|socket=(?:session|system)-bus|allow=devel|device=all|talk-name=org\.freedesktop\.(?:Flatpak|systemd1|secrets|DBus))(?=$|[\s'",:\]})])/,
    message: 'Flatpak manifest opens broad sandbox escape or keyring hole (prefer XDG Desktop Portals)',
  },
  {
    id: 'linux_snap_classic_confinement',
    rule: 'DSK-14',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'snapcraft.yaml',
    regex: /^\s*confinement\s*:\s*["']?(?:classic|devmode)["']?(?:\s|$)/,
    message: 'Snapcraft manifest uses classic/devmode confinement (disables strict Snap sandbox)',
  },
  {
    id: 'linux_polkit_allow_any_yes',
    rule: 'DSK-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.policy',
    regex: /<allow_(?:any|inactive)>/,
    customCheck: checkPolkitAllowAny,
    message: 'Polkit policy grants privileged action without auth (<allow_any>/<allow_inactive> yes)',
  },
  {
    id: 'linux_desktop_exec_unsafe',
    rule: 'DSK-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.desktop',
    regex: /^\s*Exec\s*=\s*(.+)$/,
    customCheck: (codeLines, idx, match) => checkDesktopExecUnsafe(match[1]),
    message: 'Linux .desktop Exec disables sandbox, wraps URI field code in shell, quotes %u/%f, or passes %u/%U without a -- end-of-options delimiter',
  },
  {
    id: 'linux_webkit_disable_sandbox',
    rule: 'DSK-14',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base, posixRel) =>
      CODE_EXTS.has(ext) ||
      ext === '.sh' ||
      ext === '.bash' ||
      (base.startsWith('.env') && !ENV_TEMPLATE_FILE_RE.test(base)) ||
      FLATPAK_MANIFEST_RE.test(posixRel) ||
      REVERSE_DNS_FLATPAK_RE.test(base) ||
      base === 'snapcraft.yaml',
    regex: /\bWEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS\b/,
    customCheck: checkWebkitSandboxNotScrub,
    message: 'Disables WebKitGTK renderer sandbox via WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS',
  },
  {
    id: 'desktop_loopback_bind_all_interfaces',
    rule: 'DSK-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs' || JS_TS_EXTS.has(ext),
    requiresElectronRepoOrContext: true,
    regex: /\b(?:TcpListener::bind|Server::http)\s*\(\s*(?:"(?:0\.0\.0\.0|\[::\]):|\(\s*(?:\[\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*\]|Ipv[46]Addr::UNSPECIFIED))|\.listen\s*\((?:[^)\n]{0,512}['"](?:0\.0\.0\.0|::)['"]|\s*\{)/,
    customCheck: checkLoopbackBind,
    message: 'Desktop local helper/OAuth server binds to 0.0.0.0 / :: instead of loopback 127.0.0.1 / ::1',
  },
  {
    id: 'rust_desktop_tls_invalid_certs',
    rule: 'DSK-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/,
    message: 'Rust desktop HTTP client disables TLS certificate/hostname validation',
  },
  {
    id: 'rust_desktop_command_shell',
    rule: 'DSK-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\bCommand::new\s*\(\s*(?:r#*)?"(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)"#*\s*\)/i,
    message: 'Rust desktop Command::new() invokes a shell interpreter (pass binary and args directly with -- delimiter)',
  },
  {
    id: 'rust_desktop_rustls_ring',
    rule: 'DSK-12',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\b(?:rustls::crypto::)?ring::default_provider\s*\(/,
    customCheck: checkRustlsRingContext,
    message: 'Rust desktop app selects deprecated rustls ring crypto provider (lacks hybrid PQC; triage as HARDENING toward aws-lc-rs unless constrained by CMake/NASM-free targets)',
  },
  {
    id: 'rust_desktop_rkyv_unchecked',
    rule: 'DSK-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked(?:_mut)?\s*(?:::<[^(\n]{1,256}>)?\s*\(/,
    message: 'Unchecked rkyv deserialization on desktop boundary (use checked rkyv::access / from_bytes with bytecheck on untrusted bytes)',
  },
  {
    id: 'rust_desktop_unbounded_bincode',
    rule: 'DSK-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\bbincode::deserialize(?:_from)?\s*(?:::<[^(\n]{1,256}>)?\s*\(/,
    message: 'Unbounded/unmaintained bincode::deserialize() on desktop boundary (migrate to bounded postcard/prost or checked rkyv)',
  },
  {
    id: 'rust_desktop_tokio_tar',
    rule: 'DSK-12',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\b(?:astral_)?tokio_tar::(?:Archive\b|\{)|\buse\s+(?:astral_)?tokio_tar::/,
    message: 'Abandoned/unmaintained tokio-tar / astral-tokio-tar archive extractor (RUSTSEC-2025-0111 / RUSTSEC-2026-0440; use patched sync tar inside spawn_blocking)',
  },
  {
    id: 'desktop_ollama_unauthenticated_exposure',
    rule: 'DSK-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => CODE_EXTS.has(ext) || isOllamaConfigFile(ext, base),
    regex:
      /(?:(?:['"]OLLAMA_HOST['"](?:\s*\])?|\bOLLAMA_HOST)\s*[:=]\s*|\b(?:env|Setenv|setenv|set_var|SetEnvironmentVariable|setdefault)\s*\(\s*['"]OLLAMA_HOST['"]\s*,\s*)['"]?(?:https?:\/\/)?(?:(?:0\.0\.0\.0|\[::\]|::)(?::\d+)?|:\d+)\/?['"]?(?=$|[\s,;}\)\]])|(?:(?:['"]OLLAMA_ORIGINS['"](?:\s*\])?|\bOLLAMA_ORIGINS)\s*[:=]\s*|\b(?:env|Setenv|setenv|set_var|SetEnvironmentVariable|setdefault)\s*\(\s*['"]OLLAMA_ORIGINS['"]\s*,\s*)(?:['"](?:[^'"\n]{0,1024},)?\s*(?:https?:\/\/)?\*(?=\s*(?:,|['"]))|(?:[^\s'"\n;]{0,512},)?(?:https?:\/\/)?\*(?=$|[\s,;}\)\]]))/,
    customCheck: checkOllamaNotPassiveHeredoc,
    message: 'Local AI Ollama daemon exposed on 0.0.0.0/:: (OLLAMA_HOST) or wildcard CORS (OLLAMA_ORIGINS=*) without authentication',
  },
  {
    id: 'qt_webengine_insecure_setting',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) =>
      ext === '.cpp' ||
      ext === '.cc' ||
      ext === '.cxx' ||
      ext === '.c' ||
      ext === '.h' ||
      ext === '.hpp' ||
      ext === '.hxx' ||
      ext === '.py' ||
      ext === '.qml' ||
      ext === '.sh' ||
      ext === '.bash' ||
      ext === '.desktop' ||
      (base.startsWith('.env') && !ENV_TEMPLATE_FILE_RE.test(base)),
    regex:
      /(?:['"]QTWEBENGINE_DISABLE_SANDBOX['"](?:\s*\])?|\bQTWEBENGINE_DISABLE_SANDBOX)\s*[:=]\s*['"]?1['"]?(?=\s*(?:[,;}\)\]]|$))|\b(?:qputenv|setenv|_putenv_s|setdefault|insert|setValue)\s*\(\s*['"]QTWEBENGINE_DISABLE_SANDBOX['"]\s*,\s*(?:(?:QByteArray(?:Literal)?|QStringLiteral)\s*\(\s*)?['"]1['"]\s*\)?\s*(?:,|\))|(?:['"]QTWEBENGINE_CHROMIUM_FLAGS['"]|\bQTWEBENGINE_CHROMIUM_FLAGS)[^\n]{0,256}(?:--no-sandbox|--disable-web-security|--allow-running-insecure-content)|\bLocalContentCanAccess(?:Remote|File)Urls\s*,\s*(?:true|True)\b|\blocalContentCanAccess(?:Remote|File)Urls\s*[:=]\s*true\b/,
    message: 'QtWebEngine disables Chromium sandbox (QTWEBENGINE_DISABLE_SANDBOX=1 / QTWEBENGINE_CHROMIUM_FLAGS) or enables LocalContentCanAccessRemoteUrls/FileUrls',
  },
];

for (const rf of RED_FLAG_RULES) {
  const matchFlags = rf.regex.flags.includes('g') ? rf.regex.flags : `${rf.regex.flags}g`;
  rf._globalRegex = new RegExp(rf.regex.source, matchFlags);
}

function checkDesktopExecUnsafe(execValue) {
  if (!execValue) return false;
  if (/(?:--no-sandbox|\b(?:sh|bash|zsh|dash|ash)\s+-[a-zA-Z]*c\b.*%[uUfF]|["']%[uUfF]["'])/.test(execValue)) {
    return true;
  }
  const tokens = execValue.trim().split(/\s+/);
  const dashIdx = tokens.indexOf('--');
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i] === '%u' || tokens[i] === '%U') {
      if (dashIdx < 0 || i < dashIdx) return true;
    }
  }
  return false;
}

function readJsRegexLiteralEnd(src, startIdx, budgetRef = null) {
  if (src[startIdx] !== '/' || src[startIdx + 1] === '/' || src[startIdx + 1] === '*') return -1;
  let inClass = false;
  let escaped = false;
  for (let j = startIdx + 1; j < src.length; j++) {
    if (budgetRef) {
      if (budgetRef.remaining <= 0) return -1;
      budgetRef.remaining--;
    }
    const ch = src[j];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '[' && !inClass) {
      inClass = true;
      continue;
    }
    if (ch === ']' && inClass) {
      inClass = false;
      continue;
    }
    if (ch === '/' && !inClass) {
      let end = j + 1;
      while (end < src.length && /[a-z]/i.test(src[end])) end++;
      return end;
    }
  }
  return -1;
}

function checkTauriCspDataBlob(codeLines, idx, match, fileCtx) {
  const matched = match[0];
  if (/^['"]?csp['"]?\s*[:=]/i.test(matched)) {
    const quoteChar = matched.endsWith("'") ? "'" : '"';
    const segRe = quoteChar === '"' ? /script-src[^";]*(?:\bdata:|\bblob:)/i : /script-src[^';]*(?:\bdata:|\bblob:)/i;
    const defRe = quoteChar === '"' ? /default-src[^";]*(?:\bdata:|\bblob:)/i : /default-src[^';]*(?:\bdata:|\bblob:)/i;
    if (/script-src/i.test(matched)) {
      return segRe.test(matched);
    }
    return defRe.test(matched);
  }
  const isDefaultSrc = /^['"]?default-src/i.test(matched);
  if (isDefaultSrc) {
    let scriptSrcLines = fileCtx && fileCtx.scriptSrcLines;
    if (!scriptSrcLines) {
      scriptSrcLines = [];
      for (let k = 0; k < codeLines.length; k++) {
        if (/(?:['"]script-src['"]|\bscript-src)\s*[:=]/i.test(codeLines[k])) {
          scriptSrcLines.push(k);
        }
      }
      if (fileCtx) fileCtx.scriptSrcLines = scriptSrcLines;
    }
    // Binary search for any script-src line within [idx - 15, idx + 15]
    let lo = 0;
    let hi = scriptSrcLines.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const v = scriptSrcLines[mid];
      if (v < idx - 15) lo = mid + 1;
      else if (v > idx + 15) hi = mid - 1;
      else return false;
    }
  }
  if (!matched.endsWith('[')) {
    return /(?:\bdata:|\bblob:)/i.test(matched);
  }
  const dataBlobItemRe = /(?:"[^"]*(?:\bdata:|\bblob:)[^"]*"|'[^']*(?:\bdata:|\bblob:)[^']*')/i;
  const line = codeLines[idx];
  const afterOpen = match.index + matched.length;
  const closeOnSame = line.indexOf(']', afterOpen);
  if (closeOnSame >= 0) {
    const seg = line.slice(afterOpen, closeOnSame);
    return dataBlobItemRe.test(seg);
  }
  // Unclosed '[' on this line: check remainder of line, then memoized lookahead of next 11 lines
  const tail = line.slice(afterOpen);
  if (dataBlobItemRe.test(tail)) return true;
  if (fileCtx && fileCtx.cspFollowCache.has(idx)) {
    return fileCtx.cspFollowCache.get(idx);
  }
  let found = false;
  for (let look = idx + 1; look < Math.min(codeLines.length, idx + 12); look++) {
    const seg = codeLines[look];
    const closePos = seg.indexOf(']');
    const checkPart = closePos >= 0 ? seg.slice(0, closePos) : seg;
    if (dataBlobItemRe.test(checkPart)) {
      found = true;
      break;
    }
    if (closePos >= 0) break;
  }
  if (fileCtx) fileCtx.cspFollowCache.set(idx, found);
  return found;
}

function checkTauriWildcardAssetScope(codeLines, idx, match, fileCtx) {
  const matched = match[0];
  const line = codeLines[idx];
  const afterOpen = match.index + matched.length;
  const isObjectScope = matched.endsWith('{');
  const closeChar = isObjectScope ? '}' : ']';

  if (!isObjectScope) {
    const closeOnSame = line.indexOf(']', afterOpen);
    if (closeOnSame >= 0) {
      return /['"]\/?\*\*['"]/.test(line.slice(afterOpen, closeOnSame));
    }
    if (/['"]\/?\*\*['"]/.test(line.slice(afterOpen))) return true;
    const cacheKey = `scope_arr:${idx}`;
    if (fileCtx && fileCtx.scopeFollowCache.has(cacheKey)) {
      return fileCtx.scopeFollowCache.get(cacheKey);
    }
    let found = false;
    for (let look = idx + 1; look < Math.min(codeLines.length, idx + 12); look++) {
      const seg = codeLines[look];
      const closePos = seg.indexOf(']');
      const checkPart = closePos >= 0 ? seg.slice(0, closePos) : seg;
      if (/['"]\/?\*\*['"]/.test(checkPart)) {
        found = true;
        break;
      }
      if (closePos >= 0) break;
    }
    if (fileCtx) fileCtx.scopeFollowCache.set(cacheKey, found);
    return found;
  }

  // Tauri v2 object form: "scope": { "allow": ["**"], "deny": [...] }
  let body = line.slice(afterOpen);
  const closeOnSame = body.indexOf(closeChar);
  if (closeOnSame >= 0) {
    body = body.slice(0, closeOnSame);
  } else {
    const cacheKey = `scope_obj:${idx}`;
    if (fileCtx && fileCtx.scopeFollowCache.has(cacheKey)) {
      return fileCtx.scopeFollowCache.get(cacheKey);
    }
    const parts = [body];
    let depth = 1;
    let totalChars = body.length;
    for (let look = idx + 1; look < Math.min(codeLines.length, idx + 20) && depth > 0 && totalChars < 8192; look++) {
      const seg = codeLines[look];
      totalChars += seg.length;
      for (let c = 0; c < seg.length; c++) {
        if (seg[c] === '{') depth++;
        else if (seg[c] === '}') {
          depth--;
          if (depth === 0) {
            parts.push(seg.slice(0, c));
            break;
          }
        }
      }
      if (depth > 0) parts.push(seg);
    }
    body = parts.join('\n');
    const allowM = /(?:['"]allow['"]|\ballow)\s*[:=]\s*\[([^\]]{0,2048})\]/.exec(body);
    const hit = Boolean(allowM && /['"]\/?\*\*['"]/.test(allowM[1]));
    if (fileCtx) fileCtx.scopeFollowCache.set(cacheKey, hit);
    return hit;
  }
  const allowM = /(?:['"]allow['"]|\ballow)\s*[:=]\s*\[([^\]]{0,2048})\]/.exec(body);
  return Boolean(allowM && /['"]\/?\*\*['"]/.test(allowM[1]));
}

function buildTauriCapIndex(codeLines) {
  const lineStarts = new Array(codeLines.length);
  let offset = 0;
  for (let i = 0; i < codeLines.length; i++) {
    lineStarts[i] = offset;
    offset += codeLines[i].length + 1;
  }
  const allowDenyArrays = [];
  const objects = [];
  const stack = [];
  let inString = false;
  let strEsc = false;
  let strBuf = '';
  let lastString = null;

  for (let lineIdx = 0; lineIdx < codeLines.length; lineIdx++) {
    const line = codeLines[lineIdx];
    const baseOff = lineStarts[lineIdx];
    for (let col = 0; col < line.length; col++) {
      const ch = line[col];
      const absOff = baseOff + col;
      if (inString) {
        if (strEsc) {
          strEsc = false;
          if (strBuf.length < 128) strBuf += ch;
        } else if (ch === '\\') {
          strEsc = true;
        } else if (ch === '"') {
          inString = false;
          const top = stack.length > 0 ? stack[stack.length - 1] : null;
          if (top && top.type === 'obj' && top.awaitingValueFor === 'identifier') {
            top.identifier = strBuf;
            top.awaitingValueFor = null;
          } else {
            lastString = strBuf;
          }
        } else if (strBuf.length < 128) {
          strBuf += ch;
        }
        continue;
      }
      if (ch === '"') {
        inString = true;
        strEsc = false;
        strBuf = '';
        continue;
      }
      if (ch === ' ' || ch === '\t') continue;
      const top = stack.length > 0 ? stack[stack.length - 1] : null;
      if (ch === ':') {
        if (top && top.type === 'obj' && lastString !== null) {
          top.awaitingValueFor = lastString;
          lastString = null;
        }
        continue;
      }
      if (ch === '{') {
        if (top && top.type === 'obj') top.awaitingValueFor = null;
        const obj = { type: 'obj', startOffset: absOff, endOffset: Infinity, identifier: null, awaitingValueFor: null };
        objects.push(obj);
        stack.push(obj);
        lastString = null;
        continue;
      }
      if (ch === '[') {
        const key = top && top.type === 'obj' ? top.awaitingValueFor : null;
        if (top && top.type === 'obj') top.awaitingValueFor = null;
        const arrayKind = key === 'allow' || key === 'deny' ? key : null;
        const arr = {
          type: 'arr',
          arrayKind,
          parentObj: top && top.type === 'obj' ? top : null,
          startOffset: absOff,
          endOffset: Infinity,
        };
        if (arrayKind) allowDenyArrays.push(arr);
        stack.push(arr);
        lastString = null;
        continue;
      }
      if (ch === '}' || ch === ']') {
        lastString = null;
        if (stack.length > 0) {
          const expected = ch === '}' ? 'obj' : 'arr';
          for (let s = stack.length - 1; s >= 0; s--) {
            if (stack[s].type === expected) {
              stack[s].endOffset = absOff;
              stack.length = s;
              break;
            }
          }
        }
        continue;
      }
      if (ch === ',') {
        lastString = null;
        if (top && top.type === 'obj') top.awaitingValueFor = null;
        continue;
      }
      // Primitive token (number/bool/null) clears pending key value expectation
      if (top && top.type === 'obj' && top.awaitingValueFor) {
        top.awaitingValueFor = null;
      }
      lastString = null;
    }
  }
  return { lineStarts, allowDenyArrays, objects };
}

function findInnermostSpan(spans, absOff) {
  if (!spans || spans.length === 0) return null;
  // Binary search for rightmost span with startOffset <= absOff
  let lo = 0;
  let hi = spans.length - 1;
  let pos = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (spans[mid].startOffset <= absOff) {
      pos = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  for (let i = pos; i >= 0; i--) {
    const s = spans[i];
    if (absOff <= s.endOffset) return s;
    // If span ended far before and no outer span contains absOff, keep scanning bounded ancestors
    if (pos - i > 64) break;
  }
  // Fallback linear scan only if heavily nested (still tiny because allowDenyArrays.length is bounded)
  for (let i = pos - 65; i >= 0; i--) {
    if (absOff <= spans[i].endOffset) return spans[i];
  }
  return null;
}

function checkTauriTomlCapWildcard(codeLines, idx, match) {
  const matched = match[0];
  // Inspect enclosing [[permissions.*]] or allow/deny key on same/preceding TOML lines
  let kind = null;
  let identifier = null;
  for (let k = idx; k >= Math.max(0, idx - 60); k--) {
    const t = codeLines[k].trim();
    if (!t) continue;
    if (!kind) {
      if (/\bdeny\s*=\s*\[/.test(t) || /^\[\[permissions\.deny\]\]/i.test(t)) kind = 'deny';
      else if (/\ballow\s*=\s*\[/.test(t) || /^\[\[permissions\.allow\]\]/i.test(t)) kind = 'allow';
    }
    const idM = /^identifier\s*=\s*['"]([^'"]+)['"]/.exec(t);
    if (idM && !identifier) identifier = idM[1];
    if (/^\[\[permissions\]\]/i.test(t)) break;
  }
  if (kind === 'deny') return false;
  if (!/(?:path|url)\s*=/.test(matched) && kind !== 'allow') return false;
  if (/['"]https:\/\/\*{1,2}['"]/.test(matched) && identifier === 'opener:allow-open-url') return false;
  return true;
}

function checkTauriCapabilityWildcard(codeLines, idx, match, fileCtx) {
  const matched = match[0];
  if (/['"](?:shell:allow-open|fs:allow-read-file-all|fs:allow-write-file-all)['"]/.test(matched)) {
    return true;
  }
  if (fileCtx && fileCtx.ext === '.toml') {
    return checkTauriTomlCapWildcard(codeLines, idx, match);
  }
  let capIndex = fileCtx && fileCtx.tauriCapIndex;
  if (!capIndex) {
    capIndex = buildTauriCapIndex(codeLines);
    if (fileCtx) fileCtx.tauriCapIndex = capIndex;
  }
  const quotePos = match[0].indexOf('"') >= 0 ? match[0].indexOf('"') : match[0].indexOf("'");
  const absOff = capIndex.lineStarts[idx] + match.index + Math.max(0, quotePos);
  const enclosingArr = findInnermostSpan(capIndex.allowDenyArrays, absOff);
  if (enclosingArr && enclosingArr.arrayKind === 'deny') return false;
  if (!/(?:['"](?:path|url)['"]|\b(?:path|url))\s*[:=]/.test(matched) && (!enclosingArr || enclosingArr.arrayKind !== 'allow')) {
    return false;
  }
  if (/['"]https:\/\/\*{1,2}['"]/.test(matched)) {
    let identifier = enclosingArr && enclosingArr.parentObj ? enclosingArr.parentObj.identifier : null;
    if (!identifier) {
      const obj = findInnermostSpan(capIndex.objects, absOff);
      if (obj) identifier = obj.identifier;
    }
    if (identifier === 'opener:allow-open-url') return false;
  }
  return true;
}

function maskMultilineXmlComments(lines) {
  let inXmlComment = false;
  let inCdata = false;
  return lines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (inXmlComment) {
        const end = lineText.indexOf('-->');
        if (end >= 0) {
          inXmlComment = false;
          return lineText.slice(end + 3);
        }
        return '';
      }
      if (inCdata) {
        const end = lineText.indexOf(']]>');
        if (end >= 0) inCdata = false;
      }
      return lineText;
    }
    if (!inXmlComment && !inCdata && !lineText.includes('<!--') && !lineText.includes('<![CDATA[')) return lineText;
    const out = [];
    let quote = null;
    let i = 0;
    while (i < lineText.length) {
      if (inXmlComment) {
        const end = lineText.indexOf('-->', i);
        if (end < 0) break;
        inXmlComment = false;
        out.push(' ');
        i = end + 3;
        continue;
      }
      if (inCdata) {
        const end = lineText.indexOf(']]>', i);
        if (end < 0) {
          out.push(lineText.slice(i));
          break;
        }
        out.push(lineText.slice(i, end + 3));
        inCdata = false;
        i = end + 3;
        continue;
      }
      const ch = lineText[i];
      if (quote) {
        out.push(ch);
        if (ch === quote) quote = null;
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        out.push(ch);
        i++;
        continue;
      }
      if (lineText.startsWith('<![CDATA[', i)) {
        inCdata = true;
        out.push('<![CDATA[');
        i += 9;
        continue;
      }
      if (lineText.startsWith('<!--', i)) {
        inXmlComment = true;
        i += 4;
        continue;
      }
      out.push(ch);
      i++;
    }
    return out.join('');
  });
}

function maskPythonDocstrings(lines) {
  let docDelim = null;
  return lines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (docDelim) {
        const end = lineText.indexOf(docDelim);
        if (end >= 0) {
          docDelim = null;
          return lineText.slice(end + 3);
        }
        return '';
      }
      return lineText;
    }
    if (docDelim) {
      const end = lineText.indexOf(docDelim);
      if (end < 0) return '';
      docDelim = null;
      return lineText.slice(end + 3);
    }
    const m = /^\s*(?:[rRuUbBfF]{0,2})("""|''')/.exec(lineText);
    if (!m) return lineText;
    const delim = m[1];
    const openEnd = m.index + m[0].length;
    const closeIdx = lineText.indexOf(delim, openEnd);
    if (closeIdx >= 0) {
      const after = lineText.slice(closeIdx + 3).trim();
      // Only mask standalone statement docstrings (not concatenated expressions)
      if (!after || after.startsWith('#')) return '';
      return lineText;
    }
    docDelim = delim;
    return '';
  });
}

function maskMultilineBlockComments(lines, ext) {
  let blockDepth = 0;
  let inBacktick = false;
  let inCsVerbatim = false;
  let rustRawHashes = -1;
  let swiftRawHashes = -1;
  let tripleQuoteCount = 0;
  let cppRawEnd = null;
  const nestedBlocks = ext === '.rs' || ext === '.swift';
  const supportsBacktick = BACKTICK_MULTILINE_EXTS.has(ext);
  const supportsJsRegex = JS_TS_EXTS.has(ext);
  const goRawBacktick = ext === '.go';
  const isCpp = ext === '.c' || ext === '.cc' || ext === '.cpp' || ext === '.cxx' || ext === '.h' || ext === '.hpp' || ext === '.hxx';
  const isRust = ext === '.rs';
  const isSwift = ext === '.swift';
  const isCs = ext === '.cs';
  const isDart = ext === '.dart';
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';

  return lines.map((lineText) => {
    const startedInMultilineStr =
      inBacktick || inCsVerbatim || rustRawHashes >= 0 || swiftRawHashes >= 0 || tripleQuoteCount > 0 || cppRawEnd !== null;
    if (lineText.length > MAX_LINE_LENGTH) {
      if (blockDepth > 0) {
        const end = lineText.indexOf('*/');
        if (end >= 0) {
          blockDepth = Math.max(0, blockDepth - 1);
          return blockDepth === 0 ? lineText.slice(end + 2) : '';
        }
        return '';
      }
      if (inBacktick && lineText.includes('`')) inBacktick = false;
      if (inCsVerbatim && lineText.includes('"')) inCsVerbatim = false;
      if (rustRawHashes >= 0 && lineText.includes(`"${'#'.repeat(rustRawHashes)}`)) rustRawHashes = -1;
      if (swiftRawHashes >= 0 && lineText.includes(`"${'#'.repeat(swiftRawHashes)}`)) swiftRawHashes = -1;
      if (tripleQuoteCount > 0 && lineText.includes('"'.repeat(tripleQuoteCount))) tripleQuoteCount = 0;
      if (cppRawEnd !== null && lineText.includes(cppRawEnd)) cppRawEnd = null;
      return lineText;
    }
    if (
      blockDepth === 0 &&
      !startedInMultilineStr &&
      !lineText.includes('/*') &&
      !(supportsBacktick && lineText.includes('`')) &&
      !(isCs && (lineText.includes('@') || lineText.includes('"""'))) &&
      !(isRust && lineText.includes('r')) &&
      !(isSwift && (lineText.includes('#"') || lineText.includes('"""'))) &&
      !(isCpp && lineText.includes('R"')) &&
      !(isDart && (lineText.includes("r'") || lineText.includes('r"')))
    ) {
      return lineText;
    }
    const out = [];
    let quote = null;
    let dartRaw = false;
    let escaped = false;
    let prevTokenType = 'op';
    const regexBudget = { remaining: lineText.length };
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (blockDepth > 0) {
        if (nestedBlocks && ch === '/' && lineText[i + 1] === '*') {
          blockDepth++;
          i++;
        } else if (ch === '*' && lineText[i + 1] === '/') {
          blockDepth--;
          if (blockDepth === 0) out.push(' ');
          i++;
        }
        continue;
      }
      if (cppRawEnd !== null) {
        if (lineText.startsWith(cppRawEnd, i)) {
          out.push(cppRawEnd);
          i += cppRawEnd.length - 1;
          cppRawEnd = null;
          continue;
        }
        out.push(ch);
        continue;
      }
      if (rustRawHashes >= 0) {
        const closer = `"${'#'.repeat(rustRawHashes)}`;
        if (lineText.startsWith(closer, i)) {
          out.push(closer);
          i += closer.length - 1;
          rustRawHashes = -1;
          continue;
        }
        out.push(ch);
        continue;
      }
      if (swiftRawHashes >= 0) {
        const closer = `"${'#'.repeat(swiftRawHashes)}`;
        if (lineText.startsWith(closer, i)) {
          out.push(closer);
          i += closer.length - 1;
          swiftRawHashes = -1;
          continue;
        }
        out.push(ch);
        continue;
      }
      if (tripleQuoteCount > 0) {
        const closer = '"'.repeat(tripleQuoteCount);
        if (lineText.startsWith(closer, i)) {
          out.push(closer);
          i += closer.length - 1;
          tripleQuoteCount = 0;
          continue;
        }
        out.push(ch);
        continue;
      }
      if (inBacktick) {
        out.push(ch);
        if (goRawBacktick) {
          if (ch === '`') {
            inBacktick = false;
            prevTokenType = 'value';
          }
        } else if (escaped) {
          escaped = false;
        } else if (ch === '\\') {
          escaped = true;
        } else if (ch === '`') {
          inBacktick = false;
          prevTokenType = 'value';
        }
        continue;
      }
      if (inCsVerbatim) {
        out.push(ch);
        if (ch === '"' && lineText[i + 1] === '"') {
          out.push('"');
          i++;
        } else if (ch === '"') {
          inCsVerbatim = false;
        }
        continue;
      }
      if (quote) {
        out.push(ch);
        if (dartRaw) {
          if (ch === quote) {
            quote = null;
            dartRaw = false;
          }
        } else if (escaped) {
          escaped = false;
        } else if (ch === '\\') {
          escaped = true;
        } else if (ch === quote) {
          quote = null;
          prevTokenType = 'value';
        }
        continue;
      }
      // Rust raw strings: r"...", r#"..."#, br#"..."#
      if (isRust && (ch === 'r' || (ch === 'b' && lineText[i + 1] === 'r'))) {
        const prevCh = i > 0 ? lineText[i - 1] : '';
        if (!/[A-Za-z0-9_]/.test(prevCh)) {
          let j = ch === 'b' ? i + 2 : i + 1;
          let hashes = 0;
          while (j < lineText.length && lineText[j] === '#') {
            hashes++;
            j++;
          }
          if (lineText[j] === '"') {
            out.push(lineText.slice(i, j + 1));
            rustRawHashes = hashes;
            i = j;
            continue;
          }
        }
      }
      // Swift raw strings: #"..."#, ##"..."##
      if (isSwift && ch === '#') {
        let j = i;
        let hashes = 0;
        while (j < lineText.length && lineText[j] === '#') {
          hashes++;
          j++;
        }
        if (lineText[j] === '"') {
          out.push(lineText.slice(i, j + 1));
          swiftRawHashes = hashes;
          i = j;
          continue;
        }
      }
      // C++ raw string literals: R"delim(...)delim"
      if (isCpp && ch === 'R' && lineText[i + 1] === '"' && !(i > 0 && /[A-Za-z0-9_]/.test(lineText[i - 1]))) {
        const parenIdx = lineText.indexOf('(', i + 2);
        if (parenIdx >= i + 2 && parenIdx - (i + 2) <= 16) {
          const delim = lineText.slice(i + 2, parenIdx);
          if (!/[\s()\\]/.test(delim)) {
            cppRawEnd = `)${delim}"`;
            out.push(lineText.slice(i, parenIdx + 1));
            i = parenIdx;
            continue;
          }
        }
      }
      // Dart raw strings: r'...' / r"..."
      if (isDart && ch === 'r' && (lineText[i + 1] === "'" || lineText[i + 1] === '"') && !(i > 0 && /[A-Za-z0-9_]/.test(lineText[i - 1]))) {
        quote = lineText[i + 1];
        dartRaw = true;
        out.push(ch, quote);
        i++;
        continue;
      }
      // C# / Swift multi-line raw/triple-quoted strings ("""...""")
      if ((isCs || isSwift) && ch === '"' && lineText[i + 1] === '"' && lineText[i + 2] === '"') {
        let qCount = 3;
        while (isCs && lineText[i + qCount] === '"') qCount++;
        tripleQuoteCount = qCount;
        out.push(lineText.slice(i, i + qCount));
        i += qCount - 1;
        continue;
      }
      if (ch === '"') {
        const isCsVerbatimOpen =
          isCs &&
          (lineText[i - 1] === '@' ||
            (lineText[i - 1] === '$' && lineText[i - 2] === '@') ||
            (lineText[i - 1] === '@' && lineText[i - 2] === '$'));
        if (isCsVerbatimOpen) inCsVerbatim = true;
        else quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === '`') {
        if (supportsBacktick) inBacktick = true;
        else quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === "'") {
        const isRustLifetime = isRust && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
        if (!isRustLifetime) quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === '/' && lineText[i + 1] === '/') {
        // In JSX/TSX text nodes, preserve protocol URLs like https://... (not comments)
        if (isMarkupJsx && i > 0 && lineText[i - 1] === ':' && i > 1 && /[A-Za-z0-9+.-]/.test(lineText[i - 2])) {
          out.push('//');
          i++;
          continue;
        }
        // When a multiline string closed earlier on this line, strip trailing // right here so per-line stripInlineComment isn't fooled by the closing delimiter
        if (startedInMultilineStr) break;
        out.push(lineText.slice(i));
        break;
      }
      if (ch === '/' && lineText[i + 1] === '*') {
        blockDepth = 1;
        out.push(' ');
        i++;
        continue;
      }
      if (
        supportsJsRegex &&
        ch === '/' &&
        prevTokenType === 'op' &&
        !(isMarkupJsx && ((i > 0 && lineText[i - 1] === '<') || lineText[i + 1] === '>'))
      ) {
        const reEnd = readJsRegexLiteralEnd(lineText, i, regexBudget);
        if (reEnd > i) {
          out.push(lineText.slice(i, reEnd));
          i = reEnd - 1;
          prevTokenType = 'value';
          continue;
        }
      }
      if (supportsJsRegex && /[A-Za-z0-9_$]/.test(ch)) {
        let end = i + 1;
        while (end < lineText.length && /[A-Za-z0-9_$]/.test(lineText[end])) end++;
        const word = lineText.slice(i, end);
        out.push(word);
        prevTokenType = JS_REGEX_PREV_KEYWORDS.has(word) ? 'op' : 'value';
        i = end - 1;
        continue;
      }
      if (supportsJsRegex && !/\s/.test(ch)) {
        prevTokenType = ch === ')' || ch === ']' || ch === '}' ? 'value' : 'op';
      }
      out.push(ch);
    }
    return out.join('');
  });
}

function maskFileComments(rawLines, ext) {
  if (XML_COMMENT_EXTS.has(ext)) return maskMultilineXmlComments(rawLines);
  if (ext === '.py') return maskPythonDocstrings(rawLines);
  if (C_STYLE_COMMENT_EXTS.has(ext)) return maskMultilineBlockComments(rawLines, ext);
  return rawLines;
}

function stripDelimitedComment(text, openToken, closeToken) {
  if (!text.includes(openToken)) return text;
  let out = '';
  let pos = 0;
  let quote = null;
  while (pos < text.length) {
    if (quote) {
      out += text[pos];
      if (text[pos] === quote) quote = null;
      pos++;
      continue;
    }
    if (openToken === '<!--' && text.startsWith('<![CDATA[', pos)) {
      const cEnd = text.indexOf(']]>', pos + 9);
      if (cEnd < 0) {
        out += text.slice(pos);
        break;
      }
      out += text.slice(pos, cEnd + 3);
      pos = cEnd + 3;
      continue;
    }
    if (openToken === '<!--' && (text[pos] === '"' || text[pos] === "'")) {
      quote = text[pos];
      out += text[pos];
      pos++;
      continue;
    }
    if (text.startsWith(openToken, pos)) {
      const end = text.indexOf(closeToken, pos + openToken.length);
      if (end < 0) break;
      out += ' ';
      pos = end + closeToken.length;
      continue;
    }
    out += text[pos];
    pos++;
  }
  return out;
}

function hasUnclosedXmlComment(text) {
  if (!text.includes('<!--')) return false;
  let pos = 0;
  let quote = null;
  while (pos < text.length) {
    if (quote) {
      if (text[pos] === quote) quote = null;
      pos++;
      continue;
    }
    if (text.startsWith('<![CDATA[', pos)) {
      const cEnd = text.indexOf(']]>', pos + 9);
      if (cEnd < 0) return false;
      pos = cEnd + 3;
      continue;
    }
    if (text[pos] === '"' || text[pos] === "'") {
      quote = text[pos];
      pos++;
      continue;
    }
    if (text.startsWith('<!--', pos)) {
      const end = text.indexOf('-->', pos + 4);
      if (end < 0) return true;
      pos = end + 3;
      continue;
    }
    pos++;
  }
  return false;
}

function stripInlineComment(lineText, ext, base = '') {
  if (ext === '.json') return lineText;
  if (ext === '.bat' || ext === '.cmd') {
    const trimmed = lineText.trim();
    return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed) ? '' : lineText;
  }
  if (ext === '.service' || ext === '.ini' || ext === '.cfg' || ext === '.conf') {
    const trimmed = lineText.trim();
    if (trimmed.startsWith('#') || trimmed.startsWith(';')) return '';
  }
  if (ext === '.properties') {
    const trimmed = lineText.trim();
    if (trimmed.startsWith('#') || trimmed.startsWith('!')) return '';
    return lineText;
  }
  const isCmake = base === 'CMakeLists.txt' || ext === '.cmake';
  if (
    HASH_COMMENT_EXTS.has(ext) ||
    isCmake ||
    ext === '.sh' ||
    ext === '.bash' ||
    ext === '.ps1' ||
    ext === '.service' ||
    ext === '.ini' ||
    base === 'snapcraft.yaml' ||
    base.startsWith('.env')
  ) {
    if (!lineText.includes('#')) return lineText;
    const allowNoSpaceHash = NO_SPACE_HASH_EXTS.has(ext) || isCmake;
    const rawSingleQuote =
      ext === '.yml' || ext === '.yaml' || ext === '.sh' || ext === '.bash' || ext === '.toml' || base === 'snapcraft.yaml';
    const isYaml = ext === '.yml' || ext === '.yaml' || base === 'snapcraft.yaml';
    let quote = null;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (quote) {
        if (quote === "'" && rawSingleQuote) {
          if (isYaml && ch === "'" && lineText[i + 1] === "'") {
            i++;
          } else if (ch === "'") {
            quote = null;
          }
          continue;
        }
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        continue;
      }
      if (ch === '#' && (allowNoSpaceHash || i === 0 || /\s/.test(lineText[i - 1]))) return lineText.slice(0, i);
    }
    return lineText;
  }

  if (ext === '.nsi') {
    if (!lineText.includes(';') && !lineText.includes('#')) return lineText;
    let quote = null;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (quote) {
        if (ch === '$' && lineText[i + 1] === quote) {
          i++;
          continue;
        }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        continue;
      }
      if (ch === ';' || ch === '#') return lineText.slice(0, i);
    }
    return lineText;
  }

  if (XML_COMMENT_EXTS.has(ext)) {
    return stripDelimitedComment(lineText, '<!--', '-->');
  }

  if (!C_STYLE_COMMENT_EXTS.has(ext)) return lineText;
  if (!lineText.includes('//') && !lineText.includes('/*')) return lineText;

  const out = [];
  let quote = null;
  let verbatim = false;
  let rawQuote = false;
  let escaped = false;
  const supportsJsRegex = JS_TS_EXTS.has(ext);
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  const isGo = ext === '.go';
  const isRust = ext === '.rs';
  const isSwift = ext === '.swift';
  const isCpp = ext === '.c' || ext === '.cc' || ext === '.cpp' || ext === '.cxx' || ext === '.h' || ext === '.hpp' || ext === '.hxx';
  const isDart = ext === '.dart';
  let prevTokenType = 'op';
  const regexBudget = { remaining: lineText.length };
  for (let i = 0; i < lineText.length; i++) {
    const ch = lineText[i];
    if (quote) {
      out.push(ch);
      if (verbatim) {
        if (ch === '"' && lineText[i + 1] === '"') {
          out.push('"');
          i++;
        } else if (ch === '"') {
          quote = null;
          verbatim = false;
          prevTokenType = 'value';
        }
        continue;
      }
      if (rawQuote) {
        if (ch === quote) {
          quote = null;
          rawQuote = false;
          prevTokenType = 'value';
        }
        continue;
      }
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) {
        quote = null;
        prevTokenType = 'value';
      }
      continue;
    }
    // Rust raw strings r#"..."#
    if (isRust && (ch === 'r' || (ch === 'b' && lineText[i + 1] === 'r')) && !(i > 0 && /[A-Za-z0-9_]/.test(lineText[i - 1]))) {
      let j = ch === 'b' ? i + 2 : i + 1;
      let hashes = 0;
      while (j < lineText.length && lineText[j] === '#') {
        hashes++;
        j++;
      }
      if (lineText[j] === '"') {
        const closer = `"${'#'.repeat(hashes)}`;
        const end = lineText.indexOf(closer, j + 1);
        if (end >= 0) {
          out.push(lineText.slice(i, end + closer.length));
          i = end + closer.length - 1;
          continue;
        }
        out.push(lineText.slice(i));
        break;
      }
    }
    // Swift raw strings #"..."#
    if (isSwift && ch === '#') {
      let j = i;
      let hashes = 0;
      while (j < lineText.length && lineText[j] === '#') {
        hashes++;
        j++;
      }
      if (lineText[j] === '"') {
        const closer = `"${'#'.repeat(hashes)}`;
        const end = lineText.indexOf(closer, j + 1);
        if (end >= 0) {
          out.push(lineText.slice(i, end + closer.length));
          i = end + closer.length - 1;
          continue;
        }
        out.push(lineText.slice(i));
        break;
      }
    }
    // C++ raw string R"delim(...)delim"
    if (isCpp && ch === 'R' && lineText[i + 1] === '"' && !(i > 0 && /[A-Za-z0-9_]/.test(lineText[i - 1]))) {
      const parenIdx = lineText.indexOf('(', i + 2);
      if (parenIdx >= i + 2 && parenIdx - (i + 2) <= 16) {
        const delim = lineText.slice(i + 2, parenIdx);
        if (!/[\s()\\]/.test(delim)) {
          const closer = `)${delim}"`;
          const end = lineText.indexOf(closer, parenIdx + 1);
          if (end >= 0) {
            out.push(lineText.slice(i, end + closer.length));
            i = end + closer.length - 1;
            continue;
          }
          out.push(lineText.slice(i));
          break;
        }
      }
    }
    // Dart raw strings r'...' / r"..."
    if (isDart && ch === 'r' && (lineText[i + 1] === "'" || lineText[i + 1] === '"') && !(i > 0 && /[A-Za-z0-9_]/.test(lineText[i - 1]))) {
      quote = lineText[i + 1];
      rawQuote = true;
      out.push(ch, quote);
      i++;
      continue;
    }
    if (ch === '"') {
      quote = ch;
      verbatim =
        ext === '.cs' &&
        (lineText[i - 1] === '@' ||
          (lineText[i - 1] === '$' && lineText[i - 2] === '@') ||
          (lineText[i - 1] === '@' && lineText[i - 2] === '$'));
      out.push(ch);
      continue;
    }
    if (ch === '`') {
      quote = ch;
      rawQuote = isGo;
      out.push(ch);
      continue;
    }
    if (ch === "'") {
      // In Rust, skip lifetime ticks like 'a / 'static so trailing // comments still strip cleanly.
      const isRustLifetime = isRust && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
      if (!isRustLifetime) quote = ch;
      out.push(ch);
      continue;
    }
    if (ch === '/' && lineText[i + 1] === '/') {
      if (isMarkupJsx && i > 0 && lineText[i - 1] === ':' && i > 1 && /[A-Za-z0-9+.-]/.test(lineText[i - 2])) {
        out.push('//');
        i++;
        continue;
      }
      break;
    }
    if (ch === '/' && lineText[i + 1] === '*') {
      const end = lineText.indexOf('*/', i + 2);
      if (end < 0) break;
      out.push(' ');
      i = end + 1;
      continue;
    }
    if (
      supportsJsRegex &&
      ch === '/' &&
      prevTokenType === 'op' &&
      !(isMarkupJsx && ((i > 0 && lineText[i - 1] === '<') || lineText[i + 1] === '>'))
    ) {
      const reEnd = readJsRegexLiteralEnd(lineText, i, regexBudget);
      if (reEnd > i) {
        out.push(lineText.slice(i, reEnd));
        i = reEnd - 1;
        prevTokenType = 'value';
        continue;
      }
    }
    if (supportsJsRegex && /[A-Za-z0-9_$]/.test(ch)) {
      let end = i + 1;
      while (end < lineText.length && /[A-Za-z0-9_$]/.test(lineText[end])) end++;
      const word = lineText.slice(i, end);
      out.push(word);
      prevTokenType = JS_REGEX_PREV_KEYWORDS.has(word) ? 'op' : 'value';
      i = end - 1;
      continue;
    }
    if (supportsJsRegex && !/\s/.test(ch)) {
      prevTokenType = ch === ')' || ch === ']' || ch === '}' ? 'value' : 'op';
    }
    out.push(ch);
  }
  return out.join('');
}

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (ext === '.json') return false;
  if (ext === '.bat' || ext === '.cmd') return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed);
  if (
    HASH_COMMENT_EXTS.has(ext) ||
    base === 'CMakeLists.txt' ||
    ext === '.cmake' ||
    ext === '.sh' ||
    ext === '.bash' ||
    ext === '.ps1' ||
    base === 'snapcraft.yaml' ||
    base.startsWith('.env') ||
    ext === '.desktop'
  ) {
    return trimmed.startsWith('#') || ((ext === '.conf' || ext === '.cfg') && trimmed.startsWith(';'));
  }
  if (ext === '.nsi' || ext === '.service' || ext === '.ini') {
    return trimmed.startsWith(';') || trimmed.startsWith('#');
  }
  if (ext === '.properties') {
    return trimmed.startsWith('#') || trimmed.startsWith('!');
  }
  if (XML_COMMENT_EXTS.has(ext)) {
    return trimmed.startsWith('<!--') && !stripInlineComment(trimmed, ext, base).trim();
  }
  if (trimmed.startsWith('//')) return true;
  if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
  return false;
}

function updateBraceDepth(text, state) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '{') {
      state.depth++;
      state.sawOpen = true;
    } else if (ch === '}') {
      state.depth--;
    }
  }
}

function matchesCodeLookahead(codeLines, idx, match, rule) {
  const maxLines = rule.lookaheadMaxLines || 8;
  const end = Math.min(codeLines.length, idx + maxLines);
  const braceState = { depth: 0, sawOpen: false };
  for (let look = idx; look < end; look++) {
    const segment =
      look === idx ? codeLines[look].slice(match.index + match[0].length) : codeLines[look];
    if (!segment.trim()) continue;
    if (rule.lookaheadStopRegex && rule.lookaheadStopRegex.test(segment)) {
      const stopMatch = rule.lookaheadStopRegex.exec(segment);
      const beforeStop = segment.slice(0, stopMatch.index);
      if (rule.codeLookaheadRegex.test(beforeStop)) return true;
      return false;
    }
    if (rule.codeLookaheadRegex.test(segment)) return true;
    if (!rule.lookaheadStopRegex) {
      updateBraceDepth(segment, braceState);
      if ((braceState.sawOpen && braceState.depth <= 0) || (!braceState.sawOpen && braceState.depth < 0)) {
        return false;
      }
      if (look === idx && !braceState.sawOpen && /(?:\}\s*\)|=>\s*[^{][^;]*\))\s*;?\s*$/.test(segment)) {
        return false;
      }
    }
  }
  return false;
}

function matchesNextLine(_lines, codeLines, idx, keyMatch, nextLineRegex) {
  const afterKey = codeLines[idx].slice(keyMatch.index + keyMatch[0].length);
  const hasFollowingKey = /<key\b/i.test(afterKey);
  const sameLineTail = afterKey.split(/<key\b/i)[0];
  if (/<false\s*\/>/i.test(sameLineTail)) return false;
  if (nextLineRegex.test(sameLineTail)) return true;
  if (hasFollowingKey || /<(?:string|integer|real|data|date|dict|array)\b/i.test(sameLineTail)) return false;

  // codeLines already has multi-line XML comments masked out; scan up to 30 lines for the paired plist value
  for (let look = idx + 1; look < Math.min(codeLines.length, idx + 30); look++) {
    const candidate = codeLines[look].trim();
    if (!candidate) continue;
    if (/<key\b/i.test(candidate) || /<false\s*\/>/i.test(candidate)) return false;
    return nextLineRegex.test(candidate);
  }
  return false;
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || XCODE_TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isNonProdStackPath(posixRel, base) {
  return isTestOrFixturePath(posixRel, base) || EXAMPLE_DIR_RE.test(posixRel);
}

function isRedFlagCandidateFile(ext, base, posixRel) {
  return (
    CODE_EXTS.has(ext) ||
    TAURI_CONF_RE.test(base) ||
    TAURI_CAP_RE.test(posixRel) ||
    FLATPAK_MANIFEST_RE.test(posixRel) ||
    REVERSE_DNS_FLATPAK_RE.test(base) ||
    isOllamaConfigFile(ext, base) ||
    base === 'snapcraft.yaml'
  );
}

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

function sanitizeOutputPath(p) {
  return String(p ?? '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/[\x00-\x1f\x7f-\x9f\u00ad\u2028\u2029\p{Default_Ignorable_Code_Point}]/gu, '');
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

const QUIET_IGNORE_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'coverage']);
const MAX_COVERAGE_LIST = 50;
const COVERAGE_NOTE =
  'Empty entry_points/red_flags never prove absence of risk: directories, oversize files, truncated walks/lines, and languages listed here were NOT inspected by this guard. Review them manually or with another tool before reporting a clean result. A language listed here may be covered by another sevia guard (see --platform).';
const UNSCANNED_LANGUAGE_EXTS = {
  '.rb': 'Ruby',
  '.erb': 'Ruby (ERB)',
  '.cs': 'C#',
  '.cshtml': 'C# (Razor)',
  '.vb': 'Visual Basic',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.scala': 'Scala',
  '.groovy': 'Groovy',
  '.ex': 'Elixir',
  '.exs': 'Elixir',
  '.tf': 'Terraform',
  '.tfvars': 'Terraform',
  '.swift': 'Swift',
  '.dart': 'Dart',
  '.java': 'Java',
  '.go': 'Go',
  '.php': 'PHP',
  '.py': 'Python',
  '.rs': 'Rust',
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.mts': 'TypeScript',
  '.cts': 'TypeScript',
  '.js': 'JavaScript',
  '.jsx': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.vue': 'Vue',
  '.svelte': 'Svelte',
  '.astro': 'Astro',
  '.sh': 'Shell',
  '.bash': 'Shell',
  '.ps1': 'PowerShell',
  '.bat': 'Batch',
  '.cmd': 'Batch',
  '.c': 'C',
  '.cpp': 'C++',
};

function createCoverageTracker() {
  return { skippedDirs: [], skippedDirsTotal: 0, skippedFiles: [], skippedFilesTotal: 0, scannedFiles: 0 };
}

function recordSkippedDir(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedDirsTotal++;
  if (tracker.skippedDirs.length < MAX_COVERAGE_LIST) {
    tracker.skippedDirs.push({ path: sanitizeOutputPath(relPath), reason });
  }
}

function recordSkippedFile(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedFilesTotal++;
  if (tracker.skippedFiles.length < MAX_COVERAGE_LIST) {
    tracker.skippedFiles.push({ file: sanitizeOutputPath(relPath), reason });
  }
}

function classifyUnreadable(filePath) {
  try {
    return fs.statSync(filePath).size > MAX_FILE_BYTES ? 'oversize' : 'unreadable';
  } catch {
    return 'unreadable';
  }
}

function buildCoverageReport(
  tracker,
  allFiles,
  { filesTruncated = false, skippedOverlongLines = 0, rootDir = null, excludedStackSignals = [] } = {}
) {
  const languages = new Map();
  for (const file of allFiles) {
    const ext = path.extname(file).toLowerCase();
    const language = UNSCANNED_LANGUAGE_EXTS[ext];
    if (!language || CODE_EXTS.has(ext)) continue;
    const entry = languages.get(language) || { language, extensions: new Set(), files: 0, directories: new Set() };
    entry.extensions.add(ext);
    entry.files++;
    if (rootDir) {
      const dirRel = toPosixPath(path.dirname(path.relative(rootDir, file)));
      entry.directories.add(sanitizeOutputPath(dirRel || '.'));
    }
    languages.set(language, entry);
  }
  const unscannedLanguages = [...languages.values()]
    .map((e) => ({
      language: e.language,
      extensions: [...e.extensions].sort(),
      files: e.files,
      directories: [...e.directories].sort().slice(0, 10),
    }))
    .sort((a, b) => b.files - a.files || a.language.localeCompare(b.language));
  return {
    complete:
      tracker.skippedDirsTotal === 0 &&
      tracker.skippedFilesTotal === 0 &&
      unscannedLanguages.length === 0 &&
      !filesTruncated &&
      skippedOverlongLines === 0,
    files_walked: allFiles.length,
    files_pattern_scanned: tracker.scannedFiles,
    files_truncated: Boolean(filesTruncated),
    skipped_overlong_lines: skippedOverlongLines,
    skipped_dirs_total: tracker.skippedDirsTotal,
    skipped_dirs: tracker.skippedDirs,
    skipped_files_total: tracker.skippedFilesTotal,
    skipped_files: tracker.skippedFiles,
    unscanned_languages: unscannedLanguages,
    excluded_stack_signals: excludedStackSignals,
    note: COVERAGE_NOTE,
  };
}

function walkFiles(rootDir, maxFiles = DEFAULT_MAX_FILES, tracker = null) {
  const files = [];
  let truncated = false;
  const unlimited = maxFiles === 0;
  function walk(dir) {
    if (truncated) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      const relPosix = dir === rootDir ? '.' : toPosixPath(path.relative(rootDir, dir));
      recordSkippedDir(tracker, relPosix, 'unreadable');
      return;
    }
    const isProjectRoot = dir === rootDir || entries.some((e) => isProjectManifestEntry(e));
    for (const entry of entries) {
      if (truncated) return;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        const relPosix = toPosixPath(path.relative(rootDir, fullPath));
        if (IGNORE_DIRS.has(entry.name)) {
          if (!QUIET_IGNORE_DIRS.has(entry.name)) {
            recordSkippedDir(tracker, relPosix, 'ignored_dir');
          }
          continue;
        }
        if (isProjectRoot && BUILD_OUTPUT_DIRS.has(entry.name)) {
          recordSkippedDir(tracker, relPosix, 'ignored_dir');
          continue;
        }
        if (INSTALLED_SKILLS_DIR_RE.test(relPosix)) {
          recordSkippedDir(tracker, relPosix, 'installed_skills_dir');
          continue;
        }
        walk(fullPath);
      } else if (entry.isSymbolicLink()) {
        const relPosix = toPosixPath(path.relative(rootDir, fullPath));
        recordSkippedFile(tracker, relPosix, 'symlink');
      } else if (entry.isFile()) {
        if (!unlimited && files.length >= maxFiles) {
          truncated = true;
          return;
        }
        files.push(fullPath);
      }
    }
  }
  walk(rootDir);
  return { files, truncated };
}

function safeReadText(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_FILE_BYTES) return null;
    return fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  } catch {
    return null;
  }
}

const RUST_NATIVE_GUI_DEPS = new Set([
  'iced',
  'egui',
  'eframe',
  'slint',
  'gpui',
  'gtk4',
  'libadwaita',
  'floem',
  'dioxus-desktop',
  'wry',
]);

function hasRustNativeGuiDep(cargoRaw) {
  let inActiveDeps = false;
  let inSubDepTable = false;
  for (const rawLine of String(cargoRaw || '').split(/\r?\n/)) {
    let line = rawLine;
    let quote = null;
    let escaped = false;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i];
      if (quote) {
        if (escaped) escaped = false;
        else if (ch === '\\' && quote === '"') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        continue;
      }
      if (ch === '#') {
        line = rawLine.slice(0, i);
        break;
      }
    }
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('[') && !trimmed.startsWith('[[')) {
      const end = trimmed.indexOf(']');
      if (end > 1) {
        const header = trimmed.slice(1, end).trim();
        if (
          header === 'dependencies' ||
          header === 'workspace.dependencies' ||
          /^target\.[^[\]]+\.dependencies$/.test(header)
        ) {
          inActiveDeps = true;
          inSubDepTable = false;
          continue;
        }
        const subDep =
          /^(?:workspace\.)?dependencies\.([A-Za-z0-9_-]+)$/.exec(header) ||
          /^target\.[^[\]]+\.dependencies\.([A-Za-z0-9_-]+)$/.exec(header);
        if (subDep) {
          if (RUST_NATIVE_GUI_DEPS.has(subDep[1].toLowerCase())) return true;
          inActiveDeps = false;
          inSubDepTable = true;
          continue;
        }
        inActiveDeps = false;
        inSubDepTable = false;
      }
      continue;
    }
    if (inActiveDeps) {
      const keyMatch = /^([A-Za-z0-9_-]+)(?:\.[A-Za-z0-9_-]+)*\s*=/.exec(trimmed);
      if (keyMatch) {
        if (RUST_NATIVE_GUI_DEPS.has(keyMatch[1].toLowerCase())) return true;
        const pkgAlias = /\bpackage\s*=\s*["']([A-Za-z0-9_-]+)["']/.exec(trimmed);
        if (pkgAlias && RUST_NATIVE_GUI_DEPS.has(pkgAlias[1].toLowerCase())) return true;
      }
    } else if (inSubDepTable) {
      const pkgAlias = /^package\s*=\s*["']([A-Za-z0-9_-]+)["']/.exec(trimmed);
      if (pkgAlias && RUST_NATIVE_GUI_DEPS.has(pkgAlias[1].toLowerCase())) return true;
    }
  }
  return false;
}

function getCachedText(filePath, fileCache) {
  if (fileCache.has(filePath)) return fileCache.get(filePath);
  const raw = safeReadText(filePath);
  if (raw !== null) fileCache.set(filePath, raw);
  return raw;
}

function isWindowsAssemblyManifest(filePath, fileCache) {
  const raw = getCachedText(filePath, fileCache);
  return Boolean(raw && WIN_MANIFEST_CONTENT_RE.test(raw));
}

function isFlatpakManifestFile(base, posixRel, fullPath, fileCache) {
  if (FLATPAK_MANIFEST_RE.test(posixRel)) return true;
  if (!REVERSE_DNS_FLATPAK_RE.test(base)) return false;
  const raw = getCachedText(fullPath, fileCache);
  return hasFlatpakManifestContent(raw);
}

function isIosPlistContent(raw) {
  return Boolean(raw && IOS_PLIST_CONTENT_RE.test(raw) && !MACOS_PLIST_CONTENT_RE.test(raw));
}

function computeRootIosOnly(relEntries, baseNames, fileCache) {
  const nonIosEntries = relEntries.filter((e) => !IOS_PATH_RE.test(e.rel));
  const hasExplicitMacosDir = nonIosEntries.some((e) => /(?:^|\/)macos\//i.test(e.rel));
  if (hasExplicitMacosDir) return false;
  let hasMacosPlist = false;
  let hasIosPlist = false;
  let hasIosOnlyXcode = false;
  let hasIosOnlySwiftPm = false;
  let hasMacosXcodeOrSpm = false;
  for (const e of nonIosEntries) {
    if (INFO_PLIST_RE.test(e.base)) {
      const raw = getCachedText(e.full, fileCache);
      if (raw) {
        if (MACOS_PLIST_CONTENT_RE.test(raw)) hasMacosPlist = true;
        else if (IOS_PLIST_CONTENT_RE.test(raw)) hasIosPlist = true;
      }
      continue;
    }
    if (e.base === 'project.pbxproj') {
      const raw = getCachedText(e.full, fileCache);
      if (raw) {
        const hasMac = /\bSDKROOT\s*=\s*macosx\b/.test(raw);
        const hasIos = /\bSDKROOT\s*=\s*iphoneos\b/.test(raw);
        if (hasMac) hasMacosXcodeOrSpm = true;
        else if (hasIos) hasIosOnlyXcode = true;
      }
      continue;
    }
    if (e.base === 'Package.swift') {
      const raw = getCachedText(e.full, fileCache);
      if (raw) {
        const hasMac = /\.macOS\s*\(|\bAppKit\b|\bCocoa\b/.test(raw);
        const hasIos = /\.iOS\s*\(|\bUIKit\b/.test(raw);
        if (hasMac) hasMacosXcodeOrSpm = true;
        else if (hasIos) hasIosOnlySwiftPm = true;
      }
    }
  }
  if (hasMacosPlist || hasMacosXcodeOrSpm) return false;
  const hasKmpIosApp = relEntries.some((e) => /(?:^|\/)(?:iosApp|iosMain)\//i.test(e.rel));
  return (
    baseNames.has('Podfile') ||
    baseNames.has('PrivacyInfo.xcprivacy') ||
    hasIosPlist ||
    hasIosOnlyXcode ||
    hasIosOnlySwiftPm ||
    hasKmpIosApp
  );
}

function detectStacks(files, fileCache, resolvedRoot) {
  const stacks = new Set();
  const baseNames = new Set(files.map((f) => path.basename(f)));
  const relEntries = files.map((f) => ({
    full: f,
    base: path.basename(f),
    rel: toPosixPath(path.relative(resolvedRoot, f)),
  }));

  for (const pkgPath of files.filter((f) => path.basename(f) === 'package.json')) {
    const raw = getCachedText(pkgPath, fileCache);
    if (!raw) continue;
    try {
      const pkg = JSON.parse(raw);
      const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      if (
        allDeps.electron ||
        allDeps['@electron/fuses'] ||
        allDeps['@electron-forge/cli'] ||
        allDeps['electron-builder'] ||
        allDeps['electron-updater']
      ) {
        stacks.add('electron');
      }
      if (Object.keys(allDeps).some((k) => k.startsWith('@tauri-apps/'))) stacks.add('tauri');
    } catch {
      // Ignore malformed package.json
    }
  }

  for (const entry of relEntries.filter((e) => e.base === 'Cargo.toml' && !/(?:^|\/)src-tauri\//i.test(e.rel))) {
    const raw = getCachedText(entry.full, fileCache);
    if (raw && hasRustNativeGuiDep(raw)) stacks.add('rust_native');
  }

  if ([...baseNames].some((n) => n.startsWith('forge.config.') || n.startsWith('electron-builder.'))) {
    stacks.add('electron');
  }
  if (
    relEntries.some((e) => TAURI_CONF_RE.test(e.base) || /(?:^|\/)src-tauri\//i.test(e.rel))
  ) {
    stacks.add('tauri');
  }
  if (
    baseNames.has('wails.json') ||
    relEntries.some((e) => {
      if (e.base !== 'go.mod') return false;
      const raw = getCachedText(e.full, fileCache);
      return Boolean(raw && /\bgithub\.com\/wailsapp\/wails(?:\/v[23])?\b/.test(raw));
    })
  ) {
    stacks.add('wails');
  }
  const csprojEntries = relEntries.filter((e) => e.base.endsWith('.csproj'));
  const hasDesktopCsproj = csprojEntries.some((e) => {
    const raw = getCachedText(e.full, fileCache);
    return Boolean(raw && CSPROJ_DESKTOP_RE.test(raw));
  });
  const hasAspNetWebOnlyCsproj =
    csprojEntries.length > 0 &&
    !hasDesktopCsproj &&
    csprojEntries.every((e) => {
      const raw = getCachedText(e.full, fileCache);
      return Boolean(raw && /Sdk\s*=\s*["']Microsoft\.NET\.Sdk\.Web["']/i.test(raw));
    });
  const hasDesktopCs = relEntries.some((e) => {
    if (!e.base.endsWith('.cs')) return false;
    if (/(?:^|\/)(?:win|win32|windows|desktop|wpf|winui|avalonia|native\/win)(?:\/|$)/i.test(e.rel)) return true;
    const raw = getCachedText(e.full, fileCache);
    if (!raw) return false;
    if (/\b(?:ProtectedData|DataProtectionScope|CoreWebView2|AddHostObjectToScript|SetVirtualHostNameToFolderMapping|XamlReader\.Load|Avalonia)\b/.test(raw)) {
      return true;
    }
    if (!hasAspNetWebOnlyCsproj && /\b(?:DangerousAcceptAnyServerCertificateValidator|BinaryFormatter)\b/.test(raw)) {
      return true;
    }
    return false;
  });
  if (hasDesktopCs || hasDesktopCsproj) {
    stacks.add('dotnet_desktop');
  }
  const hasQtFiles =
    relEntries.some((e) => e.base.endsWith('.qml')) ||
    relEntries.some((e) => {
      if (e.base === 'CMakeLists.txt') {
        const raw = getCachedText(e.full, fileCache);
        return Boolean(raw && QT_CMAKE_RE.test(raw));
      }
      if (e.base.endsWith('.pro')) {
        const raw = getCachedText(e.full, fileCache);
        return Boolean(raw && QT_PRO_RE.test(raw));
      }
      if (e.base === 'pyproject.toml' || /^requirements.*\.txt$/i.test(e.base)) {
        const raw = getCachedText(e.full, fileCache);
        return Boolean(raw && QT_PY_DEP_RE.test(raw));
      }
      return false;
    });
  if (hasQtFiles) {
    stacks.add('qt');
  }
  const hasPythonOrJvmDesktop = relEntries.some((e) => {
    if (e.base === 'pyproject.toml' || /^requirements.*\.txt$/i.test(e.base) || e.base.endsWith('.py')) {
      const raw = getCachedText(e.full, fileCache);
      return Boolean(raw && PY_DESKTOP_RE.test(raw));
    }
    if (e.base.endsWith('.spec')) {
      const raw = getCachedText(e.full, fileCache);
      return Boolean(raw && /\bAnalysis\s*\(/.test(raw) && /\b(?:EXE|PYZ)\s*\(/.test(raw));
    }
    if (
      e.base === 'pom.xml' ||
      e.base === 'build.gradle' ||
      e.base === 'build.gradle.kts' ||
      e.base.endsWith('.java') ||
      e.base.endsWith('.kt') ||
      e.base.endsWith('.kts')
    ) {
      const raw = getCachedText(e.full, fileCache);
      return Boolean(raw && JVM_DESKTOP_RE.test(raw));
    }
    return false;
  });
  if (hasPythonOrJvmDesktop) {
    stacks.add('python_jvm_desktop');
  }
  if (
    relEntries.some((e) => {
      if (MCP_DESKTOP_CONFIG_RE.test(e.base)) return true;
      const ext = path.extname(e.base).toLowerCase();
      if (!isOllamaConfigFile(ext, e.base) && !CODE_EXTS.has(ext)) return false;
      const raw = getCachedText(e.full, fileCache);
      return Boolean(raw && OLLAMA_ANY_MARKER_RE.test(raw));
    })
  ) {
    stacks.add('local_ai_mcp');
  }
  if (
    hasDesktopCs ||
    hasDesktopCsproj ||
    relEntries.some(
      (e) =>
        e.base.endsWith('.wixproj') ||
        e.base.endsWith('.nsi') ||
        /(?:^|\/)windows\/CMakeLists\.txt$/i.test(e.rel) ||
        (e.base.endsWith('.manifest') && isWindowsAssemblyManifest(e.full, fileCache))
    ) ||
    relEntries.some((e) => (e.base.endsWith('.c') || e.base.endsWith('.cc') || e.base.endsWith('.cpp') || e.base.endsWith('.cxx')) && /(?:^|\/)(?:win32|windows)(?:\/|$)/i.test(e.rel))
  ) {
    stacks.add('windows');
  }
  const rootIsIosOnly = computeRootIosOnly(relEntries, baseNames, fileCache);
  const nonIosEntries = relEntries.filter((e) => !IOS_PATH_RE.test(e.rel));
  if (
    !rootIsIosOnly &&
    nonIosEntries.some(
      (e) =>
        /(?:^|\/)macos\//i.test(e.rel) ||
        e.base.endsWith('.entitlements') ||
        e.base.endsWith('.swift') ||
        INFO_PLIST_RE.test(e.base)
    )
  ) {
    stacks.add('macos');
  }
  if (
    baseNames.has('snapcraft.yaml') ||
    relEntries.some(
      (e) =>
        e.base.endsWith('.policy') ||
        e.base.endsWith('.desktop') ||
        /(?:^|\/)linux\/CMakeLists\.txt$/i.test(e.rel) ||
        isFlatpakManifestFile(e.base, e.rel, e.full, fileCache)
    )
  ) {
    stacks.add('linux');
  }

  return [...stacks].sort();
}

function collectExcludedStackSignals(nonProdFiles, detectedStacks, fileCache, resolvedRoot) {
  if (!nonProdFiles || nonProdFiles.length === 0) return [];
  const excludedSet = new Set(detectStacks(nonProdFiles, fileCache, resolvedRoot).filter((s) => !detectedStacks.includes(s)));
  if (excludedSet.size === 0) return [];
  const byDir = new Map();
  for (const f of nonProdFiles) {
    const dirRel = sanitizeOutputPath(toPosixPath(path.dirname(path.relative(resolvedRoot, f))) || '.');
    if (!byDir.has(dirRel)) byDir.set(dirRel, []);
    byDir.get(dirRel).push(f);
  }
  const stackDirs = new Map([...excludedSet].map((s) => [s, new Set()]));
  for (const [dirRel, dirFiles] of byDir.entries()) {
    const found = detectStacks(dirFiles, fileCache, resolvedRoot);
    for (const s of found) {
      if (excludedSet.has(s)) stackDirs.get(s).add(dirRel);
    }
  }
  const fallbackDirs = [...byDir.keys()].sort().slice(0, 10);
  return [...excludedSet].sort().map((stack) => {
    const dirs = [...stackDirs.get(stack)].sort().slice(0, 10);
    return { stack, directories: dirs.length > 0 ? dirs : fallbackDirs };
  });
}

function isDesktopManifest(base, posixRel, fullPath, fileCache, rootIsIosOnly) {
  if (base.endsWith('.manifest')) {
    return isWindowsAssemblyManifest(fullPath, fileCache);
  }
  if (base.endsWith('.entitlements') || INFO_PLIST_RE.test(base)) {
    if (IOS_PATH_RE.test(posixRel)) return false;
    if (rootIsIosOnly && !/(?:^|\/)macos\//i.test(posixRel)) return false;
    if (base.endsWith('.plist') && isIosPlistContent(getCachedText(fullPath, fileCache))) return false;
    return true;
  }
  return (
    TAURI_CONF_RE.test(base) ||
    TAURI_CAP_RE.test(posixRel) ||
    base.startsWith('forge.config.') ||
    base.startsWith('electron-builder.') ||
    base === 'wails.json' ||
    MCP_DESKTOP_CONFIG_RE.test(base) ||
    base.endsWith('.wixproj') ||
    base.endsWith('.nsi') ||
    isFlatpakManifestFile(base, posixRel, fullPath, fileCache) ||
    base === 'snapcraft.yaml' ||
    base.endsWith('.policy') ||
    base.endsWith('.desktop')
  );
}

const HIGH_PRIORITY_ENTRY_CATEGORIES = new Set([
  'desktop_manifest_or_config',
  'committed_credential_file',
  'desktop_ipc_or_preload',
  'desktop_webview_or_window',
  'desktop_protocol_or_updater',
]);

function selectPrioritizedEntries(entryPoints, maxEntries) {
  const buckets = [new Map(), new Map()];
  for (const ep of entryPoints) {
    const priority = ep.categories.some((c) => HIGH_PRIORITY_ENTRY_CATEGORIES.has(c)) ? 0 : 1;
    const bucket = buckets[priority];
    if (!bucket.has(ep.file)) bucket.set(ep.file, []);
    bucket.get(ep.file).push(ep);
  }
  const selected = [];
  for (const byFile of buckets) {
    if (selected.length >= maxEntries) break;
    const queues = [...byFile.values()];
    let cursor = 0;
    let progressed = true;
    while (selected.length < maxEntries && progressed) {
      progressed = false;
      for (const q of queues) {
        if (cursor < q.length) {
          selected.push(q[cursor]);
          progressed = true;
          if (selected.length >= maxEntries) break;
        }
      }
      cursor++;
    }
  }
  return selected;
}

function compactEntryPoints(entryPoints, maxEntries) {
  const byFile = new Map();
  for (const ep of entryPoints) {
    const p = ep.categories.some((c) => HIGH_PRIORITY_ENTRY_CATEGORIES.has(c)) ? 0 : 1;
    let rec = byFile.get(ep.file);
    if (!rec) {
      rec = { file: ep.file, categories: new Set(), lines: new Set(), priority: p, order: byFile.size, epCount: 0 };
      byFile.set(ep.file, rec);
    } else if (p < rec.priority) {
      rec.priority = p;
    }
    for (const c of ep.categories) rec.categories.add(c);
    if (Number.isInteger(ep.line)) rec.lines.add(ep.line);
    rec.epCount++;
  }
  const grouped = [...byFile.values()].sort((a, b) => a.priority - b.priority || a.order - b.order);
  const truncated = maxEntries > 0 && grouped.length > maxEntries;
  const selected = truncated ? grouped.slice(0, maxEntries) : grouped;
  return {
    groupedTotal: grouped.length,
    returned: selected.map((r) => ({
      file: r.file,
      categories: [...r.categories].sort(),
      lines: [...r.lines].sort((a, b) => a - b),
    })),
    returnedEntryCount: selected.reduce((sum, r) => sum + r.epCount, 0),
    truncated,
  };
}

const HIGH_PRIORITY_RED_FLAG_RULES = new Set(['DSK-01', 'DSK-02', 'DSK-05']);
const HIGH_PRIORITY_RED_FLAG_IDS = new Set(['linux_polkit_allow_any_yes']);
const LOW_PRIORITY_RED_FLAG_IDS = new Set(['rust_desktop_rustls_ring']);

function getRedFlagPriority(rf) {
  if (LOW_PRIORITY_RED_FLAG_IDS.has(rf.id)) return 2;
  if (HIGH_PRIORITY_RED_FLAG_RULES.has(rf.rule) || HIGH_PRIORITY_RED_FLAG_IDS.has(rf.id)) return 0;
  return 1;
}

function selectPrioritizedRedFlags(redFlags, maxRedFlags) {
  const tiers = [new Map(), new Map(), new Map()];
  for (const rf of redFlags) {
    const tierIdx = getRedFlagPriority(rf);
    const key = `${rf.rule || ''}/${rf.id || ''}`;
    const bucket = tiers[tierIdx];
    if (!bucket.has(key)) bucket.set(key, []);
    bucket.get(key).push(rf);
  }
  const tierQueues = tiers.map((bucket) =>
    [...bucket.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([, items]) => items)
  );
  const selected = [];
  const cursors = tierQueues.map((qs) => qs.map(() => 0));
  for (let t = 0; t <= 1 && selected.length < maxRedFlags; t++) {
    for (let qi = 0; qi < tierQueues[t].length && selected.length < maxRedFlags; qi++) {
      const q = tierQueues[t][qi];
      if (cursors[t][qi] < q.length) {
        selected.push(q[cursors[t][qi]++]);
      }
    }
  }
  for (let t = 0; t < tierQueues.length && selected.length < maxRedFlags; t++) {
    const qs = tierQueues[t];
    let progressed = true;
    while (selected.length < maxRedFlags && progressed) {
      progressed = false;
      for (let qi = 0; qi < qs.length; qi++) {
        if (cursors[t][qi] < qs[qi].length) {
          selected.push(qs[qi][cursors[t][qi]++]);
          progressed = true;
          if (selected.length >= maxRedFlags) break;
        }
      }
    }
  }
  return selected;
}

function computeRecommendedResources(stacks) {
  const rec = [];
  const add = (p) => {
    if (!rec.includes(p)) rec.push(p);
  };
  if (stacks.includes('windows')) add('resources/01-windows-platform.md');
  if (stacks.includes('macos')) add('resources/02-macos-platform.md');
  if (stacks.includes('linux')) add('resources/03-linux-platform.md');
  if (stacks.includes('electron')) add('resources/stacks/electron.md');
  if (stacks.includes('tauri')) add('resources/stacks/tauri.md');
  if (stacks.includes('rust_native')) add('resources/stacks/rust-native.md');
  if (stacks.includes('dotnet_desktop')) add('resources/stacks/dotnet-desktop.md');
  if (stacks.includes('qt')) add('resources/stacks/qt-desktop.md');
  if (stacks.includes('wails')) add('resources/stacks/wails-go.md');
  if (stacks.includes('python_jvm_desktop')) add('resources/stacks/python-jvm-desktop.md');
  if (stacks.includes('local_ai_mcp')) add('resources/domains/local-ai-mcp.md');
  return rec;
}

const DIAGNOSTIC_CALL_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.vue',
  '.svelte',
  '.astro',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.kts',
  '.swift',
  '.m',
  '.mm',
  '.dart',
  '.cs',
  '.php',
  '.c',
  '.cc',
  '.cpp',
  '.h',
  '.hpp',
]);

const DIAGNOSTIC_CALL_RE =
  /(?:\b(?:throw\s+new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|raise\s+(?:[A-Za-z_][A-Za-z0-9_.]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|(?:Error|Exception|TypeError|RangeError|SyntaxError|ReferenceError|URIError|EvalError|AggregateError|AssertionError|SecurityException|IllegalArgumentException|IllegalStateException|RuntimeException|InvalidOperationException|ArgumentException|ValueError|RuntimeError|PermissionError)|console\.(?:log|info|warn|error|debug|trace|assert)|(?:Console|Debug|Trace)\.Write(?:Line)?|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|panic|print|println|printf|LogError|LogWarning|LogInformation|LogDebug|LogCritical|LogTrace)|fmt\.(?:Errorf|Print|Println|Printf)|errors\.(?:New|Errorf)|Log\.(?:v|d|i|w|e|wtf)|os_log|NSLog|debugPrint|q(?:Warning|Debug|Critical|Fatal|Info)|fatalError|preconditionFailure|assertionFailure|print)|(?:\b(?:panic|eprintln|println|anyhow|bail)!))\s*\(/g;

const JS_REGEX_PREFIX_CHARS = new Set([
  '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '~', '^', '+', '-', '*', '%', '<', '>',
]);
const JS_REGEX_PREFIX_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete', 'await', 'yield', 'else', 'do', 'new',
]);

function canStartJsRegexLiteral(lineText, slashIdx, ext) {
  if (slashIdx + 1 >= lineText.length) return false;
  const next = lineText[slashIdx + 1];
  if (next === '/' || next === '*') return false;
  const isJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  let prev = slashIdx - 1;
  while (prev >= 0 && (lineText[prev] === ' ' || lineText[prev] === '\t')) prev--;
  if (prev < 0) return true;
  const prevCh = lineText[prev];
  if (isJsx && prevCh === '<' && prev === slashIdx - 1) return false;
  if (isJsx && next === '>' && prevCh === '}') return false;
  if (prevCh === '+' && prev > 0 && lineText[prev - 1] === '+') return false;
  if (prevCh === '-' && prev > 0 && lineText[prev - 1] === '-') return false;
  if (JS_REGEX_PREFIX_CHARS.has(prevCh)) return true;
  if (/[A-Za-z0-9_$]/.test(prevCh)) {
    let start = prev;
    while (start > 0 && prev - start < 12 && /[A-Za-z0-9_$]/.test(lineText[start - 1])) start--;
    const word = lineText.slice(start, prev + 1);
    if (!JS_REGEX_PREFIX_KEYWORDS.has(word)) return false;
    let beforeWord = start - 1;
    while (beforeWord >= 0 && (lineText[beforeWord] === ' ' || lineText[beforeWord] === '\t')) beforeWord--;
    if (beforeWord >= 0 && lineText[beforeWord] === '.') return false;
    return true;
  }
  return false;
}

function skipJsRegexLiteral(lineText, pos, ext, budgetRef) {
  if (budgetRef.remaining <= 0 || !canStartJsRegexLiteral(lineText, pos, ext)) return -1;
  let j = pos + 1;
  let inClass = false;
  while (j < lineText.length && budgetRef.remaining > 0) {
    budgetRef.remaining--;
    const c = lineText[j];
    if (c === '\\' && j + 1 < lineText.length) {
      j += 2;
      continue;
    }
    if (c === '[' && !inClass) {
      inClass = true;
      j++;
      continue;
    }
    if (c === ']' && inClass) {
      inClass = false;
      j++;
      continue;
    }
    if (c === '/' && !inClass) {
      j++;
      while (j < lineText.length && /[A-Za-z]/.test(lineText[j])) j++;
      return j;
    }
    j++;
  }
  return -1;
}

function maskDiagnosticLines(codeLines, ext = '.js') {
  if (!Array.isArray(codeLines) || codeLines.length === 0) return codeLines;
  if (ext === '.tf' || ext === '.hcl') {
    return codeLines.map((lineText) => {
      if (!lineText || lineText.length > MAX_LINE_LENGTH || !/\berror_message\s*=/.test(lineText)) return lineText;
      return lineText.replace(
        /(\berror_message\s*=\s*)"((?:[^"\\]|\\.)*)"/g,
        (_m, prefix, inner) => `${prefix}"${' '.repeat(inner.length)}"`
      );
    });
  }
  if (!DIAGNOSTIC_CALL_EXTS.has(ext)) return codeLines;

  const isJs =
    ext === '.ts' ||
    ext === '.tsx' ||
    ext === '.js' ||
    ext === '.jsx' ||
    ext === '.mjs' ||
    ext === '.cjs' ||
    ext === '.mts' ||
    ext === '.cts' ||
    ext === '.vue' ||
    ext === '.svelte' ||
    ext === '.astro';
  const isRust = ext === '.rs';
  const isGo = ext === '.go';
  const isPy = ext === '.py';
  const isSwift = ext === '.swift';
  const isCs = ext === '.cs';
  const isAtString = ext === '.cs' || ext === '.m' || ext === '.mm';
  const MAX_DIAG_SPAN_LINES = 8;

  let diagDepth = 0;
  let spanRemaining = 0;
  let inBacktick = false;
  let inGoBacktick = false;
  let interpDepth = 0;
  let interpQuote = null;
  let interpEsc = false;

  return codeLines.map((lineText) => {
    if (!lineText || lineText.length > MAX_LINE_LENGTH) {
      if (diagDepth > 0 && --spanRemaining <= 0) {
        diagDepth = 0;
        inBacktick = false;
        inGoBacktick = false;
        interpDepth = 0;
        interpQuote = null;
        interpEsc = false;
      }
      return lineText;
    }
    if (diagDepth === 0) {
      DIAGNOSTIC_CALL_RE.lastIndex = 0;
      if (!DIAGNOSTIC_CALL_RE.test(lineText)) return lineText;
    }

    const chars = lineText.split('');
    let i = 0;
    const regexBudget = { remaining: lineText.length };

    const scanDiagRange = (startIdx) => {
      let pos = startIdx;
      while (pos < lineText.length && diagDepth > 0) {
        const ch = lineText[pos];
        if (inGoBacktick) {
          if (ch === '`') {
            inGoBacktick = false;
          } else if (diagDepth === 1) {
            chars[pos] = ' ';
          }
          pos++;
          continue;
        }
        if (inBacktick) {
          if (interpDepth > 0) {
            if (interpQuote) {
              if (interpEsc) interpEsc = false;
              else if (ch === '\\') interpEsc = true;
              else if (ch === interpQuote) interpQuote = null;
              pos++;
              continue;
            }
            if (ch === "'" || ch === '"') {
              interpQuote = ch;
              pos++;
              continue;
            }
            if (isJs && ch === '/') {
              const rxEnd = skipJsRegexLiteral(lineText, pos, ext, regexBudget);
              if (rxEnd > pos) {
                pos = rxEnd;
                continue;
              }
            }
            if (ch === '{') interpDepth++;
            else if (ch === '}') {
              interpDepth--;
              if (interpDepth === 0) {
                interpQuote = null;
                interpEsc = false;
              }
            }
            pos++;
            continue;
          }
          if (ch === '\\' && pos + 1 < lineText.length) {
            if (diagDepth === 1) {
              chars[pos] = ' ';
              chars[pos + 1] = ' ';
            }
            pos += 2;
            continue;
          }
          if (ch === '$' && lineText[pos + 1] === '{') {
            interpDepth = 1;
            pos += 2;
            continue;
          }
          if (ch === '`') {
            inBacktick = false;
            pos++;
            continue;
          }
          if (diagDepth === 1) chars[pos] = ' ';
          pos++;
          continue;
        }
        if (isAtString && ch === '@' && lineText[pos + 1] === '"') {
          const isCsInterpVerbatim = isCs && pos > 0 && lineText[pos - 1] === '$';
          let j = pos + 2;
          let csBrace = 0;
          while (j < lineText.length) {
            if (isCsInterpVerbatim) {
              if (csBrace > 0) {
                if (lineText[j] === '{') csBrace++;
                else if (lineText[j] === '}') csBrace--;
                j++;
                continue;
              }
              if (lineText[j] === '{') {
                if (lineText[j + 1] === '{') {
                  if (diagDepth === 1) {
                    chars[j] = ' ';
                    chars[j + 1] = ' ';
                  }
                  j += 2;
                  continue;
                }
                csBrace = 1;
                j++;
                continue;
              }
            }
            if (ext === '.cs' && lineText[j] === '"' && lineText[j + 1] === '"') {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (ext !== '.cs' && lineText[j] === '\\' && j + 1 < lineText.length) {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (lineText[j] === '"') break;
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (isCs && ch === '$' && lineText[pos + 1] === '@' && lineText[pos + 2] === '"') {
          let j = pos + 3;
          let csBrace = 0;
          while (j < lineText.length) {
            if (csBrace > 0) {
              if (lineText[j] === '{') csBrace++;
              else if (lineText[j] === '}') csBrace--;
              j++;
              continue;
            }
            if (lineText[j] === '{') {
              if (lineText[j + 1] === '{') {
                if (diagDepth === 1) {
                  chars[j] = ' ';
                  chars[j + 1] = ' ';
                }
                j += 2;
                continue;
              }
              csBrace = 1;
              j++;
              continue;
            }
            if (lineText[j] === '"' && lineText[j + 1] === '"') {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (lineText[j] === '"') break;
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (ch === '`' && isJs) {
          inBacktick = true;
          interpDepth = 0;
          pos++;
          continue;
        }
        if (ch === '`' && isGo) {
          let j = pos + 1;
          while (j < lineText.length && lineText[j] !== '`') {
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          if (j >= lineText.length) {
            inGoBacktick = true;
            pos = lineText.length;
          } else {
            pos = j + 1;
          }
          continue;
        }
        if (isJs && ch === '/') {
          const rxEnd = skipJsRegexLiteral(lineText, pos, ext, regexBudget);
          if (rxEnd > pos) {
            pos = rxEnd;
            continue;
          }
        }
        if (ch === '"' || (ch === "'" && !isRust)) {
          const quote = ch;
          const isPyFString =
            isPy &&
            pos > 0 &&
            /(?:^|[^A-Za-z0-9_])(?:[rRuUbB]?[fF]|[fF][rR])$/.test(lineText.slice(Math.max(0, pos - 3), pos));
          const isCsInterp = isCs && quote === '"' && pos > 0 && lineText[pos - 1] === '$';
          let j = pos + 1;
          let interpBrace = 0;
          let swiftParen = 0;
          while (j < lineText.length) {
            const c = lineText[j];
            if (isPyFString || isCsInterp) {
              if (interpBrace > 0) {
                if (c === '{') interpBrace++;
                else if (c === '}') interpBrace--;
                j++;
                continue;
              }
              if (c === '{') {
                if (lineText[j + 1] === '{') {
                  if (diagDepth === 1) {
                    chars[j] = ' ';
                    chars[j + 1] = ' ';
                  }
                  j += 2;
                  continue;
                }
                interpBrace = 1;
                j++;
                continue;
              }
            }
            if (isSwift && quote === '"') {
              if (swiftParen > 0) {
                if (c === '(') swiftParen++;
                else if (c === ')') swiftParen--;
                j++;
                continue;
              }
              if (c === '\\' && lineText[j + 1] === '(') {
                swiftParen = 1;
                j += 2;
                continue;
              }
            }
            if (c === '\\' && j + 1 < lineText.length) {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (c === quote) break;
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (ch === '(') diagDepth++;
        else if (ch === ')') diagDepth--;
        pos++;
      }
      return pos;
    };

    let scanPos = 0;
    let preQuote = null;
    let preVerbatim = false;
    let preEsc = false;

    if (diagDepth > 0) {
      i = scanDiagRange(0);
      scanPos = i;
    }

    while (i < lineText.length) {
      DIAGNOSTIC_CALL_RE.lastIndex = i;
      const m = DIAGNOSTIC_CALL_RE.exec(lineText);
      if (!m) break;
      for (let k = scanPos; k < m.index; k++) {
        const c = lineText[k];
        if (preQuote) {
          if (preVerbatim) {
            if (c === '"' && lineText[k + 1] === '"') {
              k++;
            } else if (c === '"') {
              preQuote = null;
              preVerbatim = false;
            }
          } else if (preEsc) {
            preEsc = false;
          } else if (c === '\\' && !(isGo && preQuote === '`')) {
            preEsc = true;
          } else if (c === preQuote) {
            preQuote = null;
          }
        } else if (isJs && c === '/') {
          const rxEnd = skipJsRegexLiteral(lineText, k, ext, regexBudget);
          if (rxEnd > k) {
            k = rxEnd - 1;
          }
        } else if (ext === '.cs' && c === '@' && lineText[k + 1] === '"') {
          preQuote = '"';
          preVerbatim = true;
          k++;
        } else if (c === '"' || (c === "'" && !isRust) || (c === '`' && (isJs || isGo))) {
          preQuote = c;
          preVerbatim = false;
        }
      }
      scanPos = m.index;
      if (preQuote) {
        i = m.index + m[0].length;
        continue;
      }
      diagDepth = 1;
      spanRemaining = MAX_DIAG_SPAN_LINES;
      i = scanDiagRange(m.index + m[0].length);
      scanPos = i;
      preQuote = null;
      preVerbatim = false;
      preEsc = false;
    }

    if (diagDepth > 0 && --spanRemaining <= 0) {
      diagDepth = 0;
      inBacktick = false;
      inGoBacktick = false;
      interpDepth = 0;
      interpQuote = null;
      interpEsc = false;
    }

    return chars.join('');
  });
}

function maskDiagnosticMessageStrings(lineText, ext = '.js') {
  return maskDiagnosticLines([lineText], ext)[0];
}

function buildInventory(targetDir = '.', options = {}) {
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries >= 0 ? options.maxEntries : 200;
  const maxRedFlags = Number.isInteger(options.maxRedFlags) && options.maxRedFlags >= 0 ? options.maxRedFlags : 100;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles >= 0 ? options.maxFiles : DEFAULT_MAX_FILES;
  const includeTests = Boolean(options.includeTests);
  const compact = Boolean(options.compact);
  const resolvedRoot = path.resolve(targetDir || '.');
  const coverageTracker = createCoverageTracker();
  const { files: allFiles, truncated: filesTruncated } = walkFiles(resolvedRoot, maxFiles, coverageTracker);
  const fileCache = new Map();
  const stackFiles = includeTests
    ? allFiles
    : allFiles.filter((f) => !isNonProdStackPath(toPosixPath(path.relative(resolvedRoot, f)), path.basename(f)));
  const nonProdStackFiles = includeTests
    ? []
    : allFiles.filter((f) => isNonProdStackPath(toPosixPath(path.relative(resolvedRoot, f)), path.basename(f)));
  const baseNames = new Set(stackFiles.map((f) => path.basename(f)));
  const relEntries = stackFiles.map((f) => ({
    full: f,
    base: path.basename(f),
    rel: toPosixPath(path.relative(resolvedRoot, f)),
  }));
  const rootIsIosOnly = computeRootIosOnly(relEntries, baseNames, fileCache);
  const stacks = detectStacks(stackFiles, fileCache, resolvedRoot);
  const excludedStackSignals = collectExcludedStackSignals(nonProdStackFiles, stacks, fileCache, resolvedRoot);
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;
  let skippedOverlongLines = 0;

  const repoHasElectron = stacks.includes('electron');

  for (const filePath of allFiles) {
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));
    const safeRel = sanitizeOutputPath(posixRel);
    const isTestFile = isTestOrFixturePath(posixRel, base);

    if (isBinaryCredentialFile(ext)) {
      if (!includeTests && isTestFile) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      } else {
        entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
        recordSkippedFile(coverageTracker, posixRel, 'binary_credential_file');
      }
      fileCache.delete(filePath);
      continue;
    }

    if (isDesktopManifest(base, posixRel, filePath, fileCache, rootIsIosOnly) && (includeTests || !isTestFile)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['desktop_manifest_or_config'] });
    } else if (isSensitiveCredentialFile(ext, base) && (includeTests || !isTestFile)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
    }

    const isCrossOsIosApple =
      APPLE_DESKTOP_EXTS.has(ext) &&
      (IOS_PATH_RE.test(posixRel) || (rootIsIosOnly && !/(?:^|\/)macos\//i.test(posixRel)));
    const isCandidate =
      !isCrossOsIosApple &&
      (CODE_EXTS.has(ext) ||
        TAURI_CONF_RE.test(base) ||
        TAURI_CAP_RE.test(posixRel) ||
        isRedFlagCandidateFile(ext, base, posixRel));
    const scanCode =
      !isCrossOsIosApple &&
      (includeTests || !isTestFile) &&
      (CODE_EXTS.has(ext) || TAURI_CONF_RE.test(base) || TAURI_CAP_RE.test(posixRel) || MCP_DESKTOP_CONFIG_RE.test(base));
    let applicableRedFlags = [];
    if (!isCrossOsIosApple && isRedFlagCandidateFile(ext, base, posixRel)) {
      if (!includeTests && isTestFile) {
        skippedTestFiles++;
      } else {
        applicableRedFlags = RED_FLAG_RULES.filter((r) => r.matchFile(ext, base, posixRel));
      }
    }
    if (!includeTests && isTestFile && isCandidate) {
      recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
    }

    if (!scanCode && applicableRedFlags.length === 0) {
      if (isSensitiveCredentialFile(ext, base) && (includeTests || !isTestFile)) {
        recordSkippedFile(coverageTracker, posixRel, 'unsupported_credential_file');
      } else if (isSensitiveCredentialFile(ext, base) && !includeTests && isTestFile && !isCandidate) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      }
      fileCache.delete(filePath);
      continue;
    }

    const content = getCachedText(filePath, fileCache);
    fileCache.delete(filePath);
    if (content === null) {
      recordSkippedFile(coverageTracker, posixRel, classifyUnreadable(filePath));
      continue;
    }
    if (!content) continue;
    coverageTracker.scannedFiles++;
    if (ext === '.plist' && isIosPlistContent(content)) continue;

    const isWinManifest = ext === '.manifest' ? WIN_MANIFEST_CONTENT_RE.test(content) : false;
    const isFlatpakManifest = FLATPAK_MANIFEST_RE.test(posixRel) || (REVERSE_DNS_FLATPAK_RE.test(base) && hasFlatpakManifestContent(content));
    const rawLines = content.split(/\r?\n/);
    const lines = maskFileComments(rawLines, ext);
    const codeLines = maskDiagnosticLines(
      lines.map((lineText) => {
        if (lineText.length > MAX_LINE_LENGTH) return '';
        return isCommentLine(lineText, ext, base) ? '' : stripInlineComment(lineText, ext, base);
      }),
      ext
    );
    const fileHasElectronContext = JS_TS_EXTS.has(ext)
      ? codeLines.some((l) => Boolean(l && ELECTRON_CONTEXT_RE.test(l)))
      : false;
    const fileCtx = {
      ext,
      base,
      scriptSrcLines: null,
      cspFollowCache: new Map(),
      scopeFollowCache: new Map(),
      tauriCapIndex: null,
      failedLookaheadLines: new Set(),
      passiveShellHeredocLines: null,
      hasRustlsImport: undefined,
    };
    const seenOllamaLines = new Set();

    lines.forEach((lineText, idx) => {
      if (lineText.length > MAX_LINE_LENGTH) {
        skippedOverlongLines++;
        return;
      }
      const codeLine = codeLines[idx];

      if (scanCode && codeLine.trim()) {
        const matched = [];
        for (const pat of ENTRY_POINT_PATTERNS) {
          if (pat.regex.test(codeLine)) matched.push(pat.type);
        }
        if (matched.length > 0) {
          entryPoints.push({ file: safeRel, line: idx + 1, categories: matched });
        }
      }

      if (applicableRedFlags.length > 0 && codeLine.trim()) {
        for (const rf of applicableRedFlags) {
          if (rf.requiresElectronContext && JS_TS_EXTS.has(ext) && !fileHasElectronContext) continue;
          if (rf.requiresElectronRepoOrContext && JS_TS_EXTS.has(ext) && !fileHasElectronContext && !repoHasElectron) continue;
          if (rf.requiresWinManifestContent && !isWinManifest) continue;
          if (rf.requiresFlatpakContent && !isFlatpakManifest) continue;
          const lineRe = rf._globalRegex;
          lineRe.lastIndex = 0;
          let matchedRule = false;
          let match;
          while ((match = lineRe.exec(codeLine)) !== null) {
            if (
              (!rf.customCheck || rf.customCheck(codeLines, idx, match, fileCtx)) &&
              (!rf.nextLineRegex || matchesNextLine(lines, codeLines, idx, match, rf.nextLineRegex, ext, base)) &&
              (!rf.codeLookaheadRegex || matchesCodeLookahead(codeLines, idx, match, rf))
            ) {
              matchedRule = true;
              break;
            }
            if (match[0].length === 0) lineRe.lastIndex++;
          }
          if (!matchedRule) continue;
          if (rf.id === 'desktop_ollama_unauthenticated_exposure') seenOllamaLines.add(idx + 1);
          redFlags.push({
            id: rf.id,
            rule: rf.rule,
            signal: rf.signal,
            requires_falsification: true,
            file: safeRel,
            line: idx + 1,
            message: rf.message,
          });
        }
      }
    });

    if (
      applicableRedFlags.some((rf) => rf.id === 'desktop_ollama_unauthenticated_exposure') &&
      (COMPOSE_FILE_RE.test(base) || ext === '.sh' || ext === '.bash')
    ) {
      const dockerHits = scanOllamaDockerExposure(codeLines, ext, base);
      for (const hit of dockerHits) {
        if (seenOllamaLines.has(hit.line)) continue;
        seenOllamaLines.add(hit.line);
        redFlags.push({
          id: 'desktop_ollama_unauthenticated_exposure',
          rule: 'DSK-06',
          signal: 'HIGH_RISK_PATTERN',
          requires_falsification: true,
          file: safeRel,
          line: hit.line,
          message: hit.message,
        });
      }
      // Surface ollama/ollama lines in Compose/shell as Pass 2 entry points even when ports use variables (${OLLAMA_PORT})
      for (let idx = 0; idx < codeLines.length; idx++) {
        if (codeLines[idx] && OLLAMA_ANY_MARKER_RE.test(codeLines[idx]) && !scanCode) {
          entryPoints.push({ file: safeRel, line: idx + 1, categories: ['desktop_os_sandbox_or_privilege'] });
        }
      }
    }
  }

  const summaryByCategory = {};
  for (const ep of entryPoints) {
    for (const cat of ep.categories) {
      summaryByCategory[cat] = (summaryByCategory[cat] || 0) + 1;
    }
  }
  const redFlagsByRule = {};
  for (const rf of redFlags) {
    redFlagsByRule[rf.rule] = (redFlagsByRule[rf.rule] || 0) + 1;
  }

  const compacted = compact ? compactEntryPoints(entryPoints, maxEntries) : null;
  const truncated = compact ? compacted.truncated : maxEntries > 0 && entryPoints.length > maxEntries;
  const returned = compact
    ? compacted.returned
    : truncated
      ? selectPrioritizedEntries(entryPoints, maxEntries)
      : entryPoints;
  const returnedEntryCount = compact ? compacted.returnedEntryCount : returned.length;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? selectPrioritizedRedFlags(redFlags, maxRedFlags) : redFlags;

  return {
    platform: 'desktop',
    paths_are_untrusted_data: true,
    target: sanitizeOutputPath(resolvedRoot),
    detected_stacks: stacks,
    recommended_resources: computeRecommendedResources(stacks),
    total_files_walked: allFiles.length,
    total_files_scanned: coverageTracker.scannedFiles,
    coverage: buildCoverageReport(coverageTracker, allFiles, {
      filesTruncated,
      skippedOverlongLines,
      rootDir: resolvedRoot,
      excludedStackSignals,
    }),
    files_truncated: filesTruncated,
    max_files_limit: maxFiles,
    skipped_overlong_lines: skippedOverlongLines,
    total_entry_points: entryPoints.length,
    returned_entry_points: returnedEntryCount,
    ...(compact
      ? {
          compact: true,
          total_entry_files: compacted.groupedTotal,
          returned_entry_files: returned.length,
        }
      : {}),
    truncated,
    summary_by_category: summaryByCategory,
    entry_points: returned,
    red_flags_note: RED_FLAGS_NOTE,
    red_flags_include_tests: includeTests,
    red_flags_skipped_test_files: skippedTestFiles,
    total_red_flags: redFlags.length,
    returned_red_flags: returnedRedFlags.length,
    red_flags_truncated: redFlagsTruncated,
    red_flags_by_rule: redFlagsByRule,
    red_flags: returnedRedFlags,
  };
}

function scanRedFlags(targetDir = '.', options = {}) {
  const inv = buildInventory(targetDir, {
    maxEntries: 0,
    maxRedFlags: options.maxRedFlags ?? 100,
    maxFiles: options.maxFiles,
    includeTests: Boolean(options.includeTests),
  });
  return {
    platform: 'desktop',
    paths_are_untrusted_data: true,
    target: inv.target,
    detected_stacks: inv.detected_stacks,
    total_files_walked: inv.total_files_walked,
    total_files_scanned: inv.total_files_scanned,
    coverage: inv.coverage,
    files_truncated: inv.files_truncated,
    skipped_overlong_lines: inv.skipped_overlong_lines,
    red_flags_note: inv.red_flags_note,
    include_tests: inv.red_flags_include_tests,
    skipped_test_files: inv.red_flags_skipped_test_files,
    total_red_flags: inv.total_red_flags,
    returned_red_flags: inv.returned_red_flags,
    truncated: inv.red_flags_truncated,
    red_flags_by_rule: inv.red_flags_by_rule,
    red_flags: inv.red_flags,
  };
}

function isValidDesktopRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^DSK-(\d{2})$/.exec(rule);
  if (!match) return false;
  const num = Number(match[1]);
  return num >= 1 && num <= 16;
}

function isPathWithin(basePath, candidatePath) {
  const normBase = process.platform === 'win32' || process.platform === 'darwin' ? basePath.toLowerCase() : basePath;
  const normCand = process.platform === 'win32' || process.platform === 'darwin' ? candidatePath.toLowerCase() : candidatePath;
  const prefix = normBase.endsWith(path.sep) ? normBase : normBase + path.sep;
  return normCand === normBase || normCand.startsWith(prefix);
}

function verifyLocationOnDisk(rootDir, location, fileLinesCache, options = {}) {
  const trimmed = location.trim();
  const match = /^(.+?):(\d+)(?::(\d+))?$/.exec(trimmed);
  if (!match) {
    const sep = trimmed.lastIndexOf(':');
    if (sep <= 0) return `location "${location}" must be in "file:line" format when --root is set.`;
    return `location "${location}" has invalid line number "${trimmed.slice(sep + 1).trim()}".`;
  }
  const relFile = match[1].trim();
  const lineNum = Number(match[2]);
  const colNum = match[3] !== undefined ? Number(match[3]) : null;
  if (!relFile) return `location "${location}" must be in "file:line" format when --root is set.`;
  if (!Number.isInteger(lineNum) || lineNum < 1 || (colNum !== null && (!Number.isInteger(colNum) || colNum < 1))) {
    return `location "${location}" has invalid line number "${match[2]}".`;
  }
  let realRoot;
  try {
    realRoot = fs.realpathSync(path.resolve(rootDir));
  } catch {
    return `invalid --root directory "${rootDir}".`;
  }
  const fullPath = path.resolve(realRoot, relFile);
  if (!isPathWithin(realRoot, fullPath)) {
    return `location "${location}" escapes --root directory.`;
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  if (!isPathWithin(realRoot, realTarget)) {
    return `location "${location}" resolves via symlink outside --root directory.`;
  }
  try {
    if (!fs.statSync(realTarget).isFile()) {
      return `location "${location}" references a file that does not exist under --root.`;
    }
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  const ext = path.extname(realTarget).toLowerCase();
  const base = path.basename(realTarget);
  const needsMasking = XML_COMMENT_EXTS.has(ext) || ext === '.py' || C_STYLE_COMMENT_EXTS.has(ext);
  let cached = fileLinesCache.get(realTarget);
  if (cached === undefined) {
    const content = safeReadText(realTarget);
    if (content === null) return `location "${location}" could not be read under --root.`;
    const rawLines = content.split(/\r?\n/);
    const maskedLines = needsMasking ? maskFileComments(rawLines, ext) : null;
    cached = { rawLines, maskedLines };
    fileLinesCache.set(realTarget, cached);
  }
  if (lineNum > cached.rawLines.length) {
    return `location "${location}" line ${lineNum} exceeds file length (${cached.rawLines.length} lines).`;
  }
  const rawLine = cached.rawLines[lineNum - 1];
  if (!rawLine.trim()) {
    return `location "${location}" points at a blank line; cite the line that contains the vulnerable code or config.`;
  }
  if (
    options.rejectCommentLine &&
    (isCommentLine(rawLine, ext, base) || (cached.maskedLines !== null && !cached.maskedLines[lineNum - 1].trim()))
  ) {
    return `location "${location}" points at a comment-only line; EXPLOITABLE findings must cite executable code or config.`;
  }
  if (options.codeSnippet !== undefined && options.codeSnippet !== null) {
    if (typeof options.codeSnippet !== 'string' || options.codeSnippet.replace(/\s+/g, '').length < MIN_CODE_SNIPPET_CHARS) {
      return `code_snippet must be a string with at least ${MIN_CODE_SNIPPET_CHARS} non-whitespace characters.`;
    }
    const snippetTrimmed = options.codeSnippet.trim();
    const snippetLineCount = Math.max(1, snippetTrimmed.split(/\r?\n/).length);
    const startIdx = lineNum - 1;
    const endIdx = Math.min(cached.rawLines.length - 1, lineNum - 1 + snippetLineCount - 1);
    const rawSlice = cached.rawLines.slice(startIdx, endIdx + 1);
    const sourceSlice =
      options.rejectCommentLine && cached.maskedLines !== null
        ? cached.maskedLines.slice(startIdx, endIdx + 1)
        : rawSlice;
    const comparableSlice = options.rejectCommentLine
      ? sourceSlice.map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
      : sourceSlice;
    const windowNorm = comparableSlice.join('\n').trim().replace(/\s+/g, ' ');
    const snippetNorm = snippetTrimmed.replace(/\s+/g, ' ');
    if (!windowNorm.includes(snippetNorm)) {
      let matchedVerbatimWithComment = false;
      const rawWindowNorm = rawSlice.join('\n').trim().replace(/\s+/g, ' ');
      if (options.rejectCommentLine && rawWindowNorm.includes(snippetNorm)) {
        const snippetLines = snippetTrimmed.split(/\r?\n/);
        const snippetMasked = needsMasking ? maskFileComments(snippetLines, ext) : snippetLines;
        const snippetCodeNorm = snippetMasked
          .map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
          .join('\n')
          .trim()
          .replace(/\s+/g, ' ');
        if (snippetCodeNorm.replace(/\s+/g, '').length >= MIN_CODE_SNIPPET_CHARS && windowNorm.includes(snippetCodeNorm)) {
          matchedVerbatimWithComment = true;
        }
      }
      if (!matchedVerbatimWithComment) {
        return `code_snippet does not match actual code around "${location}" on disk.`;
      }
    }
  }
  return null;
}

const TRACE_LINKS = ['entry_point', 'data_flow', 'failed_control', 'impact'];
const MIN_TRACE_LINK_CHARS = 8;
const MIN_CODE_SNIPPET_CHARS = 4;

function checkTraceQuality(trace) {
  if (!TRACE_LINKS.every((key) => isNonEmptyString(trace[key]))) return [];
  const problems = [];
  const tooShort = TRACE_LINKS.filter((key) => trace[key].trim().length < MIN_TRACE_LINK_CHARS);
  if (tooShort.length > 0) {
    problems.push(
      `exploit_trace links too short (< ${MIN_TRACE_LINK_CHARS} chars): ${tooShort.join(', ')}. Describe the concrete route, sink, missing control, and impact.`
    );
  }
  const lowEntropy = TRACE_LINKS.filter((key) => {
    const val = trace[key].trim();
    const compact = val.replace(/\s+/g, '').toLowerCase();
    return val.length >= MIN_TRACE_LINK_CHARS && (new Set(compact).size < 4 || !/[a-z0-9]{2,}/i.test(val));
  });
  if (lowEntropy.length > 0) {
    problems.push(
      `exploit_trace links lack meaningful detail (placeholder/repeated chars): ${lowEntropy.join(', ')}.`
    );
  }
  const normalized = TRACE_LINKS.map((key) => trace[key].trim().toLowerCase().replace(/\s+/g, ' '));
  if (new Set(normalized).size < TRACE_LINKS.length) {
    problems.push('exploit_trace links must be distinct (repeated text carries no evidence).');
  }
  return problems;
}

function validateFindings(payload, options = {}) {
  const errors = [];
  const rootDir = options.rootDir ? path.resolve(options.rootDir) : null;
  const fileLinesCache = new Map();
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.findings)) {
    return { valid: false, errors: ['Root JSON must be an object containing a "findings" array.'] };
  }

  const allowedStatuses = new Set(['EXPLOITABLE', 'UNVERIFIED', 'HARDENING']);
  const exploitableSeverities = new Set(['CRITICAL', 'HIGH', 'MEDIUM']);
  const nonExploitableSeverities = new Set(['LOW', 'INFO', null, undefined]);
  const seenIds = new Set();
  if (options.requireRoot && !rootDir) {
    errors.push(
      '--root <dir> is required so file:line locations are verified on disk (or pass --allow-unverified-locations to skip disk checks).'
    );
  }
  let rootValid = false;
  if (rootDir) {
    try {
      if (fs.statSync(rootDir).isDirectory()) {
        fs.realpathSync(rootDir);
        rootValid = true;
      } else {
        errors.push(`invalid --root directory "${options.rootDir}" (not a directory).`);
      }
    } catch {
      errors.push(`invalid --root directory "${options.rootDir}".`);
    }
  }

  let snippetsVerified = 0;
  const missingSnippetExploitableIds = [];

  payload.findings.forEach((item, index) => {
    const prefix = `findings[${index}] (${item && isNonEmptyString(item.id) ? item.id : 'no-id'})`;
    if (!item || typeof item !== 'object') {
      errors.push(`${prefix}: finding must be an object.`);
      return;
    }
    if (!isNonEmptyString(item.id)) {
      errors.push(`${prefix}: missing non-empty "id".`);
    } else if (seenIds.has(item.id)) {
      errors.push(`${prefix}: duplicate finding "id" "${item.id}".`);
    } else {
      seenIds.add(item.id);
    }
    if (!isValidDesktopRule(item.rule)) {
      errors.push(`${prefix}: missing or invalid "rule" (expected DSK-01..16).`);
    }
    const hasSnippetField = item.code_snippet !== undefined;
    let snippetFormatValid = true;
    if (hasSnippetField) {
      if (typeof item.code_snippet !== 'string' || item.code_snippet.replace(/\s+/g, '').length < MIN_CODE_SNIPPET_CHARS) {
        errors.push(`${prefix}: "code_snippet" must be a string with at least ${MIN_CODE_SNIPPET_CHARS} non-whitespace characters.`);
        snippetFormatValid = false;
      }
    }
    if (!isNonEmptyString(item.location)) {
      errors.push(`${prefix}: missing "location" (expected "file:line").`);
    } else if (rootDir && rootValid) {
      const locErr = verifyLocationOnDisk(rootDir, item.location, fileLinesCache, {
        rejectCommentLine: item.status === 'EXPLOITABLE',
        codeSnippet: hasSnippetField && snippetFormatValid ? item.code_snippet : undefined,
      });
      if (locErr) errors.push(`${prefix}: ${locErr}`);
      else if (hasSnippetField && snippetFormatValid) snippetsVerified++;
    }
    if (!allowedStatuses.has(item.status)) {
      errors.push(`${prefix}: invalid "status" "${item.status}" (must be EXPLOITABLE, UNVERIFIED, or HARDENING).`);
      return;
    }
    if (item.status === 'EXPLOITABLE') {
      if (!exploitableSeverities.has(item.severity)) {
        errors.push(`${prefix}: EXPLOITABLE finding must have severity CRITICAL, HIGH, or MEDIUM.`);
      }
      const trace = item.exploit_trace;
      if (
        !trace ||
        typeof trace !== 'object' ||
        !isNonEmptyString(trace.entry_point) ||
        !isNonEmptyString(trace.data_flow) ||
        !isNonEmptyString(trace.failed_control) ||
        !isNonEmptyString(trace.impact)
      ) {
        errors.push(
          `${prefix}: EXPLOITABLE finding requires non-empty 4-link "exploit_trace" strings (entry_point, data_flow, failed_control, impact).`
        );
      }
      if (trace && typeof trace === 'object') {
        for (const problem of checkTraceQuality(trace)) errors.push(`${prefix}: ${problem}`);
      }
      if (item.falsification_checked !== true) {
        errors.push(`${prefix}: EXPLOITABLE finding must set "falsification_checked": true.`);
      }
      if (!hasSnippetField) {
        if (options.requireSnippet) {
          errors.push(
            `${prefix}: EXPLOITABLE finding requires non-empty "code_snippet" matching the cited location when --require-snippet is set.`
          );
        } else if (rootDir && rootValid) {
          missingSnippetExploitableIds.push(isNonEmptyString(item.id) ? item.id : `findings[${index}]`);
        }
      }
    }
    if (item.status === 'UNVERIFIED') {
      if (item.severity !== null && item.severity !== undefined) {
        errors.push(`${prefix}: UNVERIFIED finding MUST NOT have a severity score (found "${item.severity}").`);
      }
      if (!isNonEmptyString(item.verification_needed)) {
        errors.push(`${prefix}: UNVERIFIED finding must specify non-empty "verification_needed".`);
      }
    }
    if (item.status === 'HARDENING') {
      if (!nonExploitableSeverities.has(item.severity)) {
        errors.push(`${prefix}: HARDENING note cannot have CRITICAL/HIGH/MEDIUM severity (found "${item.severity}").`);
      }
    }
  });

  const warnings = [];
  if (!rootDir && payload.findings.length > 0) {
    warnings.push('Locations were NOT verified on disk. Re-run with --root <dir> so file:line evidence is checked.');
  } else if (missingSnippetExploitableIds.length > 0) {
    warnings.push(
      `EXPLOITABLE finding(s) omitted "code_snippet" (${missingSnippetExploitableIds.join(', ')}). Quote the cited code so --root verifies content, not only line bounds (or pass --require-snippet to enforce).`
    );
  }
  const result = {
    valid: errors.length === 0,
    total_findings: payload.findings.length,
    errors,
    locations_verified: Boolean(rootDir && rootValid),
    snippets_verified: snippetsVerified,
  };
  if (warnings.length > 0) {
    result.warnings = warnings;
  }
  return result;
}

function runSelfTest() {
  const assertions = [];
  const assert = (cond, msg) => {
    if (!cond) {
      console.error(`desktop-guard self-test failed: ${msg}`);
      process.exit(1);
    }
    assertions.push(msg);
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'desktop-guard-test-'));
  const vulnDir = path.join(tmpDir, 'vuln');
  const safeDir = path.join(tmpDir, 'safe');
  try {
    const vulnFixtures = {
      'package.json': JSON.stringify({ dependencies: { electron: '45.0.0', '@tauri-apps/api': '2.13.0' } }),
      'forge.config.js': [
        'const { FuseV1Options } = require("@electron/fuses");',
        'module.exports = { fuses: { [FuseV1Options.RunAsNode]: true } };',
      ].join('\n'),
      'src/main.ts': [
        'const win = new BrowserWindow({',
        '  webPreferences: {',
        '    nodeIntegration: true,',
        '    contextIsolation: false,',
        '    sandbox: false,',
        '    webSecurity: false,',
        '    allowRunningInsecureContent: true,',
        '    webviewTag: true,',
        '    commandLineSwitches: ["--disable-features"],',
        '  },',
        '});',
        "app.commandLine.appendSwitch('ignore-certificate-errors');",
        "app.on('certificate-error', (e, _wc, _u, _err, _c, cb) => {",
        '  e.preventDefault();',
        '  cb(true);',
        '});',
        'await check({ allowDowngrades: true });',
      ].join('\n'),
      'src-tauri/tauri.conf.json': [
        '{',
        '  "app": { "security": { "csp": null, "dangerousDisableAssetCspModification": true, "assetProtocol": { "scope": ["$APPDATA/*", "**"] } } },',
        '  "plugins": { "updater": { "dangerousInsecureTransportProtocol": true } }',
        '}',
      ].join('\n'),
      'src-tauri/csp-bad/tauri.conf.json': '{"app":{"security":{"csp":"default-src \'self\'; script-src \'self\' blob:"}}}\n',
      'src-tauri/capabilities/main.json': [
        '{',
        '  "permissions": [',
        '    { "identifier": "fs:allow-read-file", "allow": [{ "path": "**" }] },',
        '    { "identifier": "shell:allow-execute", "allow": [{ "name": "run-bash", "cmd": "bash", "args": true }] }',
        '  ]',
        '}',
      ].join('\n'),
      'native/win/vault.cs': [
        'ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);',
        'handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;',
        'var fmt = new BinaryFormatter();',
      ].join('\n'),
      'native/win/app.manifest': '<requestedExecutionLevel level="requireAdministrator" uiAccess="false" />\n',
      'macos/App.entitlements': '<dict>\n  <key>com.apple.security.get-task-allow</key>\n  <true/>\n</dict>\n',
      'macos/Keychain.swift': 'let access = kSecAttrAccessibleAlwaysThisDeviceOnly\n',
      'macos/Info.plist': [
        '<dict>',
        '  <key>NSAllowsArbitraryLoads</key>',
        '  <true/>',
        '  <key>SUFeedURL</key>',
        '  <string>http://updates.example.com/appcast.xml</string>',
        '</dict>',
      ].join('\n'),
      'flatpak/com.example.App.yml': 'finish-args:\n  - --filesystem=xdg-config/autostart\n',
      'snap/snapcraft.yaml': 'name: example\nconfinement: classic\n',
      'linux/com.example.helper.policy': '<defaults><allow_any>yes</allow_any></defaults>\n',
      'linux/myapp.desktop': '[Desktop Entry]\nExec=/usr/bin/myapp --no-sandbox -- %u\n',
      'Cargo.toml': '[package]\nname = "demo-gui"\n[dependencies]\niced = "0.14"\n',
      'src/app.rs': [
        'let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);',
        'let _ = std::process::Command::new("sh").args(["-c", cmd]);',
        'let _ = rustls::crypto::ring::default_provider().install_default();',
        'let _ = unsafe { rkyv::api::high::from_bytes_unchecked::<Msg>(&buf) };',
        'let _: Msg = bincode::deserialize(&buf)?;',
        'let _ = tokio_tar::Archive::new(reader);',
        'let _ = std::env::var("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS");',
        'let _ = std::net::TcpListener::bind("0.0.0.0:9876");',
      ].join('\n') + '\n',
      '.mcp.json': '{"mcpServers":{"local":{"env":{"OLLAMA_HOST":"0.0.0.0:11434"}}}}\n',
      'qt/webview.cpp': 'settings->setAttribute(QWebEngineSettings::LocalContentCanAccessRemoteUrls, true);\n',
      'tests/window.test.ts': 'const cfg = { nodeIntegration: true };\n',
      'src/parser_test.rs': 'let _: Msg = bincode::deserialize(&buf)?;\n',
    };

    const safeFixtures = {
      'package.json': JSON.stringify({ dependencies: { electron: '45.0.0', '@tauri-apps/api': '2.13.0' } }),
      'forge.config.js': [
        'const { FuseV1Options } = require("@electron/fuses");',
        'module.exports = { fuses: { [FuseV1Options.RunAsNode]: false, [FuseV1Options.OnlyLoadAppFromAsar]: true, [FuseV1Options.EnableCookieEncryption]: true } };',
      ].join('\n'),
      'src/payment.ts': [
        '// Not an electron window — just payment SDK config',
        'export const paypalCfg = { clientId: "pub", sandbox: false };',
        'export const isDowngrade = (o: { allowDowngrades?: boolean }) => o.allowDowngrades === true;',
      ].join('\n'),
      'src/main.ts': [
        'const win = new BrowserWindow({',
        '  webPreferences: {',
        '    nodeIntegration: false, // never set nodeIntegration: true',
        '    contextIsolation: true, // never contextIsolation: false',
        '    sandbox: true, // never sandbox: false',
        '    webSecurity: true,',
        '    allowRunningInsecureContent: false,',
        '    webviewTag: false,',
        '  },',
        '});',
        "app.on('certificate-error', (_e, _wc, _u, _err, _c, cb) => {",
        '  cb(false);',
        '});',
        'session.defaultSession.setPermissionRequestHandler((_wc, _perm, cb) => {',
        '  cb(true);',
        '});',
        'await check({ allowDowngrades: false });',
      ].join('\n'),
      'src-tauri/tauri.conf.json':
        '{"app":{"security":{"csp":"default-src \'self\'; img-src \'self\' data:","dangerousDisableAssetCspModification":false,"assetProtocol":{"scope":["$APPDATA/media/*"]}}},"plugins":{"updater":{"dangerousInsecureTransportProtocol":false}}}\n',
      'src-tauri/tauri.windows.conf.json': '{\n  "app": { "security": { "assetProtocol": { "scope": [\n    "$APPDATA/media/*"\n  ] } } }\n}\n',
      'src-tauri/capabilities/main.json':
        '{"permissions":[{"identifier":"opener:allow-open-url","allow":[{"url":"https://**"}]},{"identifier":"fs:allow-read-file","allow":[{"path":"$APPDATA/notes/*"}],"deny":[{"path":"**"}]}]}\n',
      'src-tauri/gen/apple/Info.plist': '<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n',
      'native/win/vault.cs': [
        'var dir = @"C:\\temp\\"; // never DataProtectionScope.LocalMachine',
        'ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);',
      ].join('\n'),
      'native/win/app.manifest': '<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><requestedExecutionLevel level="asInvoker" uiAccess="false" /></assembly>\n',
      'web/app.manifest': 'CACHE MANIFEST\n# level="requireAdministrator"\n',
      'api/Controllers/UsersController.cs': 'public class UsersController { }\n',
      'win-rate/Stats.cs': 'public class Stats { }\n',
      'macos/App.entitlements': '<dict><key>com.apple.security.get-task-allow</key><false/></dict>\n',
      'macos/Info.plist': [
        '<dict>',
        '  <key>NSAllowsArbitraryLoads</key> <!--',
        '  <true/>',
        '  --> <false/>',
        '  <key>SUFeedURL</key>',
        '  <string>https://updates.example.com/appcast.xml</string>',
        '</dict>',
      ].join('\n'),
      'ios/Runner/Info.plist': '<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n',
      'flatpak/com.example.App.yml': 'finish-args:\n  - --socket=wayland # never --filesystem=host\n',
      'snap/snapcraft.yaml': 'name: example\nconfinement: strict # never confinement: classic\n',
      'linux/com.example.helper.policy': '<defaults><allow_any>auth_admin</allow_any><allow_inactive>no</allow_inactive></defaults>\n',
      'linux/myapp.desktop': '[Desktop Entry]\nExec=/usr/bin/myapp -- https://example.com#frag %u\n',
      'src/app.rs': [
        "fn safe<'a>(buf: &'a [u8]) { let _ = buf.len(); } // never bincode::deserialize(&buf)",
        'let _ = reqwest::Client::builder().danger_accept_invalid_certs(false);',
        'let _ = std::process::Command::new("/usr/bin/exiftool").arg("--").arg(file);',
        'let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();',
        'let _ = rkyv::access::<rkyv::Archived<Msg>, rkyv::rancor::Error>(&buf)?;',
        'let _ = std::net::TcpListener::bind("127.0.0.1:0");',
      ].join('\n') + '\n',
      '.mcp.json': '{"mcpServers":{"local":{"env":{"OLLAMA_HOST":"127.0.0.1:11434","OLLAMA_ORIGINS":"http://localhost:3000"}}}}\n',
      'qt/webview.cpp': [
        '// Never set LocalContentCanAccessRemoteUrls, true or QTWEBENGINE_DISABLE_SANDBOX=1',
        'settings->setAttribute(QWebEngineSettings::LocalContentCanAccessRemoteUrls, false);',
      ].join('\n') + '\n',
      'qt/app.py': 'os.environ["QTWEBENGINE_DISABLE_SANDBOX"] = "0"\n',
    };

    for (const [root, map] of [[vulnDir, vulnFixtures], [safeDir, safeFixtures]]) {
      for (const [rel, content] of Object.entries(map)) {
        const full = path.join(root, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      }
    }

    const inv = buildInventory(vulnDir, { maxEntries: 0, maxRedFlags: 0 });
    const invWithTests = buildInventory(vulnDir, { includeTests: true, maxEntries: 0, maxRedFlags: 0 });
    const safeInv = buildInventory(safeDir, { maxEntries: 0, maxRedFlags: 0 });
    const limitedInv = buildInventory(vulnDir, { maxEntries: 4, maxRedFlags: 0 });

    assert(inv.detected_stacks.includes('electron'), 'detects electron stack');
    assert(inv.detected_stacks.includes('tauri'), 'detects tauri stack');
    assert(inv.detected_stacks.includes('rust_native'), 'detects rust_native GUI stack');
    assert(inv.detected_stacks.includes('windows'), 'detects windows stack');
    assert(inv.detected_stacks.includes('macos'), 'detects macos stack');
    assert(inv.detected_stacks.includes('linux'), 'detects linux stack');

    const triggered = new Set(inv.red_flags.map((rf) => rf.id));
    for (const rule of RED_FLAG_RULES) {
      assert(triggered.has(rule.id), `detects rule ${rule.id}`);
    }
    assert(inv.paths_are_untrusted_data === true, 'inventory marks paths_are_untrusted_data');
    assert(inv.total_red_flags === RED_FLAG_RULES.length, `detects all ${RED_FLAG_RULES.length} desktop red_flags (got ${inv.total_red_flags})`);
    assert(inv.red_flags_skipped_test_files === 2, `skips 2 desktop test files by default (got ${inv.red_flags_skipped_test_files})`);
    assert(invWithTests.total_red_flags === RED_FLAG_RULES.length + 2, 'scans test files when includeTests=true');
    assert(safeInv.total_red_flags === 0, `zero FPs on hardened fixtures incl. inline comments, Rust lifetimes, payment sandbox:false, iOS plist (got ${safeInv.total_red_flags})`);
    assert(limitedInv.truncated && limitedInv.returned_entry_points === 4, 'priority-stratified --max-entries truncates cleanly');
    assert(stripInlineComment("fn f<'a>(b: &'a [u8]) {} // comment", '.rs').includes("fn f<'a>"), 'stripInlineComment preserves Rust lifetimes');
    assert(!stripInlineComment("fn f<'a>(b: &'a [u8]) {} // bincode::deserialize", '.rs').includes('bincode'), 'stripInlineComment strips trailing Rust comment after lifetime');
    assert(!stripInlineComment('var p = @"C:\\temp\\"; // DataProtectionScope.LocalMachine', '.cs').includes('LocalMachine'), 'stripInlineComment handles C# verbatim strings ending in backslash');
    assert(stripInlineComment('Exec=/usr/bin/app https://example.com#frag', '.desktop').includes('#frag'), 'stripInlineComment preserves inline # in .desktop files');

    // Adversarial regression checks (XML offset, multi-line Tauri JSON, Cargo dotted keys, contests/attests, PWA manifest, root iOS)
    const regDir = path.join(tmpDir, 'reg');
    const regFixtures = {
      'Cargo.toml': '[package]\nname = "ws-gui"\n[dependencies]\niced.workspace = true\n',
      'macos/Info.plist': '<dict>\n  <!-- leading note --> <key>NSAllowsArbitraryLoads</key><true/>\n</dict>\n',
      'contests/main.ts': 'const w = new BrowserWindow({ webPreferences: { nodeIntegration: true } });\n',
      'attests/check.rs': 'let _: Msg = bincode::deserialize(&buf)?;\n',
      'MyAppTests/skip.ts': 'const w = new BrowserWindow({ webPreferences: { nodeIntegration: true } });\n',
      'src-tauri/tauri.windows.conf.json': [
        '{',
        '  "app": {',
        '    "security": {',
        '      "csp": { "script-src": [\n        "\'self\'",\n        "blob:"\n      ] },',
        '      "assetProtocol": { "scope": [',
        '        "$APPDATA/*",',
        '        "**"',
        '      ] }',
        '    }',
        '  }',
        '}',
      ].join('\n'),
      'src-tauri/capabilities/nested/fs.json': '{"permissions":[{"identifier":"fs:allow-read-file","allow":["**"]}]}',
    };
    for (const [rel, content] of Object.entries(regFixtures)) {
      const full = path.join(regDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    const regInv = buildInventory(regDir, { maxEntries: 0, maxRedFlags: 0 });
    const regIds = new Set(regInv.red_flags.map((rf) => rf.id));
    assert(regInv.detected_stacks.includes('rust_native'), 'detects Cargo dotted-key iced.workspace = true');
    assert(regIds.has('macos_ats_arbitrary_loads'), 'matchesNextLine handles leading XML comment before <key>');
    assert(regInv.red_flags.some((rf) => rf.file === 'contests/main.ts'), 'does not skip contests/ as Xcode Tests dir');
    assert(regInv.red_flags.some((rf) => rf.file === 'attests/check.rs'), 'does not skip attests/ as Xcode Tests dir');
    assert(!regInv.red_flags.some((rf) => rf.file === 'MyAppTests/skip.ts'), 'skips PascalCase MyAppTests/ dir by default');
    assert(regIds.has('tauri_csp_data_blob_script'), 'detects object-form multi-line Tauri CSP script-src blob:');
    assert(regIds.has('tauri_wildcard_asset_scope'), 'detects multi-line Tauri assetProtocol scope wildcard in tauri.windows.conf.json');
    assert(regIds.has('tauri_capability_wildcard_scope'), 'detects string-shorthand allow:["**"] in nested capabilities/*.json');

    const pwaIosDir = path.join(tmpDir, 'pwa-ios');
    fs.mkdirSync(path.join(pwaIosDir, 'public'), { recursive: true });
    fs.writeFileSync(path.join(pwaIosDir, 'public/app.manifest'), 'CACHE MANIFEST\nindex.html\n');
    fs.writeFileSync(path.join(pwaIosDir, 'Podfile'), "platform :ios, '17.0'\n");
    fs.writeFileSync(path.join(pwaIosDir, 'Info.plist'), '<dict><key>LSRequiresIPhoneOS</key><true/><key>NSAllowsArbitraryLoads</key><true/></dict>\n');
    const pwaIosInv = buildInventory(pwaIosDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(!pwaIosInv.detected_stacks.includes('windows'), 'PWA app.manifest does not trigger windows stack');
    assert(!pwaIosInv.detected_stacks.includes('macos'), 'root iOS repo does not trigger macos stack');
    assert(pwaIosInv.total_red_flags === 0, `root iOS/PWA repo yields 0 desktop red flags (got ${pwaIosInv.total_red_flags})`);

    const valid = validateFindings(
      {
        findings: [
          {
            id: 'D-01',
            rule: 'DSK-01',
            status: 'EXPLOITABLE',
            severity: 'CRITICAL',
            location: 'src/main.ts:3',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'BrowserWindow webPreferences',
              data_flow: 'nodeIntegration: true exposes require() to renderer',
              failed_control: 'Renderer sandbox isolation disabled',
              impact: 'Renderer XSS escalates directly to local RCE',
            },
          },
          {
            id: 'D-02',
            rule: 'DSK-13',
            status: 'UNVERIFIED',
            verification_needed: 'Inspect packaged binary fuses with npx @electron/fuses read',
            location: 'forge.config.js:2',
          },
          {
            id: 'D-03',
            rule: 'DSK-12',
            status: 'HARDENING',
            severity: 'LOW',
            location: 'src/app.rs:3',
          },
        ],
      },
      { rootDir: vulnDir }
    );
    assert(valid.valid, 'accepts valid EXPLOITABLE/UNVERIFIED/HARDENING findings with --root');
    assert(
      !validateFindings({ findings: [{ id: 'D-BAD', rule: 'SEC-01', status: 'HARDENING', severity: 'LOW', location: 'a:1' }] }).valid,
      'rejects non-DSK rule in desktop-guard'
    );
    assert(
      !validateFindings({ findings: [{ id: 'D-BAD2', rule: 'DSK-17', status: 'HARDENING', severity: 'LOW', location: 'a:1' }] }).valid,
      'rejects out-of-range DSK-17'
    );
    assert(
      !validateFindings({ findings: [{ id: 'D-UNV', rule: 'DSK-01', status: 'UNVERIFIED', severity: 'HIGH', verification_needed: 'check', location: 'a:1' }] }).valid,
      'rejects UNVERIFIED finding with severity'
    );
    assert(
      !validateFindings({ findings: [{ id: 'D-HARD', rule: 'DSK-01', status: 'HARDENING', severity: 'HIGH', location: 'a:1' }] }).valid,
      'rejects HARDENING finding with HIGH severity'
    );
    assert(
      !validateFindings({ findings: [{ id: 'D-ESC', rule: 'DSK-01', status: 'HARDENING', severity: 'LOW', location: '../escape.ts:1' }] }, { rootDir: vulnDir }).valid,
      'rejects --root path traversal escape'
    );

    const limitDir = path.join(tmpDir, 'limits');
    fs.mkdirSync(limitDir, { recursive: true });
    fs.writeFileSync(
      path.join(limitDir, 'minified.ts'),
      `const big = "${'z'.repeat(MAX_LINE_LENGTH + 64)}"; nodeIntegration: true;\n`
    );
    fs.writeFileSync(path.join(limitDir, 'a.ts'), 'export const a = 1;\n');
    fs.writeFileSync(path.join(limitDir, 'b.ts'), 'export const b = 2;\n');
    const limitInv = buildInventory(limitDir);
    assert(
      limitInv.skipped_overlong_lines === 1 && limitInv.total_red_flags === 0,
      'skips overlong >MAX_LINE_LENGTH lines safely in desktop-guard'
    );
    const cappedDesktop = buildInventory(limitDir, { maxFiles: 2 });
    assert(
      cappedDesktop.total_files_walked === 2 &&
        cappedDesktop.total_files_scanned === cappedDesktop.coverage.files_pattern_scanned &&
        cappedDesktop.files_truncated === true,
      'enforces maxFiles ceiling, separates total_files_walked vs total_files_scanned, and sets files_truncated=true in desktop-guard'
    );

    const testDirCheck = path.join(tmpDir, 'test-dir-parity');
    fs.mkdirSync(path.join(testDirCheck, 'tests_integration'), { recursive: true });
    fs.mkdirSync(path.join(testDirCheck, 'contests'), { recursive: true });
    fs.writeFileSync(path.join(testDirCheck, 'tests_integration', 'win.ts'), 'const w = { nodeIntegration: true };\n');
    fs.writeFileSync(path.join(testDirCheck, 'contests', 'win.ts'), 'const w = { nodeIntegration: true };\n');
    fs.writeFileSync(
      path.join(testDirCheck, 'block_comment.cs'),
      'string p = @"/* not a comment";\n/*\nProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);\n*/\n'
    );
    const testDirInv = buildInventory(testDirCheck);
    assert(
      !testDirInv.red_flags.some((rf) => rf.file.startsWith('tests_integration/')) &&
        testDirInv.red_flags.some((rf) => rf.file === 'contests/win.ts'),
      'skips tests_* directories without skipping non-test directories like contests/ in desktop-guard'
    );
    assert(
      !testDirInv.red_flags.some((rf) => rf.file === 'block_comment.cs'),
      'handles C# verbatim string and multi-line /* ... */ block comments without false positives in desktop-guard'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Audit transparency: coverage report + stricter evidence validation
  const tmpCov = fs.mkdtempSync(path.join(os.tmpdir(), 'sevia-cov-'));
  try {
    fs.mkdirSync(path.join(tmpCov, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpCov, 'build'), { recursive: true });
    fs.mkdirSync(path.join(tmpCov, '.agent-x', 'skills', 'inst'), { recursive: true });
    fs.writeFileSync(path.join(tmpCov, 'src', 'app.js'), 'const ok = 1;\n');
    fs.writeFileSync(path.join(tmpCov, 'src', 'app.rb'), 'puts 1\n');
    fs.writeFileSync(path.join(tmpCov, 'src', 'big.js'), '//' + 'x'.repeat(MAX_FILE_BYTES + 16) + '\n');
    fs.writeFileSync(path.join(tmpCov, 'build', 'gen.js'), 'const gen = 1;\n');
    fs.writeFileSync(path.join(tmpCov, '.agent-x', 'skills', 'inst', 'x.js'), 'const hidden = 1;\n');
    const cov = buildInventory(tmpCov).coverage;
    assert(cov.complete === false, 'coverage.complete is false when paths were skipped');
    assert(
      cov.skipped_dirs.some((d) => d.path === 'build' && d.reason === 'ignored_dir'),
      'coverage reports ignored build/ directory instead of skipping silently'
    );
    assert(
      cov.skipped_dirs.some((d) => d.path === '.agent-x/skills' && d.reason === 'installed_skills_dir'),
      'coverage reports skipped .<agent>/skills directory'
    );
    assert(
      cov.skipped_files.some((f) => f.file === 'src/big.js' && f.reason === 'oversize'),
      'coverage reports oversize file that was not scanned'
    );
    assert(
      cov.unscanned_languages.some((l) => l.language === 'Ruby' && l.files === 1),
      'coverage reports unscanned Ruby sources'
    );

    const cleanDir = path.join(tmpCov, 'clean');
    fs.mkdirSync(path.join(cleanDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(cleanDir, 'node_modules', 'dep'), { recursive: true });
    fs.writeFileSync(path.join(cleanDir, 'src', 'app.js'), 'const ok = 1;\n');
    fs.writeFileSync(path.join(cleanDir, 'node_modules', 'dep', 'index.js'), 'module.exports = 1;\n');
    const cleanCov = buildInventory(cleanDir).coverage;
    assert(cleanCov.complete === true && cleanCov.skipped_dirs_total === 0, 'coverage stays complete when only dependency/VCS dirs are ignored');
    const truncDir = path.join(tmpCov, 'trunc');
    fs.mkdirSync(truncDir, { recursive: true });
    fs.writeFileSync(path.join(truncDir, 'a.js'), `const s = "${'a'.repeat(MAX_LINE_LENGTH + 32)}";\n`);
    fs.writeFileSync(path.join(truncDir, 'b.js'), 'const b = 2;\n');
    const overlongCov = buildInventory(truncDir).coverage;
    assert(overlongCov.complete === false && overlongCov.skipped_overlong_lines === 1, 'coverage.complete is false when overlong lines are skipped');
    const maxFilesCov = buildInventory(truncDir, { maxFiles: 1 }).coverage;
    assert(maxFilesCov.complete === false && maxFilesCov.files_truncated === true, 'coverage.complete is false when walkFiles truncates');

    const valDir = path.join(tmpCov, 'val');
    fs.mkdirSync(valDir, { recursive: true });
    fs.writeFileSync(path.join(valDir, 'a.js'), 'const x = 1;\n\n// note\n/*\nconst hidden = true;\n*/\nconst y = 2;\n');
    const goodTrace = {
      entry_point: 'Renderer IPC channel open-file',
      data_flow: 'untrusted path joins base without realpath',
      failed_control: 'missing senderFrame check and canonical containment',
      impact: 'arbitrary host filesystem read outside workspace',
    };
    const mkFinding = (over) => ({
      findings: [
        Object.assign(
          { id: 'C-01', rule: 'DSK-02', status: 'EXPLOITABLE', severity: 'HIGH', location: 'a.js:1', falsification_checked: true, exploit_trace: goodTrace },
          over
        ),
      ],
    });
    assert(validateFindings(mkFinding({}), { rootDir: valDir }).valid, 'accepts EXPLOITABLE finding on a code line with a concrete trace');
    const blankRes = validateFindings(mkFinding({ location: 'a.js:2' }), { rootDir: valDir });
    assert(!blankRes.valid && blankRes.errors.some((e) => /blank line/.test(e)), 'rejects location pointing at a blank line under --root');
    const commentRes = validateFindings(mkFinding({ location: 'a.js:3' }), { rootDir: valDir });
    assert(!commentRes.valid && commentRes.errors.some((e) => /comment-only/.test(e)), 'rejects EXPLOITABLE location on a comment-only line');
    const blockCommentRes = validateFindings(mkFinding({ location: 'a.js:5' }), { rootDir: valDir });
    assert(!blockCommentRes.valid && blockCommentRes.errors.some((e) => /comment-only/.test(e)), 'rejects EXPLOITABLE location inside multi-line /* ... */ block comment');
    assert(
      validateFindings(
        mkFinding({ location: 'a.js:3', status: 'HARDENING', severity: 'LOW', exploit_trace: undefined, falsification_checked: undefined }),
        { rootDir: valDir }
      ).valid,
      'allows a HARDENING note to cite a comment line'
    );
    assert(
      !validateFindings(mkFinding({ exploit_trace: { entry_point: 'x', data_flow: 'x', failed_control: 'x', impact: 'x' } })).valid,
      'rejects one-character exploit_trace links'
    );
    const dup = 'identical trace text';
    assert(
      !validateFindings(mkFinding({ exploit_trace: { entry_point: dup, data_flow: dup, failed_control: dup, impact: dup } })).valid,
      'rejects duplicated exploit_trace links'
    );
    const noRoot = validateFindings(mkFinding({}));
    assert(
      noRoot.valid && noRoot.locations_verified === false && Array.isArray(noRoot.warnings) && noRoot.warnings.length === 1,
      'warns that locations are unverified when --root is omitted'
    );
    assert(!validateFindings(mkFinding({}), { requireRoot: true }).valid, '--require-root fails without --root');
    assert(validateFindings(mkFinding({}), { rootDir: valDir, requireRoot: true }).valid, '--require-root passes when --root is provided');
    // Nested source paths spec/, mocks/, build/, target/ are scanned; skipped test files appear in coverage
    const prodPathsDir = path.join(tmpCov, 'prod-paths');
    const prodFiles = [
      'src/spec/window.ts',
      'src/mocks/window.ts',
      'src/build/window.ts',
      'src/target/window.ts',
    ];
    for (const rel of prodFiles) {
      const full = path.join(prodPathsDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, 'new BrowserWindow({ webPreferences: { nodeIntegration: true } });\n');
    }
    const prodInv = buildInventory(prodPathsDir);
    for (const rel of prodFiles) {
      assert(prodInv.red_flags.some((rf) => rf.file === rel), `scans desktop source under ${rel}`);
    }
    assert(prodInv.coverage.complete === true, 'desktop coverage.complete is true when nested source paths are scanned');
    fs.mkdirSync(path.join(prodPathsDir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(prodPathsDir, 'tests', 'window.test.ts'), 'new BrowserWindow({ webPreferences: { nodeIntegration: true } });\n');
    const skipInv = buildInventory(prodPathsDir);
    assert(
      skipInv.coverage.complete === false &&
        skipInv.coverage.skipped_files.some((f) => f.file === 'tests/window.test.ts' && f.reason === 'test_or_fixture'),
      'desktop coverage reports skipped test files with complete: false'
    );
    assert(
      computeRecommendedResources(['windows', 'tauri']).join(',') ===
        'resources/01-windows-platform.md,resources/stacks/tauri.md',
      'emits recommended_resources for detected desktop stacks only'
    );
    assert(
      !computeRecommendedResources(['linux']).includes('resources/01-windows-platform.md'),
      'omits Windows resource on Linux-only stack'
    );

    // Regression: unreadable target, empty findings invalid --root, single-line Tauri CSP/capability multi-match, https://** non-opener, .json5 inline comments, XML multiline comments, nested-brace cert-error, IPv6 :: bind
    const missingDskInv = buildInventory(path.join(tmpCov, 'does-not-exist'));
    assert(
      missingDskInv.coverage.complete === false &&
        missingDskInv.coverage.skipped_dirs.some((d) => d.path === '.' && d.reason === 'unreadable'),
      'marks missing/unreadable desktop inventory target as incomplete in coverage'
    );
    const badRootEmptyDsk = validateFindings({ findings: [] }, { rootDir: path.join(tmpCov, 'does-not-exist'), requireRoot: true });
    assert(
      !badRootEmptyDsk.valid && badRootEmptyDsk.locations_verified === false,
      'rejects nonexistent --root even when desktop findings array is empty'
    );

    const regDskDir = path.join(tmpCov, 'reg-dsk');
    fs.mkdirSync(path.join(regDskDir, 'src-tauri', 'capabilities'), { recursive: true });
    fs.mkdirSync(path.join(regDskDir, 'linux'), { recursive: true });
    fs.mkdirSync(path.join(regDskDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(regDskDir, 'src-tauri', 'tauri.conf.json'),
      '{"app":{"security":{"csp":{"default-src":["\'self\'"],"script-src":["\'self\'","blob:"]}}}}\n'
    );
    fs.writeFileSync(
      path.join(regDskDir, 'src-tauri', 'tauri.dev.conf.json5'),
      '{\n  "app": {} // "csp": null\n}\n'
    );
    fs.writeFileSync(
      path.join(regDskDir, 'src-tauri', 'capabilities', 'main.json'),
      '{"permissions":[{"identifier":"fs:allow-read-file","deny":[{"path":"**"}],"allow":[{"path":"**"}]}]}\n'
    );
    fs.writeFileSync(
      path.join(regDskDir, 'src-tauri', 'capabilities', 'http.json'),
      '{"permissions":[{"identifier":"opener:allow-open-url","allow":[{"url":"https://**"}]},{"identifier":"http:default","allow":[{"url":"https://**"}]}]}\n'
    );
    fs.writeFileSync(
      path.join(regDskDir, 'linux', 'com.example.pol.policy'),
      '<!--\n<defaults><allow_any>yes</allow_any></defaults>\n-->\n'
    );
    fs.writeFileSync(
      path.join(regDskDir, 'src', 'cert.ts'),
      'const w = new BrowserWindow({});\napp.on("certificate-error", (e, _wc, _u, _err, _c, cb) => {\n  if (!e) {\n    return;\n  }\n  e.preventDefault();\n  cb(true);\n});\nconst css = `\n/*\n`;\nserver.listen(4321, "::");\n'
    );
    const regDskInv = buildInventory(regDskDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      regDskInv.red_flags.some((rf) => rf.file === 'src-tauri/tauri.conf.json' && rf.id === 'tauri_csp_data_blob_script'),
      'detects script-src blob: after default-src on single-line tauri.conf.json'
    );
    assert(
      !regDskInv.red_flags.some((rf) => rf.file === 'src-tauri/tauri.dev.conf.json5'),
      'strips inline // comments in tauri*.conf.json5'
    );
    assert(
      regDskInv.red_flags.some((rf) => rf.file === 'src-tauri/capabilities/main.json' && rf.id === 'tauri_capability_wildcard_scope'),
      'detects allow wildcard after deny wildcard on single-line Tauri capabilities JSON'
    );
    assert(
      regDskInv.red_flags.some((rf) => rf.file === 'src-tauri/capabilities/http.json' && rf.id === 'tauri_capability_wildcard_scope'),
      'flags https://** on http:default even when opener:allow-open-url shares the same line'
    );
    assert(
      !regDskInv.red_flags.some((rf) => rf.file === 'linux/com.example.pol.policy'),
      'masks multi-line XML comments in Polkit .policy files'
    );
    assert(
      !validateFindings(mkFinding({ rule: 'DSK-08', location: 'linux/com.example.pol.policy:2' }), { rootDir: regDskDir }).valid,
      'rejects EXPLOITABLE location inside multi-line XML comment in desktop-guard'
    );
    assert(
      regDskInv.red_flags.some((rf) => rf.file === 'src/cert.ts' && rf.id === 'electron_cert_error_bypass'),
      'detects cb(true) after nested if-block closing brace in certificate-error handler'
    );
    assert(
      regDskInv.red_flags.some((rf) => rf.file === 'src/cert.ts' && rf.id === 'desktop_loopback_bind_all_interfaces'),
      'handles multi-line template literal /* and flags IPv6 :: wildcard bind'
    );

    // .NET unsafe deserialization (0 FP on XamlReader.Load / TypeNameHandling.None), wry starts_with locator, and Qt/Wails/.NET/MCP stack recommendations
    const desktopStacksDir = path.join(tmpCov, 'desktop-stacks');
    fs.mkdirSync(path.join(desktopStacksDir, 'dotnet'), { recursive: true });
    fs.mkdirSync(path.join(desktopStacksDir, 'qt'), { recursive: true });
    fs.mkdirSync(path.join(desktopStacksDir, 'wry'), { recursive: true });
    fs.writeFileSync(
      path.join(desktopStacksDir, 'dotnet', 'App.csproj'),
      '<Project><ItemGroup><PackageReference Include="Avalonia" Version="11.2.0" /></ItemGroup></Project>\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'dotnet', 'Loader.cs'),
      'var s1 = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };\nvar s2 = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };\nvar theme = XamlReader.Load(embeddedStream);\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'qt', 'Main.qml'),
      'import QtQuick\nWebEngineView { settings.localContentCanAccessRemoteUrls: true }\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'qt', 'main.cpp'),
      'qputenv("QTWEBENGINE_DISABLE_SANDBOX", "1");\nconst char* safe = "ok";\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'qt', 'safe.py'),
      'import os\nos.environ["QTWEBENGINE_DISABLE_SANDBOX"] = "10"\nos.environ["QTWEBENGINE_DISABLE_SANDBOX"] = "0"\n'
    );
    fs.writeFileSync(path.join(desktopStacksDir, 'wails.json'), '{"name":"demo"}\n');
    fs.writeFileSync(
      path.join(desktopStacksDir, '.mcp.json'),
      JSON.stringify(
        {
          mcpServers: {
            ai: { env: { OLLAMA_HOST: 'http://0.0.0.0:11434', OLLAMA_ORIGINS: 'http://localhost:3000,*' } },
            safe: { env: { OLLAMA_HOST: '0.0.0.0.example.com' } },
          },
        },
        null,
        2
      ) + '\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'wry', 'nav.rs'),
      'pub fn allow(url: &str) -> bool { url.starts_with("http://app.localhost") }\npub fn plain(s: &str) -> bool { s.starts_with("http://example.com") }\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'package.json'),
      JSON.stringify({ dependencies: { electron: '45.0.0' } })
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'oauth-helper.ts'),
      'const re = /\\/\\*not-comment/;\nserver.listen(8765, "0.0.0.0");\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'dotnet', 'TlsLambda.cs'),
      'string multi = @"\n/* inside verbatim\n";\nhandler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'com.example.RootApp.yml'),
      'app-id: com.example.RootApp\nfinish-args:\n  - --filesystem=host\n'
    );
    fs.writeFileSync(
      path.join(desktopStacksDir, 'no-dash.desktop'),
      '[Desktop Entry]\nExec=/usr/bin/myapp %u\n'
    );
    const desktopStacksInv = buildInventory(desktopStacksDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      desktopStacksInv.red_flags.some((rf) => rf.file === 'oauth-helper.ts' && rf.id === 'desktop_loopback_bind_all_interfaces'),
      'JS regex literal /\\/\\*/ does not blind lines and repo-level electron stack enables multi-file loopback bind check'
    );
    assert(
      desktopStacksInv.red_flags.some((rf) => rf.file === 'dotnet/TlsLambda.cs' && rf.id === 'dotnet_tls_cert_bypass'),
      'multiline C# verbatim @"/* ..." does not blind subsequent ServerCertificateCustomValidationCallback => true'
    );
    assert(
      desktopStacksInv.red_flags.some((rf) => rf.file === 'com.example.RootApp.yml' && rf.id === 'linux_flatpak_sandbox_hole'),
      'detects root reverse-DNS Flathub manifest without flatpak/ parent folder'
    );
    assert(
      desktopStacksInv.red_flags.some((rf) => rf.file === 'no-dash.desktop' && rf.id === 'linux_desktop_exec_unsafe'),
      'flags .desktop Exec=%u without -- delimiter'
    );
    assert(
      desktopStacksInv.red_flags.filter((rf) => rf.id === 'dotnet_unsafe_deserialization').length === 1,
      'flags TypeNameHandling.All without FP on TypeNameHandling.None or XamlReader.Load'
    );
    assert(
      desktopStacksInv.red_flags.some((rf) => rf.file === 'qt/Main.qml' && rf.id === 'qt_webengine_insecure_setting') &&
        desktopStacksInv.red_flags.some((rf) => rf.file === 'qt/main.cpp' && rf.id === 'qt_webengine_insecure_setting') &&
        !desktopStacksInv.red_flags.some((rf) => rf.file === 'qt/safe.py'),
      'flags QML localContentCanAccessRemoteUrls and C++ qputenv QTWEBENGINE_DISABLE_SANDBOX without FP on value "10" or "0"'
    );
    assert(
      desktopStacksInv.red_flags.filter((rf) => rf.file === '.mcp.json' && rf.id === 'desktop_ollama_unauthenticated_exposure').length === 2,
      'flags http://0.0.0.0:11434 and comma-separated OLLAMA_ORIGINS wildcard without FP on 0.0.0.0.example.com'
    );
    assert(
      desktopStacksInv.entry_points.some((ep) => ep.file === 'wry/nav.rs' && ep.line === 1 && ep.categories.includes('desktop_webview_or_window')) &&
        !desktopStacksInv.entry_points.some((ep) => ep.file === 'wry/nav.rs' && ep.line === 2),
      'narrow wry .starts_with locator flags app.localhost without matching generic http:// strings'
    );
    for (const expectedRes of [
      'resources/stacks/dotnet-desktop.md',
      'resources/stacks/qt-desktop.md',
      'resources/stacks/wails-go.md',
      'resources/domains/local-ai-mcp.md',
    ]) {
      assert(
        desktopStacksInv.recommended_resources.includes(expectedRes),
        `desktop-guard recommends ${expectedRes}`
      );
    }

    const pyJvmDir = path.join(tmpCov, 'py-jvm-desktop');
    fs.mkdirSync(pyJvmDir, { recursive: true });
    fs.writeFileSync(path.join(pyJvmDir, 'pom.xml'), '<project><dependencies><dependency><groupId>org.openjfx</groupId><artifactId>javafx-controls</artifactId></dependency></dependencies></project>\n');
    const pyJvmInv = buildInventory(pyJvmDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      pyJvmInv.detected_stacks.includes('python_jvm_desktop') &&
        pyJvmInv.recommended_resources.includes('resources/stacks/python-jvm-desktop.md'),
      'recommends resources/stacks/python-jvm-desktop.md on Python/JVM desktop repos'
    );
    assert(
      !computeRecommendedResources(['electron', 'windows']).includes('resources/stacks/python-jvm-desktop.md'),
      'does not recommend python-jvm-desktop.md on Electron-only repos'
    );

    const ollamaCfgDir = path.join(tmpCov, 'ollama-cfg-and-qt-cc');
    fs.mkdirSync(ollamaCfgDir, { recursive: true });
    fs.writeFileSync(
      path.join(ollamaCfgDir, '.env'),
      '# OLLAMA_HOST=0.0.0.0\nOLLAMA_HOST="http://0.0.0.0:11434/"\nOLLAMA_ORIGINS="http://localhost:3000, * "\n'
    );
    fs.writeFileSync(
      path.join(ollamaCfgDir, 'docker-compose.yml'),
      'services:\n  ollama:\n    environment:\n      - "OLLAMA_HOST=0.0.0.0:11434"\n'
    );
    fs.writeFileSync(
      path.join(ollamaCfgDir, 'ollama.service'),
      '[Service]\n; OLLAMA_HOST=0.0.0.0\nEnvironment="OLLAMA_HOST=0.0.0.0:11434"\n'
    );
    fs.writeFileSync(path.join(ollamaCfgDir, 'launch.sh'), '#!/bin/sh\nOLLAMA_HOST=0.0.0.0 ollama serve\n');
    fs.writeFileSync(
      path.join(ollamaCfgDir, 'runner.rs'),
      `fn spawn() { Command::new("ollama").env("OLLAMA_HOST", "0.0.0.0:11434"); let s = "OLLAMA_ORIGINS = \\"${',   '.repeat(16)}x\\""; }\n`
    );
    fs.writeFileSync(
      path.join(ollamaCfgDir, 'view.cc'),
      'void init() { qputenv("QTWEBENGINE_DISABLE_SANDBOX", QByteArray("1")); QProcessEnvironment::systemEnvironment().insert("QTWEBENGINE_DISABLE_SANDBOX", "1"); }\n'
    );
    fs.writeFileSync(
      path.join(ollamaCfgDir, 'runner.py'),
      'import os\nos.environ.setdefault("QTWEBENGINE_DISABLE_SANDBOX", "1")\n'
    );
    const t0 = Date.now();
    const ollamaCfgInv = buildInventory(ollamaCfgDir, { maxEntries: 0, maxRedFlags: 0 });
    const elapsedMs = Date.now() - t0;
    assert(elapsedMs < 1500, `linear Ollama regex handles pathological comma-space input without backtracking (${elapsedMs}ms)`);
    assert(
      ollamaCfgInv.detected_stacks.includes('local_ai_mcp') &&
        ollamaCfgInv.recommended_resources.includes('resources/domains/local-ai-mcp.md'),
      'detects local_ai_mcp stack from Ollama deployment configs'
    );
    assert(
      ollamaCfgInv.red_flags.filter((rf) => rf.id === 'desktop_ollama_unauthenticated_exposure').length === 6,
      'flags Ollama exposure across .env, docker-compose.yml, .service, .sh, and Rust .env() without comment FP'
    );
    assert(
      ollamaCfgInv.red_flags.filter((rf) => rf.id === 'qt_webengine_insecure_setting').length === 2,
      'flags QtWebEngine sandbox disable in .cc (QByteArray/QProcessEnvironment.insert) and Python setdefault'
    );

    // Docker Compose & docker/podman run Ollama port publishing / network_mode: host exposure (default ENV OLLAMA_HOST=0.0.0.0:11434)
    const ollamaDockerVulnDir = path.join(tmpCov, 'ollama-docker-vuln');
    fs.mkdirSync(ollamaDockerVulnDir, { recursive: true });
    fs.writeFileSync(
      path.join(ollamaDockerVulnDir, 'docker-compose.yml'),
      [
        'services:',
        '  ollama_short:',
        '    image: ollama/ollama:latest',
        '    ports:',
        '      - "11434:11434"',
        '      - "8080:11434"',
        '      - "0.0.0.0:11434:11434"',
        '      - 11434',
        '  ollama_long:',
        '    ports:',
        '      - target: 11434',
        '        published: "11434"',
        '    image: docker.io/ollama/ollama@sha256:0123456789abcdef',
        '  ollama_hostnet:',
        '    image: index.docker.io/ollama/ollama:rocm',
        '    network_mode: host',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(ollamaDockerVulnDir, 'run.sh'),
      [
        '#!/bin/sh',
        'docker run -d -p 11434:11434 ollama/ollama',
        'podman run \\',
        '  --publish=0.0.0.0:8080:11434 \\',
        '  docker.io/ollama/ollama:latest',
        'docker container run --network host ollama/ollama:0.5.4',
      ].join('\n') + '\n'
    );
    const ollamaDockerVulnInv = buildInventory(ollamaDockerVulnDir, { maxEntries: 0, maxRedFlags: 0 });
    const dockerVulnFlags = ollamaDockerVulnInv.red_flags.filter((rf) => rf.id === 'desktop_ollama_unauthenticated_exposure');
    assert(
      ollamaDockerVulnInv.detected_stacks.includes('local_ai_mcp') &&
        ollamaDockerVulnInv.recommended_resources.includes('resources/domains/local-ai-mcp.md') &&
        dockerVulnFlags.length === 9,
      `flags all 9 Ollama Docker Compose (short/long/hostnet) and docker/podman run exposures (got ${dockerVulnFlags.length})`
    );

    const ollamaDockerSafeDir = path.join(tmpCov, 'ollama-docker-safe');
    fs.mkdirSync(ollamaDockerSafeDir, { recursive: true });
    fs.writeFileSync(
      path.join(ollamaDockerSafeDir, 'docker-compose.yml'),
      [
        'services:',
        '  ollama_loopback:',
        '    image: ollama/ollama:latest',
        '    ports:',
        '      - "127.0.0.1:11434:11434"',
        '      - "[::1]:11434:11434"',
        '      - target: 11434',
        '        published: "11434"',
        '        host_ip: 127.0.0.1',
        '      - host_ip: "::1"',
        '        target: 11434',
        '  ollama_expose_only:',
        '    image: ollama/ollama:latest',
        '    expose:',
        '      - "11434"',
        '  ollama_no_ports:',
        '    image: ollama/ollama:latest',
        '  ollama_hostnet_loopback:',
        '    image: ollama/ollama:latest',
        '    network_mode: host',
        '    environment:',
        '      - OLLAMA_HOST=127.0.0.1:11434',
        '  ollama_var_port:',
        '    image: ollama/ollama:latest',
        '    ports:',
        '      - "${OLLAMA_PORT}:11434"',
        '  other_service:',
        '    image: nginx:latest',
        '    ports:',
        '      - "11434:11434"',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(ollamaDockerSafeDir, 'run.sh'),
      [
        '#!/bin/sh',
        '# docker run -d -p 11434:11434 ollama/ollama',
        'docker run -d -p 127.0.0.1:11434:11434 ollama/ollama',
        'podman run -d --publish=[::1]:11434:11434 docker.io/ollama/ollama:latest',
        'docker run --network host -e OLLAMA_HOST=127.0.0.1:11434 ollama/ollama',
        'docker run -d -p 11434:11434 myorg/ollama-proxy:latest',
        'docker run -d -p 11434:11434 nginx:latest && docker run -d -p 127.0.0.1:11434:11434 ollama/ollama',
      ].join('\n') + '\n'
    );
    const ollamaDockerSafeInv = buildInventory(ollamaDockerSafeDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      ollamaDockerSafeInv.red_flags.length === 0 && ollamaDockerSafeInv.entry_points.length > 0,
      `0 FP on loopback/expose-only/no-ports/other-service/hostnet-loopback/var-port Ollama Docker configs (got ${ollamaDockerSafeInv.red_flags.length} flags)`
    );

    // Parameterized image tags, variable port defaults, shell wrappers, --network none / network_mode: none, and heredoc tracking
    const ollamaFollowupVulnDir = path.join(tmpCov, 'ollama-followup-vuln');
    fs.mkdirSync(ollamaFollowupVulnDir, { recursive: true });
    fs.writeFileSync(
      path.join(ollamaFollowupVulnDir, 'docker-compose.yml'),
      [
        'services:',
        '  ollama_var_tag:',
        '    image: ollama/ollama:${OLLAMA_DOCKER_TAG-latest}',
        '    ports:',
        '      - "11434:11434"',
        '  ollama_var_defaults:',
        '    image: ollama/ollama:${TAG:-0.5.4}@sha256:0123456789abcdef',
        '    ports:',
        '      - "${OLLAMA_PORT:-11434}:11434"',
        '      - "${BIND:-0.0.0.0}:11434:11434"',
        '      - target: "${TARGET:-11434}"',
        '        host_ip: "${BIND:-0.0.0.0}"',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(ollamaFollowupVulnDir, 'wrappers.sh'),
      [
        '#!/bin/sh',
        'ID=$(docker run -d -p 11434:11434 ollama/ollama:${TAG:-latest})',
        'ID2="$(docker run -d -v "$(pwd)/models:/root/.ollama" -p "${OLLAMA_PORT:-11434}:11434" ollama/ollama:$TAG)"',
        '(docker run -d -p 11434:11434 ollama/ollama)',
        'if true; then docker run -d -p 11434:11434 ollama/ollama; fi',
        'if ! docker run -d -p 11434:11434 ollama/ollama; then exit 1; fi',
        'time -p docker run -d -p${OLLAMA_PORT-11434}:11434 ollama/ollama',
        'MASK=$(( 1 << 2 ))',
        'docker run -d -p 11434:11434 ollama/ollama',
        'cat <<UNTERMINATED_DELIM',
        'docker run -d -p 11434:11434 ollama/ollama',
      ].join('\n') + '\n'
    );
    const ollamaFollowupVulnInv = buildInventory(ollamaFollowupVulnDir, { maxEntries: 0, maxRedFlags: 0 });
    const followupVulnFlags = ollamaFollowupVulnInv.red_flags.filter((rf) => rf.id === 'desktop_ollama_unauthenticated_exposure');
    assert(
      followupVulnFlags.length === 12,
      `flags all 12 parameterized-tag, variable-default, shell-wrapper, and non-heredoc Ollama exposures (got ${followupVulnFlags.length})`
    );

    const ollamaFollowupSafeDir = path.join(tmpCov, 'ollama-followup-safe');
    fs.mkdirSync(ollamaFollowupSafeDir, { recursive: true });
    fs.writeFileSync(
      path.join(ollamaFollowupSafeDir, 'docker-compose.yml'),
      [
        'services:',
        '  ollama_safe_defaults:',
        '    image: ollama/ollama:${OLLAMA_DOCKER_TAG-latest}',
        '    ports:',
        '      - "${BIND:-127.0.0.1}:11434:11434"',
        '      - "${BIND-127.0.0.1}:${OLLAMA_PORT:-11434}:11434"',
        '      - "${OLLAMA_BIND:-127.0.0.1:11434}:11434"',
        '      - "${OLLAMA_PORT}:11434"',
        '      - "${OLLAMA_PORT:?must set}:11434"',
        '      - "$${OLLAMA_PORT:-11434}:11434"',
        '      - target: 11434',
        '        host_ip: "${BIND:-127.0.0.1}"',
        '  ollama_none_before:',
        '    image: ollama/ollama:${TAG:-latest}',
        '    network_mode: none',
        '    ports:',
        '      - "11434:11434"',
        '  ollama_none_after:',
        '    image: ollama/ollama:latest',
        '    ports:',
        '      - "11434:11434"',
        '    network_mode: none',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(ollamaFollowupSafeDir, 'safe-wrappers.sh'),
      [
        '#!/bin/sh',
        'docker run --network none -p 11434:11434 ollama/ollama',
        'docker run -p 11434:11434 --net=none ollama/ollama:${TAG:-latest}',
        'echo \'$(docker run -d -p 11434:11434 ollama/ollama)\'',
        'ID=$(docker run -d -p "${BIND:-127.0.0.1}:11434:11434" ollama/ollama:${TAG:-latest})',
        'cat <<\'EOF\'',
        '  docker run -p 11434:11434 ollama/ollama',
        'EOF',
        'cat <<-\'END_HELP\'',
        '  docker run -p 11434:11434 ollama/ollama',
        '\tEND_HELP',
        'cat <<\'STDERR_HELP\' >&2',
        '  docker run -p 11434:11434 ollama/ollama',
        'STDERR_HELP',
        'cat > README.md <<\'DOC_EOF\'',
        '  docker run -p 11434:11434 ollama/ollama',
        'DOC_EOF',
      ].join('\n') + '\n'
    );
    const ollamaFollowupSafeInv = buildInventory(ollamaFollowupSafeDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      ollamaFollowupSafeInv.red_flags.length === 0,
      `0 FP on loopback variable defaults, network_mode: none, --network none, single-quoted cmdsub, and passive heredoc bodies (got ${ollamaFollowupSafeInv.red_flags.length} flags)`
    );

    const ollamaExecHeredocDir = path.join(tmpCov, 'ollama-exec-heredoc');
    fs.mkdirSync(ollamaExecHeredocDir, { recursive: true });
    fs.writeFileSync(
      path.join(ollamaExecHeredocDir, 'deploy.sh'),
      [
        '#!/bin/sh',
        'bash <<\'EOF\'',
        'docker run -d -p 11434:11434 ollama/ollama',
        'EOF',
        'ssh deploy@host <<EOF',
        'docker run -d -p 11434:11434 ollama/ollama',
        'EOF',
        'cat <<EOF | bash',
        'docker run -d -p 11434:11434 ollama/ollama',
        'EOF',
        'cat > start.sh <<\'EOF\'',
        'docker run -d -p 11434:11434 ollama/ollama',
        'EOF',
      ].join('\n') + '\n'
    );
    const ollamaExecHeredocInv = buildInventory(ollamaExecHeredocDir, { maxEntries: 0, maxRedFlags: 0 });
    const execHeredocFlags = ollamaExecHeredocInv.red_flags.filter((rf) => rf.id === 'desktop_ollama_unauthenticated_exposure');
    assert(
      execHeredocFlags.length === 4,
      `flags all 4 executed/script-writing heredocs (bash, ssh, cat|bash, cat>start.sh) (got ${execHeredocFlags.length})`
    );

    // Hardened parser, FP elimination, bypass coverage, verbatim comment snippets & ReDoS/quadratic regression checks
    const advDskDir = path.join(tmpCov, 'desktop-adv-reg');
    fs.mkdirSync(path.join(advDskDir, 'src-tauri', 'capabilities'), { recursive: true });
    fs.mkdirSync(path.join(advDskDir, 'flatpak'), { recursive: true });
    fs.mkdirSync(path.join(advDskDir, 'linux'), { recursive: true });
    fs.mkdirSync(path.join(advDskDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(advDskDir, 'dotnet'), { recursive: true });
    fs.mkdirSync(path.join(advDskDir, 'qt'), { recursive: true });

    // Safe decoys (must produce 0 red flags)
    fs.writeFileSync(
      path.join(advDskDir, 'src', 'preload-decoy.ts'),
      'const preload = document.createElement("link"); const pCfg = { sandbox: false };\n'
    );
    fs.writeFileSync(
      path.join(advDskDir, 'src', 'decoy.ts'),
      [
        'export interface WinOpts { commandLineSwitches?: string[]; }',
        'const empty = { commandLineSwitches: [] };',
        'const flag = isDev ? contextIsolation : false;',
        'const flag2 = isDev ? allowDowngrades : true;',
        'const events = ["certificate-error", "render-process-gone"];',
        'const multi = `\nline1\n`; // nodeIntegration: true',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(advDskDir, 'flatpak', 'com.example.Narrow.yml'),
      [
        'app-id: com.example.Narrow',
        'finish-args:',
        '  - --filesystem=xdg-config/gtk-3.0:ro',
        '  - --filesystem=home/Documents:ro',
        '  - --socket=wayland',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(advDskDir, 'src', 'scrub.rs'),
      [
        '/* outer /* nested Command::new("sh") */ still comment */',
        'let raw = r#"/* not a comment */ https://example.com"#;',
        'unsafe { std::env::remove_var("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS"); }',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(advDskDir, 'src', 'passive.sh'),
      "#!/bin/sh\ncat <<'EOF'\nOLLAMA_HOST=0.0.0.0\nEOF\n"
    );
    const longDenyLines = ['{"permissions":[{"identifier":"fs:allow-read-file","allow":[{"path":"$APPDATA/ok/*"}],"deny":['];
    for (let k = 0; k < 40; k++) longDenyLines.push(`  {"path":"$HOME/secret_${k}/*"},`);
    longDenyLines.push('  {"path":"**"}');
    longDenyLines.push(']}]}');
    fs.writeFileSync(path.join(advDskDir, 'src-tauri', 'capabilities', 'long-deny.json'), longDenyLines.join('\n') + '\n');

    const advSafeInv = buildInventory(advDskDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      advSafeInv.total_red_flags === 0,
      `0 FP on ternary, non-Electron preload, TS commandLineSwitches, narrow Flatpak subpaths, scrub remove_var, passive heredoc OLLAMA_HOST, nested Rust comments, and >40-line deny cap (got ${advSafeInv.total_red_flags})`
    );

    // Real bypasses & new variants (must all be flagged)
    const advVulnDir = path.join(tmpCov, 'desktop-adv-vuln');
    fs.mkdirSync(path.join(advVulnDir, 'src-tauri', 'capabilities'), { recursive: true });
    fs.mkdirSync(path.join(advVulnDir, 'flatpak'), { recursive: true });
    fs.mkdirSync(path.join(advVulnDir, 'linux'), { recursive: true });
    fs.mkdirSync(path.join(advVulnDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(advVulnDir, 'dotnet'), { recursive: true });
    fs.mkdirSync(path.join(advVulnDir, 'qt'), { recursive: true });
    fs.writeFileSync(path.join(advVulnDir, 'go.mod'), 'module demo\nrequire github.com/wailsapp/wails/v2 v2.10.0\n');
    fs.writeFileSync(
      path.join(advVulnDir, 'src', 'electron-bypasses.ts'),
      [
        'const w = new BrowserWindow({ webPreferences: { "contextIsolation": false } });',
        'w.webPreferences.nodeIntegration = true;',
        'fuses[FuseV1Options.RunAsNode] = true;',
        'app.commandLine.appendSwitch(`remote-debugging-pipe`);',
        'app.on("certificate-error", (e, _wc, _u, _err, _c, allow) => { e.preventDefault(); allow(true); });',
        'autoUpdater.allowDowngrade = true;',
        'server.listen({\n  port: 9999,\n  host: "0.0.0.0"\n});',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(advVulnDir, 'src-tauri', 'tauri.conf.toml'),
      '[app.security.assetProtocol]\nscope = { allow = ["**"] }\n'
    );
    fs.writeFileSync(
      path.join(advVulnDir, 'src-tauri', 'capabilities', 'prettier.json'),
      '{\n  "permissions": [\n    {\n      "identifier": "fs:allow-read-file",\n      "allow": [\n        "**"\n      ]\n    },\n    {\n      "identifier": "shell:allow-execute",\n      "allow": [{ "name": "s", "cmd": "/usr/local/bin/ruby" }]\n    }\n  ]\n}\n'
    );
    fs.writeFileSync(
      path.join(advVulnDir, 'dotnet', 'Bypass.cs'),
      [
        'BinaryFormatter bf = new();',
        'handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { return true; };',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(advVulnDir, 'flatpak', 'uk.co.demo.App.yml'),
      'app-id: uk.co.demo.App\nfinish-args:\n  - --filesystem=/\n  - --talk-name=org.freedesktop.DBus\n'
    );
    fs.writeFileSync(path.join(advVulnDir, 'snapcraft.yaml'), '\uFEFFname: demo\nconfinement: devmode\n');
    fs.writeFileSync(path.join(advVulnDir, 'linux', 'pol.policy'), '<defaults><allow_any>\n  yes\n</allow_any></defaults>\n');
    fs.writeFileSync(path.join(advVulnDir, 'linux', 'app.desktop'), "\uFEFF[Desktop Entry]\nExec=/usr/bin/myapp '%u'\n");
    fs.writeFileSync(
      path.join(advVulnDir, 'src', 'rust-bypasses.rs'),
      [
        'use rustls::crypto::ring;',
        'use tokio_tar::{Archive, Builder};',
        'let _ = ring::default_provider().install_default();',
        'let _ = std::process::Command::new(r#"dash"#);',
        'let _ = unsafe { rkyv::access_unchecked_mut::<Msg>(&mut buf) };',
        'let _ = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 8080));',
        'std::env::set_var("OLLAMA_ORIGINS", "http://*");',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(advVulnDir, 'qt', 'flags.cpp'),
      'qputenv("QTWEBENGINE_CHROMIUM_FLAGS", QByteArrayLiteral("--no-sandbox"));\n'
    );
    fs.writeFileSync(path.join(advVulnDir, 'src', 'App.java'), 'public class App { Object x = new java.io.ObjectInputStream(null); }\n');

    const advVulnInv = buildInventory(advVulnDir, { maxEntries: 0, maxRedFlags: 0 });
    const advVulnIds = new Set(advVulnInv.red_flags.map((rf) => rf.id));
    assert(advVulnInv.detected_stacks.includes('wails'), 'detects wails stack from go.mod');
    assert(advVulnInv.detected_stacks.includes('local_ai_mcp'), 'detects local_ai_mcp stack from OLLAMA_ORIGINS in Rust code');
    assert(
      !advVulnInv.coverage.unscanned_languages.some((l) => l.language === 'Java'),
      'scans .java desktop files without listing Java as unscanned'
    );
    for (const reqId of [
      'electron_context_isolation_false',
      'electron_node_integration',
      'electron_insecure_fuse',
      'electron_insecure_cli_switch',
      'electron_cert_error_bypass',
      'tauri_updater_allow_downgrades',
      'desktop_loopback_bind_all_interfaces',
      'tauri_wildcard_asset_scope',
      'tauri_capability_wildcard_scope',
      'tauri_capability_shell_interpreter',
      'dotnet_unsafe_deserialization',
      'dotnet_tls_cert_bypass',
      'linux_flatpak_sandbox_hole',
      'linux_snap_classic_confinement',
      'linux_polkit_allow_any_yes',
      'linux_desktop_exec_unsafe',
      'rust_desktop_rustls_ring',
      'rust_desktop_tokio_tar',
      'rust_desktop_command_shell',
      'rust_desktop_rkyv_unchecked',
      'desktop_ollama_unauthenticated_exposure',
      'qt_webengine_insecure_setting',
    ]) {
      assert(advVulnIds.has(reqId), `detects hardened desktop bypass variant for ${reqId}`);
    }

    // Verbatim code_snippet with trailing inline comment passes validateFindings while comment-only snippet is rejected
    const snipDir = path.join(tmpCov, 'verbatim-snip');
    fs.mkdirSync(snipDir, { recursive: true });
    fs.writeFileSync(path.join(snipDir, 'win.ts'), 'const prefs = { nodeIntegration: true }; // unsafe\n');
    const verbatimOk = validateFindings(
      mkFinding({
        rule: 'DSK-01',
        location: 'win.ts:1',
        code_snippet: 'const prefs = { nodeIntegration: true }; // unsafe',
      }),
      { rootDir: snipDir, requireSnippet: true }
    );
    const commentOnlyReject = validateFindings(
      mkFinding({
        rule: 'DSK-01',
        location: 'win.ts:1',
        code_snippet: '// unsafe',
      }),
      { rootDir: snipDir, requireSnippet: true }
    );
    assert(verbatimOk.valid && !commentOnlyReject.valid, 'accepts verbatim code_snippet with trailing comment while rejecting comment-only snippet');

    // Quadratic DoS regression check (must finish well under 300ms)
    const dosDir = path.join(tmpCov, 'dos-check');
    fs.mkdirSync(path.join(dosDir, 'src-tauri', 'capabilities'), { recursive: true });
    fs.writeFileSync(
      path.join(dosDir, 'src-tauri', 'tauri.conf.json'),
      Array.from({ length: 120 }, () => '"default-src":["a"],"script-src":["b"],"scope":["c"]'.repeat(4)).join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(dosDir, 'src-tauri', 'capabilities', 'storm.json'),
      '{"permissions":[' + Array.from({ length: 200 }, () => '{"identifier":"fs:allow-read-file","deny":[{"path":"**"}]}').join(',') + ']}\n'
    );
    const dosStart = Date.now();
    const dosInv = buildInventory(dosDir, { maxEntries: 0, maxRedFlags: 0 });
    const dosMs = Date.now() - dosStart;
    assert(dosMs < 400 && dosInv.total_red_flags === 0, `Tauri CSP/scope/capability storm completes in linear time with 0 FP (${dosMs}ms)`);
  } finally {
    fs.rmSync(tmpCov, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ platform: 'desktop', status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node desktop-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--compact] [--include-tests] [--fail-on-red-flags]\n  node desktop-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]\n  node desktop-guard.cjs self-test'
  );
}

if (require.main === module) {
  const [, , command, ...rest] = process.argv;
  if (command === '--help' || command === '-h') {
    printUsage();
    process.exit(0);
  }
  const parseNonNegIntArg = (flagName, rawVal) => {
    if (rawVal === undefined || rawVal.startsWith('-')) {
      console.error(`Missing value for ${flagName}.`);
      process.exit(1);
    }
    const trimmedVal = String(rawVal).trim();
    if (!/^\d+$/.test(trimmedVal)) {
      console.error(`Invalid ${flagName} value (expected non-negative integer).`);
      process.exit(1);
    }
    const parsed = Number(trimmedVal);
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      console.error(`Invalid ${flagName} value (expected non-negative integer).`);
      process.exit(1);
    }
    return parsed;
  };

  if (command === 'inventory') {
    let targetDir = '.';
    let targetDirSet = false;
    let maxEntries = 200;
    let maxRedFlags = 100;
    let maxFiles = DEFAULT_MAX_FILES;
    let includeTests = false;
    let compact = false;
    let failOnRedFlags = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--include-tests') {
        includeTests = true;
      } else if (arg === '--compact') {
        compact = true;
      } else if (arg === '--fail-on-red-flags') {
        failOnRedFlags = true;
      } else if (arg === '--max-entries') {
        maxEntries = parseNonNegIntArg('--max-entries', rest[++i]);
      } else if (arg.startsWith('--max-entries=')) {
        maxEntries = parseNonNegIntArg('--max-entries', arg.slice('--max-entries='.length));
      } else if (arg === '--max-red-flags') {
        maxRedFlags = parseNonNegIntArg('--max-red-flags', rest[++i]);
      } else if (arg.startsWith('--max-red-flags=')) {
        maxRedFlags = parseNonNegIntArg('--max-red-flags', arg.slice('--max-red-flags='.length));
      } else if (arg === '--max-files') {
        maxFiles = parseNonNegIntArg('--max-files', rest[++i]);
      } else if (arg.startsWith('--max-files=')) {
        maxFiles = parseNonNegIntArg('--max-files', arg.slice('--max-files='.length));
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for inventory: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      } else if (!targetDirSet) {
        targetDir = arg;
        targetDirSet = true;
      } else {
        console.error(`Unexpected extra argument for inventory: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      }
    }
    const resolvedTarget = path.resolve(targetDir || '.');
    try {
      if (!fs.statSync(resolvedTarget).isDirectory()) {
        console.error(`Invalid inventory target "${sanitizeOutputPath(targetDir)}": not a directory.`);
        process.exit(1);
      }
    } catch {
      console.error(`Invalid inventory target "${sanitizeOutputPath(targetDir)}": directory does not exist or is not accessible.`);
      process.exit(1);
    }
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, maxFiles, includeTests, compact });
    console.log(compact ? JSON.stringify(result) : JSON.stringify(result, null, 2));
    if (failOnRedFlags && result.total_red_flags > 0) process.exitCode = 2;
  } else if (command === 'validate') {
    let findingsPath = null;
    let rootDir = null;
    let requireRoot = true;
    let requireSnippet = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--require-root') {
        requireRoot = true;
      } else if (arg === '--allow-unverified-locations') {
        requireRoot = false;
      } else if (arg === '--require-snippet') {
        requireSnippet = true;
      } else if (arg === '--root') {
        const nextVal = rest[++i];
        if (nextVal === undefined || !nextVal.trim() || nextVal.startsWith('-')) {
          console.error('Missing value for --root.');
          process.exit(1);
        }
        rootDir = nextVal;
      } else if (arg.startsWith('--root=')) {
        const nextVal = arg.slice('--root='.length);
        if (!nextVal.trim() || nextVal.startsWith('-')) {
          console.error('Missing value for --root.');
          process.exit(1);
        }
        rootDir = nextVal;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for validate: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      } else if (!findingsPath) {
        findingsPath = arg;
      } else {
        console.error(`Unexpected extra argument for validate: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      }
    }
    if (!findingsPath) {
      printUsage();
      process.exit(1);
    }
    const targetFile = path.resolve(findingsPath);
    let raw;
    try {
      const st = fs.statSync(targetFile);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) {
        throw new Error(`Findings file must be a regular file <= ${MAX_FILE_BYTES} bytes`);
      }
      raw = JSON.parse(fs.readFileSync(targetFile, 'utf8').replace(/^\uFEFF/, ''));
    } catch (err) {
      console.error(JSON.stringify({ valid: false, errors: [`Failed to read/parse JSON: ${sanitizeOutputPath(err.message)}`] }, null, 2));
      process.exit(1);
    }
    const result = validateFindings(raw, { rootDir, requireRoot, requireSnippet });
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'self-test') {
    runSelfTest();
  } else {
    printUsage();
    process.exit(1);
  }
}

const SHARED_CONTRACT = {
  MAX_FILE_BYTES,
  MAX_LINE_LENGTH,
  DEFAULT_MAX_FILES,
  MIN_TRACE_LINK_CHARS,
  MIN_CODE_SNIPPET_CHARS,
  MAX_COVERAGE_LIST,
  QUIET_IGNORE_DIRS: [...QUIET_IGNORE_DIRS].sort(),
  BINARY_CREDENTIAL_EXTS: [...BINARY_CREDENTIAL_EXTS].sort(),
  TRACE_LINKS: [...TRACE_LINKS],
  COVERAGE_NOTE,
  UNSCANNED_LANGUAGE_EXTS,
};

module.exports = {
  buildInventory,
  scanRedFlags,
  validateFindings,
  computeRecommendedResources,
  isValidDesktopRule,
  isTestOrFixturePath,
  isNonProdStackPath,
  compactEntryPoints,
  stripInlineComment,
  maskMultilineBlockComments,
  maskDiagnosticMessageStrings,
  maskDiagnosticLines,
  sanitizeOutputPath,
  selectPrioritizedRedFlags,
  checkTraceQuality,
  SHARED_CONTRACT,
  ENTRY_POINT_PATTERNS,
  RED_FLAG_RULES,
};
