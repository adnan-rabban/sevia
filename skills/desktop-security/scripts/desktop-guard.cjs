/**
 * desktop-guard.cjs (sevia v1.1.0)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency desktop attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node desktop-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]
 *   node desktop-guard.cjs validate <findings.json> [--root <dir>]
 *   node desktop-guard.cjs self-test
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'out',
  'coverage',
  'target',
  'Pods',
  'DerivedData',
  '__pycache__',
]);

const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

const CODE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.rs',
  '.cs',
  '.c',
  '.cpp',
  '.swift',
  '.entitlements',
  '.plist',
  '.policy',
  '.desktop',
]);

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const NATIVE_WIN_EXTS = new Set(['.c', '.cpp', '.cs', '.rs']);
const APPLE_DESKTOP_EXTS = new Set(['.entitlements', '.plist', '.swift']);
const FLATPAK_MANIFEST_RE = /(?:^|\/)flatpak\/[^/]+\.(?:json|ya?ml)$|flatpak[^/]*\.(?:json|ya?ml)$/i;
const TAURI_CAP_RE = /(?:^|\/)capabilities\/[^/]+\.json$/i;
const IOS_PATH_RE = /(?:^|\/)ios\//i;
const TEST_DIR_RE = /(?:^|\/)(?:test|tests|__tests__|__mocks__|fixtures?|mocks?|spec|specs|e2e)(?:\/|$)/i;
const TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|(?:Test|Tests)\.(?:cs|swift)$)/;

const RED_FLAGS_NOTE =
  'Heuristic single-line/plist-key pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for AST/taint SAST or desktop binary/entitlement inspection.';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'desktop_ipc_or_preload',
    regex: /\b(?:ipcMain\.(?:handle|on)|ipcRenderer\.(?:invoke|send|on)|contextBridge\.exposeInMainWorld|senderFrame|NSXPCConnection|setCodeSigningRequirement|CreateNamedPipe|SO_PEERCRED|with_ipc_handler|with_custom_protocol|bincode::deserialize)\b|#\[tauri::command\]|\brkyv::(?:[a-z_]+::)?(?:access|from_bytes|archived_root)_unchecked\b/,
  },
  {
    type: 'desktop_webview_or_window',
    regex: /\b(?:BrowserWindow|WebContentsView|nodeIntegration|contextIsolation|webSecurity|webviewTag|will-navigate|will-redirect|will-attach-webview|setWindowOpenHandler|setPermissionRequestHandler|setPermissionCheckHandler|WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS|assetProtocol|WebViewBuilder|with_navigation_handler|with_new_window_req_handler|eframe::run_native)\b/,
  },
  {
    type: 'desktop_credential_or_storage',
    regex: /\b(?:safeStorage|getSelectedStorageBackend|CryptProtectData|ProtectedData\.Protect|CRYPTPROTECT_LOCAL_MACHINE|DataProtectionScope|kSecUseDataProtectionKeychain|tauri-plugin-store|keyring::Entry|arboard::Clipboard|PR_SET_DUMPABLE)\b/,
  },
  {
    type: 'desktop_protocol_or_updater',
    regex: /\b(?:protocol\.handle|setAsDefaultProtocolClient|shell\.openExternal|second-instance|open-url|autoUpdater|electron-updater|dangerousInsecureTransportProtocol|SUFeedURL|SUPublicEDKey|open::that(?:_detached)?|webbrowser::open|self_update::backends|tokio_tar::Archive|ZipArchive::extract|ZipStreamReader::extract)\b/,
  },
  {
    type: 'desktop_os_sandbox_or_privilege',
    regex: /\b(?:FuseV1Options|EnableEmbeddedAsarIntegrityValidation|SetDefaultDllDirectories|LOAD_LIBRARY_SEARCH_SYSTEM32|ProcessImageLoadPolicy|com\.apple\.security\.|allow_any|confinement|libloading::Library::new|wasmtime::Engine|cap_std::fs::Dir|Command::new)\b/,
  },
];

const RED_FLAG_RULES = [
  {
    id: 'electron_node_integration',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\bnodeIntegration(?:InWorker)?\s*:\s*true\b/,
    message: 'Electron renderer enables nodeIntegration/nodeIntegrationInWorker (must be false)',
  },
  {
    id: 'electron_context_isolation_false',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\bcontextIsolation\s*:\s*false\b/,
    message: 'Electron disables contextIsolation (must be true)',
  },
  {
    id: 'electron_sandbox_false',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\bsandbox\s*:\s*false\b/,
    message: 'Electron disables Chromium renderer sandbox (verify this is in webPreferences, not a payment SDK config)',
  },
  {
    id: 'electron_web_security_false',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\bwebSecurity\s*:\s*false\b/,
    message: 'Electron disables webSecurity / Same-Origin Policy (must be true)',
  },
  {
    id: 'electron_allow_insecure_content',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\ballowRunningInsecureContent\s*:\s*true\b/,
    message: 'Electron enables allowRunningInsecureContent (permits mixed active HTTP content)',
  },
  {
    id: 'electron_webview_tag_enabled',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\bwebviewTag\s*:\s*true\b/,
    message: 'Electron enables legacy <webview> tag (keep webviewTag: false)',
  },
  {
    id: 'tauri_csp_null',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'tauri.conf.json',
    regex: /"csp"\s*:\s*null\b/,
    message: 'Tauri disables Content-Security-Policy ("csp": null)',
  },
  {
    id: 'tauri_disable_asset_csp',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'tauri.conf.json',
    regex: /"dangerousDisableAssetCspModification"\s*:\s*true\b/,
    message: 'Tauri disables asset CSP modification protection',
  },
  {
    id: 'tauri_updater_insecure_http',
    rule: 'DSK-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'tauri.conf.json',
    regex: /"dangerousInsecureTransportProtocol"\s*:\s*true\b/,
    message: 'Tauri updater permits insecure HTTP transport protocol',
  },
  {
    id: 'tauri_wildcard_asset_scope',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'tauri.conf.json',
    regex: /"scope"\s*:\s*\[\s*"\*\*"\s*\]/,
    message: 'Tauri assetProtocol/fs scope uses unrestricted wildcard ["**"]',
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
    id: 'macos_dangerous_entitlement',
    rule: 'DSK-15',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => (ext === '.entitlements' || ext === '.plist') && !IOS_PATH_RE.test(posixRel),
    regex: /com\.apple\.security\.(?:get-task-allow|cs\.disable-library-validation|cs\.allow-dyld-environment-variables)/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'macOS release entitlements enable dangerous hardened-runtime weakening flag',
  },
  {
    id: 'linux_flatpak_sandbox_hole',
    rule: 'DSK-14',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => FLATPAK_MANIFEST_RE.test(posixRel),
    regex: /--(?:filesystem=(?:host|home)|socket=(?:session|system)-bus|talk-name=org\.freedesktop\.(?:Flatpak|systemd1))\b/,
    message: 'Flatpak manifest opens broad sandbox escape hole (prefer XDG Desktop Portals)',
  },
  {
    id: 'linux_snap_classic_confinement',
    rule: 'DSK-14',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'snapcraft.yaml',
    regex: /^\s*confinement\s*:\s*classic\b/,
    message: 'Snapcraft manifest uses classic confinement (disables Snap sandbox)',
  },
  {
    id: 'linux_polkit_allow_any_yes',
    rule: 'DSK-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.policy',
    regex: /<allow_any>\s*yes\s*<\/allow_any>/,
    message: 'Polkit policy grants privileged action without auth (<allow_any>yes</allow_any>)',
  },
  {
    id: 'rust_desktop_tls_invalid_certs',
    rule: 'DSK-12',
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
    regex: /\bCommand::new\s*\(\s*"(?:\/bin\/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)"\s*\)/,
    message: 'Rust desktop Command::new() invokes a shell interpreter (pass binary and args directly with -- delimiter)',
  },
  {
    id: 'rust_desktop_rustls_ring',
    rule: 'DSK-12',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\brustls::crypto::ring::default_provider\s*\(/,
    message: 'Rust desktop app selects deprecated rustls ring crypto provider (lacks hybrid PQC; triage as HARDENING toward aws-lc-rs unless constrained by CMake/NASM-free targets)',
  },
  {
    id: 'rust_desktop_rkyv_unchecked',
    rule: 'DSK-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\brkyv::(?:[a-z_]+::)?(?:access|from_bytes|archived_root)_unchecked\s*(?:::<[^(\n]+>)?\s*\(/,
    message: 'Unchecked rkyv deserialization on desktop boundary (use checked rkyv::access / from_bytes with bytecheck on untrusted bytes)',
  },
];

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (ext === '.yml' || ext === '.yaml' || base === 'snapcraft.yaml' || ext === '.desktop') {
    return trimmed.startsWith('#');
  }
  if (ext === '.entitlements' || ext === '.plist' || ext === '.policy') {
    return trimmed.startsWith('<!--');
  }
  return trimmed.startsWith('//') || trimmed.startsWith('/*') || /^\*(?:\s|$)/.test(trimmed);
}

function matchesNextLine(lines, idx, keyMatch, nextLineRegex, ext, base) {
  const afterKey = lines[idx]
    .slice(keyMatch.index + keyMatch[0].length)
    .replace(/<!--[\s\S]*?-->/g, '');
  const hasFollowingKey = /<key\b/i.test(afterKey);
  const sameLineTail = afterKey.split(/<key\b/i)[0];
  if (/<false\s*\/>/i.test(sameLineTail)) return false;
  if (nextLineRegex.test(sameLineTail)) return true;
  if (hasFollowingKey || /<(?:string|integer|real|data|date|dict|array)\b/i.test(sameLineTail)) return false;

  for (let look = idx + 1; look < Math.min(lines.length, idx + 4); look++) {
    const candidate = lines[look].replace(/<!--[\s\S]*?-->/g, '').trim();
    if (!candidate || isCommentLine(candidate, ext, base)) continue;
    if (/<key\b/i.test(candidate) || /<false\s*\/>/i.test(candidate)) return false;
    return nextLineRegex.test(candidate);
  }
  return false;
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isRedFlagCandidateFile(ext, base, posixRel) {
  return (
    CODE_EXTS.has(ext) ||
    base === 'tauri.conf.json' ||
    TAURI_CAP_RE.test(posixRel) ||
    FLATPAK_MANIFEST_RE.test(posixRel) ||
    base === 'snapcraft.yaml'
  );
}

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function walkFiles(dir, results = [], rootDir = dir) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return results;
  }
  for (const entry of entries) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const relPosix = toPosixPath(path.relative(rootDir, fullPath));
      if (INSTALLED_SKILLS_DIR_RE.test(relPosix)) continue;
      walkFiles(fullPath, results, rootDir);
    } else if (entry.isFile()) {
      results.push(fullPath);
    }
  }
  return results;
}

function safeReadText(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_FILE_BYTES) return null;
    return fs.readFileSync(filePath, 'utf8');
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
          continue;
        }
        const subDep =
          /^(?:workspace\.)?dependencies\.([A-Za-z0-9_-]+)$/.exec(header) ||
          /^target\.[^[\]]+\.dependencies\.([A-Za-z0-9_-]+)$/.exec(header);
        if (subDep && RUST_NATIVE_GUI_DEPS.has(subDep[1].toLowerCase())) return true;
        inActiveDeps = false;
      }
      continue;
    }
    if (inActiveDeps) {
      const keyMatch = /^([A-Za-z0-9_-]+)\s*=/.exec(trimmed);
      if (keyMatch) {
        if (RUST_NATIVE_GUI_DEPS.has(keyMatch[1].toLowerCase())) return true;
        const pkgAlias = /\bpackage\s*=\s*["']([A-Za-z0-9_-]+)["']/.exec(trimmed);
        if (pkgAlias && RUST_NATIVE_GUI_DEPS.has(pkgAlias[1].toLowerCase())) return true;
      }
    }
  }
  return false;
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
    const raw = fileCache.get(pkgPath) ?? safeReadText(pkgPath);
    if (raw !== null) fileCache.set(pkgPath, raw);
    if (!raw) continue;
    try {
      const pkg = JSON.parse(raw);
      const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      if (allDeps.electron || allDeps['@electron/fuses'] || allDeps['electron-builder']) stacks.add('electron');
      if (Object.keys(allDeps).some((k) => k.startsWith('@tauri-apps/'))) stacks.add('tauri');
    } catch {
      // Ignore malformed package.json
    }
  }

  for (const entry of relEntries.filter((e) => e.base === 'Cargo.toml' && !/(?:^|\/)src-tauri\//i.test(e.rel))) {
    const raw = fileCache.get(entry.full) ?? safeReadText(entry.full);
    if (raw !== null) fileCache.set(entry.full, raw);
    if (raw && hasRustNativeGuiDep(raw)) stacks.add('rust_native');
  }

  if ([...baseNames].some((n) => n.startsWith('forge.config.') || n.startsWith('electron-builder.'))) {
    stacks.add('electron');
  }
  if (baseNames.has('tauri.conf.json') || relEntries.some((e) => /(?:^|\/)src-tauri\//i.test(e.rel))) {
    stacks.add('tauri');
  }
  if (
    relEntries.some((e) => e.base.endsWith('.wixproj') || e.base.endsWith('.nsi') || e.base.endsWith('.cs') || e.base.endsWith('.manifest')) ||
    relEntries.some((e) => (e.base.endsWith('.c') || e.base.endsWith('.cpp')) && /win32|windows/i.test(e.rel))
  ) {
    stacks.add('windows');
  }
  const nonIosEntries = relEntries.filter((e) => !IOS_PATH_RE.test(e.rel));
  if (
    nonIosEntries.some(
      (e) =>
        e.base.endsWith('.entitlements') ||
        e.base.endsWith('.swift') ||
        e.base === 'Info.plist' ||
        /(?:^|\/)macos\//i.test(e.rel)
    )
  ) {
    stacks.add('macos');
  }
  if (
    baseNames.has('snapcraft.yaml') ||
    relEntries.some((e) => e.base.endsWith('.policy') || e.base.endsWith('.desktop') || FLATPAK_MANIFEST_RE.test(e.rel))
  ) {
    stacks.add('linux');
  }

  return [...stacks].sort();
}

function isDesktopManifest(base, posixRel) {
  return (
    base === 'tauri.conf.json' ||
    TAURI_CAP_RE.test(posixRel) ||
    base.startsWith('forge.config.') ||
    base.startsWith('electron-builder.') ||
    ((base.endsWith('.entitlements') || base === 'Info.plist') && !IOS_PATH_RE.test(posixRel)) ||
    FLATPAK_MANIFEST_RE.test(posixRel) ||
    base === 'snapcraft.yaml' ||
    base.endsWith('.policy') ||
    base.endsWith('.desktop')
  );
}

function buildInventory(targetDir = '.', options = {}) {
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries >= 0 ? options.maxEntries : 200;
  const maxRedFlags = Number.isInteger(options.maxRedFlags) && options.maxRedFlags >= 0 ? options.maxRedFlags : 100;
  const includeTests = Boolean(options.includeTests);
  const resolvedRoot = path.resolve(targetDir || '.');
  const allFiles = walkFiles(resolvedRoot);
  const fileCache = new Map();
  const stacks = detectStacks(allFiles, fileCache, resolvedRoot);
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;

  for (const filePath of allFiles) {
    const ext = path.extname(filePath);
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));

    if (isDesktopManifest(base, posixRel)) {
      entryPoints.push({ file: posixRel, line: 1, categories: ['desktop_manifest_or_config'] });
    }

    const isCrossOsIosApple = IOS_PATH_RE.test(posixRel) && APPLE_DESKTOP_EXTS.has(ext);
    const scanCode = !isCrossOsIosApple && (CODE_EXTS.has(ext) || base === 'tauri.conf.json' || TAURI_CAP_RE.test(posixRel));
    let applicableRedFlags = [];
    if (isRedFlagCandidateFile(ext, base, posixRel)) {
      if (!includeTests && isTestOrFixturePath(posixRel, base)) {
        skippedTestFiles++;
      } else {
        applicableRedFlags = RED_FLAG_RULES.filter((r) => r.matchFile(ext, base, posixRel));
      }
    }

    if (!scanCode && applicableRedFlags.length === 0) continue;

    const content = fileCache.get(filePath) ?? safeReadText(filePath);
    if (!content) continue;

    const lines = content.split(/\r?\n/);
    lines.forEach((lineText, idx) => {
      if (scanCode) {
        const matched = [];
        for (const pat of ENTRY_POINT_PATTERNS) {
          if (pat.regex.test(lineText)) matched.push(pat.type);
        }
        if (matched.length > 0) {
          entryPoints.push({ file: posixRel, line: idx + 1, categories: matched });
        }
      }

      if (applicableRedFlags.length > 0 && !isCommentLine(lineText, ext, base)) {
        for (const rf of applicableRedFlags) {
          const match = rf.regex.exec(lineText);
          if (!match) continue;
          if (rf.nextLineRegex && !matchesNextLine(lines, idx, match, rf.nextLineRegex, ext, base)) continue;
          redFlags.push({
            id: rf.id,
            rule: rf.rule,
            signal: rf.signal,
            requires_falsification: true,
            file: posixRel,
            line: idx + 1,
            message: rf.message,
          });
        }
      }
    });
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

  const truncated = maxEntries > 0 && entryPoints.length > maxEntries;
  const returned = truncated ? entryPoints.slice(0, maxEntries) : entryPoints;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? redFlags.slice(0, maxRedFlags) : redFlags;

  return {
    platform: 'desktop',
    target: resolvedRoot,
    detected_stacks: stacks,
    total_files_scanned: allFiles.length,
    total_entry_points: entryPoints.length,
    returned_entry_points: returned.length,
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
    includeTests: Boolean(options.includeTests),
  });
  return {
    platform: 'desktop',
    target: inv.target,
    detected_stacks: inv.detected_stacks,
    total_files_scanned: inv.total_files_scanned,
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

function verifyLocationOnDisk(rootDir, location, lineCountCache) {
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
  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  const fullPath = path.resolve(realRoot, relFile);
  if (fullPath !== realRoot && !fullPath.startsWith(rootPrefix)) {
    return `location "${location}" escapes --root directory.`;
  }
  if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" could not be resolved under --root.`;
  }
  if (realTarget !== realRoot && !realTarget.startsWith(rootPrefix)) {
    return `location "${location}" resolves via symlink outside --root directory.`;
  }
  let totalLines = lineCountCache.get(realTarget);
  if (totalLines === undefined) {
    const content = safeReadText(realTarget);
    if (content === null) return `location "${location}" could not be read under --root.`;
    totalLines = content.split(/\r?\n/).length;
    lineCountCache.set(realTarget, totalLines);
  }
  if (lineNum > totalLines) {
    return `location "${location}" line ${lineNum} exceeds file length (${totalLines} lines).`;
  }
  return null;
}

function validateFindings(payload, options = {}) {
  const errors = [];
  const rootDir = options.rootDir ? path.resolve(options.rootDir) : null;
  const lineCountCache = new Map();
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.findings)) {
    return { valid: false, errors: ['Root JSON must be an object containing a "findings" array.'] };
  }

  const allowedStatuses = new Set(['EXPLOITABLE', 'UNVERIFIED', 'HARDENING']);
  const exploitableSeverities = new Set(['CRITICAL', 'HIGH', 'MEDIUM']);
  const nonExploitableSeverities = new Set(['LOW', 'INFO', null, undefined]);
  const seenIds = new Set();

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
    if (!isNonEmptyString(item.location)) {
      errors.push(`${prefix}: missing "location" (expected "file:line").`);
    } else if (rootDir) {
      const locErr = verifyLocationOnDisk(rootDir, item.location, lineCountCache);
      if (locErr) errors.push(`${prefix}: ${locErr}`);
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
      if (item.falsification_checked !== true) {
        errors.push(`${prefix}: EXPLOITABLE finding must set "falsification_checked": true.`);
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

  return { valid: errors.length === 0, total_findings: payload.findings.length, errors };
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
  try {
    const fixtures = {
      'package.json': JSON.stringify({ dependencies: { electron: '35.0.0', '@tauri-apps/api': '2.0.0' } }),
      'src/main.ts': [
        'const win = new BrowserWindow({',
        '  webPreferences: {',
        '    nodeIntegration: true,',
        '    contextIsolation: false,',
        '    sandbox: false,',
        '    webSecurity: false,',
        '    allowRunningInsecureContent: true,',
        '    webviewTag: true,',
        '  },',
        '});',
      ].join('\n'),
      'src-tauri/tauri.conf.json': [
        '{',
        '  "app": { "security": { "csp": null, "dangerousDisableAssetCspModification": true, "assetProtocol": { "scope": ["**"] } } },',
        '  "plugins": { "updater": { "dangerousInsecureTransportProtocol": true } }',
        '}',
      ].join('\n'),
      'native/win/vault.cs': 'ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);\n',
      'macos/App.entitlements':
        '<dict>\n  <key>com.apple.security.get-task-allow</key>\n  <true/>\n</dict>\n',
      'flatpak/com.example.App.yml': 'finish-args:\n  - --filesystem=host\n',
      'snap/snapcraft.yaml': 'name: example\nconfinement: classic\n',
      'linux/com.example.helper.policy': '<defaults><allow_any>yes</allow_any></defaults>\n',
      'Cargo.toml': '[package]\nname = "demo-gui"\n[dependencies]\niced = "0.14"\n',
      'src/app.rs': [
        'let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);',
        'let _ = std::process::Command::new("sh").args(["-c", cmd]);',
        'let _ = rustls::crypto::ring::default_provider().install_default();',
        'let _ = unsafe { rkyv::access_unchecked::<rkyv::Archived<Msg>>(&buf) };',
      ].join('\n') + '\n',
      'tests/window.test.ts': 'const cfg = { nodeIntegration: true };\n',
    };
    for (const [rel, content] of Object.entries(fixtures)) {
      const full = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }

    const inv = buildInventory(tmpDir);
    const invWithTests = buildInventory(tmpDir, { includeTests: true });
    assert(inv.detected_stacks.includes('electron'), 'detects electron stack');
    assert(inv.detected_stacks.includes('tauri'), 'detects tauri stack');
    assert(inv.detected_stacks.includes('rust_native'), 'detects rust_native GUI stack');
    assert(inv.detected_stacks.includes('windows'), 'detects windows stack');
    assert(inv.detected_stacks.includes('macos'), 'detects macos stack');
    assert(inv.detected_stacks.includes('linux'), 'detects linux stack');
    assert(inv.total_red_flags === 19, `detects all 19 desktop red_flags (got ${inv.total_red_flags})`);
    assert(inv.red_flags_skipped_test_files === 1, 'skips desktop test file by default');
    assert(invWithTests.total_red_flags === 20, 'scans test file when includeTests=true');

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
        ],
      },
      { rootDir: tmpDir }
    );
    assert(valid.valid, 'accepts valid DSK-01..16 EXPLOITABLE finding with --root');
    assert(
      !validateFindings({ findings: [{ id: 'D-BAD', rule: 'SEC-01', status: 'HARDENING', severity: 'LOW', location: 'a:1' }] }).valid,
      'rejects non-DSK rule in desktop-guard'
    );
    assert(
      !validateFindings({ findings: [{ id: 'D-BAD2', rule: 'DSK-17', status: 'HARDENING', severity: 'LOW', location: 'a:1' }] }).valid,
      'rejects out-of-range DSK-17'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ platform: 'desktop', status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node desktop-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]\n  node desktop-guard.cjs validate <findings.json> [--root <dir>]\n  node desktop-guard.cjs self-test'
  );
}

if (require.main === module) {
  const [, , command, ...rest] = process.argv;
  if (command === '--help' || command === '-h') {
    printUsage();
    process.exit(0);
  }
  if (command === 'inventory') {
    let targetDir = '.';
    let maxEntries = 200;
    let maxRedFlags = 100;
    let includeTests = false;
    let failOnRedFlags = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--include-tests') {
        includeTests = true;
      } else if (arg === '--fail-on-red-flags') {
        failOnRedFlags = true;
      } else if (arg === '--max-entries') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-entries.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-entries value (expected non-negative integer).');
          process.exit(1);
        }
        maxEntries = parsed;
      } else if (arg === '--max-red-flags') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-red-flags.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-red-flags value (expected non-negative integer).');
          process.exit(1);
        }
        maxRedFlags = parsed;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for inventory: ${arg}`);
        printUsage();
        process.exit(1);
      } else {
        targetDir = arg;
      }
    }
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, includeTests });
    console.log(JSON.stringify(result, null, 2));
    if (failOnRedFlags && result.total_red_flags > 0) process.exit(2);
  } else if (command === 'validate') {
    let findingsPath = null;
    let rootDir = null;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--root') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --root.');
          process.exit(1);
        }
        rootDir = nextVal;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for validate: ${arg}`);
        printUsage();
        process.exit(1);
      } else if (!findingsPath) {
        findingsPath = arg;
      } else {
        console.error(`Unexpected extra argument for validate: ${arg}`);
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
      raw = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
    } catch (err) {
      console.error(JSON.stringify({ valid: false, errors: [`Failed to read/parse JSON: ${err.message}`] }, null, 2));
      process.exit(1);
    }
    const result = validateFindings(raw, { rootDir });
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exit(1);
  } else if (command === 'self-test') {
    runSelfTest();
  } else {
    printUsage();
    process.exit(1);
  }
}

module.exports = { buildInventory, scanRedFlags, validateFindings, isValidDesktopRule, isTestOrFixturePath, RED_FLAG_RULES };
