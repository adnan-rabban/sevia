/**
 * mobile-guard.cjs (sevia v1.0.2)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency mobile attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node mobile-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]
 *   node mobile-guard.cjs validate <findings.json> [--root <dir>]
 *   node mobile-guard.cjs self-test
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  '.expo',
  '.dart_tool',
  '.gradle',
  'Pods',
  'DerivedData',
  'build',
  'dist',
  'coverage',
  'target',
  '__pycache__',
]);

const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

const CODE_EXTS = new Set([
  '.kt',
  '.java',
  '.swift',
  '.m',
  '.mm',
  '.dart',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.rs',
  '.c',
  '.cpp',
  '.xml',
  '.plist',
]);

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx']);
const APPLE_MOBILE_EXTS = new Set(['.plist', '.swift', '.m', '.mm']);
const ENV_TEMPLATE_RE = /\.(?:example|sample|template|dist)$/i;
const APP_CONFIG_RE = /^app\.config\.(?:js|ts|mjs|cjs)$/i;
const RES_XML_RE = /(?:^|\/)res\/xml\/[^/]+\.xml$/i;
const MACOS_PATH_RE = /(?:^|\/)macos\//i;
const TEST_DIR_RE = /(?:^|\/)(?:test|tests|androidTest|__tests__|__mocks__|fixtures?|mocks?|spec|specs|e2e)(?:\/|$)/i;
const TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|_test\.dart$|(?:Test|Tests|IT)\.(?:kt|java|swift)$)/;

const RED_FLAGS_NOTE =
  'Heuristic single-line/plist-key pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for AST/taint SAST or mobile binary analysis.';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'mobile_storage_or_crypto',
    regex: /\b(?:AsyncStorage|SharedPreferences|EncryptedSharedPreferences|UserDefaults|FlutterSecureStorage|SecureStore|MMKV|Hive|GetStorage|HydratedBloc|AndroidKeyStore|SecItemAdd|kSecAttrAccessible|FileProtectionType)\b/,
  },
  {
    type: 'mobile_network_or_tls',
    regex: /\b(?:usesCleartextTraffic|networkSecurityConfig|NSAppTransportSecurity|NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads|NSPinnedDomains|badCertificateCallback|ServerTrustAuthResponseAction|X509TrustManager|danger_accept_invalid_certs|danger_accept_invalid_hostnames)\b/,
  },
  {
    type: 'mobile_webview_or_deeplink',
    regex: /\b(?:WebView|WKWebView|InAppWebView|originWhitelist|allowFileAccess|allowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs|JavascriptInterface|addWebMessageListener|WebViewAssetLoader|ASWebAuthenticationSession|CustomTabsIntent|CFBundleURLTypes|intent-filter)\b/,
  },
  {
    type: 'mobile_ipc_or_biometric',
    regex: /\b(?:android:exported|BroadcastReceiver|PendingIntent|ContentProvider|FileProvider|IntentSanitizer|BiometricPrompt|LAContext|CryptoObject|FLAG_SECURE|PlayIntegrity|StandardIntegrityManager|DCAppAttestService)\b/,
  },
  {
    type: 'mobile_native_ffi',
    regex: /\b(?:extern\s+"C"|JNI_OnLoad|Java_|bincode::deserialize|flutter_rust_bridge|uniffi|DexClassLoader|PathClassLoader|System\.loadLibrary|rustls::crypto::ring)\b|\brkyv::(?:[a-z_]+::)?(?:access|from_bytes|archived_root)_unchecked\b/,
  },
];

const RED_FLAG_RULES = [
  {
    id: 'android_cleartext_traffic',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'AndroidManifest.xml',
    regex: /android:usesCleartextTraffic\s*=\s*["']true["']/,
    message: 'AndroidManifest enables cleartext HTTP traffic (android:usesCleartextTraffic="true")',
  },
  {
    id: 'android_debuggable_true',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'AndroidManifest.xml',
    regex: /android:debuggable\s*=\s*["']true["']/,
    message: 'AndroidManifest enables android:debuggable="true" (must be false in release builds)',
  },
  {
    id: 'android_fileprovider_root_path',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => base === 'file_paths.xml' || RES_XML_RE.test(posixRel),
    regex: /<root-path\b/,
    message: 'FileProvider XML exposes <root-path> (restrict to narrow <files-path>/<cache-path> subdirectories)',
  },
  {
    id: 'ios_ats_arbitrary_loads',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => base === 'Info.plist' && !MACOS_PATH_RE.test(posixRel),
    regex: /<key>\s*NSAllowsArbitraryLoads\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist disables App Transport Security (NSAllowsArbitraryLoads = true)',
  },
  {
    id: 'ios_ats_insecure_http_loads',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => base === 'Info.plist' && !MACOS_PATH_RE.test(posixRel),
    regex: /<key>\s*NSExceptionAllowsInsecureHTTPLoads\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist permits insecure HTTP exception (NSExceptionAllowsInsecureHTTPLoads = true)',
  },
  {
    id: 'flutter_bad_cert_callback_true',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.dart',
    regex: /badCertificateCallback\s*=\s*\([^)]*\)\s*=>\s*true\b/,
    message: 'Flutter HttpClient badCertificateCallback unconditionally returns true (disables TLS verification)',
  },
  {
    id: 'flutter_inappwebview_tls_proceed',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.dart',
    regex: /ServerTrustAuthResponseAction\.PROCEED\b/,
    message: 'Flutter InAppWebView unconditionally accepts untrusted TLS certificates (PROCEED)',
  },
  {
    id: 'flutter_deprecated_encrypted_prefs',
    rule: 'MOB-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.dart',
    regex: /encryptedSharedPreferences\s*:\s*true\b/,
    message: 'flutter_secure_storage uses deprecated encryptedSharedPreferences: true option',
  },
  {
    id: 'rn_webview_wildcard_origin',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /originWhitelist\s*=\s*\{\s*\[\s*['"]\*['"]\s*\]\s*\}/,
    message: 'React Native WebView allows wildcard originWhitelist={["*"]}',
  },
  {
    id: 'rn_webview_allow_file_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /allow(?:Universal|File)Access(?:FromFileURLs)?\s*=\s*\{\s*true\s*\}/,
    message: 'React Native WebView enables local/universal file URL access',
  },
  {
    id: 'expo_public_secret_name',
    rule: 'MOB-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) =>
      JS_TS_EXTS.has(ext) || base === 'app.json' || APP_CONFIG_RE.test(base) || (base.startsWith('.env') && !ENV_TEMPLATE_RE.test(base)),
    regex: /\bEXPO_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|PASSWORD)\b/,
    message: 'Sensitive secret name exposed under client-bundled EXPO_PUBLIC_* prefix',
  },
  {
    id: 'android_webview_universal_file_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /setAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true\s*\)/,
    message: 'Android WebView enables file/universal access from file:// URLs',
  },
  {
    id: 'rust_ffi_tls_invalid_certs',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/,
    message: 'Rust mobile FFI HTTP client disables TLS certificate/hostname validation',
  },
  {
    id: 'rust_ffi_unbounded_bincode',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\bbincode::deserialize\s*\(/,
    message: 'Unbounded bincode::deserialize() on mobile FFI boundary (bincode is unmaintained per RUSTSEC-2025-0141; migrate to bounded postcard/prost or checked rkyv, or enforce with_limit on legacy code)',
  },
  {
    id: 'rust_ffi_rustls_ring',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\brustls::crypto::ring::default_provider\s*\(/,
    message: 'Rust mobile FFI selects deprecated rustls ring crypto provider (lacks hybrid PQC; triage as HARDENING toward aws-lc-rs)',
  },
  {
    id: 'rust_ffi_rkyv_unchecked',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\brkyv::(?:[a-z_]+::)?(?:access|from_bytes|archived_root)_unchecked\s*(?:::<[^(\n]+>)?\s*\(/,
    message: 'Unchecked rkyv deserialization on mobile FFI boundary (use checked rkyv::access / from_bytes with bytecheck)',
  },
];

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (base.startsWith('.env') || base === 'pubspec.yaml' || base === 'CMakeLists.txt') {
    return trimmed.startsWith('#');
  }
  if (ext === '.xml' || ext === '.plist') {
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
    base === 'app.json' ||
    APP_CONFIG_RE.test(base) ||
    base === 'pubspec.yaml' ||
    base === 'CMakeLists.txt' ||
    base.startsWith('.env') ||
    RES_XML_RE.test(posixRel)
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

function detectStacks(files, fileCache, resolvedRoot) {
  const stacks = new Set();
  const baseNames = new Set(files.map((f) => path.basename(f)));
  const relEntries = files.map((f) => ({
    full: f,
    base: path.basename(f),
    rel: toPosixPath(path.relative(resolvedRoot, f)),
  }));

  if (
    baseNames.has('AndroidManifest.xml') ||
    baseNames.has('network_security_config.xml') ||
    files.some((f) => f.endsWith('.kt')) ||
    relEntries.some((e) => /(?:^|\/)android\//i.test(e.rel))
  ) {
    stacks.add('android');
  }

  const nonMacEntries = relEntries.filter((e) => !MACOS_PATH_RE.test(e.rel));
  if (
    nonMacEntries.some(
      (e) =>
        e.base === 'Info.plist' ||
        e.base === 'PrivacyInfo.xcprivacy' ||
        e.base.endsWith('.swift') ||
        e.base.endsWith('.m') ||
        e.base.endsWith('.mm') ||
        /(?:^|\/)ios\//i.test(e.rel)
    )
  ) {
    stacks.add('ios');
  }

  for (const pkgPath of files.filter((f) => path.basename(f) === 'package.json')) {
    const raw = fileCache.get(pkgPath) ?? safeReadText(pkgPath);
    if (raw !== null) fileCache.set(pkgPath, raw);
    if (!raw) continue;
    try {
      const pkg = JSON.parse(raw);
      const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      if (allDeps.expo || allDeps['react-native']) stacks.add('react_native_expo');
      if (allDeps['@tauri-apps/api'] && (stacks.has('android') || stacks.has('ios'))) {
        stacks.add('tauri_mobile');
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  const hasMobileAppJson = files
    .filter((f) => path.basename(f) === 'app.json')
    .some((appPath) => {
      const raw = fileCache.get(appPath) ?? safeReadText(appPath);
      if (raw !== null) fileCache.set(appPath, raw);
      if (!raw) return false;
      try {
        const parsed = JSON.parse(raw);
        return Boolean(parsed && (parsed.expo || parsed.displayName));
      } catch {
        return false;
      }
    });

  if (hasMobileAppJson || [...baseNames].some((n) => APP_CONFIG_RE.test(n)) || baseNames.has('eas.json')) {
    stacks.add('react_native_expo');
  }

  if (baseNames.has('pubspec.yaml') || files.some((f) => f.endsWith('.dart'))) {
    stacks.add('flutter');
  }

  if (
    baseNames.has('CMakeLists.txt') ||
    baseNames.has('Android.mk') ||
    files.some((f) => f.endsWith('.rs') || f.endsWith('.c') || f.endsWith('.cpp'))
  ) {
    stacks.add('native_ffi');
  }

  if (
    baseNames.has('tauri.conf.json') &&
    relEntries.some((e) => /(?:^|\/)gen\/(?:android|apple)\//i.test(e.rel) || /(?:^|\/)(?:android|ios)\//i.test(e.rel))
  ) {
    stacks.add('tauri_mobile');
  }

  return [...stacks].sort();
}

function isMobileManifest(base, posixRel) {
  return (
    base === 'AndroidManifest.xml' ||
    base === 'network_security_config.xml' ||
    base === 'file_paths.xml' ||
    ((base === 'Info.plist' || base === 'PrivacyInfo.xcprivacy') && !MACOS_PATH_RE.test(posixRel)) ||
    base === 'app.json' ||
    APP_CONFIG_RE.test(base) ||
    base === 'eas.json' ||
    base === 'pubspec.yaml' ||
    base === 'CMakeLists.txt' ||
    RES_XML_RE.test(posixRel)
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

    if (isMobileManifest(base, posixRel)) {
      entryPoints.push({ file: posixRel, line: 1, categories: ['mobile_manifest_or_config'] });
    }

    const isCrossOsMacApple = MACOS_PATH_RE.test(posixRel) && APPLE_MOBILE_EXTS.has(ext);
    const scanCode = !isCrossOsMacApple && CODE_EXTS.has(ext);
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
    platform: 'mobile',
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
    platform: 'mobile',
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

function isValidMobileRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^MOB-(\d{2})$/.exec(rule);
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
    if (!isValidMobileRule(item.rule)) {
      errors.push(`${prefix}: missing or invalid "rule" (expected MOB-01..16).`);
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
      console.error(`mobile-guard self-test failed: ${msg}`);
      process.exit(1);
    }
    assertions.push(msg);
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mobile-guard-test-'));
  try {
    const fixtures = {
      'android/app/src/main/AndroidManifest.xml':
        '<application android:usesCleartextTraffic="true" android:debuggable="true"></application>\n',
      'android/app/src/main/res/xml/file_paths.xml': '<paths><root-path name="all" path="." /></paths>\n',
      'ios/Runner/Info.plist':
        '<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true/>\n  <key>NSExceptionAllowsInsecureHTTPLoads</key>\n  <true/>\n</dict>\n',
      'lib/net.dart':
        'client.badCertificateCallback = (cert, host, port) => true;\nfinal s = AndroidOptions(encryptedSharedPreferences: true);\nreturn ServerTrustAuthResponseAction.PROCEED;\n',
      'src/Browser.tsx':
        '<WebView originWhitelist={["*"]} allowUniversalAccessFromFileURLs={true} />\nconst k = process.env.EXPO_PUBLIC_STRIPE_SECRET;\n',
      'android/WebView.kt': 'webView.settings.setAllowUniversalAccessFromFileURLs(true)\n',
      'rust/src/lib.rs': [
        'let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);',
        'let _: Msg = bincode::deserialize(&buf)?;',
        'let _ = rustls::crypto::ring::default_provider().install_default();',
        'let _ = unsafe { rkyv::from_bytes_unchecked::<Msg>(&buf) };',
      ].join('\n') + '\n',
      'test/net_test.dart': 'client.badCertificateCallback = (cert, host, port) => true;\n',
    };
    for (const [rel, content] of Object.entries(fixtures)) {
      const full = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }

    const inv = buildInventory(tmpDir);
    const invWithTests = buildInventory(tmpDir, { includeTests: true });
    assert(inv.detected_stacks.includes('android'), 'detects android stack');
    assert(inv.detected_stacks.includes('ios'), 'detects ios stack');
    assert(inv.detected_stacks.includes('flutter'), 'detects flutter stack');
    assert(inv.detected_stacks.includes('native_ffi'), 'detects native_ffi stack');
    assert(inv.total_red_flags === 16, `detects all 16 mobile red_flags (got ${inv.total_red_flags})`);
    assert(inv.red_flags_skipped_test_files === 1, 'skips mobile test file by default');
    assert(invWithTests.total_red_flags === 17, 'scans test file when includeTests=true');

    const valid = validateFindings(
      {
        findings: [
          {
            id: 'M-01',
            rule: 'MOB-03',
            status: 'EXPLOITABLE',
            severity: 'HIGH',
            location: 'ios/Runner/Info.plist:2',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'iOS ATS configuration',
              data_flow: 'NSAllowsArbitraryLoads enabled globally',
              failed_control: 'Cleartext HTTP permitted in release build',
              impact: 'Network MitM intercepts auth tokens',
            },
          },
        ],
      },
      { rootDir: tmpDir }
    );
    assert(valid.valid, 'accepts valid MOB-01..16 EXPLOITABLE finding with --root');
    assert(
      !validateFindings({ findings: [{ id: 'M-BAD', rule: 'SEC-01', status: 'HARDENING', severity: 'LOW', location: 'a:1' }] }).valid,
      'rejects non-MOB rule in mobile-guard'
    );
    assert(
      !validateFindings({ findings: [{ id: 'M-BAD2', rule: 'MOB-17', status: 'HARDENING', severity: 'LOW', location: 'a:1' }] }).valid,
      'rejects out-of-range MOB-17'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ platform: 'mobile', status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node mobile-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]\n  node mobile-guard.cjs validate <findings.json> [--root <dir>]\n  node mobile-guard.cjs self-test'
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

module.exports = { buildInventory, scanRedFlags, validateFindings, isValidMobileRule, isTestOrFixturePath, RED_FLAG_RULES };
