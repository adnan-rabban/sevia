/**
 * mobile-guard.cjs (sevia v1.4.2)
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
  'coverage',
  '__pycache__',
]);
const BUILD_OUTPUT_DIRS = new Set(['dist', 'build', 'target']);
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
const C_STYLE_COMMENT_EXTS = new Set([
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
  '.mjs',
  '.cjs',
  '.rs',
  '.c',
  '.cpp',
]);
const ENV_TEMPLATE_RE = /\.(?:example|sample|template|dist)$/i;
const APP_CONFIG_RE = /^app\.config\.(?:js|ts|mjs|cjs)$/i;
const INFO_PLIST_RE = /(?:^|-)Info\.plist$/i;
const RES_XML_RE = /(?:^|\/)res\/xml\/[^/]+\.xml$/i;
const MACOS_PATH_RE = /(?:^|\/)macos\//i;
const TEST_DIR_RE =
  /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|androidTest|androidTestDebug|testFixtures|integration_test|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const XCODE_TEST_DIR_RE = /(?:^|\/)[A-Za-z0-9_-]+(?:UI)?Tests(?:\/|$)/;
const TEST_FILE_RE =
  /(?:\.(?:test|spec|e2e)\.[^.]+$|_test(?:\.mocks)?\.dart$|_test\.rs$|(?:Test|Tests|IT)\.(?:kt|java|swift|m|mm)$)/;

const RED_FLAGS_NOTE =
  'Heuristic single-line/plist-key pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for AST/taint SAST or mobile binary analysis.';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'mobile_storage_or_crypto',
    regex: /\b(?:AsyncStorage|SharedPreferences|EncryptedSharedPreferences|UserDefaults|FlutterSecureStorage|SecureStore|MMKV|Hive|GetStorage|HydratedBloc|AndroidKeyStore|SecItemAdd|kSecAttrAccessible|FileProtectionType|UIPasteboard)\b/,
  },
  {
    type: 'mobile_network_or_tls',
    regex: /\b(?:usesCleartextTraffic|networkSecurityConfig|NSAppTransportSecurity|NSAllowsArbitraryLoads|NSAllowsArbitraryLoadsInWebContent|NSExceptionAllowsInsecureHTTPLoads|NSPinnedDomains|badCertificateCallback|ServerTrustAuthResponseAction|X509TrustManager|onReceivedSslError|danger_accept_invalid_certs|danger_accept_invalid_hostnames)\b/,
  },
  {
    type: 'mobile_webview_or_deeplink',
    regex: /\b(?:WebView|WKWebView|InAppWebView|originWhitelist|allowFileAccess|allowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs|setWebContentsDebuggingEnabled|injectedJavaScriptObject|JavascriptInterface|addWebMessageListener|WebViewAssetLoader|onShouldStartLoadWithRequest|shouldOverrideUrlLoading|ASWebAuthenticationSession|AuthTabIntent|CustomTabsIntent|CFBundleURLTypes|intent-filter)\b/,
  },
  {
    type: 'mobile_ipc_or_biometric',
    regex: /\b(?:android:exported|BroadcastReceiver|PendingIntent|ContentProvider|FileProvider|OpenableColumns\.DISPLAY_NAME|IntentSanitizer|removeLaunchSecurityProtection|CredentialManager|AppIntent|authenticationPolicy|BiometricPrompt|LAContext|CryptoObject|FLAG_SECURE|PlayIntegrity|StandardIntegrityManager|DCAppAttestService)\b/,
  },
  {
    type: 'mobile_native_ffi',
    regex: /extern\s+"C"|\bJava_[A-Za-z0-9_]+|\b(?:JNI_OnLoad|bincode::deserialize(?:_from)?|flutter_rust_bridge|uniffi|DexClassLoader|PathClassLoader|System\.load(?:Library)?|rustls::crypto::ring)\b|\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked\b/,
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
    id: 'android_nsc_cleartext_true',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => base === 'network_security_config.xml' || RES_XML_RE.test(posixRel),
    regex: /\bcleartextTrafficPermitted\s*=\s*["']true["']/,
    message: 'Android network_security_config permits cleartext HTTP traffic (cleartextTrafficPermitted="true")',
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
    id: 'android_fileprovider_broad_path',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => base === 'file_paths.xml' || RES_XML_RE.test(posixRel),
    regex: /<(?:files|cache|external|external-files|external-cache|external-media)-path\b[^>]*\bpath\s*=\s*["'](?:\.|\/)["']/,
    message: 'FileProvider XML exposes broad "." or "/" root directory (restrict to narrow subdirectory)',
  },
  {
    id: 'android_pending_intent_mutable',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bPendingIntent\.FLAG_MUTABLE\b/,
    message: 'Android PendingIntent uses FLAG_MUTABLE (prefer FLAG_IMMUTABLE unless required with an explicit target Intent)',
  },
  {
    id: 'android_webview_ssl_proceed',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bonReceivedSslError\b/,
    nextCodeRegex: /(?:\?\.|\.)proceed\s*\(\s*\)/,
    message: 'Android WebViewClient onReceivedSslError() calls handler.proceed() (disables TLS verification)',
  },
  {
    id: 'android_webview_debug_enabled',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bsetWebContentsDebuggingEnabled\s*\(\s*true\s*\)/,
    message: 'Android WebView enables remote debugging (setWebContentsDebuggingEnabled(true); restrict to debug builds only)',
  },
  {
    id: 'android_encrypted_prefs_deprecated',
    rule: 'MOB-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bEncryptedSharedPreferences\.create\s*\(/,
    message: 'Android uses deprecated EncryptedSharedPreferences.create() (migrate to AndroidKeyStore + Jetpack DataStore/Tink)',
  },
  {
    id: 'ios_ats_arbitrary_loads',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => INFO_PLIST_RE.test(base) && !MACOS_PATH_RE.test(posixRel),
    regex: /<key>\s*NSAllowsArbitraryLoads\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist disables App Transport Security (NSAllowsArbitraryLoads = true)',
  },
  {
    id: 'ios_ats_insecure_http_loads',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => INFO_PLIST_RE.test(base) && !MACOS_PATH_RE.test(posixRel),
    regex: /<key>\s*NSExceptionAllowsInsecureHTTPLoads\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist permits insecure HTTP exception (NSExceptionAllowsInsecureHTTPLoads = true)',
  },
  {
    id: 'ios_ats_webcontent_loads',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => INFO_PLIST_RE.test(base) && !MACOS_PATH_RE.test(posixRel),
    regex: /<key>\s*NSAllowsArbitraryLoadsInWebContent\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist disables ATS in WebViews (NSAllowsArbitraryLoadsInWebContent = true)',
  },
  {
    id: 'ios_keychain_accessible_always',
    rule: 'MOB-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => (ext === '.swift' || ext === '.m' || ext === '.mm') && !MACOS_PATH_RE.test(posixRel),
    regex: /\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b/,
    message: 'iOS Keychain item uses deprecated kSecAttrAccessibleAlways* (use *AfterFirstUnlockThisDeviceOnly or *WhenUnlockedThisDeviceOnly)',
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
    regex: /originWhitelist\s*(?:=\s*\{|:)\s*\[[^\]]*['"]\*['"]/,
    message: 'React Native WebView allows wildcard originWhitelist (["*"])',
  },
  {
    id: 'rn_webview_allow_file_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\ballow(?:Universal|File)Access(?:FromFileURLs)?(?:\s*=\s*\{\s*true\s*\}|\s*:\s*true\b|(?=\s*(?:\/>|>(?:\s*$|\s*<)|[A-Za-z_][A-Za-z0-9_-]*\s*=)))/,
    message: 'React Native WebView enables local/universal file URL access',
  },
  {
    id: 'expo_public_secret_name',
    rule: 'MOB-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) =>
      JS_TS_EXTS.has(ext) ||
      base === 'app.json' ||
      base === 'eas.json' ||
      APP_CONFIG_RE.test(base) ||
      (base.startsWith('.env') && !ENV_TEMPLATE_RE.test(base)),
    regex: /\bEXPO_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|PASSWORD|DATABASE_URL|AUTH_TOKEN)[A-Z0-9_]*\b/,
    message: 'Sensitive secret name exposed under client-bundled EXPO_PUBLIC_* prefix',
  },
  {
    id: 'android_webview_universal_file_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /(?:setAllow(?:Universal|File)Access(?:FromFileURLs)?\s*\(\s*true\s*\)|\ballow(?:Universal|File)Access(?:FromFileURLs)?\s*=\s*true\b)/,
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
    regex: /\bbincode::deserialize(?:_from)?\s*(?:::<[^(\n]+>)?\s*\(/,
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
    regex: /\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked\s*(?:::<[^(\n]+>)?\s*\(/,
    message: 'Unchecked rkyv deserialization on mobile FFI boundary (use checked rkyv::access / from_bytes with bytecheck)',
  },
];

function stripInlineComment(lineText, ext, base = '') {
  if (base.startsWith('.env') || base === 'pubspec.yaml' || base === 'CMakeLists.txt') {
    let quote = null;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (quote) {
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        continue;
      }
      if (ch === '#') return lineText.slice(0, i);
    }
    return lineText;
  }

  if (ext === '.xml' || ext === '.plist') {
    let stripped = lineText.replace(/<!--[\s\S]*?-->/g, ' ');
    const unclosed = stripped.indexOf('<!--');
    if (unclosed >= 0) stripped = stripped.slice(0, unclosed);
    return stripped;
  }

  if (!C_STYLE_COMMENT_EXTS.has(ext)) return lineText;

  const out = [];
  let quote = null;
  let escaped = false;
  for (let i = 0; i < lineText.length; i++) {
    const ch = lineText[i];
    if (quote) {
      out.push(ch);
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === '`') {
      quote = ch;
      out.push(ch);
      continue;
    }
    if (ch === "'") {
      // In Rust, skip lifetime ticks like 'a / 'static so trailing // comments still strip cleanly.
      const isRustLifetime = ext === '.rs' && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
      if (!isRustLifetime) quote = ch;
      out.push(ch);
      continue;
    }
    if (ch === '/' && lineText[i + 1] === '/') break;
    if (ch === '/' && lineText[i + 1] === '*') {
      const end = lineText.indexOf('*/', i + 2);
      if (end < 0) break;
      out.push(' ');
      i = end + 1;
      continue;
    }
    out.push(ch);
  }
  return out.join('');
}

function maskMultilineBlockComments(lines, ext) {
  let inBlock = false;
  return lines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (inBlock && lineText.indexOf('*/') >= 0) inBlock = false;
      return lineText;
    }
    if (!inBlock && !lineText.includes('/*')) return lineText;
    const out = [];
    let quote = null;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (inBlock) {
        if (ch === '*' && lineText[i + 1] === '/') {
          inBlock = false;
          out.push(' ');
          i++;
        }
        continue;
      }
      if (quote) {
        out.push(ch);
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === '`') {
        quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === "'") {
        const isRustLifetime = ext === '.rs' && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
        if (!isRustLifetime) quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === '/' && lineText[i + 1] === '/') {
        out.push(lineText.slice(i));
        break;
      }
      if (ch === '/' && lineText[i + 1] === '*') {
        inBlock = true;
        out.push(' ');
        i++;
        continue;
      }
      out.push(ch);
    }
    return out.join('');
  });
}

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (base.startsWith('.env') || base === 'pubspec.yaml' || base === 'CMakeLists.txt') {
    return trimmed.startsWith('#');
  }
  if (ext === '.xml' || ext === '.plist') {
    return trimmed.startsWith('<!--') && !stripInlineComment(trimmed, ext, base).trim();
  }
  if (trimmed.startsWith('//') || /^\*(?:\s|$)/.test(trimmed)) return true;
  if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
  return false;
}

function matchesNextLine(lines, idx, keyMatch, nextLineRegex, ext, base) {
  const cleanCurrent = stripInlineComment(lines[idx], ext, base);
  const afterKey = cleanCurrent.slice(keyMatch.index + keyMatch[0].length);
  const hasFollowingKey = /<key\b/i.test(afterKey);
  const sameLineTail = afterKey.split(/<key\b/i)[0];
  if (/<false\s*\/>/i.test(sameLineTail)) return false;
  if (nextLineRegex.test(sameLineTail)) return true;
  if (hasFollowingKey || /<(?:string|integer|real|data|date|dict|array)\b/i.test(sameLineTail)) return false;

  for (let look = idx + 1; look < Math.min(lines.length, idx + 4); look++) {
    const candidate = stripInlineComment(lines[look], ext, base).trim();
    if (!candidate || isCommentLine(lines[look], ext, base)) continue;
    if (/<key\b/i.test(candidate) || /<false\s*\/>/i.test(candidate)) return false;
    return nextLineRegex.test(candidate);
  }
  return false;
}

function matchesCodeLookahead(lines, idx, triggerMatch, nextCodeRegex, ext, base, maxLook = 10) {
  const cleanCurrent = stripInlineComment(lines[idx], ext, base);
  const sameLineTail = cleanCurrent.slice(triggerMatch.index + triggerMatch[0].length);
  if (nextCodeRegex.test(sameLineTail)) return true;

  for (let look = idx + 1; look < Math.min(lines.length, idx + maxLook + 1); look++) {
    if (isCommentLine(lines[look], ext, base)) continue;
    const candidate = stripInlineComment(lines[look], ext, base).trim();
    if (!candidate) continue;
    if (nextCodeRegex.test(candidate)) return true;
    if (/^\}/.test(candidate)) return false;
  }
  return false;
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || XCODE_TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isRedFlagCandidateFile(ext, base, posixRel) {
  return (
    CODE_EXTS.has(ext) ||
    base === 'app.json' ||
    base === 'eas.json' ||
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
  '.js': 'JavaScript',
  '.c': 'C',
  '.cpp': 'C++',
};

function createCoverageTracker() {
  return { skippedDirs: [], skippedDirsTotal: 0, skippedFiles: [], skippedFilesTotal: 0, scannedFiles: 0 };
}

function recordSkippedDir(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedDirsTotal++;
  if (tracker.skippedDirs.length < MAX_COVERAGE_LIST) tracker.skippedDirs.push({ path: relPath, reason });
}

function recordSkippedFile(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedFilesTotal++;
  if (tracker.skippedFiles.length < MAX_COVERAGE_LIST) tracker.skippedFiles.push({ file: relPath, reason });
}

function classifyUnreadable(filePath) {
  try {
    return fs.statSync(filePath).size > MAX_FILE_BYTES ? 'oversize' : 'unreadable';
  } catch {
    return 'unreadable';
  }
}

function buildCoverageReport(tracker, allFiles, { filesTruncated = false, skippedOverlongLines = 0 } = {}) {
  const languages = new Map();
  for (const file of allFiles) {
    const ext = path.extname(file).toLowerCase();
    const language = UNSCANNED_LANGUAGE_EXTS[ext];
    if (!language || CODE_EXTS.has(ext)) continue;
    const entry = languages.get(language) || { language, extensions: new Set(), files: 0 };
    entry.extensions.add(ext);
    entry.files++;
    languages.set(language, entry);
  }
  const unscannedLanguages = [...languages.values()]
    .map((e) => ({ language: e.language, extensions: [...e.extensions].sort(), files: e.files }))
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
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function isMobileAppJsonFile(filePath, fileCache) {
  const raw = fileCache.get(filePath) ?? safeReadText(filePath);
  if (raw !== null) fileCache.set(filePath, raw);
  if (!raw) return false;
  try {
    const parsed = JSON.parse(raw);
    return Boolean(parsed && (parsed.expo || parsed.displayName));
  } catch {
    return false;
  }
}

function isExpoAppConfigFile(filePath, fileCache) {
  const raw = fileCache.get(filePath) ?? safeReadText(filePath);
  if (raw !== null) fileCache.set(filePath, raw);
  if (!raw) return false;
  return /\b(?:expo|ExpoConfig|ConfigContext|react-native|eas)\b/i.test(raw);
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
        INFO_PLIST_RE.test(e.base) ||
        e.base === 'PrivacyInfo.xcprivacy' ||
        e.base === 'Podfile' ||
        e.base === 'Package.swift' ||
        e.base.endsWith('.swift') ||
        e.base.endsWith('.m') ||
        e.base.endsWith('.mm') ||
        /(?:^|\/)ios\//i.test(e.rel) ||
        /\.xcodeproj\//i.test(e.rel)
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
    .some((appPath) => isMobileAppJsonFile(appPath, fileCache));

  const hasExpoAppConfig = files
    .filter((f) => APP_CONFIG_RE.test(path.basename(f)))
    .some((cfgPath) => isExpoAppConfigFile(cfgPath, fileCache));

  if (hasMobileAppJson || hasExpoAppConfig || baseNames.has('eas.json')) {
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

function isMobileManifest(base, posixRel, filePath, fileCache) {
  if (
    base === 'AndroidManifest.xml' ||
    base === 'network_security_config.xml' ||
    base === 'file_paths.xml' ||
    ((INFO_PLIST_RE.test(base) || base === 'PrivacyInfo.xcprivacy') && !MACOS_PATH_RE.test(posixRel)) ||
    base === 'eas.json' ||
    base === 'pubspec.yaml' ||
    base === 'CMakeLists.txt' ||
    RES_XML_RE.test(posixRel)
  ) {
    return true;
  }
  if (base === 'app.json') {
    return filePath ? isMobileAppJsonFile(filePath, fileCache) : true;
  }
  if (APP_CONFIG_RE.test(base)) {
    return filePath ? isExpoAppConfigFile(filePath, fileCache) : true;
  }
  return false;
}

const HIGH_PRIORITY_ENTRY_CATEGORIES = new Set([
  'mobile_manifest_or_config',
  'mobile_network_or_tls',
  'mobile_webview_or_deeplink',
  'mobile_native_ffi',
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

function buildInventory(targetDir = '.', options = {}) {
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries >= 0 ? options.maxEntries : 200;
  const maxRedFlags = Number.isInteger(options.maxRedFlags) && options.maxRedFlags >= 0 ? options.maxRedFlags : 100;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles >= 0 ? options.maxFiles : DEFAULT_MAX_FILES;
  const includeTests = Boolean(options.includeTests);
  const resolvedRoot = path.resolve(targetDir || '.');
  const coverageTracker = createCoverageTracker();
  const { files: allFiles, truncated: filesTruncated } = walkFiles(resolvedRoot, maxFiles, coverageTracker);
  const fileCache = new Map();
  const stacks = detectStacks(allFiles, fileCache, resolvedRoot);
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;
  let skippedOverlongLines = 0;

  for (const filePath of allFiles) {
    const ext = path.extname(filePath);
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));
    const isTestFile = !includeTests && isTestOrFixturePath(posixRel, base);

    if (!isTestFile && isMobileManifest(base, posixRel, filePath, fileCache)) {
      entryPoints.push({ file: posixRel, line: 1, categories: ['mobile_manifest_or_config'] });
    }

    const isCrossOsMacApple = MACOS_PATH_RE.test(posixRel) && APPLE_MOBILE_EXTS.has(ext);
    const isCandidate = !isCrossOsMacApple && (CODE_EXTS.has(ext) || isRedFlagCandidateFile(ext, base, posixRel));
    const scanCode = !isCrossOsMacApple && !isTestFile && CODE_EXTS.has(ext);
    let applicableRedFlags = [];
    if (isRedFlagCandidateFile(ext, base, posixRel)) {
      if (isTestFile) {
        skippedTestFiles++;
      } else {
        applicableRedFlags = RED_FLAG_RULES.filter((r) => r.matchFile(ext, base, posixRel));
      }
    }
    if (isTestFile && isCandidate) {
      recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
    }

    if (!scanCode && applicableRedFlags.length === 0) continue;

    const content = fileCache.get(filePath) ?? safeReadText(filePath);
    if (content === null) {
      recordSkippedFile(coverageTracker, posixRel, classifyUnreadable(filePath));
      continue;
    }
    if (!content) continue;
    coverageTracker.scannedFiles++;

    const rawLines = content.split(/\r?\n/);
    const lines = C_STYLE_COMMENT_EXTS.has(ext) ? maskMultilineBlockComments(rawLines, ext) : rawLines;
    lines.forEach((lineText, idx) => {
      if (lineText.length > MAX_LINE_LENGTH) {
        skippedOverlongLines++;
        return;
      }
      if (isCommentLine(lineText, ext, base)) return;
      const cleanLine = stripInlineComment(lineText, ext, base);
      if (!cleanLine.trim()) return;

      if (scanCode) {
        const matched = [];
        for (const pat of ENTRY_POINT_PATTERNS) {
          if (pat.regex.test(cleanLine)) matched.push(pat.type);
        }
        if (matched.length > 0) {
          entryPoints.push({ file: posixRel, line: idx + 1, categories: matched });
        }
      }

      if (applicableRedFlags.length > 0) {
        for (const rf of applicableRedFlags) {
          const match = rf.regex.exec(cleanLine);
          if (!match) continue;
          if (rf.nextLineRegex && !matchesNextLine(lines, idx, match, rf.nextLineRegex, ext, base)) continue;
          if (rf.nextCodeRegex && !matchesCodeLookahead(lines, idx, match, rf.nextCodeRegex, ext, base)) continue;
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
  const returned = truncated ? selectPrioritizedEntries(entryPoints, maxEntries) : entryPoints;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? redFlags.slice(0, maxRedFlags) : redFlags;

  return {
    platform: 'mobile',
    target: resolvedRoot,
    detected_stacks: stacks,
    total_files_scanned: allFiles.length,
    coverage: buildCoverageReport(coverageTracker, allFiles, { filesTruncated, skippedOverlongLines }),
    files_truncated: filesTruncated,
    max_files_limit: maxFiles,
    skipped_overlong_lines: skippedOverlongLines,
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
    maxFiles: options.maxFiles,
    includeTests: Boolean(options.includeTests),
  });
  return {
    platform: 'mobile',
    target: inv.target,
    detected_stacks: inv.detected_stacks,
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

function isValidMobileRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^MOB-(\d{2})$/.exec(rule);
  if (!match) return false;
  const num = Number(match[1]);
  return num >= 1 && num <= 16;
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
  const ext = path.extname(realTarget);
  const base = path.basename(realTarget);
  let cached = fileLinesCache.get(realTarget);
  if (cached === undefined) {
    const content = safeReadText(realTarget);
    if (content === null) return `location "${location}" could not be read under --root.`;
    const rawLines = content.split(/\r?\n/);
    const maskedLines = C_STYLE_COMMENT_EXTS.has(ext) ? maskMultilineBlockComments(rawLines, ext) : null;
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
  return null;
}

const TRACE_LINKS = ['entry_point', 'data_flow', 'failed_control', 'impact'];
const MIN_TRACE_LINK_CHARS = 8;

function checkTraceQuality(trace) {
  if (!TRACE_LINKS.every((key) => isNonEmptyString(trace[key]))) return [];
  const problems = [];
  const tooShort = TRACE_LINKS.filter((key) => trace[key].trim().length < MIN_TRACE_LINK_CHARS);
  if (tooShort.length > 0) {
    problems.push(
      `exploit_trace links too short (< ${MIN_TRACE_LINK_CHARS} chars): ${tooShort.join(', ')}. Describe the concrete route, sink, missing control, and impact.`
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
    errors.push('--require-root: pass --root <dir> so file:line locations are verified on disk.');
  }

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
      const locErr = verifyLocationOnDisk(rootDir, item.location, fileLinesCache, {
        rejectCommentLine: item.status === 'EXPLOITABLE',
      });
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
      if (trace && typeof trace === 'object') {
        for (const problem of checkTraceQuality(trace)) errors.push(`${prefix}: ${problem}`);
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

  const result = {
    valid: errors.length === 0,
    total_findings: payload.findings.length,
    errors,
    locations_verified: Boolean(rootDir),
  };
  if (!rootDir && payload.findings.length > 0) {
    result.warnings = ['Locations were NOT verified on disk. Re-run with --root <dir> so file:line evidence is checked.'];
  }
  return result;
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
  const webOnlyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mobile-guard-web-'));
  try {
    const fixtures = {
      'android/app/src/main/AndroidManifest.xml':
        '<!-- leading comment --> <application android:usesCleartextTraffic="true" android:debuggable="true"></application>\n',
      'android/app/src/main/res/xml/network_security_config.xml':
        '<network-security-config><base-config cleartextTrafficPermitted="true" /></network-security-config>\n',
      'android/app/src/main/res/xml/file_paths.xml':
        '<paths><root-path name="all" path="." /><files-path name="broad" path="." /></paths>\n',
      'ios/Runner/MyApp-Info.plist': [
        '<dict>',
        '  <key>NSAllowsArbitraryLoads</key>',
        '  <true/>',
        '  <key>NSExceptionAllowsInsecureHTTPLoads</key>',
        '  <true/>',
        '  <key>NSAllowsArbitraryLoadsInWebContent</key>',
        '  <true/>',
        '</dict>',
      ].join('\n') + '\n',
      'ios/Runner/Keychain.swift': [
        'let attr = kSecAttrAccessibleAlwaysThisDeviceOnly',
        'struct PayIntent: AppIntent { static var authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication }',
        'UIPasteboard.general.string = recoveryCode',
      ].join('\n') + '\n',
      'macos/Runner/Info.plist':
        '<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true/>\n</dict>\n',
      'lib/net.dart': [
        'client.badCertificateCallback = (cert, host, port) => true;',
        'final s = AndroidOptions(encryptedSharedPreferences: true);',
        'return ServerTrustAuthResponseAction.PROCEED;',
      ].join('\n') + '\n',
      'src/Browser.tsx': [
        '<WebView originWhitelist={["https://app.example.com", "*"]} allowFileAccess injectedJavaScriptObject={{ a: 1 }} />',
        '<WebView allowFileAccess={false} originWhitelist={["https://app.example.com"]} />',
        'const k1 = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;',
        'const pub = process.env.EXPO_PUBLIC_FIREBASE_API_KEY;',
        'const nav = { onShouldStartLoadWithRequest: (req) => req.url.startsWith("https://app.example.com") };',
      ].join('\n') + '\n',
      'eas.json': '{"build":{"production":{"env":{"EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY":"srv"}}}}\n',
      'android/WebView.kt': [
        'webView.settings.allowUniversalAccessFromFileURLs = true',
        'WebView.setWebContentsDebuggingEnabled(true)',
        'val pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE)',
        'val prefs = EncryptedSharedPreferences.create(ctx, "sec", mk, kScheme, vScheme)',
        'val authTab = AuthTabIntent.Builder().build()',
        'System.load("/data/local/tmp/libmod.so")',
        'override fun onReceivedSslError(',
        '  v: WebView?,',
        '  handler: SslErrorHandler?,',
        '  e: SslError?',
        ') {',
        '  // log tls error',
        '  handler?.proceed()',
        '}',
        'override fun intercept(chain: Interceptor.Chain): Response {',
        '  return chain.proceed(chain.request())',
        '}',
        'val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)',
        'override fun shouldOverrideUrlLoading(v: WebView?, req: WebResourceRequest?): Boolean = false',
      ].join('\n') + '\n',
      'rust/src/lib.rs': [
        'pub extern "C" fn Java_com_example_app_NativeLib_initTls() {}',
        'let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);',
        '/* inline note */ let _: Msg = bincode::deserialize::<Msg>(&buf)?;',
        'let _ = rustls::crypto::ring::default_provider().install_default();',
        'let _ = unsafe { rkyv::api::high::from_bytes_unchecked::<Msg>(&buf) };',
        "fn safe_lifetime<'a>(_b: &'a [u8]) { /* safe */ } // bincode::deserialize(&buf)",
      ].join('\n') + '\n',
      'src-tauri/tauri.conf.json': '{"identifier":"com.example.app"}\n',
      'src-tauri/gen/apple/Info.plist': '<dict><key>NSAllowsArbitraryLoads</key><false/></dict>\n',
      'test/net_test.dart': 'client.badCertificateCallback = (cert, host, port) => true;\n',
      'integration_test/app_test.dart': 'client.badCertificateCallback = (cert, host, port) => true;\n',
      'MyAppTests/KeychainTests.swift': 'let attr = kSecAttrAccessibleAlways\n',
      'rust/src/parser_test.rs': 'let _: Msg = bincode::deserialize(&buf)?;\n',
    };
    for (const [rel, content] of Object.entries(fixtures)) {
      const full = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }

    fs.writeFileSync(path.join(webOnlyDir, 'app.config.ts'), 'export default defineAppConfig({ theme: "dark" });\n');
    fs.writeFileSync(path.join(webOnlyDir, 'app.json'), '{"name":"heroku-web","addons":["heroku-postgresql"]}\n');

    const inv = buildInventory(tmpDir);
    const invWithTests = buildInventory(tmpDir, { includeTests: true });
    const invTrunc = buildInventory(tmpDir, { maxEntries: 5 });
    const webInv = buildInventory(webOnlyDir);

    assert(inv.detected_stacks.includes('android'), 'detects android stack');
    assert(inv.detected_stacks.includes('ios'), 'detects ios stack');
    assert(inv.detected_stacks.includes('flutter'), 'detects flutter stack');
    assert(inv.detected_stacks.includes('native_ffi'), 'detects native_ffi stack');
    assert(inv.detected_stacks.includes('react_native_expo'), 'detects react_native_expo stack via eas.json');
    assert(inv.detected_stacks.includes('tauri_mobile'), 'detects tauri_mobile stack via gen/apple');
    assert(!webInv.detected_stacks.includes('react_native_expo'), 'does not misclassify Nuxt/Heroku app.config.ts/app.json as react_native_expo');
    assert(webInv.total_entry_points === 0, 'excludes non-mobile app.config.ts and Heroku app.json from mobile_manifest_or_config');

    const foundIds = new Set(inv.red_flags.map((rf) => rf.id));
    for (const rule of RED_FLAG_RULES) {
      assert(foundIds.has(rule.id), `triggers red_flag rule ${rule.id}`);
    }
    assert(
      inv.red_flags.filter((rf) => rf.id === 'expo_public_secret_name').length === 2,
      'detects EXPO_PUBLIC_STRIPE_SECRET_KEY and eas.json EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY without FP on FIREBASE_API_KEY'
    );
    assert(
      inv.red_flags.filter((rf) => rf.id === 'rn_webview_allow_file_access').length === 1,
      'detects JSX boolean shorthand allowFileAccess without FP on allowFileAccess={false}'
    );
    assert(
      inv.red_flags.filter((rf) => rf.id === 'android_webview_ssl_proceed').length === 1,
      'detects onReceivedSslError handler?.proceed() without FP on OkHttp chain.proceed()'
    );
    assert(
      inv.red_flags.filter((rf) => rf.id === 'rust_ffi_unbounded_bincode').length === 1,
      'detects /* note */ bincode::deserialize::<Msg>() and ignores Rust lifetime trailing // comment'
    );
    assert(
      !inv.red_flags.some((rf) => rf.file.startsWith('macos/')),
      'excludes macos/Runner/Info.plist from iOS ATS red flags'
    );
    assert(inv.total_red_flags === 25, `expected exact 25 red_flags (got ${inv.total_red_flags})`);
    assert(inv.red_flags_skipped_test_files === 4, `skips all 4 mobile test files by default (got ${inv.red_flags_skipped_test_files})`);
    assert(invWithTests.total_red_flags === 29, `scans all 4 test files when includeTests=true (got ${invWithTests.total_red_flags})`);

    const ffiEntries = inv.entry_points.filter((ep) => ep.categories.includes('mobile_native_ffi'));
    assert(
      ffiEntries.some((ep) => ep.file === 'rust/src/lib.rs' && ep.line === 1),
      'detects extern "C" and Java_* entry point on line 1 of rust/src/lib.rs'
    );
    assert(
      ffiEntries.some((ep) => ep.file === 'android/WebView.kt' && ep.line === 6),
      'detects Android 17 native DCL System.load() entry point'
    );
    assert(
      inv.entry_points.some(
        (ep) => ep.file === 'ios/Runner/Keychain.swift' && ep.line === 2 && ep.categories.includes('mobile_ipc_or_biometric')
      ),
      'detects iOS AppIntent / authenticationPolicy entry point'
    );
    assert(
      inv.entry_points.some(
        (ep) => ep.file === 'android/WebView.kt' && ep.line === 5 && ep.categories.includes('mobile_webview_or_deeplink')
      ),
      'detects Android AuthTabIntent entry point'
    );
    assert(
      inv.entry_points.some(
        (ep) => ep.file === 'ios/Runner/Keychain.swift' && ep.line === 3 && ep.categories.includes('mobile_storage_or_crypto')
      ),
      'surfaces UIPasteboard clipboard write in mobile_storage_or_crypto without red_flag FP'
    );
    assert(
      inv.entry_points.some(
        (ep) => ep.file === 'src/Browser.tsx' && ep.line === 5 && ep.categories.includes('mobile_webview_or_deeplink')
      ),
      'surfaces onShouldStartLoadWithRequest WebView navigation guard in mobile_webview_or_deeplink'
    );
    assert(
      inv.entry_points.some(
        (ep) => ep.file === 'android/WebView.kt' && ep.line === 18 && ep.categories.includes('mobile_ipc_or_biometric')
      ) &&
        inv.entry_points.some(
          (ep) => ep.file === 'android/WebView.kt' && ep.line === 19 && ep.categories.includes('mobile_webview_or_deeplink')
        ),
      'surfaces OpenableColumns.DISPLAY_NAME and shouldOverrideUrlLoading in entry_points'
    );
    assert(
      !inv.entry_points.some((ep) => ep.file === 'rust/src/lib.rs' && ep.line === 6),
      'does not record commented-out bincode inside trailing // comment as entry point'
    );
    assert(
      !inv.entry_points.some((ep) => ep.file.startsWith('MyAppTests/') || ep.file.startsWith('integration_test/')),
      'skips test files from entry_points by default'
    );
    assert(
      invTrunc.truncated && invTrunc.returned_entry_points === 5,
      'applies priority-stratified truncation for --max-entries'
    );

    const limitDir = path.join(webOnlyDir, 'limits');
    fs.mkdirSync(limitDir, { recursive: true });
    fs.writeFileSync(
      path.join(limitDir, 'minified.ts'),
      `const big = "${'x'.repeat(MAX_LINE_LENGTH + 64)}"; process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;\n`
    );
    fs.writeFileSync(path.join(limitDir, 'a.ts'), 'export const a = 1;\n');
    fs.writeFileSync(path.join(limitDir, 'b.ts'), 'export const b = 2;\n');
    const limitInv = buildInventory(limitDir);
    assert(
      limitInv.skipped_overlong_lines === 1 && limitInv.total_red_flags === 0,
      'skips overlong >MAX_LINE_LENGTH lines safely in mobile-guard'
    );
    const cappedMobile = buildInventory(limitDir, { maxFiles: 2 });
    assert(
      cappedMobile.total_files_scanned === 2 && cappedMobile.files_truncated === true,
      'enforces maxFiles ceiling and sets files_truncated=true in mobile-guard'
    );

    const testDirCheck = path.join(webOnlyDir, 'test-dir-parity');
    fs.mkdirSync(path.join(testDirCheck, 'tests_e2e'), { recursive: true });
    fs.mkdirSync(path.join(testDirCheck, 'contests'), { recursive: true });
    fs.writeFileSync(path.join(testDirCheck, 'tests_e2e', 'net.dart'), 'client.badCertificateCallback = (c, h, p) => true;\n');
    fs.writeFileSync(path.join(testDirCheck, 'contests', 'net.dart'), 'client.badCertificateCallback = (c, h, p) => true;\n');
    fs.writeFileSync(
      path.join(testDirCheck, 'block_comment.dart'),
      '/*\nclient.badCertificateCallback = (c, h, p) => true;\n*/\nfinal ok = true;\n'
    );
    const testDirInv = buildInventory(testDirCheck);
    assert(
      !testDirInv.red_flags.some((rf) => rf.file.startsWith('tests_e2e/')) &&
        testDirInv.red_flags.some((rf) => rf.file === 'contests/net.dart'),
      'skips tests_* directories without skipping non-test directories like contests/ in mobile-guard'
    );
    assert(
      !testDirInv.red_flags.some((rf) => rf.file === 'block_comment.dart'),
      'ignores code inside multi-line /* ... */ block comments without leading asterisks in mobile-guard'
    );

    const valid = validateFindings(
      {
        findings: [
          {
            id: 'M-01',
            rule: 'MOB-03',
            status: 'EXPLOITABLE',
            severity: 'HIGH',
            location: 'ios/Runner/MyApp-Info.plist:2',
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
    assert(
      !validateFindings(
        { findings: [{ id: 'M-ESC', rule: 'MOB-03', status: 'HARDENING', severity: 'LOW', location: '../outside.txt:1' }] },
        { rootDir: tmpDir }
      ).valid,
      'rejects path traversal location escaping --root'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(webOnlyDir, { recursive: true, force: true });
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
      entry_point: 'Deep link myapp://open handler',
      data_flow: 'unvalidated URI flows into WebView loadUrl',
      failed_control: 'no scheme/host allowlist in navigation delegate',
      impact: 'arbitrary origin executes native JS bridge',
    };
    const mkFinding = (over) => ({
      findings: [
        Object.assign(
          { id: 'C-01', rule: 'MOB-05', status: 'EXPLOITABLE', severity: 'HIGH', location: 'a.js:1', falsification_checked: true, exploit_trace: goodTrace },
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

    // Regression (v1.4.2): nested source paths spec/, mocks/, build/, target/ are scanned; skipped test files appear in coverage
    const prodPathsDir = path.join(tmpCov, 'prod-paths');
    const prodFiles = [
      'src/spec/client.ts',
      'src/mocks/client.ts',
      'src/build/client.ts',
      'src/target/client.ts',
    ];
    for (const rel of prodFiles) {
      const full = path.join(prodPathsDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, 'const k = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;\n');
    }
    const prodInv = buildInventory(prodPathsDir);
    for (const rel of prodFiles) {
      assert(prodInv.red_flags.some((rf) => rf.file === rel), `scans mobile source under ${rel}`);
    }
    assert(prodInv.coverage.complete === true, 'mobile coverage.complete is true when nested source paths are scanned');
    fs.mkdirSync(path.join(prodPathsDir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(prodPathsDir, 'tests', 'app.test.ts'), 'const k = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;\n');
    const skipInv = buildInventory(prodPathsDir);
    assert(
      skipInv.coverage.complete === false &&
        skipInv.coverage.skipped_files.some((f) => f.file === 'tests/app.test.ts' && f.reason === 'test_or_fixture'),
      'mobile coverage reports skipped test files with complete: false'
    );
  } finally {
    fs.rmSync(tmpCov, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ platform: 'mobile', status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node mobile-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--include-tests] [--fail-on-red-flags]\n  node mobile-guard.cjs validate <findings.json> [--root <dir>] [--require-root]\n  node mobile-guard.cjs self-test'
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
    let maxFiles = DEFAULT_MAX_FILES;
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
      } else if (arg === '--max-files') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-files.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-files value (expected non-negative integer).');
          process.exit(1);
        }
        maxFiles = parsed;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for inventory: ${arg}`);
        printUsage();
        process.exit(1);
      } else {
        targetDir = arg;
      }
    }
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, maxFiles, includeTests });
    console.log(JSON.stringify(result, null, 2));
    if (failOnRedFlags && result.total_red_flags > 0) process.exit(2);
  } else if (command === 'validate') {
    let findingsPath = null;
    let rootDir = null;
    let requireRoot = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--require-root') {
        requireRoot = true;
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
    const result = validateFindings(raw, { rootDir, requireRoot });
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exit(1);
  } else if (command === 'self-test') {
    runSelfTest();
  } else {
    printUsage();
    process.exit(1);
  }
}

module.exports = {
  buildInventory,
  scanRedFlags,
  validateFindings,
  isValidMobileRule,
  isTestOrFixturePath,
  stripInlineComment,
  ENTRY_POINT_PATTERNS,
  RED_FLAG_RULES,
};
