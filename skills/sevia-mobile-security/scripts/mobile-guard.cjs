/**
 * mobile-guard.cjs (sevia v2.3.0)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency mobile attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node mobile-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--compact] [--include-tests] [--fail-on-red-flags]
 *   node mobile-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]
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
  '.kts',
  '.gradle',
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
  '.mts',
  '.cts',
  '.rs',
  '.c',
  '.cpp',
  '.h',
  '.hpp',
  '.xml',
  '.plist',
  '.entitlements',
]);

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);
const APPLE_MOBILE_EXTS = new Set(['.plist', '.entitlements', '.swift', '.m', '.mm']);
const XML_COMMENT_EXTS = new Set(['.xml', '.plist', '.entitlements']);
const BACKTICK_MULTILINE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);
const C_STYLE_COMMENT_EXTS = new Set([
  '.kt',
  '.kts',
  '.gradle',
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
  '.mts',
  '.cts',
  '.rs',
  '.c',
  '.cpp',
  '.h',
  '.hpp',
]);
const ENV_TEMPLATE_RE = /\.(?:example|sample|template|dist)$/i;
const APP_CONFIG_RE = /^app\.config\.(?:js|ts|mjs|cjs|mts|cts)$/i;
const CAPACITOR_CONFIG_RE = /^capacitor\.config\.(?:ts|js|mjs|cjs|mts|cts|json)$/i;
const GRADLE_FILE_RE = /^build\.gradle(?:\.kts)?$/i;
const KMP_GRADLE_RE =
  /\bkotlin\s*\(\s*["']multiplatform["']\s*\)|org\.jetbrains\.kotlin\.multiplatform|kotlin\.multiplatform|com\.android\.kotlin\.multiplatform\.library|\balias\s*\(\s*libs\.plugins\.[A-Za-z0-9_.]*kotlinMultiplatform\b/i;
const ANDROID_GRADLE_RE =
  /\bcom\.android\.(?:application|library|dynamic-feature|test)\b|\balias\s*\(\s*libs\.plugins\.[A-Za-z0-9_.]*android(?:Application|Library)\b/i;
const INFO_PLIST_RE = /(?:^|[-_A-Za-z0-9])Info(?:-[A-Za-z0-9_.]+)?\.plist$/i;
const IOS_PLIST_CONTENT_RE = /<key>\s*(?:LSRequiresIPhoneOS|UIRequiredDeviceCapabilities|UILaunchStoryboardName)\s*<\/key>/i;
const MACOS_PLIST_CONTENT_RE =
  /<key>\s*(?:LSMinimumSystemVersion|NSMainNibFile|NSPrincipalClass|SUFeedURL|SUPublicEDKey|LSUIElement|LSApplicationCategoryType|NSAppleScriptEnabled)\s*<\/key>/i;
const RES_XML_RE = /(?:^|\/)res\/xml(?:-[a-z0-9-]+)?\/[^/]+\.xml$/i;
const MACOS_PATH_RE = /(?:^|\/)macos\//i;
const FLUTTER_DESKTOP_RUNNER_RE = /(?:^|\/)(?:windows|linux)\//i;
const TAURI_NON_APPLE_RE = /(?:^|\/)src-tauri\//i;
const TAURI_APPLE_GEN_RE = /(?:^|\/)src-tauri\/gen\/apple\//i;
const ANDROID_DEBUG_VARIANT_RE = /(?:^|\/)src\/debug\//i;
const NESTED_BLOCK_COMMENT_EXTS = new Set(['.swift', '.kt', '.kts', '.rs']);
const HASH_COMMENT_EXTS = new Set(['.sh', '.bash', '.ps1', '.yml', '.yaml', '.properties', '.toml']);
const TRIPLE_QUOTE_EXTS = new Set(['.kt', '.kts', '.swift', '.java', '.dart']);
const RUST_MOBILE_FFI_CRATES_RE =
  /(?:^|\n)\s*(?:flutter_rust_bridge|uniffi|jni|android-activity|ndk|swift-bridge)\s*=/;
const TEST_DIR_RE =
  /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|androidTest|androidTestDebug|testFixtures|integration_test|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const EXAMPLE_DIR_RE = /(?:^|\/)examples?(?:\/|$)/i;
const XCODE_TEST_DIR_RE = /(?:^|\/)[A-Za-z0-9_-]+(?:UI)?Tests(?:\/|$)/;
const TEST_FILE_RE =
  /(?:\.(?:test|spec|e2e)\.[^.]+$|_test(?:\.mocks)?\.dart$|_test\.rs$|(?:Test|Tests|IT)\.(?:kt|java|swift|m|mm)$)/;
const BINARY_CREDENTIAL_EXTS = new Set(['.p12', '.pfx', '.jks', '.keystore', '.kdbx']);
const SENSITIVE_CREDENTIAL_EXTS = new Set(['.pem', '.key']);
const SENSITIVE_CREDENTIAL_BASENAME_RE =
  /^(?:credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials|service[-_]?account(?:[._-][a-z0-9_-]+)?\.json|gcp[-_]?credentials(?:[._-][a-z0-9_-]+)?\.json|firebase[-_]?adminsdk(?:[._-][a-z0-9_-]+)?\.json)$/i;

function isBinaryCredentialFile(ext) {
  return BINARY_CREDENTIAL_EXTS.has(ext);
}

function isSensitiveCredentialFile(ext, base) {
  if (SENSITIVE_CREDENTIAL_EXTS.has(ext)) return true;
  if (SENSITIVE_CREDENTIAL_BASENAME_RE.test(base)) return true;
  if (base.startsWith('.env') && !ENV_TEMPLATE_RE.test(base)) return true;
  return false;
}

const RED_FLAGS_NOTE =
  'Heuristic single-line/plist-key pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for AST/taint SAST or mobile binary analysis.';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'mobile_storage_or_crypto',
    regex: /\b(?:AsyncStorage|SharedPreferences|EncryptedSharedPreferences|UserDefaults|FlutterSecureStorage|SecureStore|MMKV|Hive|GetStorage|HydratedBloc|AndroidKeyStore|SecItemAdd|kSecAttrAccessible|SecAccessControlCreateWithFlags|biometryCurrentSet|FileProtectionType|UIPasteboard|SQLCipher|KeychainSettings|RestrictionsManager|Cipher\.getInstance|keychain-access-groups)\b|\bPRAGMA\s+key\b/i,
  },
  {
    type: 'mobile_network_or_tls',
    regex: /\b(?:usesCleartextTraffic|networkSecurityConfig|certificateTransparency|NSAppTransportSecurity|NSAllowsArbitraryLoads|NSAllowsArbitraryLoadsInWebContent|NSExceptionAllowsInsecureHTTPLoads|NSThirdPartyExceptionAllowsInsecureHTTPLoads|NSPinnedDomains|badCertificateCallback|ServerTrustAuthResponseAction|X509TrustManager|HostnameVerifier|hostnameVerifier|URLCredential|SecTrustEvaluate|onReceivedSslError|danger_accept_invalid_certs|danger_accept_invalid_hostnames|CertificatePinner|CapacitorHttp|allowNavigation|allowMixedContent)\b|ktor\.client\.engine\.cio/,
  },
  {
    type: 'mobile_webview_or_deeplink',
    regex: /\b(?:WebView|WKWebView|InAppWebView|WKUserContentController|addScriptMessageHandler|decidePolicyFor|onOpenURL|continueUserActivity|originWhitelist|allowFileAccess|allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs|allowContentAccess|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs|setWebContentsDebuggingEnabled|webviewDebuggingEnabled|isInspectable|injectedJavaScriptObject|JavascriptInterface|addWebMessageListener|WebViewAssetLoader|onShouldStartLoadWithRequest|shouldOverrideUrlLoading|ASWebAuthenticationSession|AuthTabIntent|CustomTabsIntent|CFBundleURLTypes|intent-filter|trustedOrigins|limitsNavigationsToAppBoundDomains|convertFileSrc|CapacitorPlugin)\b|Linking\.addEventListener|@PluginMethod\b|_capacitor_http_interceptor_/,
  },
  {
    type: 'mobile_ipc_or_biometric',
    regex: /\b(?:android:exported|android:allowBackup|BroadcastReceiver|registerReceiver|RECEIVER_EXPORTED|PendingIntent|ContentProvider|FileProvider|OpenableColumns\.DISPLAY_NAME|IntentSanitizer|removeLaunchSecurityProtection|filterTouchesWhenObscured|setHideOverlayWindows|taskAffinity|CredentialManager|AppIntent|authenticationPolicy|BiometricPrompt|LAContext|CryptoObject|FLAG_SECURE|PlayIntegrity|StandardIntegrityManager|DCAppAttestService|UNNotificationServiceExtension|FirebaseMessaging|NfcAdapter|ACTION_NDEF_DISCOVERED|BluetoothGatt|isSimulatedBySoftware|CoreML|MLModel|LiteRT)\b|\.isMock\s*\(\s*\)/,
  },
  {
    type: 'mobile_native_ffi',
    regex: /extern\s+"C"|\bJava_[A-Za-z0-9_]+|\b(?:JNI_OnLoad|bincode::deserialize(?:_from)?|flutter_rust_bridge|uniffi|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|dlopen|System\.load(?:Library)?|rustls::crypto::ring|minifyEnabled|isMinifyEnabled|signingConfig|patch_signing_public_key|ShorebirdUpdater)\b|Updates\.fetchUpdateAsync|\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked(?:_mut)?\b/,
  },
];

function isNonIosApplePath(posixRel) {
  return MACOS_PATH_RE.test(posixRel) || (TAURI_NON_APPLE_RE.test(posixRel) && !TAURI_APPLE_GEN_RE.test(posixRel));
}

function hasUnclosedTernaryBefore(lineText, idx) {
  const before = lineText.slice(0, idx);
  let qCount = 0;
  let quote = null;
  let escaped = false;
  for (let i = 0; i < before.length; i++) {
    const ch = before[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '?') {
      const next = before[i + 1];
      if (next === '.' || next === '?') {
        i++;
        continue;
      }
      qCount++;
    } else if (ch === ':' && qCount > 0) {
      qCount--;
    }
  }
  return qCount > 0;
}

const RED_FLAG_RULES = [
  {
    id: 'android_cleartext_traffic',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => !ANDROID_DEBUG_VARIANT_RE.test(posixRel) && base === 'AndroidManifest.xml',
    regex: /android:usesCleartextTraffic\s*=\s*["']true["']/,
    message: 'AndroidManifest enables cleartext HTTP traffic (android:usesCleartextTraffic="true")',
  },
  {
    id: 'android_nsc_cleartext_true',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) =>
      !ANDROID_DEBUG_VARIANT_RE.test(posixRel) && (base === 'network_security_config.xml' || RES_XML_RE.test(posixRel)),
    regex: /\bcleartextTrafficPermitted\s*=\s*["']true["']/,
    message: 'Android network_security_config permits cleartext HTTP traffic (cleartextTrafficPermitted="true")',
  },
  {
    id: 'android_nsc_ct_disabled',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) =>
      !ANDROID_DEBUG_VARIANT_RE.test(posixRel) && (base === 'network_security_config.xml' || RES_XML_RE.test(posixRel)),
    regex: /\benabled\s*=\s*["']false["']/i,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkAndroidNscCtDisabled(lines, idx, match, ext, base, fileCtx),
    message: 'Android network_security_config disables Certificate Transparency (<certificateTransparency enabled="false">; keep CT enabled in release builds)',
  },
  {
    id: 'android_nsc_user_certs_release',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) =>
      !ANDROID_DEBUG_VARIANT_RE.test(posixRel) && (base === 'network_security_config.xml' || RES_XML_RE.test(posixRel)),
    regex: /\bsrc\s*=\s*["']user["']/i,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkAndroidNscUserCertOutsideDebug(lines, idx, match, ext, base, fileCtx),
    message: 'Android network_security_config trusts user-installed CAs (<certificates src="user">) outside <debug-overrides> (enables MitM in release builds)',
  },
  {
    id: 'android_debuggable_true',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => !ANDROID_DEBUG_VARIANT_RE.test(posixRel) && base === 'AndroidManifest.xml',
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
    regex: /\bpath\s*=\s*["'](?:\s*|\.|\/|\.\/)["']/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkAndroidFileProviderBroadPath(lines, idx, match, ext, base, fileCtx),
    message: 'FileProvider XML exposes broad "", ".", "./", or "/" root directory (restrict to narrow subdirectory)',
  },
  {
    id: 'android_pending_intent_mutable',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bPendingIntent\.(?:FLAG_MUTABLE|FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT)\b/,
    message: 'Android PendingIntent uses FLAG_MUTABLE or FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT (prefer FLAG_IMMUTABLE with an explicit target Intent)',
  },
  {
    id: 'android_webview_ssl_proceed',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bonReceivedSslError\b/,
    nextCodeRegex: /(?:\?\.|\.|::)proceed(?:\s*\(\s*\))?|\bproceed\s*\(\s*\)/,
    lookaheadMaxLines: 20,
    message: 'Android WebViewClient onReceivedSslError() calls handler.proceed() (disables TLS verification)',
  },
  {
    id: 'android_webview_debug_enabled',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java' || ext === '.dart' || JS_TS_EXTS.has(ext),
    regex: /\bsetWebContentsDebuggingEnabled\s*\(\s*true\s*\)|\bwebviewDebuggingEnabled\b(?:\s*=\s*\{\s*true\s*\}|\s*:\s*true\b|(?=\s*(?:\/>|>(?:\s*$|\s*<)|\{\.\.\.|\s*$)|\s+[A-Za-z_][A-Za-z0-9_-]*\s*=))/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkWebViewDebugEnabled(lines, idx, match, ext, base, fileCtx),
    message: 'Mobile WebView enables remote debugging (setWebContentsDebuggingEnabled(true) / webviewDebuggingEnabled; restrict to debug builds only)',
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
    matchFile: (_ext, base, posixRel) => INFO_PLIST_RE.test(base) && !isNonIosApplePath(posixRel),
    regex: /<key>\s*NSAllowsArbitraryLoads\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist disables App Transport Security (NSAllowsArbitraryLoads = true)',
  },
  {
    id: 'ios_ats_insecure_http_loads',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => INFO_PLIST_RE.test(base) && !isNonIosApplePath(posixRel),
    regex: /<key>\s*NS(?:ThirdParty)?ExceptionAllowsInsecureHTTPLoads\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist permits insecure HTTP exception (NS[ThirdParty]ExceptionAllowsInsecureHTTPLoads = true)',
  },
  {
    id: 'ios_ats_webcontent_loads',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => INFO_PLIST_RE.test(base) && !isNonIosApplePath(posixRel),
    regex: /<key>\s*NSAllowsArbitraryLoadsInWebContent\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS Info.plist disables ATS in WebViews (NSAllowsArbitraryLoadsInWebContent = true)',
  },
  {
    id: 'ios_keychain_accessible_always',
    rule: 'MOB-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) =>
      ((ext === '.swift' || ext === '.m' || ext === '.mm') && !isNonIosApplePath(posixRel)) || JS_TS_EXTS.has(ext),
    regex: /\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b|\b(?:SecureStore|ACCESSIBLE)\.ALWAYS(?:_THIS_DEVICE_ONLY)?\b/,
    message: 'iOS Keychain item uses deprecated Always accessibility (kSecAttrAccessibleAlways* / SecureStore.ALWAYS* / ACCESSIBLE.ALWAYS*; use AfterFirstUnlockThisDeviceOnly or WhenUnlockedThisDeviceOnly)',
  },
  {
    id: 'flutter_bad_cert_callback_true',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.dart',
    regex: /\bbadCertificateCallback\s*=/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkFlutterBadCertCallbackTrue(lines, idx, match, ext, base, fileCtx),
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
    regex: /\boriginWhitelist\s*(?:=\s*\{|:)/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkRnWildcardOrigin(lines, idx, match, ext, base, fileCtx),
    message: 'React Native WebView allows wildcard originWhitelist (["*"] / ["*://*"] / ["http://*"] / ["file://*"])',
  },
  {
    id: 'rn_webview_allow_file_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\ballow(?:Universal|File)Access(?:FromFileURLs)?\b(?:\s*=\s*\{\s*true\s*\}|\s*:\s*true\b|(?=\s*(?:\/>|>(?:\s*$|\s*<)|\{\.\.\.|\s*$)|\s+[A-Za-z_][A-Za-z0-9_-]*\s*=))/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkRnJsxBoolOrProp(lines, idx, match, ext, base, fileCtx),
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
    regex: /\bEXPO_PUBLIC_(?:[A-Z0-9_]*_)?(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|PASSWORD|DATABASE_URL|POSTGRES_URL|DB_URL|MONGODB_URI|REDIS_URL|AUTH_TOKEN|SIGNING_KEY|ENCRYPTION_KEY|MASTER_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY)(?:_[A-Z0-9_]+)?\b/,
    customCheck: (_lines, _idx, match) =>
      !/_(?:URL|PATH|ROUTE|PAGE|LINK|MIN|MAX|LEN|LENGTH|REGEX|PATTERN|POLICY|RULES|HINT|LABEL|TITLE|TEXT|ENABLED|DISABLED|HEADER|PARAM|FIELD|ERROR|MSG|MESSAGE)$/.test(
        match[0]
      ) || /_(?:DATABASE|POSTGRES|DB|REDIS)_URL$/.test(match[0]),
    message: 'Sensitive secret name exposed under client-bundled EXPO_PUBLIC_* prefix',
  },
  {
    id: 'android_webview_universal_file_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java' || ext === '.dart',
    regex: /(?:setAllow(?:Universal|File)Access(?:FromFileURLs)?\s*\(\s*true\s*\)|\ballow(?:Universal|File)Access(?:FromFileURLs)?\s*(?:=|:)\s*true\b)/,
    message: 'Android/Flutter WebView enables file/universal access from file:// URLs',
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
    regex: /\bbincode::deserialize(?:_from)?\s*(?:::<[^(\n]{1,256}>)?\s*\(/,
    message: 'Unbounded bincode::deserialize() on mobile FFI boundary (bincode is unmaintained per RUSTSEC-2025-0141; migrate to bounded postcard/prost or checked rkyv, or enforce with_limit on legacy code)',
  },
  {
    id: 'rust_ffi_rustls_ring',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\b(?:rustls::crypto::)?ring::default_provider\s*\(/,
    message: 'Rust mobile FFI selects deprecated rustls ring crypto provider (lacks hybrid PQC; triage as HARDENING toward aws-lc-rs)',
  },
  {
    id: 'rust_ffi_rkyv_unchecked',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked(?:_mut)?\s*(?:::<[^(\n]{1,256}>)?\s*\(/,
    message: 'Unchecked rkyv deserialization on mobile FFI boundary (use checked rkyv::access / from_bytes with bytecheck)',
  },
  {
    id: 'android_allow_backup_true',
    rule: 'MOB-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => !ANDROID_DEBUG_VARIANT_RE.test(posixRel) && base === 'AndroidManifest.xml',
    regex: /\bandroid:allowBackup\s*=\s*["']true["']/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkAndroidAllowBackupTrue(lines, idx, match, ext, base, fileCtx),
    message: 'AndroidManifest sets android:allowBackup="true" without android:dataExtractionRules or android:fullBackupContent exclusions',
  },
  {
    id: 'android_exported_unguarded_component',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) => !ANDROID_DEBUG_VARIANT_RE.test(posixRel) && base === 'AndroidManifest.xml',
    regex: /\bandroid:exported\s*=\s*["']true["']/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkAndroidExportedUnguarded(lines, idx, match, ext, base, fileCtx),
    message: 'AndroidManifest exports <service>, <receiver>, or <provider> (android:exported="true") without android:permission protection',
  },
  {
    id: 'capacitor_insecure_server_config',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => CAPACITOR_CONFIG_RE.test(base),
    regex:
      /(?:"cleartext"|'cleartext'|\bcleartext)\s*:\s*true\b|(?:"allowMixedContent"|'allowMixedContent'|\ballowMixedContent)\s*:\s*true\b|(?:"androidScheme"|'androidScheme'|\bandroidScheme)\s*:\s*['"]http['"]|(?:"allowNavigation"|'allowNavigation'|\ballowNavigation)\s*:\s*\[/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkCapacitorInsecureConfig(lines, idx, match, ext, base, fileCtx),
    message: 'Capacitor config enables insecure WebView server setting (cleartext: true, androidScheme: http, allowMixedContent: true, or wildcard allowNavigation; MOB-03/MOB-05)',
  },
  {
    id: 'android_dynamic_receiver_exported',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bRECEIVER_EXPORTED\b/,
    customCheck: (lines, idx, match, ext, base, fileCtx) => checkAndroidDynamicReceiverExported(lines, idx, match, ext, base, fileCtx),
    message: 'Android dynamic BroadcastReceiver registered with RECEIVER_EXPORTED without a broadcastPermission (prefer RECEIVER_NOT_EXPORTED or enforce a signature permission)',
  },
  {
    id: 'android_remove_launch_security_protection',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bremoveLaunchSecurityProtection\s*\(\s*\)/,
    message: 'Android ActivityOptions/Intent calls removeLaunchSecurityProtection() (disables Android 15+ Intent redirection protection)',
  },
  {
    id: 'mobile_weak_aes_ecb',
    rule: 'MOB-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) =>
      ext === '.kt' ||
      ext === '.java' ||
      ext === '.dart' ||
      ((ext === '.swift' || ext === '.m' || ext === '.mm') && !isNonIosApplePath(posixRel)),
    regex:
      /\bCipher\.getInstance\s*\(\s*"(?:AES(?:\/ECB(?:\/[^"\n]{0,64})?)?|DES(?:ede)?(?:\/[^"\n]{0,64})?|RC4|ARCFOUR)"\s*(?:,|\))|\bkCCOptionECBMode\b|\bAESMode\.ecb\b/i,
    message: 'Mobile app uses weak/ECB cipher (AES/ECB, bare "AES", DES/RC4, kCCOptionECBMode, or AESMode.ecb; use AES-GCM or ChaCha20-Poly1305)',
  },
  {
    id: 'android_webview_allow_content_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java' || ext === '.dart',
    regex: /(?:setAllowContentAccess\s*\(\s*true\s*\)|\ballowContentAccess\s*(?:=|:)\s*true\b)/,
    message: 'Android/Flutter WebView explicitly enables content:// provider access (setAllowContentAccess(true); disable unless required and restricted)',
  },
  {
    id: 'ios_entitlements_get_task_allow',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => ext === '.entitlements' && !isNonIosApplePath(posixRel),
    regex: /<key>\s*get-task-allow\s*<\/key>/,
    nextLineRegex: /<true\s*\/>/i,
    message: 'iOS entitlements file sets get-task-allow = true (allows debugger attachment; verify release distribution strips it)',
  },
  {
    id: 'expo_app_json_cleartext_or_ats',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'app.json' || APP_CONFIG_RE.test(base),
    regex:
      /(?:"NS(?:AllowsArbitraryLoads(?:InWebContent)?|(?:ThirdParty)?ExceptionAllowsInsecureHTTPLoads)"|'NS(?:AllowsArbitraryLoads(?:InWebContent)?|(?:ThirdParty)?ExceptionAllowsInsecureHTTPLoads)'|\bNS(?:AllowsArbitraryLoads(?:InWebContent)?|(?:ThirdParty)?ExceptionAllowsInsecureHTTPLoads))\s*:\s*true\b|(?:"usesCleartextTraffic"|'usesCleartextTraffic'|\busesCleartextTraffic)\s*:\s*true\b/,
    message: 'Expo CNG app.json/app.config enables ATS exception or usesCleartextTraffic (disables iOS ATS or Android cleartext protection)',
  },
  {
    id: 'android_hostname_verifier_bypass',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex:
      /\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier)\b|\bhostnameVerifier\s*(?:\(\s*)?\{\s*(?:[A-Za-z0-9_]+\s*,\s*[A-Za-z0-9_]+\s*->\s*)?true\s*\}/,
    message: 'Android TLS client disables hostname verification (ALLOW_ALL_HOSTNAME_VERIFIER / NoopHostnameVerifier / hostnameVerifier { true })',
  },
  {
    id: 'ios_webview_file_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => (ext === '.swift' || ext === '.m' || ext === '.mm') && !isNonIosApplePath(posixRel),
    regex:
      /\bsetValue\s*\(\s*true\s*,\s*forKey\s*:\s*"allow(?:Universal|File)AccessFromFileURLs"\s*\)|\bsetValue\s*:\s*@(?:YES|true)\s+forKey\s*:\s*@"allow(?:Universal|File)AccessFromFileURLs"/,
    message: 'iOS WKWebView enables private KVC file/universal access from file:// URLs (allowFileAccessFromFileURLs / allowUniversalAccessFromFileURLs)',
  },
];

for (const rf of RED_FLAG_RULES) {
  const flags = rf.regex.flags.includes('g') ? rf.regex.flags : `${rf.regex.flags}g`;
  rf._globalRegex = new RegExp(rf.regex.source, flags);
}

const OS_PROTECTED_BROADCAST_ACTIONS = new Set([
  'android.appwidget.action.APPWIDGET_UPDATE',
  'android.appwidget.action.APPWIDGET_ENABLED',
  'android.appwidget.action.APPWIDGET_DISABLED',
  'android.appwidget.action.APPWIDGET_DELETED',
  'android.appwidget.action.APPWIDGET_OPTIONS_CHANGED',
  'android.appwidget.action.APPWIDGET_RESTORED',
  'android.intent.action.BOOT_COMPLETED',
  'android.intent.action.LOCKED_BOOT_COMPLETED',
  'android.intent.action.MY_PACKAGE_REPLACED',
  'android.intent.action.PACKAGE_REPLACED',
  'android.intent.action.PACKAGE_ADDED',
  'android.intent.action.PACKAGE_REMOVED',
  'android.intent.action.PACKAGE_FULLY_REMOVED',
  'android.intent.action.PACKAGE_CHANGED',
  'android.intent.action.PACKAGE_DATA_CLEARED',
  'android.intent.action.USER_PRESENT',
  'android.intent.action.TIME_SET',
  'android.intent.action.TIMEZONE_CHANGED',
  'android.intent.action.LOCALE_CHANGED',
  'android.intent.action.ACTION_POWER_CONNECTED',
  'android.intent.action.ACTION_POWER_DISCONNECTED',
  'android.intent.action.BATTERY_LOW',
  'android.intent.action.BATTERY_OKAY',
  'android.net.conn.CONNECTIVITY_CHANGE',
  'android.app.action.NEXT_ALARM_CLOCK_CHANGED',
  'android.intent.action.ACTION_SHUTDOWN',
  'android.intent.action.REBOOT',
  'android.app.action.DEVICE_ADMIN_ENABLED',
]);

function getCleanLine(lines, k, ext, base, fileCtx) {
  if (fileCtx && fileCtx.cleanLines) return fileCtx.cleanLines[k] || '';
  return lines[k].length > MAX_LINE_LENGTH ? '' : stripInlineComment(lines[k], ext, base);
}

function parseSingleLineXmlStartTags(curClean) {
  const tags = [];
  let quote = null;
  let tagStart = -1;
  for (let i = 0; i < curClean.length; i++) {
    const ch = curClean[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '<') {
      const next = curClean[i + 1];
      if (next && /[A-Za-z_]/.test(next)) tagStart = i;
      else tagStart = -1;
    } else if (ch === '>') {
      if (tagStart >= 0) {
        const tagText = curClean.slice(tagStart, i + 1);
        const nameMatch = /^<([A-Za-z_][A-Za-z0-9_.:-]*)\b/.exec(tagText);
        if (nameMatch) {
          tags.push({
            start: tagStart,
            end: i,
            tagName: nameMatch[1],
            tagText,
            selfClosing: /\/>\s*$/.test(tagText),
          });
        }
        tagStart = -1;
      }
    }
  }
  return tags;
}

function findEnclosingXmlStartTag(lines, idx, attrCol, ext, base, maxBack = 40, maxFwd = 40, fileCtx = null) {
  const MAX_WIN_CHARS = 16384;
  const curClean = getCleanLine(lines, idx, ext, base, fileCtx);
  // Fast path: index single-line tags once per line to avoid O(M*L) rescanning on wide manifest lines
  let lineTags;
  if (fileCtx && fileCtx.singleLineXmlTags) {
    lineTags = fileCtx.singleLineXmlTags.get(idx);
    if (!lineTags) {
      lineTags = parseSingleLineXmlStartTags(curClean);
      fileCtx.singleLineXmlTags.set(idx, lineTags);
    }
  } else {
    lineTags = parseSingleLineXmlStartTags(curClean);
  }
  for (let t = 0; t < lineTags.length; t++) {
    const item = lineTags[t];
    if (attrCol >= item.start && attrCol <= item.end) {
      let win = curClean;
      if (item.tagName === 'receiver' && !item.selfClosing) {
        const fwdKey = `fwd:${idx}:${maxFwd}`;
        if (fileCtx && fileCtx.xmlWinCache && fileCtx.xmlWinCache.has(fwdKey)) {
          win = fileCtx.xmlWinCache.get(fwdKey);
        } else {
          const endLine = Math.min(lines.length - 1, idx + maxFwd);
          const fwdParts = [curClean];
          let fwdLen = curClean.length;
          for (let k = idx + 1; k <= endLine; k++) {
            const clean = getCleanLine(lines, k, ext, base, fileCtx);
            if (fwdLen + clean.length + 1 > MAX_WIN_CHARS) break;
            fwdParts.push(clean);
            fwdLen += clean.length + 1;
          }
          win = fwdParts.join('\n');
          if (fileCtx && fileCtx.xmlWinCache) fileCtx.xmlWinCache.set(fwdKey, win);
        }
      }
      return {
        tagName: item.tagName,
        tagText: item.tagText,
        selfClosing: item.selfClosing,
        win,
        tagEnd: item.end,
        targetPos: attrCol,
      };
    }
    if (item.start > attrCol) break;
  }

  const winKey = `win:${idx}:${maxBack}:${maxFwd}`;
  let cachedWin = fileCtx && fileCtx.xmlWinCache ? fileCtx.xmlWinCache.get(winKey) : null;
  if (!cachedWin) {
    const startLine = Math.max(0, idx - maxBack);
    const endLine = Math.min(lines.length - 1, idx + maxFwd);
    const backParts = [];
    let backLen = 0;
    for (let k = idx - 1; k >= startLine; k--) {
      const clean = getCleanLine(lines, k, ext, base, fileCtx);
      if (backLen + clean.length + 1 > MAX_WIN_CHARS / 2) break;
      backParts.push(clean);
      backLen += clean.length + 1;
    }
    backParts.reverse();
    const fwdParts = [curClean];
    let fwdLen = curClean.length;
    for (let k = idx + 1; k <= endLine; k++) {
      const clean = getCleanLine(lines, k, ext, base, fileCtx);
      if (fwdLen + clean.length + 1 > MAX_WIN_CHARS) break;
      fwdParts.push(clean);
      fwdLen += clean.length + 1;
    }
    const win = backParts.length > 0 ? `${backParts.join('\n')}\n${fwdParts.join('\n')}` : fwdParts.join('\n');
    cachedWin = { win, backLen };
    if (fileCtx && fileCtx.xmlWinCache) fileCtx.xmlWinCache.set(winKey, cachedWin);
  }
  const { win, backLen } = cachedWin;
  const targetPos = backLen + attrCol;
  // Scan backward locally from targetPos to avoid O(M*W) rescanning across repeated matches on a single line
  let tagStart = -1;
  for (let i = targetPos - 1; i >= 0; i--) {
    const ch = win[i];
    if (ch === '>') break;
    if (ch === '<') {
      const next = win[i + 1];
      if (next && /[A-Za-z_]/.test(next)) {
        tagStart = i;
        break;
      }
      break;
    }
  }
  if (tagStart < 0) return null;
  let quote = null;
  let tagEnd = -1;
  for (let i = tagStart; i < win.length; i++) {
    const ch = win[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '>') {
      if (i >= targetPos) {
        tagEnd = i;
        break;
      }
      return null;
    }
  }
  if (tagEnd < 0) return null;
  const tagText = win.slice(tagStart, tagEnd + 1);
  const nameMatch = /^<([A-Za-z_][A-Za-z0-9_.:-]*)\b/.exec(tagText);
  if (!nameMatch) return null;
  return {
    tagName: nameMatch[1],
    tagText,
    selfClosing: /\/>\s*$/.test(tagText),
    win,
    tagEnd,
    targetPos,
  };
}

function checkAndroidFileProviderBroadPath(lines, idx, match, ext, base, fileCtx) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base, 12, 12, fileCtx);
  if (!tag) return false;
  return /^(?:files|cache|external|external-files|external-cache|external-media)-path$/.test(tag.tagName);
}

function checkAndroidAllowBackupTrue(lines, idx, match, ext, base, fileCtx) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base, 40, 40, fileCtx);
  if (!tag || tag.tagName !== 'application') return false;
  if (/\bandroid:(?:dataExtractionRules|fullBackupContent)\s*=\s*["'][^"']+["']/.test(tag.tagText)) {
    return false;
  }
  return true;
}

function checkAndroidNscCtDisabled(lines, idx, match, ext, base, fileCtx) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base, 20, 20, fileCtx);
  return Boolean(tag && tag.tagName === 'certificateTransparency');
}

function computeNscDebugOverridesState(lines, ext, base, fileCtx) {
  if (fileCtx && fileCtx.nscDebugDepth) return fileCtx.nscDebugDepth;
  const depthByLine = new Array(lines.length);
  let depth = 0;
  let inTag = false;
  let tagBuf = '';
  let quote = null;
  for (let k = 0; k < lines.length; k++) {
    const clean = getCleanLine(lines, k, ext, base, fileCtx);
    const transitions = [];
    for (let i = 0; i < clean.length; i++) {
      const ch = clean[i];
      if (!inTag) {
        if (ch === '<') {
          inTag = true;
          tagBuf = '<';
          quote = null;
        }
        continue;
      }
      if (tagBuf.length < 512) tagBuf += ch;
      if (quote) {
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        continue;
      }
      if (ch === '>') {
        inTag = false;
        const t = tagBuf;
        tagBuf = '';
        if (/^<debug-overrides(?:\s|>)/i.test(t) && !/\/\s*>$/.test(t)) {
          depth++;
          transitions.push({ col: i, depth });
        } else if (/^<\/debug-overrides\s*>$/i.test(t)) {
          depth = Math.max(0, depth - 1);
          transitions.push({ col: i, depth });
        }
      }
    }
    depthByLine[k] = { startDepth: transitions.length > 0 ? (depthByLine[k - 1]?.endDepth ?? 0) : depth, endDepth: depth, transitions };
  }
  if (fileCtx) fileCtx.nscDebugDepth = depthByLine;
  return depthByLine;
}

function checkAndroidNscUserCertOutsideDebug(lines, idx, match, ext, base, fileCtx) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base, 20, 20, fileCtx);
  if (!tag || tag.tagName !== 'certificates') return false;
  const states = computeNscDebugOverridesState(lines, ext, base, fileCtx);
  const st = states[idx];
  let curDepth = st ? st.startDepth : 0;
  if (st && st.transitions.length > 0) {
    for (const tr of st.transitions) {
      if (tr.col < match.index) curDepth = tr.depth;
      else break;
    }
  }
  return curDepth === 0;
}

function isInsideUnclosedJsxElement(lines, idx, attrCol, ext, base, fileCtx) {
  const startLine = Math.max(0, idx - 15);
  let buf = '';
  for (let k = startLine; k < idx; k++) {
    buf += getCleanLine(lines, k, ext, base, fileCtx) + '\n';
  }
  buf += getCleanLine(lines, idx, ext, base, fileCtx).slice(0, attrCol);
  const openIdx = buf.lastIndexOf('<');
  if (openIdx < 0) return false;
  const afterOpen = buf.slice(openIdx);
  if (!/^<[A-Z][A-Za-z0-9_.]*(?:\s|$)/.test(afterOpen)) return false;
  let quote = null;
  let braceDepth = 0;
  let escaped = false;
  for (let i = 1; i < afterOpen.length; i++) {
    const ch = afterOpen[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === '>' && braceDepth === 0) return false;
  }
  return braceDepth === 0 && !quote;
}

function checkRnJsxBoolOrProp(lines, idx, match, ext, base, fileCtx) {
  const clean = getCleanLine(lines, idx, ext, base, fileCtx);
  const matched = match[0];
  if (/:/.test(matched)) {
    if (hasUnclosedTernaryBefore(clean, match.index)) return false;
    return true;
  }
  if (/=/.test(matched)) return true;
  // Bare boolean shorthand (e.g., <WebView allowFileAccess /> or Prettier multi-line <WebView\n allowFileAccess\n />)
  return isInsideUnclosedJsxElement(lines, idx, match.index, ext, base, fileCtx);
}

function checkWebViewDebugEnabled(lines, idx, match, ext, base, fileCtx) {
  if (match[0].startsWith('setWebContentsDebuggingEnabled')) return true;
  if (!JS_TS_EXTS.has(ext)) return false;
  return checkRnJsxBoolOrProp(lines, idx, match, ext, base, fileCtx);
}

function checkFlutterBadCertCallbackTrue(lines, idx, match, ext, base, fileCtx) {
  const endLine = Math.min(lines.length - 1, idx + 6);
  const parts = [getCleanLine(lines, idx, ext, base, fileCtx).slice(match.index + match[0].length)];
  for (let k = idx + 1; k <= endLine; k++) {
    parts.push(getCleanLine(lines, k, ext, base, fileCtx));
  }
  const tail = parts.join('\n');
  // Case 1: arrow function `(...) => true` (single or multi-line)
  if (/^\s*\([^)\n]{0,256}\)\s*=>\s*true\b/.test(tail)) return true;
  // Case 2: block body `(...) { return true; }` with NO conditional or verification logic
  const blockMatch = /^\s*\([^)\n]{0,256}\)\s*\{/.exec(tail);
  if (!blockMatch) return false;
  let depth = 1;
  let quote = null;
  let escaped = false;
  let closeIdx = -1;
  for (let i = blockMatch[0].length; i < tail.length; i++) {
    const ch = tail[i];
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
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) {
        closeIdx = i;
        break;
      }
    }
  }
  if (closeIdx < 0) return false;
  const body = tail.slice(blockMatch[0].length, closeIdx);
  if (!/\breturn\s+true\s*;/.test(body)) return false;
  if (/\b(?:if|switch|else|for|while|try|return\s+false)\b|\?|==|!=/.test(body)) return false;
  return true;
}

function checkRnWildcardOrigin(lines, idx, match, ext, base, fileCtx) {
  const endLine = Math.min(lines.length - 1, idx + 12);
  const parts = [getCleanLine(lines, idx, ext, base, fileCtx).slice(match.index + match[0].length)];
  for (let k = idx + 1; k <= endLine; k++) {
    parts.push(getCleanLine(lines, k, ext, base, fileCtx));
  }
  const tail = parts.join('\n');
  const openBracket = tail.search(/\[/);
  if (openBracket < 0) return false;
  if (tail.slice(0, openBracket).trim() !== '') return false;
  let quote = null;
  let escaped = false;
  let depth = 0;
  let closeBracket = -1;
  for (let i = openBracket; i < tail.length; i++) {
    const ch = tail[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '[') depth++;
    else if (ch === ']') {
      depth--;
      if (depth === 0) {
        closeBracket = i;
        break;
      }
    }
  }
  const inner = closeBracket >= 0 ? tail.slice(openBracket + 1, closeBracket) : tail.slice(openBracket + 1);
  return /['"`](?:\*|\*:\/\/\*|(?:http|file):\/\/\*)['"`]/.test(inner);
}

function splitTopLevelCallArgs(argText) {
  const args = [];
  let cur = '';
  let depth = 0;
  let quote = null;
  let escaped = false;
  for (let i = 0; i < argText.length; i++) {
    const ch = argText[i];
    if (quote) {
      cur += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      cur += ch;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
      cur += ch;
      continue;
    }
    if (ch === ',' && depth === 0) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) args.push(cur.trim());
  return args;
}

function isNonEmptyPermissionExpr(expr) {
  const trimmed = String(expr || '').trim();
  if (!trimmed || trimmed === 'null' || trimmed === '""' || trimmed === "''") return false;
  return true;
}

function checkAndroidDynamicReceiverExported(lines, idx, match, ext, base, fileCtx) {
  const MAX_WIN_CHARS = 16384;
  let cached = fileCtx && fileCtx.dynRxWinCache ? fileCtx.dynRxWinCache.get(idx) : undefined;
  if (cached === undefined) {
    const startLine = Math.max(0, idx - 8);
    const endLine = Math.min(lines.length - 1, idx + 6);
    let hasRegCall = false;
    for (let k = startLine; k <= idx; k++) {
      if (getCleanLine(lines, k, ext, base, fileCtx).includes('registerReceiver')) {
        hasRegCall = true;
        break;
      }
    }
    if (!hasRegCall) {
      cached = null;
    } else {
      const parts = [];
      let lineBaseOffset = 0;
      let totalLen = 0;
      for (let k = startLine; k <= endLine; k++) {
        const clean = getCleanLine(lines, k, ext, base, fileCtx);
        if (totalLen + clean.length + 1 > MAX_WIN_CHARS && k > idx) break;
        if (k < idx) lineBaseOffset += clean.length + 1;
        parts.push(clean);
        totalLen += clean.length + 1;
      }
      cached = { win: parts.join('\n'), lineBaseOffset };
    }
    if (fileCtx && fileCtx.dynRxWinCache) fileCtx.dynRxWinCache.set(idx, cached);
  }
  if (!cached) return false;
  const { win, lineBaseOffset } = cached;
  const targetPos = lineBaseOffset + match.index;
  // Locate the nearest preceding registerReceiver( call backwards from targetPos (O(distance), never O(M*W))
  let lastCall = null;
  let searchPos = targetPos;
  while (searchPos >= 0) {
    const pos = win.lastIndexOf('registerReceiver', searchPos);
    if (pos < 0) break;
    const prevCh = pos > 0 ? win[pos - 1] : '';
    if (!/[A-Za-z0-9_$]/.test(prevCh)) {
      const after = win.slice(pos + 16, pos + 32);
      const openM = /^\s*\(/.exec(after);
      if (openM) {
        const prefix = win.slice(Math.max(0, pos - 24), pos);
        const isCompat = /\bContextCompat\s*\.\s*$/.test(prefix);
        lastCall = { isCompat, openParen: pos + 16 + openM[0].length - 1 };
        break;
      }
    }
    searchPos = pos - 1;
  }
  if (!lastCall) return false;
  let depth = 0;
  let quote = null;
  let escaped = false;
  let closeParen = -1;
  const scanLimit = Math.min(win.length, lastCall.openParen + 4096);
  for (let i = lastCall.openParen; i < scanLimit; i++) {
    const ch = win[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) {
        closeParen = i;
        break;
      }
    }
  }
  if (closeParen >= 0 && closeParen < targetPos) return false;
  const argsSlice = closeParen >= 0 ? win.slice(lastCall.openParen + 1, closeParen) : win.slice(lastCall.openParen + 1, scanLimit);
  const namedPermMatch = /\bbroadcastPermission\s*=\s*([^,)\n]+)/.exec(argsSlice);
  if (namedPermMatch && isNonEmptyPermissionExpr(namedPermMatch[1])) return false;
  const args = splitTopLevelCallArgs(argsSlice);
  // Static-imported ContextCompat.registerReceiver(ctx, rx, filter, perm, handler, flags) has 6 args even without prefix
  const isSixArgCompat = lastCall.isCompat || args.length >= 6;
  const permIdx = isSixArgCompat ? 3 : 2;
  const guardedLen = isSixArgCompat ? 6 : 5;
  if (args.length >= guardedLen) {
    if (isNonEmptyPermissionExpr(args[permIdx])) return false;
  }
  return true;
}

function checkAndroidExportedUnguarded(lines, idx, match, ext, base, fileCtx) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base, 25, 45, fileCtx);
  if (!tag) return false;
  if (tag.tagName !== 'service' && tag.tagName !== 'receiver' && tag.tagName !== 'provider') {
    return false;
  }
  if (tag.tagName === 'provider') {
    const hasPerm = /\bandroid:permission\s*=\s*["'][^"']+["']/.test(tag.tagText);
    const hasRead = /\bandroid:readPermission\s*=\s*["'][^"']+["']/.test(tag.tagText);
    const hasWrite = /\bandroid:writePermission\s*=\s*["'][^"']+["']/.test(tag.tagText);
    if (hasPerm || (hasRead && hasWrite)) {
      return false;
    }
    return true;
  }
  if (/\bandroid:permission\s*=\s*["'][^"']+["']/.test(tag.tagText)) {
    return false;
  }
  if (tag.tagName === 'receiver' && !tag.selfClosing) {
    const tail = tag.win.slice(tag.tagEnd + 1, tag.tagEnd + 4097);
    const closeIdx = tail.search(/<\/receiver\s*>/);
    const body = closeIdx >= 0 ? tail.slice(0, closeIdx) : tail;
    const actionRe = /<action\b[^>\n]{0,512}\bandroid:name\s*=\s*["']([^"']+)["']/g;
    const actions = [];
    let am;
    while ((am = actionRe.exec(body)) !== null) {
      actions.push(am[1]);
    }
    if (actions.length > 0 && actions.every((a) => OS_PROTECTED_BROADCAST_ACTIONS.has(a))) {
      return false;
    }
  }
  return true;
}

function checkCapacitorInsecureConfig(lines, idx, match, ext, base, fileCtx) {
  if (!match[0].endsWith('[')) return true;
  const endLine = Math.min(lines.length - 1, idx + 12);
  const parts = [getCleanLine(lines, idx, ext, base, fileCtx).slice(match.index + match[0].length)];
  for (let k = idx + 1; k <= endLine; k++) {
    parts.push(getCleanLine(lines, k, ext, base, fileCtx));
  }
  const tail = parts.join('\n');
  let quote = null;
  let escaped = false;
  let depth = 1;
  let closeIdx = -1;
  for (let i = 0; i < tail.length; i++) {
    const ch = tail[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '[') depth++;
    else if (ch === ']') {
      depth--;
      if (depth === 0) {
        closeIdx = i;
        break;
      }
    }
  }
  const inner = closeIdx >= 0 ? tail.slice(0, closeIdx) : tail;
  return /['"`](?:\*{1,2}|\*:\/\/\*{1,2}|https?:\/\/\*{1,2})['"`]/.test(inner);
}

function stripDelimitedComment(text, openToken, closeToken) {
  if (!text.includes(openToken)) return text;
  let out = '';
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf(openToken, pos);
    if (start < 0) {
      out += text.slice(pos);
      break;
    }
    out += text.slice(pos, start);
    const end = text.indexOf(closeToken, start + openToken.length);
    if (end < 0) break;
    out += ' ';
    pos = end + closeToken.length;
  }
  return out;
}

const JS_REGEX_PREV_KEYWORDS = new Set([
  'return', 'case', 'throw', 'typeof', 'void', 'delete', 'in', 'instanceof', 'new', 'of', 'yield', 'await', 'else', 'do',
]);

function readJsRegexLiteralEnd(src, startIdx, budgetRef = null) {
  if (startIdx + 1 >= src.length || src[startIdx + 1] === '/' || src[startIdx + 1] === '*') return -1;
  let j = startIdx + 1;
  let inClass = false;
  let escaped = false;
  while (j < src.length) {
    if (budgetRef) {
      if (budgetRef.remaining <= 0) return -1;
      budgetRef.remaining--;
    }
    const c = src[j];
    if (escaped) {
      escaped = false;
    } else if (c === '\\') {
      escaped = true;
    } else if (c === '[' && !inClass) {
      inClass = true;
    } else if (c === ']' && inClass) {
      inClass = false;
    } else if (c === '/' && !inClass) {
      let end = j + 1;
      while (end < src.length && /[a-z]/i.test(src[end])) end++;
      return end;
    }
    j++;
  }
  return -1;
}

function stripXmlInlineComments(text) {
  if (!text.includes('<!--')) return text;
  let out = '';
  let i = 0;
  let quote = null;
  while (i < text.length) {
    if (quote) {
      out += text[i];
      if (text[i] === quote) quote = null;
      i++;
      continue;
    }
    if (text.startsWith('<![CDATA[', i)) {
      const cdataEnd = text.indexOf(']]>', i + 9);
      if (cdataEnd < 0) {
        out += text.slice(i);
        break;
      }
      out += text.slice(i, cdataEnd + 3);
      i = cdataEnd + 3;
      continue;
    }
    if (text.startsWith('<!--', i)) {
      const end = text.indexOf('-->', i + 4);
      if (end < 0) break;
      out += ' ';
      i = end + 3;
      continue;
    }
    if (text[i] === '"' || text[i] === "'") {
      quote = text[i];
      out += text[i];
      i++;
      continue;
    }
    out += text[i];
    i++;
  }
  return out;
}

function readRawHashStringEnd(src, startIdx, isRust) {
  // Rust: r"...", r#"..."# ; Swift: #"..."#, ##"..."##
  let j = isRust ? startIdx + 1 : startIdx;
  let hashes = 0;
  while (j < src.length && src[j] === '#') {
    hashes++;
    j++;
  }
  if (!isRust && hashes === 0) return -1;
  if (j >= src.length || src[j] !== '"') return -1;
  // Skip Swift #"""..."""# here (handled by triple-quote path)
  if (!isRust && src.startsWith('"""', j)) return -1;
  const closeToken = '"' + '#'.repeat(hashes);
  const end = src.indexOf(closeToken, j + 1);
  return end >= 0 ? end + closeToken.length : src.length;
}

function stripInlineComment(lineText, ext, base = '') {
  if (ext === '.bat' || ext === '.cmd') {
    const trimmed = lineText.trim();
    return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed) ? '' : lineText;
  }
  if (HASH_COMMENT_EXTS.has(ext) || base.startsWith('.env') || base === 'CMakeLists.txt') {
    if (!lineText.includes('#')) return lineText;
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
      if (ch === '#' && (i === 0 || /\s/.test(lineText[i - 1]))) return lineText.slice(0, i);
    }
    return lineText;
  }

  if (XML_COMMENT_EXTS.has(ext)) {
    return stripXmlInlineComments(lineText);
  }

  if (!C_STYLE_COMMENT_EXTS.has(ext)) return lineText;
  if (!lineText.includes('//') && !lineText.includes('/*')) return lineText;

  const out = [];
  let quote = null;
  let escaped = false;
  const supportsJsRegex = JS_TS_EXTS.has(ext);
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  const nestedBlock = NESTED_BLOCK_COMMENT_EXTS.has(ext);
  const supportsTripleQuote = TRIPLE_QUOTE_EXTS.has(ext);
  let prevTokenType = 'op';
  const regexBudget = { remaining: lineText.length };
  for (let i = 0; i < lineText.length; i++) {
    const ch = lineText[i];
    if (quote) {
      out.push(ch);
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) {
        quote = null;
        prevTokenType = 'value';
      }
      continue;
    }
    // Dart raw string r'...' / r"..." (no backslash escaping)
    if (ext === '.dart' && ch === 'r' && (lineText[i + 1] === "'" || lineText[i + 1] === '"') && (i === 0 || !/[A-Za-z0-9_$]/.test(lineText[i - 1]))) {
      const rq = lineText[i + 1];
      const triple = lineText.startsWith(rq.repeat(3), i + 1);
      const delim = triple ? rq.repeat(3) : rq;
      const closeIdx = lineText.indexOf(delim, i + 1 + delim.length);
      if (closeIdx < 0) {
        out.push(lineText.slice(i));
        break;
      }
      out.push(lineText.slice(i, closeIdx + delim.length));
      i = closeIdx + delim.length - 1;
      continue;
    }
    // Rust raw strings r"..." / r#"..."# and Swift extended strings #"..."#
    if (
      (ext === '.rs' && ch === 'r' && (lineText[i + 1] === '"' || lineText[i + 1] === '#') && (i === 0 || !/[A-Za-z0-9_]/.test(lineText[i - 1]))) ||
      (ext === '.swift' && ch === '#')
    ) {
      const rawEnd = readRawHashStringEnd(lineText, i, ext === '.rs');
      if (rawEnd > i) {
        out.push(lineText.slice(i, rawEnd));
        i = rawEnd - 1;
        continue;
      }
    }
    // Kotlin/Swift/Java/Dart triple-quoted strings """...""" (and Dart '''...''')
    if (supportsTripleQuote && ((ch === '"' && lineText.startsWith('"""', i)) || (ext === '.dart' && ch === "'" && lineText.startsWith("'''", i)))) {
      const delim = ch.repeat(3);
      const isRawTriple = ext === '.kt' || ext === '.kts';
      let j = i + 3;
      let tEsc = false;
      while (j < lineText.length) {
        if (!isRawTriple && tEsc) {
          tEsc = false;
          j++;
          continue;
        }
        if (!isRawTriple && lineText[j] === '\\') {
          tEsc = true;
          j++;
          continue;
        }
        if (lineText.startsWith(delim, j)) {
          j += 3;
          break;
        }
        j++;
      }
      out.push(lineText.slice(i, j));
      i = j - 1;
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
    if (ch === '/' && lineText[i + 1] === '/') {
      if (isMarkupJsx && /[A-Za-z][A-Za-z0-9+.-]*:$/.test(lineText.slice(Math.max(0, i - 16), i))) {
        out.push('//');
        i++;
        continue;
      }
      break;
    }
    if (ch === '/' && lineText[i + 1] === '*') {
      if (nestedBlock) {
        let depth = 1;
        let j = i + 2;
        while (j < lineText.length && depth > 0) {
          if (lineText[j] === '/' && lineText[j + 1] === '*') {
            depth++;
            j += 2;
          } else if (lineText[j] === '*' && lineText[j + 1] === '/') {
            depth--;
            j += 2;
          } else {
            j++;
          }
        }
        if (depth > 0) break;
        out.push(' ');
        i = j - 1;
        continue;
      }
      const end = lineText.indexOf('*/', i + 2);
      if (end < 0) break;
      out.push(' ');
      i = end + 1;
      continue;
    }
    if (supportsJsRegex && ch === '/' && prevTokenType === 'op' && !(isMarkupJsx && i > 0 && lineText[i - 1] === '<')) {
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
    let i = 0;
    let quote = null;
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
        inCdata = false;
        out.push(lineText.slice(i, end + 3));
        i = end + 3;
        continue;
      }
      if (quote) {
        out.push(lineText[i]);
        if (lineText[i] === quote) quote = null;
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
      if (lineText[i] === '"' || lineText[i] === "'") {
        quote = lineText[i];
      }
      out.push(lineText[i]);
      i++;
    }
    return out.join('');
  });
}

function maskMultilineBlockComments(lines, ext) {
  let blockDepth = 0;
  let inBacktick = false;
  let tripleDelim = null; // '"""', "'''", or '#"""' etc.
  let rawHashClose = null; // '"#' etc. for multiline Rust r#"... "# or Swift #"... "#
  const supportsBacktick = BACKTICK_MULTILINE_EXTS.has(ext);
  const supportsJsRegex = JS_TS_EXTS.has(ext);
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  const nestedBlock = NESTED_BLOCK_COMMENT_EXTS.has(ext);
  const supportsTripleQuote = TRIPLE_QUOTE_EXTS.has(ext);
  return lines.map((lineText) => {
    const startedInBacktick = inBacktick;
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
      if (tripleDelim && lineText.includes(tripleDelim)) tripleDelim = null;
      if (rawHashClose && lineText.includes(rawHashClose)) rawHashClose = null;
      return lineText;
    }
    if (
      blockDepth === 0 &&
      !inBacktick &&
      !tripleDelim &&
      !rawHashClose &&
      !lineText.includes('/*') &&
      !(supportsBacktick && lineText.includes('`')) &&
      !(supportsTripleQuote && (lineText.includes('"""') || (ext === '.dart' && lineText.includes("'''")))) &&
      !(ext === '.rs' && lineText.includes('r#')) &&
      !(ext === '.swift' && lineText.includes('#"'))
    ) {
      return lineText;
    }
    const out = [];
    let quote = null;
    let escaped = false;
    let prevTokenType = 'op';
    const regexBudget = { remaining: lineText.length };
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (blockDepth > 0) {
        if (nestedBlock && ch === '/' && lineText[i + 1] === '*') {
          blockDepth++;
          i++;
        } else if (ch === '*' && lineText[i + 1] === '/') {
          blockDepth--;
          if (blockDepth === 0) out.push(' ');
          i++;
        }
        continue;
      }
      if (tripleDelim) {
        if (lineText.startsWith(tripleDelim, i)) {
          out.push(tripleDelim);
          i += tripleDelim.length - 1;
          tripleDelim = null;
          continue;
        }
        out.push(ch);
        if (ext !== '.kt' && ext !== '.kts' && ch === '\\' && i + 1 < lineText.length) {
          out.push(lineText[i + 1]);
          i++;
        }
        continue;
      }
      if (rawHashClose) {
        if (lineText.startsWith(rawHashClose, i)) {
          out.push(rawHashClose);
          i += rawHashClose.length - 1;
          rawHashClose = null;
          continue;
        }
        out.push(ch);
        continue;
      }
      if (inBacktick) {
        out.push(ch);
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '`') {
          inBacktick = false;
          prevTokenType = 'value';
        }
        continue;
      }
      if (quote) {
        out.push(ch);
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) {
          quote = null;
          prevTokenType = 'value';
        }
        continue;
      }
      // Rust raw strings r#"..."# (may span multiple lines) and Swift extended strings #"..."# / #"""..."""#
      if (
        (ext === '.rs' && ch === 'r' && (lineText[i + 1] === '"' || lineText[i + 1] === '#') && (i === 0 || !/[A-Za-z0-9_]/.test(lineText[i - 1]))) ||
        (ext === '.swift' && ch === '#')
      ) {
        let j = ext === '.rs' ? i + 1 : i;
        let hashes = 0;
        while (j < lineText.length && lineText[j] === '#') {
          hashes++;
          j++;
        }
        if ((ext === '.rs' || hashes > 0) && lineText[j] === '"') {
          if (ext === '.swift' && lineText.startsWith('"""', j)) {
            const closeTok = '"""' + '#'.repeat(hashes);
            out.push(lineText.slice(i, j + 3));
            i = j + 2;
            tripleDelim = closeTok;
            continue;
          }
          const closeTok = '"' + '#'.repeat(hashes);
          out.push(lineText.slice(i, j + 1));
          i = j;
          rawHashClose = closeTok;
          continue;
        }
      }
      // Kotlin/Swift/Java/Dart triple-quoted strings
      if (supportsTripleQuote && ((ch === '"' && lineText.startsWith('"""', i)) || (ext === '.dart' && ch === "'" && lineText.startsWith("'''", i)))) {
        const delim = ch.repeat(3);
        out.push(delim);
        i += 2;
        tripleDelim = delim;
        continue;
      }
      // Dart raw single-line string r'...' / r"..."
      if (ext === '.dart' && ch === 'r' && (lineText[i + 1] === "'" || lineText[i + 1] === '"') && (i === 0 || !/[A-Za-z0-9_$]/.test(lineText[i - 1]))) {
        const rq = lineText[i + 1];
        const closeIdx = lineText.indexOf(rq, i + 2);
        if (closeIdx < 0) {
          out.push(lineText.slice(i));
          break;
        }
        out.push(lineText.slice(i, closeIdx + 1));
        i = closeIdx;
        continue;
      }
      if (ch === '"') {
        quote = ch;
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
        const isRustLifetime = ext === '.rs' && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
        if (!isRustLifetime) quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === '/' && lineText[i + 1] === '/') {
        if (startedInBacktick && !(isMarkupJsx && /[A-Za-z][A-Za-z0-9+.-]*:$/.test(lineText.slice(Math.max(0, i - 16), i)))) {
          break;
        }
        if (isMarkupJsx && /[A-Za-z][A-Za-z0-9+.-]*:$/.test(lineText.slice(Math.max(0, i - 16), i))) {
          out.push('//');
          i++;
          continue;
        }
        out.push(lineText.slice(i));
        break;
      }
      if (ch === '/' && lineText[i + 1] === '*') {
        blockDepth = 1;
        out.push(' ');
        i++;
        continue;
      }
      if (supportsJsRegex && ch === '/' && prevTokenType === 'op' && !(isMarkupJsx && i > 0 && lineText[i - 1] === '<')) {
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
  if (C_STYLE_COMMENT_EXTS.has(ext)) return maskMultilineBlockComments(rawLines, ext);
  return rawLines;
}

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (ext === '.json') return false;
  if (ext === '.bat' || ext === '.cmd') return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed);
  if (HASH_COMMENT_EXTS.has(ext) || base.startsWith('.env') || base === 'CMakeLists.txt') {
    return trimmed.startsWith('#');
  }
  if (XML_COMMENT_EXTS.has(ext)) {
    return trimmed.startsWith('<!--') && !stripInlineComment(trimmed, ext, base).trim();
  }
  if (trimmed.startsWith('//')) return true;
  if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
  return false;
}

function matchesNextLine(lines, idx, keyMatch, nextLineRegex, ext, base, fileCtx = null) {
  const cleanCurrent = getCleanLine(lines, idx, ext, base, fileCtx);
  const afterKey = cleanCurrent.slice(keyMatch.index + keyMatch[0].length);
  const hasFollowingKey = /<key\b/i.test(afterKey);
  const sameLineTail = afterKey.split(/<key\b/i)[0];
  if (/<false\s*\/>/i.test(sameLineTail)) return false;
  if (nextLineRegex.test(sameLineTail)) return true;
  if (hasFollowingKey || /<(?:string|integer|real|data|date|dict|array)\b/i.test(sameLineTail)) return false;

  for (let look = idx + 1; look < Math.min(lines.length, idx + 31); look++) {
    if (lines[look].length > MAX_LINE_LENGTH) continue;
    const candidate = getCleanLine(lines, look, ext, base, fileCtx).trim();
    if (!candidate) continue;
    if (/<key\b/i.test(candidate) || /<false\s*\/>/i.test(candidate)) return false;
    return nextLineRegex.test(candidate);
  }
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

function matchesCodeLookahead(lines, idx, triggerMatch, rule, ext, base) {
  const maxLook = rule.lookaheadMaxLines || 10;
  const braceState = { depth: 0, sawOpen: false };
  const cleanCurrent = stripInlineComment(lines[idx], ext, base);
  const sameLineTail = cleanCurrent.slice(triggerMatch.index + triggerMatch[0].length);
  if (rule.lookaheadStopRegex && rule.lookaheadStopRegex.test(sameLineTail)) {
    const stopMatch = rule.lookaheadStopRegex.exec(sameLineTail);
    return rule.nextCodeRegex.test(sameLineTail.slice(0, stopMatch.index));
  }
  if (rule.nextCodeRegex.test(sameLineTail)) return true;
  if (!rule.lookaheadStopRegex) {
    updateBraceDepth(sameLineTail, braceState);
    if (braceState.sawOpen && braceState.depth <= 0) return false;
  }

  for (let look = idx + 1; look < Math.min(lines.length, idx + maxLook + 1); look++) {
    if (isCommentLine(lines[look], ext, base)) continue;
    const candidate = stripInlineComment(lines[look], ext, base).trim();
    if (!candidate) continue;
    if (rule.lookaheadStopRegex && rule.lookaheadStopRegex.test(candidate)) {
      const stopMatch = rule.lookaheadStopRegex.exec(candidate);
      return rule.nextCodeRegex.test(candidate.slice(0, stopMatch.index));
    }
    if (rule.nextCodeRegex.test(candidate)) return true;
    if (!rule.lookaheadStopRegex) {
      updateBraceDepth(candidate, braceState);
      if ((braceState.sawOpen && braceState.depth <= 0) || (!braceState.sawOpen && braceState.depth < 0)) {
        return false;
      }
    }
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
    base === 'app.json' ||
    base === 'eas.json' ||
    APP_CONFIG_RE.test(base) ||
    CAPACITOR_CONFIG_RE.test(base) ||
    GRADLE_FILE_RE.test(base) ||
    base === 'pubspec.yaml' ||
    base === 'shorebird.yaml' ||
    base === 'CMakeLists.txt' ||
    base.startsWith('.env') ||
    RES_XML_RE.test(posixRel)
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

function isMacosPlistContent(raw) {
  return Boolean(raw && MACOS_PLIST_CONTENT_RE.test(raw) && !IOS_PLIST_CONTENT_RE.test(raw));
}

function isExpoAppConfigFile(filePath, fileCache) {
  const raw = fileCache.get(filePath) ?? safeReadText(filePath);
  if (raw !== null) fileCache.set(filePath, raw);
  if (!raw) return false;
  return /\b(?:expo|ExpoConfig|ConfigContext|react-native|eas)\b/i.test(raw);
}

function isMacosOnlyXcodePbxproj(raw) {
  return Boolean(raw && /\bSDKROOT\s*=\s*macosx\b/.test(raw) && !/\bSDKROOT\s*=\s*iphoneos\b/.test(raw));
}

function detectStacks(files, fileCache, resolvedRoot) {
  const stacks = new Set();
  const baseNames = new Set(files.map((f) => path.basename(f)));
  const relEntries = files.map((f) => ({
    full: f,
    base: path.basename(f),
    rel: toPosixPath(path.relative(resolvedRoot, f)),
  }));

  const hasFlutter = baseNames.has('pubspec.yaml') || files.some((f) => f.endsWith('.dart'));
  if (hasFlutter) {
    stacks.add('flutter');
  }

  let hasAndroidGradle = false;
  let hasKmpGradle = false;
  for (const gradlePath of files.filter((f) => GRADLE_FILE_RE.test(path.basename(f)) || path.basename(f) === 'libs.versions.toml')) {
    const raw = fileCache.get(gradlePath) ?? safeReadText(gradlePath);
    if (raw !== null) fileCache.set(gradlePath, raw);
    if (!raw) continue;
    if (KMP_GRADLE_RE.test(raw)) hasKmpGradle = true;
    if (ANDROID_GRADLE_RE.test(raw)) hasAndroidGradle = true;
  }

  if (
    baseNames.has('AndroidManifest.xml') ||
    baseNames.has('network_security_config.xml') ||
    hasAndroidGradle ||
    files.some((f) => f.endsWith('.kt')) ||
    relEntries.some((e) => /(?:^|\/)android\//i.test(e.rel))
  ) {
    stacks.add('android');
  }

  const nonMacEntries = relEntries.filter((e) => !isNonIosApplePath(e.rel));
  let hasMacosRootPlist = false;
  let hasIosPlist = false;
  let hasMacosOnlyXcode = false;
  let hasIosXcode = false;
  let hasIosSwiftPm = false;
  for (const e of nonMacEntries) {
    if (INFO_PLIST_RE.test(e.base)) {
      const raw = fileCache.get(e.full) ?? safeReadText(e.full);
      if (raw !== null) fileCache.set(e.full, raw);
      if (raw && isMacosPlistContent(raw)) hasMacosRootPlist = true;
      else hasIosPlist = true;
    } else if (e.base === 'project.pbxproj' && /\.xcodeproj\//i.test(e.rel)) {
      const raw = fileCache.get(e.full) ?? safeReadText(e.full);
      if (raw !== null) fileCache.set(e.full, raw);
      if (raw && isMacosOnlyXcodePbxproj(raw)) hasMacosOnlyXcode = true;
      else hasIosXcode = true;
    } else if (e.base === 'Package.swift') {
      const raw = fileCache.get(e.full) ?? safeReadText(e.full);
      if (raw !== null) fileCache.set(e.full, raw);
      if (raw && /\.iOS\s*\(|\bUIKit\b/.test(raw)) hasIosSwiftPm = true;
    }
  }
  const hasExplicitIosMarker =
    hasIosPlist ||
    hasIosXcode ||
    hasIosSwiftPm ||
    nonMacEntries.some(
      (e) =>
        e.base === 'PrivacyInfo.xcprivacy' ||
        e.base === 'Podfile' ||
        /(?:^|\/)ios\//i.test(e.rel) ||
        TAURI_APPLE_GEN_RE.test(e.rel)
    );
  const isRootMacosOnlyApp = (hasMacosRootPlist || hasMacosOnlyXcode) && !hasExplicitIosMarker;
  if (
    hasExplicitIosMarker ||
    (!isRootMacosOnlyApp &&
      nonMacEntries.some(
        (e) =>
          e.base.endsWith('.swift') ||
          e.base.endsWith('.m') ||
          e.base.endsWith('.mm') ||
          /\.xcodeproj\//i.test(e.rel)
      ))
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
      if (allDeps['@capacitor/core'] || allDeps['@capacitor/android'] || allDeps['@capacitor/ios']) {
        stacks.add('ionic_capacitor');
      }
      if (allDeps['@tauri-apps/api'] && (stacks.has('android') || stacks.has('ios'))) {
        stacks.add('tauri_mobile');
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  if (files.some((f) => CAPACITOR_CONFIG_RE.test(path.basename(f)))) {
    stacks.add('ionic_capacitor');
  }

  const hasKmpDirs =
    relEntries.some((e) => /(?:^|\/)commonMain\//i.test(e.rel)) &&
    relEntries.some((e) => /(?:^|\/)(?:androidMain|iosMain)\//i.test(e.rel));
  if (hasKmpDirs || hasKmpGradle) {
    stacks.add('kotlin_multiplatform');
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

  let hasRustMobileCargo = false;
  for (const cargoPath of files.filter((f) => path.basename(f) === 'Cargo.toml')) {
    const raw = fileCache.get(cargoPath) ?? safeReadText(cargoPath);
    if (raw !== null) fileCache.set(cargoPath, raw);
    if (raw && RUST_MOBILE_FFI_CRATES_RE.test(raw)) {
      hasRustMobileCargo = true;
      break;
    }
  }
  const nativeFfiEntries = relEntries.filter((e) => {
    if (hasFlutter && FLUTTER_DESKTOP_RUNNER_RE.test(e.rel)) return false;
    if (MACOS_PATH_RE.test(e.rel)) return false;
    return true;
  });
  if (
    hasRustMobileCargo ||
    nativeFfiEntries.some(
      (e) =>
        e.base === 'CMakeLists.txt' ||
        e.base === 'Android.mk' ||
        e.base.endsWith('.rs') ||
        e.base.endsWith('.c') ||
        e.base.endsWith('.cpp') ||
        e.base.endsWith('.mm')
    )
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

function isMobileManifest(base, posixRel, filePath, fileCache, hasFlutter = false) {
  if (hasFlutter && base === 'CMakeLists.txt' && FLUTTER_DESKTOP_RUNNER_RE.test(posixRel)) {
    return false;
  }
  if (
    base === 'AndroidManifest.xml' ||
    base === 'network_security_config.xml' ||
    base === 'file_paths.xml' ||
    ((INFO_PLIST_RE.test(base) || base === 'PrivacyInfo.xcprivacy' || base.toLowerCase().endsWith('.entitlements')) &&
      !isNonIosApplePath(posixRel)) ||
    GRADLE_FILE_RE.test(base) ||
    base === 'libs.versions.toml' ||
    base === 'eas.json' ||
    base === 'pubspec.yaml' ||
    base === 'shorebird.yaml' ||
    base === 'CMakeLists.txt' ||
    CAPACITOR_CONFIG_RE.test(base) ||
    RES_XML_RE.test(posixRel)
  ) {
    if (INFO_PLIST_RE.test(base) && filePath) {
      const raw = fileCache.get(filePath) ?? safeReadText(filePath);
      if (raw !== null) fileCache.set(filePath, raw);
      if (raw && isMacosPlistContent(raw)) return false;
    }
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
  'committed_credential_file',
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

const HIGH_PRIORITY_RED_FLAG_RULES = new Set(['MOB-01', 'MOB-05']);
const HIGH_PRIORITY_RED_FLAG_IDS = new Set([
  'android_debuggable_true',
  'android_webview_ssl_proceed',
  'rust_ffi_rkyv_unchecked',
  'rust_ffi_unbounded_bincode',
]);
const LOW_PRIORITY_RED_FLAG_IDS = new Set([
  'rust_ffi_rustls_ring',
  'android_encrypted_prefs_deprecated',
  'flutter_deprecated_encrypted_prefs',
]);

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

function computeRecommendedResources(stacks, domainSignals = null) {
  const rec = [];
  const add = (p) => {
    if (!rec.includes(p)) rec.push(p);
  };
  if (stacks.includes('android')) add('resources/01-android-platform.md');
  if (stacks.includes('ios')) add('resources/02-ios-platform.md');
  if (stacks.includes('react_native_expo')) add('resources/stacks/react-native-expo.md');
  if (stacks.includes('flutter')) add('resources/stacks/flutter.md');
  if (stacks.includes('kotlin_multiplatform')) add('resources/stacks/kotlin-multiplatform.md');
  if (stacks.includes('ionic_capacitor')) add('resources/stacks/ionic-capacitor.md');
  if (stacks.includes('native_ffi') || stacks.includes('tauri_mobile')) add('resources/stacks/native-ffi-rust-cpp.md');
  const domains = domainSignals instanceof Set ? domainSignals : new Set(Array.isArray(domainSignals) ? domainSignals : []);
  if (domains.has('fintech_kyc')) add('resources/domains/mobile-fintech-kyc.md');
  if (domains.has('offline_enterprise')) add('resources/domains/mobile-offline-enterprise.md');
  if (domains.has('superapp_ota')) add('resources/domains/mobile-superapp-ota.md');
  return rec;
}

const DOMAIN_FINTECH_RE = /\b(?:isSimulatedBySoftware|appAccessRiskVerdict|DeviceRecall|ISO\/IEC\s*30107)\b|\.isMock\s*\(\s*\)/;
const DOMAIN_OFFLINE_ENT_RE = /\b(?:SQLCipher|PRAGMA\s+cipher_memory_security|RestrictionsManager|com\.apple\.configuration\.managed)\b/i;
const DOMAIN_SUPERAPP_OTA_RE = /\b(?:patch_signing_public_key|ShorebirdUpdater|dispatchMiniAppCall)\b/;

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
  /(?:\b(?:throw\s+new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|raise\s+(?:[A-Za-z_][A-Za-z0-9_.]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|(?:Error|Exception|TypeError|RangeError|SyntaxError|ReferenceError|URIError|EvalError|AggregateError|AssertionError|SecurityException|IllegalArgumentException|IllegalStateException|RuntimeException|InvalidOperationException|ArgumentException|ValueError|RuntimeError|PermissionError|StateError|FormatException|ArgumentError|UnsupportedError)|console\.(?:log|info|warn|error|debug|trace|assert)|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|panic|print|println|printf)|fmt\.(?:Errorf|Print|Println|Printf)|errors\.(?:New|Errorf)|Log\.(?:v|d|i|w|e|wtf)|Timber\.(?:v|d|i|w|e|wtf)|os_log|NSLog|debugPrint|fatalError|preconditionFailure|assertionFailure|print|println|error)|(?:\b(?:panic|eprintln|println|anyhow|bail)!))\s*\(/g;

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
  const isAtString = ext === '.cs' || ext === '.m' || ext === '.mm';
  const MAX_DIAG_SPAN_LINES = 8;

  let diagDepth = 0;
  let spanRemaining = 0;
  let inBacktick = false;
  let interpDepth = 0;
  let interpQuote = null;
  let interpEsc = false;

  return codeLines.map((lineText) => {
    if (!lineText || lineText.length > MAX_LINE_LENGTH) {
      if (diagDepth > 0 && --spanRemaining <= 0) {
        diagDepth = 0;
        inBacktick = false;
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
          let j = pos + 2;
          while (j < lineText.length) {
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
          pos = j < lineText.length ? j + 1 : lineText.length;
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
          const isDartRaw = ext === '.dart' && pos > 0 && lineText[pos - 1] === 'r' && (pos === 1 || !/[A-Za-z0-9_$]/.test(lineText[pos - 2]));
          const isKotlinTriple = (ext === '.kt' || ext === '.kts') && quote === '"' && lineText.startsWith('"""', pos);
          const isKotlin = ext === '.kt' || ext === '.kts';
          const isSwift = ext === '.swift';
          const isPyFString =
            isPy &&
            pos > 0 &&
            /(?:^|[^A-Za-z0-9_])(?:[rRuUbB]?[fF]|[fF][rR])$/.test(lineText.slice(Math.max(0, pos - 3), pos));
          if (isKotlinTriple) {
            let j = pos + 3;
            let ktBrace = 0;
            while (j < lineText.length) {
              if (ktBrace > 0) {
                if (lineText[j] === '{') ktBrace++;
                else if (lineText[j] === '}') ktBrace--;
                j++;
                continue;
              }
              if (lineText[j] === '$' && lineText[j + 1] === '{') {
                ktBrace = 1;
                j += 2;
                continue;
              }
              if (lineText.startsWith('"""', j)) {
                j += 3;
                break;
              }
              if (diagDepth === 1) chars[j] = ' ';
              j++;
            }
            pos = j;
            continue;
          }
          let j = pos + 1;
          let pyBrace = 0;
          let ktBrace = 0;
          let swiftParen = 0;
          while (j < lineText.length) {
            const c = lineText[j];
            if (isKotlin && quote === '"') {
              if (ktBrace > 0) {
                if (c === '{') ktBrace++;
                else if (c === '}') ktBrace--;
                j++;
                continue;
              }
              if (c === '$' && lineText[j + 1] === '{') {
                ktBrace = 1;
                j += 2;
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
            if (isPyFString) {
              if (pyBrace > 0) {
                if (c === '{') pyBrace++;
                else if (c === '}') pyBrace--;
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
                pyBrace = 1;
                j++;
                continue;
              }
            }
            if (!isDartRaw && c === '\\' && j + 1 < lineText.length) {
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
  const stacks = detectStacks(stackFiles, fileCache, resolvedRoot);
  const excludedStackSignals = collectExcludedStackSignals(nonProdStackFiles, stacks, fileCache, resolvedRoot);
  const hasFlutter = stacks.includes('flutter');
  const domainSignals = new Set();
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;
  let skippedOverlongLines = 0;

  for (const filePath of allFiles) {
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));
    const safeRel = sanitizeOutputPath(posixRel);
    const isTestFile = !includeTests && isTestOrFixturePath(posixRel, base);

    if (!isTestFile) {
      if (base === 'shorebird.yaml') domainSignals.add('superapp_ota');
      if (base === 'Fastfile') domainSignals.add('offline_enterprise');
    }

    if (isBinaryCredentialFile(ext)) {
      if (isTestFile) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      } else {
        entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
        recordSkippedFile(coverageTracker, posixRel, 'binary_credential_file');
      }
      fileCache.delete(filePath);
      continue;
    }

    if (!isTestFile && isMobileManifest(base, posixRel, filePath, fileCache, hasFlutter)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['mobile_manifest_or_config'] });
    } else if (!isTestFile && isSensitiveCredentialFile(ext, base)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
    }

    const isCrossOsMacApple = isNonIosApplePath(posixRel) && APPLE_MOBILE_EXTS.has(ext);
    const isCandidate = !isCrossOsMacApple && (CODE_EXTS.has(ext) || isRedFlagCandidateFile(ext, base, posixRel));
    const scanCode = !isCrossOsMacApple && !isTestFile && (CODE_EXTS.has(ext) || base === 'shorebird.yaml');
    let applicableRedFlags = [];
    if (!isCrossOsMacApple && isRedFlagCandidateFile(ext, base, posixRel)) {
      if (isTestFile) {
        skippedTestFiles++;
      } else {
        applicableRedFlags = RED_FLAG_RULES.filter((r) => r.matchFile(ext, base, posixRel));
      }
    }
    if (isTestFile && isCandidate) {
      recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
    }

    if (!scanCode && applicableRedFlags.length === 0) {
      if (isSensitiveCredentialFile(ext, base) && !isTestFile) {
        recordSkippedFile(coverageTracker, posixRel, 'unsupported_credential_file');
      } else if (isSensitiveCredentialFile(ext, base) && isTestFile && !isCandidate) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      }
      fileCache.delete(filePath);
      continue;
    }

    const content = fileCache.get(filePath) ?? safeReadText(filePath);
    fileCache.delete(filePath);
    if (content === null) {
      recordSkippedFile(coverageTracker, posixRel, classifyUnreadable(filePath));
      continue;
    }
    if (!content) continue;
    coverageTracker.scannedFiles++;
    if (ext === '.plist' && isMacosPlistContent(content)) continue;

    const rawLines = content.split(/\r?\n/);
    const lines = maskFileComments(rawLines, ext);
    const strippedLines = lines.map((lineText) => {
      if (lineText.length > MAX_LINE_LENGTH) return '';
      return isCommentLine(lineText, ext, base) ? '' : stripInlineComment(lineText, ext, base);
    });
    const codeLines = maskDiagnosticLines(strippedLines, ext);
    const fileCtx = {
      cleanLines: strippedLines,
      singleLineXmlTags: new Map(),
      xmlWinCache: new Map(),
      dynRxWinCache: new Map(),
    };
    lines.forEach((lineText, idx) => {
      if (lineText.length > MAX_LINE_LENGTH) {
        skippedOverlongLines++;
        return;
      }
      const cleanLine = codeLines[idx];
      if (!cleanLine.trim()) return;

      if (scanCode) {
        if (DOMAIN_FINTECH_RE.test(cleanLine)) domainSignals.add('fintech_kyc');
        if (DOMAIN_OFFLINE_ENT_RE.test(cleanLine)) domainSignals.add('offline_enterprise');
        if (DOMAIN_SUPERAPP_OTA_RE.test(cleanLine)) domainSignals.add('superapp_ota');
        const matched = [];
        for (const pat of ENTRY_POINT_PATTERNS) {
          if (pat.regex.test(cleanLine)) matched.push(pat.type);
        }
        if (matched.length > 0) {
          entryPoints.push({ file: safeRel, line: idx + 1, categories: matched });
        }
      }

      if (applicableRedFlags.length > 0) {
        for (const rf of applicableRedFlags) {
          const lineRe = rf._globalRegex;
          lineRe.lastIndex = 0;
          let matchedRule = false;
          let match;
          while ((match = lineRe.exec(cleanLine)) !== null) {
            if (
              (!rf.customCheck || rf.customCheck(lines, idx, match, ext, base, fileCtx)) &&
              (!rf.nextLineRegex || matchesNextLine(lines, idx, match, rf.nextLineRegex, ext, base, fileCtx)) &&
              (!rf.nextCodeRegex || matchesCodeLookahead(codeLines, idx, match, rf, ext, base))
            ) {
              matchedRule = true;
              break;
            }
            if (match[0].length === 0) lineRe.lastIndex++;
          }
          if (!matchedRule) continue;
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
    platform: 'mobile',
    paths_are_untrusted_data: true,
    target: sanitizeOutputPath(resolvedRoot),
    detected_stacks: stacks,
    recommended_resources: computeRecommendedResources(stacks, domainSignals),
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
    platform: 'mobile',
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

function isValidMobileRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^MOB-(\d{2})$/.exec(rule);
  if (!match) return false;
  const num = Number(match[1]);
  return num >= 1 && num <= 16;
}

function isPathWithin(targetPath, rootPath) {
  const normTarget = process.platform === 'win32' || process.platform === 'darwin' ? targetPath.toLowerCase() : targetPath;
  const normRoot = process.platform === 'win32' || process.platform === 'darwin' ? rootPath.toLowerCase() : rootPath;
  const prefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
  return normTarget === normRoot || normTarget.startsWith(prefix);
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
  if (!isPathWithin(fullPath, realRoot)) {
    return `location "${location}" escapes --root directory.`;
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  if (!isPathWithin(realTarget, realRoot)) {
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
  let cached = fileLinesCache.get(realTarget);
  if (cached === undefined) {
    const content = safeReadText(realTarget);
    if (content === null) return `location "${location}" could not be read under --root.`;
    const rawLines = content.split(/\r?\n/);
    const needsMasking = XML_COMMENT_EXTS.has(ext) || C_STYLE_COMMENT_EXTS.has(ext);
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
    const rawWindowNorm = rawSlice.join('\n').trim().replace(/\s+/g, ' ');
    const snippetNorm = snippetTrimmed.replace(/\s+/g, ' ');
    if (options.rejectCommentLine) {
      const sourceSlice = cached.maskedLines !== null ? cached.maskedLines.slice(startIdx, endIdx + 1) : rawSlice;
      const comparableSlice = sourceSlice.map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)));
      const codeWindowNorm = comparableSlice.join('\n').trim().replace(/\s+/g, ' ');
      const snippetRawLines = snippetTrimmed.split(/\r?\n/);
      const snippetMasked = maskFileComments(snippetRawLines, ext);
      const snippetCodeNorm = snippetMasked
        .map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
        .join('\n')
        .trim()
        .replace(/\s+/g, ' ');
      if (snippetCodeNorm.replace(/\s+/g, '').length < MIN_CODE_SNIPPET_CHARS) {
        return `code_snippet does not match actual code around "${location}" on disk.`;
      }
      const matchesVerbatim = rawWindowNorm.includes(snippetNorm) && codeWindowNorm.includes(snippetCodeNorm);
      const matchesCodeOnly = codeWindowNorm.includes(snippetNorm);
      if (!matchesVerbatim && !matchesCodeOnly) {
        return `code_snippet does not match actual code around "${location}" on disk.`;
      }
    } else if (!rawWindowNorm.includes(snippetNorm)) {
      return `code_snippet does not match actual code around "${location}" on disk.`;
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
    if (!isValidMobileRule(item.rule)) {
      errors.push(`${prefix}: missing or invalid "rule" (expected MOB-01..16).`);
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
        '<!-- leading comment --> <application android:usesCleartextTraffic="true" android:debuggable="true" android:allowBackup="true"><service android:name=".SyncSvc" android:exported="true" /></application>\n',
      'capacitor.config.ts':
        'export default { appId: "com.example.app", server: { cleartext: true, allowNavigation: ["*"] } };\n',
      'android/app/src/main/res/xml/network_security_config.xml':
        '<network-security-config><base-config cleartextTrafficPermitted="true"><certificateTransparency enabled="false" /><trust-anchors><certificates src="user" /></trust-anchors></base-config></network-security-config>\n',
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
      'ios/Runner/Runner.entitlements': '<dict>\n  <key>get-task-allow</key>\n  <true/>\n</dict>\n',
      'ios/Runner/Keychain.swift': [
        'let attr = kSecAttrAccessibleAlwaysThisDeviceOnly',
        'struct PayIntent: AppIntent { static var authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication }',
        'UIPasteboard.general.string = recoveryCode',
        'config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")',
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
      'app.json': '{"expo":{"name":"demo","ios":{"infoPlist":{"NSAppTransportSecurity":{"NSAllowsArbitraryLoads":true}}}}}\n',
      'eas.json': '{"build":{"production":{"env":{"EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY":"srv"}}}}\n',
      'shorebird.yaml': 'app_id: demo-id\nauto_update: true\n',
      'android/app/build.gradle.kts': 'android { buildTypes { release { isMinifyEnabled = true } } }\n',
      'android/WebView.kt': [
        'webView.settings.allowUniversalAccessFromFileURLs = true',
        'webView.settings.allowContentAccess = true',
        'WebView.setWebContentsDebuggingEnabled(true)',
        'val pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE)',
        'val opts = ActivityOptions.makeBasic().removeLaunchSecurityProtection()',
        'val c = Cipher.getInstance("AES/ECB/PKCS5Padding")',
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
        'ContextCompat.registerReceiver(ctx, syncRx, IntentFilter("com.example.SYNC"), ContextCompat.RECEIVER_EXPORTED)',
        'ctx.registerReceiver(safeRx, IntentFilter("com.example.SAFE"), Context.RECEIVER_NOT_EXPORTED)',
        'ctx.registerReceiver(permRx, IntentFilter("com.example.PERM"), "com.example.SEND_PERM", null, Context.RECEIVER_EXPORTED)',
        'val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()',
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
    assert(inv.detected_stacks.includes('ionic_capacitor'), 'detects ionic_capacitor stack via capacitor.config.ts');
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
    assert(inv.paths_are_untrusted_data === true, 'inventory marks paths_are_untrusted_data');
    assert(inv.total_red_flags === 38, `expected exact 38 red_flags (got ${inv.total_red_flags})`);
    assert(inv.red_flags_skipped_test_files === 4, `skips all 4 mobile test files by default (got ${inv.red_flags_skipped_test_files})`);
    assert(invWithTests.total_red_flags === 42, `scans all 4 test files when includeTests=true (got ${invWithTests.total_red_flags})`);
    assert(
      inv.red_flags.filter((rf) => rf.id === 'android_dynamic_receiver_exported' && rf.rule === 'MOB-07').length === 1,
      'flags unguarded ContextCompat.registerReceiver(..., RECEIVER_EXPORTED) under MOB-07 without FP on RECEIVER_NOT_EXPORTED or permission-guarded overload'
    );
    const stratTrunc = buildInventory(tmpDir, { maxRedFlags: 5 });
    assert(
      stratTrunc.red_flags_truncated &&
        stratTrunc.returned_red_flags === 5 &&
        new Set(stratTrunc.red_flags.map((rf) => rf.id)).size === 5,
      'applies rule-stratified truncation for --max-red-flags so no single rule starves others'
    );

    const ffiEntries = inv.entry_points.filter((ep) => ep.categories.includes('mobile_native_ffi'));
    assert(
      ffiEntries.some((ep) => ep.file === 'rust/src/lib.rs' && ep.line === 1),
      'detects extern "C" and Java_* entry point on line 1 of rust/src/lib.rs'
    );
    assert(
      ffiEntries.some((ep) => ep.file === 'android/WebView.kt' && ep.line === 9),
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
        (ep) => ep.file === 'android/WebView.kt' && ep.line === 8 && ep.categories.includes('mobile_webview_or_deeplink')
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
        (ep) => ep.file === 'android/WebView.kt' && ep.line === 21 && ep.categories.includes('mobile_ipc_or_biometric')
      ) &&
        inv.entry_points.some(
          (ep) => ep.file === 'android/WebView.kt' && ep.line === 22 && ep.categories.includes('mobile_webview_or_deeplink')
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
      cappedMobile.total_files_walked === 2 &&
        cappedMobile.total_files_scanned === cappedMobile.coverage.files_pattern_scanned &&
        cappedMobile.files_truncated === true,
      'enforces maxFiles ceiling, separates total_files_walked vs total_files_scanned, and sets files_truncated=true in mobile-guard'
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
    // Nested source paths spec/, mocks/, build/, target/ are scanned; skipped test files appear in coverage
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
    assert(
      computeRecommendedResources(['android', 'flutter']).join(',') ===
        'resources/01-android-platform.md,resources/stacks/flutter.md',
      'emits recommended_resources for detected mobile stacks only'
    );
    assert(
      !computeRecommendedResources(['android']).includes('resources/02-ios-platform.md'),
      'omits iOS resource on Android-only stack'
    );

    // Regression: unreadable target, empty findings invalid --root, multiline XML comments, nested-brace onReceivedSslError, multiline RN originWhitelist, .mjs scanning
    const missingMobInv = buildInventory(path.join(tmpCov, 'does-not-exist'));
    assert(
      missingMobInv.coverage.complete === false &&
        missingMobInv.coverage.skipped_dirs.some((d) => d.path === '.' && d.reason === 'unreadable'),
      'marks missing/unreadable mobile inventory target as incomplete in coverage'
    );
    const badRootEmptyMob = validateFindings({ findings: [] }, { rootDir: path.join(tmpCov, 'does-not-exist'), requireRoot: true });
    assert(
      !badRootEmptyMob.valid && badRootEmptyMob.locations_verified === false,
      'rejects nonexistent --root even when mobile findings array is empty'
    );

    const regMobDir = path.join(tmpCov, 'reg-mob');
    fs.mkdirSync(path.join(regMobDir, 'ios', 'App'), { recursive: true });
    fs.mkdirSync(path.join(regMobDir, 'android'), { recursive: true });
    fs.mkdirSync(path.join(regMobDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(regMobDir, 'ios', 'App', 'Info.plist'),
      '<dict>\n  <key>NSAllowsArbitraryLoads</key> <!--\n  <true/>\n  --> <false/>\n</dict>\n'
    );
    fs.writeFileSync(
      path.join(regMobDir, 'android', 'AndroidManifest.xml'),
      '<!--\n<application android:usesCleartextTraffic="true" />\n-->\n'
    );
    fs.writeFileSync(
      path.join(regMobDir, 'android', 'NestedSsl.kt'),
      'override fun onReceivedSslError(v: WebView?, h: SslErrorHandler?, e: SslError?) {\n  if (e == null) {\n    return\n  }\n  h?.proceed()\n}\n'
    );
    fs.writeFileSync(
      path.join(regMobDir, 'src', 'MultiOrigin.tsx'),
      'export const W = () => (\n  <WebView\n    originWhitelist={[\n      "https://app.example.com",\n      "*",\n    ]}\n  />\n);\n'
    );
    fs.writeFileSync(
      path.join(regMobDir, 'src', 'helper.mjs'),
      'export const bad = process.env.EXPO_PUBLIC_DB_PASSWORD;\n'
    );
    fs.writeFileSync(
      path.join(regMobDir, 'src', 'tpl.ts'),
      'const css = `\n/*\n`;\nexport const secret = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;\n'
    );
    fs.mkdirSync(path.join(regMobDir, 'android', 'app', 'src', 'main', 'res', 'xml-v36'), { recursive: true });
    fs.writeFileSync(
      path.join(regMobDir, 'android', 'app', 'src', 'main', 'res', 'xml-v36', 'custom_nsc.xml'),
      '<network-security-config>\n  <debug-overrides />\n  <base-config>\n    <certificateTransparency enabled="false" />\n    <trust-anchors><certificates src="user" /></trust-anchors>\n  </base-config>\n</network-security-config>\n'
    );
    fs.mkdirSync(path.join(regMobDir, 'android', 'app', 'src', 'debug', 'res', 'xml'), { recursive: true });
    fs.writeFileSync(
      path.join(regMobDir, 'android', 'app', 'src', 'debug', 'res', 'xml', 'network_security_config.xml'),
      '<network-security-config>\n  <base-config cleartextTrafficPermitted="true">\n    <certificateTransparency enabled="false" />\n    <trust-anchors><certificates src="user" /></trust-anchors>\n  </base-config>\n</network-security-config>\n'
    );
    fs.writeFileSync(
      path.join(regMobDir, 'android', 'app', 'src', 'main', 'res', 'xml-v36', 'long_debug_nsc.xml'),
      `<network-security-config>\n  <debug-overrides>\n${'    <!-- padding -->\n'.repeat(95)}    <trust-anchors><certificates src="user" /></trust-anchors>\n  </debug-overrides>\n</network-security-config>\n`
    );
    const regMobInv = buildInventory(regMobDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      regMobInv.red_flags.some((rf) => rf.file === 'android/app/src/main/res/xml-v36/custom_nsc.xml' && rf.id === 'android_nsc_ct_disabled') &&
        regMobInv.red_flags.some((rf) => rf.file === 'android/app/src/main/res/xml-v36/custom_nsc.xml' && rf.id === 'android_nsc_user_certs_release') &&
        !regMobInv.red_flags.some((rf) => rf.file === 'android/app/src/debug/res/xml/network_security_config.xml') &&
        !regMobInv.red_flags.some((rf) => rf.file === 'android/app/src/main/res/xml-v36/long_debug_nsc.xml'),
      'scans API-qualified res/xml-v36/ custom NSC files, skips src/debug/res/xml/, and handles >80-line <debug-overrides> blocks'
    );
    assert(
      !regMobInv.red_flags.some((rf) => rf.file === 'ios/App/Info.plist' || rf.file === 'android/AndroidManifest.xml'),
      'masks multi-line XML comments in Info.plist and AndroidManifest.xml'
    );
    assert(
      !validateFindings(mkFinding({ rule: 'MOB-03', location: 'android/AndroidManifest.xml:2' }), { rootDir: regMobDir }).valid,
      'rejects EXPLOITABLE location inside multi-line XML comment'
    );
    assert(
      regMobInv.red_flags.some((rf) => rf.file === 'android/NestedSsl.kt' && rf.id === 'android_webview_ssl_proceed'),
      'detects handler?.proceed() after inner if-block closing brace in onReceivedSslError'
    );
    assert(
      regMobInv.red_flags.some((rf) => rf.file === 'src/MultiOrigin.tsx' && rf.id === 'rn_webview_wildcard_origin'),
      'detects multi-line React Native WebView originWhitelist wildcard'
    );
    assert(
      regMobInv.red_flags.some((rf) => rf.file === 'src/helper.mjs' && rf.id === 'expo_public_secret_name'),
      'scans .mjs files in mobile-guard'
    );
    assert(
      regMobInv.red_flags.some((rf) => rf.file === 'src/tpl.ts' && rf.id === 'expo_public_secret_name'),
      'multi-line backtick template literal with /* does not blind subsequent lines in mobile-guard'
    );

    // Android allowBackup, exported components (multi-line XML + AppWidgetProvider FP guard), Capacitor config, and KMP/Capacitor stack detection
    const mobileStacksDir = path.join(tmpCov, 'mobile-stacks');
    fs.mkdirSync(path.join(mobileStacksDir, 'app-vuln', 'src', 'main', 'res', 'xml'), { recursive: true });
    fs.mkdirSync(path.join(mobileStacksDir, 'app-safe', 'src', 'main', 'res', 'xml'), { recursive: true });
    fs.mkdirSync(path.join(mobileStacksDir, 'kmp', 'shared', 'src', 'commonMain', 'kotlin'), { recursive: true });
    fs.mkdirSync(path.join(mobileStacksDir, 'kmp', 'shared', 'src', 'iosMain', 'kotlin'), { recursive: true });
    fs.writeFileSync(
      path.join(mobileStacksDir, 'app-vuln', 'src', 'main', 'AndroidManifest.xml'),
      [
        '<manifest>',
        '  <application',
        '    android:name=".App"',
        '    android:allowBackup="true">',
        '    <service',
        '      android:name=".SyncService"',
        '      android:exported="true" />',
        '    <receiver android:name=".SmsReceiver" android:exported="true">',
        '      <intent-filter>',
        '        <action android:name="com.google.android.gms.auth.api.phone.SMS_RETRIEVED" />',
        '      </intent-filter>',
        '    </receiver>',
        '    <provider android:name=".LeakProvider" android:authorities="com.example.leak" android:exported="true" />',
        '    <provider android:name=".ReadOnlyGuardedProvider" android:authorities="com.example.ro" android:exported="true" android:readPermission="com.example.READ" />',
        '  </application>',
        '</manifest>',
      ].join('\n')
    );
    fs.writeFileSync(
      path.join(mobileStacksDir, 'app-safe', 'src', 'main', 'AndroidManifest.xml'),
      [
        '<manifest>',
        '  <application',
        '    android:name=".SafeApp"',
        '    android:allowBackup="true"',
        '    android:dataExtractionRules="@xml/data_extraction_rules">',
        '    <activity android:name=".MainActivity" android:exported="true" />',
        '    <service android:name=".BoundSvc" android:exported="true" android:permission="com.example.PERM" />',
        '    <provider android:name=".DocsProvider" android:authorities="com.example.docs" android:exported="true" android:readPermission="com.example.READ" android:writePermission="com.example.WRITE" />',
        '    <receiver android:name=".WidgetProvider" android:exported="true">',
        '      <intent-filter>',
        '        <action android:name="android.appwidget.action.APPWIDGET_UPDATE" />',
        '      </intent-filter>',
        '    </receiver>',
        '    <receiver android:name=".SafeSmsReceiver" android:exported="true" android:permission="com.google.android.gms.auth.api.phone.permission.SEND">',
        '      <intent-filter>',
        '        <action android:name="com.google.android.gms.auth.api.phone.SMS_RETRIEVED" />',
        '      </intent-filter>',
        '    </receiver>',
        '  </application>',
        '</manifest>',
      ].join('\n')
    );
    fs.writeFileSync(
      path.join(mobileStacksDir, 'app-vuln', 'capacitor.config.ts'),
      'const config = {\n  server: {\n    cleartext: true,\n    allowNavigation: [\n      "https://app.example.com",\n      "*",\n    ],\n  },\n};\n'
    );
    fs.writeFileSync(
      path.join(mobileStacksDir, 'app-safe', 'capacitor.config.json'),
      '{\n  "appId": "com.example.safe",\n  "server": {\n    "cleartext": false,\n    "allowNavigation": ["https://app.example.com"]\n  },\n  "android": {\n    "allowMixedContent": false\n  }\n}\n'
    );
    fs.writeFileSync(
      path.join(mobileStacksDir, 'kmp', 'shared', 'src', 'commonMain', 'kotlin', 'Api.kt'),
      'class Api\n'
    );
    fs.writeFileSync(
      path.join(mobileStacksDir, 'kmp', 'shared', 'src', 'iosMain', 'kotlin', 'Darwin.kt'),
      'class DarwinApi\n'
    );
    fs.writeFileSync(
      path.join(mobileStacksDir, 'app-vuln', 'src', 'main', 'res', 'xml', 'network_security_config.xml'),
      [
        '<network-security-config>',
        '  <base-config cleartextTrafficPermitted="false">',
        '    <certificateTransparency',
        '      enabled="false" />',
        '    <trust-anchors><certificates src="user" /></trust-anchors>',
        '  </base-config>',
        '  <debug-overrides><trust-anchors><certificates src="user" /></trust-anchors></debug-overrides>',
        '  <domain-config><domain>api.example.com</domain><trust-anchors><certificates src="user" /></trust-anchors></domain-config>',
        '</network-security-config>',
      ].join('\n')
    );
    fs.writeFileSync(
      path.join(mobileStacksDir, 'app-safe', 'src', 'main', 'res', 'xml', 'network_security_config.xml'),
      [
        '<network-security-config>',
        '  <!-- <certificateTransparency enabled="false" /> -->',
        '  <base-config cleartextTrafficPermitted="false">',
        '    <certificateTransparency enabled="true" />',
        '    <trust-anchors><certificates src="system" /></trust-anchors>',
        '  </base-config>',
        '  <debug-overrides>',
        '    <trust-anchors><certificates src="user" /></trust-anchors>',
        '  </debug-overrides>',
        '</network-security-config>',
      ].join('\n')
    );
    const mobileStacksVulnInv = buildInventory(path.join(mobileStacksDir, 'app-vuln'), { maxEntries: 0, maxRedFlags: 0 });
    const mobileStacksSafeInv = buildInventory(path.join(mobileStacksDir, 'app-safe'), { maxEntries: 0, maxRedFlags: 0 });
    const mobileStacksKmpInv = buildInventory(path.join(mobileStacksDir, 'kmp'), { maxEntries: 0, maxRedFlags: 0 });
    assert(
      mobileStacksVulnInv.red_flags.some((rf) => rf.id === 'android_nsc_ct_disabled'),
      'flags multi-line <certificateTransparency enabled="false" /> in network_security_config.xml'
    );
    assert(
      mobileStacksVulnInv.red_flags.filter((rf) => rf.id === 'android_nsc_user_certs_release').length === 2,
      'flags <certificates src="user" /> in base-config and domain-config after </debug-overrides>, ignoring <debug-overrides>'
    );
    assert(
      mobileStacksVulnInv.red_flags.some((rf) => rf.id === 'android_allow_backup_true'),
      'flags multi-line AndroidManifest allowBackup="true" without dataExtractionRules/fullBackupContent'
    );
    assert(
      mobileStacksVulnInv.red_flags.filter((rf) => rf.id === 'android_exported_unguarded_component').length === 4,
      'flags unguarded exported service, SMS_RETRIEVED receiver without permission, unguarded provider, and readPermission-only provider'
    );
    assert(
      mobileStacksVulnInv.red_flags.filter((rf) => rf.id === 'capacitor_insecure_server_config').length === 2,
      'flags Capacitor cleartext: true and multi-line wildcard allowNavigation'
    );
    assert(
      mobileStacksVulnInv.detected_stacks.includes('ionic_capacitor') &&
        mobileStacksVulnInv.recommended_resources.includes('resources/stacks/ionic-capacitor.md'),
      'detects ionic_capacitor stack and recommends resources/stacks/ionic-capacitor.md'
    );
    assert(
      mobileStacksSafeInv.total_red_flags === 0,
      'zero false positives on allowBackup with dataExtractionRules, AppWidgetProvider, permission-guarded components, and hardened capacitor.config.json'
    );
    assert(
      mobileStacksKmpInv.detected_stacks.includes('kotlin_multiplatform') &&
        mobileStacksKmpInv.recommended_resources.includes('resources/stacks/kotlin-multiplatform.md'),
      'detects kotlin_multiplatform stack and recommends resources/stacks/kotlin-multiplatform.md'
    );

    // Parser, FP closure, bypass closure, stack parity, domain recommendations & verbatim comment snippet validation
    const hardenDir = path.join(tmpCov, 'mobile-hardening');
    fs.mkdirSync(path.join(hardenDir, 'android', 'app', 'src', 'debug'), { recursive: true });
    fs.mkdirSync(path.join(hardenDir, 'android', 'app', 'src', 'main', 'res', 'xml'), { recursive: true });
    fs.mkdirSync(path.join(hardenDir, 'ios', 'App'), { recursive: true });
    fs.mkdirSync(path.join(hardenDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(hardenDir, 'lib'), { recursive: true });
    fs.mkdirSync(path.join(hardenDir, 'rust', 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(hardenDir, 'android', 'app', 'src', 'debug', 'AndroidManifest.xml'),
      '<manifest><application android:usesCleartextTraffic="true" android:debuggable="true" android:allowBackup="true"><service android:name=".Dbg" android:exported="true" /></application></manifest>\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'android', 'app', 'src', 'main', 'res', 'xml', 'network_security_config.xml'),
      '<network-security-config>\n  <debug-overrides\n    xmlns:android="http://schemas.android.com/apk/res/android">\n    <trust-anchors><certificates src="user" /></trust-anchors>\n  </debug-overrides>\n</network-security-config>\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'android', 'app', 'src', 'main', 'res', 'xml', 'file_paths.xml'),
      '<paths>\n  <cache-path\n    name="all"\n    path="./" />\n  <files-path name="empty" path="" />\n</paths>\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'android', 'app', 'src', 'main', 'AndroidManifest.xml'),
      '<manifest><meta-data><![CDATA[ <!-- ]]></meta-data><application android:usesCleartextTraffic="true" /></manifest>\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'ios', 'App', 'Nested.swift'),
      '/* outer\n/* inner */\nlet a = kSecAttrAccessibleAlways\n*/\nfatalError("Never use kSecAttrAccessibleAlways")\nos_log("v=\\(kSecAttrAccessibleAlways)")\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'android', 'Nested.kt'),
      [
        '/* outer /* inner */ val c = Cipher.getInstance("AES/ECB/PKCS5Padding") */',
        'val g = """',
        '/*',
        '"""',
        'val c2 = Cipher.getInstance("AES/ECB/PKCS5Padding")',
        'Log.d("T", "c=${Cipher.getInstance("AES/ECB/PKCS5Padding")}")',
        'ctx.registerReceiver(rx, f, "", null, Context.RECEIVER_EXPORTED)',
        'registerReceiver(ctx, rx, f, null, null, RECEIVER_EXPORTED)',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'lib', 'Raw.dart'),
      [
        "final p = r'C:\\dir\\'; // ServerTrustAuthResponseAction.PROCEED",
        'print("Never use ServerTrustAuthResponseAction.PROCEED");',
        'client.badCertificateCallback = (cert, host, port) {',
        '  return true;',
        '};',
        'client.badCertificateCallback = (cert, host, port) {',
        '  if (verifyPin(cert)) return true;',
        '  return false;',
        '};',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'src', 'Views.tsx'),
      [
        'const x = cond ? allowFileAccess : true;',
        'const minLen = process.env.EXPO_PUBLIC_PASSWORD_MIN_LENGTH;',
        'const forgot = process.env.EXPO_PUBLIC_FORGOT_PASSWORD_URL;',
        'const pwless = process.env.EXPO_PUBLIC_PASSWORDLESS_ENABLED;',
        'const aiKey = process.env.EXPO_PUBLIC_OPENAI_API_KEY;',
        'const s = `\nhello\n`; // process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY',
        'const re = /[/*]/;',
        'const leaked = process.env.EXPO_PUBLIC_REDIS_URL;',
        '<><Text>https://example.com</Text><WebView allowFileAccess /></>',
        '<WebView',
        '  allowFileAccess',
        '  javaScriptEnabled={true}',
        '/>',
      ].join('\n') + '\n'
    );
    fs.writeFileSync(
      path.join(hardenDir, 'rust', 'src', 'raw.rs'),
      'let s = r#"hello "/*" world"#;\nlet _ = ring::default_provider();\nlet _ = rkyv::access_unchecked_mut::<Msg>(&mut buf);\n'
    );
    fs.writeFileSync(path.join(hardenDir, 'gradle.properties'), '# org.gradle.debug=true\norg.gradle.daemon=true\n');
    const hardenInv = buildInventory(hardenDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      !hardenInv.red_flags.some((rf) => rf.file.includes('/src/debug/')),
      'skips android src/debug/AndroidManifest.xml overlay to avoid debug-variant FPs'
    );
    assert(
      !hardenInv.red_flags.some((rf) => rf.file.endsWith('network_security_config.xml')),
      'handles multiline <debug-overrides> tag in network_security_config.xml with 0 FP'
    );
    assert(
      hardenInv.red_flags.filter((rf) => rf.id === 'android_fileprovider_broad_path').length === 2,
      'detects multiline FileProvider path="./" and empty path=""'
    );
    assert(
      hardenInv.red_flags.some((rf) => rf.file === 'android/app/src/main/AndroidManifest.xml' && rf.id === 'android_cleartext_traffic'),
      'CDATA containing <!-- does not blind subsequent XML attributes in AndroidManifest.xml'
    );
    assert(
      hardenInv.red_flags.filter((rf) => rf.file === 'ios/App/Nested.swift').length === 1 &&
        hardenInv.red_flags.some((rf) => rf.file === 'ios/App/Nested.swift' && rf.line === 6),
      'handles nested Swift block comments and fatalError() with 0 FP while catching os_log interpolation sink'
    );
    assert(
      hardenInv.red_flags.filter((rf) => rf.file === 'android/Nested.kt' && rf.id === 'mobile_weak_aes_ecb').length === 2 &&
        hardenInv.red_flags.filter((rf) => rf.file === 'android/Nested.kt' && rf.id === 'android_dynamic_receiver_exported').length === 2,
      'handles Kotlin nested comments, triple-quote /* non-blinding, ${...} log interpolation, empty-string permission, and 6-arg static registerReceiver'
    );
    assert(
      hardenInv.red_flags.filter((rf) => rf.file === 'lib/Raw.dart').length === 1 &&
        hardenInv.red_flags.some((rf) => rf.file === 'lib/Raw.dart' && rf.id === 'flutter_bad_cert_callback_true' && rf.line === 3),
      'handles Dart raw string trailing //, print() masking, block-body badCertificateCallback TP, and pin-checked block 0 FP'
    );
    assert(
      hardenInv.red_flags.filter((rf) => rf.file === 'src/Views.tsx' && rf.id === 'expo_public_secret_name').length === 2 &&
        hardenInv.red_flags.filter((rf) => rf.file === 'src/Views.tsx' && rf.id === 'rn_webview_allow_file_access').length === 2,
      'closes EXPO_PUBLIC non-secret FPs, ternary allowFileAccess FP, multiline backtick // FP, regex /[/*]/ blinding, JSX https:// truncation, and Prettier multiline JSX shorthand'
    );
    assert(
      hardenInv.red_flags.some((rf) => rf.file === 'rust/src/raw.rs' && rf.id === 'rust_ffi_rustls_ring') &&
        hardenInv.red_flags.some((rf) => rf.file === 'rust/src/raw.rs' && rf.id === 'rust_ffi_rkyv_unchecked'),
      'handles Rust raw string /* non-blinding, imported ring::default_provider(), and rkyv *_unchecked_mut()'
    );

    // Verbatim comment-bearing EXPLOITABLE snippet validation + gradle.properties # comment rejection
    fs.writeFileSync(path.join(hardenDir, 'ios', 'App', 'Snippet.swift'), 'let attr = kSecAttrAccessibleAlways // legacy note\n');
    const verbatimOk = validateFindings(
      mkFinding({
        rule: 'MOB-02',
        location: 'ios/App/Snippet.swift:1',
        code_snippet: 'let attr = kSecAttrAccessibleAlways // legacy note',
      }),
      { rootDir: hardenDir, requireSnippet: true }
    );
    assert(verbatimOk.valid, 'accepts verbatim EXPLOITABLE code_snippet containing trailing inline comment');
    const fabricatedComment = validateFindings(
      mkFinding({
        rule: 'MOB-02',
        location: 'ios/App/Snippet.swift:1',
        code_snippet: 'let attr = kSecAttrAccessibleAlways // fabricated',
      }),
      { rootDir: hardenDir, requireSnippet: true }
    );
    assert(!fabricatedComment.valid, 'rejects EXPLOITABLE code_snippet with fabricated trailing comment');
    const gradleCommentFail = validateFindings(
      mkFinding({ rule: 'MOB-11', location: 'gradle.properties:1' }),
      { rootDir: hardenDir }
    );
    assert(!gradleCommentFail.valid, 'rejects EXPLOITABLE location on # comment line in gradle.properties');

    // Flutter desktop runners excluded from native_ffi; root macOS & Tauri plist excluded from ios; BOM package.json & Gradle catalog KMP detected; domain recommendations emitted
    const flDeskDir = path.join(tmpCov, 'flutter-desk-clean');
    fs.mkdirSync(path.join(flDeskDir, 'lib'), { recursive: true });
    fs.mkdirSync(path.join(flDeskDir, 'windows', 'runner'), { recursive: true });
    fs.mkdirSync(path.join(flDeskDir, 'linux'), { recursive: true });
    fs.writeFileSync(path.join(flDeskDir, 'pubspec.yaml'), 'name: app\ndependencies:\n  flutter:\n    sdk: flutter\n');
    fs.writeFileSync(path.join(flDeskDir, 'lib', 'main.dart'), 'void main() {}\n');
    fs.writeFileSync(path.join(flDeskDir, 'windows', 'CMakeLists.txt'), 'cmake_minimum_required(VERSION 3.14)\n');
    fs.writeFileSync(path.join(flDeskDir, 'windows', 'runner', 'main.cpp'), 'int main() { return 0; }\n');
    fs.writeFileSync(path.join(flDeskDir, 'linux', 'CMakeLists.txt'), 'cmake_minimum_required(VERSION 3.10)\n');
    const flDeskInv = buildInventory(flDeskDir);
    assert(
      flDeskInv.detected_stacks.includes('flutter') && !flDeskInv.detected_stacks.includes('native_ffi'),
      'does not misclassify Flutter desktop windows/linux runner CMake/C++ files as native_ffi'
    );

    const macTauriDir = path.join(tmpCov, 'mac-tauri-clean');
    fs.mkdirSync(path.join(macTauriDir, 'src-tauri'), { recursive: true });
    fs.writeFileSync(path.join(macTauriDir, 'src-tauri', 'tauri.conf.json'), '{"identifier":"com.example.desk"}\n');
    fs.writeFileSync(
      path.join(macTauriDir, 'src-tauri', 'Info.plist'),
      '<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n'
    );
    const macTauriInv = buildInventory(macTauriDir);
    assert(
      !macTauriInv.detected_stacks.includes('ios') && macTauriInv.total_red_flags === 0,
      'excludes desktop src-tauri/Info.plist (outside gen/apple/) from iOS stack and ATS red flags'
    );

    const catalogDomDir = path.join(tmpCov, 'catalog-domain');
    fs.mkdirSync(path.join(catalogDomDir, 'gradle'), { recursive: true });
    fs.mkdirSync(path.join(catalogDomDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(catalogDomDir, 'package.json'), '\uFEFF{"dependencies":{"expo":"^58.0.0"}}\n');
    fs.writeFileSync(
      path.join(catalogDomDir, 'gradle', 'libs.versions.toml'),
      '[plugins]\nkotlinMultiplatform = { id = "org.jetbrains.kotlin.multiplatform", version = "2.1.0" }\n'
    );
    fs.writeFileSync(path.join(catalogDomDir, 'shorebird.yaml'), 'app_id: demo\npatch_verification: strict\n');
    fs.writeFileSync(path.join(catalogDomDir, 'src', 'Vault.kt'), 'val ok = location.isMock()\n// SQLCipher below\nval db = SQLCipher()\n');
    const catalogDomInv = buildInventory(catalogDomDir);
    assert(
      catalogDomInv.detected_stacks.includes('react_native_expo') &&
        catalogDomInv.detected_stacks.includes('kotlin_multiplatform') &&
        catalogDomInv.recommended_resources.includes('resources/domains/mobile-superapp-ota.md') &&
        catalogDomInv.recommended_resources.includes('resources/domains/mobile-offline-enterprise.md') &&
        catalogDomInv.recommended_resources.includes('resources/domains/mobile-fintech-kyc.md'),
      'handles BOM package.json, Gradle libs.versions.toml KMP detection, and emits matching mobile domain recommended_resources'
    );
  } finally {
    fs.rmSync(tmpCov, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ platform: 'mobile', status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node mobile-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--compact] [--include-tests] [--fail-on-red-flags]\n  node mobile-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]\n  node mobile-guard.cjs self-test'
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
      } else if (arg === '--max-entries' || arg.startsWith('--max-entries=')) {
        const nextVal = arg.startsWith('--max-entries=') ? arg.slice('--max-entries='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.startsWith('--max-entries=') && nextVal.startsWith('-'))) {
          console.error('Missing value for --max-entries.');
          process.exit(1);
        }
        if (!/^\d+$/.test(nextVal.trim()) || !Number.isSafeInteger(Number(nextVal.trim()))) {
          console.error('Invalid --max-entries value (expected non-negative integer).');
          process.exit(1);
        }
        maxEntries = Number(nextVal.trim());
      } else if (arg === '--max-red-flags' || arg.startsWith('--max-red-flags=')) {
        const nextVal = arg.startsWith('--max-red-flags=') ? arg.slice('--max-red-flags='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.startsWith('--max-red-flags=') && nextVal.startsWith('-'))) {
          console.error('Missing value for --max-red-flags.');
          process.exit(1);
        }
        if (!/^\d+$/.test(nextVal.trim()) || !Number.isSafeInteger(Number(nextVal.trim()))) {
          console.error('Invalid --max-red-flags value (expected non-negative integer).');
          process.exit(1);
        }
        maxRedFlags = Number(nextVal.trim());
      } else if (arg === '--max-files' || arg.startsWith('--max-files=')) {
        const nextVal = arg.startsWith('--max-files=') ? arg.slice('--max-files='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.startsWith('--max-files=') && nextVal.startsWith('-'))) {
          console.error('Missing value for --max-files.');
          process.exit(1);
        }
        if (!/^\d+$/.test(nextVal.trim()) || !Number.isSafeInteger(Number(nextVal.trim()))) {
          console.error('Invalid --max-files value (expected non-negative integer).');
          process.exit(1);
        }
        maxFiles = Number(nextVal.trim());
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
      } else if (arg === '--root' || arg.startsWith('--root=')) {
        const nextVal = arg.startsWith('--root=') ? arg.slice('--root='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.startsWith('--root=') && nextVal.startsWith('-'))) {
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
  isValidMobileRule,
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
