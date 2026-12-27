/**
 * mobile-guard.cjs (sevia v2.2.0)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency mobile attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node mobile-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]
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
const KMP_GRADLE_RE = /\bkotlin\s*\(\s*["']multiplatform["']\s*\)|org\.jetbrains\.kotlin\.multiplatform|kotlin\.multiplatform|com\.android\.kotlin\.multiplatform\.library/;
const INFO_PLIST_RE = /(?:^|-)Info\.plist$/i;
const IOS_PLIST_CONTENT_RE = /<key>\s*(?:LSRequiresIPhoneOS|UIRequiredDeviceCapabilities|UILaunchStoryboardName)\s*<\/key>/i;
const MACOS_PLIST_CONTENT_RE = /<key>\s*(?:LSMinimumSystemVersion|NSMainNibFile|NSPrincipalClass)\s*<\/key>/i;
const RES_XML_RE = /(?:^|\/)res\/xml(?:-[a-z0-9-]+)?\/[^/]+\.xml$/i;
const MACOS_PATH_RE = /(?:^|\/)macos\//i;
const TEST_DIR_RE =
  /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|androidTest|androidTestDebug|testFixtures|integration_test|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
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
    regex: /\b(?:AsyncStorage|SharedPreferences|EncryptedSharedPreferences|UserDefaults|FlutterSecureStorage|SecureStore|MMKV|Hive|GetStorage|HydratedBloc|AndroidKeyStore|SecItemAdd|kSecAttrAccessible|FileProtectionType|UIPasteboard|SQLCipher|KeychainSettings|RestrictionsManager|Cipher\.getInstance|keychain-access-groups)\b|\bPRAGMA\s+key\b/i,
  },
  {
    type: 'mobile_network_or_tls',
    regex: /\b(?:usesCleartextTraffic|networkSecurityConfig|certificateTransparency|NSAppTransportSecurity|NSAllowsArbitraryLoads|NSAllowsArbitraryLoadsInWebContent|NSExceptionAllowsInsecureHTTPLoads|NSPinnedDomains|badCertificateCallback|ServerTrustAuthResponseAction|X509TrustManager|onReceivedSslError|danger_accept_invalid_certs|danger_accept_invalid_hostnames|CertificatePinner|CapacitorHttp|allowNavigation|allowMixedContent)\b|ktor\.client\.engine\.cio/,
  },
  {
    type: 'mobile_webview_or_deeplink',
    regex: /\b(?:WebView|WKWebView|InAppWebView|originWhitelist|allowFileAccess|allowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs|setWebContentsDebuggingEnabled|injectedJavaScriptObject|JavascriptInterface|addWebMessageListener|WebViewAssetLoader|onShouldStartLoadWithRequest|shouldOverrideUrlLoading|ASWebAuthenticationSession|AuthTabIntent|CustomTabsIntent|CFBundleURLTypes|intent-filter|trustedOrigins|limitsNavigationsToAppBoundDomains|convertFileSrc|CapacitorPlugin)\b|@PluginMethod\b|_capacitor_http_interceptor_/,
  },
  {
    type: 'mobile_ipc_or_biometric',
    regex: /\b(?:android:exported|android:allowBackup|BroadcastReceiver|registerReceiver|RECEIVER_EXPORTED|PendingIntent|ContentProvider|FileProvider|OpenableColumns\.DISPLAY_NAME|IntentSanitizer|removeLaunchSecurityProtection|CredentialManager|AppIntent|authenticationPolicy|BiometricPrompt|LAContext|CryptoObject|FLAG_SECURE|PlayIntegrity|StandardIntegrityManager|DCAppAttestService|UNNotificationServiceExtension|FirebaseMessaging|NfcAdapter|ACTION_NDEF_DISCOVERED|BluetoothGatt|isSimulatedBySoftware|CoreML|MLModel|LiteRT)\b|\.isMock\s*\(\s*\)/,
  },
  {
    type: 'mobile_native_ffi',
    regex: /extern\s+"C"|\bJava_[A-Za-z0-9_]+|\b(?:JNI_OnLoad|bincode::deserialize(?:_from)?|flutter_rust_bridge|uniffi|DexClassLoader|PathClassLoader|System\.load(?:Library)?|rustls::crypto::ring|minifyEnabled|isMinifyEnabled|signingConfig|patch_signing_public_key)\b|\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked\b/,
  },
];

const ANDROID_DEBUG_VARIANT_RES_RE = /(?:^|\/)src\/debug\/res\//i;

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
    matchFile: (_ext, base, posixRel) =>
      !ANDROID_DEBUG_VARIANT_RES_RE.test(posixRel) && (base === 'network_security_config.xml' || RES_XML_RE.test(posixRel)),
    regex: /\bcleartextTrafficPermitted\s*=\s*["']true["']/,
    message: 'Android network_security_config permits cleartext HTTP traffic (cleartextTrafficPermitted="true")',
  },
  {
    id: 'android_nsc_ct_disabled',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) =>
      !ANDROID_DEBUG_VARIANT_RES_RE.test(posixRel) && (base === 'network_security_config.xml' || RES_XML_RE.test(posixRel)),
    regex: /\benabled\s*=\s*["']false["']/i,
    customCheck: (lines, idx, match, ext, base) => checkAndroidNscCtDisabled(lines, idx, match, ext, base),
    message: 'Android network_security_config disables Certificate Transparency (<certificateTransparency enabled="false">; keep CT enabled in release builds)',
  },
  {
    id: 'android_nsc_user_certs_release',
    rule: 'MOB-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) =>
      !ANDROID_DEBUG_VARIANT_RES_RE.test(posixRel) && (base === 'network_security_config.xml' || RES_XML_RE.test(posixRel)),
    regex: /\bsrc\s*=\s*["']user["']/i,
    customCheck: (lines, idx, match, ext, base) => checkAndroidNscUserCertOutsideDebug(lines, idx, match, ext, base),
    message: 'Android network_security_config trusts user-installed CAs (<certificates src="user">) outside <debug-overrides> (enables MitM in release builds)',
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
    regex: /originWhitelist\s*(?:=\s*\{|:)\s*\[/,
    nextCodeRegex: /['"]\*['"]/,
    lookaheadStopRegex: /\]/,
    lookaheadMaxLines: 12,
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
  {
    id: 'android_allow_backup_true',
    rule: 'MOB-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'AndroidManifest.xml',
    regex: /\bandroid:allowBackup\s*=\s*["']true["']/,
    customCheck: (lines, idx, match, ext, base) => checkAndroidAllowBackupTrue(lines, idx, match, ext, base),
    message: 'AndroidManifest sets android:allowBackup="true" without android:dataExtractionRules or android:fullBackupContent exclusions',
  },
  {
    id: 'android_exported_unguarded_component',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'AndroidManifest.xml',
    regex: /\bandroid:exported\s*=\s*["']true["']/,
    customCheck: (lines, idx, match, ext, base) => checkAndroidExportedUnguarded(lines, idx, match, ext, base),
    message: 'AndroidManifest exports <service>, <receiver>, or <provider> (android:exported="true") without android:permission protection',
  },
  {
    id: 'capacitor_insecure_server_config',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => CAPACITOR_CONFIG_RE.test(base),
    regex: /(?:"cleartext"|'cleartext'|\bcleartext)\s*:\s*true\b|(?:"allowMixedContent"|'allowMixedContent'|\ballowMixedContent)\s*:\s*true\b|(?:"allowNavigation"|'allowNavigation'|\ballowNavigation)\s*:\s*\[/,
    customCheck: (lines, idx, match, ext, base) => checkCapacitorInsecureConfig(lines, idx, match, ext, base),
    message: 'Capacitor config enables insecure WebView server setting (cleartext: true, allowMixedContent: true, or wildcard allowNavigation; MOB-03/MOB-05)',
  },
  {
    id: 'android_dynamic_receiver_exported',
    rule: 'MOB-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bRECEIVER_EXPORTED\b/,
    customCheck: (lines, idx, match, ext, base) => checkAndroidDynamicReceiverExported(lines, idx, match, ext, base),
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
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /\bCipher\.getInstance\s*\(\s*"AES(?:\/ECB(?:\/[^"]*)?)?"\s*(?:,|\))/i,
    message: 'Android Cipher.getInstance uses AES/ECB or bare "AES" (defaults to ECB without integrity; use AES/GCM/NoPadding)',
  },
  {
    id: 'android_webview_allow_content_access',
    rule: 'MOB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.kt' || ext === '.java',
    regex: /(?:setAllowContentAccess\s*\(\s*true\s*\)|\ballowContentAccess\s*=\s*true\b)/,
    message: 'Android WebView explicitly enables content:// provider access (setAllowContentAccess(true); disable unless required and restricted)',
  },
  {
    id: 'ios_entitlements_get_task_allow',
    rule: 'MOB-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, _base, posixRel) => ext === '.entitlements' && !MACOS_PATH_RE.test(posixRel),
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
      /(?:"NSAllowsArbitraryLoads"|'NSAllowsArbitraryLoads'|\bNSAllowsArbitraryLoads)\s*:\s*true\b|(?:"usesCleartextTraffic"|'usesCleartextTraffic'|\busesCleartextTraffic)\s*:\s*true\b/,
    message: 'Expo CNG app.json/app.config enables NSAllowsArbitraryLoads or usesCleartextTraffic (disables iOS ATS or Android cleartext protection)',
  },
];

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
  'android.intent.action.TIME_SET',
  'android.intent.action.TIMEZONE_CHANGED',
  'android.intent.action.LOCALE_CHANGED',
  'android.intent.action.ACTION_POWER_CONNECTED',
  'android.intent.action.ACTION_POWER_DISCONNECTED',
  'android.intent.action.ACTION_SHUTDOWN',
  'android.intent.action.REBOOT',
  'android.app.action.DEVICE_ADMIN_ENABLED',
]);

function findEnclosingXmlStartTag(lines, idx, attrCol, ext, base, maxBack = 25, maxFwd = 25) {
  const startLine = Math.max(0, idx - maxBack);
  const endLine = Math.min(lines.length - 1, idx + maxFwd);
  const parts = [];
  let targetPos = 0;
  for (let k = startLine; k <= endLine; k++) {
    const clean = lines[k].length > MAX_LINE_LENGTH ? '' : stripInlineComment(lines[k], ext, base);
    if (k < idx) targetPos += clean.length + 1;
    else if (k === idx) targetPos += attrCol;
    parts.push(clean);
  }
  const win = parts.join('\n');
  let quote = null;
  let tagStart = -1;
  for (let i = 0; i < targetPos && i < win.length; i++) {
    const ch = win[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '<') {
      const next = win[i + 1];
      if (next && /[A-Za-z_]/.test(next)) tagStart = i;
      else tagStart = -1;
    } else if (ch === '>') {
      tagStart = -1;
    }
  }
  if (tagStart < 0) return null;
  let tagEnd = -1;
  for (let i = targetPos; i < win.length; i++) {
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
      tagEnd = i;
      break;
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
  };
}

function checkAndroidAllowBackupTrue(lines, idx, match, ext, base) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base);
  if (!tag || tag.tagName !== 'application') return false;
  if (/\bandroid:(?:dataExtractionRules|fullBackupContent)\s*=\s*["'][^"']+["']/.test(tag.tagText)) {
    return false;
  }
  return true;
}

function checkAndroidNscCtDisabled(lines, idx, match, ext, base) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base);
  return Boolean(tag && tag.tagName === 'certificateTransparency');
}

function lastRegexMatchIndex(text, re) {
  let last = -1;
  let m;
  while ((m = re.exec(text)) !== null) last = m.index;
  return last;
}

function checkAndroidNscUserCertOutsideDebug(lines, idx, match, ext, base) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base);
  if (!tag || tag.tagName !== 'certificates') return false;
  for (let k = idx; k >= 0; k--) {
    if (lines[k].length > MAX_LINE_LENGTH) continue;
    const raw = stripInlineComment(lines[k], ext, base);
    const segment = k === idx ? raw.slice(0, match.index) : raw;
    const lastOpen = lastRegexMatchIndex(segment, /<debug-overrides(?:\s[^>]*)?(?<!\/)>/gi);
    const lastClose = lastRegexMatchIndex(segment, /<\/debug-overrides\s*>/gi);
    if (lastOpen >= 0 || lastClose >= 0) {
      return lastClose > lastOpen;
    }
  }
  return true;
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

function checkAndroidDynamicReceiverExported(lines, idx, match, ext, base) {
  const startLine = Math.max(0, idx - 8);
  const endLine = Math.min(lines.length - 1, idx + 2);
  const parts = [];
  let targetPos = 0;
  for (let k = startLine; k <= endLine; k++) {
    const clean = lines[k].length > MAX_LINE_LENGTH ? '' : stripInlineComment(lines[k], ext, base);
    if (k < idx) targetPos += clean.length + 1;
    else if (k === idx) targetPos += match.index;
    parts.push(clean);
  }
  const win = parts.join('\n');
  const before = win.slice(0, targetPos);
  const callRe = /\b(ContextCompat\s*\.\s*)?registerReceiver\s*\(/g;
  let lastCall = null;
  let m;
  while ((m = callRe.exec(before)) !== null) {
    lastCall = { isCompat: Boolean(m[1]), openParen: m.index + m[0].length - 1 };
  }
  if (!lastCall) return false;
  let depth = 0;
  let quote = null;
  let escaped = false;
  let closeParen = -1;
  for (let i = lastCall.openParen; i < win.length; i++) {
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
  const argsSlice = closeParen >= 0 ? win.slice(lastCall.openParen + 1, closeParen) : win.slice(lastCall.openParen + 1);
  if (/\bbroadcastPermission\s*=\s*(?!null\b)/.test(argsSlice)) return false;
  const args = splitTopLevelCallArgs(argsSlice);
  const permIdx = lastCall.isCompat ? 3 : 2;
  const guardedLen = lastCall.isCompat ? 6 : 5;
  if (args.length >= guardedLen) {
    const permArg = args[permIdx] || '';
    if (permArg && permArg !== 'null') return false;
  }
  return true;
}

function checkAndroidExportedUnguarded(lines, idx, match, ext, base) {
  const tag = findEnclosingXmlStartTag(lines, idx, match.index, ext, base, 25, 45);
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
    const actionRe = /<action\b[^>]*\bandroid:name\s*=\s*["']([^"']+)["']/g;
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

function checkCapacitorInsecureConfig(lines, idx, match, ext, base) {
  if (!match[0].endsWith('[')) return true;
  return matchesCodeLookahead(
    lines,
    idx,
    match,
    {
      nextCodeRegex: /['"](?:\*|\*:\/\/\*|https?:\/\/\*{1,2})['"]/,
      lookaheadStopRegex: /\]/,
      lookaheadMaxLines: 12,
    },
    ext,
    base
  );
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

function stripInlineComment(lineText, ext, base = '') {
  if (ext === '.bat' || ext === '.cmd') {
    const trimmed = lineText.trim();
    return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed) ? '' : lineText;
  }
  if (
    ext === '.sh' ||
    ext === '.bash' ||
    ext === '.ps1' ||
    base.startsWith('.env') ||
    base === 'pubspec.yaml' ||
    base === 'shorebird.yaml' ||
    base === 'CMakeLists.txt'
  ) {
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
      if (ch === '#') return lineText.slice(0, i);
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
  let escaped = false;
  const supportsJsRegex = JS_TS_EXTS.has(ext);
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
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
      return lineText;
    }
    if (!inXmlComment && !lineText.includes('<!--')) return lineText;
    const out = [];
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
      if (lineText.startsWith('<!--', i)) {
        inXmlComment = true;
        i += 4;
        continue;
      }
      out.push(lineText[i]);
      i++;
    }
    return out.join('');
  });
}

function maskMultilineBlockComments(lines, ext) {
  let inBlock = false;
  let inBacktick = false;
  const supportsBacktick = BACKTICK_MULTILINE_EXTS.has(ext);
  return lines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (inBlock) {
        const end = lineText.indexOf('*/');
        if (end >= 0) {
          inBlock = false;
          return lineText.slice(end + 2);
        }
        return '';
      }
      if (inBacktick && lineText.includes('`')) inBacktick = false;
      return lineText;
    }
    if (!inBlock && !inBacktick && !lineText.includes('/*') && !(supportsBacktick && lineText.includes('`'))) {
      return lineText;
    }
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
      if (inBacktick) {
        out.push(ch);
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '`') inBacktick = false;
        continue;
      }
      if (quote) {
        out.push(ch);
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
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

function maskFileComments(rawLines, ext) {
  if (XML_COMMENT_EXTS.has(ext)) return maskMultilineXmlComments(rawLines);
  if (C_STYLE_COMMENT_EXTS.has(ext)) return maskMultilineBlockComments(rawLines, ext);
  return rawLines;
}

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (ext === '.bat' || ext === '.cmd') return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed);
  if (
    ext === '.sh' ||
    ext === '.bash' ||
    ext === '.ps1' ||
    base.startsWith('.env') ||
    base === 'pubspec.yaml' ||
    base === 'shorebird.yaml' ||
    base === 'CMakeLists.txt'
  ) {
    return trimmed.startsWith('#');
  }
  if (XML_COMMENT_EXTS.has(ext)) {
    return trimmed.startsWith('<!--') && !stripInlineComment(trimmed, ext, base).trim();
  }
  if (trimmed.startsWith('//')) return true;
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

  for (let look = idx + 1; look < Math.min(lines.length, idx + 6); look++) {
    if (lines[look].length > MAX_LINE_LENGTH) continue;
    const candidate = stripInlineComment(lines[look], ext, base).trim();
    if (!candidate || isCommentLine(lines[look], ext, base)) continue;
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

function buildCoverageReport(tracker, allFiles, { filesTruncated = false, skippedOverlongLines = 0, rootDir = null } = {}) {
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

function isMacosPlistContent(raw) {
  return Boolean(raw && MACOS_PLIST_CONTENT_RE.test(raw) && !IOS_PLIST_CONTENT_RE.test(raw));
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
  let hasKmpGradle = false;
  if (!hasKmpDirs) {
    for (const gradlePath of files.filter((f) => GRADLE_FILE_RE.test(path.basename(f)))) {
      const raw = fileCache.get(gradlePath) ?? safeReadText(gradlePath);
      if (raw !== null) fileCache.set(gradlePath, raw);
      if (raw && KMP_GRADLE_RE.test(raw)) {
        hasKmpGradle = true;
        break;
      }
    }
  }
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
    ((INFO_PLIST_RE.test(base) || base === 'PrivacyInfo.xcprivacy' || base.toLowerCase().endsWith('.entitlements')) &&
      !MACOS_PATH_RE.test(posixRel)) ||
    GRADLE_FILE_RE.test(base) ||
    base === 'eas.json' ||
    base === 'pubspec.yaml' ||
    base === 'shorebird.yaml' ||
    base === 'CMakeLists.txt' ||
    CAPACITOR_CONFIG_RE.test(base) ||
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

function computeRecommendedResources(stacks) {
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
  /(?:\b(?:throw\s+new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|raise\s+(?:[A-Za-z_][A-Za-z0-9_.]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|(?:Error|Exception|TypeError|RangeError|SyntaxError|ReferenceError|URIError|EvalError|AggregateError|AssertionError|SecurityException|IllegalArgumentException|IllegalStateException|RuntimeException|InvalidOperationException|ArgumentException|ValueError|RuntimeError|PermissionError)|console\.(?:log|info|warn|error|debug|trace|assert)|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|panic|print|println|printf)|fmt\.(?:Errorf|Print|Println|Printf)|errors\.(?:New|Errorf)|Log\.(?:v|d|i|w|e|wtf)|os_log|NSLog|debugPrint)|(?:\b(?:panic|eprintln|println|anyhow|bail)!))\s*\(/g;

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
          const isPyFString =
            isPy &&
            pos > 0 &&
            /(?:^|[^A-Za-z0-9_])(?:[rRuUbB]?[fF]|[fF][rR])$/.test(lineText.slice(Math.max(0, pos - 3), pos));
          let j = pos + 1;
          let pyBrace = 0;
          while (j < lineText.length) {
            const c = lineText[j];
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
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));
    const safeRel = sanitizeOutputPath(posixRel);
    const isTestFile = !includeTests && isTestOrFixturePath(posixRel, base);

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

    if (!isTestFile && isMobileManifest(base, posixRel, filePath, fileCache)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['mobile_manifest_or_config'] });
    } else if (!isTestFile && isSensitiveCredentialFile(ext, base)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
    }

    const isCrossOsMacApple = MACOS_PATH_RE.test(posixRel) && APPLE_MOBILE_EXTS.has(ext);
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
    const codeLines = maskDiagnosticLines(
      lines.map((lineText) => {
        if (lineText.length > MAX_LINE_LENGTH) return '';
        return isCommentLine(lineText, ext, base) ? '' : stripInlineComment(lineText, ext, base);
      }),
      ext
    );
    lines.forEach((lineText, idx) => {
      if (lineText.length > MAX_LINE_LENGTH) {
        skippedOverlongLines++;
        return;
      }
      const cleanLine = codeLines[idx];
      if (!cleanLine.trim()) return;

      if (scanCode) {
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
          const matchFlags = rf.regex.flags.includes('g') ? rf.regex.flags : `${rf.regex.flags}g`;
          const lineRe = new RegExp(rf.regex.source, matchFlags);
          let matchedRule = false;
          let match;
          while ((match = lineRe.exec(cleanLine)) !== null) {
            if (
              (!rf.customCheck || rf.customCheck(lines, idx, match, ext, base)) &&
              (!rf.nextLineRegex || matchesNextLine(lines, idx, match, rf.nextLineRegex, ext, base)) &&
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

  const truncated = maxEntries > 0 && entryPoints.length > maxEntries;
  const returned = truncated ? selectPrioritizedEntries(entryPoints, maxEntries) : entryPoints;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? selectPrioritizedRedFlags(redFlags, maxRedFlags) : redFlags;

  return {
    platform: 'mobile',
    paths_are_untrusted_data: true,
    target: sanitizeOutputPath(resolvedRoot),
    detected_stacks: stacks,
    recommended_resources: computeRecommendedResources(stacks),
    total_files_walked: allFiles.length,
    total_files_scanned: coverageTracker.scannedFiles,
    coverage: buildCoverageReport(coverageTracker, allFiles, { filesTruncated, skippedOverlongLines, rootDir: resolvedRoot }),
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
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  if (realTarget !== realRoot && !realTarget.startsWith(rootPrefix)) {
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
    const sourceSlice =
      options.rejectCommentLine && cached.maskedLines !== null
        ? cached.maskedLines.slice(startIdx, endIdx + 1)
        : cached.rawLines.slice(startIdx, endIdx + 1);
    const comparableSlice = options.rejectCommentLine
      ? sourceSlice.map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
      : sourceSlice;
    const windowNorm = comparableSlice.join('\n').trim().replace(/\s+/g, ' ');
    const snippetNorm = snippetTrimmed.replace(/\s+/g, ' ');
    if (!windowNorm.includes(snippetNorm)) {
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
    assert(inv.total_red_flags === 36, `expected exact 36 red_flags (got ${inv.total_red_flags})`);
    assert(inv.red_flags_skipped_test_files === 4, `skips all 4 mobile test files by default (got ${inv.red_flags_skipped_test_files})`);
    assert(invWithTests.total_red_flags === 40, `scans all 4 test files when includeTests=true (got ${invWithTests.total_red_flags})`);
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
  } finally {
    fs.rmSync(tmpCov, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ platform: 'mobile', status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node mobile-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--include-tests] [--fail-on-red-flags]\n  node mobile-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]\n  node mobile-guard.cjs self-test'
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
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, maxFiles, includeTests });
    console.log(JSON.stringify(result, null, 2));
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
        if (nextVal === undefined || nextVal.startsWith('-')) {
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
