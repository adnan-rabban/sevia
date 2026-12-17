/**
 * desktop-guard.cjs (sevia v1.4.2)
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
  '.rs',
  '.cs',
  '.c',
  '.cpp',
  '.h',
  '.hpp',
  '.swift',
  '.m',
  '.mm',
  '.go',
  '.dart',
  '.entitlements',
  '.plist',
  '.policy',
  '.desktop',
  '.manifest',
  '.nsi',
  '.wxs',
]);

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const C_STYLE_COMMENT_EXTS = new Set([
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
  '.h',
  '.hpp',
  '.swift',
  '.m',
  '.mm',
  '.go',
  '.dart',
]);
const NATIVE_WIN_EXTS = new Set(['.c', '.cpp', '.h', '.hpp', '.cs', '.rs']);
const APPLE_DESKTOP_EXTS = new Set(['.entitlements', '.plist', '.swift', '.m', '.mm']);
const XML_COMMENT_EXTS = new Set(['.entitlements', '.plist', '.policy', '.manifest', '.wxs', '.wixproj']);
const HASH_COMMENT_EXTS = new Set(['.yml', '.yaml']);
const FLATPAK_MANIFEST_RE = /(?:^|\/)flatpak\/.+\.(?:json|ya?ml)$|flatpak[^/]*\.(?:json|ya?ml)$/i;
const TAURI_CONF_RE = /^tauri(?:\.[a-z0-9_-]+)?\.conf\.json5?$/i;
const TAURI_CAP_RE = /(?:^|\/)capabilities\/.+\.json$/i;
const IOS_PATH_RE = /(?:^|\/)(?:ios|src-tauri\/gen\/apple)\//i;
const WIN_MANIFEST_CONTENT_RE = /(?:requestedExecutionLevel|schemas-microsoft-com:asm|<assembly\b)/i;
const CSPROJ_DESKTOP_RE = /<(?:UseWPF|UseWinUI|UseWindowsForms)>\s*true\s*<\/(?:UseWPF|UseWinUI|UseWindowsForms)>/i;
const IOS_PLIST_CONTENT_RE = /<key>\s*(?:LSRequiresIPhoneOS|UIRequiredDeviceCapabilities|UILaunchStoryboardName)\s*<\/key>/i;
const MACOS_PLIST_CONTENT_RE = /<key>\s*(?:LSMinimumSystemVersion|NSMainNibFile|NSPrincipalClass)\s*<\/key>/i;
const ELECTRON_CONTEXT_RE = /\b(?:BrowserWindow|WebContentsView|webPreferences|electron|webviewTag|contextIsolation|nodeIntegration)\b/;
const TEST_DIR_RE = /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const XCODE_TEST_DIR_RE = /(?:^|\/)[^/]+(?:Tests|UITests)(?:\/|$)/;
const TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|_test\.(?:rs|go)$|(?:Test|Tests)\.(?:cs|swift)$)/;

const RED_FLAGS_NOTE =
  'Heuristic single-line/plist-key/bounded-lookahead pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for AST/taint SAST or desktop binary/entitlement inspection.';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'desktop_ipc_or_preload',
    regex: /\b(?:ipcMain\.(?:handle|handleOnce|on|once)|ipcRenderer\.(?:invoke|send|sendSync|postMessage|on|once)|contextBridge\.exposeInMainWorld|senderFrame|executeJavaScript|NSXPCConnection|setCodeSigningRequirement|LOCAL_PEERTOKEN|LOCAL_PEERPID|NSDistributedNotificationCenter|CreateNamedPipe[AW]?|SO_PEERCRED|AddHostObjectToScript|SetVirtualHostNameToFolderMapping|WKScriptMessageHandler|with_ipc_handler|with_custom_protocol|register_(?:asynchronous_)?uri_scheme_protocol|TcpListener::bind|BinaryFormatter|TypeNameHandling|XamlReader\.Load|UseShellExecute|bincode::deserialize)\b|#\[tauri::command\]|\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked\b/,
  },
  {
    type: 'desktop_webview_or_window',
    regex: /\b(?:BrowserWindow|WebContentsView|nodeIntegration|contextIsolation|webSecurity|webviewTag|commandLineSwitches|appendSwitch|appendArgument|onHeadersReceived|will-navigate|will-redirect|will-attach-webview|setWindowOpenHandler|setPermissionRequestHandler|setPermissionCheckHandler|setCertificateVerifyProc|certificate-error|WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS|WEBVIEW2_BROWSER_EXECUTABLE_FOLDER|WEBVIEW2_USER_DATA_FOLDER|WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS|CoreWebView2|assetProtocol|withGlobalTauri|scopeRedirects|WebViewBuilder|with_navigation_handler|with_new_window_req_handler|with_devtools|eframe::run_native)\b/,
  },
  {
    type: 'desktop_credential_or_storage',
    regex: /\b(?:safeStorage|getSelectedStorageBackend|CryptProtectData|ProtectedData\.Protect|CRYPTPROTECT_LOCAL_MACHINE|DataProtectionScope|SecItemAdd|SecItemCopyMatching|kSecUseDataProtectionKeychain|kSecAttrAccessible|plugin-store|tauri_plugin_store|keyring::Entry|arboard::Clipboard|PR_SET_DUMPABLE|ExcludeClipboardContentFromMonitorProcessing|ConcealedType|WDA_EXCLUDEFROMCAPTURE)\b/,
  },
  {
    type: 'desktop_protocol_or_updater',
    regex: /\b(?:protocol\.handle|protocol\.registerSource|setAsDefaultProtocolClient|shell\.openExternal|shell\.openPath|ShellExecute(?:Ex)?[AW]?|NSWorkspace\.shared\.open|setSavePath|xdg-open|second-instance|open-url|moveToApplicationsFolder|setLoginItemSettings|autoUpdater|electron-updater|updateManifestPublicKey|allowDowngrades|dangerousInsecureTransportProtocol|SUFeedURL|SUPublicEDKey|LSFileQuarantineEnabled|open::that(?:_detached)?|webbrowser::open|self_update::backends|(?:astral_)?tokio_tar::Archive|ZipArchive::extract|ZipStreamReader::extract)\b/,
  },
  {
    type: 'desktop_os_sandbox_or_privilege',
    regex: /\b(?:FuseV1Options|EnableEmbeddedAsarIntegrityValidation|SetDefaultDllDirectories|LOAD_LIBRARY_SEARCH_SYSTEM32|ProcessImageLoadPolicy|FILE_FLAG_OPEN_REPARSE_POINT|GetFinalPathNameByHandleW|ImpersonateLoggedOnUser|SetWindowDisplayAffinity|SMAppService|SMJobBless|com\.apple\.security\.|allow_any|allow_inactive|libloading::Library::new|wasmtime::Engine|cap_std::fs::Dir|Command::new)\b/,
  },
];

const RED_FLAG_RULES = [
  {
    id: 'electron_node_integration',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\bnodeIntegration(?:InWorker|InSubFrames)?\s*:\s*true\b/,
    message: 'Electron renderer enables nodeIntegration/nodeIntegrationInWorker/nodeIntegrationInSubFrames (must be false)',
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
    requiresElectronContext: true,
    regex: /\bsandbox\s*:\s*false\b/,
    message: 'Electron disables Chromium renderer sandbox (must be true in webPreferences)',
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
    id: 'electron_webprefs_command_line_switches',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    requiresElectronContext: true,
    regex: /\bcommandLineSwitches\s*:/,
    message: 'Electron webPreferences sets undocumented commandLineSwitches (CVE-2026-34769 renderer sandbox risk)',
  },
  {
    id: 'electron_insecure_cli_switch',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\b(?:appendSwitch|appendArgument)\s*\(\s*['"](?:--)?(?:ignore-certificate-errors|no-sandbox|disable-web-security|allow-running-insecure-content|remote-debugging-port(?:=\d+)?)['"]/,
    message: 'Electron appends security-weakening Chromium command-line switch/argument',
  },
  {
    id: 'electron_insecure_fuse',
    rule: 'DSK-13',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /FuseV1Options\.(?:RunAsNode|EnableNodeOptionsEnvironmentVariable|EnableNodeCliInspectArguments|GrantFileProtocolExtraPrivileges)\s*\]\s*:\s*true\b|FuseV1Options\.(?:EnableEmbeddedAsarIntegrityValidation|OnlyLoadAppFromAsar|EnableCookieEncryption)\s*\]\s*:\s*false\b/,
    message: 'Electron production Fuse config weakens binary/ASAR/cookie isolation (flip RunAsNode/NodeOptions/CliInspect/GrantFileProtocol false and ASAR/CookieEncryption fuses true)',
  },
  {
    id: 'electron_cert_error_bypass',
    rule: 'DSK-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /['"]certificate-error['"]/,
    codeLookaheadRegex: /\b(?:cb|callback)\s*\(\s*true\s*\)/,
    message: 'Electron certificate-error handler approves untrusted TLS certificate (verify dev-only !app.isPackaged guard in Pass 2)',
  },
  {
    id: 'tauri_csp_null',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /"csp"\s*:\s*null\b/,
    message: 'Tauri disables Content-Security-Policy ("csp": null)',
  },
  {
    id: 'tauri_csp_data_blob_script',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /"csp"\s*:\s*"[^"]*"|"(?:script-src|default-src)"\s*:\s*(?:"[^"]*"|\[)/i,
    customCheck: (codeLines, idx, match) => checkTauriCspDataBlob(codeLines, idx, match),
    message: 'Tauri CSP script-src (or default-src fallback) includes data: or blob:, bypassing automatic CSP nonce hardening (CVE-2026-95626)',
  },
  {
    id: 'tauri_disable_asset_csp',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /"dangerousDisableAssetCspModification"\s*:\s*true\b/,
    message: 'Tauri disables asset CSP modification protection',
  },
  {
    id: 'tauri_updater_insecure_http',
    rule: 'DSK-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /"dangerousInsecureTransportProtocol"\s*:\s*true\b/,
    message: 'Tauri updater permits insecure HTTP transport protocol',
  },
  {
    id: 'tauri_wildcard_asset_scope',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => TAURI_CONF_RE.test(base),
    regex: /"scope"\s*:\s*\[/,
    codeLookaheadRegex: /"\*\*"/,
    lookaheadStopRegex: /\]/,
    lookaheadMaxLines: 12,
    message: 'Tauri assetProtocol/fs scope uses unrestricted wildcard "**"',
  },
  {
    id: 'tauri_capability_wildcard_scope',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => TAURI_CAP_RE.test(posixRel),
    regex: /"(?:path|url)"\s*:\s*"(?:\*\*|\*(?::\/\/\*{1,2})?|http:\/\/\*{1,2}|https:\/\/\*)"|"(?:shell:allow-open|fs:allow-read-file-all|fs:allow-write-file-all)"|(?:^|[\[,]\s*)"(?:\*\*|http:\/\/\*{1,2}|https:\/\/\*)"/,
    customCheck: (codeLines, idx, match) => checkTauriCapabilityWildcard(codeLines, idx, match),
    message: 'Tauri capability grants wildcard filesystem/URL scope or legacy shell:allow-open (use narrow paths and tauri-plugin-opener)',
  },
  {
    id: 'tauri_capability_shell_interpreter',
    rule: 'DSK-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => TAURI_CAP_RE.test(posixRel),
    regex: /"cmd"\s*:\s*"(?:\/bin\/|\/usr\/bin\/|[A-Za-z]:\\\\(?:Windows\\\\System32\\\\(?:WindowsPowerShell\\\\v1\.0\\\\)?)?)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|python3?(?:\.exe)?|node(?:\.exe)?)"/i,
    message: 'Tauri capability exposes generic shell/script interpreter via shell:allow-execute (CVE-2026-17497)',
  },
  {
    id: 'tauri_updater_allow_downgrades',
    rule: 'DSK-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\ballowDowngrades\s*(?::|=(?!=))\s*true\b/,
    message: 'Updater config enables allowDowngrades (CVE-2026-95624 rollback risk)',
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
    regex: /\bDangerousAcceptAnyServerCertificateValidator\b/,
    message: '.NET desktop HTTP client disables TLS certificate validation',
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
    regex: /<key>\s*NSAllowsArbitraryLoads\s*<\/key>/i,
    nextLineRegex: /<true\s*\/>/i,
    message: 'macOS Info.plist disables App Transport Security (NSAllowsArbitraryLoads = true)',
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
    matchFile: (_ext, _base, posixRel) => FLATPAK_MANIFEST_RE.test(posixRel),
    regex: /--(?:filesystem=(?:host(?:-os|-etc)?|home|xdg-config(?:\/autostart)?)|socket=(?:session|system)-bus|allow=devel|device=all|talk-name=org\.freedesktop\.(?:Flatpak|systemd1|secrets))\b/,
    message: 'Flatpak manifest opens broad sandbox escape or keyring hole (prefer XDG Desktop Portals)',
  },
  {
    id: 'linux_snap_classic_confinement',
    rule: 'DSK-14',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base === 'snapcraft.yaml',
    regex: /^\s*confinement\s*:\s*["']?classic["']?(?:\s|$)/,
    message: 'Snapcraft manifest uses classic confinement (disables Snap sandbox)',
  },
  {
    id: 'linux_polkit_allow_any_yes',
    rule: 'DSK-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.policy',
    regex: /<allow_(?:any|inactive)>\s*yes\s*<\/allow_(?:any|inactive)>/,
    message: 'Polkit policy grants privileged action without auth (<allow_any>/<allow_inactive> yes)',
  },
  {
    id: 'linux_desktop_exec_unsafe',
    rule: 'DSK-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.desktop',
    regex: /^\s*Exec\s*=.*(?:--no-sandbox|\b(?:sh|bash)\s+-c\b.*%[uUfF]|"%[uUfF]")/,
    message: 'Linux .desktop Exec disables sandbox, wraps URI field code in shell, or quotes %u/%f field code',
  },
  {
    id: 'linux_webkit_disable_sandbox',
    rule: 'DSK-14',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base, posixRel) => CODE_EXTS.has(ext) || FLATPAK_MANIFEST_RE.test(posixRel) || base === 'snapcraft.yaml',
    regex: /\bWEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS\b/,
    message: 'Disables WebKitGTK renderer sandbox via WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS',
  },
  {
    id: 'desktop_loopback_bind_all_interfaces',
    rule: 'DSK-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs' || JS_TS_EXTS.has(ext),
    requiresElectronContext: true,
    regex: /\b(?:TcpListener::bind|Server::http)\s*\(\s*"0\.0\.0\.0:|\.listen\s*\([^)\n]*['"]0\.0\.0\.0['"]/,
    message: 'Desktop local helper/OAuth server binds to 0.0.0.0 instead of loopback 127.0.0.1 / ::1',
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
    regex: /\bCommand::new\s*\(\s*"(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)"\s*\)/i,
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
    regex: /\brkyv::(?:[a-z_]+::)*(?:access|from_bytes|archived_root)_unchecked\s*(?:::<[^(\n]+>)?\s*\(/,
    message: 'Unchecked rkyv deserialization on desktop boundary (use checked rkyv::access / from_bytes with bytecheck on untrusted bytes)',
  },
  {
    id: 'rust_desktop_unbounded_bincode',
    rule: 'DSK-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\bbincode::deserialize(?:_from)?\s*(?:::<[^(\n]+>)?\s*\(/,
    message: 'Unbounded/unmaintained bincode::deserialize() on desktop boundary (migrate to bounded postcard/prost or checked rkyv)',
  },
  {
    id: 'rust_desktop_tokio_tar',
    rule: 'DSK-12',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\b(?:astral_)?tokio_tar::Archive\b/,
    message: 'Abandoned/unmaintained tokio-tar / astral-tokio-tar archive extractor (RUSTSEC-2025-0111 / RUSTSEC-2026-0440; use patched sync tar inside spawn_blocking)',
  },
];

function checkTauriCspDataBlob(codeLines, idx, match) {
  const matched = match[0];
  if (/^"csp"/i.test(matched)) {
    if (/script-src/i.test(matched)) {
      return /script-src[^";]*(?:\bdata:|\bblob:)/i.test(matched);
    }
    return /default-src[^";]*(?:\bdata:|\bblob:)/i.test(matched);
  }
  const isDefaultSrc = /^"default-src"/i.test(matched);
  if (isDefaultSrc) {
    const winStart = Math.max(0, idx - 15);
    const winEnd = Math.min(codeLines.length, idx + 16);
    for (let k = winStart; k < winEnd; k++) {
      if (/"script-src"\s*:/i.test(codeLines[k])) return false;
    }
  }
  if (!matched.endsWith('[')) {
    return /(?:\bdata:|\bblob:)/i.test(matched);
  }
  for (let look = idx; look < Math.min(codeLines.length, idx + 12); look++) {
    const seg = look === idx ? codeLines[look].slice(match.index + matched.length) : codeLines[look];
    const closePos = seg.indexOf(']');
    const checkPart = closePos >= 0 ? seg.slice(0, closePos) : seg;
    if (/"[^"]*(?:\bdata:|\bblob:)[^"]*"/i.test(checkPart)) return true;
    if (closePos >= 0) return false;
  }
  return false;
}

function findEnclosingCapArray(codeLines, idx, matchOffset) {
  let depth = 0;
  for (let lineIdx = idx; lineIdx >= Math.max(0, idx - 25); lineIdx--) {
    const text = lineIdx === idx ? codeLines[lineIdx].slice(0, matchOffset) : codeLines[lineIdx];
    for (let i = text.length - 1; i >= 0; i--) {
      const ch = text[i];
      if (ch === ']') {
        depth++;
      } else if (ch === '[') {
        if (depth > 0) {
          depth--;
        } else {
          const prefix = text.slice(0, i);
          const keyMatch = /"(allow|deny)"\s*:\s*$/.exec(prefix);
          if (keyMatch) return keyMatch[1];
          // Check preceding line if `[` started on its own line
          if (!prefix.trim() && lineIdx > 0) {
            const prevMatch = /"(allow|deny)"\s*:\s*$/.exec(codeLines[lineIdx - 1]);
            if (prevMatch) return prevMatch[1];
          }
          return null;
        }
      }
    }
  }
  return null;
}

function checkTauriCapabilityWildcard(codeLines, idx, match) {
  const matched = match[0];
  if (/"(?:shell:allow-open|fs:allow-read-file-all|fs:allow-write-file-all)"/.test(matched)) {
    return true;
  }
  const quoteOffset = match.index + Math.max(0, match[0].indexOf('"'));
  const enclosing = findEnclosingCapArray(codeLines, idx, quoteOffset);
  if (enclosing === 'deny') return false;
  // Bare string shorthand ("**" / "http://*" / "https://*") only flags inside an "allow" array
  if (!/"(?:path|url)"\s*:/.test(matched) && enclosing !== 'allow') {
    return false;
  }
  // Allow "https://*" specifically for external browser opener:allow-open-url
  if (/"https:\/\/\*"/.test(matched)) {
    const winStart = Math.max(0, idx - 8);
    const winEnd = Math.min(codeLines.length, idx + 4);
    for (let k = winStart; k < winEnd; k++) {
      if (/"opener:allow-open-url"/.test(codeLines[k])) return false;
    }
  }
  return true;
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
    let verbatim = false;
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
        if (verbatim) {
          if (ch === '"' && lineText[i + 1] === '"') {
            out.push('"');
            i++;
          } else if (ch === '"') {
            quote = null;
            verbatim = false;
          }
          continue;
        }
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"') {
        quote = ch;
        verbatim =
          ext === '.cs' && (lineText[i - 1] === '@' || (lineText[i - 1] === '$' && lineText[i - 2] === '@'));
        out.push(ch);
        continue;
      }
      if (ch === '`') {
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

function stripInlineComment(lineText, ext, base = '') {
  if (HASH_COMMENT_EXTS.has(ext) || base === 'snapcraft.yaml') {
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

  if (ext === '.nsi') {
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
    let stripped = lineText.replace(/<!--[\s\S]*?-->/g, ' ');
    const unclosed = stripped.indexOf('<!--');
    if (unclosed >= 0) stripped = stripped.slice(0, unclosed);
    return stripped;
  }

  if (!C_STYLE_COMMENT_EXTS.has(ext)) return lineText;

  const out = [];
  let quote = null;
  let verbatim = false;
  let escaped = false;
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
        }
        continue;
      }
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"') {
      quote = ch;
      verbatim =
        ext === '.cs' &&
        (lineText[i - 1] === '@' || (lineText[i - 1] === '$' && lineText[i - 2] === '@'));
      out.push(ch);
      continue;
    }
    if (ch === '`') {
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

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (HASH_COMMENT_EXTS.has(ext) || base === 'snapcraft.yaml' || ext === '.desktop') {
    return trimmed.startsWith('#');
  }
  if (ext === '.nsi') {
    return trimmed.startsWith(';') || trimmed.startsWith('#');
  }
  if (XML_COMMENT_EXTS.has(ext)) {
    return trimmed.startsWith('<!--') && !stripInlineComment(trimmed, ext, base).trim();
  }
  if (trimmed.startsWith('//') || /^\*(?:\s|$)/.test(trimmed)) return true;
  if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
  return false;
}

function matchesCodeLookahead(codeLines, idx, match, rule) {
  const maxLines = rule.lookaheadMaxLines || 8;
  const end = Math.min(codeLines.length, idx + maxLines);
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
    if (!rule.lookaheadStopRegex && look > idx && /^\s*\}\s*\)?\s*;?\s*$/.test(segment)) {
      return false;
    }
    if (!rule.lookaheadStopRegex && look === idx && /(?:\}\s*\)|=>\s*[^{][^;]*\))\s*;?\s*$/.test(segment)) {
      return false;
    }
  }
  return false;
}

function matchesNextLine(lines, codeLines, idx, keyMatch, nextLineRegex, ext, base) {
  const afterKey = codeLines[idx].slice(keyMatch.index + keyMatch[0].length);
  const hasFollowingKey = /<key\b/i.test(afterKey);
  const sameLineTail = afterKey.split(/<key\b/i)[0];
  if (/<false\s*\/>/i.test(sameLineTail)) return false;
  if (nextLineRegex.test(sameLineTail)) return true;
  if (hasFollowingKey || /<(?:string|integer|real|data|date|dict|array)\b/i.test(sameLineTail)) return false;

  let inXmlComment = false;
  if (XML_COMMENT_EXTS.has(ext)) {
    const rawPos = lines[idx].indexOf(keyMatch[0]);
    const rawAfterKey = rawPos >= 0 ? lines[idx].slice(rawPos + keyMatch[0].length) : lines[idx];
    const withoutClosed = rawAfterKey.replace(/<!--[\s\S]*?-->/g, '');
    if (withoutClosed.includes('<!--')) inXmlComment = true;
  }

  for (let look = idx + 1; look < Math.min(lines.length, idx + 6); look++) {
    let rawLine = lines[look];
    if (inXmlComment) {
      const closeIdx = rawLine.indexOf('-->');
      if (closeIdx < 0) continue;
      rawLine = rawLine.slice(closeIdx + 3);
      inXmlComment = false;
    }
    const cleanedInline = rawLine.replace(/<!--[\s\S]*?-->/g, ' ');
    const openIdx = cleanedInline.indexOf('<!--');
    const candidate = (openIdx >= 0 ? cleanedInline.slice(0, openIdx) : cleanedInline).trim();
    if (openIdx >= 0) inXmlComment = true;
    if (!candidate || isCommentLine(candidate, ext, base)) continue;
    if (/<key\b/i.test(candidate) || /<false\s*\/>/i.test(candidate)) return false;
    return nextLineRegex.test(candidate);
  }
  return false;
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || XCODE_TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isRedFlagCandidateFile(ext, base, posixRel) {
  return (
    CODE_EXTS.has(ext) ||
    TAURI_CONF_RE.test(base) ||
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

function isIosPlistContent(raw) {
  return Boolean(raw && IOS_PLIST_CONTENT_RE.test(raw) && !MACOS_PLIST_CONTENT_RE.test(raw));
}

function computeRootIosOnly(relEntries, baseNames, fileCache) {
  const nonIosEntries = relEntries.filter((e) => !IOS_PATH_RE.test(e.rel));
  const hasExplicitMacosDir = nonIosEntries.some((e) => /(?:^|\/)macos\//i.test(e.rel));
  if (hasExplicitMacosDir) return false;
  let hasMacosPlist = false;
  let hasIosPlist = false;
  for (const e of nonIosEntries) {
    if (!/(?:^|-)Info\.plist$/i.test(e.base)) continue;
    const raw = getCachedText(e.full, fileCache);
    if (!raw) continue;
    if (MACOS_PLIST_CONTENT_RE.test(raw)) hasMacosPlist = true;
    else if (IOS_PLIST_CONTENT_RE.test(raw)) hasIosPlist = true;
  }
  if (hasMacosPlist) return false;
  return baseNames.has('Podfile') || baseNames.has('PrivacyInfo.xcprivacy') || hasIosPlist;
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
  if (baseNames.has('wails.json')) {
    stacks.add('wails');
  }
  const hasDesktopCs = relEntries.some((e) => {
    if (!e.base.endsWith('.cs')) return false;
    if (/(?:^|\/)(?:win|win32|windows|desktop|wpf|winui|avalonia|native\/win)(?:\/|$)/i.test(e.rel)) return true;
    const raw = getCachedText(e.full, fileCache);
    return Boolean(raw && /\b(?:ProtectedData|DataProtectionScope|CoreWebView2|AddHostObjectToScript|SetVirtualHostNameToFolderMapping|DangerousAcceptAnyServerCertificateValidator)\b/.test(raw));
  });
  const hasDesktopCsproj = relEntries.some((e) => {
    if (!e.base.endsWith('.csproj')) return false;
    const raw = getCachedText(e.full, fileCache);
    return Boolean(raw && CSPROJ_DESKTOP_RE.test(raw));
  });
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
    relEntries.some((e) => (e.base.endsWith('.c') || e.base.endsWith('.cpp')) && /(?:^|\/)(?:win32|windows)(?:\/|$)/i.test(e.rel))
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
        /(?:^|-)Info\.plist$/i.test(e.base)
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
        FLATPAK_MANIFEST_RE.test(e.rel)
    )
  ) {
    stacks.add('linux');
  }

  return [...stacks].sort();
}

function isDesktopManifest(base, posixRel, fullPath, fileCache, rootIsIosOnly) {
  if (base.endsWith('.manifest')) {
    return isWindowsAssemblyManifest(fullPath, fileCache);
  }
  if (base.endsWith('.entitlements') || /(?:^|-)Info\.plist$/i.test(base)) {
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
    base.endsWith('.wixproj') ||
    base.endsWith('.nsi') ||
    FLATPAK_MANIFEST_RE.test(posixRel) ||
    base === 'snapcraft.yaml' ||
    base.endsWith('.policy') ||
    base.endsWith('.desktop')
  );
}

const HIGH_PRIORITY_ENTRY_CATEGORIES = new Set([
  'desktop_manifest_or_config',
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

function buildInventory(targetDir = '.', options = {}) {
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries >= 0 ? options.maxEntries : 200;
  const maxRedFlags = Number.isInteger(options.maxRedFlags) && options.maxRedFlags >= 0 ? options.maxRedFlags : 100;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles >= 0 ? options.maxFiles : DEFAULT_MAX_FILES;
  const includeTests = Boolean(options.includeTests);
  const resolvedRoot = path.resolve(targetDir || '.');
  const coverageTracker = createCoverageTracker();
  const { files: allFiles, truncated: filesTruncated } = walkFiles(resolvedRoot, maxFiles, coverageTracker);
  const fileCache = new Map();
  const baseNames = new Set(allFiles.map((f) => path.basename(f)));
  const relEntries = allFiles.map((f) => ({
    full: f,
    base: path.basename(f),
    rel: toPosixPath(path.relative(resolvedRoot, f)),
  }));
  const rootIsIosOnly = computeRootIosOnly(relEntries, baseNames, fileCache);
  const stacks = detectStacks(allFiles, fileCache, resolvedRoot);
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;
  let skippedOverlongLines = 0;

  for (const filePath of allFiles) {
    const ext = path.extname(filePath);
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));
    const isTestFile = isTestOrFixturePath(posixRel, base);

    if (isDesktopManifest(base, posixRel, filePath, fileCache, rootIsIosOnly) && (includeTests || !isTestFile)) {
      entryPoints.push({ file: posixRel, line: 1, categories: ['desktop_manifest_or_config'] });
    }

    const isCrossOsIosApple =
      APPLE_DESKTOP_EXTS.has(ext) &&
      (IOS_PATH_RE.test(posixRel) || (rootIsIosOnly && !/(?:^|\/)macos\//i.test(posixRel)));
    const isCandidate =
      !isCrossOsIosApple &&
      (CODE_EXTS.has(ext) || TAURI_CONF_RE.test(base) || TAURI_CAP_RE.test(posixRel) || isRedFlagCandidateFile(ext, base, posixRel));
    const scanCode =
      !isCrossOsIosApple &&
      (includeTests || !isTestFile) &&
      (CODE_EXTS.has(ext) || TAURI_CONF_RE.test(base) || TAURI_CAP_RE.test(posixRel));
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

    if (!scanCode && applicableRedFlags.length === 0) continue;

    const content = getCachedText(filePath, fileCache);
    if (content === null) {
      recordSkippedFile(coverageTracker, posixRel, classifyUnreadable(filePath));
      continue;
    }
    if (!content) continue;
    coverageTracker.scannedFiles++;
    if (ext === '.plist' && isIosPlistContent(content)) continue;

    const isWinManifest = ext === '.manifest' ? WIN_MANIFEST_CONTENT_RE.test(content) : false;
    const rawLines = content.split(/\r?\n/);
    const lines = C_STYLE_COMMENT_EXTS.has(ext) ? maskMultilineBlockComments(rawLines, ext) : rawLines;
    const codeLines = lines.map((lineText) => {
      if (lineText.length > MAX_LINE_LENGTH) return '';
      return isCommentLine(lineText, ext, base) ? '' : stripInlineComment(lineText, ext, base);
    });
    const fileHasElectronContext = JS_TS_EXTS.has(ext)
      ? ELECTRON_CONTEXT_RE.test(codeLines.join('\n'))
      : false;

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
          entryPoints.push({ file: posixRel, line: idx + 1, categories: matched });
        }
      }

      if (applicableRedFlags.length > 0 && codeLine.trim()) {
        for (const rf of applicableRedFlags) {
          if (rf.requiresElectronContext && JS_TS_EXTS.has(ext) && !fileHasElectronContext) continue;
          if (rf.requiresWinManifestContent && !isWinManifest) continue;
          const match = rf.regex.exec(codeLine);
          if (!match) continue;
          if (rf.customCheck && !rf.customCheck(codeLines, idx, match)) continue;
          if (rf.nextLineRegex && !matchesNextLine(lines, codeLines, idx, match, rf.nextLineRegex, ext, base)) continue;
          if (rf.codeLookaheadRegex && !matchesCodeLookahead(codeLines, idx, match, rf)) continue;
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
    platform: 'desktop',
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
    platform: 'desktop',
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

function isValidDesktopRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^DSK-(\d{2})$/.exec(rule);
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
    if (!isValidDesktopRule(item.rule)) {
      errors.push(`${prefix}: missing or invalid "rule" (expected DSK-01..16).`);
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
      cappedDesktop.total_files_scanned === 2 && cappedDesktop.files_truncated === true,
      'enforces maxFiles ceiling and sets files_truncated=true in desktop-guard'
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

    // Regression (v1.4.2): nested source paths spec/, mocks/, build/, target/ are scanned; skipped test files appear in coverage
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
  } finally {
    fs.rmSync(tmpCov, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ platform: 'desktop', status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node desktop-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--include-tests] [--fail-on-red-flags]\n  node desktop-guard.cjs validate <findings.json> [--root <dir>] [--require-root]\n  node desktop-guard.cjs self-test'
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
  isValidDesktopRule,
  isTestOrFixturePath,
  stripInlineComment,
  ENTRY_POINT_PATTERNS,
  RED_FLAG_RULES,
};
