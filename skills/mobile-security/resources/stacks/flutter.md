# Flutter & Dart Security Delta Pack

> Conditional framework resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASTG v2**).

**Activation Condition:** Load this module **only** when `pubspec.yaml` (`flutter`) or `.dart` files exist. Pair with [`../01-android-platform.md`](../01-android-platform.md) and/or [`../02-ios-platform.md`](../02-ios-platform.md) **only for the OS(es) actually targeted**—this file covers Flutter/Dart-specific deltas with zero OS duplication.

## 1. `dart:io` `HttpClient` BoringSSL Bypass & Native HTTP Adapters (`MOB-03`, `MOB-13`)

Flutter's default `dart:io` `HttpClient` (`package:http`, default `dio` adapter) uses its own bundled BoringSSL stack and **ignores** both Android `network_security_config.xml` pin-sets and iOS `Info.plist` `NSPinnedDomains`:
- **Never disable verification:** Never ship `httpClient.badCertificateCallback = (_, __, ___) => true` in release builds.
- **Option A — Native OS HTTP Adapters (Recommended for ATS / OS TLS alignment):** Route `package:http` traffic through **`cupertino_http`** on iOS (`URLSession`, honoring ATS/`NSPinnedDomains`) and **`cronet_http`** on Android (Chromium Cronet stack).
- **Option B — Explicit Dart `SecurityContext` Pinning:** When using `dart:io` directly for high-value APIs, load pinned CA/intermediate certificates (primary + backup for rotation) into `SecurityContext(withTrustedRoots: false)` and pass it to `HttpClient(context: ctx)`, rejecting unknown certs (`badCertificateCallback` returning `false`).

## 2. `--dart-define`, AOT Binaries & Obfuscation Limits (`MOB-01`, `MOB-11`)

- **No Secrets in Dart:** Values passed via `--dart-define` or `--dart-define-from-file` compile straight into release AOT binaries (`libapp.so` / `App.framework`) and are trivially recovered (`strings`, `blutter`). Keep server secrets strictly on the backend.
- **Release Builds:** Build production artifacts with `flutter build ... --obfuscate --split-debug-info=build/symbols` (raises reverse-engineering friction, **not** secret encryption), audit `pubspec.lock`, and never guard security controls solely on `kDebugMode` without release-build verification.

## 3. `flutter_secure_storage` v10 → v11 Migration & Local DB Encryption (`MOB-02`, `MOB-08`)

- **Hardware-Backed Key/Token Storage:** Use `flutter_secure_storage` (`>= 10`) with default `AndroidOptions()` (custom RSA-OAEP + AES-GCM ciphers) and `IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device)`. Never pass removed `encryptedSharedPreferences: true` (removed in v11 alongside `sharedPreferencesName` -> `storageNamespace`).
- **Avoiding Token Wipes on Upgrade:** Because `resetOnError` defaults to `true`, apps migrating from v8/v9 **must** deploy a v10 bridge release (`AndroidOptions(migrateOnAlgorithmChange: true, migrateWithBackup: true)` on v10.1+) and trigger an early `await storage.readAll()` at startup before upgrading to v11.
- **Encrypted Local Databases:** Standard `sqflite`, `drift`, `shared_preferences`, and unencrypted `hive` boxes store plaintext on disk. Encrypt sensitive offline SQLite databases with **`sqlcipher_flutter_libs`** (`package:sqlite3`), keeping the random 256-bit DB key inside `flutter_secure_storage`.

## 4. `webview_flutter` & `flutter_inappwebview` Hardening (`MOB-05`, `MOB-16`)

- **Never Bypass TLS in `flutter_inappwebview`:** Never return `ServerTrustAuthResponse(action: ServerTrustAuthResponseAction.PROCEED)` unconditionally in `onReceivedServerTrustAuthRequest`—it disables certificate validation completely.
- **Origin Allowlists & JS Channels:** Restrict URLs in `NavigationDelegate.onNavigationRequest` (`webview_flutter`) or `shouldOverrideUrlLoading` (`flutter_inappwebview`), rejecting `file://`, `content://`, `javascript:`, and untrusted hosts. Disable `allowFileAccess` / `allowFileAccessFromFileURLs`, validate current page origin and message schema inside every `JavaScriptChannel` / `addJavaScriptHandler`, and clear WebView cookies & storage on logout.

## 5. `go_router` Deep Links & System-Browser OAuth (`MOB-04`)

- Run OAuth 2.0 + PKCE (`S256`) inside system browser tabs (`flutter_appauth` -> `ASWebAuthenticationSession` / Android Custom Tabs), never embedded Flutter WebViews.
- Validate incoming App Link / Universal Link URIs and route parameters inside `go_router` `redirect` guards against an explicit route allowlist before navigating or mutating state.

## Flutter Security Checklist

- [ ] No `badCertificateCallback => true` or unconditional `ServerTrustAuthResponseAction.PROCEED`; pinning uses `cupertino_http`/`cronet_http` or explicit Dart `SecurityContext` (`MOB-03`, `MOB-13`).
- [ ] Zero secrets in `--dart-define` or bundled assets; releases build with `--obfuscate --split-debug-info` (`MOB-01`, `MOB-11`).
- [ ] Tokens use `flutter_secure_storage` (`>= 10` without removed `encryptedSharedPreferences: true`, respecting the v10 bridge migration) and sensitive local DBs use `sqlcipher_flutter_libs` (`MOB-02`).
- [ ] WebView navigation and JS channels enforce strict HTTPS origin allowlists and clear cookies/storage on logout (`MOB-05`, `MOB-16`).
- [ ] Deep links validate routes/params in `go_router` and OAuth runs in system browser tabs (`MOB-04`).
