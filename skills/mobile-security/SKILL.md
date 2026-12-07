---
name: mobile-security
description: Mobile client security filter and structured auditor (MOB-01 to MOB-16, OWASP MASVS/MASTG) for iOS (18+), Android (10+ / API 29+), React Native, Expo, and Flutter applications. Use whenever writing, reviewing, or auditing mobile auth/token storage, deep links, WebViews, TLS/ATS/pinning configs, Play Integrity/App Attest, biometrics, Android manifests, iOS Info.plist, PrivacyInfo.xcprivacy, or release builds.
---
# mobile-security

> Part of **sevia** (`v1.0.0`). Mobile App Security Module (`MOB-01` to `MOB-16`, mapped to **OWASP MASVS v2.1 / MASTG v2**) for **Expo / React Native, Flutter, native Android (Kotlin/Java, Android 10+ / API 29+), and native iOS (Swift, iOS 18+)**.

Pair with `web-security` when auditing full-stack mobile apps: mobile clients are **untrusted execution environments**, so client controls protect user credentials and local attack surfaces while server APIs enforce authorization and billing integrity.

## Output Language & Mode Resolution

- **Language:** Write findings, explanations, and checklists in the **same language as the user's prompt**. Keep rule IDs (`MOB-01` to `MOB-16`), OWASP MASVS tags, status tokens (`EXPLOITABLE`, `UNVERIFIED`, `HARDENING`, `PASS`, `FAIL`), and code symbols in English.
- **Modes:** Default to `during` (preventive coding filter) on build/edit requests and `after` (read-only structured audit with `EXPLOITABLE` 4-Link Exploit Trace / `UNVERIFIED` / `HARDENING` statuses) on review/audit requests. Announce `sevia/mobile-security active: <mode>.` once.

## Module Routing (Composable 2-Layer)

Inspect project manifests (`app.json`, `app.config.*`, `eas.json`, `package.json`, `pubspec.yaml`, `Cargo.toml`, `CMakeLists.txt`, `android/`, `ios/`) and load **only** the layers relevant to the target OS(es) and framework—never load iOS resources for an Android-only app or vice versa:

| File / Module | Load When |
| :--- | :--- |
| **Platform OS Modules** | *(Load **ONLY** the OS(es) present in the repo or requested by the user)* |
| `resources/01-android-platform.md` | Target includes Android (`android/`, `AndroidManifest.xml`, `build.gradle*`, Android config in `app.json`/`app.config.*`/`eas.json`, or Android-scoped prompt) |
| `resources/02-ios-platform.md` | Target includes iOS (`ios/`, `Info.plist`, `PrivacyInfo.xcprivacy`, `*.xcodeproj`, iOS config in `app.json`/`app.config.*`/`eas.json`, or iOS-scoped prompt) |
| **Conditional Cross-Platform & FFI Packs** | *(Load **ONLY** when the framework/native manifest is detected)* |
| `resources/stacks/react-native-expo.md` | React Native or Expo (`package.json` with `expo`/`react-native`, `app.json`, `app.config.*`) |
| `resources/stacks/flutter.md` | Flutter / Dart (`pubspec.yaml` with `flutter`, `.dart`) |
| `resources/stacks/native-ffi-rust-cpp.md` | Mobile Rust or C/C++ native code (`Cargo.toml`, `CMakeLists.txt`, `Android.mk`, `.rs`, `.c`, `.cpp`, UniFFI, `flutter_rust_bridge`, Tauri Mobile) |

## Mandatory Rules (`MOB-01` to `MOB-16`, OWASP MASVS v2.1)

### Tier 1: Hard Gate (Absolute Bans, `MOB-01` to `MOB-06`)

- **MOB-01 (No Secrets in Mobile Bundles, MASVS-STORAGE-2):** Never embed server API keys, private signing keys, database credentials, or admin tokens in `EXPO_PUBLIC_*`, `.env` bundled assets, `strings.xml`, `Info.plist`, or Dart `--dart-define` client flags. Any value shipped inside an APK/AAB/IPA is public; proxy privileged calls through your backend.
- **MOB-02 (Hardware-Backed Credential Storage, MASVS-STORAGE-1 / CRYPTO-1):** Never store access tokens, refresh tokens, session cookies, PII, or encryption keys in plaintext `AsyncStorage`, `SharedPreferences`, `UserDefaults`, unencrypted `MMKV`, or unencrypted SQLite. Use `expo-secure-store`, `react-native-keychain`, `flutter_secure_storage` (`>= 10` default `AndroidOptions()`), Android Keystore AES-GCM keys (`KeyGenerator` + `AndroidKeyStore`, e.g., paired with Jetpack DataStore / Tink, not deprecated `EncryptedSharedPreferences`), or iOS Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (never `Always`).
- **MOB-03 (Strict Transport Security, No Cleartext, MASVS-NETWORK-1):** Never ship `usesCleartextTraffic="true"` (Android) or `NSAllowsArbitraryLoads: true` (iOS ATS) in release builds, and never disable TLS certificate verification (`TrustManager` returning empty, `badCertificateCallback => true`, or custom insecure `NSURLSessionDelegate`). Restrict cleartext exceptions strictly to debug variants.
- **MOB-04 (Deep Link, Universal Link, OAuth & Intent Validation, MASVS-PLATFORM-1):** Never blindly navigate, execute actions, or pass tokens from unvalidated custom URL schemes (`myapp://`), Android Intents, or Universal/App Links. Prefer verified HTTPS App Links (`assetlinks.json`) / Universal Links (`apple-app-site-association`), validate route allowlists and parameter types, and run OAuth 2.0 + PKCE (`S256`) inside `ASWebAuthenticationSession` (iOS) / Android Custom Tabs (never embedded WebViews).
- **MOB-05 (WebView Isolation & Bridge Safety, MASVS-PLATFORM-2):** Never enable `allowFileAccess`, `allowUniversalAccessFromFileURLs`, or `setAllowFileAccessFromFileURLs` on WebViews loading remote or untrusted content (serve bundled assets via `WebViewAssetLoader` instead of `file://`). Restrict `originWhitelist` / `navigationDelegate` to explicit HTTPS origins, prefer origin-scoped `WebViewCompat.addWebMessageListener` over `@JavascriptInterface`, never expose privileged bridges to arbitrary URLs, and validate every message schema on the native side.
- **MOB-06 (No Client-Side Auth, Role, or IAP Trust, MASVS-AUTH-1):** Never trust client-side flags (`isPremium`, `role`, local receipt validation, or local clock checks) for entitlements, subscriptions, or access control. Verify Apple App Store / Google Play purchase receipts and user roles on the backend server.

### Tier 2: Hardening & Platform Controls (`MOB-07` to `MOB-16`)

- **MOB-07 (Android Exported Components, Safer Intents & IPC, MASVS-PLATFORM-1):** Explicitly set `android:exported="false"` on internal components and pass `RECEIVER_NOT_EXPORTED` on internal dynamic `BroadcastReceiver`s (API 34+). For exported components, enforce signature permissions or strict caller validation, block Intent Redirection (`IntentSanitizer` / allowlisted `resolveActivity`), and use `PendingIntent.FLAG_IMMUTABLE`.
- **MOB-08 (Cryptographic Biometric Binding, MASVS-AUTH-2):** For sensitive actions (payments, vault unlock), do not rely on a boolean `LocalAuthentication` / `BiometricPrompt` callback alone (trivially bypassed via Frida); bind authentication to a hardware Keystore (preferring StrongBox on API 28+ with fallback, `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`) / Secure Enclave `CryptoObject` / Keychain ACL (`biometryCurrentSet`).
- **MOB-09 (Screen Capture, Clipboard & Backup Hygiene, MASVS-STORAGE-2 / PLATFORM-3):** Protect sensitive screens (PINs, recovery phrases, banking balances) with `FLAG_SECURE` on Android and privacy blur overlays in iOS `sceneWillResignActive(_:)` (and `applicationWillResignActive` for non-scene apps). Exclude sensitive data from cloud and device-to-device transfers using `android:dataExtractionRules` (API 31+) alongside `android:allowBackup="false"` / `android:fullBackupContent` (API 29-30), and `NSURLIsExcludedFromBackupKey` on iOS; avoid persisting secrets in system clipboard.
- **MOB-10 (Log, Crash & Analytics Redaction, MASVS-STORAGE-2):** Strip `console.log`, `Log.d`, `print`, and HTTP body loggers in release builds; scrub tokens, passwords, and PII before sending events to Sentry, Crashlytics, or analytics SDKs.
- **MOB-11 (Release Build Integrity & Obfuscation, MASVS-RESILIENCE-3):** Ensure release builds disable debuggers (`android:debuggable="false"`, no DevMenu/Reactotron in production), enable R8/ProGuard shrinking (`minifyEnabled true`) or Flutter `--obfuscate --split-debug-info`, and keep keystore passwords/upload keys out of Git.
- **MOB-12 (Dependency, Native SDK & Privacy Manifest Hygiene, MASVS-CODE-2):** Audit `package-lock.json`, `pubspec.lock`, `Podfile.lock`, and Gradle dependency locks; verify third-party SDK permissions follow least privilege, and declare Required Reason APIs accurately in iOS `PrivacyInfo.xcprivacy` (including bundled third-party SDKs).
- **MOB-13 (Android `network_security_config` & Certificate Pinning, MASVS-NETWORK-2):** Declare an explicit `res/xml/network_security_config.xml` (`cleartextTrafficPermitted="false"`, trust `system` CAs only in release) and pin SPKI/public-key hashes (with a backup pin + rotation plan) on high-value APIs (`NSPinnedDomains` / Android `<pin-set>`). Note that Flutter's default `dart:io` `HttpClient` ignores native XML/plist pinning (use `cupertino_http`/`cronet_http` or Dart `SecurityContext`) and iOS `WKWebView` does not reliably honor `NSPinnedDomains`.
- **MOB-14 (App & Device Attestation, MASVS-RESILIENCE-1):** For high-abuse APIs (account creation, vouchers, payments, anti-scraping), pair backend rate limits with server-verified **Google Play Integrity API** (Android Standard API, requiring `MEETS_STRONG_INTEGRITY` for high-risk actions on Android 13+) and **Apple App Attest / DeviceCheck** (iOS) using server-generated single-use nonces, never relying on client-only root/jailbreak booleans.
- **MOB-15 (Task Hijacking & Tapjacking Defense, MASVS-PLATFORM-3):** Prevent Android StrandHogg/task hijacking by setting `android:taskAffinity=""` (or `launchMode="singleTask"` where appropriate) on sensitive activities, and block overlay tapjacking using `android:filterTouchesWhenObscured="true"` (API 29+) plus `window.setHideOverlayWindows(true)` with `HIDE_OVERLAY_WINDOWS` permission on Android 12+ (API 31+).
- **MOB-16 (WebView Session, Cache & Custom Keyboard Hygiene, MASVS-PLATFORM-2 / STORAGE-2):** Clear WebView cookies, `WebStorage`, and HTTP disk caches on logout (`CookieManager.removeAllCookies`, `WKWebsiteDataStore.default().removeData`), and disable keyboard autocomplete/third-party keyboards on password, OTP, and seed-phrase inputs (`textNoSuggestions` / `application(_:shouldAllowExtensionPointIdentifier:)`).

## Delivery Gate

- **During mode:** End with a compact gate stating detected mobile stack & OS minimums, `MOB-01` to `MOB-06` Hard Gate verdict (`PASS`/`FAIL`), active `MOB-07` to `MOB-16` controls (with MASVS refs), and 1-2 platform release checks (e.g., verify merged release `AndroidManifest.xml`, `data_extraction_rules.xml`, `network_security_config.xml`, and `PrivacyInfo.xcprivacy` on physical devices).
- **After mode:** Present findings grouped as `EXPLOITABLE` (with 4-Link Exploit Trace) -> `UNVERIFIED` -> `HARDENING`, citing `MOB-XX`, OWASP MASVS tag, and exact `file:line`. If `web-security` is also installed and you are producing JSON findings, validate them with `node <web_security_skill_dir>/scripts/audit-guard.cjs validate <findings.json> --root <target_path>`. Wait for approval before editing.
