# Flutter & Dart Security Delta Pack

> Conditional framework resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2 & Mobile Top 10:2024**).

**Activation Condition:** Load this module **only** when `pubspec.yaml` (`flutter`) or `.dart` files exist. Pair with [`../01-android-platform.md`](../01-android-platform.md) and/or [`../02-ios-platform.md`](../02-ios-platform.md) **only for the OS(es) actually targeted**—this file covers Flutter/Dart-specific deltas with zero OS duplication.

## Patterns

### `dart:io` BoringSSL Pinning Bypass & Native HTTP Adapters (`MOB-03`, `MOB-13`)

- **Tell:** Relying on Android `network_security_config.xml` or iOS `Info.plist` `NSPinnedDomains` while sending requests through default `dart:io` `HttpClient` (`package:http`, default `dio` adapter), or shipping `httpClient.badCertificateCallback = (_, __, ___) => true` in release builds.
- **Why:** Flutter's default `dart:io` stack bundles its own BoringSSL verifier and **completely ignores** OS-level XML/plist pin-sets. Returning `true` unconditionally in `badCertificateCallback` disables TLS verification against MitM attackers (`MOB-03`, `MOB-13`).
- **Fix:** Never bypass TLS in release builds. Either route `package:http` traffic through platform-native adapters—**`cupertino_http`** on iOS (`URLSession`, honoring ATS/`NSPinnedDomains`) and **`cronet_http`** on Android (`X509TrustManager` + `network_security_config.xml`; note `dart:io` `SecurityContext` overrides do not apply to these native clients)—or enforce explicit `dart:io` pinning via `SecurityContext(withTrustedRoots: false)` loaded with primary + backup pinned CA/intermediate certs (`MOB-03`, `MOB-13`):
  ```dart
  final ctx = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificatesBytes((await rootBundle.load('assets/pinned_ca_bundle.pem')).buffer.asUint8List());
  final client = HttpClient(context: ctx); // Rejects any chain outside pinned CAs
  ```

### `flutter_secure_storage` v10 → v11 Migration & Plaintext State Traps (`MOB-02`, `MOB-08`)

- **Tell:** Storing tokens or PII in `shared_preferences`, `get_storage`, `hydrated_bloc`, unencrypted `hive` boxes, or plain `sqflite`/`drift` databases; passing removed `encryptedSharedPreferences: true` on `flutter_secure_storage` v11; or upgrading directly from v8/v9 to v11.
- **Why:** `shared_preferences`, `get_storage`, `hydrated_bloc`, default `hive`, and `sqflite`/`drift` persist **unencrypted plaintext** on disk. `flutter_secure_storage` v11 completely removed `encryptedSharedPreferences` and legacy PKCS1/CBC ciphers; because `resetOnError` defaults to `true`, skipping the v10 bridge silently wipes existing user credentials on upgrade (`MOB-02`).
- **Fix:** Store tokens and DB master keys in `flutter_secure_storage` (`>= 10` with default `AndroidOptions()` RSA-OAEP + AES-GCM ciphers and `IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device)`). When migrating from v8/v9, ship a **v10 bridge release** (`AndroidOptions(migrateOnAlgorithmChange: true, migrateWithBackup: true)` on v10.1+, triggering `await storage.readAll()` at startup) before moving to v11. Never store sensitive data in `get_storage` (it writes plaintext JSON with no built-in encryption). Encrypt heavy local state with keys held in `flutter_secure_storage` (`HiveAesCipher`, custom encrypted `HydratedStorage`, or `sqlcipher_flutter_libs`) — creating and persisting the key **only when absent** so transient reads never overwrite an existing vault key (`MOB-02`):
  ```dart
  // Write hive_key ONLY on first run; propagate storage exceptions rather than silently regenerating a new key
  String? rawKey = await storage.read(key: 'hive_key');
  if (rawKey == null) {
    rawKey = base64UrlEncode(Hive.generateSecureKey());
    await storage.write(key: 'hive_key', value: rawKey);
  }
  final box = await Hive.openBox('vault', encryptionCipher: HiveAesCipher(base64UrlDecode(rawKey)));
  ```

### `--dart-define` Secret Myth, `blutter` AOT Extraction & `print()` Release Logcat Leaks (`MOB-01`, `MOB-10`, `MOB-11`)

- **Tell:** Passing server API keys or signing secrets via `--dart-define` / `--dart-define-from-file`, assuming AOT compilation or `--obfuscate` encrypts strings, or leaving bare `print()` / `debugPrint()` statements logging auth responses in production.
- **Why:** `--dart-define` values compile as plaintext strings straight into `libapp.so` / `App.framework` (trivially extracted by `strings` and Dart AOT decompilers like **`blutter`**). Unlike many frameworks, Flutter **`print()` and `debugPrint()` stay active in `--release` builds**, streaming secrets straight to `adb logcat` (`MOB-01`, `MOB-10`, `MOB-11`).
- **Fix:** Keep secrets exclusively on the backend; build releases with `flutter build ... --obfuscate --split-debug-info=./symbols/` (backing up `./symbols/` privately for Crashlytics/Sentry symbolication—obfuscation raises RE friction but does **not** encrypt string literals); enforce the `avoid_print` lint; disable `debugPrint` in `kReleaseMode`; and scrub tokens in `FlutterError.onError` / Crashlytics / Sentry (`MOB-01`, `MOB-10`, `MOB-11`):
  ```dart
  void main() {
    if (kReleaseMode) {
      debugPrint = (String? message, {int? wrapWidth}) {};
    }
    runApp(const MyApp());
  }
  ```

### `MethodChannel` Validation, `pub` Zip-Slip (`CVE-2026-27704`), `file_picker` Traversal (`CVE-2026-38093`) & Capture Protection (`MOB-07`, `MOB-09`, `MOB-12`)

- **Tell:** Forwarding unvalidated Dart strings, file paths, or URLs across `MethodChannel` / `EventChannel` straight into Kotlin/Swift OS APIs; building on unpatched Dart `< 3.11.0` / Flutter `< 3.41.0` (`CVE-2026-27704` / `GHSA-q739-79rh-vmvp` `pub` archive Zip-Slip/symlink traversal); shipping unpatched `file_picker <= 10.3.10` (`CVE-2026-38093` Android `ContentResolver` `DISPLAY_NAME` path traversal); relying on client-only `MethodChannel` `isRooted()` checks; or assuming Flutter automatically blocks screenshots/app-switcher previews.
- **Why:** Native channel handlers execute with full app permissions and must validate inputs independently of Dart callers. Malicious pub packages on unpatched Dart toolchains can write outside extraction directories during dependency fetch, and malicious Android document providers can return `../../` in `DISPLAY_NAME` to overwrite private app files via `file_picker`. Flutter also has **no built-in widget** enabling Android `FLAG_SECURE` or iOS App Switcher privacy blur (`MOB-07`, `MOB-09`, `MOB-12`).
- **Fix:** Validate method names, argument types, paths, and URL schemes natively inside Kotlin/Swift `MethodChannel` handlers; keep Flutter/Dart SDKs patched (`>= 3.41.0` / `>= 3.11.0`), audit `pubspec.lock` (`file_picker > 10.3.10`) and sanitize picked filenames with UUIDs + `canonicalPath` containment; use Play Integrity / App Attest for abuse-sensitive APIs (see OS modules); and wire native `FLAG_SECURE` / `sceneWillResignActive` hooks (or a verified wrapper such as `screen_protector`) on PIN, balance, and recovery screens (`MOB-07`, `MOB-09`, `MOB-12`).

### `webview_flutter` & `flutter_inappwebview` TLS Bypass & JS Channel Hardening (`MOB-05`, `MOB-16`)

- **Tell:** Returning `ServerTrustAuthResponse(action: ServerTrustAuthResponseAction.PROCEED)` unconditionally in `flutter_inappwebview`'s `onReceivedServerTrustAuthRequest`, omitting `NavigationDelegate` URL checks, enabling `allowFileAccess`, or accepting unvalidated JSON inside `JavaScriptChannel` / `addJavaScriptHandler`.
- **Why:** Unconditional `PROCEED` turns off TLS validation completely. Unconstrained WebView navigation or file access lets XSS or untrusted redirects invoke Dart-side JS channels or read sandbox files (`MOB-05`, `MOB-16`).
- **Fix:** Never return `PROCEED` blindly; enforce strict HTTPS host allowlists in `NavigationDelegate.onNavigationRequest` (`webview_flutter`) or `shouldOverrideUrlLoading` (`flutter_inappwebview`, rejecting `file://`, `content://`, `javascript:`); disable `allowFileAccess*`; verify current page origin and JSON schema inside every `JavaScriptChannel` / `addJavaScriptHandler`; and clear WebView cookies/storage on logout (`MOB-05`, `MOB-16`):
  ```dart
  bool isAllowedOrigin(String raw) {
    final u = Uri.tryParse(raw);
    return u != null && u.scheme == 'https' && u.host == 'app.example.com' && !u.hasPort;
  }

  controller.setNavigationDelegate(NavigationDelegate(
    onNavigationRequest: (req) => isAllowedOrigin(req.url)
        ? NavigationDecision.navigate
        : NavigationDecision.prevent,
  ));
  ```

### `go_router` Cold-Start Deep-Link Auth Guards & `flutter_appauth` OAuth (`MOB-04`)

- **Tell:** Running OAuth inside an embedded Flutter WebView, trusting raw `go_router` deep-link parameters without allowlists, or allowing cold-start deep links to navigate to protected routes before session state finishes initializing.
- **Why:** Embedded WebViews weaken OAuth phishing isolation; unguarded `go_router` deep links can jump straight into protected views or pass crafted IDs/URLs during app startup hydration (`MOB-04`).
- **Fix:** Run OAuth 2.0 + PKCE (`S256`) in system browser tabs via `flutter_appauth` (`ASWebAuthenticationSession` / Android Custom Tabs) with verified HTTPS App Links / Universal Links, validate deep-link route parameters against strict types/allowlists, and gate protected routes in `go_router`'s `redirect` callback behind an explicit `isInitialized` + `isAuthenticated` check (`MOB-04`).

## Flutter Security Checklist

- [ ] No `badCertificateCallback => true` or unconditional `ServerTrustAuthResponseAction.PROCEED`; pinning uses `cupertino_http`/`cronet_http` + OS configs or explicit Dart `SecurityContext(withTrustedRoots: false)` (`MOB-03`, `MOB-13`).
- [ ] Tokens and DB master keys use `flutter_secure_storage` (`>= 10` without removed `encryptedSharedPreferences: true`, respecting the v10 bridge); sensitive local stores use `HiveAesCipher`, encrypted `GetStorage`/`HydratedStorage`, or `sqlcipher_flutter_libs` (`MOB-02`).
- [ ] Zero secrets in `--dart-define`; releases build with `--obfuscate --split-debug-info` (symbols stored privately); `avoid_print` is enabled and `debugPrint` is no-op in `kReleaseMode` (`MOB-01`, `MOB-10`, `MOB-11`).
- [ ] `MethodChannel` handlers validate inputs natively; Flutter/Dart SDKs (`CVE-2026-27704`) and `pubspec.lock` plugins (`file_picker`, `CVE-2026-38093`) are patched; sensitive screens enable native `FLAG_SECURE` / iOS privacy blur (`MOB-07`, `MOB-09`, `MOB-12`).
- [ ] WebView navigation parses `Uri.tryParse()` strictly against HTTPS host allowlists, disables file access, validates JS channel origins/schemas, and clears cookies/storage on logout (`MOB-05`, `MOB-16`).
- [ ] `go_router` `redirect` enforces an `isInitialized` + auth guard on deep links and OAuth runs in system browser tabs via `flutter_appauth` (`MOB-04`).
