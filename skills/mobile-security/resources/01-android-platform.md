# Android Platform Security Deep Dive (Android 10+ Floor, Android 14–17 Active)

> Platform OS resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASTG v2**).

**Activation Condition:** Load this module **only** when the project targets Android (`android/`, `AndroidManifest.xml`, `build.gradle*`, Android config in `app.json`/`app.config.*`/`eas.json`, or an Android-scoped request). For Expo/React Native, Flutter, or Rust/C++ NDK framework deltas, pair with the matching file in `resources/stacks/`.

## 0. Android OS Version Matrix

**Compatibility floor:** **Android 10+ (API 29+)**. **Actively patched OS lines** (as of Dec 2026): **Android 14–17** (Android 13 reached EOL Mar 2026). Declare explicit API-level guards whenever platform controls differ:

| Control | Android 10–11 (API 29–30) | Android 12–13 (API 31–33) | Android 14–16+ (API 34+) |
| :--- | :--- | :--- | :--- |
| **Backup & D2D Exclusion (`MOB-09`)** | `android:allowBackup="false"` + `android:fullBackupContent="@xml/backup_rules"` | Add `android:dataExtractionRules="@xml/data_extraction_rules"` covering `<cloud-backup>` and `<device-transfer>` | Same |
| **IPC & Safer Intents (`MOB-07`)** | `android:exported="false"` on internal components; explicit Intents | `PendingIntent.FLAG_IMMUTABLE` required on API 31+ | Mandatory `RECEIVER_NOT_EXPORTED` on internal dynamic `BroadcastReceiver`s; block Intent Redirection (`IntentSanitizer`); read-only dynamic code files |
| **Tapjacking & Capture (`MOB-09`, `MOB-15`)** | `android:filterTouchesWhenObscured="true"` + `FLAG_SECURE` | Keep `filterTouchesWhenObscured="true"` AND `window.setHideOverlayWindows(true)` (`HIDE_OVERLAY_WINDOWS`); `EXTRA_IS_SENSITIVE` on clipboard (API 33+) | Same + `SecureFlagPolicy.SecureOn` on Compose Dialogs/Sheets + optional `addScreenRecordingCallback` (API 35+) |
| **Keystore & Attestation (`MOB-08`, `MOB-14`)** | `AndroidKeyStore` AES-GCM + StrongBox (`setIsStrongBoxBacked(true)`, catching `StrongBoxUnavailableException`), `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)` | Same + `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`; Play Integrity `MEETS_STRONG_INTEGRITY` on Android 13+ | Same |
| **OAuth & App Links (`MOB-04`)** | Android Custom Tabs + verified App Links (`assetlinks.json`) + PKCE `S256` | Same | Same |

## 1. `network_security_config.xml` & Pinning (`MOB-03`, `MOB-13`, MASVS-NETWORK-1/2)

Attach `android:networkSecurityConfig="@xml/network_security_config"` on `<application>` in `AndroidManifest.xml`. Always include at least **two** SPKI pins (primary + backup) and an explicit `expiration` date so apps do not brick on certificate rotation:

```xml
<!-- android/app/src/main/res/xml/network_security_config.xml -->
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system" />
    </trust-anchors>
  </base-config>

  <domain-config cleartextTrafficPermitted="false">
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2027-06-01">
      <pin digest="SHA-256">PRIMARY_SPKI_BASE64_HASH_HERE=</pin>
      <pin digest="SHA-256">BACKUP_SPKI_BASE64_HASH_HERE=</pin>
    </pin-set>
  </domain-config>

  <!-- Debug-only override: Android ignores debug-overrides in release builds -->
  <debug-overrides>
    <trust-anchors>
      <certificates src="user" />
    </trust-anchors>
  </debug-overrides>
</network-security-config>
```

**Custom TLS Stack Caveat:** `network_security_config.xml` applies to Java/Kotlin OS networking (`OkHttp`, `HttpURLConnection`, Ktor `OkHttp`/`Android` engines). Non-OS stacks—such as Flutter's `dart:io` BoringSSL, Rust `reqwest`/`rustls`, or Ktor `CIO`—ignore XML pin-sets and require explicit TLS/adapter configuration (see `resources/stacks/flutter.md` and `resources/stacks/native-ffi-rust-cpp.md`).

## 2. Hardware Keystore, StrongBox, Biometrics & KMP Storage (`MOB-02`, `MOB-08`, MASVS-STORAGE-1 / AUTH-2)

- **Avoid Deprecated `EncryptedSharedPreferences`:** Google deprecated `androidx.security.crypto` (`EncryptedSharedPreferences` / `MasterKey`, `1.1.0-alpha07+`). Generate hardware-backed AES-GCM keys directly in `AndroidKeyStore` (`KeyGenerator`) paired with Jetpack DataStore (or Google Tink).
- **StrongBox & Biometric `CryptoObject`:** Prefer StrongBox (`setIsStrongBoxBacked(true)` on API 28+, falling back gracefully on `StrongBoxUnavailableException`), set `setInvalidatedByBiometricEnrollment(true)`, and wrap the AES-GCM `Cipher` in a `BiometricPrompt.CryptoObject` (never rely on a boolean `BiometricPrompt` callback alone, which Frida hooks in one line).
- **Kotlin Multiplatform (KMP) Storage Caveat:** `multiplatform-settings` defaults to plaintext `SharedPreferences` on Android—configure an encrypted Android Keystore-backed driver for tokens and credentials.

## 3. Safer Intents, Exported Components & `FileProvider` (`MOB-07`, MASVS-PLATFORM-1)

- **Exported Components & Dynamic Receivers:** Set `android:exported="false"` on internal Activities, Services, BroadcastReceivers, and ContentProviders. Register internal dynamic `BroadcastReceiver`s with `ContextCompat.RECEIVER_NOT_EXPORTED` (mandatory on API 34+) and enforce `PendingIntent.FLAG_IMMUTABLE` on all PendingIntents.
- **Intent Redirection (`MASTG-KNOW-0025`):** Never extract a nested `Intent` from external `extras` and pass it directly to `startActivity()` or `setResult()`. Strip untrusted flags/actions with `androidx.core.content.IntentSanitizer` or verify `forwardIntent.resolveActivity(packageManager)` matches an explicit allowlisted internal component.
- **`FileProvider` & `ContentProvider` Traversal:** Never declare `<root-path>` or broad `<external-path>` in `res/xml/file_paths.xml`; expose only narrow subdirectories via `<files-path>` or `<cache-path>`. In custom `ContentProvider.openFile()`, canonicalize with `File.canonicalPath` and verify it remains inside the expected private base directory.

## 4. Task Hijacking, Tapjacking, Compose `FLAG_SECURE`, Clipboard & Backup (`MOB-09`, `MOB-15`)

- **StrandHogg / Task Hijacking:** Set `android:taskAffinity=""` on launcher and sensitive activities in `AndroidManifest.xml` to block task-stack reparenting hijacks.
- **Tapjacking / Overlays:** Set `android:filterTouchesWhenObscured="true"` on sensitive controls (API 29+) AND call `window.setHideOverlayWindows(true)` (API 31+, requires `HIDE_OVERLAY_WINDOWS` permission) in sensitive Activities.
- **Screen Capture in Views & Jetpack Compose:** Set `FLAG_SECURE` on sensitive Activities. Because Jetpack Compose `Dialog` and Material 3 `ModalBottomSheet` render in separate window layers that may not inherit parent `FLAG_SECURE`, explicitly pass `ModalBottomSheetProperties(securePolicy = SecureFlagPolicy.SecureOn)` / `DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)`. On API 35+, optionally register `addScreenRecordingCallback` to mask sensitive content during active recording.
- **Clipboard Hygiene:** Avoid placing secrets in the system clipboard; when unavoidable (e.g., copying a recovery code), set `ClipDescription.EXTRA_IS_SENSITIVE` on the `ClipData` description extras (API 33+) so Android masks the visual clipboard preview.
- **Backup & D2D Rules:** Configure `android:dataExtractionRules="@xml/data_extraction_rules"` (excluding sensitive databases/prefs under both `<cloud-backup>` and `<device-transfer>`) alongside `android:allowBackup="false"` and `android:fullBackupContent` for API 29–30.

## 5. Google Play Integrity Attestation (`MOB-14`, MASVS-RESILIENCE-1)

Never trust a client-side `isRooted()` boolean. Enforce server-verified attestation with single-use nonces (`<= 2 min`):
1. Request a Play Integrity token via the Standard API (`StandardIntegrityManager`, preferred over legacy Classic), binding `requestHash = SHA256(serverNonce + requestBody)`.
2. Decrypt and verify the token on the backend via Google's server API: confirm `appRecognitionVerdict == PLAY_RECOGNIZED`, `requestHash` matches, and `deviceRecognitionVerdict` includes `MEETS_DEVICE_INTEGRITY` (baseline) or **`MEETS_STRONG_INTEGRITY`** (hardware-backed key attestation + locked bootloader on Android 13+ for high-value payments/auth).

## 6. Android WebView, Custom Tabs & Logout Hygiene (`MOB-04`, `MOB-05`, `MOB-16`)

- **OAuth via Custom Tabs:** Run OAuth 2.0 + PKCE (`S256`) inside Android Custom Tabs with verified HTTPS App Links (`assetlinks.json`), never an embedded `WebView`.
- **Origin-Scoped Bridge & Local Assets:** Prefer **`WebViewCompat.addWebMessageListener`** (`androidx.webkit`) restricted to an exact origin set (`setOf("https://app.example.com")`) over legacy `@JavascriptInterface`. Serve local HTML/JS via **`WebViewAssetLoader`** (`https://appassets.androidplatform.net/assets/...`) so `allowFileAccess` and `allowFileAccessFromFileURLs` stay `false`.
- **Navigation & Logout:** Reject `file://`, `content://`, `javascript:`, and untrusted hosts in `shouldOverrideUrlLoading`. On logout, wipe Keystore-backed session tokens, clear `CookieManager.getInstance().removeAllCookies(null)` and `WebStorage.getInstance().deleteAllData()`, and cancel queued background uploads containing PII.
