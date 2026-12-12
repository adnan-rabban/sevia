# Android Platform Security Deep Dive (Android 10+ Floor, Android 14–17 Active)

> Platform OS resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2 & Mobile Top 10:2024**).

**Activation Condition:** Load this module **only** when the project targets Android (`android/`, `AndroidManifest.xml`, `build.gradle*`, Android config in `app.json`/`app.config.*`/`eas.json`, or an Android-scoped request). For Expo/React Native, Flutter, or Rust/C++ NDK framework deltas, pair with the matching file in `resources/stacks/`—this file covers Android OS controls with zero framework duplication.

## Android OS Version Matrix

**Compatibility floor:** **Android 10+ (API 29+)**. **Actively patched OS lines** (as of Dec 2026): **Android 14–17** (Android 13 reached EOL Mar 2026). Declare explicit API-level guards whenever platform controls differ:

| Control | Android 10–11 (API 29–30) | Android 12–13 (API 31–33) | Android 14–17 (API 34–37) |
| :--- | :--- | :--- | :--- |
| **Backup & D2D Exclusion (`MOB-09`)** | `android:allowBackup="false"` + `android:fullBackupContent="@xml/backup_rules"` | Add `android:dataExtractionRules="@xml/data_extraction_rules"` covering `<cloud-backup>` and `<device-transfer>` | Same |
| **IPC, Safer Intents & DCL (`MOB-07`, `MOB-11`)** | `android:exported="false"` on internal components; explicit Intents | `PendingIntent.FLAG_IMMUTABLE` required on API 31+ | Mandatory `RECEIVER_NOT_EXPORTED` on internal dynamic `BroadcastReceiver`s & `setReadOnly()` on Java DCL `.dex`/`.jar`/`.apk` (API 34+); Android 16+ (API 36+) Intent-redirection hardening (never call `removeLaunchSecurityProtection()`) + `StrictMode` nested-intent checks; Android 17 (API 37+) read-only native DCL (`System.load()` throws `UnsatisfiedLinkError` if writable), `ACCESS_LOCAL_NETWORK`, and `USE_LOOPBACK_INTERFACE` |
| **Tapjacking, Capture, SMS OTP & Accessibility (`MOB-09`, `MOB-15`)** | `android:filterTouchesWhenObscured="true"` + `FLAG_SECURE` | Keep `filterTouchesWhenObscured="true"` AND `window.setHideOverlayWindows(true)` (`HIDE_OVERLAY_WINDOWS`); `EXTRA_IS_SENSITIVE` on clipboard (API 33+) | Same + `accessibilityDataSensitive` (API 34+) + Compose `SecureFlagPolicy.SecureOn` + `addScreenRecordingCallback` / OTP notification redaction (`RECEIVE_SENSITIVE_NOTIFICATIONS`, API 35+) + Android 16 **Advanced Protection Mode** (`AdvancedProtectionManager`) + Android 17 3-hour SMS OTP read delay (use SMS Retriever / SMS User Consent API, never `READ_SMS`) |
| **Keystore, TLS CT & Attestation (`MOB-02`, `MOB-08`, `MOB-14`)** | `AndroidKeyStore` AES-GCM + StrongBox (`setIsStrongBoxBacked(true)`, catching `StrongBoxUnavailableException`), `setInvalidatedByBiometricEnrollment(true)` | Same + `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`; Play Integrity `MEETS_STRONG_INTEGRITY` on Android 13+ | Same + Play Integrity Standard API `appAccessRiskVerdict` & `Device Recall` (SafetyNet shut down Jan 2025) + Android 17 default Certificate Transparency (CT), Quantum-Safe Keystore (`ML-DSA`), and hybrid APK signing (`v3.2`) |
| **OAuth, Passkeys & App Links (`MOB-04`, `MOB-08`)** | Android Custom Tabs / `AuthTabIntent` + verified App Links (`assetlinks.json`) + PKCE `S256` | Same + Jetpack `CredentialManager` (`androidx.credentials`) for Passkeys & Federated Sign-In | Same + Android 15+ **Dynamic App Links** (`assetlinks.json` `dynamic_app_link_components` `exclude: true`) & `AuthTabIntent` (`androidx.browser >= 1.9.0`) |

## Patterns

### Cleartext Traffic, Unpinned TLS & Custom-Stack Pinning Caveats (`MOB-03`, `MOB-13`, MASVS-NETWORK-1/2)

- **Tell:** Shipping `android:usesCleartextTraffic="true"`, trusting `<certificates src="user" />` outside `<debug-overrides>`, disabling Android 16/17 Certificate Transparency (`<certificateTransparency enabled="false"/>`) in release, pinning a single leaf certificate without a backup pin or expiration, or assuming `network_security_config.xml` secures non-OS HTTP clients.
- **Why:** Cleartext, disabled Certificate Transparency (default-enabled in Android 17), or user-CA trust enables passive/MitM credential interception on hostile Wi-Fi. A single leaf pin without rotation bricks installed apps on cert renewal. Non-OS TLS stacks (Flutter `dart:io` BoringSSL, Rust `reqwest`/`rustls`, Ktor `CIO`) ignore `network_security_config.xml` completely (`MOB-03`, `MOB-13`).
- **Fix:** Attach `android:networkSecurityConfig="@xml/network_security_config"` on `<application>` with `cleartextTrafficPermitted="false"`, system CAs only in release, dual SPKI pins (primary + backup) plus `expiration`, and explicit TLS adapters for non-OS stacks (see `resources/stacks/flutter.md` and `resources/stacks/native-ffi-rust-cpp.md`) (`MOB-03`, `MOB-13`):
  ```xml
  <!-- android/app/src/main/res/xml/network_security_config.xml -->
  <network-security-config>
    <base-config cleartextTrafficPermitted="false">
      <trust-anchors><certificates src="system" /></trust-anchors>
    </base-config>
    <domain-config cleartextTrafficPermitted="false">
      <domain includeSubdomains="true">api.example.com</domain>
      <pin-set expiration="2027-06-01">
        <pin digest="SHA-256">PRIMARY_SPKI_BASE64_HASH_HERE=</pin>
        <pin digest="SHA-256">BACKUP_SPKI_BASE64_HASH_HERE=</pin>
      </pin-set>
    </domain-config>
    <debug-overrides>
      <trust-anchors><certificates src="user" /></trust-anchors>
    </debug-overrides>
  </network-security-config>
  ```

### Deprecated `EncryptedSharedPreferences`, StrongBox & Biometric `CryptoObject` (`MOB-02`, `MOB-08`, MASVS-STORAGE-1 / AUTH-2)

- **Tell:** Storing tokens in plaintext `SharedPreferences` (including KMP `multiplatform-settings` defaults), adopting deprecated `androidx.security:security-crypto` (`EncryptedSharedPreferences`), or gating payments/vaults on a boolean `BiometricPrompt` callback alone without a `CryptoObject`.
- **Why:** Google deprecated `androidx.security:security-crypto` due to main-thread blocking and OEM keyset corruption bugs. Boolean-only `BiometricPrompt` callbacks are trivially bypassed in one line of Frida instrumentation because no hardware-bound cryptographic key was unlocked (`MOB-02`, `MOB-08`).
- **Fix:** Pair Jetpack DataStore with Google Tink or direct `AndroidKeyStore` AES-GCM keys (`KeyGenerator`); request StrongBox when `PackageManager.FEATURE_STRONGBOX_KEYSTORE` is present (catching `StrongBoxUnavailableException` to fall back to TEE); require `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` + `setInvalidatedByBiometricEnrollment(true)`; and wrap the `Cipher` in `BiometricPrompt.CryptoObject` (`MOB-02`, `MOB-08`).

### Exported Components, Intent Redirection, Loopback & Implicit Broadcasts (`MOB-07`, MASVS-PLATFORM-1, CWE-926 / CWE-927)

- **Tell:** Leaving internal Activities/Services/Receivers exported, registering dynamic `BroadcastReceiver`s without `RECEIVER_NOT_EXPORTED`, creating mutable `PendingIntent`s, extracting nested `Parcelable` Intents from external `extras` straight into `startActivity()` / `setResult()`, calling Android 16's `Intent.removeLaunchSecurityProtection()` opt-out on untrusted Intents, exposing unauthenticated `127.0.0.1` loopback/LAN listeners (`USE_LOOPBACK_INTERFACE` / Android 17 `ACCESS_LOCAL_NETWORK`), or calling `sendBroadcast(intent)` with tokens/PII without a target package or signature permission.
- **Why:** Exported proxy components that blindly forward nested Intents allow external apps to reach private internal components or steal URI grants (**Intent Redirection**, `MASTG-KNOW-0025`). Android 16 hardens Intent redirection by default, so invoking `removeLaunchSecurityProtection()` re-opens privilege escalation; unauthenticated loopback sockets allow cross-app local access; and implicit broadcasts without package scoping or signature permissions let any installed app sniff sensitive extras (`MASTG-TEST-0026`) (`MOB-07`).
- **Fix:** Set `android:exported="false"` on internal components, pass `ContextCompat.RECEIVER_NOT_EXPORTED` on internal dynamic receivers (mandatory API 34+), enforce `PendingIntent.FLAG_IMMUTABLE`, replace intra-app broadcasts with Kotlin `Flow` (or call `intent.setPackage(packageName)`), avoid unauthenticated loopback IPC, enable `StrictMode` nested-intent detection in debug builds, never call `removeLaunchSecurityProtection()` on untrusted Intents, and sanitize forwarded Intents with **`IntentSanitizer`** (`MOB-07`):
  ```kotlin
  val safeIntent = IntentSanitizer.Builder()
      .allowAction(Intent.ACTION_VIEW)
      .allowPackage(context.packageName)
      .build()
      .sanitizeByThrowing(incomingIntent)
  ```

### `ContentProvider` SQLi, `FileProvider` Oversharing & `DISPLAY_NAME` Path Traversal (`MOB-07`, `MOB-12`, MASVS-PLATFORM-1, CWE-22)

- **Tell:** Concatenating `Uri.getPathSegments()` or raw `selection` strings into SQL or `SQLiteQueryBuilder.appendWhere()` inside an exported `ContentProvider`; declaring `<root-path>`, `.`, or broad `<external-path>` entries in `res/xml/file_paths.xml`; or writing files picked via `ACTION_GET_CONTENT` / `ContentResolver` using `OpenableColumns.DISPLAY_NAME` directly as a filename (`CVE-2026-38093`).
- **Why:** Any installed app can query an exported `ContentProvider` to extract arbitrary SQLite tables via SQL injection (`MASTG-TEST-0339`). Overbroad `FileProvider` paths expose private app databases, tokens, and `SharedPreferences` to any app receiving a URI grant (`MASTG-TEST-0357`). A malicious local provider can return `../../shared_prefs/auth.xml` in `DISPLAY_NAME`, letting naive file pickers overwrite internal app data (`MOB-07`, `MOB-12`).
- **Fix:** Use parameterized `selection` / `selectionArgs` (`?` placeholders) and enable `SQLiteQueryBuilder.setStrict(true)` (never splicing URI segments into SQL). Restrict `file_paths.xml` strictly to narrow `<files-path>` or `<cache-path>` subdirectories (never `<root-path>` or `.`), verify `File.canonicalPath` containment inside custom `ContentProvider.openFile()`, and never trust `DISPLAY_NAME` as a path—generate a random UUID filename (or strip to `File(rawName).name` and assert `target.canonicalPath.startsWith(baseDir.canonicalPath + File.separator)`) (`MOB-07`, `MOB-12`).

### Writable Dynamic Code Loading (DCL) & Unverified Payloads (`MOB-11`, `MOB-12`, MASVS-CODE-4)

- **Tell:** Passing writable `.dex`, `.jar`, `.apk`, or `.so` files (or payloads stored on shared/external storage) to `DexClassLoader` / `PathClassLoader` / `System.load()`, or skipping cryptographic verification of dynamically fetched code modules.
- **Why:** Writable dynamic code paths allow local tampering and arbitrary code execution inside your app's UID. Starting in **Android 14 (API 34, `ENFORCE_READ_ONLY_JAVA_DCL`)**, Android throws a `SecurityException` whenever `DexClassLoader`/`PathClassLoader` loads a writable file; **Android 17 (API 37+)** extends this read-only enforcement to native DCL (`System.load()` throws `UnsatisfiedLinkError` on writable `.so` files) (`MOB-11`, `MOB-12`).
- **Fix:** Avoid runtime dynamic code loading unless strictly required (prefer Play Feature Delivery). Whenever DCL is unavoidable, store files exclusively in app-private `codeCacheDir`, verify a cryptographic signature before loading, and mark both Java (`.dex`/`.jar`/`.apk`) and native (`.so`) files read-only via `file.setReadOnly()` before passing them to `DexClassLoader` or `System.load()` (`MOB-11`, `MOB-12`).

### StrandHogg, Tapjacking, Compose `FLAG_SECURE`, Accessibility, Clipboard & Backup (`MOB-09`, `MOB-15`, `MOB-16`, MASWE-0006 / MASWE-0036)

- **Tell:** Leaving default `taskAffinity` on sensitive activities, omitting `FLAG_SECURE` on Jetpack Compose Dialogs/Sheets, exposing sensitive fields to non-accessibility-tool services or ignoring Android 16 Advanced Protection Mode (`AdvancedProtectionManager`), copying OTPs/recovery codes to clipboard without `EXTRA_IS_SENSITIVE`, allowing system autofill/keyboards on PIN/seed fields, or omitting `android:dataExtractionRules` for Android 12+.
- **Why:** Default `taskAffinity` enables StrandHogg task hijacking; Compose `Dialog` and `ModalBottomSheet` render in separate windows that may not inherit parent `FLAG_SECURE`; malicious Accessibility Services scrape sensitive inputs and OTP notifications unless hardened; Android 16 Advanced Protection Mode blocks unverified accessibility services and sideloading; unflagged clipboard writes appear in plaintext popups on Android 13+; omitting `dataExtractionRules` leaves secrets exposed to cloud/D2D transfers (`MOB-09`, `MOB-15`, `MOB-16`).
- **Fix:** Set `android:taskAffinity=""`, enable `android:filterTouchesWhenObscured="true"` (API 29+) AND `window.setHideOverlayWindows(true)` (`HIDE_OVERLAY_WINDOWS`, API 31+), mark sensitive views `accessibilityDataSensitive="yes"` (API 34+), pass `SecureFlagPolicy.SecureOn` on Compose `DialogProperties`/`ModalBottomSheetProperties` (plus `WindowManager.addScreenRecordingCallback` on API 35+), avoid depending on Accessibility Services for core flows (compatible with `AdvancedProtectionManager`), rely on Android 15/16 OTP redaction (`RECEIVE_SENSITIVE_NOTIFICATIONS` protected), attach `ClipDescription.EXTRA_IS_SENSITIVE` (API 33+) on unavoidable clipboard secrets, set `android:importantForAutofill="no"` and `textNoSuggestions` on OTP/PIN/seed inputs, and configure both `android:dataExtractionRules` (`<cloud-backup>` + `<device-transfer>`) and `android:allowBackup="false"` (`MOB-09`, `MOB-15`, `MOB-16`).

### Play Integrity Attestation, `CredentialManager` Passkeys, `AuthTabIntent`, Dynamic App Links & `WebViewCompat` (`MOB-04`, `MOB-05`, `MOB-08`, `MOB-14`, `MOB-16`)

- **Tell:** Relying on retired SafetyNet Attestation (shut down Jan 2025) or client-side `isRooted()` booleans; using deprecated Smart Lock / legacy Google Sign-In instead of `CredentialManager`; running OAuth in an embedded `WebView` or exposing hijackable custom-scheme manifest intent-filters when **`AuthTabIntent`** is available; requesting `READ_SMS` for OTP autofill (blocked by Android 17's 3-hour SMS OTP delay); exposing `@JavascriptInterface` to arbitrary origins; loading local assets via `file://` with `allowFileAccess = true`; or leaving WebView cookies intact on logout.
- **Why:** SafetyNet is defunct and client root checks are trivially hooked; embedded WebViews break OAuth anti-phishing isolation, and manifest-registered custom URL schemes can be hijacked by competing apps; `@JavascriptInterface` exposes native methods to any navigated page; `file://` weakens Same-Origin Policy (`MOB-04`, `MOB-05`, `MOB-14`, `MOB-16`).
- **Fix:** Enforce server-verified **Play Integrity Standard API** (`StandardIntegrityManager.prepareIntegrityToken()`, binding `requestHash = SHA256(serverNonce + requestBody)`, requiring `PLAY_RECOGNIZED` + `MEETS_DEVICE_INTEGRITY` or **`MEETS_STRONG_INTEGRITY`** on Android 13+, and inspecting **`appAccessRiskVerdict`** for screen-capture/overlay/accessibility abuse and **`Device Recall`** for cross-reinstall anti-abuse). Adopt Jetpack **`CredentialManager`** (`androidx.credentials:credentials`) for Passkeys/Federated Sign-In with backend verification, and use **SMS Retriever / SMS User Consent API** instead of `READ_SMS`. Prefer AndroidX **`AuthTabIntent`** (`androidx.browser >= 1.9.0`, `AuthTabIntent.registerActivityResultLauncher`, returning OAuth redirect URIs directly via `ActivityResultLauncher` and falling back cleanly to Custom Tabs) with verified HTTPS App Links (`assetlinks.json`, optionally using Android 15+ **Dynamic App Links** `relation_extensions` → `dynamic_app_link_components` `exclude: true` while keeping static manifest scopes tight for Android `<= 14`). Prefer origin-scoped **`WebViewCompat.addWebMessageListener`** over `@JavascriptInterface`, serve bundled assets via **`WebViewAssetLoader`** (`https://appassets.androidplatform.net/assets/...`, keeping `allowFileAccess` / `allowFileAccessFromFileURLs` `false`), reject `file://`/`content://`/`javascript:` in `shouldOverrideUrlLoading`, and wipe Keystore tokens, `CookieManager`, and `WebStorage` on logout (`MOB-04`, `MOB-05`, `MOB-08`, `MOB-14`, `MOB-16`).

## OWASP Mobile Top 10:2024, MASVS v2.1 / MASWE v1.0 & CWE Cross-Walk

| Mobile Top 10:2024 | OWASP MASVS v2.1 / MASWE v1.0 | Primary CWEs | `sevia` Rules |
| :--- | :--- | :--- | :--- |
| **M1: Improper Credential Usage** | `MASVS-STORAGE-2`, `MASVS-AUTH-1` (`MASWE-0001`, `MASWE-0018`) | `CWE-798`, `CWE-522` | `MOB-01`, `MOB-02`, `MOB-06` |
| **M2: Inadequate Supply Chain Security** | `MASVS-CODE-2`, `MASVS-CODE-4` (`MASWE-0042`) | `CWE-1104`, `CWE-494` | `MOB-11`, `MOB-12` |
| **M3: Insecure Authentication/Authorization** | `MASVS-AUTH-1`, `MASVS-AUTH-2` (`MASWE-0018`, `MASWE-0024`) | `CWE-287`, `CWE-863` | `MOB-04`, `MOB-06`, `MOB-08` |
| **M4: Insufficient Input/Output Validation** | `MASVS-PLATFORM-1`, `MASVS-PLATFORM-2` (`MASWE-0029`, `MASWE-0050`) | `CWE-22`, `CWE-89`, `CWE-749` | `MOB-04`, `MOB-05`, `MOB-07` |
| **M5: Insecure Communication** | `MASVS-NETWORK-1`, `MASVS-NETWORK-2` (`MASWE-0026`, `MASWE-0027`, `MASWE-0028`) | `CWE-295`, `CWE-319` | `MOB-03`, `MOB-13` |
| **M6: Inadequate Privacy Controls** | `MASVS-STORAGE-2`, `MASVS-PRIVACY` (`MASWE-0036`, `MASWE-0037`) | `CWE-359`, `CWE-532` | `MOB-09`, `MOB-10`, `MOB-12` |
| **M7: Insufficient Binary Protections** | `MASVS-RESILIENCE-1`, `MASVS-RESILIENCE-3` (`MASWE-0061`, `MASWE-0065`) | `CWE-489`, `CWE-693` | `MOB-11`, `MOB-14` |
| **M8: Security Misconfiguration** | `MASVS-PLATFORM-1`, `MASVS-PLATFORM-3` (`MASWE-0031`, `MASWE-0034`, `MASWE-0035`) | `CWE-926`, `CWE-927`, `CWE-1021` | `MOB-05`, `MOB-07`, `MOB-15`, `MOB-16` |
| **M9: Insecure Data Storage** | `MASVS-STORAGE-1`, `MASVS-STORAGE-2` (`MASWE-0001`, `MASWE-0006`) | `CWE-312`, `CWE-922` | `MOB-02`, `MOB-09`, `MOB-10`, `MOB-16` |
| **M10: Insufficient Cryptography** | `MASVS-CRYPTO-1`, `MASVS-CRYPTO-2` (`MASWE-0007`–`0016`) | `CWE-327`, `CWE-330`, `CWE-338` | `MOB-02`, `MOB-08`, `MOB-13` |

## Android Security Checklist

- [ ] `network_security_config.xml` sets `cleartextTrafficPermitted="false"`, trusts `system` CAs only in release, includes dual SPKI pins + `expiration`, and non-OS TLS stacks configure native/explicit pinning (`MOB-03`, `MOB-13`).
- [ ] Tokens use `AndroidKeyStore` AES-GCM (StrongBox with `StrongBoxUnavailableException` fallback) + Jetpack DataStore/Tink (not deprecated `EncryptedSharedPreferences`), and biometric vaults wrap `BiometricPrompt.CryptoObject` (`MOB-02`, `MOB-08`).
- [ ] Internal components set `android:exported="false"`, dynamic receivers pass `RECEIVER_NOT_EXPORTED`, PendingIntents are `FLAG_IMMUTABLE`, forwarded Intents use `IntentSanitizer` (never `removeLaunchSecurityProtection()`), and sensitive broadcasts/loopback IPC are authenticated (`MOB-07`).
- [ ] Exported `ContentProvider`s use parameterized queries + `setStrict(true)`; `file_paths.xml` omits `<root-path>` / `.`; `openFile()` and `ContentResolver` `DISPLAY_NAME` file writes (`CVE-2026-38093`) sanitize names and verify `canonicalPath` containment (`MOB-07`, `MOB-12`).
- [ ] Any unavoidable Java or native DCL (`.dex`/`.jar`/`.so`) files reside in app-private storage, pass signature verification, and call `setReadOnly()` before `DexClassLoader` or `System.load()` (`MOB-11`, `MOB-12`).
- [ ] `taskAffinity=""`, `filterTouchesWhenObscured="true"`, `setHideOverlayWindows(true)`, `accessibilityDataSensitive="yes"`, Compose `SecureFlagPolicy.SecureOn`, `EXTRA_IS_SENSITIVE`, `importantForAutofill="no"`, and `dataExtractionRules` + `allowBackup="false"` are configured (`MOB-09`, `MOB-15`, `MOB-16`).
- [ ] High-risk APIs verify Play Integrity Standard API (`requestHash`, `MEETS_STRONG_INTEGRITY`, `appAccessRiskVerdict`, `Device Recall`); Passkeys use Jetpack `CredentialManager`; OAuth uses `AuthTabIntent` / Custom Tabs + verified App Links (`assetlinks.json` / `dynamic_app_link_components`); WebViews use `WebViewCompat.addWebMessageListener` + `WebViewAssetLoader` and clear cookies/storage on logout (`MOB-04`, `MOB-05`, `MOB-08`, `MOB-14`, `MOB-16`).
