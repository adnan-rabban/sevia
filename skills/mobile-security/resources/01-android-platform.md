# Android Platform Security Deep Dive (Android 10+ Floor, Android 14–17 Active)

> Platform OS resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASTG v2**).

**Activation Condition:** Load this module **only** when the project targets Android (`android/`, `AndroidManifest.xml`, `build.gradle*`, Android config in `app.json`/`app.config.*`/`eas.json`, or an Android-scoped request). For Expo/React Native, Flutter, or Rust/C++ NDK framework deltas, pair with the matching file in `resources/stacks/`—this file covers Android OS controls with zero framework duplication.

## Android OS Version Matrix

**Compatibility floor:** **Android 10+ (API 29+)**. **Actively patched OS lines** (as of Dec 2026): **Android 14–17** (Android 13 reached EOL Mar 2026). Declare explicit API-level guards whenever platform controls differ:

| Control | Android 10–11 (API 29–30) | Android 12–13 (API 31–33) | Android 14–16+ (API 34+) |
| :--- | :--- | :--- | :--- |
| **Backup & D2D Exclusion (`MOB-09`)** | `android:allowBackup="false"` + `android:fullBackupContent="@xml/backup_rules"` | Add `android:dataExtractionRules="@xml/data_extraction_rules"` covering `<cloud-backup>` and `<device-transfer>` | Same |
| **IPC, Safer Intents & DCL (`MOB-07`, `MOB-11`)** | `android:exported="false"` on internal components; explicit Intents | `PendingIntent.FLAG_IMMUTABLE` required on API 31+ | Mandatory `RECEIVER_NOT_EXPORTED` on internal dynamic `BroadcastReceiver`s; `IntentSanitizer`; mandatory `setReadOnly()` on DCL `.dex`/`.jar`/`.apk` files |
| **Tapjacking & Capture (`MOB-09`, `MOB-15`)** | `android:filterTouchesWhenObscured="true"` + `FLAG_SECURE` | Keep `filterTouchesWhenObscured="true"` AND `window.setHideOverlayWindows(true)` (`HIDE_OVERLAY_WINDOWS`); `EXTRA_IS_SENSITIVE` on clipboard (API 33+) | Same + `SecureFlagPolicy.SecureOn` on Compose Dialogs/Sheets + `addScreenRecordingCallback` (API 35+) |
| **Keystore & Attestation (`MOB-08`, `MOB-14`)** | `AndroidKeyStore` AES-GCM + StrongBox (`setIsStrongBoxBacked(true)`, catching `StrongBoxUnavailableException`), `setInvalidatedByBiometricEnrollment(true)` | Same + `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`; Play Integrity `MEETS_STRONG_INTEGRITY` on Android 13+ | Same |
| **OAuth & App Links (`MOB-04`)** | Android Custom Tabs + verified App Links (`assetlinks.json`) + PKCE `S256` | Same | Same |

## Patterns

### Cleartext Traffic, Unpinned TLS & Custom-Stack Pinning Caveats (`MOB-03`, `MOB-13`, MASVS-NETWORK-1/2)

- **Tell:** Shipping `android:usesCleartextTraffic="true"`, trusting `<certificates src="user" />` outside `<debug-overrides>`, pinning a single leaf certificate without a backup pin or expiration, or assuming `network_security_config.xml` secures non-OS HTTP clients.
- **Why:** Cleartext or user-CA trust enables passive/MitM credential interception on hostile Wi-Fi. A single leaf pin without rotation bricks installed apps on cert renewal. Non-OS TLS stacks (Flutter `dart:io` BoringSSL, Rust `reqwest`/`rustls`, Ktor `CIO`) ignore `network_security_config.xml` completely (`MOB-03`, `MOB-13`).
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

### Exported Components, Intent Redirection & Implicit Broadcast Sniffing (`MOB-07`, MASVS-PLATFORM-1)

- **Tell:** Leaving internal Activities/Services/Receivers exported, registering dynamic `BroadcastReceiver`s without `RECEIVER_NOT_EXPORTED`, creating mutable `PendingIntent`s, extracting nested `Parcelable` Intents from external `extras` straight into `startActivity()` / `setResult()`, or calling `sendBroadcast(intent)` with tokens/PII without a target package or signature permission.
- **Why:** Exported proxy components that blindly forward nested Intents allow external apps to reach private internal components or steal URI grants (**Intent Redirection**, `MASTG-KNOW-0025`). Implicit broadcasts without package scoping or signature permissions allow any installed app with a matching filter to sniff sensitive extras (`MASTG-TEST-0026`) (`MOB-07`).
- **Fix:** Set `android:exported="false"` on internal components, pass `ContextCompat.RECEIVER_NOT_EXPORTED` on internal dynamic receivers (mandatory API 34+), enforce `PendingIntent.FLAG_IMMUTABLE`, replace intra-app broadcasts with Kotlin `Flow` (or call `intent.setPackage(packageName)`), and sanitize forwarded Intents with **`IntentSanitizer`** (`MOB-07`):
  ```kotlin
  val safeIntent = IntentSanitizer.Builder()
      .allowAction(Intent.ACTION_VIEW)
      .allowPackage(context.packageName)
      .build()
      .sanitizeByThrowing(incomingIntent)
  ```

### `ContentProvider` Local SQL Injection & `FileProvider` Oversharing (`MOB-07`, MASVS-PLATFORM-1)

- **Tell:** Concatenating `Uri.getPathSegments()` or raw `selection` strings into SQL or `SQLiteQueryBuilder.appendWhere()` inside an exported `ContentProvider`, or declaring `<root-path>`, `.`, or broad `<external-path>` entries in `res/xml/file_paths.xml`.
- **Why:** Any installed app can query an exported `ContentProvider` to extract arbitrary SQLite tables via SQL injection (`MASTG-TEST-0339`). Overbroad `FileProvider` paths expose private app databases, tokens, and `SharedPreferences` to any app receiving a URI grant (`MASTG-TEST-0357`) (`MOB-07`).
- **Fix:** Use parameterized `selection` / `selectionArgs` (`?` placeholders) and enable `SQLiteQueryBuilder.setStrict(true)` (never splicing URI segments into SQL). Restrict `file_paths.xml` strictly to narrow `<files-path>` or `<cache-path>` subdirectories (never `<root-path>` or `.`), and verify `File.canonicalPath` containment inside custom `ContentProvider.openFile()` (`MOB-07`).

### Writable Dynamic Code Loading (DCL) & Unverified Payloads (`MOB-11`, `MOB-12`, MASVS-CODE-4)

- **Tell:** Passing writable `.dex`, `.jar`, `.apk`, or `.so` files (or payloads stored on shared/external storage) to `DexClassLoader` / `PathClassLoader` / `System.load()`, or skipping cryptographic verification of dynamically fetched code modules.
- **Why:** Writable dynamic code paths allow local tampering and arbitrary code execution inside your app's UID. Starting in **Android 14 (API 34, `ENFORCE_READ_ONLY_JAVA_DCL`)**, Android throws a `SecurityException` whenever `DexClassLoader`/`PathClassLoader` loads a writable file (`MOB-11`, `MOB-12`).
- **Fix:** Avoid runtime dynamic code loading unless strictly required (prefer Play Feature Delivery). Whenever DCL is unavoidable, store files exclusively in app-private `codeCacheDir`, verify a cryptographic signature before loading, and mark files read-only via `file.setReadOnly()` before passing them to `DexClassLoader` (`MOB-11`, `MOB-12`).

### StrandHogg, Tapjacking, Compose `FLAG_SECURE`, Clipboard, Autofill & Backup (`MOB-09`, `MOB-15`, `MOB-16`)

- **Tell:** Leaving default `taskAffinity` on sensitive activities, omitting `FLAG_SECURE` on Jetpack Compose Dialogs/Sheets, copying OTPs/recovery codes to clipboard without `EXTRA_IS_SENSITIVE`, allowing system autofill/keyboards on PIN/seed fields, or omitting `android:dataExtractionRules` for Android 12+.
- **Why:** Default `taskAffinity` enables StrandHogg task hijacking; Compose `Dialog` and `ModalBottomSheet` render in separate windows that may not inherit parent `FLAG_SECURE`; unflagged clipboard writes appear in plaintext popups on Android 13+; omitting `dataExtractionRules` leaves secrets exposed to cloud/D2D transfers (`MOB-09`, `MOB-15`, `MOB-16`).
- **Fix:** Set `android:taskAffinity=""`, enable `android:filterTouchesWhenObscured="true"` (API 29+) AND `window.setHideOverlayWindows(true)` (`HIDE_OVERLAY_WINDOWS`, API 31+), pass `SecureFlagPolicy.SecureOn` on Compose `DialogProperties`/`ModalBottomSheetProperties` (plus `WindowManager.addScreenRecordingCallback` on API 35+), attach `ClipDescription.EXTRA_IS_SENSITIVE` (API 33+) on unavoidable clipboard secrets, set `android:importantForAutofill="no"` and `textNoSuggestions` on OTP/PIN/seed inputs, and configure both `android:dataExtractionRules` (`<cloud-backup>` + `<device-transfer>`) and `android:allowBackup="false"` (`MOB-09`, `MOB-15`, `MOB-16`).

### Play Integrity Attestation, `WebViewCompat`, `WebViewAssetLoader` & Custom Tabs (`MOB-04`, `MOB-05`, `MOB-14`, `MOB-16`)

- **Tell:** Gating high-value actions on client-side `isRooted()` booleans, running OAuth in an embedded `WebView`, exposing `@JavascriptInterface` to arbitrary origins, loading local assets via `file://` with `allowFileAccess = true`, or leaving WebView cookies intact on logout.
- **Why:** Client root checks are trivially hooked; embedded WebViews break OAuth anti-phishing isolation; `@JavascriptInterface` exposes native methods to any navigated page; `file://` weakens Same-Origin Policy (`MOB-04`, `MOB-05`, `MOB-14`, `MOB-16`).
- **Fix:** Enforce server-verified **Play Integrity Standard API** (`StandardIntegrityManager.prepareIntegrityToken()`, binding `requestHash = SHA256(serverNonce + requestBody)` and requiring `PLAY_RECOGNIZED` + `MEETS_DEVICE_INTEGRITY` or **`MEETS_STRONG_INTEGRITY`** on Android 13+ for high-risk actions). Run OAuth 2.0 + PKCE (`S256`) inside Android Custom Tabs with verified App Links (`assetlinks.json`). Prefer origin-scoped **`WebViewCompat.addWebMessageListener`** over `@JavascriptInterface`, serve bundled assets via **`WebViewAssetLoader`** (`https://appassets.androidplatform.net/assets/...`, keeping `allowFileAccess` / `allowFileAccessFromFileURLs` `false`), reject `file://`/`content://`/`javascript:` in `shouldOverrideUrlLoading`, and wipe Keystore tokens, `CookieManager`, and `WebStorage` on logout (`MOB-04`, `MOB-05`, `MOB-14`, `MOB-16`).

## Android Security Checklist

- [ ] `network_security_config.xml` sets `cleartextTrafficPermitted="false"`, trusts `system` CAs only in release, includes dual SPKI pins + `expiration`, and non-OS TLS stacks configure native/explicit pinning (`MOB-03`, `MOB-13`).
- [ ] Tokens use `AndroidKeyStore` AES-GCM (StrongBox with `StrongBoxUnavailableException` fallback) + Jetpack DataStore/Tink (not deprecated `EncryptedSharedPreferences`), and biometric vaults wrap `BiometricPrompt.CryptoObject` (`MOB-02`, `MOB-08`).
- [ ] Internal components set `android:exported="false"`, dynamic receivers pass `RECEIVER_NOT_EXPORTED`, PendingIntents are `FLAG_IMMUTABLE`, forwarded Intents use `IntentSanitizer`, and sensitive broadcasts never run implicitly (`MOB-07`).
- [ ] Exported `ContentProvider`s use parameterized queries + `setStrict(true)`; `file_paths.xml` omits `<root-path>` / `.`; `openFile()` verifies `canonicalPath` containment (`MOB-07`).
- [ ] Any unavoidable DCL `.dex`/`.jar` files reside in app-private storage, pass signature verification, and call `setReadOnly()` before loading (`MOB-11`, `MOB-12`).
- [ ] `taskAffinity=""`, `filterTouchesWhenObscured="true"`, `setHideOverlayWindows(true)`, Compose `SecureFlagPolicy.SecureOn`, `EXTRA_IS_SENSITIVE`, `importantForAutofill="no"`, and `dataExtractionRules` + `allowBackup="false"` are configured (`MOB-09`, `MOB-15`, `MOB-16`).
- [ ] High-risk APIs verify Play Integrity Standard API (`requestHash` + `MEETS_STRONG_INTEGRITY`); OAuth uses Custom Tabs + App Links; WebViews use `WebViewCompat.addWebMessageListener` + `WebViewAssetLoader` and clear cookies/storage on logout (`MOB-04`, `MOB-05`, `MOB-14`, `MOB-16`).
