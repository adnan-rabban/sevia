# Mobile Security Deep Dive (Android 10+, iOS 18+, Expo/React Native, Flutter)

> Companion resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, aligned with **OWASP MASVS v2.1 / MASTG v2**).

## 0. Minimum OS Baseline & Per-Version Controls

Assumed baseline targets: **Android 10+ (API 29+)** and **iOS 18+**. Always declare OS-version guards when behavior differs across API levels:

| Control | Android 10-11 (API 29-30) | Android 12+ (API 31+) | iOS 18+ |
| :--- | :--- | :--- | :--- |
| **Backup & D2D Exclusion (`MOB-09`)** | `android:allowBackup="false"` and `android:fullBackupContent="@xml/backup_rules"` | Add `android:dataExtractionRules="@xml/data_extraction_rules"` covering both `<cloud-backup>` and `<device-transfer>` (`allowBackup="false"` alone does not block all D2D transfers) | Set `NSURLIsExcludedFromBackupKey` on sensitive local files; use `*ThisDeviceOnly` Keychain accessibility |
| **Tapjacking Defense (`MOB-15`)** | `android:filterTouchesWhenObscured="true"` on sensitive views/buttons | Keep `filterTouchesWhenObscured="true"` AND call `window.setHideOverlayWindows(true)` (requires `<uses-permission android:name="android.permission.HIDE_OVERLAY_WINDOWS" />`) | System sandboxing prevents third-party app overlays |
| **Hardware Keystore & Biometrics (`MOB-08`)** | Android Keystore AES-GCM + StrongBox (`setIsStrongBoxBacked(true)` on API 28+, catching `StrongBoxUnavailableException`), `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)` | Same + `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` | Secure Enclave / Keychain `SecAccessControl` with `.biometryCurrentSet` |
| **Privacy Blur & Manifest (`MOB-09`, `MOB-12`)** | `FLAG_SECURE` on sensitive Activities | Same | Apply blur overlay in `sceneWillResignActive(_:)` (UIScene lifecycle) and maintain `PrivacyInfo.xcprivacy` Required Reason API entries (including third-party SDKs) |
| **Interactive OAuth / Login (`MOB-04`)** | Android Custom Tabs + App Links (`assetlinks.json`) + PKCE `S256` | Same | `ASWebAuthenticationSession` + Universal Links (`apple-app-site-association`) + PKCE `S256` (never embedded `WKWebView`) |

## 1. Android `network_security_config.xml` & Certificate Pinning (`MOB-03`, `MOB-13`, MASVS-NETWORK-1/2)

Attach `android:networkSecurityConfig="@xml/network_security_config"` on `<application>` in `AndroidManifest.xml`. Always include at least **two** SPKI pins (primary + backup) and an explicit `expiration` date so apps do not brick on cert rotation.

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

On iOS (`Info.plist`), use `NSAppTransportSecurity` with `NSPinnedDomains` (iOS 14+ native SPKI pinning, no custom `NSURLSessionDelegate` needed):

```xml
<key>NSAppTransportSecurity</key>
<dict>
  <key>NSAllowsArbitraryLoads</key>
  <false/>
  <key>NSPinnedDomains</key>
  <dict>
    <key>api.example.com</key>
    <dict>
      <key>NSIncludesSubdomains</key><true/>
      <key>NSPinnedLeafIdentities</key>
      <array>
        <dict><key>SPKI-SHA256-BASE64</key><string>PRIMARY_SPKI_BASE64_HASH_HERE=</string></dict>
        <dict><key>SPKI-SHA256-BASE64</key><string>BACKUP_SPKI_BASE64_HASH_HERE=</string></dict>
      </array>
    </dict>
  </dict>
</dict>
```

## 2. Play Integrity & Apple App Attest (`MOB-14`, MASVS-RESILIENCE-1)

Never trust a client-side boolean (`isRooted() === false`); Frida hooks it in one line. Enforce server-verified attestation with single-use nonces:

1. Client requests a short-lived (`<= 2 min`) CSPRNG `nonce` bound to the action/user from the backend.
2. **Android:** Request a Play Integrity token (`StandardIntegrityManager` / `IntegrityManager`) hashing `nonce + requestBody`. Send the signed token to the backend and decrypt/verify via Google's server API (`appRecognitionVerdict == PLAY_RECOGNIZED`, `deviceRecognitionVerdict` includes `MEETS_DEVICE_INTEGRITY`, and `requestHash` matches).
3. **iOS:** Generate an App Attest key (`DCAppAttestService.shared.generateKey`), attest it once against Apple's certificate chain on the server, then sign high-risk requests with `generateAssertion` over `SHA256(clientData + serverNonce)` and verify the counter monotonically increases server-side.

## 3. Task Hijacking, Tapjacking & Backup Defense (`MOB-09`, `MOB-15`, MASVS-STORAGE-2 / PLATFORM-3)

- **StrandHogg / Task Hijacking:** Set `android:taskAffinity=""` on activities in `AndroidManifest.xml` (especially launcher and auth activities) so a malicious app cannot hijack your task stack via matching `taskAffinity` + `allowTaskReparenting`.
- **Tapjacking / Overlay Attacks:**
  - Set `android:filterTouchesWhenObscured="true"` on sensitive buttons/views (works on Android 10-11 / API 29-30 and above).
  - On Android 12+ (API 31+), declare `<uses-permission android:name="android.permission.HIDE_OVERLAY_WINDOWS" />` and call `if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)` in sensitive Activities to block non-system overlays completely.
- **Backup & D2D Transfer Rules (API 31+):** Configure `android:dataExtractionRules="@xml/data_extraction_rules"` (excluding sensitive databases/prefs under both `<cloud-backup>` and `<device-transfer>`) alongside `android:allowBackup="false"` and `android:fullBackupContent` for API 29-30 compatibility.

## 4. Hardware-Backed Storage & Biometric Binding (`MOB-02`, `MOB-08`, MASVS-STORAGE-1 / AUTH-2)

- **Android Native:** Avoid deprecated `androidx.security.crypto` (`EncryptedSharedPreferences` / `MasterKey`, deprecated by Google since `1.1.0-alpha07`). Generate hardware-backed AES-GCM keys directly in `AndroidKeyStore` (`KeyGenerator`) paired with Jetpack DataStore (or Google Tink). Prefer StrongBox (`setIsStrongBoxBacked(true)` on API 28+, falling back cleanly on `StrongBoxUnavailableException`), and set `setInvalidatedByBiometricEnrollment(true)` for biometric-bound keys.
- **Expo / React Native:** Use `expo-secure-store` (`SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`) or `react-native-keychain` with `ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY` + `ACCESS_CONTROL.BIOMETRY_CURRENT_SET`.
- **Flutter:** Use `flutter_secure_storage` (`>= 10`) with default `AndroidOptions()` (custom RSA OAEP + AES-GCM ciphers) and `IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device)`. Do **not** set deprecated `encryptedSharedPreferences: true` (removed in v11; apps upgrading from v9 must migrate through v10 first to avoid data loss).
- **Biometric CryptoObject:** Avoid calling `BiometricPrompt.authenticate(promptInfo)` without a `CryptoObject` when unlocking vaults or signing transactions; wrap the AES-GCM `Cipher` from Android Keystore (`setUserAuthenticationRequired(true)`) so the key is unusable without hardware-verified biometric auth.

## 5. WebView, OAuth & Logout Hygiene (`MOB-04`, `MOB-05`, `MOB-16`, MASVS-PLATFORM-1/2)

- **System Browser for OAuth:** Run OAuth 2.0 + PKCE (`S256`) login inside `ASWebAuthenticationSession` (iOS) or Android Custom Tabs rather than embedded WebViews so session isolation and anti-phishing browser chrome are preserved.
- **Strict Origin Allowlist:** Reject `file://`, `content://`, `javascript:`, and unknown hosts in `onShouldStartLoadWithRequest` (RN) / `shouldOverrideUrlLoading` (Android) / `decidePolicyFor navigationAction` (iOS).
- **Logout Cleanup:** Explicitly wipe Keychain/SecureStore tokens, clear WebView cookies & storage (`CookieManager.getInstance().removeAllCookies(null)` / `WKWebsiteDataStore.default().removeData(...)`), and cancel queued background uploads containing user PII.
