# iOS Platform Security Deep Dive (iOS 18+ Floor, iOS 18 / 26 / 27+ Active)

> Platform OS resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASTG v2**).

**Activation Condition:** Load this module **only** when the project targets iOS (`ios/`, `Info.plist`, `PrivacyInfo.xcprivacy`, `*.xcodeproj`/`*.xcworkspace`, iOS config in `app.json`/`app.config.*`/`eas.json`, or an iOS-scoped request). For Expo/React Native, Flutter, or Rust/C++ FFI framework deltas, pair with the matching file in `resources/stacks/`.

## 0. iOS OS Baseline & Support Scope

**Compatibility floor:** **iOS 18+**. **Actively patched Apple OS lines** (as of Dec 2026): **iOS 18 (security updates), iOS 26, and iOS 27+**. All guidance assumes modern `UIScene` lifecycle, App Transport Security (ATS), Secure Enclave Keychain access controls, and `PrivacyInfo.xcprivacy` enforcement.

## 1. ATS (`Info.plist`) & `NSPinnedDomains` Caveats (`MOB-03`, `MOB-13`, MASVS-NETWORK-1/2)

Keep `NSAllowsArbitraryLoads` set to `false` in release builds. For native `URLSession` / `CFNetwork` SPKI pinning, declare `NSPinnedDomains` in `Info.plist`. Prefer **`NSPinnedCAIdentities`** (intermediate/root CAs with a backup pin) over leaf-only pins because `Info.plist` has **no `expiration` attribute** and unrotated leaf pins can brick installed apps:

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
      <key>NSPinnedCAIdentities</key>
      <array>
        <dict><key>SPKI-SHA256-BASE64</key><string>PRIMARY_CA_SPKI_BASE64_HASH_HERE=</string></dict>
        <dict><key>SPKI-SHA256-BASE64</key><string>BACKUP_CA_SPKI_BASE64_HASH_HERE=</string></dict>
      </array>
    </dict>
  </dict>
</dict>
```

**Critical iOS Pinning Caveats (Avoid False Security):**
- **`WKWebView` & `SFSafariViewController`:** `NSPinnedDomains` is **not reliably enforced** inside `WKWebView` (only `URLSession` / `CFNetwork` honor it consistently). If embedded WebViews communicate with pinned APIs, evaluate server trust explicitly in `WKNavigationDelegate` (`didReceive challenge:`).
- **Non-`URLSession` Stacks:** Flutter's default `dart:io` BoringSSL, Rust `reqwest`/`rustls`, and Ktor `CIO` ignore `Info.plist` `NSPinnedDomains`; use native OS adapters (`cupertino_http`, `rustls-platform-verifier`, Ktor `Darwin`) or explicit SPKI verification (see `resources/stacks/flutter.md` and `resources/stacks/native-ffi-rust-cpp.md`).

## 2. Keychain, Uninstall Persistence Trap & Secure Enclave (`MOB-02`, `MOB-08`, MASVS-STORAGE-1 / AUTH-2)

- **Keychain Accessibility:** Store access/refresh tokens, session cookies, and local DB keys in iOS Keychain using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (or `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` for foreground-only vaults)—never `Always` and never plaintext `UserDefaults` (note: KMP `multiplatform-settings` defaults to plaintext `NSUserDefaults` unless configured with a Keychain driver).
- **Keychain Persistence Across App Uninstalls (OWASP MASTG):** Unlike `UserDefaults` and sandbox files, **iOS Keychain items survive app deletion**. On shared or resold devices, reinstalling the app can silently resurrect a previous user's session. Detect fresh installations via a `UserDefaults` first-run sentinel flag and explicitly purge app Keychain items when the sentinel is absent:
  ```swift
  let sentinelKey = "app.hasInitializedInstall"
  if !UserDefaults.standard.bool(forKey: sentinelKey) {
      KeychainStore.deleteAllAppItems()
      UserDefaults.standard.set(true, forKey: sentinelKey)
  }
  ```
- **Hardware Biometric Binding:** Never gate vault unlocks or payments on a boolean `LAContext.evaluatePolicy` check alone (trivially bypassed via Frida). Bind secrets to a Secure Enclave / Keychain item created with `SecAccessControlCreateWithFlags(..., .biometryCurrentSet, ...)` so enrolling a new Face ID/Touch ID invalidates the key.
- **Access Groups:** Restrict `keychain-access-groups` and App Groups entitlements strictly to extensions that genuinely require shared state.

## 3. Apple App Attest & DeviceCheck (`MOB-14`, MASVS-RESILIENCE-1)

Never rely on client-only jailbreak detection booleans. Enforce server-verified attestation with single-use nonces (`<= 2 min`):
1. Generate a hardware-backed App Attest key (`DCAppAttestService.shared.generateKey`) and attest it once on the backend against Apple's App Attest root CA chain, verifying app ID (`teamID.bundleID`) and challenge hash.
2. For high-risk requests (signup, payments, voucher claims), sign `SHA256(clientData + singleUseServerNonce)` using `generateAssertion` and verify on the backend that the signature is valid and the assertion counter increases monotonically.

## 4. Privacy Blur, Pasteboard, `URLCache`, Backup & `PrivacyInfo.xcprivacy` (`MOB-09`, `MOB-12`, `MOB-16`)

- **App Switcher Privacy Blur:** Apply an opaque blur/cover view in `sceneWillResignActive(_:)` (and `applicationWillResignActive(_:)` for legacy non-scene apps) so iOS does not snapshot sensitive balances, PINs, or PII into the task switcher.
- **Pasteboard & Universal Clipboard Leakage (`UIPasteboard`):** Copying secrets to `UIPasteboard.general` syncs them across the user's devices via iCloud Universal Clipboard and leaves them readable by other apps. Avoid clipboard writes for secrets; when unavoidable, restrict lifetime and locality:
  ```swift
  UIPasteboard.general.setItems(
      [[UIPasteboard.typeAutomatic: secretValue]],
      options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
  )
  ```
- **`URLCache` Sensitive Response Persistence:** Standard `URLSession` caches HTTP responses unencrypted on disk according to response headers. For authenticated or PII-bearing API calls, use `URLSessionConfiguration.ephemeral` (or `.reloadIgnoringLocalCacheData` with `urlCache = nil`) and call `URLCache.shared.removeAllCachedResponses()` on logout.
- **Backup & Keyboard Hygiene:** Mark sensitive local files with `NSURLIsExcludedFromBackupKey` (`resourceValues.isExcludedFromBackup = true`), disable third-party custom keyboards on high-sensitivity apps/screens via `application(_:shouldAllowExtensionPointIdentifier:)` (`.keyboard` -> `false`), and maintain accurate Required Reason API declarations in `PrivacyInfo.xcprivacy` (covering all bundled third-party SDKs).

## 5. OAuth (`ASWebAuthenticationSession`), Universal Links & `WKWebView` (`MOB-04`, `MOB-05`, `MOB-16`)

- **System Browser OAuth:** Run OAuth 2.0 + PKCE (`S256`) strictly inside `ASWebAuthenticationSession` (never embedded `WKWebView`), preserving system session isolation and anti-phishing browser chrome.
- **Universal Links (`apple-app-site-association`):** Prefer HTTPS Universal Links over hijackable custom URL schemes (`myapp://`), declare explicit allowed paths plus `NOT` exclusions in `AASA`, and validate route allowlists and parameter types inside `scene(_:continue:)` and `scene(_:openURLContexts:)`.
- **`WKWebView` & Logout Cleanup:** Enforce an explicit HTTPS host allowlist in `webView(_:decidePolicyFor:decisionHandler:)` (blocking `file://`, `javascript:`, and unknown origins), verify `message.frameInfo.securityOrigin` and payload schemas in every `WKScriptMessageHandler`, and clear `WKWebsiteDataStore.default().removeData(...)`, Keychain tokens, and `URLCache` on logout.
