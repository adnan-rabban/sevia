# iOS Platform Security Deep Dive (iOS 18+ Floor, iOS 18 / 26 / 27+ Active)

> Platform OS resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2 & Mobile Top 10:2024**).

**Activation Condition:** Load this module **only** when the project targets iOS (`ios/`, `Info.plist`, `PrivacyInfo.xcprivacy`, `*.xcodeproj`/`*.xcworkspace`, iOS config in `app.json`/`app.config.*`/`eas.json`, or an iOS-scoped request). For Expo/React Native, Flutter, or Rust/C++ FFI framework deltas, pair with the matching file in `resources/stacks/`—this file covers iOS OS controls with zero framework duplication.

## Target OS Baseline

**Compatibility floor:** **iOS 18+**. **Actively patched Apple OS lines** (as of Dec 2026): **iOS 18 (security updates), iOS 26, and iOS 27+**. All guidance assumes modern `UIScene` lifecycle, App Transport Security (ATS), Secure Enclave Keychain access controls, APFS Data Protection, Apple `CryptoKit` (with iOS 26+ Post-Quantum KEM support), Memory Integrity Enforcement (MIE / EMTE on A19/M5), and `PrivacyInfo.xcprivacy` enforcement.

## Patterns

### ATS Weakening & `NSPinnedDomains` Caveats (`MOB-03`, `MOB-13`, MASVS-NETWORK-1/2)

- **Tell:** Shipping release `Info.plist` with `NSAllowsArbitraryLoads: true`, leftover `NSExceptionAllowsInsecureHTTPLoads: true` or `NSAllowsArbitraryLoadsInWebContent: true`, pinning a single leaf certificate via `NSPinnedLeafIdentities`, or assuming `NSPinnedDomains` secures `WKWebView` or non-`URLSession` HTTP clients.
- **Why:** ATS exceptions reopen cleartext HTTP MitM attacks and trigger App Store review scrutiny. `Info.plist` has **no `expiration` attribute**, so unrotated leaf pins brick installed apps. `NSPinnedDomains` is **not reliably enforced** inside `WKWebView` and is ignored completely by Flutter's `dart:io`, Rust `rustls`, and Ktor `CIO` (`MOB-03`, `MOB-13`).
- **Fix:** Keep `NSAllowsArbitraryLoads: false` and strip debug/staging ATS exceptions in release builds; pin **primary + backup intermediate/root CAs** via `NSPinnedCAIdentities` for `URLSession`; evaluate server trust explicitly in `WKNavigationDelegate` (`didReceive challenge:`) when embedded WebViews call pinned APIs; and use native OS adapters (`cupertino_http`, `rustls-platform-verifier`, Ktor `Darwin`) for cross-platform stacks (`MOB-03`, `MOB-13`):
  ```xml
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key><false/>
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

### Keychain Uninstall Persistence, `CryptoKit` (PQC), Biometrics & `FileProtectionType.complete` (`MOB-02`, `MOB-08`, MASVS-STORAGE-1 / CRYPTO-1 / AUTH-2, MASWE-0001 / CWE-312 / CWE-327)

- **Tell:** Storing tokens in plaintext `UserDefaults` (including KMP `multiplatform-settings` default `NSUserDefaults`), using `kSecAttrAccessibleAlways`, assuming app deletion wipes Keychain items, managing raw key buffers via `CommonCrypto` without zeroization, gating vaults on a boolean `LAContext.evaluatePolicy` callback alone, or leaving sensitive local DBs/vault files on default `completeUntilFirstUserAuthentication`.
- **Why:** Unlike sandbox files, **iOS Keychain items survive app uninstall** (`MASTG-KNOW-0057`), silently resurrecting a prior user's session on shared/resold devices. Raw `CommonCrypto` buffers risk key residue in RAM/crash dumps, whereas `CryptoKit` automatically zeroizes sensitive key material on deallocation. Boolean `LAContext` checks are trivially hooked via Frida. Default APFS file protection (`completeUntilFirstUserAuthentication`) leaves files decryptable while the device is locked after first boot unlock (`MOB-02`, `MOB-08`).
- **Fix:** Store tokens/DB keys in Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (or `WhenUnlockedThisDeviceOnly`), purge Keychain items on first launch when a `UserDefaults` install sentinel is absent, prefer Apple **`CryptoKit`** for symmetric/asymmetric crypto (adopting iOS 26+ Post-Quantum `ML-KEM` / `XWingMLKEM768X25519` and `OneTimePrivateKey` for forward-secret key exchange where supported), bind biometric vaults via `SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.biometryCurrentSet], &error)` (invalidated if new Face ID/Touch ID is enrolled, no passcode fallback), and mark sensitive on-disk vaults/exports with **`FileProtectionType.complete`** (`NSFileProtectionComplete`) (`MOB-02`, `MOB-08`):
  ```swift
  // Purge surviving Keychain tokens on fresh install (MASTG-KNOW-0057)
  let sentinelKey = "app.hasInitializedInstall"
  if !UserDefaults.standard.bool(forKey: sentinelKey) {
      KeychainStore.deleteAllAppItems()
      UserDefaults.standard.set(true, forKey: sentinelKey)
  }
  ```

### Apple App Attest (`DCAppAttestService`) & Monotonic Counter Verification (`MOB-14`, MASVS-RESILIENCE-1)

- **Tell:** Relying on client-only jailbreak detection booleans (file/URL-scheme checks) to protect signups, vouchers, payments, or anti-scraping APIs, or verifying App Attest signatures on the backend without enforcing a strictly incrementing `signCount`.
- **Why:** Client jailbreak checks are bypassed in seconds via Frida/Shadow. Without checking `assertion.signCount > stored.signCount`, an attacker can replay a captured assertion (`MOB-14`).
- **Fix:** Generate a Secure Enclave key (`DCAppAttestService.shared.generateKey`), verify `attestKey` once on the backend against Apple's App Attest root CA chain, `teamID.bundleID`, and challenge hash, then sign `SHA256(clientData + singleUseServerNonce)` via `generateAssertion` on high-risk calls—verifying the P-256 signature and strictly increasing 32-bit `signCount` in `authenticatorData` before persisting the new counter (`MOB-14`).

### App Switcher Snapshots, Universal Clipboard (`UIPasteboard`) & `URLCache` Leakage (`MOB-09`, `MOB-16`, MASVS-STORAGE-2)

- **Tell:** Leaving sensitive balances/PINs visible when the app backgrounds, writing OTPs/recovery phrases to `UIPasteboard.general` without options, or calling authenticated/PII APIs with default disk-backed `URLSession` / `URLCache`.
- **Why:** iOS snapshots the active window to `/Library/SplashBoard/Snapshots/` when backgrounded (`MASTG-TEST-0059`/`0290`). Unconstrained `UIPasteboard.general` writes sync across devices via iCloud Universal Clipboard (`MASTG-TEST-0280`). Standard `URLSession` caches unencrypted HTTP responses and headers on disk in `Cache.db` (`MASTG-TEST-0052`) (`MOB-09`, `MOB-16`).
- **Fix:** Cover sensitive screens with an opaque blur view in `sceneWillResignActive(_:)` (and `applicationWillResignActive(_:)` for non-scene apps); use `URLSessionConfiguration.ephemeral` (or `urlCache = nil` + `.reloadIgnoringLocalCacheData`) for authenticated/PII calls and call `URLCache.shared.removeAllCachedResponses()` on logout; avoid writing secrets to the clipboard, or restrict locality and lifetime when unavoidable (`MOB-09`, `MOB-16`):
  ```swift
  UIPasteboard.general.setItems(
      [[UIPasteboard.typeAutomatic: secretValue]],
      options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
  )
  ```

### Spotlight / Handoff (`NSUserActivity`), `AppIntent` Lock-Screen Gating, `os.Logger` Privacy, Backups & `PrivacyInfo.xcprivacy` (`MOB-08`, `MOB-09`, `MOB-10`, `MOB-12`, `MOB-16`)

- **Tell:** Placing PII, account numbers, or tokens into `NSUserActivity` (`isEligibleForSearch`, `isEligibleForHandoff`, `isEligibleForPublicIndexing`) or Core Spotlight (`CSSearchableItem`); exposing sensitive Siri, Shortcuts, Lock Screen Widget, or Apple Intelligence **`AppIntent`** actions with default `authenticationPolicy` (`.alwaysAllowed`) or cross-device `.requiresAuthentication`; logging sensitive strings with `os.Logger` marked `.public`; backing up local DBs to iCloud; leaving third-party keyboards active on password/seed screens; or omitting Required Reason APIs from `PrivacyInfo.xcprivacy`.
- **Why:** Spotlight/Handoff indexes expose sensitive app state on lock screens or nearby iCloud devices. **`AppIntent.authenticationPolicy` defaults to `.alwaysAllowed`**, allowing Siri/Shortcuts/Lock Screen triggers to invoke `perform()` **while the device is locked** (and `.requiresAuthentication` still runs from an unlocked paired Apple Watch without unlocking the iPhone). `.public` log interpolations persist in plaintext inside the iOS unified log (`sysdiagnose` / Console). Missing Required Reason API declarations trigger App Store rejection (`ITMS-91053`) (`MOB-08`, `MOB-09`, `MOB-10`, `MOB-12`, `MOB-16`).
- **Fix:** Never index secrets or PII in `NSUserActivity` / Core Spotlight; enforce `static var authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication` on every `AppIntent` accessing Keychain, `FileProtectionType.complete` storage, transactions, or private state; omit secrets from logs or mark sensitive identifiers `\(val, privacy: .private)` (or `.private(mask: .hash)`) in `os.Logger`; set `resourceValues.isExcludedFromBackup = true` (`NSURLIsExcludedFromBackupKey`) on sensitive local files; disable custom keyboards via `application(_:shouldAllowExtensionPointIdentifier:)` (`.keyboard` -> `false`); minimize `keychain-access-groups` / App Groups; and keep `PrivacyInfo.xcprivacy` accurate across app and bundled SDKs (`MOB-08`, `MOB-09`, `MOB-10`, `MOB-12`, `MOB-16`).

### Apple Memory Integrity Enforcement (MIE / EMTE) & Xcode Enhanced Security (`MOB-11`, `MOB-12`, MASVS-CODE-4 / RESILIENCE, M7 / CWE-787)

- **Tell:** Shipping iOS apps containing Objective-C, C/C++, or custom allocator code without enabling Xcode **Enhanced Security** (`com.apple.security.hardened-process.checked-allocations`), or leaving `.soft-mode` enabled in App Store release entitlements.
- **Why:** On Apple silicon with **Memory Integrity Enforcement (MIE / Enhanced Memory Tagging Extension, A19/M5 on iOS 26/27+)**, hardware memory tagging turns use-after-free and out-of-bounds heap corruption into deterministic process termination rather than silent exploitation. Leaving `.soft-mode` in production weakens enforcement to logging-only (`MOB-11`, `MOB-12`).
- **Fix:** Enable Xcode **Enhanced Security** (`com.apple.security.hardened-process.checked-allocations`) for release builds—restricting `.soft-mode` strictly to debug/staging diagnosis—and audit native Objective-C/C/C++ pointers and third-party binary SDKs with Address/Memory sanitizers in CI (`MOB-11`, `MOB-12`).

### `ASWebAuthenticationSession` OAuth, Native Passkeys, Universal Links (`AASA`) & `WKWebView` Bridges (`MOB-04`, `MOB-05`, `MOB-16`, MASWE-0029 / MASWE-0034 / CWE-749)

- **Tell:** Running OAuth inside an embedded `WKWebView`, relying on hijackable custom URL schemes (`myapp://`) without validation, implementing password-only flows where Passkeys are expected without `webcredentials:` AASA association, exposing `WKScriptMessageHandler` bridges without origin/schema checks, or injecting raw session tokens into WebView pages via `evaluateJavaScript`.
- **Why:** Embedded `WKWebView` OAuth breaks anti-phishing browser isolation; custom URL schemes can be claimed by competing apps; unvalidated `WKScriptMessageHandler` bridges or raw `evaluateJavaScript` token injection expose native actions and tokens to any navigated/XSS origin (`MASTG-TEST-0076`, `MASTG-DEMO-0143`); and `WKWebView` runs remote web content out-of-process, so tight CSP and current iOS WebKit baselines are critical (`MOB-04`, `MOB-05`).
- **Fix:** Run OAuth 2.0 + PKCE (`S256`) strictly inside `ASWebAuthenticationSession`; implement native Passkeys via `ASAuthorizationPlatformPublicKeyCredentialProvider` paired with `webcredentials:` in `apple-app-site-association`; prefer HTTPS Universal Links (AASA with explicit path allowlists + `NOT` exclusions) and validate routes/params in `scene(_:continue:)` / `scene(_:openURLContexts:)`; enforce an HTTPS host allowlist in `webView(_:decidePolicyFor:decisionHandler:)` (blocking `file://`, `javascript:`, unknown hosts); verify `message.frameInfo.securityOrigin` and payload schemas in every `WKScriptMessageHandler`; and clear `WKWebsiteDataStore.default().removeData(...)`, Keychain tokens, and `URLCache` on logout (`MOB-04`, `MOB-05`, `MOB-16`).

## OWASP Mobile Top 10:2024, MASVS v2.1 / MASWE v1.0 & CWE Cross-Walk

| Mobile Top 10:2024 | OWASP MASVS v2.1 / MASWE v1.0 | Primary CWEs | `sevia` Rules |
| :--- | :--- | :--- | :--- |
| **M1: Improper Credential Usage** | `MASVS-STORAGE-2`, `MASVS-AUTH-1` (`MASWE-0001`, `MASWE-0018`) | `CWE-798`, `CWE-522` | `MOB-01`, `MOB-02`, `MOB-06` |
| **M2: Inadequate Supply Chain Security** | `MASVS-CODE-2`, `MASVS-CODE-4` (`MASWE-0042`) | `CWE-1104`, `CWE-494` | `MOB-11`, `MOB-12` |
| **M3: Insecure Authentication/Authorization** | `MASVS-AUTH-1`, `MASVS-AUTH-2` (`MASWE-0018`, `MASWE-0024`) | `CWE-287`, `CWE-863` | `MOB-04`, `MOB-06`, `MOB-08` |
| **M4: Insufficient Input/Output Validation** | `MASVS-PLATFORM-1`, `MASVS-PLATFORM-2` (`MASWE-0029`, `MASWE-0050`) | `CWE-22`, `CWE-749` | `MOB-04`, `MOB-05`, `MOB-07` |
| **M5: Insecure Communication** | `MASVS-NETWORK-1`, `MASVS-NETWORK-2` (`MASWE-0026`, `MASWE-0027`, `MASWE-0028`) | `CWE-295`, `CWE-319` | `MOB-03`, `MOB-13` |
| **M6: Inadequate Privacy Controls** | `MASVS-STORAGE-2`, `MASVS-PRIVACY` (`MASWE-0036`, `MASWE-0037`) | `CWE-359`, `CWE-532` | `MOB-09`, `MOB-10`, `MOB-12` |
| **M7: Insufficient Binary Protections** | `MASVS-RESILIENCE-1`, `MASVS-RESILIENCE-3` (`MASWE-0061`, `MASWE-0065`) | `CWE-489`, `CWE-693`, `CWE-787` | `MOB-11`, `MOB-14` |
| **M8: Security Misconfiguration** | `MASVS-PLATFORM-1`, `MASVS-PLATFORM-3` (`MASWE-0031`, `MASWE-0034`, `MASWE-0035`) | `CWE-16`, `CWE-749` | `MOB-05`, `MOB-15`, `MOB-16` |
| **M9: Insecure Data Storage** | `MASVS-STORAGE-1`, `MASVS-STORAGE-2` (`MASWE-0001`, `MASWE-0006`) | `CWE-312`, `CWE-922` | `MOB-02`, `MOB-09`, `MOB-10`, `MOB-16` |
| **M10: Insufficient Cryptography** | `MASVS-CRYPTO-1`, `MASVS-CRYPTO-2` (`MASWE-0007`–`0016`) | `CWE-327`, `CWE-330`, `CWE-338` | `MOB-02`, `MOB-08`, `MOB-13` |

## iOS Security Checklist

- [ ] `Info.plist` sets `NSAllowsArbitraryLoads: false`, strips debug ATS exceptions (`NSExceptionAllowsInsecureHTTPLoads`, `NSAllowsArbitraryLoadsInWebContent`), uses dual `NSPinnedCAIdentities` for `URLSession`, and handles `WKWebView`/non-`URLSession` pinning explicitly (`MOB-03`, `MOB-13`).
- [ ] Tokens use Keychain (`*ThisDeviceOnly`) with a first-run `UserDefaults` sentinel purging post-uninstall items; crypto uses `CryptoKit` (with iOS 26+ PQC `XWingMLKEM768X25519` where supported); biometric vaults use `SecAccessControlCreateWithFlags(..., [.biometryCurrentSet])`; sensitive local files set `FileProtectionType.complete` (`MOB-02`, `MOB-08`).
- [ ] High-risk endpoints verify Apple App Attest (`attestKey` + `generateAssertion`) with strictly increasing `signCount` on the backend (`MOB-14`).
- [ ] `sceneWillResignActive(_:)` applies a privacy blur; unavoidable `UIPasteboard` writes set `.localOnly: true` + short `.expirationDate`; sensitive networking uses `URLSessionConfiguration.ephemeral` and clears `URLCache` on logout (`MOB-09`, `MOB-16`).
- [ ] Zero PII/tokens in `NSUserActivity`/Spotlight or `.public` `os.Logger` entries; sensitive `AppIntent`s enforce `IntentAuthenticationPolicy.requiresLocalDeviceAuthentication`; sensitive files set `isExcludedFromBackup = true`; custom keyboards are disabled on secret inputs; `PrivacyInfo.xcprivacy` covers app + SDKs (`MOB-08`, `MOB-09`, `MOB-10`, `MOB-12`, `MOB-16`).
- [ ] Xcode Enhanced Security (`com.apple.security.hardened-process.checked-allocations`, without `.soft-mode` in release) is enabled for MIE/EMTE memory safety (`MOB-11`, `MOB-12`).
- [ ] OAuth runs in `ASWebAuthenticationSession`, Passkeys use `ASAuthorizationPlatformPublicKeyCredentialProvider` + `webcredentials:` AASA, Universal Links validate routes/params, `WKWebView` enforces HTTPS allowlists + `securityOrigin`/schema checks in `WKScriptMessageHandler`, and logout clears `WKWebsiteDataStore` (`MOB-04`, `MOB-05`, `MOB-16`).
