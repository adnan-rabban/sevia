# React Native & Expo Security Delta Pack

> Conditional framework resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASTG v2**).

**Activation Condition:** Load this module **only** when `package.json` contains `expo` or `react-native` (or `app.json` / `app.config.*` exists). Pair with [`../01-android-platform.md`](../01-android-platform.md) and/or [`../02-ios-platform.md`](../02-ios-platform.md) **only for the OS(es) actually targeted**—this file covers RN/Expo-specific deltas with zero OS duplication.

## 1. Expo CNG / Prebuild Config Plugins (`MOB-03`, `MOB-09`, `MOB-13`, `MOB-15`)

In Expo Continuous Native Generation (CNG), `android/` and `ios/` are regenerated from `app.json`/`app.config.*` whenever `npx expo prebuild --clean` runs:
- **Never rely on hand-edited native files alone in CNG projects:** Security controls (`network_security_config.xml`, `data_extraction_rules.xml`, `android:taskAffinity=""`, `NSAppTransportSecurity` / `NSPinnedDomains`, `PrivacyInfo.xcprivacy`) will be wiped on clean prebuild unless declared via **Expo Config Plugins** (`withAndroidManifest`, `withInfoPlist`, `withDangerousMod`).
- Verify the **generated** merged `AndroidManifest.xml` and `Info.plist` in CI before shipping store builds.

## 2. `EXPO_PUBLIC_*`, `Constants.expoConfig.extra` & Hermes Bytecode (`MOB-01`, `MOB-11`)

- **Public Client Surface:** Both `EXPO_PUBLIC_*` env variables and `Constants.expoConfig.extra` are bundled publicly into the client binary and update manifests (Expo only strips specific native fields like `updates.codeSigningCertificate` and `updates.codeSigningMetadata`). Never place private API keys, webhook secrets, or service-role tokens in `app.config.*` `extra` or `.env` files bundled by Metro.
- **Hermes Is Not Encryption:** Compiling JS to Hermes bytecode (`.hbc`) improves startup and slightly raises disassembly friction, but strings, URLs, and logic remain extractable (`strings`, `hermes-dec`). Proxy privileged calls through your backend.

## 3. OTA Update Code Signing (`expo-updates` / Hot Updates) (`MOB-11`, `MOB-12`)

An unsigned Over-The-Air JS update pipeline gives anyone who compromises the update host or CDN remote JavaScript execution on every installed device:
- Enable end-to-end **code signing** in `app.json`/`app.config.*`:
  ```json
  {
    "expo": {
      "updates": {
        "url": "https://u.expo.dev/your-project-id",
        "codeSigningCertificate": "./certs/certificate.pem",
        "codeSigningMetadata": { "keyid": "main", "alg": "rsa-v1_5-sha256" }
      }
    }
  }
  ```
- Commit only the public `certificate.pem`; keep `private-key.pem` strictly outside Git in CI/KMS secret storage.

## 4. Credential Storage (`MOB-02`, `MOB-08`)

- Never store tokens, cookies, or PII in `@react-native-async-storage/async-storage` or unencrypted `react-native-mmkv` instances.
- Use **`expo-secure-store`** (`SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY` or `WHEN_UNLOCKED_THIS_DEVICE_ONLY`) or **`react-native-keychain`** (`ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY` + `ACCESS_CONTROL.BIOMETRY_CURRENT_SET` for biometric-gated vaults). On iOS, remember Keychain items persist across uninstall (see `../02-ios-platform.md`).

## 5. `react-native-webview` Isolation & `onMessage` Origin Checks (`MOB-05`, `MOB-16`)

- Never leave `originWhitelist={['*']}` or `allowFileAccess={true}` on WebViews loading remote or untrusted URLs.
- Restrict `originWhitelist` to exact `https://` origins, validate every navigation in `onShouldStartLoadWithRequest` (rejecting `file://`, `content://`, `javascript:`, and unknown hosts), verify `event.nativeEvent.url` origin and JSON schema inside `onMessage` before invoking privileged native actions, and wipe WebView cookies/cache on logout.

## 6. OAuth (`expo-auth-session`) & Deep-Link Route Validation (`MOB-04`)

- Run OAuth 2.0 + PKCE (`S256`) using `expo-auth-session` / `WebBrowser.openAuthSessionAsync` (which delegates to `ASWebAuthenticationSession` / Android Custom Tabs, never an embedded WebView).
- Prefer verified HTTPS App Links / Universal Links over custom URL schemes (`myapp://`), and validate Expo Router / React Navigation incoming route paths and parameters against an explicit allowlist before acting on deep links.

## React Native / Expo Security Checklist

- [ ] OS security files (`network_security_config`, `data_extraction_rules`, ATS, `PrivacyInfo`) are managed via Expo Config Plugins in CNG repos and verified post-prebuild (`MOB-03`, `MOB-09`, `MOB-12`, `MOB-13`).
- [ ] Zero secrets in `EXPO_PUBLIC_*`, `Constants.expoConfig.extra`, or Metro-bundled assets (`MOB-01`).
- [ ] `expo-updates` / OTA updates enforce end-to-end cryptographic code signing with private keys kept out of Git (`MOB-11`, `MOB-12`).
- [ ] Tokens use `expo-secure-store` or `react-native-keychain` (`*THIS_DEVICE_ONLY`), never `AsyncStorage` (`MOB-02`, `MOB-08`).
- [ ] `react-native-webview` locks `originWhitelist`, disables `allowFileAccess`, verifies `onMessage` origin/schema, and OAuth runs in system browser tabs (`MOB-04`, `MOB-05`).
