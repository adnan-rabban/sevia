# React Native & Expo Security Delta Pack

> Conditional framework resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2 & Mobile Top 10:2024**).

**Activation Condition:** Load this module **only** when `package.json` contains `expo` or `react-native` (or `app.json` / `app.config.*` / `eas.json` exists). Pair with [`../01-android-platform.md`](../01-android-platform.md) and/or [`../02-ios-platform.md`](../02-ios-platform.md) **only for the OS(es) actually targeted**—this file covers RN/Expo-specific deltas with zero OS duplication.

## Patterns

### Expo CNG / Prebuild Overwriting Native Security Configs (`MOB-03`, `MOB-09`, `MOB-12`, `MOB-13`, `MOB-15`)

- **Tell:** Hand-editing generated `android/` or `ios/` manifests (`network_security_config.xml`, `data_extraction_rules.xml`, `android:taskAffinity=""`, `NSAppTransportSecurity`, `PrivacyInfo.xcprivacy`) inside an Expo Continuous Native Generation (CNG) project without an Expo Config Plugin.
- **Why:** Every `npx expo prebuild --clean` (including EAS cloud builds) regenerates native folders from `app.json`/`app.config.*`, silently erasing manual security hardening before store release (`MOB-03`, `MOB-09`).
- **Fix:** Declare every native security setting through **Expo Config Plugins** (`withAndroidManifest`, `withInfoPlist`, `withDangerousMod`) and verify the **generated** merged `AndroidManifest.xml` and `Info.plist` in CI before releasing (`MOB-03`, `MOB-09`, `MOB-13`).

### `EXPO_PUBLIC_*`, Metro RCE (`CVE-2025-11953`), Expo Router RSC & Source Map Leaks (`MOB-01`, `MOB-11`, `MOB-12`)

- **Tell:** Storing private API keys, service-role tokens, or webhook secrets in `EXPO_PUBLIC_*`, `react-native-config` `.env` files, or `app.config.*` `extra`; relying on Hermes `.hbc` bytecode to hide secrets; binding the Metro dev server (`@react-native-community/cli`) to `0.0.0.0` on unpatched CLI versions (`CVE-2025-11953`, CVSS 9.8); enabling Expo Router Server Functions / React Server Components with unpatched `react-server-dom-*` (`CVE-2025-55182`, `CVE-2026-126187`); or shipping `.map` source maps or `expo-dev-client`/Flipper debug tooling in release builds.
- **Why:** Metro inlines `EXPO_PUBLIC_*` and `Constants.expoConfig.extra` publicly into the client bundle and update manifests (Expo only strips `ios.config`, `android.config`, and `updates.codeSigning*`). Hermes bytecode is **not encryption** (`hermes-decomp` recovers JS control flow and strings). Unpatched Metro dev servers exposed on LAN interfaces allow unauthenticated OS command injection (`CVE-2025-11953`), and unpatched RSC decoders allow remote code execution on Expo Router API/server routes. Public source maps expose original TypeScript sources, and dev clients expose debug menus/Metro hooks (`MOB-01`, `MOB-11`, `MOB-12`).
- **Fix:** Audit exposed runtime config with `npx expo config --type public`; keep all secrets on a backend proxy; bind Metro strictly to `127.0.0.1` (`--host 127.0.0.1`) and run live `npm audit` against `@react-native-community/cli` and `react-server-dom-*` packages; strip `.map` files from store artifacts (uploading them privately to Sentry in CI only); and ship strictly production/release profiles without `expo-dev-client` or Flipper (`MOB-01`, `MOB-11`, `MOB-12`).

### Unsigned OTA Updates (`expo-updates`) & Certificate Rotation (`MOB-11`, `MOB-12`)

- **Tell:** Shipping `expo-updates` (or third-party JS hot-update pipelines) without cryptographic code signing, committing `private-key.pem` to Git, or ignoring X.509 certificate expiration dates.
- **Why:** Without end-to-end code signing, any compromise of the update CDN, server, or CI upload gives an attacker instant JavaScript execution on every installed device. Expired signing certificates cause installed apps to reject future security patches (`MOB-11`, `MOB-12`).
- **Fix:** Enable end-to-end **code signing** (`npx expo-updates codesigning:configure`), commit only the public `certificate.pem`, keep `private-key.pem` strictly in CI/KMS secret storage, and plan key rotation (`keyid` + new native binary) ahead of X.509 expiry (`MOB-11`, `MOB-12`):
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

### `Redux Persist` / `Zustand` Plaintext `AsyncStorage` Trap & `expo-secure-store` 2 KB Limit (`MOB-02`, `MOB-08`)

- **Tell:** Persisting auth slices (access/refresh tokens, PII) through default `redux-persist` or Zustand `persist` backed by `@react-native-async-storage/async-storage` or unencrypted `react-native-mmkv`, or trying to dump oversized JSON blobs into `expo-secure-store`.
- **Why:** `AsyncStorage` stores unencrypted SQLite/flat files on disk. `expo-secure-store` enforces a ~2048-byte practical limit per value and fails on oversized state trees, tempting developers back into plaintext storage (`MOB-02`).
- **Fix:** Explicitly exclude tokens/PII from `redux-persist` / Zustand `AsyncStorage` persistence. Store small credentials in **`expo-secure-store`** (`AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY` or `WHEN_UNLOCKED_THIS_DEVICE_ONLY`) or **`react-native-keychain`** (`ACCESS_CONTROL.BIOMETRY_CURRENT_SET` for biometric vaults). For large sensitive offline state, generate a random 256-bit key in `expo-secure-store` and pass it to `react-native-mmkv` with explicit **`encryptionType: 'AES-256'`** (MMKV defaults to `'AES-128'` with a 16-byte key limit and throws on 32-byte keys unless `'AES-256'` is set; note MMKV uses AES-CFB without a built-in integrity MAC, so use SQLCipher or AEAD-wrapped blobs when tamper resistance is required, and remember iOS Keychain uninstall persistence in `../02-ios-platform.md`) (`MOB-02`, `MOB-08`).

### `react-native-webview` Bridge Isolation, `injectedJavaScriptObject` & `onMessage` Origin Checks (`MOB-05`, `MOB-12`, `MOB-16`)

- **Tell:** Leaving `originWhitelist={['*']}` or `allowFileAccess={true}` on WebViews loading remote URLs, passing untrusted or API/profile-derived strings into `injectedJavaScript` / `injectedJavaScriptObject` on `react-native-webview` (`CVE-2026-130629`, affecting `13.8.0` through `17.2.0` unpatched upstream as of Dec 2026; Android `Content-Disposition` `filename*` uncaught `IllegalArgumentException` DoS `CVE-2026-130590`, also unpatched upstream through `17.2.0`), omitting `onShouldStartLoadWithRequest` host checks, trusting `event.nativeEvent.data` in `onMessage` without origin/schema verification, or leaving WebView cookies intact on logout.
- **Why:** In `react-native-webview` (`RNCWebView.java` / `RNCWebViewImpl.m`), `injectedJavaScriptObject` interpolates serialized JSON directly inside a JS template literal without escaping backticks or `${}` (`CVE-2026-130629`, upstream `#4072`), letting attacker-controlled strings break out and execute arbitrary JS with access to DOM, non-`HttpOnly` cookies, and `window.ReactNativeWebView.postMessage()`. Malformed percent-encoding in Android download `Content-Disposition` headers triggers an uncaught main-thread crash (`CVE-2026-130590`, upstream `#4073`), and enabled file access exposes local sandbox files (`MOB-05`, `MOB-12`, `MOB-16`).
- **Fix:** Check live upstream advisories before relying on a version bump for `CVE-2026-130629` / `CVE-2026-130590` and apply **code-level mitigations**: never pass user/API-derived strings into `injectedJavaScript` or `injectedJavaScriptObject` (deliver dynamic structured data via `postMessage` after page load or strictly strip/escape `` ` ``, `\`, and `${` if unavoidable), guard untrusted Android downloads, lock `originWhitelist` to exact `https://` origins, disable all file-access flags, import a WHATWG `URL` polyfill (RN's built-in `URL.origin` throws `not implemented`), gate every navigation in `onShouldStartLoadWithRequest` with `new URL()`, block embedded iframes via CSP `frame-src 'none'` (since `e.nativeEvent.url` reflects the top-level WebView URL, not sending iframes), wrap `JSON.parse(e.nativeEvent.data)` in `try/catch` with strict schema validation, and wipe cookies/cache on logout (`MOB-05`, `MOB-12`, `MOB-16`):
  ```tsx
  import 'react-native-url-polyfill/auto'; // Required in RN for WHATWG URL.prototype.origin

  const isAllowedOrigin = (raw?: string) => {
    if (!raw) return false;
    try {
      const parsed = new URL(raw);
      return parsed.protocol === 'https:' && parsed.origin === 'https://app.example.com';
    } catch {
      return false;
    }
  };

  <WebView
    source={{ uri: 'https://app.example.com/portal' }} // Serve with CSP: frame-src 'none'
    originWhitelist={['https://app.example.com']}
    allowFileAccess={false}
    allowFileAccessFromFileURLs={false}
    allowUniversalAccessFromFileURLs={false}
    onShouldStartLoadWithRequest={(req) => isAllowedOrigin(req.url)}
    onMessage={(e) => {
      if (!isAllowedOrigin(e.nativeEvent.url)) return;
      try {
        const msg = parseStrictBridgeSchema(JSON.parse(e.nativeEvent.data));
        handleTrustedAction(msg);
      } catch {
        // Ignore malformed or non-JSON bridge messages without crashing JS runtime
      }
    }}
  />
  ```

### TurboModules / Expo Modules Native Validation & Lock-Screen Push PII (`MOB-07`, `MOB-10`, `MOB-12`)

- **Tell:** Assuming TypeScript Codegen / JSI types guarantee runtime safety inside custom TurboModules or Expo Modules (passing raw JS paths, URLs, or SQL directly into Swift/Kotlin OS APIs), or sending OTPs, balances, or PII inside plaintext push notification payloads.
- **Why:** Static TypeScript types do not block crafted strings from deep links, compromised WebViews, or tampered JS bundles from causing native path traversal, injection, or crashes. Push notification bodies appear on device lock screens and traverse third-party push relays (`MOB-07`, `MOB-10`).
- **Fix:** Validate every string, URL scheme, file path, and numeric bound inside native Swift/Kotlin module entry points before invoking OS APIs, and send opaque notification triggers (e.g., `"New message"` + message ID) that fetch sensitive content over authenticated TLS once unlocked (`MOB-07`, `MOB-10`).

### `expo-auth-session` OAuth, `@better-auth/expo` Proxy (`GHSA-4wq4-2ppv-q3hg`), Client-Side JWT Trust & Cold-Start Guards (`MOB-04`, `MOB-06`)

- **Tell:** Running OAuth in an embedded WebView, relying solely on hijackable custom URL schemes (`myapp://`), passing unvalidated API/user URLs straight into `Linking.openURL()` (enabling `intent://`, `file://`, `tel:`/`sms:` scheme smuggling), passing long-lived tokens in deep-link query strings, running unpatched `@better-auth/expo` / `better-auth` (`< 1.7.16`, `GHSA-4wq4-2ppv-q3hg`) or configuring wildcard `trustedOrigins` (`myapp://*`, `https://*.example.com`), verifying JWTs on the client via native helper libraries (e.g., `react-native-pure-jwt < 3.1.1` `CVE-2026-138378`, CVSS 9.1 `alg: none` bypass) to grant entitlements/roles, or letting Expo Router navigate to protected routes from a cold-start deep link before session state finishes hydrating.
- **Why:** Custom URL schemes can be hijacked by competing installed apps and raw `Linking.openURL()` calls let attacker-controlled links invoke arbitrary device schemes; query-string tokens leak into OS logs and analytics; under CRITICAL **`GHSA-4wq4-2ppv-q3hg`**, `@better-auth/expo`'s authorization proxy can sign arbitrary values it did not issue (compounded by wildcard `trustedOrigins` callback redirection); client-side JWT libraries cannot establish authorization trust (and historical flaws like `CVE-2026-138378` allow trivial `alg: none` forgery); premature Expo Router navigation exposes protected screens while `isLoading` is still resolving (`MOB-04`, `MOB-06`).
- **Fix:** Run OAuth 2.0 + PKCE (`S256`) via `expo-auth-session` / `WebBrowser.openAuthSessionAsync` (`ASWebAuthenticationSession` / Android Custom Tabs) with verified HTTPS App Links / Universal Links, validate every external `Linking.openURL()` target with `new URL()` allowing only `https:` (never `intent://`/`file://`/`javascript:`), exchange short-lived auth codes via `AuthSession.exchangeCodeAsync` (never long-lived tokens in URLs), keep `@better-auth/expo` and `better-auth` patched via `npm audit` with exact non-wildcard `trustedOrigins`, enforce all JWT signature verification and role/entitlement checks exclusively on the backend (`MOB-06`), validate deep-link routes/params against an allowlist, and gate protected Expo Router screens declaratively via `<Stack.Protected>` (or inside a nested `(app)/_layout.tsx` after root `<Slot />` mounts, never returning `<Redirect />` directly from root `app/_layout.tsx`) (`MOB-04`, `MOB-06`):
  ```tsx
  // app/_layout.tsx — hold native splash while hydrating, then gate via declarative Stack.Protected
  if (isLoading) return null;
  return (
    <Stack>
      <Stack.Protected guard={Boolean(session)}>
        <Stack.Screen name="(app)" />
      </Stack.Protected>
      <Stack.Protected guard={!session}>
        <Stack.Screen name="(auth)" />
      </Stack.Protected>
    </Stack>
  );
  ```

## React Native / Expo Security Checklist

- [ ] OS security files (`network_security_config`, `data_extraction_rules`, ATS, `PrivacyInfo`) live in Expo Config Plugins in CNG repos and are verified post-prebuild (`MOB-03`, `MOB-09`, `MOB-12`, `MOB-13`).
- [ ] `npx expo config --type public` confirms zero secrets in `EXPO_PUBLIC_*` or `extra`; Metro binds to `127.0.0.1` on patched `@react-native-community/cli` (`CVE-2025-11953`) and `react-server-dom-*` (`npm audit` clean); source maps are stripped from store builds; `expo-dev-client`/Flipper are absent in production (`MOB-01`, `MOB-11`, `MOB-12`).
- [ ] `expo-updates` enforces end-to-end cryptographic code signing with `private-key.pem` kept strictly outside Git (`MOB-11`, `MOB-12`).
- [ ] Tokens/PII are excluded from `redux-persist`/Zustand `AsyncStorage`; credentials use `expo-secure-store` / `react-native-keychain` (`*THIS_DEVICE_ONLY`), with an encrypted MMKV key for large sensitive state (`MOB-02`, `MOB-08`).
- [ ] `react-native-webview` never passes user/API-derived strings into `injectedJavaScript*` (`CVE-2026-130629`) and guards untrusted Android downloads (`CVE-2026-130590`), locks `originWhitelist`, disables all `allowFileAccess*` flags, pairs a WHATWG `URL` polyfill with `new URL()` origin checks, blocks subframes (`frame-src 'none'`), catches `JSON.parse` errors in `onMessage`, and clears cookies on logout (`MOB-05`, `MOB-12`, `MOB-16`).
- [ ] Custom TurboModules / Expo Modules validate inputs natively in Swift/Kotlin, and push notifications omit sensitive PII/OTPs (`MOB-07`, `MOB-10`).
- [ ] OAuth uses `expo-auth-session` (PKCE + App/Universal Links), `Linking.openURL()` enforces `https:` allowlists, `@better-auth/expo` / `better-auth` is patched (`npm audit`, `GHSA-4wq4-2ppv-q3hg`) with exact non-wildcard `trustedOrigins`, JWT signature/role verification happens strictly server-side (never client-only libraries like `react-native-pure-jwt` `CVE-2026-138378`), and Expo Router gates protected routes via `<Stack.Protected>` or a nested `(app)/_layout.tsx` hydration check (`MOB-04`, `MOB-06`).
