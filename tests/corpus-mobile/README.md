# `tests/corpus-mobile/`: Mobile Multi-Stack Evaluation Corpus

> Warning: files named `*_vuln.*` in this directory contain intentionally vulnerable mobile code for static evaluation only. Do not copy or deploy them. Released under the repository [MIT License](../../LICENSE).

`package.json` excludes `tests/` from `"files"`, so this directory adds `0 B` to the npm package and `0` agent prompt tokens. It is kept isolated from [`../corpus/`](../corpus/) so `audit-guard.cjs` and `mobile-guard.cjs` never cross-scan each other's fixtures.

## Coverage (`60` Balanced Cases: `30` Vulnerable / `30` Safe Decoy)

| Stack | Vulnerable | Safe Decoy | Key Classes Covered |
| :--- | :---: | :---: | :--- |
| `android` | 13 | 13 | WebView `onReceivedSslError` `.proceed()` vs OkHttp `chain.proceed()`, mutable vs immutable `PendingIntent`, boolean vs `CryptoObject` `BiometricPrompt`, `DISPLAY_NAME` traversal (`CVE-2026-38093`), multi-line `allowBackup="true"` without `dataExtractionRules`, unguarded exported `<service>` vs `AppWidgetProvider` + permission-guarded components, dynamic `registerReceiver(..., RECEIVER_EXPORTED)` vs `RECEIVER_NOT_EXPORTED`, `removeLaunchSecurityProtection()`, `AES/ECB` cipher, WebView `allowContentAccess`, NSC Certificate Transparency disabled & release user CAs, OkHttp `hostnameVerifier` bypass |
| `ios` | 6 | 6 | `NSAllowsArbitraryLoadsInWebContent`, `kSecAttrAccessibleAlways*`, boolean `LAContext` vs `.biometryCurrentSet`, Universal Clipboard vs `.localOnly`, `get-task-allow` release entitlements, `WKWebView` KVC `allowUniversalAccessFromFileURLs` |
| `react-native` | 4 | 4 | `EXPO_PUBLIC_*_SECRET_KEY` vs `EXPO_PUBLIC_FIREBASE_API_KEY`, JSX shorthand `allowFileAccess` vs `allowFileAccess={false}`, plaintext `AsyncStorage` vs `SecureStore`, `.startsWith()` vs `new URL()` |
| `flutter` | 4 | 4 | `badCertificateCallback => true` vs `SecurityContext`, deprecated `encryptedSharedPreferences: true`, plaintext `SharedPreferences`, client-side IAP flag |
| `capacitor` | 1 | 1 | Multi-line `allowNavigation: ['*']` vs hardened `capacitor.config.json` (`androidScheme: https`, `cleartext: false`, explicit origin) |
| `native-ffi` | 2 | 2 | Unbounded `bincode::deserialize::<T>` (`RUSTSEC-2025-0141`) vs bounded `postcard` + lifetime comment decoy, `rkyv::api::high::from_bytes_unchecked` vs checked `rkyv::from_bytes` |

## Running the Scorer

```bash
npm run test:corpus
node tests/score_corpus.mjs --platform mobile
node tests/score_corpus.mjs --platform mobile --json
```
