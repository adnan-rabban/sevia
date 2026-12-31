# Ionic / Capacitor Security Deep Dive

> Conditional cross-platform stack resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2**).

**Activation Condition:** Load this module **only** when the repository uses Ionic / Capacitor (`capacitor.config.{ts,js,mjs,cjs,json}` or `@capacitor/core` / `@capacitor/android` / `@capacitor/ios` in `package.json`). Pair with `resources/01-android-platform.md` and `resources/02-ios-platform.md` for OS-level controls.

## Patterns

### Capacitor Native Bridge & HTTP Proxy Elevation (`CVE-2026-103922`, `GHSA-7h4g-wwcm-g79w`, `GHSA-jjx3-p5hf-mvvc`) (`MOB-03`, `MOB-05`, `MOB-12`, MASVS-PLATFORM-2 / CODE-2, CWE-346 / CWE-441)

- **Tell:** Running unpatched `@capacitor/core` / `@capacitor/android` / `@capacitor/ios` releases vulnerable to internal proxy elevation (`CVE-2026-103922`, `GHSA-jjx3-p5hf-mvvc`) or embedded-iframe native bridge bypass (`GHSA-7h4g-wwcm-g79w`), rendering untrusted third-party iframes/widgets or unsanitized links inside the Capacitor WebView, or enabling `CapacitorHttp` globally (`plugins.CapacitorHttp.enabled: true`) without validating target URLs and TLS pinning.
- **Why:** Under **`CVE-2026-103922`** (`GHSA-rvm3-566m-v7fv`, CVSS `9.3`) and follow-up **`GHSA-jjx3-p5hf-mvvc`** (internal proxy routes and path traversal), Capacitor's WebView navigation guard let links targeting `/_capacitor_http_interceptor_` or internal proxy paths fetch attacker content and execute **at the app's own origin** with full access to `localStorage`, cookies, and native plugins. Under CRITICAL **`GHSA-7h4g-wwcm-g79w`** (`@capacitor/ios` / `@capacitor/android`), embedded cross-origin iframes (ads, widgets, user content) could call the iOS native bridge directly, reach app cookies/media on iOS and Android, and abuse crafted callback IDs to execute scripts inside the main frame. Enabling `CapacitorHttp` also patches `fetch`/`XMLHttpRequest` through native stacks that bypass browser CORS, turning any WebView XSS into **CORS-less SSRF** against loopback, LAN, and corporate intranet endpoints (`MOB-03`, `MOB-05`, `MOB-12`).
- **Fix:** Upgrade `@capacitor/core`, `@capacitor/android`, and `@capacitor/ios` to current patched lines (past `CVE-2026-103922`, `GHSA-jjx3-p5hf-mvvc`, and `GHSA-7h4g-wwcm-g79w`) and rebuild native binaries. Never embed untrusted third-party `<iframe>` content inside the privileged Capacitor WebView (enforce strict `frame-src 'none'` / `child-src 'none'` CSP), sanitize all user-supplied links, explicitly block frame navigations targeting `/_capacitor_http_interceptor_` in custom `shouldOverrideLoad` hooks, keep `CapacitorHttp.enabled: false` unless strictly needed (and reject loopback/RFC1918 targets if enabled), and open external URLs in `@capacitor/browser` (`ASWebAuthenticationSession` / Custom Tabs) (`MOB-03`, `MOB-05`, `MOB-12`).

### Hardening `capacitor.config.*` (`cleartext`, `allowNavigation`, `allowMixedContent`, `androidScheme`, App-Bound Domains) (`MOB-03`, `MOB-05`, `MOB-11`, MASVS-NETWORK-1 / PLATFORM-2)

- **Tell:** Setting `server.cleartext: true`, `android.allowMixedContent: true`, `server.allowNavigation: ['*']` (or broad wildcards like `'https://*'`), leaving a dev `server.url` (`http://192.168...` / live-reload host) in production builds, or setting `android.webContentsDebuggingEnabled: true` unconditionally.
- **Why:** Every origin matched by `server.allowNavigation` loads **inside** the privileged Capacitor WebView with direct access to the native plugin bridge (`window.Capacitor.Plugins`), `localStorage`, and cookies. `cleartext: true` and `allowMixedContent: true` re-enable passive/MitM HTTP injection. A leftover `server.url` lets an attacker on local Wi-Fi replace the entire application UI (`MOB-03`, `MOB-05`, `MOB-11`).
- **Fix:** Keep `server.cleartext: false`, `android.allowMixedContent: false`, `server.androidScheme: 'https'`, `android.webContentsDebuggingEnabled: false`, and `ios.limitsNavigationsToAppBoundDomains: true` (paired with `WKAppBoundDomains` in `Info.plist`). Omit `server.url` in release configs, and keep `server.allowNavigation` empty—or restricted strictly to first-party HTTPS origins you fully control (`MOB-03`, `MOB-05`, `MOB-11`):
  ```ts
  // capacitor.config.ts (production-hardened)
  import type { CapacitorConfig } from '@capacitor/cli';

  const config: CapacitorConfig = {
    appId: 'com.example.wallet',
    appName: 'ExampleWallet',
    webDir: 'dist',
    server: {
      androidScheme: 'https',
      cleartext: false,
      allowNavigation: [], // Open external links via @capacitor/browser instead
    },
    android: {
      allowMixedContent: false,
      webContentsDebuggingEnabled: false,
    },
    ios: {
      limitsNavigationsToAppBoundDomains: true,
    },
  };

  export default config;
  ```

### Custom Native `@CapacitorPlugin` / `@PluginMethod` Input Validation & Capability Scoping (`MOB-05`, `MOB-07`, MASVS-PLATFORM-1/2, CWE-22 / CWE-749)

- **Tell:** Custom Android (`@CapacitorPlugin` / `@PluginMethod`) or iOS (`CAPPlugin` / `@objc func`) methods that accept raw file paths, shell commands, SQL strings, or arbitrary intent URIs from `PluginCall` without validation, or expose privileged native actions without checking the calling WebView URL origin.
- **Why:** If an XSS bug or untrusted navigation reaches the WebView, every registered `@PluginMethod` becomes an immediate native privilege-escalation gadget (arbitrary file read/write, internal intent launch, or credential exfiltration) (`MOB-05`, `MOB-07`).
- **Fix:** Read `bridge.webView?.url` on the **Android main/UI thread** (`bridge.executeOnMainThread`), parse with `android.net.Uri.parse(...)` (or `URL(string:)` on iOS), verify exact `scheme`, `userInfo == null`, `host`, and `port` (never prefix `.startsWith()` string checks, and pair with CSP `frame-src 'none'` because `webView.url` reflects only the top-level frame per `GHSA-7h4g-wwcm-g79w`), offload blocking filesystem I/O onto a background executor with `try/catch`, enforce strict allowlists + `target.isFile` + `canonicalPath` containment on file arguments (never accepting raw paths or `..`), never invoke shell interpreters from plugin arguments, and expose only the minimal methods required by the UI (`MOB-05`, `MOB-07`):
  ```kotlin
  @CapacitorPlugin(name = "VaultExport")
  class VaultExportPlugin : Plugin() {
      private val ioExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()

      @PluginMethod
      fun readExport(call: PluginCall) {
          val fileName = call.getString("fileName") ?: return call.reject("Missing fileName")
          if (!Regex("^[A-Za-z0-9_-]{1,64}\\.pdf$").matches(fileName)) {
              call.reject("Invalid file name")
              return
          }
          // Read WebView.getUrl() on the main thread, then run disk I/O off the UI thread
          bridge.executeOnMainThread {
              val parsed = bridge.webView?.url?.let { android.net.Uri.parse(it) }
              if (parsed == null || parsed.scheme != "https" || parsed.userInfo != null ||
                  parsed.host != "localhost" || (parsed.port != -1 && parsed.port != 443)
              ) {
                  call.reject("Untrusted WebView origin")
                  return@executeOnMainThread
              }
              ioExecutor.execute {
                  try {
                      val baseDir = File(context.filesDir, "exports").canonicalFile
                      val target = File(baseDir, fileName).canonicalFile
                      if (!target.path.startsWith(baseDir.path + File.separator) || !target.isFile) {
                          call.reject("File unavailable")
                          return@execute
                      }
                      call.resolve(JSObject().put("size", target.length()))
                  } catch (_: java.io.IOException) {
                      call.reject("Export read failed")
                  }
              }
          }
      }
  }
  ```

### WebView Asset Isolation, `file://` Bans & Strict CSP (`MOB-05`, `MOB-16`, MASVS-PLATFORM-2)

- **Tell:** Loading local files directly via `file://` URLs, bypassing `Capacitor.convertFileSrc()` with custom WebView `allowFileAccess = true`, omitting a Content Security Policy `<meta>` tag in `index.html`, or using `innerHTML` / `[innerHTML]` / `v-html` on untrusted API data inside the hybrid SPA.
- **Why:** Any DOM XSS inside a Capacitor SPA executes with full access to `window.Capacitor` native plugins. Enabling `file://` access weakens Same-Origin Policy and exposes app-private sandbox files (`MOB-05`, `MOB-16`).
- **Fix:** Serve bundled SPA assets strictly via Capacitor's HTTPS local server (`androidScheme: 'https'`, iOS custom scheme), use `Capacitor.convertFileSrc()` only for non-sensitive user media in allowlisted directories, keep Android `allowFileAccess` / `allowUniversalAccessFromFileURLs` `false`, enforce a strict CSP (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'`) in `index.html`, and sanitize any unavoidable HTML with DOMPurify (`MOB-05`, `MOB-16`):
  ```html
  <!-- index.html — strict Capacitor WebView CSP (no unsafe-inline / unsafe-eval / third-party iframes) -->
  <meta
    http-equiv="Content-Security-Policy"
    content="default-src 'self' https://localhost capacitor://localhost; script-src 'self'; style-src 'self'; connect-src 'self' https://api.example.com; img-src 'self' data: https:; frame-src 'none'; child-src 'none'; object-src 'none'; base-uri 'self';"
  />
  ```

### Hardware-Backed Credential Storage vs `@capacitor/preferences` & `localStorage` (`MOB-02`, `MOB-09`, `MOB-16`, MASVS-STORAGE-1/2)

- **Tell:** Storing access tokens, refresh tokens, PINs, or session keys in `window.localStorage`, `IndexedDB`, or `@capacitor/preferences` (formerly `@capacitor/storage`), or forgetting to clear WebView cookies/caches on logout.
- **Why:** `@capacitor/preferences` is a thin wrapper over plaintext Android `SharedPreferences` and iOS `UserDefaults`; `localStorage` and `IndexedDB` persist unencrypted inside WebView storage directories and are trivially stolen by any XSS or device backup (`MOB-02`, `MOB-09`, `MOB-16`).
- **Fix:** Reserve `@capacitor/preferences` for non-sensitive UI flags only. Store tokens in a hardware-backed Keystore/Keychain plugin (such as `@aparajita/capacitor-secure-storage` or a native Keystore/Keychain plugin using `AndroidKeyStore` AES-GCM and iOS Keychain `*ThisDeviceOnly` + fresh-install purge), keep short-lived access tokens in memory, and wipe secure storage, `localStorage`, `CapacitorCookies.clearAllCookies()`, and WebView caches on logout (`MOB-02`, `MOB-09`, `MOB-16`):
  ```ts
  export async function secureLogout(
    secureStorage: { clear: () => Promise<void> },
    nativeWebViewWipe: { clearAll: () => Promise<void> } // Clears CookieManager/WebStorage (Android) & WKWebsiteDataStore/URLCache (iOS)
  ): Promise<void> {
    window.localStorage.clear();
    window.sessionStorage.clear();
    await Promise.allSettled([
      secureStorage.clear(),
      CapacitorCookies.clearAllCookies(),
      nativeWebViewWipe.clearAll(),
    ]);
  }
  ```

### Deep Links (`App.addListener('appUrlOpen')`), OAuth Isolation & Release Bundle Hygiene (`MOB-01`, `MOB-04`, `MOB-10`, `MOB-11`, MASVS-PLATFORM-1 / STORAGE-2)

- **Tell:** Routing `App.addListener('appUrlOpen')` URLs straight into `router.push(url)` or `window.location.href` without scheme/host/path validation, running OAuth login inside the main Capacitor WebView, using Capacitor live/OTA web-bundle updaters (`@capgo/capacitor-updater`, Appflow, or custom zip updaters) without asymmetric manifest signature verification + rollback/Zip-Slip checks, shipping `.map` source maps or `VITE_*`/`NEXT_PUBLIC_*` server secrets inside `dist/`, or leaving `console.log` token dumps active in release builds.
- **Why:** Unvalidated `appUrlOpen` handlers turn custom schemes or Universal/App Links into open WebView redirects and arbitrary route triggers. Embedded WebView OAuth breaks anti-phishing isolation and is blocked by major IdPs; unsigned Capacitor OTA zips give any compromised CDN/bucket instant native-bridge XSS across all users (see [`../domains/mobile-superapp-ota.md`](../domains/mobile-superapp-ota.md)); bundled `.map` files and env vars inside `webDir` are extracted directly from the APK/IPA (`MOB-01`, `MOB-04`, `MOB-10`, `MOB-11`).
- **Fix:** Validate `new URL(event.url)` against exact verified App Link / Universal Link HTTPS origins and explicit route allowlists inside `appUrlOpen`; execute OAuth 2.0 + PKCE (`S256`) strictly via a dedicated native **`ASWebAuthenticationSession`** (iOS) / **Android Custom Tabs (`AuthTabIntent`)** OAuth plugin (note: `@capacitor/browser` wraps `SFSafariViewController` on iOS, *not* `ASWebAuthenticationSession`, so do not confuse it with an isolated OAuth session); enforce binary-pinned Ed25519/ECDSA manifest verification, monotonic version anti-rollback, and Zip-Slip containment on any Capacitor live-update pipeline; disable production source maps (`sourcemap: false`), strip `console.*` calls in release bundler config, and never place server secrets in client-prefixed env vars (`MOB-01`, `MOB-04`, `MOB-10`, `MOB-11`).

## Ionic / Capacitor Security Checklist

- [ ] `@capacitor/core`, `@capacitor/android`, and `@capacitor/ios` are updated past `CVE-2026-103922`, `GHSA-jjx3-p5hf-mvvc`, and `GHSA-7h4g-wwcm-g79w`, untrusted third-party iframes are blocked (`frame-src 'none'`), and user-rendered links are sanitized (`MOB-05`, `MOB-12`).
- [ ] `capacitor.config.*` enforces `server.cleartext: false`, `android.allowMixedContent: false`, `server.androidScheme: 'https'`, `android.webContentsDebuggingEnabled: false`, `ios.limitsNavigationsToAppBoundDomains: true`, no dev `server.url`, and no wildcard `allowNavigation` (`MOB-03`, `MOB-05`, `MOB-11`).
- [ ] Custom `@CapacitorPlugin` / `@PluginMethod` handlers verify WebView origin and validate all parameters/canonical paths against strict allowlists (`MOB-05`, `MOB-07`).
- [ ] `index.html` enforces a strict CSP without `unsafe-inline`/`unsafe-eval`, and bundled assets never rely on `file://` URLs (`MOB-05`).
- [ ] Tokens are stored in hardware-backed Keystore/Keychain plugins (never `@capacitor/preferences` or `localStorage`), and logout clears secure storage, cookies, and WebView caches (`MOB-02`, `MOB-09`, `MOB-16`).
- [ ] `appUrlOpen` validates verified App Link / Universal Link origins and route allowlists, OAuth runs in a native `ASWebAuthenticationSession` (iOS) / Custom Tabs (Android) plugin (not embedded WebView), and release builds omit source maps, debug logs, and server secrets (`MOB-01`, `MOB-04`, `MOB-10`, `MOB-11`).
