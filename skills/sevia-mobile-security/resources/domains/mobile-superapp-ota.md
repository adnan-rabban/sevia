# Mobile Super-App, Mini-App Bridge & Non-Expo Signed OTA Deep Dive

> Conditional industry domain resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2**).

**Activation Condition:** Load this module **only** when the mobile app embeds third-party/partner mini-apps (super-app host architecture) or ships dynamic Over-The-Air (OTA) code/patch updates beyond Expo `expo-updates` (such as Flutter **Shorebird** or custom JS/Wasm/bundle updaters).

## Patterns

### Mini-App JS-to-Native Bridge Origin & Capability Isolation (`MOB-05`, `MOB-07`, MASVS-PLATFORM-2, CWE-749 / CWE-346)

- **Tell:** Exposing a single global native JS bridge (`@JavascriptInterface`, `WKScriptMessageHandler`, or `window.HostBridge`) to all embedded partner mini-apps, allowing any loaded page to invoke host payment, contact-list, location, or session-token methods without per-mini-app origin and capability checks.
- **Why:** If a single third-party partner mini-app is compromised or navigated to an untrusted URL via an open redirect, an unscoped host bridge turns a partner XSS into full host super-app account takeover and unauthorized native API execution (`MOB-05`, `MOB-07`).
- **Fix:** Bind every mini-app container to an immutable `miniAppId`, exact allowlisted HTTPS host, and server-signed capability manifest (`allowedMethods`, `allowedDomains`). Enforce `isMainFrame`, `https` scheme, `userInfo == null`, exact host + standard port (`-1` or `443`), and capability checks **inside the native host router** on every message using the WebView's actual verified `securityOrigin` / `sourceOrigin` (never trusting a `miniAppId` sent by JavaScript), partition native file-bridge access strictly inside `canonicalPath` subdirectories scoped per `miniAppId` (`miniAppsDir/<miniAppId>/`), and reject unknown method names or malformed schemas (`MOB-05`, `MOB-07`):
  ```kotlin
  // Android — native host mini-app bridge dispatcher with main-frame, origin & capability ACL
  fun dispatchMiniAppCall(
      expectedHost: String,
      allowedCaps: Set<String>,
      origin: Uri,
      isMainFrame: Boolean,
      method: String,
      payload: JSONObject
  ): Boolean {
      if (!isMainFrame || origin.scheme != "https" || origin.userInfo != null) return false
      val host = origin.host?.lowercase(java.util.Locale.ROOT) ?: return false
      if (host != expectedHost.lowercase(java.util.Locale.ROOT)) return false
      if (origin.port != -1 && origin.port != 443) return false
      if (method !in allowedCaps) return false // Reject host-only methods like getHostSession / signTransfer
      return executeAllowlistedMethod(method, payload)
  }
  ```

### Per-Mini-App WebView Storage, Cookie & Navigation Partitioning (`MOB-05`, `MOB-16`, MASVS-PLATFORM-2 / STORAGE-2)

- **Tell:** Running multiple partner mini-apps inside a shared default WebView profile/data store (`WKWebsiteDataStore.default()`, shared Android `CookieManager` / `WebStorage`) or allowing a mini-app WebView to navigate freely to arbitrary external origins or host internal routes.
- **Why:** Shared WebView cookies, `localStorage`, and `IndexedDB` let one partner mini-app read or poison another partner's (or the host app's) tokens and cached PII. Unrestricted navigation lets a mini-app redirect users to phishing pages inside the trusted super-app chrome (`MOB-05`, `MOB-16`).
- **Fix:** Isolate each mini-app on its own dedicated origin/subdomain (or non-persistent/per-identifier `WKWebsiteDataStore(forIdentifier:)` on iOS 17+ and isolated `WebViewCompat.setProfile` on AndroidX WebKit) so storage and cookies never cross mini-app boundaries. Enforce per-mini-app `shouldOverrideUrlLoading` / `decidePolicyFor` HTTPS domain allowlists, disable `file://` and `content://` access, and purge mini-app storage on host logout or mini-app uninstall (`MOB-05`, `MOB-16`).

### Scoped Mini-App OAuth Sub-Tokens vs Host Session Tokens (`MOB-02`, `MOB-04`, `MOB-06`, MASVS-AUTH-1)

- **Tell:** Passing the host super-app's primary access token, refresh token, or session cookie directly to embedded mini-apps via bridge calls, custom headers, or query parameters.
- **Why:** A partner mini-app holding the host's primary session token can call **any** host backend API on the user's behalf—draining wallets, changing account email/phone, or reading unrelated services—and leaks the token to partner backend logs (`MOB-02`, `MOB-06`).
- **Fix:** Implement an OAuth 2.0 Token Exchange / scoped authorization-code flow on the host backend: the host exchanges its primary session for a **short-lived, audience-restricted (`aud = miniAppId`) and scope-restricted (`scope = miniapp:profile.read`)** sub-token (or one-time auth code redeemed by the partner backend), showing an explicit user consent prompt before releasing PII or payment scopes (`MOB-04`, `MOB-06`).

### Flutter `Shorebird` Signed OTA Patch Enforcement (`MOB-11`, `MOB-12`, MASVS-CODE-1 / CODE-4, CWE-494)

- **Tell:** Disabling Shorebird patch signing with `--no-patch-signing`, checking private signing keys into source control, leaving `shorebird.yaml` at `patch_verification: install_only` on high-security apps where local disk tampering is in threat scope, or allowing any developer laptop to publish production patches without CI approval.
- **Why:** Unsigned OTA patches allow MitM or compromised CDN/cloud relays to execute arbitrary Dart code inside your production binary. Checking private keys into Git breaks Shorebird's zero-trust signing boundary, and `install_only` does not re-check patch integrity on subsequent launches against local disk tampering (`MOB-11`, `MOB-12`).
- **Fix:** Keep Shorebird patch signing **enabled** (never pass `--no-patch-signing`). For high-assurance apps, use **Self-Managed Signing** (`--public-key-path` / `--public-key-cmd` at release build time, keeping the private key offline or in your own CI KMS), set **`patch_verification: strict`** in `shorebird.yaml` so signatures are re-verified on every app launch, and gate patch promotion through protected CI release approvals (`MOB-11`, `MOB-12`):
  ```yaml
  # shorebird.yaml — enforce strict signature verification on install and every launch
  app_id: 00000000-0000-0000-0000-000000000000
  auto_update: true
  patch_verification: strict
  ```

### Custom Non-Expo Dynamic Bundle & Wasm OTA Verification (`MOB-03`, `MOB-11`, `MOB-12`, MASVS-CODE-4, CWE-494)

- **Tell:** Fetching dynamic JavaScript bundles, partner mini-app `.zip` packages, Lua/Wasm modules, or native patches over HTTP or unpinned HTTPS and executing them based solely on TLS transport or a mutable JSON `sha256` field without an asymmetric cryptographic signature, rollback check, or read-only file lock.
- **Why:** Relying on transport TLS alone fails if the CDN, S3 bucket, or release API is compromised. Without a monotonic version/epoch check, an attacker can replay an older signed bundle containing a patched vulnerability (rollback attack). Extracting `.zip` bundles without path-containment checks enables Zip Slip (`CWE-22`), and writable code files fail Android 14+/17+ read-only DCL enforcement (`MOB-11`, `MOB-12`).
- **Fix:** Sign a canonical update manifest containing `{ bundleId, versionCode, minHostVersion, sha256, expiresAt }` offline using **Ed25519 or ECDSA P-256** against a public key pinned inside the compiled app binary. Verify the manifest signature **and** downloaded artifact SHA-256 **before** extracting (with Zip Slip `canonicalPath` containment), enforce strictly monotonic `versionCode > installedVersionCode` (anti-rollback), store executable files in app-private storage marked **`setReadOnly()`** (Android 14+/17+), and reject expired manifests (`MOB-11`, `MOB-12`):
  ```swift
  // iOS — verify Ed25519 signature, bundleId, minHostVersion, monotonic rollback, server time & SHA-256
  struct SignedManifest: Decodable {
      let bundleId: String
      let versionCode: Int
      let minHostVersion: Int
      let sha256Hex: String
      let expiresAt: Date
  }

  func verifySignedBundle(
      manifestBytes: Data,
      signature: Data,
      bundleBytes: Data,
      expectedBundleId: String,
      installedVersion: Int,
      currentHostVersion: Int,
      serverNow: Date, // Authenticated server Date header (never trust mutable device wall clock alone)
      pinnedPubKey: Curve25519.Signing.PublicKey
  ) -> Bool {
      let decoder = JSONDecoder()
      decoder.dateDecodingStrategy = .iso8601
      guard pinnedPubKey.isValidSignature(signature, for: manifestBytes),
            let manifest = try? decoder.decode(SignedManifest.self, from: manifestBytes),
            manifest.bundleId == expectedBundleId,
            currentHostVersion >= manifest.minHostVersion,
            manifest.versionCode > installedVersion,
            manifest.expiresAt > serverNow else { return false }
      let digestHex = SHA256.hash(data: bundleBytes).map { String(format: "%02x", $0) }.joined()
      return digestHex.caseInsensitiveCompare(manifest.sha256Hex) == .orderedSame
  }
  ```

### Mini-App Supply-Chain Vetting, CSP & Emergency Remote Kill-Switch (`MOB-05`, `MOB-12`, MASVS-CODE-3 / CODE-2 / PLATFORM-2)

- **Tell:** Allowing partner teams to push live mini-app updates directly to production users without host-side static review, CSP headers, integrity verification, or a host-controlled emergency disable switch.
- **Why:** A compromised partner CI/CD pipeline can inject credential-harvesting forms or cryptominers into millions of host super-app sessions instantly if the host lacks review gates and an instant kill-switch (`MOB-05`, `MOB-12`).
- **Fix:** Require partner mini-apps to submit versioned, signed packages scanned by the host pipeline (enforcing strict CSP, banning `eval`/external script loads, and checking declared capability manifests against approved permissions), serve mini-app assets from host-controlled immutable CDN prefixes, and maintain a signed remote kill-switch checked at launch to immediately disable and purge compromised mini-app versions (`MOB-05`, `MOB-12`).

## Mobile Super-App & Signed OTA Security Checklist

- [ ] Host mini-app JS bridges enforce per-`miniAppId` origin and capability allowlists inside native code using verified WebView origins (never trusting JS-supplied IDs) (`MOB-05`, `MOB-07`).
- [ ] Each mini-app runs in an isolated WebView storage/cookie partition with per-mini-app HTTPS navigation allowlists and `file://` disabled (`MOB-05`, `MOB-16`).
- [ ] Mini-apps receive short-lived, audience- and scope-restricted OAuth sub-tokens after user consent—never host primary access/refresh tokens (`MOB-02`, `MOB-04`, `MOB-06`).
- [ ] Flutter Shorebird releases keep patch signing enabled (self-managed offline/KMS private keys for high-security apps, zero `--no-patch-signing`) and enforce `patch_verification: strict` in `shorebird.yaml` (`MOB-11`, `MOB-12`).
- [ ] Custom OTA/mini-app bundle loaders verify Ed25519/ECDSA P-256 manifest signatures + artifact SHA-256 against a binary-pinned public key, block version rollback and Zip Slip, and mark Android code payloads `setReadOnly()` (`MOB-11`, `MOB-12`).
- [ ] Partner mini-apps pass host CSP/capability vetting prior to release and can be disabled and purged immediately via a signed remote kill-switch (`MOB-05`, `MOB-12`).
