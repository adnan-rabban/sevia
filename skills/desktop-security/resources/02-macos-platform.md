# macOS Desktop Security Deep Dive (macOS 15 / 26 / 27+ Active)

> Platform OS resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets macOS (`Info.plist`, `*.entitlements`, `*.xcodeproj`, SwiftUI/AppKit, notarization/Sparkle configs, or a macOS-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks—this file covers macOS OS controls with zero framework duplication.

## Target OS Baseline

Target Apple-supported releases: **macOS 15 Sequoia, macOS 26 Tahoe, and macOS 27 Golden Gate+** (**macOS 14 Sonoma reached EOL on September 14, 2026**). For distribution outside the Mac App Store, **Developer ID signing**, **Hardened Runtime**, and **Apple Notarization** (`notarytool` + `stapler`) are mandatory.

## Patterns

### Hardened Runtime Weakening, Dangerous Entitlements & TCC Inheritance (`DSK-09`, `DSK-15`)

- **Tell:** Shipping release `entitlements.mac.plist` with `com.apple.security.get-task-allow`, `com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.allow-dyld-environment-variables`, unnecessary `com.apple.security.cs.allow-unsigned-executable-memory` / `com.apple.security.automation.apple-events`, or relative `@rpath` / `DYLD_LIBRARY_PATH` lookups pointing to writable folders.
- **Why:** Disabling library validation or allowing `DYLD_*` env vars lets any unprivileged local process inject an unsigned `.dylib` via `DYLD_INSERT_LIBRARIES` into your signed app and silently inherit its **TCC** permissions (camera, microphone, screen recording, protected user files). Leaving `get-task-allow` enabled lets local processes attach a debugger to extract in-memory secrets (`DSK-09`, `DSK-15`).
- **Fix:** Audit `entitlements.mac.plist` in CI before signing: enable `com.apple.security.app-sandbox` (`true`) wherever app capabilities allow, strip `get-task-allow` from release builds, omit `disable-library-validation` and `allow-dyld-environment-variables`, and keep all bundled `.dylib`/framework search paths anchored inside the signed `.app` bundle (`DSK-09`, `DSK-15`).

### Legacy File-Based Keychain vs Data Protection Keychain (`DSK-03`, `DSK-10`)

- **Tell:** Storing tokens, API keys, or local DB encryption keys in plaintext files under `~/Library/Application Support` or `~/Library/Preferences`, or calling macOS `SecItemAdd` / `SecItemCopyMatching` without `kSecUseDataProtectionKeychain: true`.
- **Why:** Per Apple TN3137, `SecItem` APIs on macOS default to the **legacy file-based login keychain** (`login.keychain-db`) for backward compatibility, relying on legacy process ACLs rather than modern signing-identity/entitlement isolation and lacking full `kSecAttrAccessible` granularity. Mixing queries with and without the flag also fails with `errSecItemNotFound (-25300)` (`DSK-03`).
- **Fix:** Target the **Data Protection Keychain** explicitly by setting `kSecUseDataProtectionKeychain: true` consistently on every `SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate`, and `SecItemDelete` query (paired with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and minimal `keychain-access-groups` entitlements) (`DSK-03`):
  ```swift
  let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrAccount as String: "api_refresh_token",
      kSecValueData as String: tokenData,
      kSecUseDataProtectionKeychain as String: true,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
  ]
  let status = SecItemAdd(query as CFDictionary, nil)
  ```

### XPC PID-Reuse Spoofing, `SMAppService`, `LOCAL_PEERTOKEN` & Broadcast IPC (`DSK-02`, `DSK-06`, `DSK-08`)

- **Tell:** Registering privileged helpers with deprecated `SMJobBless` or shell `launchctl`, authenticating XPC clients via `connection.processIdentifier` (PID), validating Unix domain socket peers via `LOCAL_PEERPID`, or sending tokens/commands over `NSDistributedNotificationCenter`.
- **Why:** Checking a raw PID is vulnerable to *PID-reuse race* spoofing where a malicious process claims a recently exited client's PID. `NSDistributedNotificationCenter` is an unauthenticated global broadcast bus—any process can spoof or observe payloads (`DSK-06`).
- **Fix:** Register bundled helpers via **`SMAppService`**, enforce kernel-backed code signing on every XPC listener with **`NSXPCConnection.setCodeSigningRequirement(_:)`** (or `xpc_connection_set_peer_code_signing_requirement` in C), verify `AF_UNIX` socket peers using `getsockopt(..., SOL_LOCAL, LOCAL_PEERTOKEN, ...)` (`audit_token_t` passed to `SecCodeCopyGuestWithAttributes`), and never transmit secrets or privileged commands over `NSDistributedNotificationCenter` (`DSK-02`, `DSK-06`):
  ```swift
  let req = "identifier \"com.example.App\" and anchor apple generic and certificate leaf[subject.OU] = \"TEAMID1234\""
  newConnection.setCodeSigningRequirement(req)
  newConnection.resume()
  ```

### Installer `.pkg` Root Script TOCTOU & Symlink Privilege Escalation (`DSK-08`, `DSK-10`)

- **Tell:** Running `.pkg` `preinstall` or `postinstall` scripts (which execute as `root` via `system_installd`) that write to predictable `/tmp` / `/var/tmp` / `/Users/Shared` paths, run recursive `chmod`/`chown` on user-writable paths, or execute newly unpacked binaries straight out of group-writable `/Applications` without signature checks.
- **Why:** Local attackers (including `admin`-group users on `/Applications`, which lacks a sticky bit) can race the installer between extraction and script execution, swapping a staged file with a symlink or rogue binary to achieve arbitrary `root` code execution or file overwrites (`DSK-08`).
- **Fix:** Prefer scriptless declarative `.pkg` payloads whenever possible. When scripts are unavoidable, stage files only inside root-owned `0700` `mktemp -d` directories, avoid recursive `chmod`/`chown` on user-accessible paths, check symlinks safely, and verify any helper binary's code signature (`codesign --verify --deep --strict`) before executing it as `root` (`DSK-08`).

### Gatekeeper Quarantine, Inside-Out Notarization & Sparkle 2 EdDSA Updates (`DSK-04`, `DSK-16`)

- **Tell:** Distributing unsigned or ad-hoc-signed macOS apps/helpers, using deprecated `altool`, serving Sparkle appcast feeds over HTTP or without EdDSA (`SUPublicEDKey`), or downloading/extracting untrusted internet files without setting `LSFileQuarantineEnabled`.
- **Why:** Unnotarized or improperly signed nested helpers (`Installer.xpc`, `Downloader.xpc`, `.dylib`s) fail Gatekeeper and Apple notarization; unsigned updates turn CDN/MITM compromise into instant RCE; omitting `LSFileQuarantineEnabled` prevents macOS from attaching `com.apple.quarantine` so downloaded files bypass Gatekeeper checks (`DSK-04`).
- **Fix:** Sign all nested binaries inside-out with Developer ID + `--options runtime --timestamp` (preserving entitlements on helper XPCs via `--preserve-metadata=entitlements`), notarize via `xcrun notarytool submit --wait`, staple offline tickets (`xcrun stapler staple`, verifying with `spctl -a -t exec -vv`), enforce HTTPS appcasts with Sparkle 2 EdDSA (`SUPublicEDKey`, private key kept out of Git), and enable `LSFileQuarantineEnabled` in `Info.plist` for apps handling internet downloads (`DSK-04`):
  ```xml
  <!-- Info.plist: quarantine downloaded files + pin Sparkle 2 EdDSA public key -->
  <key>LSFileQuarantineEnabled</key>
  <true/>
  <key>SUPublicEDKey</key>
  <string>BASE64_ED25519_PUBLIC_KEY_HERE</string>
  ```

### Custom URL Schemes (`CFBundleURLTypes`), `os.Logger` Privacy & Temp Hygiene (`DSK-05`, `DSK-10`, `DSK-11`)

- **Tell:** Passing incoming `CFBundleURLTypes` (`myapp://`) parameters straight into file loaders, shell commands, or `NSWorkspace.shared.open(_:)`; logging tokens/PII with `os.Logger` marked `.public` (or raw `print`/Crashpad breadcrumbs); or leaving decrypted temp files in shared temp folders.
- **Why:** Any website or local app can invoke registered custom URL schemes to trigger unintended actions or launch unsafe URIs (`file://`, `smb://`). Unredacted `os.Logger` entries persist in the macOS unified log (`log show` / `sysdiagnose`) and crash uploads (`DSK-05`, `DSK-11`).
- **Fix:** Validate incoming custom URL routes and parameter schemas against an explicit allowlist, allowlist `https:` (and `mailto:` if required) before `NSWorkspace.shared.open(_:)`, never log secrets (use `privacy: .private` for sensitive identifiers in `os.Logger` and scrub Crashpad/Sentry payloads), and create temporary decrypted exports in user-private `0600` directories with immediate deletion after use (`DSK-05`, `DSK-10`, `DSK-11`).

## macOS Desktop Security Checklist

- [ ] `entitlements.mac.plist` enables `app-sandbox` where feasible and omits `get-task-allow`, `disable-library-validation`, and `allow-dyld-environment-variables` in release builds (`DSK-09`, `DSK-15`).
- [ ] Secrets use macOS Data Protection Keychain (`kSecUseDataProtectionKeychain: true` on all CRUD queries + `*ThisDeviceOnly`), never plaintext files under `~/Library/` (`DSK-03`).
- [ ] Background helpers use `SMAppService`; XPC listeners enforce `setCodeSigningRequirement` (not PID); `AF_UNIX` sockets verify `LOCAL_PEERTOKEN` (`audit_token_t`); `NSDistributedNotificationCenter` carries zero secrets (`DSK-02`, `DSK-06`).
- [ ] `.pkg` installers avoid root scripts where possible, never stage in predictable `/tmp`, and `codesign --verify --deep --strict` before running unpacked binaries as `root` (`DSK-08`).
- [ ] All nested binaries are Developer ID + Hardened Runtime signed inside-out, notarized (`notarytool`) and stapled (`spctl` verified); Sparkle 2 uses HTTPS + `SUPublicEDKey`; download-capable apps set `LSFileQuarantineEnabled: true` (`DSK-04`).
- [ ] `CFBundleURLTypes` routes are allowlisted, `NSWorkspace.shared.open` allows `https:` only, `os.Logger`/crash logs redact tokens/PII, and decrypted temp files use `0600` and are wiped immediately (`DSK-05`, `DSK-10`, `DSK-11`).
