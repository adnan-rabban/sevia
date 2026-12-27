# macOS Desktop Security Deep Dive (macOS 15 / 26 / 27+ Active)

> Platform OS resource for [`sevia-desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets macOS (`Info.plist`, `*.entitlements`, `*.xcodeproj`, SwiftUI/AppKit, notarization/Sparkle configs, or a macOS-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks—this file covers macOS OS controls with zero framework duplication.

## Target OS Baseline & Standards Cross-Walk

Target Apple-supported releases: **macOS 15 Sequoia (`15.8.5+`), macOS 26 Tahoe (`26.7.5+`), and macOS 27 Golden Gate (`27.3.1+`)** — including Apple's Dec 2026 BoringSSL certificate-validation patch (`CVE-2026-114015`; **macOS 14 Sonoma reached standard EOL on September 14, 2026**, receiving emergency `14.8.10` security updates). Starting in **macOS 15 Sequoia**, Apple permanently removed the `Control-click` (right-click) Gatekeeper override for un-notarized software—**Developer ID signing**, **Hardened Runtime**, and **Apple Notarization** (`notarytool` + `stapler`) are strictly mandatory outside the Mac App Store. On **Apple Silicon M5 + macOS 26 Tahoe**, **Memory Integrity Enforcement (`MIE` / `EMTE`)** provides always-on hardware pointer/allocation tagging, SPTM, and typed allocators (`xzone malloc`); native apps should adopt Xcode **Enhanced Security** (`checked-allocations`) alongside **Local Network Privacy** (`NSLocalNetworkUsageDescription`).

| OWASP Desktop (`DA1`–`DA10`) | Key `CWE` / `NIST SSDF` Anchors | macOS `DSK-*` Controls |
| :--- | :--- | :--- |
| **`DA1`** Injections / **`DA2`** Broken Auth | `CWE-78`, `CWE-287`, `CWE-367` (`PW.5`) | `DSK-02`, `DSK-05`, `DSK-06` (`CFBundleURLTypes`, XPC `setCodeSigningRequirement`, `LOCAL_PEERTOKEN`) |
| **`DA3`** Sensitive Data / **`DA4`** Crypto | `CWE-312`, `CWE-327`, `CWE-347` (`PS.2`) | `DSK-03`, `DSK-04`, `DSK-10`, `DSK-11` (Data Protection Keychain, Sparkle EdDSA, `os.Logger` privacy) |
| **`DA5`** Authorization / **`DA6`** Misconfig | `CWE-269`, `CWE-59`, `CWE-732` (`PW.9`) | `DSK-08`, `DSK-15` (`app-sandbox`, no `get-task-allow`/`disable-library-validation`, scriptless `.pkg`) |
| **`DA7`** Insecure Comm / **`DA8`** Code Quality | `CWE-295`, `CWE-426`, `CWE-787` | `DSK-04`, `DSK-07`, `DSK-09`, `DSK-16` (ATS `NSAllowsArbitraryLoads: false`, `MIE`/`EMTE`, Hardened Runtime) |
| **`DA9`** Vulnerable Components / **`DA10`** Logging | `CWE-1104`, `CWE-532`, `CWE-778` (`RV.1`) | `DSK-11`, `DSK-12` (patched Sparkle 2 / native frameworks, redacted unified logs & crash uploads) |

## Patterns

### Hardened Runtime Weakening, Dangerous Entitlements, `MIE`/`EMTE` & TCC Inheritance (`DSK-09`, `DSK-15`)

- **Tell:** Shipping release `entitlements.mac.plist` with `com.apple.security.get-task-allow`, `com.apple.security.cs.debugger`, `com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.allow-dyld-environment-variables`, unnecessary `com.apple.security.cs.allow-unsigned-executable-memory` / `com.apple.security.automation.apple-events` / broad `com.apple.security.temporary-exception.*` (`files.absolute-path.read-write`, `mach-lookup.global-name`, `apple-events`), bundling writable/unvalidated interpreters (Python/Node) under TCC-granted apps (`CVE-2025-43530` TCC inheritance class) or following unvalidated symlinks across TCC-protected paths (`CVE-2025-43288`), or linking unresolved **`LC_LOAD_WEAK_DYLIB`** entries or relative `@rpath` / `DYLD_LIBRARY_PATH` lookups pointing to writable folders.
- **Why:** Disabling library validation or allowing `DYLD_*` env vars lets any unprivileged local process inject an unsigned `.dylib` via `DYLD_INSERT_LIBRARIES` into your signed app and silently inherit its **TCC** permissions (camera, microphone, screen recording, protected user files). Missing `LC_LOAD_WEAK_DYLIB` targets or writable `@rpath` search entries enable **dylib hijacking** even on signed binaries when library validation is relaxed or a validly signed third-party dylib is planted. Leaving `get-task-allow` or `cs.debugger` enabled exposes debugging/task-port surfaces, and broad `temporary-exception.*` entitlements punch holes directly through App Sandbox isolation (`DSK-09`, `DSK-15`).
- **Fix:** Audit `entitlements.mac.plist` and Mach-O load commands (`otool -L` and `otool -l` checking `LC_LOAD_WEAK_DYLIB` and `LC_RPATH`) in CI before signing: enable `com.apple.security.app-sandbox` (`true`) wherever app capabilities allow, strip `get-task-allow`, `cs.debugger`, `disable-library-validation`, `allow-dyld-environment-variables`, and unnecessary `temporary-exception.*` grants from release builds, eliminate unused `LC_LOAD_WEAK_DYLIB` references and anchor all bundled `.dylib`/framework `@rpath` entries strictly inside the signed `.app` bundle (`@executable_path/../Frameworks`), and opt native C/C++/Swift macOS targets into Xcode **Enhanced Security** (`checked-allocations` / **MIE/EMTE** hardware tagging on M5 + macOS 26 Tahoe+) (`DSK-09`, `DSK-12`, `DSK-15`).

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

### XPC PID-Reuse Spoofing, `SMAppService`, Local Network Privacy & Broadcast IPC (`DSK-02`, `DSK-06`, `DSK-08`)

- **Tell:** Registering privileged helpers or login agents with deprecated `SMJobBless`, shell `launchctl`, or loose mutable `.plist` files dropped into `~/Library/LaunchAgents` pointing to unverified `ProgramArguments`, authenticating XPC clients via `connection.processIdentifier` (PID) or omitting audit-token signing checks in helper/updater XPCs (Sparkle XPC LPE/TCC bypass class `CVE-2025-10015`, `CVE-2025-10016`), validating Unix domain socket peers via `LOCAL_PEERPID`, omitting `NSLocalNetworkUsageDescription` when talking to local LAN peers/daemons on macOS 15+, or sending tokens/commands over `NSDistributedNotificationCenter`.
- **Why:** Mutable plists under `~/Library/LaunchAgents` bypass bundle code-signature integrity checks, allowing local persistence or argument hijacking into helper binaries. Checking a raw PID is vulnerable to *PID-reuse race* spoofing where a malicious process claims a recently exited client's PID; weak XPC client validation in privileged helpers lets unprivileged apps coerce root file operations or bypass TCC. Under macOS 15+, helper tools and bundled daemons managed by `SMAppService` face strict AMFI code-signing chain validation and Local Network isolation. `NSDistributedNotificationCenter` is an unauthenticated global broadcast bus (`DSK-06`, `DSK-08`).
- **Fix:** Register bundled login items and helpers via **`SMAppService`** (`Contents/Library/LaunchAgents` / `LaunchDaemons`) with an unbroken Developer ID signing chain instead of writing mutable `~/Library/LaunchAgents` plists, enforce kernel-backed code signing on every XPC listener with **`NSXPCConnection.setCodeSigningRequirement(_:)`** (or `xpc_connection_set_peer_code_signing_requirement` in C) — or, when inspecting Mach ports / custom XPC connections directly, verify the kernel-stamped **`audit_token_t`** (`kSecGuestAttributeAudit` via `SecCodeCopyGuestWithAttributes`, never converting to raw `pid_t` with `audit_token_to_pid()` for trust decisions), verify `AF_UNIX` socket peers using `getsockopt(..., SOL_LOCAL, LOCAL_PEERTOKEN, ...)` (`audit_token_t` passed to `SecCodeCopyGuestWithAttributes`), declare `NSLocalNetworkUsageDescription` when LAN discovery is required, and never transmit secrets or privileged commands over `NSDistributedNotificationCenter` (`DSK-02`, `DSK-06`):
  ```swift
  // Pin bundle ID, Developer ID leaf + intermediate OIDs, Team ID, and minimum CFBundleVersion (anti-downgrade)
  let req = """
  identifier "com.example.App" and anchor apple generic \
  and certificate leaf[field.1.2.840.113635.100.6.1.13] \
  and certificate leaf[subject.OU] = "TEAMID1234" \
  and certificate 1[field.1.2.840.113635.100.6.2.6] \
  and info [CFBundleVersion] >= "2026.1.0"
  """
  newConnection.setCodeSigningRequirement(req)
  newConnection.resume()
  ```

### Installer `.pkg` Root Script TOCTOU & Symlink Privilege Escalation (`DSK-08`, `DSK-10`)

- **Tell:** Running `.pkg` `preinstall` or `postinstall` scripts (which execute as `root` via `system_installd`) that write to predictable `/tmp` / `/var/tmp` / `/Users/Shared` paths, run recursive `chmod`/`chown` on user-writable paths, or execute newly unpacked binaries straight out of group-writable `/Applications` without signature checks.
- **Why:** Local attackers (including `admin`-group users on `/Applications`, which lacks a sticky bit) can race the installer between extraction and script execution, swapping a staged file with a symlink or rogue binary to achieve arbitrary `root` code execution or file overwrites (`DSK-08`).
- **Fix:** Prefer scriptless declarative `.pkg` payloads whenever possible. When scripts are unavoidable, stage files only inside root-owned `0700` `mktemp -d` directories, avoid recursive `chmod`/`chown` on user-accessible paths, check symlinks safely, and verify any helper binary against a strict Designated Requirement (`-R` pinning bundle ID, Team ID, and Developer ID OIDs — bare `codesign --verify` accepts attacker ad-hoc signatures!) before executing it as `root` (`DSK-08`):
  ```bash
  # Enforce strict Team ID + Developer ID OID requirement before executing as root (rejects ad-hoc signatures)
  codesign --verify --strict \
    -R='anchor apple generic and identifier "com.example.App.Helper" and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "TEAMID1234" and certificate 1[field.1.2.840.113635.100.6.2.6]' \
    /path/to/helper
  ```

### Gatekeeper Quarantine (`setxattr`), ATS & Revocation, Notarization & TUF / Sparkle 2 EdDSA (`DSK-04`, `DSK-07`, `DSK-16`)

- **Tell:** Distributing unsigned or ad-hoc-signed macOS apps/helpers (relying on the removed Sequoia+ right-click Gatekeeper override), using deprecated `altool`, setting `NSAllowsArbitraryLoads` to `<true/>` in macOS `Info.plist` or disabling `SecTrust`/OCSP revocation checks on custom TLS clients, serving Sparkle `SUFeedURL` appcasts over plain `http://` or without EdDSA (`SUPublicEDKey`) / TUF freeze & anti-rollback guarantees / patched Sparkle 2 (`CVE-2025-10015`, `CVE-2025-10016`, `CVE-2026-137938`, `CVE-2026-137939`, `GHSA-rw5q-p75w-q253`, `GHSA-gcjm-h3jh-p2vc`, `GHSA-gp69-q8j4-86h7`), exposing privileged `WKScriptMessageHandler` bridges to untrusted origins without `WKContentWorld`, or downloading/extracting untrusted internet files without `LSFileQuarantineEnabled` (or assuming `LSFileQuarantineEnabled` covers non-Cocoa/Rust/Go/Node downloaders).
- **Why:** Unnotarized or improperly signed nested helpers (`Installer.xpc`, `Downloader.xpc`, `.dylib`s) fail Gatekeeper (with no right-click bypass on macOS 15+) and Apple notarization; `NSAllowsArbitraryLoads: true` or skipped revocation checks weaken TLS trust across URLSession/WKWebView/custom TLS stacks (and OS-level TLS bugs like Apple's Dec 2026 BoringSSL `CVE-2026-114015` highlight keeping both macOS baselines and fail-closed cert checks current); unpatched Sparkle 2 enabled macOS App Sandbox escapes via `SUEnableInstallerLauncherService` / `SPUUpdater(hostBundle:applicationBundle:)` (`GHSA-rw5q-p75w-q253`), `.pkg` downgrade replays where `SUGuidedPackageInstaller` verified EdDSA bytes without checking `CFBundleVersion` (`GHSA-gcjm-h3jh-p2vc`), heap buffer underflow/overflow writes in binary delta `bspatch` on negative control lengths (`GHSA-gp69-q8j4-86h7`), and symlink TOCTOU during update validation/move and root cache cleanup (`CVE-2026-137938`, `CVE-2026-137939`); and `LSFileQuarantineEnabled` only quarantines files written via Cocoa/`NSURLSession` APIs—non-Cocoa/CLI/Rust/Electron downloaders bypass Gatekeeper completely unless they explicitly set the `com.apple.quarantine` xattr (`DSK-04`, `DSK-07`, `DSK-08`).
- **Fix:** Sign all nested binaries inside-out with Developer ID + `--options runtime --timestamp` (preserving entitlements on helper XPCs via `--preserve-metadata=entitlements`), notarize via `xcrun notarytool submit --wait`, staple offline tickets (`xcrun stapler staple`, verifying with `spctl -a -t exec -vv`), keep ATS and OS certificate revocation checks enabled (omit `NSAllowsArbitraryLoads: true`), enforce HTTPS `SUFeedURL` + Sparkle 2 EdDSA (`SUPublicEDKey`, patched Sparkle 2 against `GHSA-rw5q-p75w-q253`/`GHSA-gcjm-h3jh-p2vc`/`GHSA-gp69-q8j4-86h7`/`CVE-2026-137938`/`CVE-2026-137939`, private key out of Git, TUF-aligned role separation, expiry checks, and monotonic `.pkg` anti-rollback checks), isolate `WKWebView` bridges in `.defaultClient`/custom `WKContentWorld` with origin checks, enable `LSFileQuarantineEnabled` in `Info.plist`, and explicitly attach **`com.apple.quarantine`** via `setxattr()` when saving/extracting untrusted internet downloads from non-Cocoa/CLI/Rust/Electron runtimes (`DSK-04`, `DSK-07`):
  ```xml
  <!-- Info.plist: quarantine downloaded files + pin Sparkle 2 EdDSA public key -->
  <key>LSFileQuarantineEnabled</key>
  <true/>
  <key>SUPublicEDKey</key>
  <string>BASE64_ED25519_PUBLIC_KEY_HERE</string>
  ```

### Custom URL Schemes (`CFBundleURLTypes`), `osascript` Injection, Pasteboard/Screen Privacy & Logs (`DSK-02`, `DSK-05`, `DSK-10`, `DSK-11`)

- **Tell:** Passing incoming `CFBundleURLTypes` (`myapp://`) parameters straight into file loaders, shell commands, or `NSWorkspace.shared.open(_:)`; interpolating untrusted file paths or text into `osascript -e` / `NSAppleScript`; logging tokens/PII with `os.Logger` marked `.public` (or raw `print`/Crashpad breadcrumbs); copying passwords to `NSPasteboard.general` without concealment/local-only markers; leaving sensitive windows capturable (`NSWindow.sharingType` default); or leaving decrypted temp files in shared temp folders.
- **Why:** Any website or local app can invoke registered custom URL schemes to trigger unintended actions or launch unsafe URIs (`file://`, `smb://`). Interpolating strings into `osascript`/`NSAppleScript` yields immediate local code execution (e.g., `do shell script`). Unredacted `os.Logger` entries persist in the macOS unified log (`log show` / `sysdiagnose`). Plain `NSPasteboard` secrets are recorded by clipboard managers and synced over **Universal Clipboard (Handoff)** to nearby devices (`DSK-02`, `DSK-05`, `DSK-11`).
- **Fix:** Validate incoming custom URL routes and parameter schemas against an explicit allowlist, allowlist `https:` (and `mailto:` if required) before `NSWorkspace.shared.open(_:)`, ban string-interpolated `osascript`/`NSAppleScript` (use native AppKit/Foundation APIs or fixed scripts receiving data via `argv`), log security-relevant events (`CWE-778`: updater signature/rollback rejections, XPC code-signing denials, TLS/ATS errors, helper elevation) via `os.Logger` while redacting secrets with `privacy: .private` and Crashpad/Sentry scrubbers, set `window.sharingType = .none` on secret windows, mark copied secrets on `NSPasteboard` with `org.nspasteboard.ConcealedType` + `org.nspasteboard.TransientType` and `prepareForNewContents(with: .currentHostOnly)` (preventing Universal Clipboard Handoff), and store decrypted temp exports in user-private `0600` directories with immediate wipe (`DSK-02`, `DSK-05`, `DSK-10`, `DSK-11`).

## macOS Desktop Security Checklist

- [ ] `entitlements.mac.plist` enables `app-sandbox` where feasible, omits `get-task-allow`/`cs.debugger`/`disable-library-validation`/`allow-dyld-environment-variables`/broad `temporary-exception.*` in release builds, CI inspects `otool -L` / `otool -l` for `LC_LOAD_WEAK_DYLIB` and writable `@rpath` hijacks, and native targets opt into Xcode Enhanced Security (`MIE`/`EMTE` `checked-allocations`) (`DSK-09`, `DSK-15`).
- [ ] Secrets use macOS Data Protection Keychain (`kSecUseDataProtectionKeychain: true` on all CRUD queries + `*ThisDeviceOnly`), never `kSecAttrAccessibleAlways` or plaintext files under `~/Library/` (`DSK-03`).
- [ ] Background helpers use `SMAppService` with an unbroken signing chain; XPC/Mach listeners enforce `setCodeSigningRequirement` or kernel `audit_token_t` (`kSecGuestAttributeAudit`, never raw `pid_t`; patched Sparkle 2 against `CVE-2025-10015`, `CVE-2025-10016`); `AF_UNIX` sockets verify `LOCAL_PEERTOKEN`; `NSDistributedNotificationCenter` carries zero secrets (`DSK-02`, `DSK-06`).
- [ ] `.pkg` installers avoid root scripts where possible, never stage in predictable `/tmp`, and verify unpacked binaries with `codesign --verify --strict -R='...subject.OU = "TEAMID" and certificate 1[field.1.2.840.113635.100.6.2.6]'` before running as `root` (`DSK-08`).
- [ ] All nested binaries are Developer ID + Hardened Runtime signed inside-out, notarized (`notarytool`) and stapled (`spctl` verified); ATS and OS revocation checks stay enabled (omit `NSAllowsArbitraryLoads: true`, keeping macOS past `CVE-2026-114015`); Sparkle 2 uses HTTPS `SUFeedURL` + `SUPublicEDKey` with TUF-aligned anti-rollback/expiry controls and is patched against `GHSA-rw5q-p75w-q253`, `GHSA-gcjm-h3jh-p2vc`, `GHSA-gp69-q8j4-86h7`, `CVE-2026-137938`, and `CVE-2026-137939`; download-capable apps set `LSFileQuarantineEnabled: true` and explicitly write `com.apple.quarantine` via `setxattr()` for non-Cocoa downloaders (`DSK-04`, `DSK-07`).
- [ ] `CFBundleURLTypes` routes are allowlisted, `NSWorkspace.shared.open` allows `https:` only, `osascript` never interpolates untrusted text, `os.Logger` records redacted `CWE-778` security audit events (updater/XPC/TLS denials) while scrubbing tokens/PII, secret windows set `NSWindow.sharingType = .none`, copied secrets use `org.nspasteboard.ConcealedType` + `.currentHostOnly`, and decrypted temp files use `0600` (`DSK-02`, `DSK-05`, `DSK-10`, `DSK-11`).
