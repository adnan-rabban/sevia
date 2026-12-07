# macOS Desktop Security Deep Dive (macOS 15 / 26 / 27+ Active)

> Platform OS resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets macOS (`Info.plist`, `*.entitlements`, `*.xcodeproj`, SwiftUI/AppKit, notarization/Sparkle configs, or a macOS-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks.

## 0. Target OS Baseline

Target Apple-supported releases: **macOS 15 Sequoia, macOS 26 Tahoe, and macOS 27 Golden Gate+** (**macOS 14 Sonoma reached EOL on September 14, 2026**). For distribution outside the Mac App Store, **Developer ID signing**, **Hardened Runtime**, and **Apple Notarization** are mandatory.

## 1. Hardened Runtime, App Sandbox & Entitlements (`DSK-09`, `DSK-15`)

Audit `entitlements.mac.plist` on every release build before signing and notarization:
- Enable `com.apple.security.app-sandbox` (`true`) wherever app functionality permits, granting only minimal file/network entitlements.
- Remove `com.apple.security.get-task-allow` from release builds.
- Never ship `com.apple.security.cs.disable-library-validation` or `com.apple.security.cs.allow-dyld-environment-variables` in production—both allow local processes to inject unsigned `.dylib` libraries into your signed process and silently inherit its **TCC** permissions (camera, microphone, screen recording, files).
- Avoid untrusted `DYLD_LIBRARY_PATH` overrides and relative `RPATH` entries pointing to writable directories.

## 2. Background Daemons (`SMAppService`) & XPC Peer Verification (`DSK-02`, `DSK-06`, `DSK-08`)

- **Modern Service Registration:** Use **`SMAppService`** for bundled helper daemons and login items rather than deprecated `SMJobBless` or shell `launchctl` invocations.
- **Never Trust `processIdentifier` (PID) on XPC:** Checking `connection.processIdentifier` is vulnerable to *PID reuse race* spoofing. Always authenticate XPC clients via kernel-backed code signing (**`NSXPCConnection.setCodeSigningRequirement(_:)`** on macOS 13+, or `xpc_connection_set_peer_code_signing_requirement` in C, backed by the kernel `auditToken`):
  ```swift
  let requirement = "identifier \"com.example.App\" and anchor apple generic and certificate leaf[subject.OU] = \"TEAMID1234\""
  newConnection.setCodeSigningRequirement(requirement)
  newConnection.resume()
  ```

## 3. Keychain, TCC & Local Data Hygiene (`DSK-03`, `DSK-10`, `DSK-11`)

- Store OAuth tokens, API keys, and local SQLite encryption keys in the **macOS Keychain** (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` / `SecAccessControl`), never in plaintext files under `~/Library/Application Support` or `~/Library/Preferences`.
- Keep Keychain Access Groups minimal, scrub tokens/secrets from `os_log` and Crashpad/Sentry crash reports, and delete decrypted temporary exports promptly from user-private temp directories (`0600`).

## 4. Notarization, Sparkle EdDSA Auto-Updates & Custom URL Schemes (`DSK-04`, `DSK-05`)

- **Signing & Notarization:** Sign all bundled helper binaries, frameworks, and `.dylib`s with your Developer ID certificate, submit the DMG/ZIP/PKG for Apple Notarization, and staple the ticket (`xcrun stapler staple`).
- **Sparkle 2 Auto-Updates:** Serve appcast feeds strictly over HTTPS and verify every downloaded archive cryptographically using **EdDSA (Ed25519)** by embedding the public key in `Info.plist` under **`SUPublicEDKey`** (keep the EdDSA private key exclusively in Keychain/HSM/CI secret storage, never in Git).
- **Custom URL Schemes (`CFBundleURLTypes`):** Validate incoming URLs strictly against an action/route allowlist before opening files or executing commands; allowlist `https:` before calling `NSWorkspace.shared.open(_:)`.
