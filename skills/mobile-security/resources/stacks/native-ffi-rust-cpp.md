# Mobile Native FFI Security Delta Pack (Rust & C/C++ NDK / ObjC++)

> Conditional native-library resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASTG v2**).

**Activation Condition:** Load this module **only** when the mobile project includes Rust or C/C++ native code (`Cargo.toml`, `CMakeLists.txt`, `Android.mk`, `.rs`, `.c`, `.cpp`, `.mm`, UniFFI, `flutter_rust_bridge`, Android NDK, or Tauri Mobile). Pair with [`../01-android-platform.md`](../01-android-platform.md) and/or [`../02-ios-platform.md`](../02-ios-platform.md) **only for the OS(es) targeted**—this file covers native FFI/Rust/C++ deltas with zero OS duplication.

## 1. Rust Mobile TLS Bypass (`reqwest`/`rustls`) & `rustls-platform-verifier` (`MOB-03`, `MOB-13`)

Rust HTTP stacks (`reqwest` + `rustls` / `webpki-roots`) perform their own TLS verification and **ignore** Android `network_security_config.xml` and iOS `Info.plist` `NSPinnedDomains`:
- Never ship `danger_accept_invalid_certs(true)` or `danger_accept_invalid_hostnames(true)` in production builds.
- Use **`rustls-platform-verifier`** to delegate certificate verification to Android's `TrustManager` and iOS's `SecTrust` (note: on Android, bundle and initialize `rustls-platform-verifier-android` via Gradle with the JVM context **before** the first TLS handshake to prevent startup panics), or implement explicit SPKI verification with backup pins inside Rust.

## 2. FFI Panic Containment (`catch_unwind`), `unsafe` & Release Overflows (`MOB-11`, `MOB-12`)

- **No Panics Across FFI:** Unwinding a Rust `panic!` across an `extern "C"`, JNI, or Swift FFI boundary is **Undefined Behavior** (hard crash / memory corruption). Wrap custom FFI entry points with `std::panic::catch_unwind` returning structured error codes, or generate safe boundaries with `UniFFI` / `flutter_rust_bridge`.
- **Release Safety & Audits:** Enable `[profile.release] overflow-checks = true` in `Cargo.toml`, avoid `.unwrap()`/`.expect()` on data crossed from mobile UI/IPC/network, audit every `unsafe` raw-pointer/slice conversion for null/length/lifetime validity, and run `cargo audit` on every release.

## 3. Native Binary Secret Myth & Secret Zeroization (`MOB-01`, `MOB-10`)

- **Compiled `.so` / `.xcframework` Is Public:** Storing API keys, signing secrets, or static encryption keys inside C/C++ NDK `.so` libraries or Rust `.xcframework` binaries does **not** protect them (`strings`, Ghidra, and Frida extract them rapidly). Proxy privileged operations through your backend.
- **Prevent Log & RAM Leakage:** Wrap runtime secrets in `secrecy::SecretString` / `zeroize` in Rust (or `OPENSSL_cleanse` / explicit zeroization in C/C++) so `#[derive(Debug)]`, crash dumps, and heap dumps do not retain plaintext tokens or keys.

## 4. C / C++ NDK & ObjC++ Memory Safety, Hardening Flags & JNI Hygiene (`MOB-11`, `MOB-12`)

- **Untrusted Parsers:** Treat native C/C++ code parsing images, audio/video, archives, or network frames as high-severity memory-corruption surfaces. Bounds-check every buffer length and arithmetic calculation before allocation, and forbid unsafe C string APIs (`strcpy`, `strcat`, `sprintf`, `gets`).
- **Compiler & Linker Hardening:** Keep Android NDK toolchains current and aligned with Gradle target levels, preserve `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, PIE, full RELRO (`-Wl,-z,relro,-z,now`), and non-executable stack (`-z noexecstack`), and strip non-FFI debug symbols in release artifacts.
- **JNI Boundary Hygiene:** Always call `env->ExceptionCheck()` after JNI calls that can throw, release local references (`DeleteLocalRef` / `EnsureLocalCapacity`) inside loops, and validate UTF-8/byte-array lengths passed from Java/Kotlin before indexing.

## 5. Tauri Mobile (`tauri` v2 Android/iOS) Capabilities (`MOB-05`, `MOB-12`)

- Scope `src-tauri/capabilities/` strictly per window/platform (never grant wildcard remote access to local-only IPC commands), keep `tauri` patched via `cargo audit` (including origin-confusion fixes such as `CVE-2026-42184`), prefer `tauri-plugin-opener` with explicit `https://`/`mailto:` allowlists, and validate every `#[tauri::command]` payload in Rust.

## Native FFI (Rust / C++) Mobile Checklist

- [ ] Rust networking uses `rustls-platform-verifier` (properly initialized on Android) or explicit SPKI pinning, with zero `danger_accept_invalid_certs(true)` (`MOB-03`, `MOB-13`).
- [ ] All custom FFI entry points contain panics (`catch_unwind` / UniFFI), `[profile.release] overflow-checks = true` is set, and `cargo audit` passes (`MOB-11`, `MOB-12`).
- [ ] Zero hardcoded secrets in `.so`/`.xcframework` binaries; runtime secrets use `secrecy`/`zeroize` (`MOB-01`, `MOB-10`).
- [ ] C/C++ NDK builds preserve `FORTIFY_SOURCE=2`, stack protector, PIE, full RELRO, and `noexecstack`, with bounds-checked parsers and JNI `ExceptionCheck()` (`MOB-11`, `MOB-12`).
- [ ] Tauri Mobile apps scope capabilities tightly and validate all IPC commands in Rust (`MOB-05`, `MOB-12`).
