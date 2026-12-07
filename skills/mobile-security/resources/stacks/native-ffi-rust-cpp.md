# Mobile Native FFI Security Delta Pack (Rust & C/C++ NDK / ObjC++)

> Conditional native-library resource for [`mobile-security/SKILL.md`](../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASTG v2**).

**Activation Condition:** Load this module **only** when the mobile project includes Rust or C/C++ native code (`Cargo.toml`, `CMakeLists.txt`, `Android.mk`, `.rs`, `.c`, `.cpp`, `.mm`, UniFFI, `flutter_rust_bridge`, Android NDK, or Tauri Mobile). Pair with [`../01-android-platform.md`](../01-android-platform.md) and/or [`../02-ios-platform.md`](../02-ios-platform.md) **only for the OS(es) targeted**—this file covers native FFI/Rust/C++ deltas with zero OS duplication.

## Patterns

### Rust Mobile TLS Bypass & `rustls-platform-verifier` Android JVM Init (`MOB-03`, `MOB-13`)

- **Tell:** Shipping `reqwest` / `rustls` with `danger_accept_invalid_certs(true)` or `danger_accept_invalid_hostnames(true)`, keeping the deprecated `rustls` `ring` crypto provider (or stripping PQC defaults via `default-features = false` on older `rustls`), assuming `webpki-roots` honors Android `network_security_config.xml` / iOS `NSPinnedDomains`, or enabling `rustls-platform-verifier` on Android without calling `init_hosted(&mut env)` from JNI.
- **Why:** Rust's standalone TLS stack ignores OS XML/plist trust rules completely. Disabling cert validation opens MitM interception; `ring` lacks hybrid post-quantum key exchange (`X25519MLKEM768`) and is deprecated in current `rustls`; skipping Android JVM initialization panics on the first TLS handshake (`Expect rustls-platform-verifier to be initialized`) because Android trust verification lives inside ART/JVM (`MOB-03`, `MOB-13`).
- **Fix:** Use current **`rustls` with `aws-lc-rs`** (audit transitive providers via `cargo tree -i rustls -i ring`) paired with **`rustls-platform-verifier`** (`ClientConfig::with_platform_verifier()` -> `SecTrustEvaluateWithError` on iOS; on Android, depend on `com.rustls_platform_verifier:rustls-platform-verifier-android` via Gradle and call `init_hosted(&mut env)` in `Application.onCreate` before any TLS request) or implement explicit SPKI pinning with backup pins in Rust (`MOB-03`, `MOB-13`):
  ```rust
  #[no_mangle]
  pub extern "C" fn Java_com_example_app_NativeLib_initTls(mut env: jni::JNIEnv, _cls: jni::objects::JClass) {
      let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
          rustls_platform_verifier::android::init_hosted(&mut env).ok();
      }));
  }
  ```

### FFI Panic Containment (`catch_unwind`), `unsafe` Unwind Safety & Unbounded Deserialization (`MOB-11`, `MOB-12`)

- **Tell:** Exposing `pub extern "C"` entry points without `std::panic::catch_unwind`, temporarily breaking pointer/slice invariants inside `unsafe` blocks without a `Drop` guard (or trusting safe caller trait impls for bounds), parsing deeply nested FFI formats without recursion-depth caps, calling `.unwrap()`/`bincode::deserialize(slice)` without a byte cap on data crossing FFI/IPC/network, building `--release` without integer overflow checks, or updating crates without lockfile/cooldown controls.
- **Why:** Unwinding a panic across `extern "C"` / JNI / Swift FFI aborts the entire mobile app (or triggers UB), and unwinding inside `unsafe` exposes half-initialized state when destructors run. Safe Rust also aborts unrecoverably on stack overflow from unbounded recursion, and its safety relies on a current `rustc` compiler/`std`. Default `bincode::deserialize` has **no allocation limit**, so a crafted length prefix inside an FFI buffer triggers instant gigabyte allocation and OOM termination; release Rust wraps integer overflows silently; and malicious `crates.io` releases execute arbitrary code via `build.rs`/proc-macros during mobile builds (`MOB-11`, `MOB-12`).
- **Fix:** Wrap custom FFI entry points with `std::panic::catch_unwind` returning typed error codes (or generate safe bindings with `UniFFI` / `flutter_rust_bridge`), guard `unsafe` invariants against unwinding with `Drop` guards and never trust non-`unsafe` trait outputs for memory safety, cap recursion depth and deserialization sizes explicitly (`with_limit(...)`), enable `[profile.release] overflow-checks = true`, keep `rustc` current, configure `[registry] global-min-publish-age` in `.cargo/config.toml` (Rust 1.100+), build with `--locked`, and run `cargo audit` / `cargo deny` directly against RustSec on every release (`MOB-11`, `MOB-12`):
  ```rust
  use bincode::Options;
  let parsed: Payload = bincode::DefaultOptions::new()
      .with_limit(2 * 1024 * 1024) // Cap allocation to prevent FFI OOM DoS
      .reject_trailing_bytes()
      .deserialize(input_bytes)
      .map_err(|_| FfiError::InvalidInput)?;
  ```

### Native Binary Secret Myth, Dead-Store Elimination & C/C++ Crypto Traps (`MOB-01`, `MOB-02`, `MOB-10`, `MOB-12`)

- **Tell:** Embedding API keys or static signing secrets inside `.so` / `.xcframework` binaries; wiping C/C++ secret buffers with plain `memset(buf, 0, len)`; using `rand()`/`srand()` for cryptographic nonces/keys; or verifying MACs/tokens with short-circuiting `memcmp()`.
- **Why:** Compiled native binaries are public (`strings`, Ghidra, Frida extract secrets rapidly). Optimizing C/C++ compilers **delete plain `memset` calls via Dead-Store Elimination (DSE)** before scope exit, leaving plaintext keys in RAM/crash dumps. Short-circuiting `memcmp()` leaks key bytes through timing side channels (`MOB-01`, `MOB-02`, `MOB-10`).
- **Fix:** Keep private keys on the backend; zeroize runtime secrets with `secrecy::SecretString` / `zeroize::Zeroizing` in Rust and `explicit_bzero`, C23 `memset_explicit`, `OPENSSL_cleanse`, or `sodium_memzero` in C/C++; source randomness strictly from OS CSPRNGs (`getrandom` / `SecRandomCopyBytes`); and compare MACs/digests using constant-time `CRYPTO_memcmp`, `sodium_memcmp`, or Rust `subtle::ConstantTimeEq` (`MOB-01`, `MOB-02`, `MOB-10`, `MOB-12`).

### C/C++ NDK Memory Safety, Linker Hardening, Symbol Visibility & Safe `dlopen` (`MOB-11`, `MOB-12`)

- **Tell:** Parsing untrusted media, images, or archives in C/C++ with `strcpy`/`strcat`/`sprintf`/`gets` or unchecked allocation math, exporting all internal symbols by default in `.so` libraries, stripping NDK security flags, or calling `dlopen()` on `.so` paths inside writable app/cache directories.
- **Why:** Memory corruption in native parsers yields arbitrary code execution; default global ELF exports expose internal helpers to reverse engineering and symbol collisions; loading `.so` files from writable storage allows local code injection (`MOB-11`, `MOB-12`).
- **Fix:** Bounds-check all buffer sizes with overflow-checked arithmetic; keep NDK builds current with `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, PIE, full RELRO (`-Wl,-z,relro,-z,now`), `-z noexecstack`, and **`-fvisibility=hidden`** (tagging only intentional FFI exports with `__attribute__((visibility("default")))`); strip non-FFI debug symbols in release; and load shared libraries only from immutable APK/bundle native lib paths (`MOB-11`, `MOB-12`):
  ```cmake
  # CMakeLists.txt — NDK hardening and minimal exported FFI symbol surface
  target_compile_options(my_native PRIVATE -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2)
  target_link_options(my_native PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack)
  ```

### JNI Pending-Exception Crashes & Local Reference Table Overflow (`MOB-11`, `MOB-12`)

- **Tell:** Calling subsequent JNI methods without checking `env->ExceptionCheck()`, allocating `jobject`/`jstring`/`jarray` handles inside loops without calling `env->DeleteLocalRef(...)`, or indexing Java byte arrays/UTF-8 strings without verifying lengths.
- **Why:** Invoking most JNI functions while a Java exception is pending triggers undefined behavior or immediate ART aborts; unfreed local refs inside loops cause fatal `JNI ERROR: local reference table overflow` crashes (`MOB-11`, `MOB-12`).
- **Fix:** Check `env->ExceptionCheck()` immediately after any fallible JNI call (clearing or returning cleanly), release per-iteration references via `env->DeleteLocalRef(obj)` (or `EnsureLocalCapacity`), and bounds-check lengths passed from Kotlin/Java before copying (`MOB-11`, `MOB-12`):
  ```cpp
  jmethodID mid = env->GetMethodID(clazz, "onData", "([B)V");
  if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
  ```

### Tauri Mobile v2 Capabilities & Android Origin-Confusion Hardening (`MOB-05`, `MOB-12`)

- **Tell:** Granting broad `core:default` / wildcard FS or remote capabilities in `src-tauri/capabilities/` on mobile targets, using legacy shell `open`, or running unpatched `tauri` v2 builds on Android.
- **Why:** On Android, Tauri maps custom schemes to `http://<scheme>.localhost/`; unpatched versions (`CVE-2026-42184`, CVSS 8.8 High) misclassified external origins like `http://<scheme>.attacker.com` as local, allowing remote web pages to execute local-only IPC commands (`MOB-05`, `MOB-12`).
- **Fix:** Keep `tauri` and plugins patched via `cargo audit`, scope `src-tauri/capabilities/` strictly per platform/window without wildcard FS or remote local-IPC exposure, prefer **`tauri-plugin-opener`** with explicit `https://`/`mailto:` allowlists, and validate every `#[tauri::command]` payload in Rust (`MOB-05`, `MOB-12`).

## Native FFI (Rust / C++) Mobile Checklist

- [ ] Rust networking uses current `rustls` with `aws-lc-rs` (not deprecated `ring`, audited via `cargo tree`) plus `rustls-platform-verifier` (Android Gradle + JNI `init_hosted` before first TLS request) or explicit SPKI pinning, with zero `danger_accept_invalid_certs(true)` (`MOB-03`, `MOB-13`).
- [ ] Custom FFI entry points wrap logic in `catch_unwind` (or UniFFI / `flutter_rust_bridge`), `unsafe` blocks are unwind-safe (`Drop` guards), parsers/deserializers cap recursion depth and byte sizes (`with_limit`), `[profile.release] overflow-checks = true` is set, `rustc` is current, and `--locked` builds pass `cargo audit` / `cargo deny` (`MOB-11`, `MOB-12`).
- [ ] Zero secrets hardcoded in `.so`/`.xcframework`; runtime secrets use `secrecy`/`zeroize` or `explicit_bzero`/`OPENSSL_cleanse` (never plain `memset`); comparisons use `CRYPTO_memcmp`/`ConstantTimeEq` and OS CSPRNGs (`MOB-01`, `MOB-02`, `MOB-10`).
- [ ] C/C++ NDK builds preserve `FORTIFY_SOURCE=2`, stack protector, PIE, full RELRO, `noexecstack`, and `-fvisibility=hidden`, with bounds-checked parsers and immutable library paths (`MOB-11`, `MOB-12`).
- [ ] JNI code checks `env->ExceptionCheck()` after fallible calls and calls `DeleteLocalRef` inside loops (`MOB-11`, `MOB-12`).
- [ ] Tauri Mobile v2 apps pass `cargo audit` (`CVE-2026-42184` patched), scope capabilities tightly, use `tauri-plugin-opener` allowlists, and validate all IPC commands in Rust (`MOB-05`, `MOB-12`).
