# Mobile Native FFI Security Delta Pack (Rust & C/C++ NDK / ObjC++)

> Conditional native-library resource for [`sevia-mobile-security/SKILL.md`](../../SKILL.md) (`MOB-01` to `MOB-16`, **OWASP MASVS v2.1 / MASWE v1.0 / MASTG v2 & Mobile Top 10:2024**).

**Activation Condition:** Load this module **only** when the mobile project includes Rust or C/C++ native code (`Cargo.toml`, `CMakeLists.txt`, `Android.mk`, `.rs`, `.c`, `.cpp`, `.mm`, UniFFI, `flutter_rust_bridge`, Android NDK, or Tauri Mobile). Pair with [`../01-android-platform.md`](../01-android-platform.md) and/or [`../02-ios-platform.md`](../02-ios-platform.md) **only for the OS(es) targeted**—this file covers native FFI/Rust/C++ deltas with zero OS duplication.

## Patterns

### Rust Mobile TLS Bypass & `rustls-platform-verifier` Android JVM Init (`MOB-03`, `MOB-13`)

- **Tell:** Shipping `reqwest` / `rustls` with `danger_accept_invalid_certs(true)` or `danger_accept_invalid_hostnames(true)`, keeping the deprecated `rustls` `ring` crypto provider (or stripping PQC defaults via `default-features = false` on older `rustls`), assuming `webpki-roots` honors Android `network_security_config.xml` / iOS `NSPinnedDomains`, or enabling `rustls-platform-verifier` on Android without initializing it via JNI (`init_with_env(env, context)`).
- **Why:** Rust's standalone TLS stack ignores OS XML/plist trust rules completely. Disabling cert validation opens MitM interception; `ring` lacks hybrid post-quantum key exchange (`X25519MLKEM768`) and is deprecated in current `rustls`; skipping Android JVM initialization panics on the first TLS handshake (`Expect rustls-platform-verifier to be initialized`) because Android trust verification lives inside ART/JVM (`MOB-03`, `MOB-13`).
- **Fix:** Use current **`rustls` with `aws-lc-rs`** (audit transitive providers via `cargo tree -i rustls -i ring`) paired with **`rustls-platform-verifier`** (`ClientConfig::with_platform_verifier()` -> `SecTrustEvaluateWithError` on iOS; on Android, depend on `com.rustls_platform_verifier:rustls-platform-verifier-android` via Gradle, call `init_with_env(env, context)` in `Application.onCreate` before any TLS request, and add `-keep,includedescriptorclasses class org.rustls.platformverifier.** { *; }` to `proguard-rules.pro` so `MOB-11` R8 shrinking never strips the JNI verifier callbacks) or implement explicit SPKI pinning with backup pins in Rust (`MOB-03`, `MOB-13`):
  ```rust
  // rustls-platform-verifier >= 0.7 + jni >= 0.22 — propagate init errors cleanly (no unwrap across FFI)
  use jni::errors::ThrowRuntimeExAndDefault;
  use jni::objects::{JClass, JObject};
  use jni::{jni_mangle, EnvUnowned};

  #[jni_mangle("com.example.app.NativeLib")]
  pub fn init_tls<'caller>(
      mut unowned_env: EnvUnowned<'caller>,
      _cls: JClass<'caller>,
      context: JObject<'caller>,
  ) {
      unowned_env
          .with_env(|env| rustls_platform_verifier::android::init_with_env(env, context))
          .resolve::<ThrowRuntimeExAndDefault>();
  }
  ```

### FFI Panic Containment (`catch_unwind`), `unsafe` Unwind Safety & Binary Deserialization (`MOB-11`, `MOB-12`)

- **Tell:** Exposing `pub extern "C"` entry points without `std::panic::catch_unwind`, temporarily breaking pointer/slice invariants inside `unsafe` blocks without a `Drop` guard (or trusting safe caller trait impls for bounds), parsing deeply nested FFI formats without recursion-depth caps, calling `.unwrap()`, unmaintained `bincode::deserialize(slice)` (`RUSTSEC-2025-0141`), or unchecked `rkyv::access_unchecked` / `from_bytes_unchecked` on untrusted FFI buffers, building `--release` without integer overflow checks, or updating crates without lockfile/cooldown controls.
- **Why:** Unwinding a panic across `extern "C"` / JNI / Swift FFI aborts the entire mobile app (or triggers UB), and unwinding inside `unsafe` exposes half-initialized state when destructors run. Safe Rust also aborts unrecoverably on stack overflow from unbounded recursion, and its safety relies on a current `rustc` compiler/`std`. Default `bincode::deserialize` has **no allocation limit** and `bincode` is **permanently unmaintained (`RUSTSEC-2025-0141`)**; calling `rkyv` `*_unchecked` (or unpatched `rkyv` `RUSTSEC-2026-0122`/`0233`/`0234`/`0235`) yields immediate UAF/OOB memory corruption on crafted bytes; release Rust wraps integer overflows silently; and malicious `crates.io` releases execute arbitrary code via `build.rs`/proc-macros during mobile builds (`MOB-11`, `MOB-12`).
- **Fix:** Wrap custom FFI entry points with `std::panic::catch_unwind` returning typed error codes (or generate safe bindings with `UniFFI` / `flutter_rust_bridge`), adopt Edition 2024 `unsafe extern "C"` / `#[unsafe(no_mangle)]`, guard `unsafe` invariants against unwinding with `Drop` guards and never trust non-`unsafe` trait outputs for memory safety, cap recursion depth and FFI buffer lengths explicitly before deserializing, migrate off `bincode` to bounded `postcard`, `prost`, or patched checked `rkyv::access` / `rkyv::from_bytes` (`bytecheck`), enable `[profile.release] overflow-checks = true`, keep `rustc` current, configure `[registry] global-min-publish-age` in `.cargo/config.toml` (Rust 1.100+), build offline (`cargo fetch --locked` -> `--locked --offline`), and run `cargo audit` / `cargo deny` directly against RustSec on every release (`MOB-11`, `MOB-12`):
  ```rust
  const MAX_FFI_BYTES: usize = 256 * 1024;

  pub fn parse_ffi_payload(input_bytes: &[u8]) -> Result<Payload, FfiError> {
      if input_bytes.len() > MAX_FFI_BYTES {
          return Err(FfiError::PayloadTooLarge);
      }
      // Prefer maintained postcard (with bounded fields/containers), prost, or checked rkyv::from_bytes
      // over unmaintained bincode (RUSTSEC-2025-0141); legacy bincode callers must enforce with_limit().
      postcard::from_bytes(input_bytes).map_err(|_| FfiError::InvalidInput)
  }
  ```

### Native Binary Secret Myth, Dead-Store Elimination & C/C++ Crypto Traps (`MOB-01`, `MOB-02`, `MOB-10`, `MOB-12`)

- **Tell:** Embedding API keys or static signing secrets inside `.so` / `.xcframework` binaries; wiping C/C++ secret buffers with plain `memset(buf, 0, len)`; using `rand()`/`srand()` for cryptographic nonces/keys; or verifying MACs/tokens with short-circuiting `memcmp()`.
- **Why:** Compiled native binaries are public (`strings`, Ghidra, Frida extract secrets rapidly). Optimizing C/C++ compilers **delete plain `memset` calls via Dead-Store Elimination (DSE)** before scope exit, leaving plaintext keys in RAM/crash dumps. Short-circuiting `memcmp()` leaks key bytes through timing side channels (`MOB-01`, `MOB-02`, `MOB-10`).
- **Fix:** Keep private keys on the backend; zeroize runtime secrets with `secrecy::SecretString` / `zeroize::Zeroizing` in Rust and `explicit_bzero`, C23 `memset_explicit`, `OPENSSL_cleanse`, or `sodium_memzero` in C/C++; source randomness strictly from OS CSPRNGs (`getrandom` / `SecRandomCopyBytes`); and compare MACs/digests using constant-time `CRYPTO_memcmp`, `sodium_memcmp`, or Rust `subtle::ConstantTimeEq` (`MOB-01`, `MOB-02`, `MOB-10`, `MOB-12`).

### C/C++ NDK Memory Safety, 16 KB ELF Alignment, Apple MIE/EMTE, Linker Hardening & Safe `dlopen` (`MOB-11`, `MOB-12`)

- **Tell:** Parsing untrusted media, images, or archives in C/C++ with `strcpy`/`strcat`/`sprintf`/`gets` or unchecked allocation math; shipping NDK `.so` binaries without 16 KB ELF page-size alignment on Android 15+; omitting Android ARM **Memory Tagging Extension (`android:memtagMode="sync"`)** or ignoring Apple Silicon **Memory Integrity Enforcement (MIE / EMTE)** heap-tagging traps on iOS 26/27+; escaping raw Swift `withUnsafeBytes` pointers beyond closure scope or passing raw `dart:ffi` pointers across Dart isolates / double-freeing alongside `NativeFinalizer`; exporting all internal symbols by default in `.so` libraries; stripping NDK security flags; or calling `dlopen()` on `.so` paths inside writable app/cache directories.
- **Why:** Memory corruption in native parsers yields arbitrary code execution (and deterministically crashes processes under Android ARM MTE and Apple MIE/EMTE); escaping Swift buffer pointers or sharing unmanaged `dart:ffi` addresses across isolates triggers UAF/double-free; unaligned 4 KB ELF `.so` libraries fail to load on Android 15–17 16 KB page-size devices (Google Play requirement); default global ELF exports expose internal helpers to reverse engineering and symbol collisions; loading `.so` files from writable storage allows local code injection (`MOB-11`, `MOB-12`).
- **Fix:** Bounds-check all buffer sizes with overflow-checked arithmetic (testing C/C++ with ASan/UBSan in CI for MTE/MIE compatibility and enabling `android:memtagMode="sync"` / `"async"` on Android ARMv9 targets); never escape Swift `withUnsafeBytes` pointers past closure lifetime; in `dart:ffi`, pair single-owner allocations with `NativeFinalizer` (marking freed handles tombstoned to prevent double-free and never transferring raw addresses across isolates without synchronization); keep NDK builds current with `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, PIE, full RELRO (`-Wl,-z,relro,-z,now`), `-z noexecstack`, **16 KB ELF page-size alignment (`-Wl,-z,max-page-size=16384`)**, and **`-fvisibility=hidden`** (tagging only intentional FFI exports with `__attribute__((visibility("default")))`); strip non-FFI debug symbols in release; and load shared libraries only from immutable APK/bundle native lib paths (`MOB-11`, `MOB-12`):
  ```cmake
  # CMakeLists.txt — NDK hardening, 16 KB page alignment, and minimal exported FFI symbol surface
  target_compile_options(my_native PRIVATE -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2)
  target_link_options(my_native PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,max-page-size=16384)
  ```

### JNI Pending-Exception Crashes & Local Reference Table Overflow (`MOB-11`, `MOB-12`)

- **Tell:** Calling subsequent JNI methods without checking `env->ExceptionCheck()`, allocating `jobject`/`jstring`/`jarray` handles inside loops without calling `env->DeleteLocalRef(...)`, passing signed `jsize` values from `GetArrayLength()` directly into arithmetic or `malloc()` (`CWE-190`), or failing to release `GetByteArrayElements`/`GetStringUTFChars` on error paths.
- **Why:** Invoking most JNI functions while a Java exception is pending triggers undefined behavior or immediate ART aborts; unfreed local refs inside loops cause fatal `JNI ERROR: local reference table overflow` crashes; unchecked `jsize` arithmetic overflows native allocations, and unreleased JNI array/UTF-8 pins leak memory or stall GC (`MOB-11`, `MOB-12`).
- **Fix:** Check `env->ExceptionCheck()` immediately after any fallible JNI call (clearing or returning cleanly), release per-iteration references via `env->DeleteLocalRef(obj)` (or `EnsureLocalCapacity`), reject negative or oversized `jsize` lengths before casting to `size_t` and allocating, and always pair `GetByteArrayElements`/`GetStringUTFChars` with `Release*` (preferably via RAII wrappers) (`MOB-11`, `MOB-12`):
  ```cpp
  jmethodID mid = env->GetMethodID(clazz, "onData", "([B)V");
  if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
  ```

### Tauri Mobile v2 Capabilities, Android Origin Confusion & Plugin Hardening (`MOB-05`, `MOB-07`, `MOB-12`)

- **Tell:** Granting broad `core:default` / wildcard FS or remote capabilities in `src-tauri/capabilities/` on mobile targets, using legacy shell `open`, upgrading `tauri-plugin-http` without opting into `scopeRedirects`, or running unpatched `tauri` core or official plugins (`CVE-2026-42184`, `GHSA-w28w-mhc8-qvjv`, `CVE-2026-95623`, `CVE-2026-95627`, `GHSA-9g54-6x48-9vpw`).
- **Why:** On Android, Tauri maps custom schemes to `http://<scheme>.localhost/`; unpatched core builds (`CVE-2026-42184`, CVSS 8.8 High) misclassified external origins like `http://<scheme>.attacker.com` as local, allowing remote pages to invoke local-only IPC commands, and **`GHSA-w28w-mhc8-qvjv`** (High, `tauri < 2.11.6`) exposed improper Fetch IPC access control. Official plugins carried equally critical boundary flaws: **`CVE-2026-95623`** (`tauri-plugin-http < 2.7.0`) bypassed URL allowlists via automatic HTTP `3xx` redirects (and the `>= 2.7.0` fix is **opt-in** via **`scopeRedirects`**!), **`CVE-2026-95627`** (`tauri-plugin-dialog`) let XSS force recursive directory scope expansion, and **`GHSA-9g54-6x48-9vpw`** (`tauri-plugin-fs < 2.5.2`) weakened default FS permission hardening (`MOB-05`, `MOB-07`, `MOB-12`).
- **Fix:** Keep `tauri` and all `tauri-plugin-*` crates patched via `cargo audit` (and explicitly enable **`scopeRedirects`** on patched `tauri-plugin-http` so redirects re-check URL scopes), scope `src-tauri/capabilities/` strictly per platform/window without wildcard FS or remote local-IPC exposure, prefer **`tauri-plugin-opener`** with explicit `https://`/`mailto:` allowlists, and validate every `#[tauri::command]` payload in Rust (`MOB-05`, `MOB-07`, `MOB-12`).

## Native FFI (Rust / C++) Mobile Checklist

- [ ] Rust networking uses current `rustls` with `aws-lc-rs` (not deprecated `ring`, audited via `cargo tree`) plus `rustls-platform-verifier` (Android Gradle + JNI `init_with_env(env, context)` + R8 keep rule for `org.rustls.platformverifier.**`) or explicit SPKI pinning, with zero `danger_accept_invalid_certs(true)` (`MOB-03`, `MOB-13`).
- [ ] Custom FFI entry points wrap logic in `catch_unwind` (or UniFFI / `flutter_rust_bridge`), use Edition 2024 `unsafe extern`/`#[unsafe(no_mangle)]` and unwind-safe `Drop` guards, cap recursion depth and FFI buffer sizes, migrate off unmaintained `bincode` (`RUSTSEC-2025-0141`) and avoid `rkyv` `*_unchecked` (use bounded `postcard`/`prost` or checked `rkyv`), set `[profile.release] overflow-checks = true`, keep `rustc` current, and run `--locked` builds with `cargo audit` / `cargo deny` (`MOB-11`, `MOB-12`).
- [ ] Zero secrets hardcoded in `.so`/`.xcframework`; runtime secrets use `secrecy`/`zeroize` or `explicit_bzero`/`OPENSSL_cleanse` (never plain `memset`); comparisons use `CRYPTO_memcmp`/`ConstantTimeEq` and OS CSPRNGs (`MOB-01`, `MOB-02`, `MOB-10`).
- [ ] C/C++ NDK builds preserve `FORTIFY_SOURCE=2`, stack protector, PIE, full RELRO, `noexecstack`, 16 KB ELF alignment (`-Wl,-z,max-page-size=16384`), `-fvisibility=hidden`, and Android `android:memtagMode="sync"` / Apple MIE/EMTE-safe bounds-checked parsers; `dart:ffi` / Swift unsafe pointers enforce strict lifetime and isolate boundaries (`MOB-11`, `MOB-12`).
- [ ] JNI code checks `env->ExceptionCheck()` after fallible calls, validates signed `jsize` lengths before allocation, pairs `Get*`/`Release*` via RAII, and calls `DeleteLocalRef` inside loops (`MOB-11`, `MOB-12`).
- [ ] Tauri Mobile v2 apps pass `cargo audit` (`CVE-2026-42184`, `GHSA-w28w-mhc8-qvjv`, `CVE-2026-95623` with opt-in `scopeRedirects`, `CVE-2026-95627`, `GHSA-9g54-6x48-9vpw`), scope capabilities tightly, use `tauri-plugin-opener` allowlists, and validate all IPC commands in Rust (`MOB-05`, `MOB-07`, `MOB-12`).
