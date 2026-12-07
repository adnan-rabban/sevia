# Rust Backend Security (`Axum`, `Actix-web`, `SQLx`, `Diesel`, `Reqwest`, `Rustls`)

> Conditional stack pack for [`web-security/SKILL.md`](../SKILL.md) (paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project contains Rust backend code (`Cargo.toml` / `.rs` using Axum, Actix-web, Rocket, Tonic, SQLx, Diesel, or Reqwest). All exact minimum patched `rustc` toolchain floors, crate versions, and RustSec advisories live exclusively in `baselines.json` (`ecosystems.rust.runtime_baselines`, `ecosystems.rust.packages`, and `ecosystems.rust.advisories`).

## Patterns

### `Path::join()` Absolute-Path Replacement & Zip Slip (`SEC-09`)

- **Tell:** Joining untrusted user filenames onto a base directory via `Path::new(BASE_DIR).join(&user_name)` or extracting ZIP/TAR entries directly via `entry.name()`.
- **Why:** In Rust's standard library, if the right-hand argument is absolute (e.g., `"/etc/passwd"` or `"C:\\Windows\\..."`), `Path::join()` **silently replaces the entire base path** instead of appending to it. Relative traversal (`../`) and symlinks similarly escape upload directories (`SEC-09`).
- **Fix:** Store uploads under server-generated UUID keys; when reading or extracting user-supplied paths, reject `Component::RootDir`, `Component::Prefix`, and `Component::ParentDir`, canonicalize both base and target paths, and use `zip::ZipFile::enclosed_name()` for archives (`SEC-09`):
  ```rust
  use std::path::{Component, Path, PathBuf};

  fn resolve_safe_path(base_dir: &Path, untrusted_rel: &str) -> Result<PathBuf, &'static str> {
      let rel = Path::new(untrusted_rel);
      if rel.components().any(|c| matches!(c, Component::RootDir | Component::Prefix(_) | Component::ParentDir)) {
          return Err("invalid path component");
      }
      let real_base = std::fs::canonicalize(base_dir).map_err(|_| "base dir error")?;
      let real_target = std::fs::canonicalize(real_base.join(rel)).map_err(|_| "not found")?;
      if !real_target.starts_with(&real_base) {
          return Err("path escapes base directory");
      }
      Ok(real_target)
  }
  ```

### Silent Integer Overflow in `--release` Builds (`SEC-24`, `SEC-13`, `SEC-27`)

- **Tell:** Performing unchecked arithmetic (`balance - amount`, `price * qty`, `offset + limit`) on integers in billing, quota, or pagination handlers while compiling with default `cargo build --release`.
- **Why:** Rust panics on overflow in debug builds, but **disables overflow checks by default in `--release`**, silently wrapping integers via two's complement like C/C++. Crafted quantities or offsets can wrap to small positive values or bypass balance checks (`SEC-13`, `SEC-24`).
- **Fix:** Enable overflow checks in production builds (`Cargo.toml`: `[profile.release] overflow-checks = true`), use `checked_add` / `checked_sub` / `checked_mul` / `try_into()` on financial and limit math, and enforce atomic conditional SQL updates (`WHERE balance >= $1 AND $1 > 0`) (`SEC-13`, `SEC-24`).

### Panic DoS via `.unwrap()` / `.expect()`, Recursive Parsers & Unbounded Extractors (`SEC-27`, `SEC-34`)

- **Tell:** Calling `.unwrap()`, `.expect()`, or unchecked slice indexing (`bytes[0..n]`) on untrusted headers, query strings, JSON fields, or DB rows; running custom or third-party Safe Rust recursive parsers (XML/DTD, JSON, AST, templates) without a nesting-depth limit; omitting payload/decompression caps in Axum or Actix-web; or running unpatched `actix-web`/`actix-http`/`h2` crates below `baselines.json`.
- **Why:** A single crafted request panics the handler task — and when `panic = "abort"` is enabled, kills the entire server process. Even **100% Safe Rust** aborts on stack overflow from unbounded mutual recursion (e.g., `xmloxide` `CVE-2026-61727` DTD parser), which `catch_unwind` cannot recover from; uncapped body/Brotli decompression or empty HTTP/2 `DATA` frames exhaust server RAM (see `ecosystems.rust.advisories` in `baselines.json`) (`SEC-27`).
- **Fix:** Propagate errors with `?` and typed `IntoResponse` / `ResponseError` mappings (never `.unwrap()` on untrusted input), enforce explicit recursion-depth and element-count limits on parsers handling untrusted data, configure explicit body limits (`axum::extract::DefaultBodyLimit::max(100 * 1024)` / `actix_web::web::JsonConfig::default().limit(100 * 1024)`), set request/keep-alive timeouts, and keep crates patched to `baselines.json` (`SEC-12`, `SEC-27`, `SEC-33`).

### Secret Leakage via `#[derive(Debug)]` & Serde Mass Assignment (`SEC-04`, `SEC-11`, `SEC-02`)

- **Tell:** Deriving `#[derive(Debug)]` on structs holding API keys, session secrets, or passwords and logging them via `{:?}` (`tracing`/`log`), or deserializing untrusted JSON into DB entity structs without rejecting unknown fields.
- **Why:** Derived `Debug` prints secret fields directly into logs and crash traces (as seen in `rustls` `RUSTSEC-2026-0346`), while default `serde` silently ignores extra keys or exposes internal fields if DB structs are reused as request/response DTOs (`SEC-04`, `SEC-11`).
- **Fix:** Wrap secrets in `secrecy::SecretString` (or implement `fmt::Debug` manually to print `"[REDACTED]"`), annotate incoming request DTOs with `#[serde(deny_unknown_fields)]`, and map database models to dedicated output DTO structs (`SEC-04`, `SEC-11`):
  ```rust
  use secrecy::SecretString;
  use serde::{Deserialize, Serialize};

  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)] // rejects injected role/credits keys (SEC-04)
  pub struct UpdateProfileDto {
      pub display_name: String,
  }

  #[derive(Serialize)]
  pub struct PublicProfileDto {
      pub id: uuid::Uuid,
      pub display_name: String, // never serialize password_hash or SecretString fields (SEC-11)
  }

  pub struct AppSecrets {
      pub jwt_signing_key: SecretString, // Debug prints "[REDACTED]"
  }
  ```

### SQLx / Diesel Injection, BOLA & Subprocess Safety (`SEC-01`, `SEC-03`, `SEC-22`)

- **Tell:** Building SQL with `format!("SELECT ... {}", input)` passed to `sqlx::query(&sql)` / `sqlx::raw_sql(...)`, querying by primary key without `user_id`/`tenant_id`, or invoking `Command::new("sh").args(["-c", &cmd])`.
- **Why:** String interpolation bypasses query parameterization (`SEC-01`), primary-key-only queries cause BOLA (`SEC-03`), and shell invocation or unseparated CLI arguments permit command/flag injection (`SEC-01`).
- **Fix:** Use compile-time checked `sqlx::query!` / `.bind(val)` (or Diesel's typed DSL) with ownership predicates (`WHERE id = $1 AND user_id = $2`), map dynamic sort columns through a Rust `enum`, and execute external binaries via `Command::new(bin).arg("--").arg(input)` without a shell (`SEC-01`, `SEC-03`, `SEC-22`).

### Password Hashing, JWT Pinning & Constant-Time Equality (`SEC-05`, `SEC-06`, `SEC-07`, `SEC-28`)

- **Tell:** Hashing passwords with `sha2` / `md5`, comparing API keys or HMAC digests with `==`, decoding JWTs without pinning `Algorithm` or validating `iss`/`aud`, running `jsonwebtoken` below `baselines.json`, or using `rand::thread_rng()`/`SmallRng` for security tokens.
- **Why:** Non-constant-time `==` leaks timing side channels (`SEC-07`), unpinned JWT algorithms allow algorithm confusion, outdated `jsonwebtoken` allows type-confusion authorization bypass (`CVE-2026-25537`), and weak PRNGs make tokens predictable (`SEC-06`, `SEC-28`).
- **Fix:** Hash passwords with the `argon2` crate (`Algorithm::Argon2id`, OWASP memory/time parameters), compare secrets via `subtle::ConstantTimeEq` (`bool::from(a.ct_eq(b))`), pin `jsonwebtoken::Validation::new(Algorithm::RS256)` with `set_issuer`/`set_audience` on `jsonwebtoken >= baselines.json`, and generate tokens via `rand_core::OsRng` (`SEC-05`, `SEC-06`, `SEC-07`, `SEC-28`).

### `reqwest` SSRF, TLS Verification & Credential Forwarding (`SEC-08`)

- **Tell:** Building `reqwest::Client` with `.danger_accept_invalid_certs(true)` or `.danger_accept_invalid_hostnames(true)`, fetching user-supplied URLs with default redirect following, or sending stored server API keys to a caller-supplied `base_url`.
- **Why:** Disabled TLS exposes outbound traffic to MITM, default redirects bypass initial URL checks to hit internal/metadata IPs (`169.254.169.254`), and attaching stored secrets to a caller-supplied host leaks credentials even over public IPs (`SEC-08`).
- **Fix:** Keep TLS verification enabled, set `.redirect(reqwest::redirect::Policy::none())` and explicit `.timeout(Duration::from_secs(10))`, attach an `Arc`-wrapped `reqwest::dns::Resolve` implementation that unwraps `Ipv6Addr::to_ipv4_mapped()` and rejects loopback/private/link-local/CGNAT/multicast/metadata IPs before connect (plus pre-validate literal IP hostnames because `reqwest` skips DNS resolution on IP literals), and never attach stored server credentials to user-supplied origins (`SEC-08`, `SEC-33`):
  ```rust
  use std::net::{IpAddr, Ipv4Addr, SocketAddr};
  use std::sync::Arc;
  use std::time::Duration;
  use reqwest::dns::{Addrs, Name, Resolve, Resolving};

  fn is_blocked_ip(ip: IpAddr) -> bool {
      match ip {
          IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local()
              || v4.is_multicast() || v4.is_unspecified() || v4.is_broadcast()
              || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64), // CGNAT 100.64.0.0/10
          IpAddr::V6(v6) => v6.to_ipv4_mapped().map(|v4| is_blocked_ip(IpAddr::V4(v4)))
              .unwrap_or_else(|| v6.is_loopback() || v6.is_multicast() || v6.is_unspecified()
                  || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80),
      }
  }

  struct SafeDnsResolver;
  impl Resolve for SafeDnsResolver {
      fn resolve(&self, name: Name) -> Resolving {
          let host = name.as_str().to_owned();
          Box::pin(async move {
              let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
              if addrs.is_empty() || addrs.iter().any(|s| is_blocked_ip(s.ip())) {
                  return Err("blocked non-public SSRF address".into());
              }
              Ok(Box::new(addrs.into_iter()) as Addrs)
          })
      }
  }
  // Client::builder().dns_resolver(Arc::new(SafeDnsResolver)).redirect(Policy::none()).timeout(Duration::from_secs(10)).build()?
  ```

### Post-Quantum TLS (`rustls`), Deprecated `ring` Provider & `native-tls` Traps (`SEC-31`, `SEC-08`, `SEC-12`)

- **Tell:** Disabling `rustls` defaults with `default-features = false` on unpatched versions, selecting the deprecated `rustls::crypto::ring::default_provider()` (directly or via crates like `quinn`/`rcgen`), relying on `native-tls` on macOS for post-quantum key exchange, or shipping `rustls`, `aws-lc-sys`, or `openssl` below `baselines.json`.
- **Why:** Pre-patch `rustls` missed TLS 1.3 `0-RTT` `EndOfEarlyData` record-boundary validation (`GHSA-2mjx-qc3c-rqvc` follow-up) and silently dropped hybrid post-quantum key exchange (`X25519MLKEM768`) when `default-features = false` omitted `prefer-post-quantum`. `*ring*` lacks post-quantum algorithms and its `rustls` provider is deprecated; `native-tls` wraps legacy macOS APIs without PQC; and outdated `aws-lc-sys` / `openssl` expose X.509/CRL and memory-safety flaws (see `baselines.json`) (`SEC-31`, `SEC-08`, `SEC-12`).
- **Fix:** Keep `rustls`, `aws-lc-sys`, and `openssl` at `>= baselines.json`; prefer `rustls` with the default **`aws-lc-rs`** provider over deprecated `ring` (triage standalone `ring` usage as `HARDENING` rather than `EXPLOITABLE`, as some build targets without CMake/NASM still rely on it temporarily); keep TLS 1.3 `0-RTT` early data disabled for non-idempotent routes (replay risk); and inspect transitive TLS providers with `cargo tree -i rustls -i ring -i native-tls -i openssl` (`SEC-31`, `SEC-08`, `SEC-12`).

### `unsafe` Soundness ("Misplaced Trust"), Compiler Currency & Crate Supply Chain (`SEC-12`, `SEC-32`)

- **Tell:** Writing `unsafe` blocks or `extern "C"` FFI wrappers that mutate invariants across fallible/panicking calls without a `Drop` guard, rely on safe (non-`unsafe`) caller-implemented traits (`Ord`, `Eq`, `Iterator`, `ExactSizeIterator`, `Hasher`) for memory safety, mutate global OS/process state unsafely (`std::env::set_var`, signal handlers/`process::exit`), build with `rustc` below `baselines.json` (`rustc_min`), omit `Cargo.lock` for binaries, allow zero-day freshly published crates during updates, or rely solely on GitHub Dependabot instead of `cargo audit`.
- **Why:** Safe Rust's memory-safety guarantees depend on both sound `unsafe` abstractions and a current compiler/`std` (`rustc` has fixed borrow-checker, vtable, and FFI miscompilation bugs, and Cargo `CVE-2026-5222/5223` hit third-party registries). Inside `unsafe`, three recurring "misplaced trust" flaws yield UB from ordinary safe callers: unexpected panic unwinding exposing half-initialized state, adversarial safe trait implementations, and racy global OS state. On the supply-chain side, Cargo compiles and executes `build.rs` scripts and procedural macros automatically during `cargo build` (exploited in the Aug 2026 `crates.io` hijack injecting typosquatted `proc-macro1`), and Dependabot/OSV advisories frequently lag upstream RustSec (`SEC-12`, `SEC-32`).
- **Fix:** Minimize and isolate `unsafe` with explicit `// SAFETY:` proofs covering unwind safety (restore invariants via `Drop` guards), never trust safe trait outputs for bounds/UTF-8/lifetime invariants, verify `unsafe` under `miri` and audit dependency `unsafe` footprint with `cargo-geiger`, keep `rustc` `>= baselines.json`, enforce `cargo build --locked --release`, configure Cargo dependency cooldowns (`global-min-publish-age`, stabilized in Rust 1.100+) in `.cargo/config.toml`, and run `cargo audit --json` + `cargo deny check` directly against RustSec in CI (`SEC-12`, `SEC-32`):
  ```toml
  # .cargo/config.toml — delay newly published crates.io releases against hijack/build.rs waves
  [registry]
  global-min-publish-age = "7 days"

  [registries.my-internal]
  index = "https://cargo.internal.example/index"
  min-publish-age = "0" # override only for trusted private registries
  ```

## Rust Backend Security Checklist

- [ ] User paths reject `RootDir`/`Prefix`/`ParentDir` before `Path::join()`, verify `canonicalize().starts_with(&real_base)`, and archives use `enclosed_name()` (`SEC-09`).
- [ ] `[profile.release] overflow-checks = true` and `checked_*` math protect balances, quotas, and pagination (`SEC-24`).
- [ ] Zero `.unwrap()`/`.expect()` on untrusted inputs; recursive Safe Rust parsers cap nesting depth; Axum/Actix body limits and timeouts are configured (`SEC-27`, `SEC-33`, `SEC-34`).
- [ ] Secrets use `secrecy::SecretString` (no raw `#[derive(Debug)]` leaks) and request DTOs enforce `#[serde(deny_unknown_fields)]` (`SEC-04`, `SEC-11`).
- [ ] SQLx/Diesel queries use parameter bindings with ownership predicates (`SEC-01`, `SEC-03`), `argon2` + `subtle::ConstantTimeEq` + pinned JWTs (`jsonwebtoken >= baselines.json`) (`SEC-05`–`SEC-07`).
- [ ] `reqwest` keeps strict TLS, `Policy::none()`, IP-validated DNS resolution, and never forwards stored credentials to caller-supplied URLs (`SEC-08`).
- [ ] `rustls` uses `aws-lc-rs` (not deprecated `ring`; triage constrained CMake/NASM-free targets as `HARDENING`) with PQC key exchange verified via `cargo tree`; `0-RTT` early data is off for non-idempotent routes (`SEC-31`, `SEC-08`, `SEC-12`).
- [ ] Every `unsafe` block documents `// SAFETY:` invariants (including unwind `Drop` guards, no trust in safe user trait impls, and no racy global OS state) and is verified with `miri` (`SEC-32`).
- [ ] `rustc` toolchain and `Cargo.lock` meet `baselines.json`, `.cargo/config.toml` sets `global-min-publish-age` for public registries, and CI runs `cargo audit --json` / `cargo deny check` directly against RustSec (`SEC-12`, `SEC-32`).
