# Rust Backend Security (`Axum`, `Actix-web`, `SQLx`, `Diesel`, `Reqwest`, `Rustls`)

> Conditional stack pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project contains Rust backend code (`Cargo.toml` / `.rs` using Axum, Actix-web, Rocket, Tonic, SQLx, Diesel, or Reqwest). All exact minimum patched `rustc` toolchain floors, crate versions, and RustSec advisories live exclusively in `baselines.json` (`ecosystems.rust.runtime_baselines`, `ecosystems.rust.packages`, and `ecosystems.rust.advisories`).

## Patterns

### `Path::join()` Absolute-Path Replacement, Zip Cloaking & TARmageddon (`SEC-09`, `SEC-12`)

- **Tell:** Joining untrusted user filenames onto a base directory via `Path::new(BASE_DIR).join(&user_name)`, extracting archives with abandoned `tokio-tar` (`RUSTSEC-2025-0111` / `CVE-2025-62518`), unmaintained `astral-tokio-tar` (`RUSTSEC-2026-0440`), or unpatched archive extractors (`zip` `ZipArchive::extract()` / `ZipStreamReader::extract()`, `tar::Archive::unpack_in()`, `compress-tools` `RUSTSEC-2026-0658`) below `baselines.json`.
- **Why:** In Rust's standard library, if the right-hand argument is absolute (e.g., `"/etc/passwd"` or `"C:\\Windows\\..."`), `Path::join()` **silently replaces the entire base path** instead of appending to it. Abandoned `tokio-tar` and unpatched `tar` suffer PAX extended-header desynchronization and symlink `chmod` escapes (`CVE-2025-62518`, `CVE-2026-33055/33056`, `GHSA-3pv8-6f4r-ffg2`), while unpatched `zip` exposes critical `ZipStreamReader` dual-header Zip Cloaking overwrite/RCE (`CVE-2026-115905`), lexical symlink escapes, SUID/SGID preservation, and AES premature-EOF HMAC bypasses (see `baselines.json`) (`SEC-09`, `SEC-12`).
- **Fix:** Store uploads under server-generated UUID keys; confine user-supplied relative paths via capability-based `cap-std::fs::Dir` or reject `Component::RootDir`, `Component::Prefix`, and `Component::ParentDir` + canonicalize both base and target paths; extract TAR archives via patched synchronous `tar >= baselines.json` inside `tokio::task::spawn_blocking` (disabling symlink/hardlink creation and `set_preserve_permissions(false)`); and extract ZIP archives via patched `zip >= baselines.json` iterating manually with `enclosed_name()`, skipping symlinks (`is_symlink()`), stripping Unix SUID/SGID mode bits, and capping decompressed bytes via `Read::take()` (`SEC-09`, `SEC-12`):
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

### Panic DoS via `.unwrap()`, Unbounded Extractors & Binary Deserialization (`SEC-27`, `SEC-34`, `SEC-12`)

- **Tell:** Calling `.unwrap()`, `.expect()`, or unchecked slice indexing (`bytes[0..n]`) on untrusted headers, query strings, JSON fields, or DB rows; parsing untrusted inputs into dynamic `serde_json::Value` or `serde_json::value::RawValue` on unpatched `serde_json` (`RUSTSEC-2026-0650`/`0649`/`0659`) or running Safe Rust recursive parsers (XML/DTD, JSON unknown-key skip paths such as `aws-smithy-json` `RUSTSEC-2026-0661`, AST, templates) without a nesting-depth limit; omitting payload/decompression caps in Axum or Actix-web; deserializing untrusted bytes with unmaintained `bincode` (`RUSTSEC-2025-0141`) or unchecked `rkyv::access_unchecked` / `from_bytes_unchecked`; or running unpatched `actix-*`, `h2`, `tokio`, or `quinn-proto` crates below `baselines.json`.
- **Why:** A single crafted request panics the handler task — and when `panic = "abort"` is enabled, kills the entire server process. Even **100% Safe Rust** aborts on stack overflow from unbounded recursion (e.g., `serde_json::Value` `RUSTSEC-2026-0650`, `aws-smithy-json` `CVE-2026-18140`, `xmloxide` `CVE-2026-61727`), which `catch_unwind` cannot recover from; deserializing `RawValue` from maps on pre-patch `serde_json` skips JSON validation (`RUSTSEC-2026-0649`); uncapped body/Brotli decompression, empty HTTP/2 `DATA` frames, or QUIC stream/Retry-token abuse (`quinn-proto` `CVE-2026-25800`, `RUSTSEC-2026-0523`/`0524`) exhaust server RAM; default `bincode::deserialize` allocates unbounded memory and is permanently unmaintained; and `rkyv` `*_unchecked` (or unpatched `rkyv` `RUSTSEC-2026-0122`/`0233`/`0234`/`0235`) causes UAF/OOB memory corruption on crafted bytes (`SEC-27`, `SEC-12`).
- **Fix:** Propagate errors with `?` and typed `IntoResponse` / `ResponseError` mappings (never `.unwrap()` on untrusted input) backed by compile-time `[lints.clippy]` bans (`unwrap_used`, `expect_used`, `indexing_slicing`, `panic = "deny"`), prefer typed DTO structs with `#[serde(deny_unknown_fields)]` over untrusted `serde_json::Value`/`RawValue` and keep `serde_json >= baselines.json`, enforce explicit recursion-depth and element-count limits on parsers, configure explicit body limits (`axum::extract::DefaultBodyLimit::max(100 * 1024)` / `actix_web::web::JsonConfig::default().limit(100 * 1024)`), migrate off `bincode` to length-capped `postcard`, `prost`, or patched checked `rkyv::access`/`from_bytes` (`bytecheck`), set request/keep-alive timeouts, and keep `tokio`, `actix-*`, `h2`, and `quinn-proto` patched to `baselines.json` (`SEC-12`, `SEC-27`, `SEC-33`).

### Async Cancellation Safety, Executor Starvation & `tower-http` CORS Footguns (`SEC-15`, `SEC-24`, `SEC-25`, `SEC-27`)

- **Tell:** Performing multi-step billing/state mutations across `.await` points inside HTTP handlers or `tokio::select!` without transactional atomicity; running heavy CPU work (`argon2` hashing) or blocking sync I/O (`std::fs`, sync `tar`) directly on Tokio async worker threads; or configuring Axum/Tower middleware with `tower_http::cors::CorsLayer::permissive()` or `CorsLayer::very_permissive()`.
- **Why:** In async Rust, **every `.await` is a cancellation point** — when a client disconnects, an HTTP timeout expires, or another `tokio::select!` branch completes, the in-flight `Future` is dropped immediately, leaving partial mutations, skipped rollbacks, or broken idempotency (`SEC-24`, `SEC-25`). Blocking async worker threads starves the Tokio executor across all concurrent requests (**Executor Starvation DoS**, `SEC-27`). `CorsLayer::very_permissive()` dynamically reflects any attacker `Origin` alongside `Access-Control-Allow-Credentials: true`, exposing authenticated cross-origin endpoints (`SEC-15`).
- **Fix:** Keep multi-step mutations atomic inside single SQL transactions (so dropped futures roll back automatically), isolate must-complete side effects inside spawned tasks coordinated via `tokio_util::sync::CancellationToken` / outbox tables, offload CPU-heavy crypto (`argon2`) and sync I/O via `tokio::task::spawn_blocking`, and replace `CorsLayer::permissive()`/`very_permissive()` with explicit origin, method, and header allowlists (`SEC-15`, `SEC-24`, `SEC-25`, `SEC-27`).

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
- **Fix:** Keep TLS verification enabled, disable ambient proxy inheritance (`.no_proxy()`, otherwise `HTTP_PROXY`/`HTTPS_PROXY` bypasses `dns_resolver`), set `.redirect(reqwest::redirect::Policy::none())` and explicit `.timeout(Duration::from_secs(10))`, attach an `Arc`-wrapped `reqwest::dns::Resolve` implementation that unwraps `Ipv6Addr::to_ipv4_mapped()` and rejects loopback/private/link-local/CGNAT/reserved/multicast/metadata IPs before connect (plus pre-validate literal IP hostnames because `reqwest` skips DNS resolution on IP literals), and never attach stored server credentials to user-supplied origins (`SEC-08`, `SEC-33`):
  ```rust
  use std::net::{IpAddr, SocketAddr};
  use std::sync::Arc;
  use std::time::Duration;
  use reqwest::dns::{Addrs, Name, Resolve, Resolving};
  use reqwest::Url;

  fn is_blocked_ip(ip: IpAddr) -> bool {
      match ip {
          IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local()
              || v4.is_multicast() || v4.is_unspecified() || v4.is_broadcast()
              || v4.octets()[0] == 0 // 0.0.0.0/8 ("this network")
              || v4.octets()[0] >= 240 // 240.0.0.0/4 reserved
              || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64), // CGNAT 100.64.0.0/10
          IpAddr::V6(v6) => v6.to_ipv4_mapped().map(|v4| is_blocked_ip(IpAddr::V4(v4)))
              .unwrap_or_else(|| {
                  let segs = v6.segments();
                  let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b
                      && (segs[2..6] == [0, 0, 0, 0] || segs[2] == 0x0001); // 64:ff9b::/96 & 64:ff9b:1::/48
                  v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() || is_nat64
                      || (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80
              }),
      }
  }

  fn validate_outbound_url(raw: &str) -> Result<Url, &'static str> {
      let url = Url::parse(raw).map_err(|_| "invalid url")?;
      if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
          return Err("only credential-free https URLs allowed");
      }
      // Pre-validate literal IP hosts because reqwest skips custom dns_resolver for IP literals
      match url.host() {
          Some(url::Host::Ipv4(v4)) if is_blocked_ip(IpAddr::V4(v4)) => return Err("blocked IPv4 literal"),
          Some(url::Host::Ipv6(v6)) if is_blocked_ip(IpAddr::V6(v6)) => return Err("blocked IPv6 literal"),
          None => return Err("missing host"),
          _ => {}
      }
      Ok(url)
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
  // Always call validate_outbound_url(raw)? before Client::builder().no_proxy().dns_resolver(Arc::new(SafeDnsResolver)).redirect(Policy::none()).timeout(Duration::from_secs(10)).build()?
  ```

### Post-Quantum TLS (`rustls` / `rustls-webpki`), Deprecated `ring` Provider & `native-tls` Traps (`SEC-31`, `SEC-08`, `SEC-12`)

- **Tell:** Disabling `rustls` defaults with `default-features = false` on unpatched versions, selecting the deprecated `rustls::crypto::ring::default_provider()` (directly or via crates like `quinn`/`rcgen`), relying on `native-tls` on macOS for post-quantum key exchange, or shipping `rustls`, `rustls-webpki`, `aws-lc-sys`, or `openssl` below `baselines.json`.
- **Why:** Pre-patch `rustls` missed TLS 1.3 `0-RTT` `EndOfEarlyData` record-boundary validation (`GHSA-2mjx-qc3c-rqvc` follow-up) and silently dropped hybrid post-quantum key exchange (`X25519MLKEM768`) when `default-features = false` omitted `prefer-post-quantum`. `*ring*` lacks post-quantum algorithms and its `rustls` provider is deprecated; `native-tls` wraps legacy macOS APIs without PQC; and outdated `rustls-webpki` (`CVE-2026-111943` distrusted intermediates, CRL/name-constraint flaws), `aws-lc-sys`, and `openssl` expose X.509/CRL and memory-safety flaws (see `baselines.json`) (`SEC-31`, `SEC-08`, `SEC-12`).
- **Fix:** Keep `rustls`, `rustls-webpki`, `aws-lc-sys`, and `openssl` at `>= baselines.json`; prefer `rustls` with the default **`aws-lc-rs`** provider over deprecated `ring` (triage standalone `ring` usage as `HARDENING` rather than `EXPLOITABLE`, as some build targets without CMake/NASM still rely on it temporarily); keep TLS 1.3 `0-RTT` early data disabled for non-idempotent routes (replay risk); and inspect transitive TLS providers with `cargo tree -i rustls -i rustls-webpki -i ring -i native-tls -i openssl` (`SEC-31`, `SEC-08`, `SEC-12`).

### `unsafe` Soundness, Compile-Time Lints, Edition 2024 Upgrades & Crate Supply Chain (`SEC-12`, `SEC-27`, `SEC-32`)

- **Tell:** Writing `unsafe` blocks or `extern "C"` FFI wrappers that mutate invariants across fallible/panicking calls without a `Drop` guard, rely on safe (non-`unsafe`) caller-implemented traits (`Ord`, `Eq`, `Iterator`, `ExactSizeIterator`, `Hasher`) for memory safety, omit `#![forbid(unsafe_code)]` on pure-safe application crates or `unsafe_op_in_unsafe_fn` / `undocumented_unsafe_blocks` lints on FFI crates, mutate process env vars across threads (`std::env::set_var`/`remove_var`, now `unsafe` in Rust Edition 2024) or use legacy unannotated `extern` / `#[no_mangle]`, build with `rustc` below `baselines.json` (`rustc_min`), omit `Cargo.lock` for binaries, compile `build.rs`/proc-macros with outbound CI network access, allow zero-day freshly published crates, or rely solely on GitHub Dependabot instead of `cargo audit`.
- **Why:** Safe Rust's memory-safety guarantees depend on both sound `unsafe` abstractions and a current compiler/`std` (`rustc` has fixed borrow-checker, vtable, and FFI miscompilation bugs, and Cargo `CVE-2026-5222/5223` hit third-party registries). Inside `unsafe`, three recurring "misplaced trust" flaws yield UB from ordinary safe callers: unexpected panic unwinding exposing half-initialized state, adversarial safe trait implementations, and racy global OS state (`std::env::set_var` races with `getenv` in multi-threaded Unix processes). Without workspace `[lints]`, contributors or AI edits silently introduce `unsafe` blocks or panic-DoS `.unwrap()` calls. On the supply-chain side, Cargo compiles and executes `build.rs` scripts and procedural macros automatically during `cargo build` (exploited in the Aug 2026 `crates.io` hijack injecting typosquatted `proc-macro1`), and Dependabot/OSV advisories frequently lag upstream RustSec (`SEC-12`, `SEC-32`).
- **Fix:** Enforce compile-time security lints in `Cargo.toml` (`unsafe_code = "forbid"` on pure-safe app crates; `unsafe_op_in_unsafe_fn = "deny"` and `undocumented_unsafe_blocks = "deny"` on isolated FFI crates; `unwrap_used`, `expect_used`, `indexing_slicing`, `panic = "deny"` in production targets), document explicit `// SAFETY:` proofs covering unwind safety (`Drop` guards) and never trust safe trait outputs for bounds/UTF-8/lifetime invariants, adopt Edition 2024 `unsafe extern "C"` / `#[unsafe(no_mangle)]` and `Command::env()`, verify `unsafe` under `miri` and audit dependency `unsafe` footprint with `cargo-geiger` / `cargo-vet`, keep `rustc` `>= baselines.json`, pre-fetch then compile offline in network-isolated CI (`cargo fetch --locked` -> `cargo build --locked --offline --release`), embed binary dependency SBOMs via `cargo-auditable`, configure Cargo dependency cooldowns (`global-min-publish-age`, stabilized in Rust 1.100+; use `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <ver>` for urgent zero-day patches), and run `cargo audit --json` + `cargo deny check` directly against RustSec in CI (`SEC-12`, `SEC-27`, `SEC-32`):
  ```toml
  # Cargo.toml — compile-time anti-unsafe and anti-panic-DoS workspace lints
  [lints.rust]
  unsafe_code = "forbid"                 # isolate FFI into a dedicated crate with unsafe_op_in_unsafe_fn = "deny"

  [lints.clippy]
  unwrap_used = "deny"
  expect_used = "deny"
  indexing_slicing = "deny"
  undocumented_unsafe_blocks = "deny"
  ```
  ```toml
  # .cargo/config.toml — delay newly published crates.io releases against hijack/build.rs waves
  [registry]
  global-min-publish-age = "7 days"

  [registries.my-internal]
  index = "https://cargo.internal.example/index"
  min-publish-age = "0" # override only for trusted private registries
  # Urgent zero-day override: CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <ver>
  ```

## Rust Backend Security Checklist

- [ ] User paths use `cap-std::fs::Dir` or reject `RootDir`/`Prefix`/`ParentDir` before `Path::join()` + `canonicalize().starts_with(&real_base)`; archives avoid `tokio-tar`/`astral-tokio-tar` and unpatched `tar`/`zip`, using patched sync `tar` (`spawn_blocking`) and `zip::ZipFile::enclosed_name()` with symlink skipping and byte caps (`SEC-09`, `SEC-12`).
- [ ] `[profile.release] overflow-checks = true` and `checked_*` math protect balances, quotas, and pagination (`SEC-24`).
- [ ] Zero `.unwrap()`/`.expect()` on untrusted inputs (enforced via `Cargo.toml [lints.clippy]`); untrusted JSON uses typed `#[serde(deny_unknown_fields)]` DTOs (not unpatched `serde_json::Value`/`RawValue` `RUSTSEC-2026-0649`/`0650`); recursive parsers cap nesting depth; Axum/Actix body limits and timeouts are set; binary deserialization avoids unmaintained `bincode` (`RUSTSEC-2025-0141`) and unchecked `rkyv::*_unchecked`; `serde_json`/`tokio`/`h2`/`quinn-proto`/`actix-*` meet `baselines.json` (`SEC-12`, `SEC-27`, `SEC-33`, `SEC-34`).
- [ ] Multi-step async mutations are cancellation-safe (single SQL transaction or `CancellationToken`/outbox task), CPU/sync I/O (`argon2`, sync `tar`) runs in `tokio::task::spawn_blocking`, and Axum/Tower avoids `CorsLayer::permissive()`/`very_permissive()` (`SEC-15`, `SEC-24`, `SEC-25`, `SEC-27`).
- [ ] Secrets use `secrecy::SecretString` (no raw `#[derive(Debug)]` leaks) and request DTOs enforce `#[serde(deny_unknown_fields)]` (`SEC-04`, `SEC-11`).
- [ ] SQLx/Diesel queries use parameter bindings with ownership predicates (`SEC-01`, `SEC-03`), `argon2` + `subtle::ConstantTimeEq` + pinned JWTs (`jsonwebtoken >= baselines.json`) (`SEC-05`–`SEC-07`).
- [ ] `reqwest` keeps strict TLS, `Policy::none()`, IP-validated DNS resolution, and never forwards stored credentials to caller-supplied URLs (`SEC-08`).
- [ ] `rustls`, `rustls-webpki`, `aws-lc-sys`, and `openssl` meet `baselines.json`; `rustls` uses `aws-lc-rs` (not deprecated `ring`; triage constrained CMake/NASM-free targets as `HARDENING`) with PQC key exchange verified via `cargo tree`; `0-RTT` early data is off for non-idempotent routes (`SEC-31`, `SEC-08`, `SEC-12`).
- [ ] Pure-safe crates enforce `#![forbid(unsafe_code)]`; isolated `unsafe` modules enforce `unsafe_op_in_unsafe_fn = "deny"` and document `// SAFETY:` invariants (unwind `Drop` guards, no trust in safe user trait impls, Edition 2024 `unsafe extern` / `#[unsafe(no_mangle)]`, `Command::env()` over `env::set_var`) verified with `miri` / `cargo-vet` (`SEC-32`).
- [ ] `rustc` toolchain and `Cargo.lock` meet `baselines.json`, `.cargo/config.toml` sets `global-min-publish-age`, CI builds offline (`--locked --offline`) with `cargo-auditable` SBOMs, and runs `cargo audit --json` / `cargo deny check` directly against RustSec (`SEC-12`, `SEC-32`).
