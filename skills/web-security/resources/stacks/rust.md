# Rust Backend Security (`Axum`, `Actix-web`, `SQLx`, `Diesel`, `Reqwest`, `Rustls`)

> Conditional stack pack for [`web-security/SKILL.md`](../SKILL.md) (paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project contains Rust backend code (`Cargo.toml` / `.rs` using Axum, Actix-web, Rocket, Tonic, SQLx, Diesel, or Reqwest). All exact minimum patched crate versions and RustSec advisories live exclusively in `baselines.json` (`ecosystems.rust.packages` and `ecosystems.rust.advisories`).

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

### Panic DoS via `.unwrap()` / `.expect()` & Unbounded Extractors (`SEC-27`, `SEC-34`)

- **Tell:** Calling `.unwrap()`, `.expect()`, or unchecked slice indexing (`bytes[0..n]`) on untrusted headers, query strings, JSON fields, or DB rows; omitting payload/decompression caps in Axum or Actix-web; or running unpatched `actix-web`/`actix-http`/`h2` crates below `baselines.json`.
- **Why:** A single crafted request panics the handler task — and when `panic = "abort"` is enabled, kills the entire server process. Uncapped body/Brotli decompression or empty HTTP/2 `DATA` frames exhaust server RAM (see `ecosystems.rust.advisories` in `baselines.json`) (`SEC-27`).
- **Fix:** Propagate errors with `?` and typed `IntoResponse` / `ResponseError` mappings (never `.unwrap()` on untrusted input), configure explicit limits (`axum::extract::DefaultBodyLimit::max(100 * 1024)` / `actix_web::web::JsonConfig::default().limit(100 * 1024)`), set request/keep-alive timeouts, and keep crates patched to `baselines.json` (`SEC-12`, `SEC-27`, `SEC-33`).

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

- **Tell:** Hashing passwords with `sha2` / `md5`, comparing API keys or HMAC digests with `==`, decoding JWTs without pinning `Algorithm` or validating `iss`/`aud`, or using `rand::thread_rng()`/`SmallRng` for security tokens.
- **Why:** Non-constant-time `==` leaks timing side channels (`SEC-07`), unpinned JWT algorithms allow algorithm confusion (`SEC-06`), and weak PRNGs make tokens predictable (`SEC-28`).
- **Fix:** Hash passwords with the `argon2` crate (`Algorithm::Argon2id`, OWASP memory/time parameters), compare secrets via `subtle::ConstantTimeEq` (`bool::from(a.ct_eq(b))`), pin `jsonwebtoken::Validation::new(Algorithm::RS256)` with `set_issuer`/`set_audience`, and generate tokens via `rand_core::OsRng` (`SEC-05`, `SEC-06`, `SEC-07`, `SEC-28`).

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

### `unsafe` / FFI Boundaries & Crate Supply Chain (`SEC-12`, `SEC-32`)

- **Tell:** Placing `unsafe` blocks or `extern "C"` FFI calls around untrusted input parsers without documented safety invariants, committing without `Cargo.lock` for binaries, or shipping crates below `ecosystems.rust.packages` in `baselines.json`.
- **Why:** Inside `unsafe`, Rust's borrow checker does not prevent buffer overflows or UAF; outdated web/TLS crates expose decompression DoS, HTTP/1 smuggling, Windows 8.3 `.env` disclosure (`actix-files`), or TLS flaws (`rustls`) (`SEC-12`, `SEC-32`).
- **Fix:** Minimize and isolate `unsafe` blocks with `// SAFETY:` comments, verify `unsafe` with `miri` and dependency usage with `cargo-geiger`, build deterministically with `cargo build --locked --release`, and run `cargo audit --json` / `cargo deny check` in CI (`SEC-12`, `SEC-32`).

## Rust Backend Security Checklist

- [ ] User paths reject `RootDir`/`Prefix`/`ParentDir` before `Path::join()`, verify `canonicalize().starts_with(&real_base)`, and archives use `enclosed_name()` (`SEC-09`).
- [ ] `[profile.release] overflow-checks = true` and `checked_*` math protect balances, quotas, and pagination (`SEC-24`).
- [ ] Zero `.unwrap()`/`.expect()` on untrusted inputs; Axum/Actix body limits and timeouts are configured (`SEC-27`, `SEC-33`, `SEC-34`).
- [ ] Secrets use `secrecy::SecretString` (no raw `#[derive(Debug)]` leaks) and request DTOs enforce `#[serde(deny_unknown_fields)]` (`SEC-04`, `SEC-11`).
- [ ] SQLx/Diesel queries use parameter bindings with ownership predicates (`SEC-01`, `SEC-03`), `argon2` + `subtle::ConstantTimeEq` + pinned JWTs (`SEC-05`–`SEC-07`).
- [ ] `reqwest` keeps strict TLS, `Policy::none()`, IP-validated DNS resolution, and never forwards stored credentials to caller-supplied URLs (`SEC-08`).
- [ ] `Cargo.lock` passes `cargo audit --json` and meets `ecosystems.rust.packages` in `baselines.json` (`SEC-12`, `SEC-32`).
