---
name: web-security
description: "Multi-language web and backend security filter and structured auditor (SEC-01 to SEC-37 + conditional WEB-01 to WEB-07, OWASP 2025 / LLM 2026 / ASVS 5.0 / ASI 2026). Use when writing, editing, or reviewing security-sensitive web or backend code: authentication, OAuth/OIDC, authorization/BOLA, untrusted input, database queries, file uploads, payments, outbound requests/SSRF, WebSockets, AI/LLM/MCP tools, CI/CD, Docker, Next.js/Supabase/Firebase, or browser security boundaries (XSS, CSP, CSRF, postMessage, redirects)."
---
# web-security

> Part of **sevia** (`v1.4.0`). Web & Backend Core (`SEC-01` to `SEC-34`) + Conditional Stack Pack (`SEC-35` to `SEC-37`) + Conditional Browser Web Pack (`WEB-01` to `WEB-07`, OWASP ASVS 5.0).

Preventive coding filter (`during` mode) and structured auditor (`after` mode) paired with an offline helper (`scripts/audit-guard.cjs`) and externalized version baselines (`baselines.json`). Write explanations and checklists in the **same language as the user's prompt**, keeping rule IDs, status tokens (`EXPLOITABLE`, `UNVERIFIED`, `HARDENING`, `PASS`, `FAIL`), and code symbols in English. Always prioritize live lockfile audit results (`npm audit`, `pip-audit`, `govulncheck`, `composer audit`, `cargo audit`) over `baselines.json`; treat `baselines.json` strictly as a minimum patched floor as of `last_updated` (never assume `>= baseline` is CVE-free, never flag newer unlisted major branches as invalid, and warn when stale per `freshness_policy`).

## Module Routing

Inspect project manifests and configs (`package.json`, `pyproject.toml`, `go.mod`, `composer.json`, `Cargo.toml`, `pom.xml`, `build.gradle*`, `Dockerfile*`, `.github/workflows/*.yml`, `next.config.*`, `supabase/`, `firebase.json`, `firestore.rules`) and load only relevant deep-dive modules:

| File / Module | Load When |
| :--- | :--- |
| `baselines.json` | Checking patched runtime/package minimums or ecosystem audit commands (`SEC-12`, `SEC-32`) |
| `scripts/audit-guard.cjs` | Running `after` mode `inventory` or schema/`file:line` `validate` checks |
| **Core Modules (By Problem / Surface)** | |
| `resources/01-identity-access-session.md` | Login, passwords, JWT (`kid`/`jku`), OAuth/OIDC (RFC 9700/Pre-ATO), Passkeys, SAML, BOLA/BFLA, multi-tenant pools, AEAD |
| `resources/02-input-api-upload-ws.md` | SQL/NoSQL/OS/SSTI/Email CRLF, XXE/OOXML, SSRF/PDF-headless, GraphQL/gRPC/Search, uploads/CSV, WebSockets/SSE |
| `resources/03-logic-concurrency-dos-infra.md` | H2 single-packet races, workflows, idempotency, workers, Web Cache Poisoning/WCD, proxy normalization, subdomain takeover, Docker/TLS |
| `resources/04-ai-llm-mcp-agentic.md` | LLM wrappers, RAG/memory (`ASI06`), MCP OAuth 2.1/RFC 8707 & tool shadowing, code sandboxes (`ASI05`), Denial-of-Wallet, AI slop |
| `resources/05-supply-chain-cve-tdd-owasp2025.md` | Lockfiles, dependency confusion, 3-Gate rollout, CI SHA/OIDC/cache poisoning, SLSA/SBOM, Security TDD, OWASP/ASVS |
| `resources/06-frontend-client-web.md` | **ONLY** when browser UI code (`frontend_web`: React, Vue, Svelte, Angular, Next.js UI, HTML/JS) is in scope (`WEB-01` to `WEB-07`) |
| **Conditional Stack & Language Packs** | *(Load **ONLY** when the stack's manifest/files are detected)* |
| `resources/stacks/baas-nextjs-payments.md` | Next.js, Supabase, Firebase, or payment webhooks (`Stripe`, `Midtrans`, `Xendit`) |
| `resources/stacks/rust.md` | Rust backend code (`Cargo.toml` / `.rs`: Axum, Actix-web, SQLx, Diesel, Reqwest) |
| `resources/stacks/java.md` | Java backend code (`pom.xml` / `build.gradle*` / `.java`: Spring Boot, Spring Security, JPA/Hibernate, Jackson, Tomcat) |
| `resources/stacks/python.md` | Python backend code (`pyproject.toml` / `requirements*.txt` / `.py`: FastAPI, Starlette, Django, Flask/Werkzeug, SQLAlchemy, `httpx`) |
| `resources/stacks/go.md` | Go backend code (`go.mod` / `.go`: `net/http`, Gin, Echo, Chi, Fiber, GORM) |
| `resources/stacks/php.md` | PHP backend code (`composer.json` / `.php` / `.twig`: Laravel, Livewire, Symfony, Twig, Guzzle) |

## Modes & Threat Surface

- **`during` (default on build/edit):** Announce `sevia/web-security active: during (default).` (or `session override`) once before editing. Apply relevant rules while writing code, include negative security tests for sensitive endpoints or fixes (see `resources/05`), and close with the Delivery Gate.
- **`after` (read-only audit):** Announce `sevia/web-security active: after (session override).` once. Do not edit code or emit the Delivery Gate until the user approves specific items.
  1. **Inventory:** Run `node <skill_dir>/scripts/audit-guard.cjs inventory <target_path>` (or map routes, actions, webhooks, workers, rules, UI sinks, CI, and Dockerfiles manually). Read `coverage`: skipped paths, oversize files, and unscanned languages were NOT inspected, so report them as gaps, never as clean.
  2. **Two-Pass Review (> 10 files):** Pass 1 collects candidate flaws; Pass 2 attempts to disprove each candidate against upstream DTOs, global auth/rate-limit middleware, ORM parameterization, or DB/RLS constraints.
  3. **Finding Statuses:**
     - `EXPLOITABLE`: Verifiably breached trust boundary with priority (`CRITICAL`, `HIGH`, `MEDIUM`) and a **4-Link Exploit Trace** (`entry_point`, `data_flow`, `failed_control`, `impact`).
     - `UNVERIFIED`: Exploitability depends on runtime/dashboard/env state outside source. Assign **no severity** and state the exact verification step.
     - `HARDENING`: Missing defense-in-depth where primary controls block exploitation (`LOW` or `INFO`).
  4. **Optional JSON Validation:** Validate structured JSON findings with `node <skill_dir>/scripts/audit-guard.cjs validate <findings.json> --root <target_path>`. The validator checks schema completeness, rule IDs, and real `file:line` bounds; verifying exploitability remains the reviewer's responsibility. Example:
     ```json
     {"findings":[{"id":"F-01","rule":"SEC-03","status":"EXPLOITABLE","severity":"HIGH","location":"src/api/orders.ts:42","falsification_checked":true,"exploit_trace":{"entry_point":"GET /api/orders/:id","data_flow":"req.params.id -> db.orders.findUnique","failed_control":"Missing tenant/owner WHERE clause","impact":"Cross-user order disclosure (BOLA)"}},{"id":"F-02","rule":"SEC-12","status":"UNVERIFIED","location":"Dockerfile:1","verification_needed":"Check live container node -v against baselines.json ecosystems.node.runtime_baselines.22_lts"}]}
     ```

**Threat Surface Dials (1 to 5):**
- **`EXPOSURE`:** `1` = internal CLI/cron, `3` = authenticated API/UI, `5` = unauthenticated route, form/sink, `"use server"` Action, webhook, or public BaaS table/RPC.
- **`PRIVILEGE`:** `1` = read-only query, `3` = scoped user mutation, `5` = admin action, `service_role`/`SECURITY DEFINER`, billing/credit mutation, or AI tool execution.

## Mandatory Rules (`SEC-01` to `SEC-37` + Conditional `WEB-01` to `WEB-07`)

### Tier 1: Hard Gate (Absolute Bans, `SEC-01` to `SEC-13`)

- **SEC-01 (Server Injection Prevention):** Never interpolate untrusted input into SQL, NoSQL, LDAP, OS shell commands, XML parsers, `eval()`, or server templates (SSTI); use parameterized bindings, primitive checks on NoSQL filters, safe parsers (`yaml.safe_load`, `defusedxml`), and argument-array subprocess execution (`shell: false`) with `--` option delimiters and strict escaping for external tool DSLs (e.g., FFmpeg filtergraphs).
- **SEC-02 (Secret Hygiene):** Never hardcode API keys, JWT secrets, fallback secrets (`|| 'dev-secret'`), DB URIs, private keys, or passwords in source, client bundles, or versioned configs; fail startup if required env secrets are absent.
- **SEC-03 (Object-Level Authorization / BOLA):** Enforce ownership or tenant/role predicates inside every Data Access Layer query (`WHERE id = $1 AND tenant_id = $2`) and DB policy, never relying on router/edge middleware alone.
- **SEC-04 (Input Allowlisting, Prototype & Cache Isolation):** Parse all request bodies through strict allowlist DTOs (`Zod`, `Pydantic`, Go `DisallowUnknownFields`, Laravel `validated()`), block prototype keys (`__proto__`, `constructor`, `prototype`) in deep merges, and isolate per-user/tenant cache keys from shared caches.
- **SEC-05 (Password & Token Cryptography):** Hash passwords with Argon2id, bcrypt (`cost >= 12`), or OWASP-grade scrypt (`N = 2^17`, `r = 8`, `p = 1` with sufficient `maxmem`); store high-entropy (`>= 128-bit`) reset tokens and API keys as SHA-256/HMAC digests.
- **SEC-06 (Token, Session & Federation Verification):** Pin JWT algorithms/`iss`/`aud`/`typ` (ignore untrusted `jku`/`x5u`/`jwk`, sanitize `kid`), follow RFC 9700 OAuth/OIDC (Auth Code + PKCE `S256`, exact `redirect_uri`, `iss`, refresh reuse revocation, no Pre-ATO auto-link on unverified email), enforce WebAuthn `origin`/`UV`/single-use challenges, and use single-parser SAML verification.
- **SEC-07 (Constant-Time Secret Comparison):** Compare webhooks, HMAC signatures, and secrets with constant-time functions (`crypto.timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare`, `hash_equals`).
- **SEC-08 (SSRF & Outbound TLS/DNS Integrity):** Reject NUL/control bytes and non-canonical IPs, resolve DNS safely at dial/connect time with IP pinning (`undici` dispatcher, Go `Dialer.Control`), block loopback/private/link-local/multicast/CGNAT/metadata CIDRs, re-validate redirects, never forward stored server API keys/credentials to caller-supplied URLs or custom `base_url`s (even public hosts), and never disable TLS verification (`rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify: true`).
- **SEC-09 (File Upload, Download, Archive & Export Safety):** Canonicalize filesystem paths (`realpath` + base-dir prefix, blocking Zip Slip), verify raster magic bytes, reject SVGs, lock FFmpeg `-protocol_whitelist`, neutralize CSV formula prefixes (`=`, `+`, `-`, `@`), store under UUID keys outside web root, and serve with `Content-Disposition: attachment`.
- **SEC-10 (Agentic & MCP Tool Boundaries):** Validate tool args with strict schemas, bind `user_id`/`tenant_id` from server session, gate mutations with HITL, enforce MCP OAuth 2.1 + RFC 8707 `aud` (no Token Passthrough), bind local MCP to `127.0.0.1` validating `Host`+`Origin`, hash-pin third-party MCP tools, and isolate LLM code execution in microVMs/gVisor/Wasm.
- **SEC-11 (Response Framing & Log Redaction):** Never leak stack traces, raw DB errors, internal paths, full ORM entities, or unframed upstream `Response` streams, and redact passwords, tokens, proxy credentials, and card data from logs.
- **SEC-12 (Supply Chain & Runtime Baselines):** Never install unverified/hallucinated packages (slopsquatting); flag runtimes, frameworks, or dependencies failing live lockfile audits or falling below `baselines.json`.
- **SEC-13 (Server-Side Price & Entitlement Integrity):** Never trust client-supplied `amount`, `price`, `discount`, `role`, `credits`, or `userId`; compute prices server-side and grant entitlements only via verified webhooks (`SEC-20`).

### Tier 2: Purpose-Gate (Justify Triggered Rules in Delivery Gate, `SEC-14` to `SEC-23`)

Full remediation patterns live in `resources/01` through `resources/04`.
- **SEC-14 (Unauthenticated Surface Justification):** Justify omitting auth on public routes and enforce IP/fingerprint rate limits, lockout/brute-force controls, and Denial-of-Wallet caps.
- **SEC-15 (Strict CORS & Proxy Header Trust):** Allowlist exact CORS origins (never `*` with credentials) and trust `Host`/`X-Forwarded-*` headers only from configured proxies.
- **SEC-16 (Upload & Remote Media Policy):** Declare allowed MIME magic bytes, max byte size, private storage ACLs, and trusted remote domain allowlists.
- **SEC-17 (WebSocket & Realtime Security):** Authenticate at handshake, validate `Origin`, cap frame payload size, and enforce per-channel authorization.
- **SEC-18 (Privileged Bypass Auditing):** Admin/service-role bypasses and `SECURITY DEFINER` routines must pin `search_path`, restrict `EXECUTE`, and write audit logs.
- **SEC-19 (RAG & Untrusted Context Isolation):** Structurally delimit untrusted retrieved context, enforce ACLs inside vector queries, and block untrusted text from calling privileged tools.
- **SEC-20 (Webhook Authenticity & Replay Guard):** Verify signatures over raw request bytes, enforce a replay window (`<= 5 minutes`), and deduplicate event IDs.
- **SEC-21 (Authenticated Application Encryption):** Use AEAD ciphers (`AES-256-GCM` or `ChaCha20-Poly1305`) with unique CSPRNG nonces per operation.
- **SEC-22 (Dynamic Query Allowlisting):** Map dynamic `ORDER BY`, `GROUP BY`, or filter columns against a hardcoded server-side enum allowlist.
- **SEC-23 (Async Worker Re-Authorization):** Background jobs must re-verify principal authorization and current resource state at execution time.

### Tier 3: Quality & Resilience Locks (`SEC-24` to `SEC-34`)

Full remediation patterns live in `resources/01` through `resources/05`.
- **SEC-24 (Atomic Concurrency / Anti-TOCTOU):** Enforce `amount > 0`, atomic conditional SQL updates (`WHERE balance >= $1 AND $1 > 0`), `SELECT ... FOR UPDATE`, and server-enforced workflow state transitions (immune to HTTP/2 single-packet races).
- **SEC-25 (Idempotency Enforcement):** Require unique `Idempotency-Key` or transaction references backed by unique DB/Redis locks on mutating payment/order endpoints.
- **SEC-26 (Hardened Session Cookies):** Set `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`), bounded TTLs, and rotate session IDs on login or privilege change.
- **SEC-27 (Resource, Streaming & Parser Caps):** Enforce layered rate limits, body caps (`100kb` JSON, `1mb` forms), pagination caps (`<= 100`), decompression `maxOutputLength`, and safe HTTP/2 flushing.
- **SEC-28 (CSPRNG Requirement):** Use OS-backed CSPRNGs (`crypto.randomBytes`, `secrets`, `crypto/rand`, `random_bytes`) for tokens, OTPs, and nonces, never `Math.random()`.
- **SEC-29 (Transport & Content-Type Headers):** Set `Strict-Transport-Security` (do not add `includeSubDomains; preload` until every internal/staging subdomain serves valid HTTPS), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy` (browser CSP and framing live in `WEB-03`).
- **SEC-30 (ReDoS Prevention):** Avoid catastrophic backtracking in regexes and bound input length before evaluation.
- **SEC-31 (Container, Network & TLS Hardening):** Run containers non-root with `cap_drop: [ALL]`, bind internal Docker ports to `127.0.0.1`, enforce `TLSv1.3` on mTLS servers, and rotate exposed TLS keys/sessions post-patch.
- **SEC-32 (Deterministic CI/CD & 3-Gate Rollout):** Install from lockfiles with scripts disabled where supported, pin GitHub Actions to 40-char SHAs, avoid untrusted PR checkout on `pull_request_target`, and verify patched runtimes across Delivery, Activation, and Compatibility gates.
- **SEC-33 (Explicit Timeouts):** Set explicit connection/read timeouts on outbound HTTP, DB, and LLM/MCP calls.
- **SEC-34 (Fail-Closed Defaults):** Auth, RLS/DAL, rate-limit, and signature checks must deny access on exceptions, nulls, or timeouts (never fail-open `catch` blocks or permissive wildcard policies).

### Conditional Stack Pack (`SEC-35` to `SEC-37`, Next.js / Supabase / Firebase ONLY)

*(Mark `N/A` if stack not detected. Load `resources/stacks/baas-nextjs-payments.md`.)*
- **SEC-35 (Frontend Env Prefix & Server Isolation):** Never assign server secrets (`OPENAI_API_KEY`, `STRIPE_SECRET_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `sb_secret_*`, DB URLs) to public prefixes (`NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*`, `PUBLIC_*`, `REACT_APP_*`); enforce `import 'server-only'` on secret modules.
- **SEC-36 (Supabase RLS, Views, PostgREST, RPCs & Firebase Rules):** Enable RLS on every `public` table and `storage.objects`, grant least privilege to `authenticated` (no `GRANT ALL ... TO anon`), check `app_metadata` (never user-writable `user_metadata`), set `WITH (security_invoker = true)` on views, avoid raw interpolation in PostgREST `.or()`, revoke `PUBLIC`/`anon` on `SECURITY DEFINER` RPCs, and forbid open Firebase rules (`if true`).
- **SEC-37 (Next.js Server Actions, Edge Functions & `getUser()` Auth):** Authenticate every `"use server"` Action with `await supabase.auth.getUser()` (never `getSession()`), validate with `Zod`, scope mutations to `user.id`, and avoid `--no-verify-jwt` on authenticated Supabase Edge Functions.

### Conditional Browser Web Pack (`WEB-01` to `WEB-07`, `frontend_web` ONLY, OWASP ASVS 5.0)

*(Mark `N/A` for pure API/CLI/worker services. Load `resources/06-frontend-client-web.md`.)*
- **WEB-01 (DOM XSS, mXSS & Trusted Types, ASVS V3.2 / V1.3):** Sanitize unavoidable untrusted HTML/Markdown (`element.setHTML()` or `DOMPurify` + `require-trusted-types-for 'script'`) before DOM sinks, and allowlist `https:`/`http:`/`mailto:` on dynamic `href`/`src`.
- **WEB-02 (Browser Auth Token Storage & Logout, ASVS V3.3 / V7.2):** Store session/refresh tokens in server-set `__Host-` `HttpOnly; Secure; SameSite=Lax` cookies (BFF) rather than `localStorage`/`sessionStorage`, and emit `Clear-Site-Data` on logout.
- **WEB-03 (CSP L3, Nonce & Clickjacking Defense, ASVS V3.4):** Enforce strict `Content-Security-Policy` with per-request template nonces (never regex-stamped) + `'strict-dynamic'` (no `'unsafe-inline'`/`'unsafe-eval'`), `object-src 'none'`, `base-uri 'none'`, and `frame-ancestors 'none'` + `X-Frame-Options: DENY`.
- **WEB-04 (CSRF, Fetch Metadata & XS-Leaks, ASVS V3.5 / V3.3):** Protect cookie-authenticated mutations with `SameSite=Lax`/`Strict`, HMAC-bound anti-CSRF tokens, `COOP`/`CORP`, and pre-auth `Sec-Fetch-Site` / `Origin` checks; validate/encode client `fetch()` path params against CSPT.
- **WEB-05 (Cross-Window `postMessage` & Iframe Sandbox, ASVS V3.5):** Verify exact `event.origin` and payload schema in `message` listeners, never call `postMessage(secret, '*')`, and never combine `sandbox="allow-scripts allow-same-origin"` on untrusted same-origin iframes.
- **WEB-06 (Open Redirect & Navigation Guard, ASVS V3.7 / V2.2):** Resolve `returnTo`/`next`/`redirect` with `new URL(raw, origin)` and require `url.origin === origin` (or an explicit origin allowlist). Never trust a regex alone (`/\t/evil.com`) or re-emit an unchecked `url.pathname` (`/.//evil.com` becomes `//evil.com`).
- **WEB-07 (Third-Party Script Integrity & Client Exposure, ASVS V3.6 / V8.3):** Pin external CDN scripts/styles with SRI (`integrity="sha384-..."` + `crossorigin="anonymous"`), keep minimal DTOs in RSC/client props, disable public prod source maps for proprietary code, and never rely on UI-only auth checks.

## Adaptive Delivery Gate

- **Evidence Rule:** Any `PASS` verdict on verifiable controls (guard red flags, lockfile audits, negative tests) must cite actual command/test output; if a check was not executed, report `UNVERIFIED` instead of `PASS`.
- **Compact Gate** (small single-file `during` edits with `EXPOSURE <= 3`, `PRIVILEGE <= 3`, and no auth/payment/AI/BaaS changes): 3 lines: (1) `Mode & Stack` + dials (`EXPOSURE X / PRIVILEGE X`), (2) `Hard Gate: PASS/FAIL` + triggered Tier 2 rules (or `None`), (3) `SECURITY DELIVERY GATE: PASS/FAIL` + 1-sentence summary of attacks blocked.
- **Full 5-Block Gate** (multi-file builds, `EXPOSURE >= 4` or `PRIVILEGE >= 4`, auth/payment/AI/BaaS surfaces, or post-approval `after` fixes):
  1. **Mode, Stack & Surface:** Active mode, detected stacks, dials (`EXPOSURE X / PRIVILEGE X`).
  2. **Hard Gate Verdict:** `PASS`/`FAIL` across `SEC-01` to `SEC-13`, `SEC-35` to `SEC-37` (or `N/A`), and `WEB-01` to `WEB-07` (or `N/A`).
  3. **Purpose-Gate Ledger:** Triggered Tier 2 rules (`SEC-14` to `SEC-23`) with 1-line purpose and guardrail (or `None triggered`).
  4. **Quality Locks & Negative Test:** Confirm `SEC-24` to `SEC-34`, note the negative exploit test added/specified, and declare `SECURITY DELIVERY GATE: PASS` or `FAIL`.
  5. **Action Checklist:** 1 to 3 concrete env/DB/deploy steps plus 1-sentence summary of attacks blocked.
