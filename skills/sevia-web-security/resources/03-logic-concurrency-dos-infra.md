# Business Logic, Concurrency, Edge Caching & Infrastructure Security

> Core surface resource for [`sevia-web-security/SKILL.md`](../SKILL.md) (`SEC-04`, `SEC-09`, `SEC-11`, `SEC-12`, `SEC-15`, `SEC-18`, `SEC-20`, `SEC-23`–`SEC-27`, `SEC-29`, `SEC-31`, `SEC-33`, `SEC-34`; **OWASP ASVS 5.0 V2, V12, V13, V14, V16**).

**Activation Condition:** Load together with `SKILL.md` whenever building or auditing wallet/credit/coupon logic, state-machine workflows, payment idempotency, background workers/queues, CDN/edge caching, reverse proxy routing (Nginx/Envoy/ALB), custom SaaS domains, decompression/HTTP framing, structured logging, or Docker/TLS deployments. For runtime-specific HTTP/2, Brotli, and HTTPS heap-leak CVEs, pair with `baselines.json` and `resources/stacks/*.md`.

## Logic, Edge & Infrastructure Control Matrix (OWASP ASVS 5.0)

| Surface | ASVS 5.0 | Mandatory Baseline Control |
| :--- | :---: | :--- |
| **Concurrency & Workflows (`SEC-24`, `SEC-13`)** | V2 | DTO `amount > 0`, DB `CHECK (>= 0)`, atomic conditional SQL (`WHERE balance >= $1`) / `FOR UPDATE`, server-enforced state-machine transitions |
| **Idempotency & Workers (`SEC-25`, `SEC-23`)** | V2 / V8 | `UNIQUE (tenant_id, idempotency_key)` / webhook `event_id` deduplication; workers claim with `FOR UPDATE SKIP LOCKED` and re-verify auth/state |
| **Edge Caching (`SEC-04`, `SEC-15`, `SEC-29`)** | V13 / V14 | `Cache-Control: private, no-store` on authenticated responses; CDN respects origin directives; never reflect unkeyed headers (`X-Forwarded-Host`) |
| **HTTP Framing, HTTP/3 & DoS (`SEC-12`, `SEC-27`, `SEC-31`)** | V12 / V13 | End-to-end HTTP/2 (no H2/H3→H1 downgrade), strip `Upgrade: h2c`/`HTTP2-Settings` at proxy, disable QUIC/TLS `0-RTT` on non-idempotent routes, close pooled H1 connections on timeout/error, cap decompression `maxOutputLength`, no early `flushHeaders()` |
| **Reverse Proxy & DNS (`SEC-09`, `SEC-15`, `SEC-26`)** | V13 | Matching Nginx `location`/`alias` trailing slashes, reject `;`/`..;` path params, remove dangling CNAMEs, DNS `TXT` + SNI/`Host` check on SaaS custom domains |
| **Logs, Errors, IR & Containers (`SEC-11`, `SEC-18`, `SEC-31`, `SEC-34`)** | V13 / V16 / A09 | Generic error JSON + `request_id`, fail-closed auth/rate-limit `catch`, SIEM schema (`event_type`/`actor_id`/`tenant_id`/`source_ip`/`outcome`/`trace_id`) + redaction, dual-key `kid` rotation & `sessions_revoked_before` kill-switch, `127.0.0.1` DB ports, non-root + `cap_drop: [ALL]` |

## Patterns

### HTTP/2 Single-Packet Races, Limit Overruns & Workflow State Skipping (`SEC-24`, `SEC-13`)

- **Tell:** Checking a wallet balance, AI credit quota, inventory count, or single-use coupon in application memory before issuing a separate `UPDATE`; omitting `amount > 0` validation; or exposing multi-step checkout/KYC endpoints (`/step3/confirm`) that trust client-submitted step tokens without verifying the prior step's authoritative DB state.
- **Why:** With **HTTP/2 Single-Packet Attacks**, an attacker withholds the final byte of 20–30 multiplexed requests and releases them inside a single TCP packet — hitting the app within a sub-millisecond window that defeats network jitter, app-level locks, and non-atomic `SELECT`-then-`UPDATE` queries (**limit overrun**). Negative quantities (`amount: -1000`) mint balance, and skipping intermediate steps bypasses payment or verification (**multi-step state-machine bypass**) (`SEC-24`, `SEC-13`).
- **Fix:** Validate `amount > 0` in the input DTO, enforce `CHECK (balance >= 0)` and `UNIQUE` redemption indexes in SQL, execute balance/coupon checks and state-machine transitions **atomically in one SQL statement** (or `SELECT ... FOR UPDATE` inside an ACID transaction), and assert `affected_rows === 1` (`SEC-24`, `SEC-13`):
  ```sql
  -- Atomic deduction + state-machine guard (immune to HTTP/2 Single-Packet races)
  UPDATE wallets
     SET balance = balance - $1
   WHERE tenant_id = $2 AND user_id = $3 AND $1 > 0 AND balance >= $1
  RETURNING balance; -- require rowCount === 1

  -- Enforced workflow transition (prevents skipping payment/KYC steps)
  UPDATE orders
     SET status = 'FULFILLED', fulfilled_at = now()
   WHERE id = $1 AND tenant_id = $2 AND status = 'PAID' -- only valid predecessor state
  RETURNING id;
  ```

### Missing Idempotency & Stale Async Workers Without Re-Authorization (`SEC-25`, `SEC-20`, `SEC-23`)

- **Tell:** Applying payment charges, transfers, or webhook side effects without recording a unique `Idempotency-Key` / provider `event_id`; or executing queued jobs (`{ action: 'export_data', userId, orgId }`) minutes/hours later without re-checking whether the actor is still active and authorized.
- **Why:** Retries, double-clicks, or replayed webhooks charge or credit users multiple times (`SEC-25`); revoked, downgraded, or suspended users gain delayed privilege escalation when background workers execute stale jobs (`SEC-23`).
- **Fix:** Enforce a `UNIQUE (tenant_id, idempotency_key)` / webhook `event_id` table (`INSERT ... ON CONFLICT DO NOTHING`, returning `409 Conflict` while in-flight or replaying the stored outcome once completed). In queue workers, claim rows atomically via `SELECT ... FOR UPDATE SKIP LOCKED` and re-verify active membership, role permissions, and current resource state from the authoritative DB before running side effects (`SEC-20`, `SEC-23`, `SEC-25`).

### Message Queue & Event Broker Security (`BullMQ`, `Celery`, `Kafka`, `SQS`, `RabbitMQ`) (`SEC-04`, `SEC-23`, `SEC-25`, `SEC-27`, `SEC-31`)

- **Tell:** Connecting to Redis/BullMQ, RabbitMQ, or Kafka brokers without TLS + authentication/ACLs (or exposing broker ports beyond private networks), running Python Celery workers with `pickle` serialization (`accept_content=['pickle']`), consuming queued job payloads (`{ userId, tenantId, action }`) without strict DTO schema validation or DB re-authorization, or omitting retry limits and Dead-Letter Queue (DLQ) bounds.
- **Why:** Unauthenticated brokers or Celery `pickle` deserializers escalate any lateral/SSRF broker write directly into worker RCE (`SEC-01`, `SEC-04`, `SEC-31`). Poison-pill payloads without max-attempt caps and DLQs trigger infinite crash-retry loops (worker DoS, `SEC-27`), and unvalidated cross-tenant queue payloads bypass HTTP-layer DTO and BOLA checks (`SEC-03`, `SEC-23`).
- **Fix:** Require TLS + SASL/ACL least-privilege credentials on Kafka, RabbitMQ, and Redis/BullMQ; force Celery strictly to JSON (`accept_content = ['json']`, `task_serializer = 'json'`); validate every dequeued event with a strict schema and re-verify actor/tenant state against the authoritative DB; scope queue keys/topics per tenant; and configure bounded `attempts` + exponential backoff + monitored DLQs (`SEC-04`, `SEC-23`, `SEC-25`, `SEC-27`, `SEC-31`):
  ```python
  # Hardened Celery worker configuration (JSON-only — never pickle)
  celery_app.conf.update(
      task_serializer="json",
      result_serializer="json",
      accept_content=["json"],
      broker_use_ssl={"ssl_cert_reqs": ssl.CERT_REQUIRED},
      task_acks_late=True,
      task_reject_on_worker_lost=True,
  )
  ```

### Web Cache Poisoning, Web Cache Deception (WCD) & Authenticated Response Caching (`SEC-04`, `SEC-15`, `SEC-29`)

- **Tell:** Reflecting unkeyed request headers (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Scheme`) into HTML/script links behind a CDN; omitting `Cache-Control: private, no-store` on authenticated routes (`/api/me`, `/account`, `/invoice`); or configuring CDN caching via naive file-extension rules (`*.css`, `*.js`) or static prefix rules (`/static/*`) that ignore origin `Cache-Control` headers.
- **Why:** **Web Cache Poisoning** stores an attacker's payload (e.g., XSS via reflected `X-Forwarded-Host`) under a public cache key, serving it to every visitor. **Web Cache Deception (WCD)** exploits **delimiter discrepancies** (`/account;x.css`, `/account%23.js`) or **path normalization discrepancies** (`/static/..%2faccount`) so the CDN caches an authenticated victim's private response under a public static key where the attacker reads it. Missing `no-store` also exposes private pages via shared proxies and browser history (`SEC-04`, `SEC-15`, `SEC-29`).
- **Fix:** Emit `Cache-Control: private, no-store` on every authenticated or dynamic response; configure CDNs to honor origin `Cache-Control` strictly, cache only explicit static origins/MIME types (never extension-based overrides on dynamic routes), normalize dot-segments identically at CDN and origin, and never reflect unkeyed proxy headers into HTML or redirects (`SEC-04`, `SEC-15`, `SEC-29`).

### HTTP Request Smuggling (`H2.CL`, `H2.TE`, `H3→H1`, `0.CL`, `h2c`, CRLF/Pause Desync), HTTP/2 `MadeYouReset` & `CONNECT`, QUIC `0-RTT` Replay & Decompression DoS (`SEC-12`, `SEC-25`, `SEC-27`, `SEC-31`)

- **Tell:** Downgrading front-end HTTP/2 or HTTP/3 (QUIC) traffic to back-end HTTP/1.1 connections behind a CDN/proxy, forwarding untrusted `Upgrade: h2c` / `HTTP2-Settings` / `Connection: Upgrade` headers to cleartext HTTP/2-capable backends, reflecting unsanitized header values (`\r\n`) across upstream hops, leaving HTTP/2 `CONNECT` proxying enabled on public edge proxies, running unpatched HTTP/2 servers vulnerable to malformed-control-frame reset floods, enabling TLS 1.3 / QUIC **`0-RTT` early data** on state-changing or non-idempotent routes (`POST`/`PUT`/`DELETE`), reusing back-end TCP connections after read timeouts or ignored request bodies (`0.CL` / pause-based desync), exposing streaming `GET` Route Handlers that rely on framework-synthesized `HEAD` handling without canceling the response stream (`CVE-2026-154801`, `GHSA-mw99-gmf7-9h45`), calling `res.flushHeaders()` before consuming/validating incoming request bodies, or decompressing untrusted `gzip`/`brotli`/`zip` streams without output size caps.
- **Why:** Front-end/back-end framing mismatches (`CL.TE`, `TE.CL`, `H2.CL`, `H2.TE`, **`H3→H1` downgrade**, `0.CL`, **CRLF-powered stream desync**, and **pause-based desync**) desynchronize pooled HTTP/1.1 connections — triggering **Response Queue Poisoning** (delivering Victim A's session response to Attacker B) or bypassing edge auth. Forwarding **`Upgrade: h2c`** upgrades the backend TCP socket into an opaque cleartext HTTP/2 tunnel straight through the reverse proxy, bypassing edge WAF, path ACLs, and auth headers completely. Malformed HTTP/2 control frames trigger server-induced `RST_STREAM` floods (**`MadeYouReset`**, `CVE-2025-8671`) that bypass concurrent-stream caps while exhausting backend workers, and permissive **HTTP/2 `CONNECT`** tunnels enable internal port scanning/SSRF. Automatic **`HEAD` streaming handler DoS** (when frameworks run a streaming `GET` handler for `HEAD` without canceling the body stream, as in Next.js `CVE-2026-154801` and Hono `GHSA-mw99-gmf7-9h45`) leaks background tasks, DB cursors, and memory per request. QUIC/TLS `0-RTT` early data lacks cryptographic replay protection (RFC 8470), letting on-path attackers replay payment, transfer, or login mutations. Uncapped decompression bombs exhaust RAM or hit native decoder flaws (`CVE-2026-111497`), and early `flushHeaders()` exposes heap/TLS memory leaks (`CVE-2026-123864`) (`SEC-12`, `SEC-25`, `SEC-27`, `SEC-31`).
- **Fix:** Retire upstream HTTP/1.1 in favor of **end-to-end HTTP/2** (or end-to-end HTTP/3) between reverse proxy and origin; strip `Upgrade: h2c`, `HTTP2-Settings`, and untrusted hop-by-hop `Connection` upgrade headers at the reverse proxy (only allowing explicit WebSocket upgrades on dedicated WS routes); strip `\r`/`\n` from all outbound/forwarded headers, disable unneeded HTTP/2 `CONNECT` proxying on edge servers, and apply HTTP/2 control-frame / `RST_STREAM` rate limits (`MadeYouReset` patches); handle `HEAD` explicitly on streaming routes (returning headers only or aborting streams immediately via `req.signal`) and keep web frameworks patched; keep TLS 1.3 / QUIC `0-RTT` disabled on non-idempotent routes (or reject `Early-Data: 1` requests with `425 Too Early` at origin); if HTTP/1.1 upstream is unavoidable, reject duplicate `Content-Length`/`Transfer-Encoding` headers and **close the back-end TCP connection immediately** on any read timeout (`408`), `4xx` framing error, or unread request body. Enforce `maxOutputLength` on all `zlib`/Brotli/Zip streams, never call `flushHeaders()` before reading/rejecting the body, and keep runtimes >= `baselines.json` (`SEC-12`, `SEC-25`, `SEC-27`, `SEC-31`).

### Node.js Runtime & Sink Exposure (`SEC-12`, `SEC-27`, `SEC-31`)

- **Tell:** Running production Node.js containers, VPS servers, or serverless workers below `ecosystems.node.runtime_baselines` (`22_lts`, `24_lts`, `26_active_lts`) in `baselines.json`, calling `res.flushHeaders()` before consuming incoming request bodies, passing `ca: []` to `https.Agent` or `server.addContext()` with only `ca`, using `respondWithFile()` / `respondWithFD()` or uncapped Brotli decompression on untrusted input, or logging raw `ERR_PROXY_INVALID_CONFIG` errors.
- **Why:** Unpatched Node.js runtimes expose direct HTTPS/HTTP2/Brotli sinks to heap and TLS private key disclosure, HTTP/2 UAF/crashes, mTLS bypasses, Brotli RCE, and proxy credential leaks (see `ecosystems.node.advisories` in `baselines.json`). Runtime version checks against a repo without live host inspection must be reported as `UNVERIFIED` until verified via `node -v`.
- **Fix:** Upgrade live production containers and workers to at least `ecosystems.node.runtime_baselines` in `baselines.json`, rotate TLS private keys if direct HTTPS servers ran unpatched runtimes, restart processes to flush TLS session caches, rebuild V8 snapshots/SEA binaries, and audit high-risk sinks with:
  ```bash
  rg -n --glob '!node_modules/**' 'flushHeaders|respondWithFile|respondWithFD|brotliDecompress|createBrotliDecompress|content-encoding' .
  ```

### Reverse Proxy Path Normalization & Nginx Off-by-Slash `alias` Traversal (`SEC-09`, `SEC-15`, `SEC-31`)

- **Tell:** Configuring Nginx `location /static { alias /var/www/static/; }` (missing trailing slash on `location` while `alias` ends with `/`), disabling `merge_slashes` inconsistently between proxy and backend, or relying on reverse-proxy URL prefix rules (`/admin`) without rejecting matrix parameters (`..;/`) in front of Java/Tomcat backends.
- **Why:** An off-by-slash Nginx `alias` resolves `/static../.env` directly to `/var/www/.env` (arbitrary parent-directory file read). Reverse proxies treat `;` as a literal character while Tomcat strips `;` parameters, normalizing `/public/..;/admin` to `/admin` and bypassing proxy access controls (`SEC-09`, `SEC-15`).
- **Fix:** Always match trailing slashes on `location` and `alias` (or prefer `root`), enforce authorization inside the backend application (never proxy path rules alone), keep `merge_slashes on;`, and reject semicolons/encoded traversal consistently at the proxy (`SEC-09`, `SEC-15`, `SEC-27`):
  ```nginx
  # Hardened Nginx reverse proxy block (matched alias slash, blocks ..; bypass, bounded buffers/timeouts)
  server {
      client_max_body_size 1m;
      client_header_timeout 10s;
      client_body_timeout 15s;

      location /static/ {              # trailing slash matches alias/ (prevents off-by-slash traversal)
          alias /var/www/app/static/;
          autoindex off;
      }

      location / {
          if ($request_uri ~* "^[^?]*(?:;|%3b|%00)") { return 400; } # block Tomcat ..;/, bare ; WCD & NUL
          proxy_http_version 1.1;      # or proxy_pass grpc/http2 where supported end-to-end
          proxy_set_header Connection "";
          proxy_set_header Host $host;
          proxy_set_header X-Forwarded-Host ""; # explicitly strip client-spoofable forwarding/rewrite headers
          proxy_set_header X-Original-URL "";
          proxy_set_header X-Rewrite-URL "";
          proxy_pass http://app_backend;
      }
  }
  ```

### Subdomain Takeover, Cookie Tossing & SaaS Custom Domain Isolation (`SEC-15`, `SEC-26`, `SEC-31`)

- **Tell:** Deleting cloud buckets, Vercel/Netlify projects, or SaaS workspaces while leaving DNS `CNAME` records pointing at the decommissioned target; scoping session/CSRF cookies to `Domain=.example.com`; allowing `*.example.com` in CORS or CSP; or binding customer custom domains (`app.customer.com`) in multi-tenant SaaS without DNS `TXT` ownership verification and strict SNI/`Host` tenant binding.
- **Why:** Attackers claim dangling `CNAME` targets (**Subdomain Takeover**), obtain valid TLS certs for `blog.example.com`, bypass wildcard CORS/CSP, and inject `Domain=.example.com` cookies (**Cookie Tossing**) to fixate sessions or bypass double-submit CSRF on `app.example.com`. Unverified SaaS custom-domain bindings let one tenant hijack another's hostname or TLS routing (`SEC-15`, `SEC-26`).
- **Fix:** Remove DNS records **before** decommissioning external hosts and audit dangling CNAMEs continuously; lock sensitive cookies with the **`__Host-`** prefix (no `Domain` attribute, `Secure`, `Path=/`); replace `*.example.com` CORS/CSP rules with exact host allowlists; and require per-tenant DNS `TXT` challenge verification plus exact TLS SNI == `Host` tenant routing before issuing certificates or serving custom SaaS domains (`SEC-15`, `SEC-26`, `SEC-31`).

### Mishandling of Exceptional Conditions (`A10:2025`), Fail-Closed Defaults, SIEM Logging & Containment (`SEC-11`, `SEC-18`, `SEC-24`, `SEC-26`, `SEC-34`; `A09`/`A10:2025`, `CWE-636`, `CWE-209`, ASVS V16)

- **Tell:** Returning `err.stack`, Python tracebacks, or `APP_DEBUG=true` in production API responses (`CWE-209`); swallowing auth/rate-limit/Redis/policy exceptions in broad `catch` blocks that return `true` or call `next()` (**failing open**, `CWE-636`, `A10:2025`); leaving partial multi-step state mutations uncommitted/unrolled-back after an exception (`A10:2025`) or failing to guard nullable auth/policy results (`CWE-476`); logging raw request `headers`, `body`, or exception messages containing tokens, cookies, passwords, or proxy URLs (`CVE-2026-123871`); concatenating raw user input into plain-text line logs (`logger.info("Login failed for " + email)`); omitting SIEM correlation/alerting fields (`event_type`, `actor_id`, `tenant_id`, `source_ip`, `outcome`, `trace_id`) or storing security audit events only on mutable local app-host files; or lacking dual-key `kid` rotation and a global session revocation kill-switch when a signing key or account is compromised.
- **Why:** Stack traces expose internal file paths, SQL schemas, and framework versions (`CWE-209`); fail-open `catch` blocks (`CWE-636`, `A10:2025`) turn transient DB/Redis/null-deref errors into total auth/rate-limit bypasses, and incomplete rollbacks leave accounts, wallets, or permissions in corrupted/privileged half-states; unredacted logs persist live credentials into SIEMs; raw `\r\n` or ANSI escape sequences in line-oriented logs inject forged audit lines or corrupt SIEM/terminal parsers (**Log Injection / `CWE-117`**, ASVS `V16`); local-only mutable logs can be erased during host compromise; and single-key JWT/HMAC setups without a `sessions_revoked_before` / `authz_version` kill-switch force either catastrophic downtime or hours of continued attacker access during incident containment (`A09:2025`, `A10:2025`, `SEC-11`, `SEC-18`, `SEC-26`, `SEC-34`).
- **Fix:** Return generic structured JSON errors with a correlation ID (`{"error":"INTERNAL_ERROR","request_id":"..."}`), fail closed (`401`/`403`/`429`/`503`) on every auth, signature, policy, and rate-limit exception (using granular exception handling and explicit ACID transaction rollbacks on any multi-step failure per `A10:2025`), emit strictly **structured JSON SIEM events** carrying `event_type`, `actor_id`, `tenant_id`, `source_ip`, `outcome`, and `trace_id` (stripping control bytes `\x00-\x1f\x7f`), configure central secret redaction, and ship immutable security audit events (auth failures, MFA/role/API-key changes, `SEC-18` admin/service-role bypasses, webhook rejections, anomaly spikes) to append-only / write-once remote sinks with real-time alerting. Build incident-response containment into auth architecture: support **dual-key zero-downtime secret/JWT rotation** via `kid` overlap windows (issue with new `kid`, verify active + previous `kid` until max token TTL expires, then remove compromised/old `kid`) and enforce a server-side **`sessions_revoked_before`** timestamp (or monotonic `authz_version`) checked against token `iat` for instant global or per-tenant kill-switch revocation (`SEC-11`, `SEC-18`, `SEC-24`, `SEC-26`, `SEC-34`):
  ```ts
  // Pino structured JSON redaction + SIEM audit schema (A09:2025, CWE-117) + fail-closed error handler
  import pino from 'pino';

  export const logger = pino({
    redact: {
      paths: ['req.headers.authorization', 'req.headers.cookie', '*.password', '*.token', '*.secret', '*.apiKey'],
      censor: '[REDACTED]',
    },
  });

  export const cleanLogValue = (v: string, maxLen = 256) => v.replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, maxLen);

  export function auditSecurityEvent(ctx: {
    eventType: string;
    actorId: string;
    tenantId: string;
    sourceIp: string;
    outcome: 'allow' | 'deny' | 'error';
    traceId: string;
    target?: string;
  }) {
    logger.info(
      { audit: true, ...ctx, target: ctx.target ? cleanLogValue(ctx.target) : undefined },
      'security_audit'
    );
  }

  export function errorHandler(err: unknown, req: Request & { id?: string }, res: Response, _next: () => void) {
    logger.error({ err, traceId: req.id }, 'Unhandled request error');
    res.status(500).json({ error: 'INTERNAL_ERROR', request_id: req.id ?? 'unknown' }); // never send err.stack; 4 params required by Express
  }
  ```

### Docker `0.0.0.0` Firewall Bypass, Root Containers & Stale TLS Sessions (`SEC-31`)

- **Tell:** Publishing internal database/cache ports as `ports: ["5432:5432"]` or `["6379:6379"]` (implicitly binding `0.0.0.0`), running containers as `root` with default Linux capabilities and writable root filesystems, allowing TLS 1.2 renegotiation on mTLS endpoints (`CVE-2026-123872`), or upgrading runtimes without rotating exposed TLS keys/sessions.
- **Why:** Docker `0.0.0.0` port bindings inject `iptables` DNAT rules that silently **bypass host `ufw` firewalls** (exploited in misconfigured templates like `CVE-2026-16503`), exposing Postgres/Redis directly to the internet. Running as `root` escalates container escapes, and stale TLS keys/sessions preserve pre-patch exposure (`SEC-31`).
- **Fix:** Bind internal service ports strictly to `127.0.0.1` (or omit host `ports:` entirely and use an internal Docker network), run non-root with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`, enforce `TLSv1.3` on mTLS servers, and rotate TLS keys + restart processes to flush session caches post-patch (`SEC-31`):
  ```yaml
  # Hardened docker-compose.yml service + loopback-only internal database
  services:
    app:
      image: ghcr.io/org/app@sha256:REPLACE_WITH_IMMUTABLE_DIGEST
      user: "10001:10001"
      read_only: true
      tmpfs: ["/tmp:noexec,nosuid,size=64m"]
      cap_drop: [ALL]
      security_opt: ["no-new-privileges:true"]
    postgres:
      image: postgres:17-alpine
      ports: ["127.0.0.1:5432:5432"] # loopback only — never bare "5432:5432" (bypasses ufw)
  ```

## Logic, Edge & Infrastructure Checklist

- [ ] Balance, credit, inventory, coupon, and multi-step workflow updates validate `amount > 0` and execute atomically in SQL (`WHERE $1 > 0 AND balance >= $1`, state-machine `WHERE status = ...`, or `FOR UPDATE`) (`SEC-24`, `SEC-13`).
- [ ] Payment, order, and webhook mutations enforce unique `Idempotency-Key` / `event_id` deduplication; message brokers (`BullMQ`, `Celery`, `Kafka`, `SQS`, `RabbitMQ`) enforce TLS + ACLs, JSON-only serialization (zero Celery `pickle`), bounded retries/DLQs, strict payload DTOs, and worker-side re-authorization (`SEC-04`, `SEC-20`, `SEC-23`, `SEC-25`, `SEC-31`).
- [ ] Authenticated/dynamic routes send `Cache-Control: private, no-store`, CDNs respect origin cache directives without extension-based overrides, and unkeyed headers are never reflected into responses (`SEC-04`, `SEC-15`, `SEC-29`).
- [ ] Proxy-to-origin avoids H2/H3→H1 downgrades (or closes HTTP/1.1 connections on timeout/error), strips `Upgrade: h2c` / `HTTP2-Settings` headers at the proxy, disables QUIC/TLS `0-RTT` on non-idempotent routes (or rejects `Early-Data: 1` with `425`), caps decompression `maxOutputLength`, never calls `flushHeaders()` before body validation, and keeps runtimes >= `baselines.json` (`SEC-12`, `SEC-25`, `SEC-27`, `SEC-31`).
- [ ] Reverse proxies match trailing slashes on `location`/`alias`, block `..;/` and inconsistent path normalization, and never substitute for backend authorization (`SEC-09`, `SEC-15`).
- [ ] No dangling `CNAME` records exist, sensitive cookies use `__Host-` (no `Domain=.example.com`), CORS/CSP avoid `*.example.com`, and SaaS custom domains enforce DNS `TXT` ownership + SNI/`Host` tenant binding (`SEC-15`, `SEC-26`, `SEC-31`).
- [ ] Production errors fail closed without stack traces (`request_id` only), structured JSON SIEM logs carry `event_type`/`actor_id`/`tenant_id`/`source_ip`/`outcome`/`trace_id`, redact secrets, and strip control characters (`CWE-117`), critical security events write tamper-evident remote audit trails with alerting, and incident containment supports dual-key `kid` rotation plus a `sessions_revoked_before` kill-switch (`SEC-11`, `SEC-18`, `SEC-26`, `SEC-34`, `A09:2025`, ASVS V16).
- [ ] Docker internal DB/cache ports bind strictly to `127.0.0.1`, containers run non-root with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`, mTLS prefers `TLSv1.3`, and TLS keys/sessions rotate post-patch (`SEC-31`).
