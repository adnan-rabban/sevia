# web-security-logic-infra

> Backend Security: Rules for AI Coding Agents. Multi-Language Concurrency, DoS, Async Workers, Privacy & Infrastructure Module
> Part of `sevia` (`web-security`) v1.0.0. Read together with `SKILL.md` (the core).

This module deep-dives business logic resilience and server infrastructure across **Node.js, Python, Go, PHP/Laravel, and Docker/Linux**: TOCTOU race conditions, idempotency, async worker re-authorization, streaming/decompression caps, structured log redaction, and container/TLS hardening. For Node.js-specific HTTP/2, Brotli, and HTTPS heap-leak CVEs, see `baselines.json` and `resources/stacks/baas-nextjs-payments.md`.

## How to Use This Module

- Load together with `SKILL.md` whenever building or auditing wallet/quota deductions, coupon redemptions, payment webhooks, background jobs/queues, decompression/parser limits, logging, or Docker/VPS configurations.
- Every entry follows **Tell**, **Why**, and **Fix** citing `SEC-XX`.

## Patterns

### Check-Then-Act Balance & Quota Race Conditions: TOCTOU (`SEC-24`)

- **Tell:** Reading a wallet balance, AI credit quota, inventory count, or coupon `used_count` into application memory (`if wallet.balance < amount: raise ...`), then running a separate `UPDATE` query, or deducting an unvalidated `amount` without checking `amount > 0`.
- **Why:** Attackers send concurrent requests (`Promise.all`, `asyncio.gather`, Go goroutines) in the millisecond window between `SELECT` and `UPDATE` to drain funds, or send negative amounts (`amount: -1000`) so `balance - (-1000)` mints free balance (`SEC-24`).
- **Fix:** Validate `amount > 0` in the input DTO (`z.number().int().positive()`), enforce `CHECK (balance >= 0)` at the database level, and perform the check and deduction atomically in SQL:
  - **Atomic Conditional Update (Preferred):** `UPDATE wallets SET balance = balance - $1 WHERE user_id = $2 AND $1 > 0 AND balance >= $1 RETURNING balance` and verify `affected_rows == 1`.
  - **Pessimistic Row Lock (Multi-step transactions):**
    - **SQL / Node / Python / Go:** `BEGIN; SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE; ... COMMIT;`
    - **PHP (Laravel):** `DB::transaction(function () { $wallet = Wallet::where('user_id', $id)->lockForUpdate()->first(); ... });`

### Missing Idempotency on State Mutations & Webhooks (`SEC-25`, `SEC-20`)

- **Tell:** Payment charges, transfers, order creations, or webhook handlers that apply side effects without recording a unique `Idempotency-Key` or provider `event_id`.
- **Why:** Network retries, double-clicks, or replayed webhooks trigger duplicate charges or credit a user's wallet multiple times for one payment (`SEC-25`).
- **Fix:** Require an `Idempotency-Key` header (or webhook `event.id`) backed by a `UNIQUE (tenant_id, idempotency_key)` constraint in PostgreSQL/MySQL or atomic `SET NX` in Redis; return `409 Conflict` if in-flight or replay the stored response if already completed (`SEC-20`, `SEC-25`).

### Stale Async Workers & Queue Jobs Without Re-Authorization (`SEC-23`)

- **Tell:** Enqueuing background jobs (`{ action: 'export_data', userId, orgId }`) and executing them later without re-checking whether the user still belongs to `orgId`, still holds the required role, or whether the resource was cancelled/revoked.
- **Why:** Between enqueue time and worker execution (minutes or hours later, or on job retries), a user may be removed from a tenant, downgraded, or have their account suspended, turning queued jobs into delayed privilege escalation (`SEC-23`).
- **Fix:** Pass immutable identifiers (`jobId`, `actorId`, `tenantId`, `resourceId`) in the queue payload and re-verify active membership, role permissions, and resource state from the authoritative database inside the worker before executing side effects (`SEC-23`, `SEC-03`).

### Unbounded Decompression, HTTP Request Smuggling & Parser Abuse (`SEC-12`, `SEC-27`, `SEC-31`)

- **Tell:** Decompressing untrusted `gzip`/`brotli`/`zip` payloads without output size limits, calling `flushHeaders()` before reading/validating incoming request bodies, downgrading HTTP/2 to HTTP/1.1 behind a reverse proxy with mismatched `Content-Length` / `Transfer-Encoding` parsing, or leaving proxy body limits uncapped.
- **Why:** Decompression bombs (`42.zip` / Brotli streams) exhaust server RAM or trigger native decoder flaws (`CVE-2026-111497`), premature header flushing or HTTP/2 stream abuse causes memory leaks or crashes (`CVE-2026-123864`, `CVE-2026-123863`), and front-end/back-end framing disagreement enables **HTTP Request Smuggling** (`CL.TE` / `TE.CL` / `H2.CL`) to bypass edge auth or poison other users' responses (`SEC-12`, `SEC-27`, `SEC-31`).
- **Fix:**
  - Enforce explicit `maxOutputLength` caps on all `zlib`/Brotli/Zip streams (`zstd`/`gzip`/`brotli`) and reject nested archives.
  - Terminate TLS and HTTP/2 at a hardened reverse proxy (Cloudflare, Envoy, Nginx) with strict `client_max_body_size` and header timeouts, use end-to-end HTTP/2 (or strictly reject ambiguous `Content-Length` + `Transfer-Encoding` requests and non-standard whitespace in header names), and never flush response headers before consuming or rejecting the incoming request body (`SEC-27`, `SEC-31`).
  - Keep runtimes patched to `baselines.json` (`SEC-12`).

### Framework Production Misconfigurations: Spring & Django (`SEC-01`, `SEC-02`, `SEC-11`, `SEC-15`)

- **Tell:** Exposing Spring Boot Actuator endpoints (`management.endpoints.web.exposure.include=*` such as `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`) publicly, evaluating untrusted input in Spring Expression Language (`SpelExpressionParser`), or deploying Django with `DEBUG = True`, `ALLOWED_HOSTS = ["*"]`, or a hardcoded `SECRET_KEY`.
- **Why:** Public Actuator endpoints leak environment secrets and memory dumps (`SEC-11`), untrusted SpEL evaluation yields RCE (`SEC-01`), Django `DEBUG = True` leaks settings and stack traces, and `ALLOWED_HOSTS = ["*"]` enables Host header poisoning (`SEC-15`).
- **Fix:** Restrict Spring Actuator strictly to internal management ports/auth (`health` only if public) and use `SimpleEvaluationContext` (never parsing untrusted strings as SpEL); in Django enforce `DEBUG = False`, explicit `ALLOWED_HOSTS`, env-loaded `SECRET_KEY`, `SECURE_SSL_REDIRECT = True`, and `SESSION_COOKIE_SECURE = True` (`SEC-01`, `SEC-02`, `SEC-11`, `SEC-15`).

### Stack Trace Leakage & Unredacted PII / Credential Logs (`SEC-11`, `SEC-34`)

- **Tell:** Returning `err.stack` / Python tracebacks / Laravel `APP_DEBUG=true` in production API responses, or logging raw `headers`, `body`, or exception strings containing `authorization`, `cookie`, `password`, `token`, or proxy credentials (`CVE-2026-123871`).
- **Why:** Stack traces reveal internal file paths, SQL schemas, and framework versions, while raw logs leak live session tokens and secrets into log aggregators (`SEC-11`).
- **Fix:** Return generic structured error payloads with a correlation ID (`{"error": "INTERNAL_ERROR", "request_id": "..."}`), ensure every exception branch in auth/rate-limit middleware fails closed (`401`/`403`/`429`) (`SEC-34`), and configure structured log redaction:
  - **Node.js (`pino`):** `redact: ['req.headers.authorization', 'req.headers.cookie', '*.password', '*.token', '*.secret']`
  - **Python (`logging` / `structlog`):** Custom processor/filter masking keys matching `authorization|cookie|password|token|secret|api_key`
  - **Go (`log/slog`):** `ReplaceAttr` masking sensitive attribute keys
  - **PHP (Laravel):** Set `APP_DEBUG=false` in production and scrub sensitive keys in a Monolog processor.

### Docker `0.0.0.0` Firewall Bypass, Root Containers & Stale TLS Sessions (`SEC-31`)

- **Tell:** Publishing internal database/cache ports as `ports: ["5432:5432"]` or `["6379:6379"]` (which binds to `0.0.0.0`), running containers as `root`, allowing TLS 1.2 renegotiation on mTLS endpoints, or upgrading runtimes without rotating exposed TLS keys/sessions.
- **Why:** Docker port bindings on `0.0.0.0` inject `iptables` DNAT rules that bypass host `ufw` firewalls (a documented Docker behavior exploited in misconfigured templates such as VPS.org's Supabase template, `CVE-2026-16503`), exposing databases directly to the internet. Running as `root` amplifies container escape impact, and unrotated TLS keys/sessions preserve pre-patch exposure (`SEC-31`).
- **Fix:**
  - Bind internal Docker ports strictly to loopback (`"127.0.0.1:5432:5432"`).
  - Run containers as non-root (`USER appuser` / `USER node`) with `read_only: true` and `cap_drop: [ALL]`.
  - Prefer `TLSv1.3` minimum on mTLS servers where clients support it (or disable TLS 1.2 renegotiation) (`CVE-2026-123872`), rotate TLS private keys if direct HTTPS servers ran vulnerable runtimes, and restart processes to flush TLS session caches after security updates (`SEC-31`).

## Logic, DoS & Infra Checklist

- [ ] Balance, credit, inventory, and coupon updates validate `amount > 0` and execute atomically in SQL (`WHERE $1 > 0 AND balance >= $1` or `FOR UPDATE`) (`SEC-24`).
- [ ] Payment, order, and webhook mutations enforce unique `Idempotency-Key` / `event_id` deduplication (`SEC-25`).
- [ ] Async workers and queue consumers re-verify principal authorization and resource state at execution time (`SEC-23`).
- [ ] Decompression streams enforce `maxOutputLength`, body sizes are capped, and runtimes meet `baselines.json` (`SEC-12`, `SEC-27`).
- [ ] Errors fail closed without stack traces, and logs redact auth headers, cookies, proxy URLs, and secrets (`SEC-11`, `SEC-34`).
- [ ] Docker internal ports bind to `127.0.0.1`, containers run non-root with `cap_drop: [ALL]`, and TLS sessions/keys are rotated post-patch (`SEC-31`).
