# Input, API, SSRF, Uploads & Real-Time Security

> Core surface resource for [`sevia-web-security/SKILL.md`](../SKILL.md) (`SEC-01`, `SEC-03`, `SEC-04`, `SEC-08`, `SEC-09`, `SEC-11`, `SEC-12`, `SEC-14`, `SEC-15`, `SEC-16`, `SEC-17`, `SEC-22`, `SEC-27`, `SEC-30`, `SEC-33`; **OWASP API Security Top 10:2023** & **OWASP ASVS 5.0 V1, V2, V4, V5**).

**Activation Condition:** Load together with `SKILL.md` whenever building or auditing API handlers (REST, GraphQL, gRPC), database/search queries, outbound URL fetchers, PDF/headless renderers, transactional emails, file/archive/media uploads, CSV exports, WebSockets, or Server-Sent Events (SSE). For language-specific SSRF/ORM idioms and CVEs, pair with the matching pack in `resources/stacks/` (`baas-nextjs-payments.md`, `python.md`, `go.md`, `php.md`, `java.md`, `rust.md`).

## Input, API & Real-Time Control Matrix (OWASP ASVS 5.0)

| Surface | ASVS 5.0 | Mandatory Baseline Control |
| :--- | :---: | :--- |
| **Injection & Email (`SEC-01`, `SEC-22`)** | V1 / V2 | Parameterized bindings, primitive NoSQL checks, allowlisted `ORDER BY`, `shell: false` + `--`, static templates, strip `\r\n` from mail headers |
| **XML, OOXML & Deserialization (`SEC-01`, `SEC-04`)** | V1 / V5 | Disable DTD/external entities (incl. `.docx`/`.xlsx` OOXML), cap unzip size, use JSON / `yaml.safe_load` instead of `pickle`/`unserialize`/`ObjectInputStream` |
| **SSRF & PDF/Headless (`SEC-08`)** | V1 / V4 | Unified URL parsing, connect-time IP pinning (`BlockList` + IPv4-mapped IPv6), manual redirects, no credential forwarding, isolated egress for PDF/Chromium |
| **REST, GraphQL, gRPC & Search (`SEC-03`, `SEC-11`, `SEC-27`)** | V4 / V8 | Output DTOs, pagination `<= 100`, strict `Content-Type` (`415`), GraphQL depth/cost/alias/batch caps + introspection off, gRPC reflection off + auth interceptors, mandatory `tenant_id` in search filters |
| **API Inventory & 3P Consumption (`SEC-04`, `SEC-08`, `SEC-14`, `SEC-33`)** | V4 / API9–10 | Sunset deprecated `/v1/` routes, gate/disable prod OpenAPI/Swagger UIs, validate all third-party API responses via strict DTOs + byte caps + manual redirects |
| **Files, Media & Exports (`SEC-09`, `SEC-16`)** | V5 | `realpath` containment (Zip Slip), magic-byte raster allowlist, reject SVGs, FFmpeg `-protocol_whitelist`, neutralize CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) |
| **WebSockets, SSE & WebRTC (`SEC-17`, `SEC-27`, `SEC-08`)** | V4 / V7 / V17 | Exact `Origin` check, `HttpOnly`/ticket auth, `maxPayload <= 64kb`, per-frame auth, SSE CRLF stripping, teardown on revocation; ephemeral TURN credentials + `denied-peer-ip` + DTLS-SRTP |

## Patterns

### SQL, NoSQL, ORM Relational Filter Leak, OS Command, SSTI & Email CRLF Injection (`SEC-01`, `SEC-04`, `SEC-11`, `SEC-22`, `SEC-30`)

- **Tell:** Interpolating variables into SQL (`f"SELECT ... '{q}'"`, `DB::raw`), passing untrusted input as dynamic SQL identifiers (e.g., unpatched Drizzle ORM `escapeName()` SQLi `CVE-2026-39356`), forwarding raw request filter dicts/objects into ORM relational lookups (Django `**request.GET` triggering `_connector` SQLi `CVE-2025-64459`, `range`/`in` `%` SQLi `CVE-2026-132092`, or `user__password_reset_token__startswith`; Prisma/Sequelize/TypeORM nested `where` relations; or unpatched Laravel `whereRelation()`/`wherePivot()` operator injection `GHSA-4829-mfp9-g3rr`), passing raw request JSON objects into MongoDB filters (`User.find({ email: req.body.email })`) or untrusted `$regex`/`$where` operators, invoking shells (`child_process.exec`, `os.system`, `shell_exec`, `exec.Command("sh", "-c", ...)`), compiling user strings as server templates (`jinja2.Template(input)`, `ejs.render(input)`), or interpolating unstripped user input into transactional email `Subject`/`Reply-To`/`To` headers or HTML bodies (or sending without `SPF`/`DKIM`/`DMARC` alignment).
- **Why:** Attackers inject SQL syntax, extract sensitive columns across joined tables via **ORM Leak** boolean/ordering side-channel oracles (`SEC-04`, `SEC-22`), inject NoSQL operators (`{"$ne": null}` or ReDoS `$regex`), shell metacharacters (`; ...`), SSTI RCE expressions (`{{7*7}}`) — including **Error-Based SSTI / "Successful Errors"** that force template, expression, or ORM engines (Jinja2, Twig, SpEL) to exfiltrate internal object graphs and execution results through uncaught exception messages (`AttributeError`, missing-template errors) even in blind contexts (`SEC-01`, `SEC-11`, `A10:2025`) — or email CRLF headers (`\r\nBcc: victim@corp.com`) and phishing links sent from your trusted domain (`SEC-01`, `SEC-30`).
- **Fix:**
  - Use parameterized query bindings (`$1`, `?`, `:param`), enforce primitive schemas (`z.string()`) on NoSQL inputs (rejecting `$` operator keys and `$where`), map dynamic `ORDER BY`/`GROUP BY`/filter fields and operators against a **flat per-endpoint server allowlist** (rejecting nested ORM relation lookups from client input, `SEC-04`, `SEC-22`).
  - Run subprocesses via argument arrays with `shell: false`, separate positional inputs with `--` (blocking `-flag` injection), and escape tool DSL metacharacters (e.g., FFmpeg `libavfilter` `:`, `;`, `,`, `[`, `]`, `'`).
  - Load server and email templates strictly from static files with autoescaping enabled, suppress raw template/runtime errors in production responses (`SEC-11`), and strip `\r`/`\n` (plus control bytes) from all email header fields (`SEC-01`).

### XXE, OOXML Office Documents & Unsafe Deserialization (`SEC-01`, `SEC-04`, `SEC-27`)

- **Tell:** Parsing untrusted XML or uploaded Office documents (`.docx`, `.xlsx`, `.pptx`) with DTD/external entities enabled or unbounded ZIP extraction, or deserializing untrusted payloads via `pickle.loads()`, `yaml.load()`, PHP `unserialize()`, or Java `ObjectInputStream`.
- **Why:** Office OOXML files are ZIP archives containing XML — unhardened parsers suffer **XXE** (local file read `/etc/passwd`, SSRF) and **Zip Bombs** (RAM exhaustion), while unsafe deserializers yield immediate RCE (`SEC-01`, `SEC-04`, `SEC-27`).
- **Fix:** Use JSON for interchange, `yaml.safe_load()` for YAML, disable DTD/external entities across all XML and OOXML parsers (`defusedxml`, Java `disallow-doctype-decl`, PHP `LIBXML_NONET` without `LIBXML_NOENT`), and cap total uncompressed archive bytes before parsing (`SEC-01`, `SEC-04`, `SEC-27`).

### Outbound SSRF, URL Parser Differentials, DNS Rebinding & Credential Forwarding (`SEC-08`, `SEC-02`)

- **Tell:** Fetching caller-supplied URLs (webhooks, link previews, avatar importers) with `fetch()`, `axios`, `httpx`, `http.Get`, or `curl_exec` using check-then-fetch DNS validation, permissive redirects, mismatched URL parsers (validator vs HTTP client), inherited `HTTP_PROXY`/`HTTPS_PROXY` forward proxies that route to internal networks (**Proxy-Mediated SSRF**), disabled TLS verification, merging untrusted objects into `axios` request configs/headers (exposing prototype-pollution header injection & cloud-metadata IMDSv2 SSRF gadgets such as `CVE-2026-40175` / `CVE-2026-101900` / `CVE-2026-25639` on unpatched `axios`), or attaching stored server API keys/tokens to caller-supplied URLs or custom `base_url`s.
- **Why:** Attackers bypass pre-flight URL checks via DNS rebinding, HTTP `302` redirects, non-canonical IPs (octal/hex/decimal/fullwidth, `::ffff:7f00:1`), NUL/control bytes, **URL parser differentials** (`\` vs `/`, `http://evil.com\@good.com`, `@` authority confusion), or ambient forward proxies (`HTTP_PROXY` resolving DNS and dialing `127.0.0.1`/RFC1918/`169.254.169.254` on the app's behalf, completely bypassing local socket `lookup` hooks). Unpatched `axios` builds also turn third-party prototype pollution or unsanitized header objects into CRLF/custom-header injection (capable of setting `X-aws-ec2-metadata-token-ttl-seconds` / `Metadata-Flavor` headers against IMDSv2) or `mergeConfig` DoS crashes. Forwarding stored secrets to a caller-supplied URL leaks credentials even on public hosts (`SEC-08`, `SEC-02`, `SEC-12`).
- **Fix:** Parse once with the exact runtime URL parser, reject control/NUL bytes and non-`https:` schemes, keep HTTP clients such as `axios` patched via live `npm audit` and construct outbound request options/headers strictly from null-prototype/allowlisted primitives (never deep-merging untrusted JSON into `axios` config objects), disable untrusted ambient proxy inheritance (or enforce the exact same private/metadata IP denylist inside the dedicated egress proxy itself), block private/loopback/link-local/CGNAT/multicast/metadata ranges **at connect time** (checking raw IP literals pre-flight AND validating every DNS record inside the socket lookup hook), set `redirect: 'manual'`, set explicit timeouts (`SEC-33`), and never attach stored secrets to caller-supplied origins. For Python, Go, PHP, and Rust IP-pinning implementations, see `resources/stacks/*.md`; for Node.js (`undici`), use `node:net` `BlockList` (which automatically matches both dotted and hex IPv4-mapped IPv6):
  ```ts
  // Node.js connect-time SSRF-safe fetch (undici + node:net BlockList)
  import { lookup } from 'node:dns';
  import { BlockList, isIP } from 'node:net';
  import { Agent, fetch } from 'undici';

  const BLOCKED = new BlockList();
  for (const [net, pfx] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],
    ['169.254.0.0',16],['172.16.0.0',12],['192.168.0.0',16],['224.0.0.0',4],['240.0.0.0',4]] as const) {
    BLOCKED.addSubnet(net, pfx, 'ipv4');
  }
  for (const [net, pfx] of [['::',128],['::1',128],['64:ff9b::',96],['64:ff9b:1::',48],['fc00::',7],['fe80::',10],['ff00::',8]] as const) {
    BLOCKED.addSubnet(net, pfx, 'ipv6');
  }
  const isBlocked = (ip: string) => {
    const f = isIP(ip);
    return f === 0 || BLOCKED.check(ip, f === 4 ? 'ipv4' : 'ipv6'); // catches ::ffff:7f00:1 and NAT64 too
  };

  const ssrfAgent = new Agent({
    connect: {
      lookup(host, opts, cb) {
        lookup(host, { ...opts, all: true }, (err, addrs) => {
          if (err || !addrs.length) return cb(err ?? new Error('DNS failed'), '', 4);
          if (addrs.some((a) => isBlocked(a.address))) return cb(new Error('Blocked SSRF IP'), '', 4);
          if (opts?.all) return (cb as (e: null, a: typeof addrs) => void)(null, addrs); // Node 20+ autoSelectFamily
          cb(null, addrs[0].address, addrs[0].family);
        });
      },
    },
  });

  export async function safeFetch(rawUrl: string) {
    if (/[\x00-\x1f\x7f]/.test(rawUrl)) throw new Error('Control byte in URL');
    const url = new URL(rawUrl);
    if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Disallowed URL');
    const bareHost = url.hostname.replace(/^\[|\]$/g, '');
    if (isIP(bareHost) && isBlocked(bareHost)) throw new Error('Blocked literal IP'); // undici skips lookup on literals
    return fetch(url, { dispatcher: ssrfAgent, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
  }
  ```

### Headless Browser & PDF Generator SSRF / Local File Read (`SEC-08`, `SEC-09`, `SEC-01`)

- **Tell:** Rendering user-supplied HTML, Markdown, or URLs into PDFs/screenshots using `Puppeteer`, `Playwright`, `WeasyPrint`, `wkhtmltopdf`, or `Gotenberg` without sanitizing markup, disabling `file://` schemes, or isolating egress networking.
- **Why:** Unsanitized `<iframe src="file:///etc/passwd">` or CSS `@import` embeds local server files directly into the rendered PDF. Worse, because headless Chromium executes full JavaScript, XSS inside a PDF renderer can issue a `PUT` request with custom headers to `http://169.254.169.254/latest/api/token` — **bypassing AWS IMDSv2** and exfiltrating IAM credentials (`SEC-08`, `SEC-09`).
- **Fix:** Escape/sanitize all user HTML before rendering (forbid `<script>`, `<iframe>`, `<object>`, external CSS `url()`), intercept and abort all non-allowlisted requests (`page.route()` / WeasyPrint custom `url_fetcher` blocking `file://` and non-public hosts), disable JS if only static HTML-to-PDF is needed, and run rendering workers inside an isolated container/network namespace with **no route to RFC 1918 or `169.254.169.254`** (`SEC-08`, `SEC-31`).

### REST DTOs, GraphQL Batching/Aliasing/BOLA, gRPC & Search Index BOLA (`SEC-03`, `SEC-11`, `SEC-27`)

- **Tell:** Returning raw ORM models (`res.json(user)`), allowing unbounded `?limit=999999`, leaving GraphQL introspection, query batching, unbounded **Automatic Persisted Queries (APQ)** caches, circular fragment spreads, unauthenticated/unrevoked GraphQL subscriptions, or unlimited field aliases enabled in production, enforcing auth only on root GraphQL queries while skipping nested resolvers, exposing internal **GraphQL Federation** subgraphs (`_entities` / `_service`) directly to public traffic without gateway-to-subgraph authentication, leaving gRPC Server Reflection enabled, omitting `MaxRecvMsgSize`/`MaxConcurrentStreams`/deadlines, running cleartext gRPC without TLS/mTLS, or skipping per-RPC auth interceptors, or querying shared search indices (Elasticsearch, Meilisearch, Algolia) without a server-enforced `tenant_id` filter.
- **Why:** Full ORM entities leak password hashes/PII (`SEC-11`); GraphQL **batching** and **aliasing** (`a1: login(...) a2: login(...)`) run hundreds of brute-force attempts inside a single HTTP request (evading IP rate limits), while circular fragments, unauthenticated APQ cache flooding/poisoning, and recursive nesting cause CPU/OOM DoS (`SEC-27`); directly reachable Federation subgraphs let attackers invoke `_entities` with arbitrary entity keys bypassing router/gateway auth and rate limits; uncapped gRPC streams/messages without deadlines exhaust memory/workers; missing nested-resolver, subscription re-auth, or shared-search-index filters expose cross-tenant records (**Nested/Search BOLA**, `SEC-03`).
- **Fix:** Serialize responses via explicit output DTOs and cap pagination (`<= 100`). For GraphQL: disable production introspection, enforce `maxDepth <= 7`, query complexity/cost budgets, strict alias caps (`<= 10`), circular-fragment validation, disable batching on auth/mutating operations, prefer compile-time safelisted persisted operations over open APQ (or cap APQ cache size/TTL), authenticate & cap subscriptions with session-revocation teardown, check object ownership inside every resolver, and isolate Federation subgraphs on private networks with mTLS/signed gateway auth plus subgraph-level authorization (`SEC-03`, `SEC-27`). For gRPC: disable reflection in production, require TLS/mTLS, set explicit `MaxRecvMsgSize`, `MaxConcurrentStreams`, and per-RPC deadlines, and register mandatory unary + stream auth interceptors. For search engines: inject mandatory immutable `tenant_id` filters server-side before every query:
  ```ts
  // Mandatory server-injected tenant filter on shared search index (blocks Search Index BOLA)
  export async function searchTenantDocs(session: AuthSession, rawQuery: string, limit = 20) {
    const safeLimit = Number.isInteger(limit) ? Math.min(Math.max(1, limit), 100) : 20;
    return searchClient.search('documents', {
      q: rawQuery.slice(0, 200),
      limit: safeLimit,
      filter: [`tenant_id = "${session.tenantId}"`], // never accept tenant_id or raw filter strings from client
      attributesToRetrieve: ['id', 'title', 'snippet'], // explicit output projection (SEC-11)
    });
  }
  ```

### Shadow/Deprecated APIs, Exposed OpenAPI Docs & Strict `Content-Type` (`SEC-14`, `SEC-15`, `SEC-27`; `API9:2023`, ASVS V4)

- **Tell:** Leaving deprecated API versions (`/api/v1/`), beta/debug endpoints, or interactive docs (`/swagger`, `/docs`, `/redoc`, `/openapi.json`, GraphiQL) exposed in production without current auth or rate limits; or parsing JSON request bodies even when `Content-Type` is `text/plain` or omitted.
- **Why:** Attackers bypass hardened `/v2/` auth, DTO validation, and rate limits by hitting unmaintained shadow/zombie endpoints (`API9:2023`); public production OpenAPI specs enumerate internal/admin routes; and permissive JSON parsing on `text/plain` requests enables simple cross-origin CSRF without CORS preflight (ASVS `V4`, `SEC-15`).
- **Fix:** Maintain a route inventory checked against CI-generated OpenAPI/router manifests; sunset deprecated versions with `Deprecation`/`Sunset` headers and hard decommissioning dates (keeping modern auth and rate limits enforced until removal); disable or admin-gate Swagger/OpenAPI/GraphiQL in production; and require exact `Content-Type: application/json` (ignoring `; charset=utf-8` parameters) on JSON mutation endpoints, returning `415 Unsupported Media Type` on mismatch (`SEC-14`, `SEC-27`).

### Unsafe Consumption of Third-Party & Partner APIs (`SEC-04`, `SEC-08`, `SEC-27`, `SEC-33`; `API10:2023`)

- **Tell:** Treating JSON/XML/redirect responses from payment, shipping, enrichment, OAuth, or partner SaaS APIs as trusted internal data — interpolating upstream fields straight into SQL, HTML, or redirects, buffering unbounded response bodies, or following arbitrary `3xx` redirects with credentials.
- **Why:** If a third-party provider is compromised, misconfigured, or MITM'd, attacker-controlled upstream responses inject stored XSS, SQLi, SSRF via redirect, or OOM DoS directly into your application (`API10:2023`).
- **Fix:** Enforce TLS (`SEC-08`), explicit timeouts (`SEC-33`), `redirect: 'manual'`, strict response byte caps (`<= 1–5 MiB`), and parse **every third-party API response** through the same strict allowlist DTO schema (`Zod`/`Pydantic`) and output-encoding rules applied to direct end-user input (`SEC-04`, `SEC-27`):
  ```ts
  // Bounded, schema-validated consumption of a third-party partner API (API10:2023)
  import { z } from 'zod';

  const PartnerAddressSchema = z.object({
    city: z.string().max(100),
    countryCode: z.string().regex(/^[A-Z]{2}$/),
  }).strict();

  export async function fetchPartnerAddress(url: string, maxBytes = 65_536) {
    const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(5_000) });
    if (res.status !== 200 || !res.headers.get('content-type')?.toLowerCase().startsWith('application/json')) {
      throw new Error(`Unexpected upstream response (${res.status})`);
    }
    const declaredLen = Number(res.headers.get('content-length') ?? '0');
    if (Number.isFinite(declaredLen) && declaredLen > maxBytes) throw new Error('Upstream response exceeded byte cap');
    if (!res.body) throw new Error('Missing upstream response body');
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error('Upstream response exceeded byte cap');
      }
      chunks.push(value);
    }
    const raw = Buffer.concat(chunks, total);
    return PartnerAddressSchema.parse(JSON.parse(raw.toString('utf8'))); // untrusted until parsed
  }
  ```

### Prototype Pollution, HTTP Parameter Pollution (HPP) & Query/Body Object Coercion (`SEC-04`, `SEC-01`, `SEC-27`)

- **Tell:** Recursively merging untrusted JSON into plain JS objects (`merge(target, req.body)`), performing `obj[userKey][subKey] = val` without blocking prototype keys, or relying on nested query/form parsers (`qs` / `express.urlencoded({ extended: true })`) that coerce `?email[$ne]=1` or duplicate parameters `?id=1&id=2` into nested objects or arrays (`CVE-2025-15284`, `CVE-2026-2391`).
- **Why:** Payloads containing `{"__proto__": {"isAdmin": true}}` or `constructor.prototype` pollute `Object.prototype` process-wide, bypassing authorization or triggering template/child-process RCE gadgets (`SEC-04`). Unchecked query/form object and array coercion (**HTTP Parameter Pollution**) turns string-expected parameters into NoSQL/ORM filter objects, bypasses array-unaware checks (`req.query.role`), and triggers `qs` `arrayLimit`/depth DoS (`SEC-01`, `SEC-04`, `SEC-27`).
- **Fix:** Validate all query, form, and JSON payloads through strict primitive/allowlist schemas (`Zod`/`Valibot`), use flat query/form parsing (`express.urlencoded({ extended: false, parameterLimit: 100 })` and Express 5's `simple` query parser where nested objects are unnecessary, or cap `qs` `depth`/`arrayLimit`), reject `__proto__`, `constructor`, and `prototype` in any merge/patch helper, and use `Object.create(null)` or `Map` for untrusted dynamic dictionaries (`SEC-04`, `SEC-27`).

### Path Traversal & Zip Slip on File Downloads & Archive Extraction (`SEC-09`, `SEC-01`)

- **Tell:** Joining user-supplied filenames onto a base directory (`path.join(UPLOAD_DIR, req.query.file)`) or extracting `.zip`/`.tar` archives (`extractall()`, `unzipper`) without validating every entry's canonical destination path and rejecting symlinks.
- **Why:** `../../etc/passwd`, symlinks, PAX extended-header newline injection and lexical/chained-symlink extractor regressions (`CVE-2026-140235`, `CVE-2026-140238`, `CVE-2026-140249`, `CVE-2026-140250` in `node-tar`), and crafted archive member names (`../../app/config.js`, **Zip Slip**) read arbitrary files or overwrite executable server code (`SEC-09`).
- **Fix:** Map opaque DB UUIDs to stored object keys rather than accepting filenames. Whenever filesystem paths or archive extractions are required, reject symlinks and verify canonical containment (`realpath` + `base + path.sep`) before reading or writing every entry (`SEC-09`):
  ```ts
  // Canonical path & Zip Slip containment guard (Node.js)
  import fs from 'node:fs';
  import path from 'node:path';

  export function resolveSafeEntry(baseDir: string, untrustedEntry: string): string {
    const realBase = fs.realpathSync(baseDir);
    const resolved = path.resolve(realBase, untrustedEntry);
    if (resolved !== realBase && !resolved.startsWith(realBase + path.sep)) {
      throw new Error('Path traversal / Zip Slip blocked');
    }
    // Walk existing path segments from base to leaf, rejecting any symlink (including an existing leaf symlink)
    const relSegments = path.relative(realBase, resolved).split(path.sep).filter(Boolean);
    let current = realBase;
    for (const seg of relSegments) {
      current = path.join(current, seg);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(current); // never existsSync() — dangling symlinks return false from existsSync()
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'ENOENT') break;
        throw err;
      }
      if (st.isSymbolicLink()) throw new Error('Symlink escape blocked');
      const realCurrent = fs.realpathSync(current);
      if (realCurrent !== realBase && !realCurrent.startsWith(realBase + path.sep)) {
        throw new Error('Symlink escape blocked');
      }
    }
    return resolved;
  }
  ```

### Unsafe Uploads, Quarantine Pipelines, SVG/FFmpeg Media & CSV Formula Injection (`SEC-09`, `SEC-12`, `SEC-16`, `SEC-01`)

- **Tell:** Saving uploads under client filenames or directly into a public/serving bucket before scanning, trusting request `Content-Type`, decoding untrusted images without pixel-dimension limits (e.g., `sharp({ limitInputPixels: false })` or `Image.MAX_IMAGE_PIXELS = None`), feeding untrusted SVGs into `sharp`/`librsvg` or `ImageMagick`, invoking `ffmpeg` on untrusted uploads/playlists without restricting protocols, or exporting raw user-entered fields straight into CSV/Excel downloads.
- **Why:** Unchecked uploads enable stored HTML/SVG XSS, malware distribution, polyglot delivery, SVG-as-AVIF validation bypasses (`CVE-2026-119347`), **image pixel-flood / decompression bombs** (a 50 KB PNG declaring `65000x65000` dimensions allocates gigabytes of RAM and OOM-kills workers), and native image-parser RCE (`CVE-2026-96889`); unrestricted FFmpeg processes `.m3u8`/HLS playlists to execute SSRF or read local files; raw CSV cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` execute spreadsheet formulas (**CSV Formula Injection**) when opened by admins/finance teams (`SEC-09`, `SEC-01`, `SEC-27`).
- **Fix:** Land all untrusted uploads in a **private, non-executable quarantine bucket** under random UUID keys first; run async malware scanning and re-encode images/video (stripping EXIF/metadata and breaking polyglots) inside an egress-isolated sandboxed worker, enforcing strict pixel-dimension caps before decode (`sharp(buf, { limitInputPixels: 25_000_000 })`, Pillow `Image.MAX_IMAGE_PIXELS = 25_000_000`, plus header width/height pre-checks) and promoting only verified output into the serving bucket under a new UUID key. Verify file magic bytes (`file-type`, `filetype`, `http.DetectContentType`, `finfo_file`) against a strict raster allowlist (`image/jpeg`, `image/png`, `image/webp`), reject SVGs by default, serve with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` (`SEC-09`, `SEC-16`). Lock FFmpeg transcoding with `-protocol_whitelist file,pipe` (never `http,https,tcp,concat` on uploaded files) inside a sandboxed worker. On CSV exports, prefix any cell whose trimmed value starts with `=`, `+`, `-`, `@`, `\t`, or `\r` with a single quote (`'`) before RFC 4180 quoting (`SEC-01`).

### WebSockets (CSWSH) & Server-Sent Events (SSE) Stream Security (`SEC-17`, `SEC-03`, `SEC-27`)

- **Tell:** WebSocket upgrade handlers skipping `Origin` validation, passing long-lived JWTs in URL query strings, or omitting `maxPayload` and per-frame channel auth; or SSE (`text/event-stream`) endpoints concatenating raw user text into `event:`/`data:` lines (allowing `\r\n` injection) or keeping streams open indefinitely after logout/role revocation.
- **Why:** Missing `Origin` checks allow **Cross-Site WebSocket Hijacking (CSWSH)**; query-string tokens leak in proxy logs; raw SSE newlines inject forged events (`event: admin`); unpatched WS/HTTP servers suffer memory exhaustion via unbounded automatic `pong` replies (`CVE-2026-140009` in `ws`) or WebSocket `max_msg_size` integer-overflow & Base64 multipart bypasses (`CVE-2026-128127`, `CVE-2026-128128` in `aiohttp`); long-lived SSE/WS connections bypass session revocation unless actively torn down (`SEC-17`, `SEC-27`, ASVS V4/V7).
- **Fix:** Validate exact `Origin` at handshake, authenticate via `HttpOnly` cookies or single-use short-lived tickets, cap WebSocket `maxPayload <= 64kb` and per-user stream counts, enforce per-message/channel authorization, strip/encode newlines in SSE fields, and actively terminate open streams on session revocation (`SEC-17`, `SEC-27`):
  ```ts
  // Safe SSE event writer (blocks CRLF injection) + revocation check
  export function writeSafeSseEvent(res: import('node:http').ServerResponse, eventName: string, payload: unknown) {
    const safeEvent = eventName.replace(/[^a-zA-Z0-9._-]/g, '');
    const safeData = JSON.stringify(payload).replace(/[\r\n]/g, ''); // single-line JSON prevents frame splitting
    res.write(`event: ${safeEvent}\ndata: ${safeData}\n\n`);
  }
  // Register res.end() on a per-session/user revocation pub/sub listener + periodic heartbeat auth check.
  ```

### WebRTC Signaling, Ephemeral TURN Credentials & Relay SSRF (`SEC-08`, `SEC-17`, `SEC-27`; OWASP ASVS 5.0 V17)

- **Tell:** Shipping static long-lived TURN username/password credentials in frontend JS bundles, running `coturn`/TURN relays without blocking private/loopback/metadata peer IP ranges, allowing unencrypted RTP/SDES fallback, or exposing WebRTC SDP/ICE signaling rooms without per-room membership authorization.
- **Why:** Static TURN credentials are scraped immediately for free bandwidth relay abuse; unhardened TURN servers act as a **TURN Relay SSRF** pivot directly into `127.0.0.0/8`, `169.254.169.254`, and internal RFC 1918 networks; and unauthenticated SDP signaling lets attackers eavesdrop on or hijack private audio/video calls (`SEC-08`, `SEC-17`, ASVS `V17`).
- **Fix:** Mint short-lived HMAC-signed ephemeral TURN credentials server-side (`coturn` `use-auth-secret` with TTL `<= 3600s` per authenticated session), configure explicit `denied-peer-ip` rules blocking loopback (`127.0.0.0/8`, `::1`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), RFC 1918, CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`), require mandatory **DTLS-SRTP** media encryption, and authorize room membership on every WebRTC signaling channel (`SEC-08`, `SEC-17`, `SEC-27`).

## Input, API, Upload & Real-Time Checklist

- [ ] SQL, NoSQL, OS subprocess (`shell: false` + `--`), static templates (SSTI), and transactional email headers (`\r\n` stripped) prevent injection and allowlist dynamic `ORDER BY` columns (`SEC-01`, `SEC-22`).
- [ ] XML and OOXML (`.docx`/`.xlsx`) parsers disable DTD/external entities and cap archive expansion; untrusted payloads never touch `pickle`, `yaml.load`, `unserialize`, or `ObjectInputStream` (`SEC-01`, `SEC-04`, `SEC-27`).
- [ ] Outbound URL fetchers reject control bytes and non-`https:`, disable untrusted ambient `HTTP_PROXY`/`HTTPS_PROXY` routing (or filter private IPs at the proxy), enforce connect-time IP pinning (`BlockList` / `Dialer.Control` / `CURLOPT_RESOLVE` blocking private/CGNAT/metadata/IPv4-mapped IPv6), disable auto-redirects, and never forward stored secrets to caller-supplied URLs (`SEC-08`).
- [ ] Headless browsers and PDF renderers sanitize input HTML, disable `file://` and non-allowlisted requests, and run in egress-isolated workers without routes to RFC 1918 or `169.254.169.254` (`SEC-08`, `SEC-09`, `SEC-31`).
- [ ] REST uses output DTOs, pagination `<= 100`, and strict `Content-Type: application/json` (`415` on mismatch); GraphQL disables prod introspection and enforces depth, cost, alias, circular-fragment, APQ/persisted-query, batch, subscription re-auth, and per-resolver BOLA guards; gRPC disables reflection with TLS/mTLS, `MaxRecvMsgSize`/`MaxConcurrentStreams`/deadlines, and auth interceptors; shared search indices inject immutable `tenant_id` filters (`SEC-03`, `SEC-11`, `SEC-27`, ASVS V4).
- [ ] Deprecated/shadow API routes are inventoried and sunset with active auth/rate limits, production Swagger/OpenAPI/GraphiQL docs are disabled or admin-gated (`API9:2023`), and all third-party API responses enforce TLS, timeouts, `redirect: 'manual'`, byte caps, and strict DTO validation (`API10:2023`, `SEC-04`, `SEC-08`, `SEC-33`).
- [ ] Deep merges and dynamic maps block `__proto__`, `constructor`, and `prototype` (`SEC-04`).
- [ ] File downloads and archive extractions enforce canonical `realpath` containment and reject symlinks (blocking path traversal and Zip Slip) (`SEC-09`).
- [ ] Uploads land in a private quarantine bucket before async malware scanning and sandboxed worker re-encoding with strict pixel-flood caps (`limitInputPixels` / `MAX_IMAGE_PIXELS`) into a clean serving bucket, verify raster magic bytes, reject SVGs, use UUID keys outside web root, restrict FFmpeg with `-protocol_whitelist`, and CSV exports neutralize formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) (`SEC-09`, `SEC-16`, `SEC-01`, `SEC-27`).
- [ ] WebSockets and SSE validate exact `Origin`, authenticate via cookies/tickets, cap payload/connection counts, sanitize SSE newlines, enforce per-channel auth, and tear down streams on revocation; WebRTC uses ephemeral HMAC TURN credentials, `denied-peer-ip` SSRF blocks, DTLS-SRTP, and authenticated room signaling (`SEC-08`, `SEC-17`, `SEC-27`, ASVS V17).
