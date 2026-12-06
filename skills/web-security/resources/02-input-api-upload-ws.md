# web-security-input-api

> Backend Security: Rules for AI Coding Agents. Multi-Language Injection, API, Uploads & WebSockets Module
> Part of `sevia` (`web-security`) v1.0.0. Read together with `SKILL.md` (the core).

This module deep-dives untrusted input handling across boundaries in **Node.js, Python, Go, and PHP/Laravel**: SQL/NoSQL/OS/SSTI injection, XXE & unsafe deserialization, SSRF and DNS/IP/TLS bypasses, Path Traversal, REST/GraphQL DTO framing, file/SVG uploads, and WebSockets. For Next.js `/_next/image`, `"use cache"`, and Supabase Realtime specifics, see `resources/stacks/baas-nextjs-payments.md`.

## How to Use This Module

- Load together with `SKILL.md` whenever building or auditing API handlers, database queries, outbound URL fetchers, file/image uploads & downloads, or WebSocket channels.
- Every entry follows **Tell**, **Why**, and **Fix** citing `SEC-XX`.

## Patterns

### String-Interpolated Queries, NoSQL Operators & Shell Calls (`SEC-01`, `SEC-22`)

- **Tell:** Interpolating user variables into SQL strings (`f"SELECT * FROM users WHERE name = '{q}'"`, `fmt.Sprintf("... %s", q)`, `DB::raw("... $q")`), passing raw JSON objects into MongoDB filters (`User.find({ email: req.body.email })`), or invoking shell commands (`os.system`, `child_process.exec`, `shell_exec`, `exec.Command("sh", "-c", ...)`).
- **Why:** Attackers inject SQL syntax, NoSQL operator objects (`{"$ne": null}`), or shell metacharacters (`; curl ... | sh`) to exfiltrate data or gain RCE (`SEC-01`).
- **Fix:**
  - Always use parameterized bindings (`$1`, `?`, `:param`) and strict primitive validation on NoSQL inputs (`z.string()`, `isinstance(val, str)`).
  - Map dynamic `ORDER BY` / `GROUP BY` columns against a server-side enum dictionary (`ALLOWED_SORT = {"created_at": "created_at", "price": "price"}`) (`SEC-22`).
  - Execute external binaries via argument arrays without a shell (`execFile(..., { shell: false })`, `subprocess.run([...], shell=False)`, `exec.Command(bin, arg1, arg2)`, Symfony `Process([...])`); even with `shell: false`, separate positional inputs with `--` (or canonical absolute paths) to prevent `-flag` argument injection and escape metacharacters inside external tool DSLs such as FFmpeg `libavfilter` expressions (`:`, `;`, `,`, `[`, `]`, `'`) (`SEC-01`).

### Server-Side Template Injection: SSTI (`SEC-01`)

- **Tell:** Passing user-controlled strings as the template source (`jinja2.Template(user_input).render()`, `ejs.render(user_input)`, Twig `createTemplate($userInput)`).
- **Why:** Attackers inject template expressions (`{{7*7}}`, `{{config.__class__.__init__.__globals__}}`) to read environment secrets or achieve RCE (`SEC-01`).
- **Fix:** Load templates strictly from static files on disk and pass user data only as context variables (`render_template("email.html", name=user_name)`), enabling autoescaping and `SandboxedEnvironment` when user-editable templates are unavoidable (`SEC-01`).

### XXE & Unsafe Deserialization (`SEC-01`, `SEC-04`)

- **Tell:** Parsing untrusted XML with default entity resolution enabled, or deserializing untrusted payloads via Python `pickle.loads()` / `yaml.load()`, PHP `unserialize()`, or Java `ObjectInputStream`.
- **Why:** XML External Entities (XXE) read local files (`/etc/passwd`) or trigger SSRF, while unsafe deserialization gadgets yield immediate Remote Code Execution (`SEC-01`, `SEC-04`).
- **Fix:** Use JSON (`JSON.parse`, `json.loads`, `json_decode`) for data interchange; use `yaml.safe_load()` instead of `yaml.load()`; disable DTDs and external entities in XML parsers (`defusedxml` in Python, `LIBXML_NONET` without `LIBXML_NOENT` in PHP, `disallow-doctype-decl` in Java) (`SEC-01`, `SEC-04`).

### SSRF, DNS NUL Truncation & Non-Canonical IP / TLS Bypasses (`SEC-08`)

- **Tell:** Fetching user-supplied URLs (webhooks, link previews, avatar importers, PDF generators) directly via `fetch()`, `httpx`/`requests`, `http.Get`, or `curl_exec` without URL/IP sanitization or redirect validation.
- **Why:** Attackers reach internal services (`127.0.0.1`, `10.0.0.0/8`) or cloud metadata endpoints (`169.254.169.254`) using non-canonical IPv4 formats (octal `0177.0.0.1`, hex `0x7f000001`, decimal `2130706433`, fullwidth Unicode digits `１２７.０.０.１`), NUL-byte hostname truncation (`attacker.com\0.internal`), DNS rebinding, or HTTP `302` redirects (`SEC-08`).
- **Fix:**
  1. Reject URLs containing control/NUL bytes (`/[\x00-\x1f\x7f]/`) or non-ASCII hostnames, and allow only `https:` (or `http:` when strictly required).
  2. Resolve DNS once and validate every resolved IP against private, loopback, link-local, multicast, CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and reserved ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`):
     - **Node.js (`fetch` / `undici`):** Global `fetch()` ignores `https.Agent`. Pass a custom `undici.Agent({ connect: { lookup: ssrfSafeLookup } })` as `dispatcher` to `fetch()`, and isolate separate `undici.Agent` pools per mTLS/CA policy (`SEC-08`).
     - **Python (never use `assert` for security controls, as `-O`/`PYTHONOPTIMIZE` strips it):** Resolve all addresses with `socket.getaddrinfo()`, unwrap IPv4-mapped IPv6 (`ipv4_mapped`), reject non-global/multicast IPs with an explicit `if ...: raise ValueError(...)`, and **connect directly to the pinned IP** using `httpx` with `Host` header, `extensions={"sni_hostname": host}`, and `follow_redirects=False` so DNS cannot rebind between check and connect:
       ```python
       import ipaddress, socket, httpx

       def resolve_public_ips(host: str, port: int) -> list[str]:
           infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
           safe: list[str] = []
           for *_, sockaddr in infos:
               ip = ipaddress.ip_address(sockaddr[0])
               if getattr(ip, "ipv4_mapped", None):  # ::ffff:127.0.0.1 -> 127.0.0.1
                   ip = ip.ipv4_mapped
               if (not ip.is_global) or ip.is_multicast:
                   raise ValueError(f"blocked non-public address: {ip}")
               safe.append(str(ip))
           if not safe:
               raise ValueError("no address resolved")
           return safe

       def fetch_pinned_https(host: str, path: str, port: int = 443) -> httpx.Response:
           pinned_ip = resolve_public_ips(host, port)[0]
           ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
           return httpx.get(
               f"https://{ip_host}:{port}{path}",
               headers={"Host": host},
               extensions={"sni_hostname": host},
               follow_redirects=False,
               timeout=10.0,
           )
       ```
     - **Go:** Validate `netip.Addr` (`addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()`) inside a custom `net.Dialer.Control` hook so redirects and DNS rebinding cannot bypass the check.
     - **PHP:** Validate resolved IPv4/IPv6 explicitly (blocking CGNAT and `::ffff:` mapped addresses in addition to `FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE`), pin via `CURLOPT_RESOLVE`, set `CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS`, and set `CURLOPT_FOLLOWLOCATION => false`.
  3. Disable automatic HTTP redirects (`redirect: 'manual'` / `follow_redirects=False`) or re-validate every redirect target URL/IP before following (`SEC-08`).
  4. **Never forward stored credentials to untrusted hosts:** Even when an outbound URL resolves to a legitimate public IP (passing private-CIDR SSRF checks), never attach stored server API keys, `Authorization` headers, or cookies to a caller-supplied URL, custom `base_url` (e.g., `/test-key` or connector test endpoints), or cross-origin redirect; only send a stored secret to its pinned, server-saved origin (`SEC-08`, `SEC-02`).

### Unfiltered Entity Serialization & Unbounded Queries (`SEC-11`, `SEC-27`)

- **Tell:** Returning full ORM models directly in JSON responses (`return res.json(user)`, `return user`, `return response()->json($user)`), leaving GraphQL introspection/depth uncapped, or accepting unbounded `?limit=999999` pagination.
- **Why:** Full ORM entities leak password hashes, MFA secrets, internal flags, or PII (`SEC-11`), while unbounded pagination or deeply nested GraphQL queries exhaust server memory (`SEC-27`).
- **Fix:** Serialize responses through explicit output DTOs (`Pydantic response_model`, Go response structs, Laravel `JsonResource`, TypeScript DTO mappers), cap pagination (`min(limit, 100)`), and enforce GraphQL `maxDepth <= 7` with introspection disabled in production (`SEC-11`, `SEC-27`).

### Prototype Pollution in Deep Merges & Dynamic Key Assignment (`SEC-04`)

- **Tell:** Recursively merging untrusted JSON into plain JavaScript objects (`merge(target, req.body)`) or assigning `obj[userKey][subKey] = val` without rejecting prototype keys.
- **Why:** Supplying `{"__proto__": {"isAdmin": true}}` or `constructor.prototype` pollutes `Object.prototype` across the Node.js process, bypassing authorization checks or triggering gadget RCE in template engines (`SEC-04`).
- **Fix:** Validate payloads through strict schemas (`Zod`/`Valibot`), explicitly reject keys `__proto__`, `constructor`, and `prototype` in any merge/patch helper, and use `Object.create(null)` or `Map` for untrusted dynamic dictionaries (`SEC-04`).

### Path Traversal & Zip Slip on File Downloads / Archive Extraction (`SEC-09`, `SEC-01`)

- **Tell:** Reading or streaming files from disk using user-supplied path segments (`path.join(UPLOAD_DIR, req.query.file)`, `send_from_directory` misconfigurations, `readfile($_GET['file'])`), or extracting uploaded `.zip`/`.tar` archives (`zipfile.extractall()`, `tar.extract()`, `unzipper`) without validating every member entry's resolved destination path.
- **Why:** Attackers pass `../../etc/passwd`, symlinked paths, or crafted archive entry names (`../../app/config.js`, **Zip Slip**) to read arbitrary server files or overwrite executable source/config files (`SEC-09`, `SEC-01`).
- **Fix:** Map an opaque database ID/UUID to a server-stored key rather than accepting filenames; when filesystem paths or archive extractions are required, reject symlinks and resolve canonical paths (`const realBase = fs.realpathSync(BASE_DIR); const realTarget = fs.realpathSync(path.resolve(realBase, name));` or for new files resolve `realBase` + parent directory) and verify `realTarget.startsWith(realBase + path.sep)` before reading or writing every file or archive entry (`SEC-09`).

### Unsafe File Uploads & SVG / Image Pipeline RCE (`SEC-09`, `SEC-12`, `SEC-16`)

- **Tell:** Saving uploaded files using the client's original filename (`os.path.join(dir, file.filename)`), trusting `Content-Type` headers, or passing untrusted SVGs into image processors (`sharp`/`librsvg`, `ImageMagick`, `Pillow`).
- **Why:** Client filenames cause `../../` path traversal, unverified `Content-Type` allows stored HTML/SVG XSS, and malicious SVGs can bypass image-optimizer SVG restrictions (`CVE-2026-119347`) or trigger native parser memory corruption/RCE (`CVE-2026-96889` in `sharp`/`librsvg`) and XML entity attacks (`SEC-09`).
- **Fix:** Inspect file magic bytes (`file-type` in Node, `filetype` in Python, `http.DetectContentType` in Go, `finfo_file` in PHP) against a strict raster allowlist (`image/jpeg`, `image/png`, `image/webp`), reject SVG uploads by default, store files under random UUID keys outside the public web root, enforce max byte limits, and serve downloads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` (`SEC-09`, `SEC-16`).

### Unauthenticated WebSockets & Cross-Site Hijacking (`SEC-17`, `SEC-27`)

- **Tell:** WebSocket upgrade handlers that skip `Origin` header validation, accept long-lived JWTs in URL query strings, or omit per-message payload size limits.
- **Why:** Missing `Origin` verification enables Cross-Site WebSocket Hijacking (CSWSH) from malicious websites, query-string tokens leak in reverse-proxy access logs, and uncapped frames cause OOM crashes (`SEC-17`, `SEC-27`).
- **Fix:** Validate `Origin` against an exact allowlist during the HTTP Upgrade handshake, authenticate via `HttpOnly` cookies or single-use short-lived tickets, enforce `maxPayload` caps (`<= 64kb`), and re-check channel/room authorization on subscribe and publish events (`SEC-17`, `SEC-27`).

## Input, API & Upload Checklist

- [ ] SQL, NoSQL, OS subprocess, template (SSTI), and XML/deserialization calls use safe bindings, `safe_load`, and argument arrays (`SEC-01`, `SEC-22`).
- [ ] Outbound URL fetchers reject NUL/non-canonical IPs, block private/metadata CIDRs at dial/`undici` lookup time, re-validate redirects, and never send stored server credentials to caller-supplied URLs/`base_url`s (`SEC-08`).
- [ ] API responses use explicit output DTOs and cap pagination at `<= 100` (`SEC-11`, `SEC-27`).
- [ ] Dynamic object merges/maps reject `__proto__`, `constructor`, and `prototype` (`SEC-04`).
- [ ] File downloads and archive extractions canonicalize every path (`realpath` + base prefix, preventing Zip Slip) and uploads verify magic bytes, reject SVGs, and use UUID keys (`SEC-09`, `SEC-16`).
- [ ] WebSockets validate `Origin`, authenticate at handshake, and cap frame payload size (`SEC-17`, `SEC-27`).
