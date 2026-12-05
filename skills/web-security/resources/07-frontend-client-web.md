# web-security-frontend-web

> Browser Web Security: Rules for AI Coding Agents. Client-Side & Full-Stack Web Hygiene Module (`WEB-01` to `WEB-07`, OWASP ASVS 5.0)
> Part of `sevia` (`web-security`) v1.0.0. Read together with `SKILL.md` (the core).

**Activation Condition:** Load this module **only** when the inspected project includes browser UI code (`React`, `Vue`, `Svelte`, `Next.js` client components, or `HTML/JS`). It provides full remediation patterns for the Conditional Browser Web Pack (`WEB-01` to `WEB-07`, aligned with OWASP ASVS 5.0 V3) and links back to supporting server controls (`SEC-03`, `SEC-11`, `SEC-15`, `SEC-26`).

## Patterns

### DOM XSS & Unsafe HTML / URL Sinks (`WEB-01`)

- **Tell:** Rendering untrusted user or LLM content via `dangerouslySetInnerHTML`, Vue `v-html`, Svelte `{@html}`, raw `innerHTML`, or `document.write`, or binding user-supplied strings directly to `<a href={userUrl}>` / `src`.
- **Why:** Attackers inject `<script>` tags, `onerror` handlers, or `javascript:` / `data:` URIs to execute arbitrary code inside the victim's browser origin (`WEB-01`).
- **Fix:** Rely on framework auto-escaping (`{text}`), sanitize unavoidable rich HTML with `DOMPurify.sanitize(html)` using a strict tag allowlist, and validate dynamic URLs against `https:` / `http:` / `mailto:` or strict relative paths (`WEB-01`).

### Sensitive Auth Tokens in `localStorage` / `sessionStorage` (`WEB-02`, `SEC-26`)

- **Tell:** Storing long-lived session tokens, refresh tokens, or API keys in `localStorage` or `sessionStorage` where any JavaScript on the page can read them.
- **Why:** A single XSS flaw or compromised third-party analytics/NPM script exfiltrates every stored token across active users (`WEB-02`).
- **Fix:** Store session tokens in server-set `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`) cookies (BFF pattern), keeping only non-sensitive UI preferences in browser storage (`WEB-02`, `SEC-26`).

### Weak CSP & Clickjacking / Framing Exposure (`WEB-03`)

- **Tell:** Omitting `Content-Security-Policy`, shipping `'unsafe-inline'` or `'unsafe-eval'` in `script-src`, leaving `object-src`/`base-uri` unrestricted, or omitting `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- **Why:** Permissive CSP allows inline script execution after HTML injection, while missing framing defenses let attackers embed sensitive UI inside invisible iframes for clickjacking (`WEB-03`).
- **Fix:** Enforce a strict `Content-Security-Policy` with per-request CSPRNG nonces or hashes for scripts, `object-src 'none'`, `base-uri 'self'`, and `frame-ancestors 'none'` (or an explicit trusted origin allowlist) paired with `X-Frame-Options: DENY` (`WEB-03`).

### Cross-Site Request Forgery (CSRF) on Cookie-Authenticated Mutations (`WEB-04`, `SEC-15`, `SEC-26`)

- **Tell:** State-changing backend endpoints (`POST`/`PUT`/`DELETE`) authenticated via cookies that neither enforce `SameSite=Lax`/`Strict` + anti-CSRF tokens nor validate `Origin`/`Sec-Fetch-Site` headers, or pair permissive CORS with `credentials: true`.
- **Why:** A malicious site can forge cross-origin form submissions or `fetch` requests carrying the victim's session cookies (`WEB-04`, `SEC-15`).
- **Fix:** Enforce `SameSite=Lax` or `Strict` on session cookies, require an anti-CSRF synchronizer token or strict `Origin` / `Sec-Fetch-Site` verification, and lock CORS to exact trusted origins (`WEB-04`, `SEC-15`, `SEC-26`).

### Unvalidated Cross-Window `postMessage` (`WEB-05`)

- **Tell:** Listening to `window.addEventListener('message', ...)` without checking `event.origin` and payload schema, or calling `window.postMessage(secret, '*')` with a wildcard target origin.
- **Why:** Any cross-origin iframe or popup can send forged `postMessage` payloads to trigger privileged UI actions or intercept sensitive messages (`WEB-05`).
- **Fix:** Check `if (event.origin !== EXPECTED_ORIGIN) return;` and validate `event.data` with a strict schema before handling, and always specify the exact `targetOrigin` when calling `postMessage` (`WEB-05`).

### Open Redirects & Backslash Normalization (`WEB-06`)

- **Tell:** Redirecting users after login via `window.location.href = params.get('redirect')` (or server `returnTo`/`next`) with weak checks (`startsWith('/') && !startsWith('//')` that still allow `/\evil.com`).
- **Why:** Attackers abuse open redirects (including backslash `/\evil.com` browser normalization) in phishing and OAuth callback chains (`WEB-06`).
- **Fix:** Restrict redirect targets to strict relative same-origin paths (`/^\/(?![\/\\])/.test(redirect)` or verifying `new URL(redirect, window.location.origin).origin === window.location.origin`) or an explicit server-side origin allowlist (`WEB-06`).

### Unpinned Third-Party Scripts, RSC Leaks & UI-Only Access Checks (`WEB-07`, `SEC-03`, `SEC-11`)

- **Tell:** Loading external CDN scripts/styles without Subresource Integrity (`integrity="sha384-..."`), shipping public production source maps for proprietary client logic, passing full DB objects into `"use client"` props (`<Dashboard user={fullDbUser} />`), or hiding admin buttons purely in UI conditionals without backend checks.
- **Why:** Compromised CDNs inject arbitrary JS (`WEB-07`), full Server Component props serialize into Next.js RSC Flight payloads and `__NEXT_DATA__` (`SEC-11`), and UI-only hiding does not stop direct API or Server Action calls (`SEC-03`).
- **Fix:** Pin third-party CDN assets with `integrity` + `crossorigin="anonymous"`, disable public production source maps when shipping proprietary code, pass minimal view-model DTOs to client components, and enforce authorization on every backend endpoint, Server Action, and database policy (`WEB-07`, `SEC-03`, `SEC-11`).

## Frontend Web Hygiene Checklist

- [ ] Untrusted HTML/URLs are escaped or sanitized (`DOMPurify` + `https:`/`http:`/`mailto:` allowlist) (`WEB-01`).
- [ ] Session tokens live in `HttpOnly`, `Secure`, `SameSite` cookies rather than `localStorage`/`sessionStorage` (`WEB-02`).
- [ ] Strict CSP enforces nonces/hashes (no `'unsafe-inline'`/`'unsafe-eval'`), `object-src 'none'`, `base-uri 'self'`, and `frame-ancestors 'none'` + `X-Frame-Options: DENY` (`WEB-03`).
- [ ] Cookie-authenticated mutations enforce `SameSite`, CSRF tokens or `Origin`/`Sec-Fetch-Site`, and exact CORS origins (`WEB-04`, `SEC-15`).
- [ ] `postMessage` handlers verify exact `event.origin` and schemas; outgoing calls never use `'*'` (`WEB-05`).
- [ ] Redirect targets block `//` and `/\` bypasses via strict same-origin or allowlist validation (`WEB-06`).
- [ ] External CDN assets use SRI, RSC/client props use minimal DTOs, and authorization is enforced server-side (`WEB-07`, `SEC-03`, `SEC-11`).
