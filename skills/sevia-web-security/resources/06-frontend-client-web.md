# Browser & Client-Side Web Security

> Conditional frontend resource for [`sevia-web-security/SKILL.md`](../SKILL.md) (`WEB-01` to `WEB-07`, paired with `SEC-03`, `SEC-04`, `SEC-11`, `SEC-15`, `SEC-26`, `SEC-29`; **OWASP ASVS 5.0 V3**).

**Activation Condition:** Load this module **only** when the inspected project includes browser UI code (`React`, `Vue`, `Svelte`, `Angular`, `Next.js` client components, or vanilla `HTML/JS`). Keep controls framework-neutral here; for Next.js RSC/Edge/Supabase specifics, pair with `resources/stacks/baas-nextjs-payments.md`.

## Browser Web Security Control Matrix (OWASP ASVS 5.0 V3)

| Surface | Rule / ASVS | Mandatory Baseline Control |
| :--- | :---: | :--- |
| **DOM XSS, mXSS & Trusted Types** | `WEB-01` / V3.2 | Prefer `textContent`/framework escaping; sanitize rich HTML via `element.setHTML()` or `DOMPurify` + `require-trusted-types-for 'script'`; allowlist `https:`/`http:`/`mailto:` URLs |
| **Token Storage & Logout** | `WEB-02` / V3.3 | BFF `__Host-` `HttpOnly; Secure; SameSite=Lax` cookies (no `localStorage` tokens); send `Clear-Site-Data: "cookies", "storage", "cache"` on logout |
| **CSP L3, Progressive Rollout, `Permissions-Policy` & CSS Exfil** | `WEB-03` / V3.4 | Roll out via `Content-Security-Policy-Report-Only` first; enforce per-request template nonce + `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'` + `X-Frame-Options: DENY`, `Permissions-Policy` (`camera=(), microphone=(), geolocation=(), payment=(), usb=()`), tighten `style-src` against CSS exfil |
| **CSRF, Fetch Metadata, COEP & CHIPS** | `WEB-04` / V3.5 | `SameSite=Lax`/`Strict` + HMAC-bound CSRF tokens, `Sec-Fetch-Site` guard (before auth) + `Vary`, `COOP` + `CORP` (+ `COEP` for full isolation), `Partitioned` (CHIPS) only for explicit third-party embeds |
| **DOM Clobbering & CSPT** | `WEB-01`/`04` / V3.2 | Scoped module state (reject `instanceof Element`), block `__proto__`/`constructor`/`prototype`, `encodeURIComponent` + strict ID regex in client `fetch()` paths |
| **`postMessage`, Iframes & Redirects** | `WEB-05`/`06` / V3.5–3.7 | Exact `event.origin` + schema + exact `targetOrigin`; never combine `allow-scripts` + `allow-same-origin`; strict relative/allowlisted redirects; `Referrer-Policy` |
| **Service Workers, SRI & Telemetry** | `WEB-07` / V3.6 | Static SW paths (never cache authenticated APIs), SRI (`sha384-`) on versioned CDN assets, minimal SSR/client DTOs, mask PII in Session Replay / error trackers |

## Patterns

### DOM XSS, Mutation XSS (mXSS), Sanitizer API & Trusted Types (`WEB-01`)

- **Tell:** Rendering untrusted user or LLM content via `dangerouslySetInnerHTML`, Vue `v-html`, Svelte `{@html}`, Angular `bypassSecurityTrustHtml`, raw `innerHTML`, or `document.write`; binding user strings straight to `<a href>`/`src`; using regex HTML sanitizers; re-serializing sanitized DOM nodes back into `innerHTML`; or registering pass-through Trusted Types policies (`createHTML: (s) => s`).
- **Why:** Raw HTML sinks execute `<script>`/`onerror` payloads, `javascript:`/`data:` URIs trigger XSS on click, and re-parsing serialized HTML inside `<svg>`/`<math>` contexts (or nested `<form>` template reassembly in unpatched `DOMPurify` `SAFE_FOR_TEMPLATES`, `CVE-2026-144292`) triggers **Mutation XSS (mXSS)** that turns sanitized markup executable (`WEB-01`, ASVS V3.2).
- **Fix:** Rely on framework text escaping (`{text}`) or `element.textContent`. When rich HTML is unavoidable, use the native **Sanitizer API** (`element.setHTML()` / `Document.parseHTML()`, never re-serializing back to `innerHTML`) with a progressive `DOMPurify` fallback, enforce **Trusted Types** (`require-trusted-types-for 'script'; trusted-types sanitize-html dompurify;`), and validate dynamic URLs against `https:`/`http:`/`mailto:` (`WEB-01`):
  ```ts
  // Progressive HTML sanitization (Sanitizer API -> DOMPurify + Trusted Types) & safe URL check
  import DOMPurify from 'dompurify';

  const ALLOWED_TAGS = ['p', 'b', 'i', 'strong', 'em', 'a', 'code', 'ul', 'li'];
  const ALLOWED_ATTR = ['href', 'class'];

  export function safeRenderHtml(el: Element, untrustedHtml: string): void {
    if ('setHTML' in Element.prototype) {
      (el as Element & { setHTML: (h: string, o?: unknown) => void }).setHTML(untrustedHtml, {
        sanitizer: { elements: ALLOWED_TAGS, attributes: ALLOWED_ATTR },
      });
      return;
    }
    el.innerHTML = DOMPurify.sanitize(untrustedHtml, {
      ALLOWED_TAGS,
      ALLOWED_ATTR,
      ALLOW_DATA_ATTR: false,
      ALLOW_ARIA_ATTR: false,
      RETURN_TRUSTED_TYPE: Boolean(window.trustedTypes), // works under require-trusted-types-for 'script'
    }) as unknown as string;
  }

  export function safeHref(raw: string): string {
    try {
      const u = new URL(raw, window.location.origin);
      return ['https:', 'http:', 'mailto:'].includes(u.protocol) ? u.href : '#';
    } catch {
      return '#';
    }
  }
  ```

### Browser Auth Token Storage & Incomplete Logout Teardown (`WEB-02`, `SEC-26`)

- **Tell:** Storing session JWTs, refresh tokens, or API keys in `localStorage`, `sessionStorage`, or IndexedDB; or implementing logout solely by deleting one cookie while leaving cached private pages, Web Storage, or IndexedDB records intact on shared devices.
- **Why:** Any XSS bug or compromised third-party npm/CDN script immediately reads every token in `localStorage`/`sessionStorage`, and incomplete logout leaves authenticated PII recoverable via browser cache or IndexedDB (`WEB-02`, `SEC-26`).
- **Fix:** Keep session/refresh tokens in server-set `__Host-` `HttpOnly; Secure; SameSite=Lax` (or `Strict`) cookies via a Backend-for-Frontend (BFF) layer, store only non-sensitive UI preferences in browser storage, return `Clear-Site-Data: "cookies", "storage", "cache"` on logout endpoints, and consider **Device Bound Session Credentials (DBSC)** on high-value web apps to bind short-lived session cookies to hardware/TPM-backed device keys against infostealer cookie theft (`WEB-02`, `SEC-26`).

### Strict CSP Level 3, Progressive Rollout, CSS Exfiltration & Clickjacking Defense (`WEB-03`)

- **Tell:** Omitting `Content-Security-Policy`, switching an existing app directly to strict enforcing CSP without a report-only phase (breaking payment/UI widgets), shipping `'unsafe-inline'` or `'unsafe-eval'` in `script-src`, allowing user-injected CSS (`<style>` or arbitrary external stylesheets) on pages holding secrets/CSRF tokens in HTML attributes, relying on broad CDN domain allowlists (`script-src https://cdn.example.com`) without `'strict-dynamic'`, stamping nonces onto already-rendered HTML via regex (`html.replace(/<script/gi, ...)`), omitting `object-src 'none'` / `base-uri 'none'`, or omitting `frame-ancestors` and `X-Frame-Options`.
- **Why:** Broad domain allowlists are bypassed via JSONP or open redirects on the allowed origin; regex-stamping nonces onto post-rendered HTML **stamps your valid nonce onto attacker-injected `<script>` tags**; injected CSS attribute selectors (`input[name="csrf"][value^="a"] { background: url(https://evil/a); }`) and advanced CSS/HTML filter bypasses in rich-text or webmail viewers exfiltrate CSRF tokens and PII without executing JavaScript (**CSS Exfiltration**); missing `base-uri` enables `<base>` hijacking; missing framing controls allow clickjacking (`WEB-03`, ASVS V3.4).
- **Fix:** For existing apps, roll out progressively: ship **`Content-Security-Policy-Report-Only`** paired with `Reporting-Endpoints` first to surface third-party UI/analytics violations before enforcing. Generate a fresh 128-bit CSPRNG nonce per request and pass it strictly into trusted SSR/template tags (or use SHA-256 script hashes for static SPAs), enforce `'strict-dynamic' 'report-sample'` (avoid permissive `'inline-speculation-rules'` when user HTML can appear on the page), `object-src 'none'`, `base-uri 'none'`, `require-trusted-types-for 'script'`, `frame-ancestors 'none'` + `X-Frame-Options: DENY` (omit `X-Frame-Options` only when explicitly allowing a cross-origin `frame-ancestors` partner allowlist), emit a concrete default-deny **`Permissions-Policy`** (`camera=(), microphone=(), geolocation=(), payment=(), usb=()`) disabling unused browser/hardware APIs, restrict `style-src` (no untrusted user stylesheets), and avoid rendering sensitive tokens inside readable HTML attributes when untrusted markup/CSS can coexist (`WEB-03`):
  ```ts
  // Per-request strict CSP Level 3 + Cross-Origin Isolation headers (Express/Node/Edge middleware)
  import { randomBytes } from 'node:crypto';

  export function securityHeadersMiddleware(_req: Request, res: Response, next: () => void) {
    const nonce = randomBytes(16).toString('base64');
    res.locals.cspNonce = nonce; // bind ONLY into trusted server templates, never regex-replace rendered HTML
    res.setHeader('Reporting-Endpoints', 'csp="/api/csp-reports"');
    res.setHeader('Content-Security-Policy', [
      "default-src 'self'",
      `script-src 'nonce-${nonce}' 'strict-dynamic' 'report-sample'`,
      "style-src 'self'",
      "img-src 'self'",
      "form-action 'self'",
      "object-src 'none'",
      "base-uri 'none'",
      "frame-ancestors 'none'",
      "require-trusted-types-for 'script'",
      'trusted-types sanitize-html dompurify',
      'report-to csp',
    ].join('; '));
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups'); // use 'same-origin' if no OAuth popups
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  }
  ```

### CSRF, Cookie Tossing, Fetch Metadata (`Sec-Fetch-Site`) & XS-Leaks (`WEB-04`, `SEC-15`, `SEC-26`)

- **Tell:** Cookie-authenticated state-changing endpoints (`POST`/`PUT`/`DELETE`) relying solely on unauthenticated double-submit cookies (bypassable via subdomain cookie tossing) or omitting `SameSite` + CSRF tokens/`Origin`/`Sec-Fetch-Site` verification; pairing `Access-Control-Allow-Credentials: true` with reflected/wildcard `Origin`; or serving sensitive endpoints without `COOP`/`CORP` and Fetch Metadata isolation.
- **Why:** Malicious websites forge cross-origin form/fetch mutations using the victim's cookies (`WEB-04`), compromised subdomains toss forged double-submit cookies, state-changing `GET` routes or unconstrained **Speculation Rules** (`<script type="speculationrules">` / `Speculation-Rules` header) trigger unwanted side effects during background prerendering, and **XS-Leaks** infer private state (login status, search counts, response sizes) via cross-origin timing, ETag/redirect behavior, error events, or `window.opener` references (`WEB-04`, `SEC-15`, ASVS V3.5).
- **Fix:** Pair `SameSite=Lax`/`Strict` (`__Host-` prefix) with HMAC-session-bound anti-CSRF tokens, keep `GET` strictly idempotent and scope any **Speculation Rules** exclusively to safe read-only routes, set `COOP` + `CORP: same-origin` on private responses (adding **`Cross-Origin-Embedder-Policy: require-corp`** or `credentialless` alongside `COOP: same-origin` when full Cross-Origin Isolation / `SharedArrayBuffer` protection is required), lock CORS to exact origins (and never rely on browser **Local Network Access (LNA)** prompts alone to protect loopback/LAN services), use **`Partitioned` cookies (CHIPS)** (`Secure; Path=/; SameSite=None; Partitioned`, scoped per top-level site) only for intentional cross-site embeds while keeping primary auth cookies first-party `__Host-`, and enforce a **Fetch Metadata** (`Sec-Fetch-Site`) guard **before** auth/DB lookups (adding `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site` and dropping `same-site` if untrusted subdomains exist) (`WEB-04`, `SEC-15`):
  ```ts
  // Fetch Metadata resource isolation & CSRF guard (run BEFORE auth checks to avoid timing XS-Leaks)
  export function fetchMetadataGuard(req: Request, res: Response, next: () => void) {
    res.append('Vary', 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site'); // append so CORS Vary: Origin is preserved
    const site = req.headers['sec-fetch-site'];
    const mode = req.headers['sec-fetch-mode'];
    const dest = req.headers['sec-fetch-dest'];
    if (!site || site === 'same-origin' || site === 'none') return next(); // omit 'same-site' if untrusted subdomains exist
    if (site === 'cross-site' && mode === 'navigate' && req.method === 'GET' && !['object', 'embed'].includes(String(dest))) {
      return next(); // allow normal top-level cross-site link navigation
    }
    return res.status(403).json({ error: 'CROSS_SITE_REQUEST_BLOCKED' });
  }
  ```

### DOM Clobbering, Client-Side Prototype Pollution & Client-Side Path Traversal (`WEB-01`, `WEB-04`, `SEC-04`)

- **Tell:** Reading fallback globals like `window.APP_CONFIG?.apiBase` where user-supplied HTML (`<form id="APP_CONFIG"><input name="apiBase">`) can clobber `window`/`document` properties; merging untrusted URL query strings (`?__proto__[src]=...`) into plain client objects; or interpolating untrusted route/query parameters directly into client API calls (`fetch(\`/api/users/${userId}/profile\`)`).
- **Why:** **DOM Clobbering** replaces expected JS config objects with attacker HTML elements to hijack script/API URLs; **Client-Side Prototype Pollution** triggers built-in browser/library gadgets into DOM XSS; and **Client-Side Path Traversal (CSPT / CSPT2CSRF)** feeds `../admin/delete` into client `fetch()` so the victim's own browser sends an authenticated same-origin mutation carrying cookies and auto-attached CSRF headers (`WEB-01`, `WEB-04`, `SEC-04`).
- **Fix:** Store app configuration in ES module closures (never bare `window` lookups; check `!(val instanceof Element)` if reading globals), reject `__proto__`/`constructor`/`prototype` in client query/JSON helpers, and validate + `encodeURIComponent()` every path segment against a strict format regex (e.g., `/^[a-zA-Z0-9_-]{1,64}$/`) before constructing client `fetch()` URLs (`WEB-01`, `WEB-04`, `SEC-04`).

### Unvalidated `postMessage` & Broken `iframe sandbox` Isolation (`WEB-05`, `WEB-01`)

- **Tell:** Listening to `window.addEventListener('message', ...)` without exact `event.origin` and schema validation, calling `targetWindow.postMessage(secret, '*')`, or embedding untrusted user HTML/previews in `<iframe sandbox="allow-scripts allow-same-origin">` on the main app origin.
- **Why:** Any cross-origin page can forge `postMessage` actions or capture wildcard messages (`WEB-05`). Combining `allow-scripts` with `allow-same-origin` on the same origin **collapses the iframe sandbox** — the untrusted script accesses `top.document`, reads cookies/tokens, and removes its own `sandbox` attribute (`WEB-01`).
- **Fix:** Check exact `event.origin` and payload schema in `message` handlers, specify exact `targetOrigin` on every outgoing `postMessage`, never pair `allow-scripts` + `allow-same-origin` on untrusted same-origin frames, and host untrusted user content/previews on a **separate isolated origin** (e.g., `usercontent.example.net`) (`WEB-05`, `WEB-01`):
  ```ts
  // Strict postMessage receiver + safe same-origin redirect helper
  const TRUSTED_ORIGIN = 'https://app.example.com';

  window.addEventListener('message', (event) => {
    if (event.origin !== TRUSTED_ORIGIN) return;
    if (typeof event.data !== 'object' || event.data === null || event.data.type !== 'THEME_SYNC') return;
    applyTheme(String(event.data.theme));
  });

  export function safeRedirectPath(raw: string | null): string {
    if (!raw || /[\u0000-\u001f\u007f]/.test(raw) || !/^\/(?![/\\])/.test(raw)) return '/dashboard'; // blocks controls (/\t/evil.com), //evil.com, /\evil.com
    try {
      const resolved = new URL(raw, window.location.origin);
      if (resolved.origin !== window.location.origin) return '/dashboard'; // enforces same-origin after WHATWG URL parsing
      if (resolved.pathname.startsWith('//')) return '/dashboard'; // blocks /.//evil.com (normalizes to //evil.com)
      return resolved.pathname + resolved.search + resolved.hash;
    } catch {
      return '/dashboard'; // fails closed on malformed URLs (e.g., /\t/[::1) or opaque "null" origin
    }
  }
  ```

### Open Redirects, Backslash Normalization & `Referer` Secret URL Leakage (`WEB-06`, `WEB-02`, `SEC-29`)

- **Tell:** Redirecting users via `window.location.href = params.get('redirect')` with weak checks (`startsWith('/') && !startsWith('//')` that still permit `/\evil.com`), or placing password-reset, magic-link, or OAuth tokens in URL query parameters on pages that load third-party images/scripts or link externally.
- **Why:** Backslash normalization turns `/\evil.com` into an external redirect in browsers, tab/CR/LF stripping does the same to `/\t/evil.com`, and dot-segment removal turns a same-origin `/.//evil.com` into the protocol-relative pathname `//evil.com` (phishing and OAuth code theft, `WEB-06`), while tokens in URLs leak to third-party domains via the HTTP `Referer` header and persist in browser history (`WEB-02`).
- **Fix:** Reject ASCII control characters, resolve redirect targets inside `try/catch` with `new URL(raw, origin)`, require `url.origin === origin` (or an explicit server-side origin allowlist), and reject any resulting `url.pathname` starting with `//` before re-emitting it as a relative path (a regex such as `/^\/(?![/\\])/` is never sufficient alone); keep sensitive tokens out of query strings (or strip immediately via `history.replaceState` + `POST` consumption) and set `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer` on sensitive token routes) (`WEB-06`, `SEC-29`).

### Service Worker Hijacking & Persistent Cache API Leakage (`WEB-01`, `WEB-02`, `WEB-07`)

- **Tell:** Passing user-influenced URLs/query parameters into `navigator.serviceWorker.register()` or `importScripts()`, allowing open redirects or JSONP endpoints under the same origin to serve JS as a Service Worker script, or caching authenticated JSON/HTML responses in the browser Cache API without clearing them on logout.
- **Why:** A single transient XSS or SW registration gadget installs a **persistent Service Worker** that intercepts all future requests and serves poisoned caches even after the original XSS is fixed; cached authenticated responses in Cache API also outlive cookie deletion on shared devices (`WEB-01`, `WEB-02`).
- **Fix:** Register Service Workers strictly from a hardcoded same-origin static asset with minimal `scope` (never accept dynamic SW URLs or `importScripts()` targets), exclude authenticated/PII endpoints from Cache API storage, serve all non-SW endpoints with `X-Content-Type-Options: nosniff` and strict `Content-Type`, and emit `Clear-Site-Data: "cookies", "storage", "cache"` on logout (`WEB-01`, `WEB-02`, `SEC-29`).

### Third-Party Scripts (Magecart), SRI, RSC/Hydration Leaks & Session Replay Masking (`WEB-07`, `SEC-03`, `SEC-11`)

- **Tell:** Loading versioned CDN scripts/styles without Subresource Integrity (`integrity="sha384-..."` + `crossorigin="anonymous"`), loading third-party marketing/analytics/chat/tag-manager scripts on payment, checkout, or authentication routes (including pages hosting payment iframes), shipping public production source maps for proprietary apps, passing full DB objects into client hydration props (`<Dashboard user={fullDbUser} />`), hiding admin controls purely in UI conditionals, or running Session Replay / APM tools (PostHog, FullStory, Sentry) without masking inputs and PII.
- **Why:** Compromised CDNs or third-party scripts steal card data and credentials directly from the DOM (**Magecart** / e-skimming) and violate **PCI-DSS v4.0.1** script-integrity expectations (`6.4.3` script authorization/inventory/integrity, `11.6.1` header/page tamper detection, and SAQ A script-safety eligibility); full server objects serialize into HTML hydration payloads (`__NEXT_DATA__` / RSC Flight, `SEC-11`); UI-only hiding never stops direct API/Action calls (`SEC-03`); unmasked Session Replay records passwords, OTPs, and PII into third-party SaaS dashboards (`WEB-07`).
- **Fix:** Pin versioned external CDN assets with `integrity` + `crossorigin="anonymous"`, enforce a strict ban on third-party marketing/analytics/chat/tag-manager scripts across all payment and credential routes (isolate unavoidable widgets in separate-origin sandboxed iframes, maintain an authorized script inventory + header/DOM tamper alerting per PCI-DSS v4.0.1 `6.4.3`/`11.6.1`, and pair with `resources/domains/ecommerce-anti-abuse.md` on checkout flows), disable public prod source maps for proprietary code, pass minimal view-model DTOs to client components, mask sensitive fields/selectors in Session Replay & error trackers by default, and enforce every authorization check server-side (`WEB-07`, `SEC-03`, `SEC-11`).

## Frontend Web Hygiene Checklist

- [ ] Untrusted HTML uses framework text escaping, `element.setHTML()`, or `DOMPurify` + Trusted Types (`require-trusted-types-for 'script'`), and dynamic URLs allowlist `https:`/`http:`/`mailto:` (`WEB-01`).
- [ ] Session/refresh tokens live in `__Host-` `HttpOnly; Secure; SameSite` cookies (never `localStorage`/`sessionStorage`), and logout sends `Clear-Site-Data: "cookies", "storage", "cache"` (`WEB-02`, `SEC-26`).
- [ ] Strict CSP Level 3 rolls out via `Content-Security-Policy-Report-Only` + `Reporting-Endpoints` before enforcing per-request template nonces (never regex-stamped) + `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, tightened `style-src` (blocking CSS exfiltration), default-deny `Permissions-Policy` (`camera=(), microphone=(), geolocation=(), payment=(), usb=()`), and `frame-ancestors 'none'` + `X-Frame-Options: DENY` (`WEB-03`).
- [ ] Cookie-authenticated mutations enforce `SameSite`, HMAC-bound CSRF tokens, exact CORS origins, `COOP`/`CORP` (+ `COEP` where full Cross-Origin Isolation is needed), `Partitioned` (CHIPS) only for explicit third-party embeds, and a pre-auth Fetch Metadata (`Sec-Fetch-Site`) guard with `Vary` (`WEB-04`, `SEC-15`).
- [ ] Client state avoids DOM-clobberable globals, client parsers block `__proto__`/`constructor`/`prototype`, and client `fetch()` path parameters are regex-validated and `encodeURIComponent`-encoded against CSPT (`WEB-01`, `WEB-04`, `SEC-04`).
- [ ] `postMessage` handlers verify exact `event.origin` and schemas (never `'*'`), and untrusted iframes never combine `allow-scripts` + `allow-same-origin` on the main origin (`WEB-05`, `WEB-01`).
- [ ] Redirect targets reject control chars and block `//`, `/\`, `/\t/`, and `/.//` bypasses via `try/catch` `new URL()` origin checks plus a `//` check on any re-emitted pathname, tokens stay out of query strings, and `Referrer-Policy` prevents cross-origin leakage (`WEB-06`, `SEC-29`).
- [ ] Service Workers register only hardcoded static same-origin scripts and never cache authenticated API/PII responses across logout (`WEB-01`, `WEB-02`).
- [ ] Versioned CDN assets use SRI, auth and payment/checkout routes ban third-party marketing/analytics/tag-manager scripts with script inventory and tamper monitoring (`PCI-DSS 4.0.1 6.4.3`/`11.6.1`), SSR/RSC client props use minimal DTOs, Session Replay masks PII/secrets, and authorization is enforced server-side (`WEB-07`, `SEC-03`, `SEC-11`).
