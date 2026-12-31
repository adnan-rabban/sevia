# Vite & JS SSR Meta-Frameworks Security (Astro, Nuxt/Nitro/H3, SvelteKit, React Router/Remix, TanStack Start, SolidStart, Qwik)

> Conditional stack pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (`SEC-01`, `SEC-02`, `SEC-03`, `SEC-04`, `SEC-08`, `SEC-09`, `SEC-11`, `SEC-12`, `SEC-14`, `SEC-15`, `SEC-27`, `SEC-31`, `SEC-35`, `WEB-01`, `WEB-04`, `WEB-06`).

**Activation Condition:** Load this module **only** when the project uses Vite or a Vite-based SSR meta-framework (`Astro`, `Nuxt` / `Nitro` / `H3`, `SvelteKit`, `React Router` / `Remix`, `TanStack Start`, `SolidStart`, or `Qwik City`). Verify exact patched package versions via live lockfile audits (`npm audit --json` or `pnpm audit --json`, `SEC-12`) alongside Node.js runtime floors in `baselines.json`. Pair with [`06-frontend-client-web.md`](../06-frontend-client-web.md) when browser UI components are in scope.

## Patterns

### Public Server Functions, Form Actions & RPC Endpoints (`SEC-03`, `SEC-04`, `WEB-04`)

- **Tell:** Writing TanStack Start `createServerFn()`, Qwik City `server$()` / `routeAction$()`, SolidStart `"use server"` functions, Astro `defineAction()`, SvelteKit `export const actions` or Remote Functions (`*.remote.ts`: `query`/`form`/`command`), React Router / Remix `action` exports, or Nuxt / Nitro / H3 `defineEventHandler()` handlers that omit inside-handler session verification, trust a caller-supplied `userId`/`tenantId` or spoofable `getRequestEvent().url`/`params` in SvelteKit `form`/`command`, skip strict schema validation (`Zod` / `Valibot` / Standard Schema), configure framework cookie sessions (`createCookieSessionStorage`, H3 `useSession`) with hardcoded/fallback signing secrets or missing `httpOnly`/`secure`/`sameSite`, or run unpatched server-function / RSC pipelines.
- **Why:** Compiler-extracted server functions (`createServerFn`, `server$`, `"use server"`, SvelteKit `*.remote.ts` mounted under `/_app/remote/...`) and framework `actions` compile into **publicly reachable HTTP RPC endpoints** invocable directly via `curl` without rendering any UI — and SvelteKit remote functions bypass `/admin` `handle` pathname prefix guards while `getRequestEvent().url`/`params` reflect client-supplied page URLs (`SEC-03`). Unvalidated arguments enable BOLA/mass assignment (`SEC-04`); unpatched Qwik `server$` deserialization allowed unauthenticated RCE via `importSymbol` `require()` fallback (`CVE-2026-27971`), unpatched TanStack Start server-function URL error pipelines allowed reflected XSS (`CVE-2026-102989`), unpatched H3 body limits were bypassable via spoofed `Content-Length` headers (`GHSA-pcqq-8h5m-8gmc`, `SEC-27`), and unpatched React Router RSC mode executed server actions before emitting a `400` CSRF rejection (`GHSA-qwww-vcr4-c8h2`), alongside React Flight deserialization RCE in unpatched RSC pipelines (`CVE-2025-55182`, `CVE-2026-126187`). Weak or fallback signing secrets in `createCookieSessionStorage` / `useSession` enable trivial session forgery (`SEC-02`).
- **Fix:** Authenticate the caller from a verified server session cookie/token (`locals`) inside **every** server function, remote function (`*.remote.ts`), action, and H3 event handler, never drive authorization from client-supplied `getRequestEvent().url`/`params`, sign framework cookie sessions exclusively with high-entropy env secrets (`>= 32` bytes, no fallback literals) and `httpOnly: true`, `secure: true`, `sameSite: 'lax'` (`SEC-02`), validate inputs with a strict allowlist schema, bind `user_id`/`tenant_id` predicates inside the DAL query (`SEC-03`, `SEC-04`), and keep server-function runtimes patched via `npm audit` (`SEC-12`):
  ```ts
  // TanStack Start createServerFn / Astro defineAction / SvelteKit action pattern: authn + Zod + DAL BOLA check
  import { createServerFn } from '@tanstack/react-start';
  import { z } from 'zod';
  import { requireVerifiedSession } from '~/server/auth.server';
  import { db } from '~/server/db.server';

  const ArchiveDocInput = z.object({ docId: z.string().uuid() }).strict();

  export const archiveDocument = createServerFn({ method: 'POST' })
    .validator(ArchiveDocInput)
    .handler(async ({ data }) => {
      const session = await requireVerifiedSession(); // never trust client-sent userId
      const updated = await db.query(
        'UPDATE documents SET archived = TRUE WHERE id = $1 AND tenant_id = $2 RETURNING id',
        [data.docId, session.tenantId]
      );
      if (updated.rowCount === 0) throw new Error('Not found or unauthorized');
      return { id: data.docId, archived: true };
    });
  ```

### Route-Rule & Middleware Path/Case-Normalization Authz Bypasses (`SEC-03`, `SEC-15`)

- **Tell:** Relying exclusively on Nuxt/Nitro `routeRules` path globs (or `routeRules: { '/api/**': { proxy: ... } }` upstream proxies), Astro `onRequest` middleware URL prefix checks, or SvelteKit `reroute` / `handle` pathname prefixes (`event.url.pathname.startsWith('/admin')`) as the sole authorization gate without enforcing auth inside the target `load`/`loader`/`defineEventHandler` and DAL.
- **Why:** Path decoding, case-sensitivity mismatches, untrusted `Host` headers, trailing slashes, and rewrite canonicalization drift between edge/router matchers and file-based route resolvers regularly bypass middleware-only guards — demonstrated by Astro authorization bypasses via decode-iteration/rewrite canonicalization mismatch, middleware `next()` rewrites, trailing-slash action names, double-encoded action names, and base-path stripping (`CVE-2026-59731` / `GHSA-vj59-8hwv-xxmv`, `GHSA-3285-4h5r-3q5x`, `CVE-2026-84376`, `GHSA-v2f4-925c-4gpg`, `GHSA-gpc7-gg9f-5q7r`), Nuxt/Nitro `routeRules` & `appMiddleware` bypasses on mixed-case and percent-encoded paths (`CVE-2026-114132` / `GHSA-vjh5-4x84-xrqp`, `CVE-2026-114131`, `CVE-2026-71315`, `CVE-2026-53721` / `GHSA-mm7m-92g8-7m47`), Nitro `routeRules` proxy `/**` scope bypasses via `%2F` path traversal (`CVE-2026-44373`), and H3 `FastURL` untrusted `Host`-header middleware auth bypasses (`CVE-2026-33131`) (`SEC-03`, `SEC-08`).
- **Fix:** Treat `routeRules`, Astro `onRequest`, and SvelteKit `handle` hooks strictly as defense-in-depth routing/header layers; enforce authentication and tenant/owner predicates inside every server loader, action, API event handler, and DAL method (`SEC-03`), validate `Host` headers at the ingress proxy, avoid wildcard `routeRules` proxies to privileged internal services without strict upstream path pinning (`SEC-08`), and keep `astro`, `nuxt`, `nitropack`, `h3`, `@sveltejs/kit`, and `react-router` patched via `npm audit` (`SEC-12`).

### SSR Loader Serialization, Credential-Forwarding `fetch`, Payload Cache Leaks & Server-Only Env Guards (`SEC-11`, `SEC-35`, `SEC-04`, `SEC-08`)

- **Tell:** Returning raw ORM/database user rows from SvelteKit `load()`, React Router / Remix `loader()`, Qwik `routeLoader$()`, or Nuxt `useAsyncData()` / `defineEventHandler()`; passing user-controlled URLs into SvelteKit `event.fetch()` or Nuxt `$fetch()`; enabling shared SSR payload caching on authenticated pages; placing server secrets under `VITE_*`, `PUBLIC_*`, widened Vite `envPrefix` / `define:`, or `nuxt.config` `runtimeConfig.public`; customizing `appRoot` outside `src/` or co-locating API handlers inside page route files on unpatched SolidStart (`GHSA-fxxf-9hv3-rpxr`, `GHSA-5xr8-2x47-7vmj`); or importing server secret modules without framework server-only boundaries.
- **Why:** Every value returned from an SSR loader is serialized directly into the public HTML hydration stream (`__NUXT__`, SvelteKit `data`, Remix/React Router `turbo-stream`, Qwik `qwik/json`, `SEC-11`). SvelteKit `event.fetch()` and Nuxt `$fetch()` automatically forward inbound `Cookie` / `Authorization` headers on relative/internal requests — passing caller-supplied URLs into them chains SSRF with credential leakage (`SEC-08`, `SEC-02`). Misconfigured or unpatched SSR payload caches and missing `Vary: Accept` headers leak authenticated user data or poison shared caches across sessions (`CVE-2026-71316` / `GHSA-wm8w-6qjm-cv43` in Nuxt, `GHSA-4f37-qxr7-j52m` in SvelteKit), while widened Vite `envPrefix`/`define:` entries or unpatched build-time server-import guards inline server secrets or server handlers into browser bundles (`CVE-2026-128118` in SvelteKit; `GHSA-fxxf-9hv3-rpxr` / `GHSA-5xr8-2x47-7vmj` in SolidStart) (`SEC-04`, `SEC-35`).
- **Fix:** Isolate secrets in SvelteKit `$env/static/private` (`src/lib/server/`), Astro `astro:env/server`, Nuxt server-only `runtimeConfig` (outside `public`), or `.server.ts` modules (TanStack Start / React Router / SolidStart, keeping API handlers separate from page route files), keep Vite `envPrefix` restricted to public prefixes (never inlining secrets via `define:`), never pass user-controlled URLs into credential-forwarding `event.fetch()` / `$fetch()` (use a connect-time IP-pinned outbound client with zero forwarded session cookies, `SEC-08`), project minimal DTOs in loaders, and emit `Cache-Control: private, no-store` on personalized SSR responses (`SEC-04`, `SEC-11`, `SEC-35`):
  ```ts
  // SvelteKit +page.server.ts (applies equally to React Router loader() & Qwik routeLoader$())
  import { env } from '$env/dynamic/private'; // never PUBLIC_* or VITE_* for secrets
  import { error } from '@sveltejs/kit';
  import type { PageServerLoad } from './$types';

  export const load: PageServerLoad = async ({ locals, setHeaders, params }) => {
    if (!locals.user) error(401, 'Unauthorized');
    setHeaders({ 'Cache-Control': 'private, no-store' }); // block shared CDN/payload cache leaks
    const row = await fetchAccountFromInternalApi(params.accountId, locals.user.id, env.INTERNAL_API_KEY);
    if (!row) error(404, 'Not found');
    // Return minimal view DTO — never return passwordHash, stripeCustomerSecret, or internal tokens
    return { account: { id: row.id, displayName: row.displayName, plan: row.plan } };
  };
  ```

### CSRF Origin Guards, Adapter Proxy Headers & Navigation Open Redirects (`WEB-04`, `SEC-15`, `WEB-06`)

- **Tell:** Disabling built-in CSRF origin checks (`csrf: { checkOrigin: false }` in SvelteKit v2, `csrf: { trustedOrigins: ['*'] }` in SvelteKit v2/v3, or `security: { checkOrigin: false }` in `astro.config.*`), running SvelteKit `adapter-node` without pinning `ORIGIN` / `HOST_HEADER`, running `@astrojs/node` without configuring `security.allowedDomains`, or passing user query strings straight into framework `redirect()`, `<Link>`, or `useNavigate()`.
- **Why:** Turning off `checkOrigin` or setting `trustedOrigins: ['*']` (or misordering composable pipelines such as `astro/hono`, `CVE-2026-73423`) strips CSRF protection from every cookie-authenticated form action and SSR POST endpoint, while cross-scheme `Origin` validation bugs bypassed CSRF checks in unpatched React Router (`CVE-2026-139999`) (`WEB-04`). Unconstrained `X-Forwarded-Host` / `X-Forwarded-Proto` headers let attackers poison inferred `url.origin` for password-reset links and bypass origin checks (`SEC-15`). Unpatched protocol-relative, tab-character, and backslash navigation inputs also caused SSR cross-origin script execution and open redirects in SvelteKit (`CVE-2026-128116` / `GHSA-rqp5-r3wg-vg35`, `CVE-2026-114060` / `GHSA-pfhg-q3qv-9q6r`) and React Router (`CVE-2026-139997`, `CVE-2026-53668` / `GHSA-jjmj-jmhj-qwj2`, `CVE-2026-53669` / `GHSA-wrjc-x8rr-h8h6`) (`WEB-06`).
- **Fix:** Keep `security.checkOrigin: true` and explicit `security.allowedDomains` in Astro; in SvelteKit, never disable CSRF (`checkOrigin` was removed in SvelteKit 3 where CSRF is always on — configure exact origins in `csrf.trustedOrigins` inside `vite.config.js` `sveltekit(...)`, never `['*']`), pin canonical `ORIGIN` in SvelteKit `adapter-node` deployments (trusting `X-Forwarded-*` only when stripped/overwritten by your ingress proxy, `SEC-15`), and validate redirect targets with `new URL(raw, canonicalOrigin)` requiring exact origin match and rejecting `//` pathnames (`WEB-04`, `WEB-06`):
  ```ts
  // astro.config.mjs — enforce CSRF Origin checks + explicit allowedDomains for Host/X-Forwarded-* validation
  import { defineConfig } from 'astro/config';
  import node from '@astrojs/node';

  export default defineConfig({
    output: 'server',
    adapter: node({ mode: 'standalone' }),
    security: {
      checkOrigin: true, // NEVER set false on cookie-authenticated SSR apps
      allowedDomains: [{ hostname: 'app.example.com', protocol: 'https' }],
    },
  });
  ```

### Raw HTML Directives, Head/Island Injection & Stream Deserialization (`WEB-01`, `SEC-01`, `SEC-04`)

- **Tell:** Binding untrusted Markdown, CMS fields, or query values into Astro `set:html={...}`, Svelte `{@html ...}`, Vue/Nuxt `v-html`, Qwik `dangerouslySetInnerHTML`, or unvalidated `<head>` / meta-refresh / View Transition attributes (`useHead` instead of sanitized `useHeadSafe` on patched Nuxt).
- **Why:** Framework raw-HTML directives bypass template auto-escaping and execute stored/reflected XSS (`WEB-01`). Unpatched server-island prop handlers, head/transition helpers, and SSR stream deserializers (`seroval`, `turbo-stream`, SvelteKit remote forms) also yield RCE, XSS, or DoS gadgets — including Nuxt Server Island runtime template injection RCE and unauthorized component instantiation (`CVE-2026-71320`, `CVE-2026-71318`), `seroval` Promise thenable deserialization RCE, typed-array constructor code injection, and array-length DoS (`CVE-2026-104846`, `CVE-2026-116583` / `GHSA-f86p-h4j2-7qgj`, `CVE-2026-23957` affecting SolidStart/Astro/TanStack), SvelteKit prerender breakout XSS and remote form CPU exhaustion (`CVE-2026-114061` / `GHSA-27mw-82g8-phjj`, `CVE-2026-82261`), Nuxt `useHeadSafe` and `<NoScript>` XSS (`CVE-2026-114133` / `GHSA-xfq5-w38q-pc2x`, `CVE-2026-56317` / `GHSA-m3q2-p4fw-w38m`), Astro View Transitions / JSX / MDX XSS (`CVE-2026-114127` / `GHSA-mpr7-6m5w-76rw`, `CVE-2026-114128`, `CVE-2026-73422`, `GHSA-r7x2-725f-h4m9`), and React Router meta-refresh / `RSCErrorHandler` XSS, `deserializeErrors` constructor injection, and `turbo-stream` prototype pollution / single-fetch DoS (`CVE-2026-139994` / `GHSA-mjj8-rxh9-q8f5`, `CVE-2026-53667` / `GHSA-h8fp-f39c-q6mh`, `CVE-2026-53666`, `CVE-2026-139996` / `GHSA-qhgm-jj2j-75wj`, `CVE-2026-34077` / `GHSA-rxv8-25v2-qmq8`).
- **Fix:** Prefer default escaped template expressions (`{value}` / `{{ value }}`). When rich HTML is strictly required in SSR templates, sanitize server-side with a strict tag/attribute allowlist (`isomorphic-dompurify` / `sanitize-html` with `https:`/`http:`/`mailto:` URL scheme checks) before passing to `set:html`, `{@html}`, or `v-html`, never pass untrusted input into raw `useHead()` script/style/meta tags, and keep framework packages current via `npm audit` (`WEB-01`, `SEC-12`).

### Vite Dev Server Network Exposure (`--host`), `server.fs` Traversal & Asset Endpoints (`SEC-09`, `SEC-14`, `SEC-31`)

- **Tell:** Running `vite --host` (`0.0.0.0`) or setting `server: { host: true, cors: true, fs: { strict: false } }` on developer workstations, shared runners, or production containers; exposing dev-only middleware (`/__open-in-editor`, `/.well-known/appspecific/com.chrome.devtools.json`); or serving unpatched `@astrojs/node` image optimization endpoints.
- **Why:** Vite's dev server and framework DevTools are not hardened production HTTP servers: `server.cors: true` allows any open browser tab to read local dev modules/secrets or hijack HMR WebSockets, while actively exploited network-exposed Vite dev server RCE (`CVE-2026-140097`, CISA KEV), unauthenticated `@nuxt/devtools` RPC command execution (`CVE-2026-71319`), repeated `server.fs.allow` / `server.fs.deny` and `vite preview` bypasses (`CVE-2026-112946` / `GHSA-rq7h-c2jc-7f22`, `CVE-2026-112947` / `GHSA-vfpm-58rq-9qcg`, `CVE-2026-140098` / `GHSA-qppr-rxr4-jjq2`, `CVE-2026-114063`), `launch-editor` CLI flag/Windows RCE and UNC NTLMv2 leaks (`CVE-2026-112944` / `GHSA-r825-w8mm-5pxw`, `CVE-2026-112942`, `CVE-2026-112943`, `CVE-2026-53632` / `GHSA-v6wh-96g9-6wx3`), Nuxt dev secret/file/workspace leaks (`CVE-2026-119198`, `CVE-2026-119199`, `CVE-2026-119201`, `CVE-2026-72744`, `GHSA-rq7w-g337-39qq`), and Astro `/_image` AVIF RCE, Host-header SSRF, data-URI XSS, and sibling-directory reads (`GHSA-26w7-cxv4-gfx2`, `GHSA-m8p5-r7qv-cx4c`, `GHSA-c335-jqf9-8wmc`, `CVE-2026-126364` / `GHSA-r3h5-4585-7x3w`) turn exposed dev/asset endpoints into RCE or arbitrary file read primitives (`SEC-09`, `SEC-14`).
- **Fix:** Never run `vite` / `nuxt dev` / `astro dev` in production (deploy compiled production builds only), bind local dev servers to `127.0.0.1` with `server.cors: false`, explicit `server.allowedHosts`, and `server.fs.strict: true` (`SEC-09`, `SEC-31`), and restrict remote image domains on SSR image endpoints (`SEC-16`):
  ```ts
  // vite.config.ts — loopback-only dev bind, CORS off, DNS-rebinding host guard, and strict filesystem confinement
  import { defineConfig } from 'vite';

  export default defineConfig({
    server: {
      host: '127.0.0.1', // never expose Vite dev server on 0.0.0.0 / untrusted LANs
      cors: false,
      allowedHosts: ['localhost', '127.0.0.1'],
      fs: {
        strict: true,
        deny: ['.env', '.env.*', '*.{crt,pem,key}', '.git/**'],
      },
    },
    build: {
      sourcemap: false, // avoid shipping public production source maps for proprietary code (WEB-07)
    },
  });
  ```

## SSR Meta-Frameworks Security Checklist

- [ ] Every server function, SvelteKit remote function (`*.remote.ts`), form action, and H3 event handler (`createServerFn`, `server$`, `"use server"`, `defineAction`, `actions`, `defineEventHandler`) verifies session auth inside the handler (never trusting client-supplied `url`/`params`), validates inputs via strict schemas, signs framework cookie sessions (`createCookieSessionStorage`/`useSession`) with high-entropy env secrets + `httpOnly`/`secure`/`sameSite: 'lax'`, and scopes DAL queries by owner/tenant (`SEC-02`, `SEC-03`, `SEC-04`).
- [ ] Route rules (`routeRules` / proxy rules) and edge/router hooks (Astro `onRequest`, SvelteKit `handle`/`reroute`) are backed by inside-loader/action authorization checks and strict `Host` validation against path/case/proxy bypasses (`SEC-03`, `SEC-08`, `SEC-15`).
- [ ] Server secrets stay inside private server modules (`$env/*/private`, `astro:env/server`, private `runtimeConfig`, `.server.ts`) — never `VITE_*`, `PUBLIC_*`, widened `envPrefix`/`define:`, or `runtimeConfig.public` — user URLs never flow into credential-forwarding `event.fetch()`/`$fetch()`, and SSR loaders return minimal DTOs with `Cache-Control: private, no-store` on authenticated data (`SEC-08`, `SEC-11`, `SEC-35`).
- [ ] Framework CSRF origin verification remains enabled (Astro `security.checkOrigin: true` + `security.allowedDomains`; SvelteKit exact `csrf.trustedOrigins`, never `['*']` or v2 `checkOrigin: false`), canonical `ORIGIN` is pinned behind trusted reverse proxies, and redirect helpers enforce same-origin URL parsing (`WEB-04`, `SEC-15`, `WEB-06`).
- [ ] Raw HTML directives (`set:html`, `{@html}`, `v-html`, `dangerouslySetInnerHTML`) and dynamic `<head>` helpers sanitize untrusted markup with strict tag/scheme allowlists (`WEB-01`).
- [ ] Vite dev servers bind strictly to `127.0.0.1` with `server.cors: false` and `server.fs.strict: true` (never used in production), and `vite`, `astro`, `nuxt`, `nitropack`, `h3`, `@sveltejs/kit`, `react-router`, `@tanstack/start-server-core`, `@builder.io/qwik`, `@solidjs/start`, and `seroval` pass live `npm audit` / `pnpm audit` checks (`SEC-09`, `SEC-12`, `SEC-31`).
