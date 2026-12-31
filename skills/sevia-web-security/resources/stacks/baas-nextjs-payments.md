# BaaS, Next.js, Supabase, Firebase & Payments Security

> Conditional stack pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (`SEC-03`, `SEC-04`, `SEC-06`, `SEC-07`, `SEC-12`, `SEC-13`, `SEC-18`, `SEC-20`, `SEC-24`, `SEC-25`, `SEC-34`–`SEC-37`, paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project uses Node.js/Next.js, Supabase, Firebase, or payment gateway webhooks (`Stripe`, `Midtrans`, `Xendit`). All exact minimum patched version numbers and per-release CVE lists live exclusively in `baselines.json` (`ecosystems.node.runtime_baselines`, `ecosystems.node.packages`, and `ecosystems.node.advisories`). This resource focuses on **source-detectable vulnerable sinks and remediation patterns**.

## Patterns

### Node.js Runtime & Sink Exposure (`SEC-12`, `SEC-27`, `SEC-31`)

- **Tell:** Running production Node.js containers, VPS servers, or serverless workers below `ecosystems.node.runtime_baselines` (`22_lts`, `24_lts`, `26_active_lts`) in `baselines.json`, calling `res.flushHeaders()` before consuming incoming request bodies, passing `ca: []` to `https.Agent` or `server.addContext()` with only `ca`, using `respondWithFile()` / `respondWithFD()` or uncapped Brotli decompression on untrusted input, or logging raw `ERR_PROXY_INVALID_CONFIG` errors.
- **Why:** Unpatched Node.js runtimes expose direct HTTPS/HTTP2/Brotli sinks to heap and TLS private key disclosure, HTTP/2 UAF/crashes, mTLS bypasses, Brotli RCE, and proxy credential leaks (see `ecosystems.node.advisories` in `baselines.json`). Runtime version checks against a repo without live host inspection must be reported as `UNVERIFIED` until verified via `node -v`.
- **Fix:** Upgrade live production containers and workers to at least `ecosystems.node.runtime_baselines` in `baselines.json`, rotate TLS private keys if direct HTTPS servers ran unpatched runtimes, restart processes to flush TLS session caches, rebuild V8 snapshots/SEA binaries, and audit high-risk sinks with:
  ```bash
  rg -n --glob '!node_modules/**' 'flushHeaders|respondWithFile|respondWithFD|brotliDecompress|createBrotliDecompress|content-encoding' .
  ```

### Next.js Middleware Bypass, RSC Flight / `"use cache"`, `/_next/image` & Response Injection (`SEC-03`, `SEC-04`, `SEC-09`, `SEC-11`, `SEC-12`, `SEC-26`)

- **Tell:** Relying on Next.js `middleware.ts` / `proxy.ts` as the sole authentication/authorization gate without DAL checks; configuring a custom `distDir` overlapping a publicly served static root; running React (`react-server-dom-*`), Next.js, or `sharp` below `ecosystems.node.packages` in `baselines.json`; passing binary args (`Blob`, `Uint8Array`, `ArrayBuffer`) into or returning `TypedArray`s from `"use cache"` functions; mixing `"use cache"` with `unstable_cache()`; setting `HttpOnly` cookies via `NextResponse.cookies.set()` in unpatched Edge handlers; returning raw upstream `fetch()` `Response` objects from Route Handlers; enabling `images.dangerouslyAllowSVG: true`; or exposing `next dev` MCP endpoints to untrusted networks.
- **Why:** Architectural middleware-only auth failed under header-spoofing and duplicate-query bypasses (`CVE-2025-29927`, `GHSA-v3w4-h9c5-whmh`)—and Vercel formally announced in December 2026 that **Proxy/Middleware is not an authorization boundary** (bypasses are treated as regular bugs, not security advisories). Unpatched Next.js builds also expose Server Action redirect-chain platform credential disclosure (`GHSA-4f2j-f7g9-g3gf`), unsafe `distDir` leakage of build artifacts and Server Action encryption keys (`GHSA-rq6j-fh97-5944`), cross-origin `<Link>` prefetch XSS (`CVE-2026-154810`), automatic `HEAD` streaming Route Handler DoS (`CVE-2026-154801`), self-hosted Image Optimization DoS (`CVE-2026-154799`, `CVE-2026-154800`), SVG-as-AVIF bypasses (`/_next/image`), `"use cache"` key collisions/poisoning, Edge `HttpOnly` cookie leaks (`x-middleware-set-cookie`), and cross-client HTTP/1.1 response injection (see `baselines.json`). Unpatched React Server Components (RSC) Flight protocol deserialization yielded critical unauthenticated RCE across Next.js, React Router, Waku, and Vite/Parcel RSC (`CVE-2025-55182`, formerly `CVE-2025-66478`, CVSS 10.0; and `CVE-2026-126187` / `GHSA-xqc2-xf4c-x3h3`).
- **Fix:** Enforce auth and ownership inside every DAL function, Server Component, Route Handler, and Server Action (treat `middleware.ts`/`proxy.ts` strictly as optimistic routing, never an authorization boundary); keep default `.next` `distDir` isolated outside served static roots; validate `<Link>` targets and Server Action redirect destinations strictly (`WEB-06`); keep `react-server-dom-*`, Next.js, `sharp`, `librsvg`, `@modelcontextprotocol/sdk`, and `@netlify/plugin-nextjs` >= `baselines.json`; keep `images.dangerouslyAllowSVG: false` with strict `images.remotePatterns`; pass/return only plain JSON DTOs in `"use cache"`; and construct fresh `NextResponse` objects in Route Handlers (`SEC-03`, `SEC-04`, `SEC-09`, `SEC-11`, `SEC-12`, `SEC-26`).

### Secret Keys Inside Public Frontend Env Prefixes (`SEC-35`, `SEC-02`)

- **Tell:** Env variables named `NEXT_PUBLIC_OPENAI_API_KEY`, `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`, `NEXT_PUBLIC_SUPABASE_SECRET_KEY`, `VITE_STRIPE_SECRET_KEY`, or `EXPO_PUBLIC_SECRET_*`, or server secret modules missing `import 'server-only'`.
- **Why:** Bundlers inline every `NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*`, `PUBLIC_*`, and `REACT_APP_*` value directly into the public browser JS bundle (`SEC-02`, `SEC-35`).
- **Fix:** Remove public prefixes from all secret keys (`OPENAI_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `STRIPE_SECRET_KEY`), add `import 'server-only';` at the top of server secret modules, and rotate any exposed key immediately (`SEC-35`).

### Supabase RLS, `user_metadata` Privesc, `security_invoker` Views, PostgREST `.or()` & `SECURITY DEFINER` RPCs (`SEC-36`, `SEC-01`, `SEC-18`, `SEC-34`)

- **Tell:** Creating a `public` table without `ENABLE ROW LEVEL SECURITY`; fixing post-Oct 30, 2026 Data API permission errors with `GRANT ALL ON TABLE ... TO anon`; writing `FOR UPDATE USING (true)`; **checking `auth.jwt() -> 'user_metadata'` (`raw_user_meta_data`) for roles/admin flags in RLS or app code**; exposing PostgreSQL `VIEW`s in `public` without `WITH (security_invoker = true)`; interpolating raw user input into PostgREST `.or(\`title.ilike.%${q}%,body.ilike.%${q}%\`)` / `.filter()` strings; leaving `storage.objects` public for private files; deploying authenticated Edge Functions with `--no-verify-jwt` or assuming default `verify_jwt = true` proves a logged-in user before invoking `SUPABASE_SERVICE_ROLE_KEY`; or creating `SECURITY DEFINER` RPCs without `SET search_path = ''` and revoking `PUBLIC`/`anon` execute.
- **Why:**
  - `NEXT_PUBLIC_SUPABASE_ANON_KEY` (`sb_publishable_*`) is public in the browser; any table without RLS or with `GRANT ALL ... TO anon` / `USING (true)` is open to direct PostgREST read/write/delete (`CVE-2025-48757`).
  - **`user_metadata` is user-writable** from the browser via `supabase.auth.updateUser({ data: { role: 'admin' } })` — any RLS policy trusting `user_metadata` gives instant admin escalation!
  - **PostgreSQL views default to `SECURITY DEFINER`** (running as the view owner `postgres`), silently **bypassing all RLS policies** on underlying tables when queried through PostgREST!
  - Interpolating unescaped input into PostgREST `.or(...)` lets attackers inject structural tokens (`,`, `.`, `()`, `"`) such as `1),id.gte.0,(true` to widen filters across the entire table.
  - **Edge Functions `verify_jwt = true` still accepts public `anon` JWTs and `sb_publishable_*` keys** — handlers that skip explicit user verification (`getUser(token)` / `getClaims(token)`) and immediately query with `SUPABASE_SERVICE_ROLE_KEY` let any anonymous visitor execute privileged mutations.
  - Starting **October 30, 2026**, new `public` tables no longer auto-receive `anon`/`authenticated` grants — never "fix" permission errors with `GRANT ALL ... TO anon` or disabling RLS. `SECURITY DEFINER` RPCs also inherit caller-mutable `search_path` unless pinned (`SET search_path = ''`) and grant `EXECUTE` to `PUBLIC` (`anon`) by default (`CVE-2026-56284`, `CVE-2026-56082`, `CVE-2026-56339`). For **self-hosted** Supabase, verify Realtime (`GHSA-2rcv-vpjw-5g6c` cross-tenant private channel delimiter injection, `GHSA-9vjf-j9f7-j42c` subscriber JSON frame event forgery) and Auth/GoTrue (`GHSA-3vm6-7667-4q5h` OAuth 2.1 access token validation, `GHSA-r7g6-jjgr-mh3q` partially-confirmed account takeover, `CVE-2026-31813` Apple/Azure OIDC) against `baselines.json`.
- **Fix:** Ship RLS, least-privilege grants to `authenticated`, `app_metadata` (server-only) or relational role tables, `WITH (security_invoker = true)` views, parameterized queries/sanitized PostgREST inputs (never raw interpolation in `.or()`), explicit inside-function `getUser(token)` / `getClaims(token)` + role/tenant checks on every authenticated Edge Function, and locked-down `SECURITY DEFINER` RPCs pinning `SET search_path = ''` with schema-qualified table refs (`SEC-18`, `SEC-36`):
  ```sql
  ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
  ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;
  GRANT SELECT, INSERT, UPDATE, DELETE ON public.projects TO authenticated;

  -- Owner policy + server-controlled app_metadata admin check (NEVER user_metadata!)
  CREATE POLICY "Users manage own projects"
    ON public.projects FOR ALL TO authenticated
    USING ((SELECT auth.uid()) = user_id OR (((SELECT auth.jwt()) -> 'app_metadata') ->> 'role') = 'admin')
    WITH CHECK ((SELECT auth.uid()) = user_id OR (((SELECT auth.jwt()) -> 'app_metadata') ->> 'role') = 'admin');

  -- Views exposed via PostgREST MUST set security_invoker = true to respect table RLS
  CREATE VIEW public.project_summaries WITH (security_invoker = true) AS
    SELECT id, title, user_id FROM public.projects;

  -- SECURITY DEFINER RPCs MUST pin search_path = '' (using schema-qualified tables) and revoke PUBLIC/anon
  CREATE OR REPLACE FUNCTION public.admin_rpc(p_project_id uuid)
  RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$
    UPDATE public.projects SET archived = true WHERE id = p_project_id;
  $$;
  REVOKE EXECUTE ON FUNCTION public.admin_rpc(uuid) FROM PUBLIC, anon, authenticated;
  GRANT EXECUTE ON FUNCTION public.admin_rpc(uuid) TO service_role;
  ```

### Open Firebase Rules & Unchecked ID Tokens (`SEC-36`, `SEC-03`, `SEC-06`, `SEC-34`)

- **Tell:** `firestore.rules` or `storage.rules` containing `allow read, write: if true;` or `allow read, write: if request.auth != null;` without owner checks, trusting client-sent `uid` instead of verified token claims, or calling `admin.auth().verifyIdToken(token)` without `checkRevoked: true` on sensitive routes.
- **Why:** Permissive rules let any anonymous or authenticated user read/overwrite the entire Firestore database or Storage bucket (`SEC-03`, `SEC-34`, `SEC-36`), and omitting `checkRevoked: true` accepts revoked sessions after password reset or account disable (`SEC-06`).
- **Fix:** Enforce strict ownership and immutable field checks in `firestore.rules` / `storage.rules`, isolate `firebase-admin` strictly to server modules, and verify tokens with revocation checking (`SEC-06`, `SEC-36`):
  ```javascript
  // firestore.rules
  match /users/{userId}/orders/{orderId} {
    allow read, create: if request.auth != null && request.auth.uid == userId;
    allow update, delete: if false; // Server/webhook only
  }
  ```
  ```ts
  // Server-side Firebase Admin verification
  const decoded = await adminAuth.verifyIdToken(idToken, true); // checkRevoked = true
  ```

### Unauthenticated Next.js `"use server"` Actions & Closure Serialization Leaks (`SEC-37`, `SEC-03`, `SEC-04`, `SEC-11`)

- **Tell:** A `"use server"` function that assumes only React UI components can invoke it, verifies auth with `supabase.auth.getSession()`, skips `Zod` validation, trusts a caller-passed `userId`, configures wildcard `experimental.serverActions.allowedOrigins` (`['*']` or `['**.vercel.app']`) or forwards untrusted `X-Forwarded-Host`, or defines an inline `"use server"` closure inside a Server Component that captures server secrets or unvalidated privileged IDs.
- **Why:** Every `"use server"` function compiles to a public HTTP `POST` endpoint callable via `curl`; `getSession()` reads unverified cookie data (`SEC-06`, `SEC-37`); wildcard `allowedOrigins` or untrusted `X-Forwarded-Host` defeats Next.js's built-in Server Action `Origin == Host` CSRF check (`WEB-04`, `SEC-15`); and although Next.js encrypts inline Server Action closure variables with `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY`, captured privileged IDs can still be **replayed across sessions or post-revocation** (and decrypted if build keys/`distDir` leak, `GHSA-rq6j-fh97-5944`) (`SEC-03`, `SEC-11`).
- **Fix:** Define Server Actions in dedicated `'use server'` modules with `import 'server-only'` dependencies (never capture secrets or bypass auth via closures), keep `experimental.serverActions.allowedOrigins` empty or exact-origin allowlisted (never wildcards), and enforce cryptographic auth (**`supabase.auth.getUser()`** on high-risk mutations requiring real-time ban/revocation checks, or **`supabase.auth.getClaims()`** on projects using Supabase asymmetric JWKS keys for fast local cryptographic verification in middleware/SSR reads — **never `getSession()`**), strict `Zod` parsing, and `user.id` scoping inside every Action (`SEC-03`, `SEC-04`, `SEC-37`, `WEB-04`):
  ```ts
  'use server';
  import { z } from 'zod';
  import { createServerSupabase } from '@/lib/supabase-server';

  const RenameSchema = z.object({ projectId: z.string().uuid(), title: z.string().min(1).max(120) }).strict();

  export async function renameProject(raw: unknown) {
    const supabase = await createServerSupabase();
    const { data: { user }, error } = await supabase.auth.getUser(); // never getSession()
    if (error || !user) throw new Error('Unauthorized');
    const { projectId, title } = RenameSchema.parse(raw);
    const { error: dbErr } = await supabase
      .from('projects')
      .update({ title })
      .eq('id', projectId)
      .eq('user_id', user.id); // explicit DAL ownership predicate
    if (dbErr) throw new Error('Update failed');
  }
  ```

### Client-Side Prices & Payment Webhook Verification (`Stripe`, `Midtrans`, `Xendit`) (`SEC-13`, `SEC-07`, `SEC-20`, `SEC-24`, `SEC-25`)

- **Tell:** Creating checkout sessions using `{ price, amount, plan }` sent from the browser, granting entitlements on a `/checkout/success` redirect page, parsing JSON (`await req.json()` / `express.json()`) before verifying Stripe signatures, comparing Midtrans `signature_key` or Xendit `x-callback-token` with `===`, skipping `gross_amount`/`fraud_status` checks on Midtrans, or omitting webhook event deduplication.
- **Why:** Attackers tamper with checkout prices (`SEC-13`), visit `/checkout/success` without paying, forge webhooks if signatures are skipped or compared non-constant-time (`SEC-07`, `SEC-20`), or replay notifications to mint credits multiple times (`SEC-25`).
- **Fix:** Look up prices strictly server-side from `{ planId }` (`SEC-13`), grant entitlements **only** inside signature-verified, idempotent webhooks (`SEC-20`, `SEC-25`), and deduct AI credits atomically in SQL (`SEC-24`):
  ```ts
  // Verified raw-body / constant-time payment webhook checks (Stripe, Midtrans, Xendit)
  import { createHash, timingSafeEqual } from 'node:crypto';

  function safeEqual(a: string, b: string): boolean {
    const ba = Buffer.from(a, 'utf8'), bb = Buffer.from(b, 'utf8');
    return ba.length === bb.length && timingSafeEqual(ba, bb);
  }

  // 1. Stripe: MUST read unparsed raw body (`await req.text()`), never `req.json()` before verification
  // const event = stripe.webhooks.constructEvent(rawBody, sigHeader, process.env.STRIPE_WEBHOOK_SECRET!);

  // 2. Midtrans: fail-closed env check, SHA-512 signature, exact amount string, & settlement status
  export function verifyMidtrans(
    body: { order_id: string; status_code: string; gross_amount: string; signature_key: string; transaction_status: string; fraud_status?: string },
    expectedGrossAmount: string // exact decimal string from DB (e.g. "150000.00"), never float Number()
  ): boolean {
    const serverKey = process.env.MIDTRANS_SERVER_KEY;
    if (!serverKey) throw new Error('Missing MIDTRANS_SERVER_KEY');
    const expected = createHash('sha512')
      .update(`${body.order_id}${body.status_code}${body.gross_amount}${serverKey}`)
      .digest('hex');
    if (!safeEqual(expected, String(body.signature_key))) throw new Error('Invalid Midtrans signature');
    if (body.gross_amount !== expectedGrossAmount) throw new Error('Midtrans amount mismatch');
    // Fulfill ONLY on settled payment (plus idempotent DB event insert on order_id + transaction_status)
    return body.transaction_status === 'settlement'
      || (body.transaction_status === 'capture' && body.fraud_status === 'accept');
  }

  // 3. Xendit: fail-closed env check + constant-time `x-callback-token` compare + deduplicate event id
  export function verifyXendit(req: Request) {
    const expected = process.env.XENDIT_CALLBACK_TOKEN;
    if (!expected) throw new Error('Missing XENDIT_CALLBACK_TOKEN');
    const token = req.headers.get('x-callback-token') ?? '';
    if (!safeEqual(token, expected)) throw new Error('Invalid Xendit token');
  }
  ```

## BaaS, Next.js & Payments Checklist

- [ ] Production runtimes and dependencies (Node.js, React RSC, Next.js, `sharp`, `librsvg`) meet `baselines.json` (`ecosystems.node`) (`SEC-12`).
- [ ] Auth and authorization run inside every DAL function, Route Handler, and Server Action (never relying solely on `middleware.ts`/`proxy.ts`), and `"use server"` closures never capture secrets (`SEC-03`, `SEC-37`).
- [ ] Zero secret keys (`service_role`, `sb_secret_*`, OpenAI, Stripe, Midtrans, Xendit, Firebase Admin) use `NEXT_PUBLIC_*`, `VITE_*`, or `EXPO_PUBLIC_*` prefixes, and secret modules import `'server-only'` (`SEC-35`).
- [ ] Every Supabase table/bucket enables RLS with least-privilege `authenticated` grants (no `GRANT ALL TO anon`), checks `app_metadata` (never user-writable `user_metadata`), sets `WITH (security_invoker = true)` on views, pins `SET search_path = ''` + revokes `PUBLIC`/`anon` on `SECURITY DEFINER` RPCs, avoids raw interpolation in PostgREST `.or()`/`.filter()`, and verifies caller identity (`getUser`/`getClaims`) inside every Edge Function before using `service_role` (`SEC-18`, `SEC-36`, `SEC-37`, `SEC-01`).
- [ ] Firebase `firestore.rules`/`storage.rules` enforce `request.auth.uid == userId` and server routes call `verifyIdToken(token, true)` (`SEC-36`, `SEC-06`).
- [ ] Every `"use server"` Action verifies `supabase.auth.getUser()`, validates inputs with strict `Zod`, and filters queries by `user.id` (`SEC-37`, `SEC-04`).
- [ ] Checkout prices are computed server-side, Stripe/Midtrans/Xendit webhooks verify raw-body/constant-time signatures + `gross_amount` + idempotent event IDs, and AI credits deduct atomically (`SEC-07`, `SEC-13`, `SEC-20`, `SEC-24`, `SEC-25`).
