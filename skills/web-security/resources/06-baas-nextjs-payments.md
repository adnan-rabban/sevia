# web-security-baas-nextjs-payments

> Backend Security: Rules for AI Coding Agents. Conditional Stack Pack (Node.js, Next.js, Supabase, Firebase & Payments)
> Part of `sevia` (`web-security`) v1.0.0. Read together with `SKILL.md` (the core) and `baselines.json`.

**Activation Condition:** Load this module **only** when the project uses Node.js/Next.js, Supabase, Firebase, or payment gateway webhooks (`Stripe`, `Midtrans`, `Xendit`). All exact minimum patched version numbers and per-release CVE lists live exclusively in `baselines.json` (`ecosystems.node.runtime_baselines`, `ecosystems.node.packages`, and `ecosystems.node.advisories`). This resource focuses on **source-detectable vulnerable sinks and remediation patterns** (`SEC-12`, `SEC-13`, `SEC-35` to `SEC-37`).

## Patterns

### Node.js Runtime & Sink Exposure (`SEC-12`, `SEC-27`, `SEC-31`)

- **Tell:** Running production Node.js containers, VPS servers, or serverless workers below `ecosystems.node.runtime_baselines` (`22_lts`, `24_lts`, `26_active_lts`) in `baselines.json`, calling `res.flushHeaders()` before consuming incoming request bodies, passing `ca: []` to `https.Agent` or `server.addContext()` with only `ca`, using `respondWithFile()` / `respondWithFD()` or uncapped Brotli decompression on untrusted input, or logging raw `ERR_PROXY_INVALID_CONFIG` errors.
- **Why:** Unpatched Node.js runtimes expose direct HTTPS/HTTP2/Brotli sinks to heap and TLS private key disclosure, HTTP/2 UAF/crashes, mTLS bypasses, Brotli RCE, and proxy credential leaks (see `ecosystems.node.advisories` in `baselines.json`). Runtime version checks against a repo without live host inspection must be reported as `UNVERIFIED` until verified via `node -v`.
- **Fix:** Upgrade live production containers and workers to at least `ecosystems.node.runtime_baselines` in `baselines.json`, rotate TLS private keys if direct HTTPS servers ran unpatched runtimes, restart processes to flush TLS session caches, rebuild V8 snapshots/SEA binaries, and audit high-risk sinks with:
  ```bash
  rg -n --glob '!node_modules/**' 'flushHeaders|respondWithFile|respondWithFD|brotliDecompress|createBrotliDecompress|content-encoding' .
  ```

### Next.js `"use cache"`, `/_next/image`, Edge Cookies, `next dev` MCP & Response Injection (`SEC-04`, `SEC-09`, `SEC-10`, `SEC-11`, `SEC-12`, `SEC-26`)

- **Tell:** Running Next.js or `sharp` below `ecosystems.node.packages` (`next_16`, `next_15`, `sharp`, `librsvg`, `netlify_plugin_nextjs`) in `baselines.json`, passing binary arguments (`Blob`, `Uint8Array`, `ArrayBuffer`) into or returning `TypedArray` instances from `"use cache"` functions, mixing `"use cache"` with `unstable_cache()`, reading root params inside nested `"use cache"` functions without passing them explicitly, setting `HttpOnly` cookies via `NextResponse.cookies.set()` in unpatched Edge Runtime handlers, returning raw upstream `fetch()` `Response` objects from App Router Route Handlers, enabling `images.dangerouslyAllowSVG: true`, or exposing `next dev` MCP endpoints to untrusted networks.
- **Why:** These sinks enable SVG-as-AVIF bypasses and native SVG parser RCE in `/_next/image` and `next/og`, cross-user `"use cache"` collisions/poisoning or TypedArray RCE, Edge `HttpOnly` cookie leaks in `x-middleware-set-cookie`, and cross-client HTTP/1.1 response injection behind pipelining proxies (see `ecosystems.node.advisories` in `baselines.json`).
- **Fix:** Meet `ecosystems.node.packages.{next_16, next_15, sharp, librsvg, netlify_plugin_nextjs}` in `baselines.json`, keep `images.dangerouslyAllowSVG: false`, allowlist `images.remotePatterns` strictly, pass and return only plain JSON primitives/DTOs in `"use cache"` (never binary args, `TypedArray` returns, or `unstable_cache()` mixing), pass root params explicitly into nested `"use cache"` functions, and construct fresh `NextResponse` objects in Route Handlers (`SEC-04`, `SEC-09`, `SEC-10`, `SEC-11`, `SEC-12`, `SEC-26`).

### Secret Keys Inside Public Frontend Env Prefixes (`SEC-35`, `SEC-02`)

- **Tell:** Env variables named `NEXT_PUBLIC_OPENAI_API_KEY`, `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`, `NEXT_PUBLIC_SUPABASE_SECRET_KEY`, `VITE_STRIPE_SECRET_KEY`, or `EXPO_PUBLIC_SECRET_*`, or server secret modules missing `import 'server-only'`.
- **Why:** Bundlers inline every `NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*`, `PUBLIC_*`, and `REACT_APP_*` value directly into the public browser JS bundle (`SEC-02`, `SEC-35`).
- **Fix:** Remove public prefixes from all secret keys (`OPENAI_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `STRIPE_SECRET_KEY`), add `import 'server-only';` at the top of server secret modules, and rotate any exposed key immediately (`SEC-35`).

### Unprotected Supabase Tables, Storage, Edge Functions & `SECURITY DEFINER` RPCs (`SEC-36`, `SEC-18`, `SEC-34`)

- **Tell:** Creating a `public` table without `ENABLE ROW LEVEL SECURITY`, fixing post-Oct 30, 2026 Data API permission errors with `GRANT ALL ON TABLE ... TO anon`, writing `FOR UPDATE USING (true)`, storing `credits`/`is_admin` on a user-writable table, leaving `storage.objects` buckets public for sensitive files, deploying authenticated Edge Functions with `--no-verify-jwt`, or creating `SECURITY DEFINER` RPCs without revoking `PUBLIC`/`anon` execution.
- **Why:**
  - `NEXT_PUBLIC_SUPABASE_ANON_KEY` (`sb_publishable_*`) is public in the browser; any table without RLS or with `GRANT ALL ... TO anon` / `USING (true)` is open to direct PostgREST read/write/delete (e.g., Lovable `CVE-2025-48757`).
  - Starting **October 30, 2026**, new `public` tables in existing Supabase projects no longer auto-receive `anon`/`authenticated` grants. Never "fix" the resulting permission error with `GRANT ALL ... TO anon` or `DISABLE ROW LEVEL SECURITY` (`SEC-34`, `SEC-36`).
  - PostgreSQL `SECURITY DEFINER` functions bypass RLS and grant `EXECUTE` to `PUBLIC` (`anon`) by default (as seen in Capgo RPC exposure CVEs `CVE-2026-56284`, `CVE-2026-56082`, `CVE-2026-56339`). For **self-hosted** Supabase deployments (managed Supabase Cloud patches server components automatically), also verify Realtime and Auth/GoTrue container versions against `ecosystems.node.packages.{supabase_realtime, supabase_auth_gotrue}` in `baselines.json` (note: Auth `CVE-2026-31813` requires Apple or Azure OIDC providers to be enabled).
- **Fix:** Ship table creation, least-privilege grants, Storage `storage.objects` RLS, and table RLS policies atomically, keep JWT verification enabled on authenticated Edge Functions, and lock down `SECURITY DEFINER` RPCs (`SEC-18`, `SEC-36`):
  ```sql
  ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
  ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;
  GRANT SELECT, INSERT, UPDATE, DELETE ON public.projects TO authenticated;

  CREATE POLICY "Users manage own projects"
    ON public.projects FOR ALL
    TO authenticated
    USING ((SELECT auth.uid()) = user_id)
    WITH CHECK ((SELECT auth.uid()) = user_id);

  REVOKE EXECUTE ON FUNCTION public.admin_rpc FROM PUBLIC, anon, authenticated;
  GRANT EXECUTE ON FUNCTION public.admin_rpc TO service_role;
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

### Unauthenticated Next.js `"use server"` Server Actions (`SEC-37`, `SEC-03`, `SEC-04`)

- **Tell:** A `"use server"` function that assumes only React UI components can invoke it, verifies auth with `supabase.auth.getSession()`, skips `Zod` validation, or trusts a `userId` argument sent by the caller.
- **Why:** Every `"use server"` function compiles to a public HTTP `POST` endpoint callable directly via `curl`, and `getSession()` reads unverified cookie data (`SEC-06`, `SEC-37`).
- **Fix:** Inside every Server Action, enforce all three guards:
  1. Authenticate via `const { data: { user } } = await supabase.auth.getUser(); if (!user) throw new Error('Unauthorized');` (`SEC-06`, `SEC-37`).
  2. Validate all inputs with a strict `Zod` schema (`SEC-04`).
  3. Scope mutations to `.eq('user_id', user.id)` (`SEC-03`).

### Client-Side Checkout Prices & Unprotected AI Wrapper Routes (`SEC-13`, `SEC-20`, `SEC-24`, `SEC-27`)

- **Tell:** Creating a Stripe/Midtrans/Xendit checkout session using `{ price, amount, plan }` sent from the browser, granting entitlements on a `/checkout/success` redirect page, or calling OpenAI/Anthropic/Gemini from an unauthenticated or non-atomic API route.
- **Why:** Attackers tamper with request prices (`SEC-13`), visit `/checkout/success` without paying, or trigger Denial-of-Wallet API exhaustion (`SEC-27`).
- **Fix:** Accept only `{ planId }` from the client and look up prices on the server (`SEC-13`), grant paid plans/credits exclusively inside a signature-verified and idempotent webhook (`SEC-20`, `SEC-25`), and deduct positive AI credits atomically in SQL (`UPDATE quotas SET credits = credits - $1 WHERE user_id = $2 AND $1 > 0 AND credits >= $1`) before calling the LLM (`SEC-24`, `SEC-27`).

## BaaS, Next.js & Payments Checklist

- [ ] Production containers and dependencies meet `baselines.json` (`ecosystems.node.runtime_baselines` and `ecosystems.node.packages`) (`SEC-12`).
- [ ] Zero secret keys (`service_role`, `sb_secret_*`, OpenAI, Stripe, Firebase Admin) use `NEXT_PUBLIC_*`, `VITE_*`, or `EXPO_PUBLIC_*` prefixes (`SEC-35`).
- [ ] Every Supabase table/bucket has `ENABLE ROW LEVEL SECURITY`, explicit grants to `authenticated` (no `GRANT ALL TO anon`), and `(SELECT auth.uid()) = user_id` policies (`SEC-36`).
- [ ] Firebase `firestore.rules`/`storage.rules` enforce `request.auth.uid == userId` and server routes call `verifyIdToken(token, true)` (`SEC-36`, `SEC-06`).
- [ ] Every `"use server"` Server Action verifies `supabase.auth.getUser()`, validates inputs with `Zod`, and filters queries by `user.id` (`SEC-37`).
- [ ] Checkout prices are looked up on the server, entitlements are granted only via verified webhooks, and AI credits deduct atomically (`SEC-13`, `SEC-20`, `SEC-24`).
