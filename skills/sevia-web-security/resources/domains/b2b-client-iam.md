# B2B Client Portal IAM, API Keys, SCIM & Offboarding Security

> Conditional domain pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (`SEC-02`, `SEC-03`, `SEC-05`, `SEC-06`, `SEC-07`, `SEC-08`, `SEC-09`, `SEC-11`, `SEC-18`, `SEC-20`, `SEC-23`, `SEC-34`; **SCIM 2.0 `RFC 7643`/`RFC 7644`**, **OpenID Connect Back-Channel Logout 1.0**, **OpenID SSF / CAEP 1.0 (`RFC 8417`/`RFC 9493`)**, & **OWASP ASVS 5.0 V6–V8**).

**Activation Condition:** Load **ONLY** when building or auditing B2B client/partner portals, customer-issued API keys, signed client document/report exports, enterprise SSO/SCIM provisioning, delegated/support impersonation, or multi-tenant RBAC/ABAC/ReBAC permission caches. Pair with `resources/01-identity-access-session.md` (core JWT/OAuth/SAML/multi-tenant pools) and `resources/03-logic-concurrency-dos-infra.md` (async worker re-authorization).

## B2B Client IAM Control Matrix

| Surface | Standard / Spec | Mandatory Control |
| :--- | :---: | :--- |
| **Client API Key Lifecycle (`SEC-05`, `SEC-07`)** | ASVS V6 / V9 | `>= 256-bit` prefixed CSPRNG secret, hashed storage (`HMAC-SHA-256`), narrow `scopes[]` + `tenant_id`, dual-key rotation, instant revoke |
| **Client Artifact & Export Downloads (`SEC-03`, `SEC-09`)** | ASVS V4 / V5 | Private bucket UUID keys, server-side tenant authz, short-lived signed URLs (`60–300s`), `attachment` + `private, no-store`, download audit |
| **SCIM 2.0 Offboarding (`SEC-03`, `SEC-23`)** | `RFC 7643` / `7644` | Tenant-bound hashed SCIM bearer tokens, atomic offboarding cascade killing sessions, refresh tokens, API keys, OAuth grants, WS/SSE |
| **IdP-Driven Session Kill (`SEC-06`, `SEC-34`)** | OIDC BCL 1.0 / SSF CAEP 1.0 | Signed `logout+jwt` (`typ`, `iss`, `aud`, `events`, no `nonce`, `jti` anti-replay) + SSF/CAEP `RFC 8417` SET handlers (`session-revoked`) |
| **Permission Cache Freshness (`SEC-03`, `SEC-34`)** | ASVS V8 | Short-lived access tokens (`<= 15m`), monotonic `authz_version` check on sensitive mutations, synchronous cache invalidation, fail-closed |
| **Support Impersonation & Partner Hooks (`SEC-08`, `SEC-18`)** | ASVS V8 / V16 | Time-boxed customer-consented impersonation (`actor_id` + `subject_id` audit, high-risk actions blocked), connect-time SSRF guard on partner webhooks |

## Patterns

### Client API Key Lifecycle: Hashing, Scopes, Dual-Key Rotation & Revocation (`SEC-02`, `SEC-05`, `SEC-07`, `SEC-11`)

- **Tell:** Storing client/partner API keys in plaintext DB columns, issuing org-admin wildcard keys with no expiration, supporting only one active key per integration (forcing downtime during rotation), or logging raw `Authorization` / `X-API-Key` headers.
- **Why:** A single SQL read leak or backup exposure compromises every customer's live integration if keys are unhashed (`SEC-05`). Missing scope/tenant restrictions turn a leaked read-only reporting key into full tenant takeover (`SEC-03`). Single-key rotation causes customers to share one eternal key across dev, staging, and prod (`SEC-02`).
- **Fix:** Generate `>= 256-bit` CSPRNG secrets with a non-secret prefix and lookup ID (`acme_live_<keyId>_<secret>`), show the full string **once** at creation, store only `HMAC-SHA-256(serverPepper, secret)` alongside `key_id`, `tenant_id`, explicit `scopes[]`, optional IP/CIDR allowlist, `expires_at`, and `revoked_at`, allow overlapping **dual active keys** per client for zero-downtime rotation, verify via `timingSafeEqual`, and redact key headers in logs (`SEC-05`, `SEC-07`, `SEC-11`):
  ```ts
  // Prefixed client API key issuance + constant-time verification (Node.js)
  import crypto from 'node:crypto';

  export function mintClientApiKey(pepper: Buffer) {
    const keyId = crypto.randomBytes(6).toString('hex'); // 12-char indexed lookup ID
    const secret = crypto.randomBytes(32).toString('hex'); // 256-bit hex (never collides with '_' delimiter)
    const secretHash = crypto.createHmac('sha256', pepper).update(secret).digest();
    return {
      plaintextOnce: `acme_live_${keyId}_${secret}`, // display once, never store or log
      record: { keyId, secretHash },
    };
  }

  export function verifyClientApiKey(raw: string, storedHash: Buffer, pepper: Buffer): boolean {
    const parts = raw.split('_');
    if (parts.length !== 4 || parts[0] !== 'acme' || parts[1] !== 'live') return false;
    if (!/^[0-9a-f]{12}$/.test(parts[2]) || !/^[0-9a-f]{64}$/.test(parts[3])) return false;
    const candidate = crypto.createHmac('sha256', pepper).update(parts[3]).digest();
    return candidate.length === storedHash.length && crypto.timingSafeEqual(candidate, storedHash);
  }
  ```

### Tenant-Bound Short-Lived Signed Client Artifact URLs (`SEC-03`, `SEC-09`, `SEC-16`)

- **Tell:** Serving customer invoices, contracts, audit reports, or bulk CSV exports from public object storage, predictable object keys (`/exports/tenant-12/q4.pdf`), or presigned URLs with multi-day/indefinite TTLs.
- **Why:** Predictable URLs expose confidential B2B contracts across tenants (`SEC-03`); long-lived presigned URLs survive employee offboarding and leak via email forwards, browser history, or proxy logs (`SEC-09`).
- **Fix:** Store sensitive client artifacts in private buckets under random UUID keys linked in SQL to `(artifact_id, tenant_id, required_scope)`. Authorize every download request against the caller's live tenant membership and scope, mint short-lived signed URLs (`60–300 seconds` TTL) forcing `ResponseContentDisposition=attachment` and `Cache-Control: private, no-store` (or stream directly through an authenticated backend proxy for ultra-sensitive documents so revocation is instant), and write a download audit event (`SEC-03`, `SEC-09`, `SEC-18`).

### SCIM 2.0 Provisioning & Immediate Offboarding Cascade (`SEC-03`, `SEC-06`, `SEC-23`, `RFC 7643`/`RFC 7644`)

- **Tell:** Implementing SCIM `PATCH /scim/v2/Users/:id` (`active: false`) or `DELETE /scim/v2/Users/:id` as a simple `users.disabled = true` flag without revoking live sessions, refresh tokens, personal API keys, OAuth grants, or open WebSocket/SSE streams; or resolving SCIM users globally by email without pinning `tenant_id` from the SCIM bearer token.
- **Why:** Offboarded employees retain active SaaS access for hours or days until JWTs/cookies expire—or indefinitely via personal API keys and queued background jobs (`SEC-23`). Global email lookups without tenant scoping let a compromised SCIM connector in Tenant A disable or overwrite users in Tenant B (`SEC-03`).
- **Fix:** Issue per-tenant SCIM bearer tokens stored as hashes (with dual-token rotation), enforce `WHERE tenant_id = $scimTenantId` on every SCIM read/write, and trigger an atomic **offboarding cascade** on user disable/delete (`SEC-03`, `SEC-06`, `SEC-23`):
  ```sql
  -- Atomic SCIM 2.0 offboarding cascade (PostgreSQL transaction)
  UPDATE tenant_memberships
     SET status = 'DISABLED', authz_version = authz_version + 1, disabled_at = now()
   WHERE tenant_id = $1 AND user_id = $2;

  DELETE FROM user_sessions WHERE tenant_id = $1 AND user_id = $2;
  DELETE FROM oauth_refresh_tokens WHERE tenant_id = $1 AND user_id = $2;

  UPDATE client_api_keys
     SET revoked_at = now()
   WHERE tenant_id = $1 AND created_by_user_id = $2 AND revoked_at IS NULL;
  -- After COMMIT: publish revocation event to tear down active WS/SSE streams and invalidate permission cache.
  ```

### OIDC Back-Channel Logout 1.0 & Shared Signals (SSF / CAEP 1.0) (`SEC-06`, `SEC-07`, `SEC-34`)

- **Tell:** Relying only on browser front-channel logout redirects/iframes for enterprise SSO sign-out, accepting `logout_token` POST bodies without checking `typ`, `events`, `iat`, or `jti` replay, binding a tenant's SAML/OIDC IdP to an email domain (`@victimcorp.com`) for Home Realm Discovery (HRD) or JIT provisioning without DNS `TXT` domain-ownership verification, or ignoring IdP risk/revocation signals when a corporate device is compromised.
- **Why:** Front-channel logout breaks silently under modern third-party cookie restrictions and never fires when an enterprise admin revokes a user at the IdP without an open browser tab. Accepting regular ID tokens as logout tokens (missing `typ: "logout+jwt"` or missing `nonce` ban) enables logout DoS or token-confusion bugs (`SEC-06`). Allowing unverified domain claims on SSO/HRD lets an attacker register a victim company's email domain in their own tenant and hijack victim SSO/JIT logins (`SEC-03`, `SEC-06`).
- **Fix:** Require DNS `TXT` domain-ownership verification (per tenant, re-verified on changes) before routing an email domain to a tenant's SAML/OIDC IdP or enabling JIT provisioning (`SEC-03`, `SEC-06`). Implement **OpenID Connect Back-Channel Logout 1.0** (`POST /oidc/backchannel-logout`, `application/x-www-form-urlencoded`): verify the JWT signature against the tenant's pinned IdP JWKS, require `typ === 'logout+jwt'`, exact `iss` and `aud`, the event key `http://schemas.openid.net/event/backchannel-logout`, presence of `sid` and/or `sub`, **absence of `nonce`**, bounded `iat`, and single-use `jti` tracking, then revoke matching local sessions for that tenant and return `200 OK` with `Cache-Control: no-store`. Where enterprise IdPs support **OpenID Shared Signals Framework (SSF) & CAEP 1.0** (`RFC 8417` Security Event Tokens + `RFC 9493` Subject Identifiers), verify SET signatures/issuers and act immediately on `session-revoked`, `credential-change`, and `token-claims-change` events (`SEC-06`, `SEC-34`):
  ```ts
  // OpenID Connect Back-Channel Logout 1.0 token validation essentials
  const BCL_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

  export async function verifyBackChannelLogoutToken(
    logoutToken: string,
    expectedIssuer: string,
    expectedClientId: string,
    verifyJwt: (jwt: string) => Promise<{ header: Record<string, unknown>; payload: Record<string, any> }>,
    claimJtiOnce: (jti: string, ttlSec: number) => Promise<boolean>
  ) {
    const { header, payload } = await verifyJwt(logoutToken);
    if (header.typ !== 'logout+jwt') throw new Error('Invalid typ: expected logout+jwt');
    if (payload.iss !== expectedIssuer) throw new Error('Issuer mismatch');
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!aud.includes(expectedClientId)) throw new Error('Audience mismatch');
    if ('nonce' in payload) throw new Error('Logout token MUST NOT contain nonce');
    const bclClaim = payload.events && typeof payload.events === 'object' ? payload.events[BCL_EVENT] : null;
    if (typeof bclClaim !== 'object' || bclClaim === null || Array.isArray(bclClaim)) {
      throw new Error('Missing logout event');
    }
    if (!payload.sid && !payload.sub) throw new Error('Missing sid/sub');
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) || Math.abs(nowSec - payload.iat) > 300) {
      throw new Error('Missing or stale logout token iat');
    }
    if (!payload.jti || !(await claimJtiOnce(String(payload.jti), 600))) throw new Error('Replayed jti');
    return { sub: payload.sub as string | undefined, sid: payload.sid as string | undefined };
  }
  ```

### Permission Cache Freshness & Role Revocation Lag (`SEC-03`, `SEC-06`, `SEC-34`)

- **Tell:** Packing mutable RBAC/ABAC/ReBAC roles or org memberships into long-lived stateless JWTs (`exp: 8h–24h`), or caching user permissions in Redis/in-memory maps with long TTLs and no invalidation hook—or failing open to stale cached roles when Redis times out.
- **Why:** A downgraded org admin or removed external contractor retains full write/export access for the remainder of the token/cache TTL after revocation (`SEC-03`, `SEC-34`).
- **Fix:** Keep stateless access tokens short-lived (`<= 5–15 minutes`), embed a monotonic `authz_version` (or opaque `session_id`) checked against an authoritative store or fast version counter on every sensitive/admin/export route, actively invalidate permission cache keys inside the same workflow that mutates roles/SCIM status, and fail closed (`403 Forbidden` / `503`) if permission verification fails (`SEC-03`, `SEC-34`).

### Delegated Support Impersonation & Partner Webhook Isolation (`SEC-03`, `SEC-08`, `SEC-18`, `SEC-20`)

- **Tell:** Allowing internal support staff or MSP partner admins to impersonate customer users via an unaudited `X-Impersonate-User` header, granting indefinite impersonation without customer opt-in, or letting B2B tenants configure outbound webhook URLs without connect-time SSRF blocking and tenant-scoped HMAC signing.
- **Why:** Unaudited impersonation lets compromised support accounts silently exfiltrate customer data or alter SSO/billing settings with no forensic attribution (`SEC-18`); tenant-controlled webhook endpoints become SSRF pivots into internal services and cloud metadata (`SEC-08`).
- **Fix:** Require explicit customer-approved (or ticket-linked), time-boxed (`<= 30–60 min`), read-narrowed impersonation grants that embed both `actor_id` (support agent) and `subject_id` (customer user) in every append-only audit log entry while blocking high-risk mutations (SSO/SCIM config, API key creation, billing, MFA reset) during impersonation. Enforce connect-time IP pinning (`SEC-08`), explicit timeouts (`SEC-33`), and per-tenant HMAC signatures + replay timestamps (`SEC-20`) on all outbound partner webhooks.

## B2B Client IAM Checklist

- [ ] Client API keys use `>= 256-bit` prefixed CSPRNG secrets stored only as `HMAC-SHA-256`/SHA-256 digests, bind `tenant_id` + narrow `scopes[]`, support dual-key rotation, and verify in constant time (`SEC-05`, `SEC-07`, `SEC-11`).
- [ ] Sensitive client documents/exports live in private buckets under UUID keys, enforce live server-side tenant authz, and use short-lived signed URLs (`60–300s`) with `attachment` + `private, no-store` (`SEC-03`, `SEC-09`).
- [ ] SCIM 2.0 bearer tokens are hashed and pinned to one `tenant_id`; `active: false` / `DELETE` atomically revokes sessions, refresh tokens, user API keys, OAuth grants, WS/SSE streams, and queued jobs (`SEC-03`, `SEC-23`, `RFC 7643`/`RFC 7644`).
- [ ] Enterprise SSO verifies DNS `TXT` domain ownership before binding email domains to tenant IdPs/HRD, implements **OpenID Connect Back-Channel Logout 1.0** (`typ: "logout+jwt"`, `iss`/`aud`/`events`, no `nonce`, bounded `iat`, single-use `jti`), and consumes **SSF/CAEP 1.0** revocation SETs where supported (`SEC-03`, `SEC-06`, `SEC-34`).
- [ ] Access tokens stay short-lived (`<= 15m`), sensitive mutations verify live `authz_version`, role/SCIM changes invalidate permission caches synchronously, and cache/DB errors fail closed (`SEC-03`, `SEC-34`).
- [ ] Support/MSP impersonation is time-boxed, consent-gated, records `actor_id` + `subject_id` in append-only audit logs, and blocks SSO/billing/key mutations (`SEC-18`).
- [ ] Tenant-configured partner webhooks enforce connect-time SSRF pinning, explicit timeouts, and per-tenant HMAC signatures with replay windows (`SEC-08`, `SEC-20`, `SEC-33`).
