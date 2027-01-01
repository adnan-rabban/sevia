# Identity, Access, Federation & Session Security

> Core surface resource for [`sevia-web-security/SKILL.md`](../SKILL.md) (`SEC-03`–`SEC-07`, `SEC-13`–`SEC-15`, `SEC-21`, `SEC-26`–`SEC-28`, `SEC-34`; **OWASP ASVS 5.0 V6–V11** & **RFC 9700 / BCP 240**).

**Activation Condition:** Load together with `SKILL.md` whenever building or auditing authentication, password/token hashing, JWTs, OAuth 2.0/OIDC, WebAuthn/Passkeys, SAML SSO, BOLA/BFLA/BOPLA authorization, multi-tenant isolation, session cookies, or AEAD cryptography. For stack-specific framework APIs and CVEs, pair with the matching pack in `resources/stacks/` (e.g., `baas-nextjs-payments.md` for Next.js Edge cookies & Supabase `getUser()`, `python.md`, `go.md`, `php.md`, `java.md`, `rust.md`).

## Identity & Access Control Matrix (OWASP ASVS 5.0)

| Surface | ASVS 5.0 | Mandatory Baseline Control |
| :--- | :---: | :--- |
| **Passwords & Tokens (`SEC-05`, `SEC-28`)** | V6.2 / V11 | Argon2id (`>= 19 MiB`, `t >= 2`), bcrypt (`cost >= 12`), or `scrypt` (`N = 2^17`); hash `>= 128-bit` CSPRNG reset/API tokens at rest |
| **Self-Contained JWTs (`SEC-06`)** | V9 | Pin `algorithms`, `iss`, `aud`, `exp`, `typ`; ignore untrusted `jku`/`x5u`/`jwk` headers; sanitize `kid` against a static key map |
| **OAuth 2.0 / OIDC (`SEC-06`)** | V10 | Auth Code + PKCE (`S256`) for all clients, exact `redirect_uri`, `state`/`nonce`, `iss` (RFC 9207), refresh rotation + reuse revocation, no auto-link on unverified email |
| **WebAuthn / Passkeys (`SEC-06`, `SEC-28`)** | V6.7 | Exact `clientDataJSON.origin` & `type`, `rpIdHash`, server-side `UP`/`UV` bit checks, single-use `60–120s` challenge, `signCount` aware of synced vs device-bound keys |
| **SAML 2.0 SSO (`SEC-06`, `SEC-01`)** | V6.8 | Single XML parser for signature + extraction, DTD/entity ban, strict assertion/XPath binding, reject multiple `SignedInfo`/duplicate assertions |
| **Authorization & Multi-Tenancy (`SEC-03`, `SEC-04`)** | V8 | DAL ownership/tenant predicates (BOLA), per-action role/policy gates (BFLA), strict DTO allowlists (BOPLA), transaction-local DB tenant scoping (`set_config(..., true)`) |
| **Sessions, Magic Links & Recovery (`SEC-14`, `SEC-15`, `SEC-26`)** | V6.4 / V7 | `__Host-` + `HttpOnly; Secure; SameSite=Lax/Strict`, rotate ID on login/privesc, `POST`-only magic-link consumption, canonical email normalization, pinned `APP_BASE_URL` |
| **AEAD Crypto & Key Lifecycle (`SEC-07`, `SEC-21`)** | V11 / V14 | Constant-time comparisons, AEAD (`AES-256-GCM`/`ChaCha20-Poly1305`), versioned `key_id` rotation, KMS DEK/KEK envelope encryption, per-record AAD binding |

## Patterns

### Weak Password/Token Hashing & Non-Cryptographic PRNGs (`SEC-05`, `SEC-28`)

- **Tell:** Hashing passwords with `md5`, `sha1`, unsalted `sha256`, or `bcrypt` cost `< 10`; feeding passwords `> 72` UTF-8 bytes into `bcrypt` without explicit length enforcement (`CWE-328` silent truncation); storing plaintext password-reset tokens or API keys in the DB; hashing 6-digit OTPs with plain SHA-256; or generating tokens/OTPs with `Math.random()`, `random.randint()`, `math/rand`, or `rand()`/`mt_rand()`.
- **Why:** Fast hashes crack at billions of guesses per second on GPUs, `bcrypt` silently ignores bytes past byte 72 (causing distinct long passphrases sharing a 72-byte prefix to verify as identical), plain SHA-256 over a 6-digit space reverses in milliseconds, plaintext reset tokens yield instant ATO on read-replica/backup leaks, and non-cryptographic PRNGs have predictable internal state (`SEC-05`, `SEC-28`).
- **Fix:** Prefer **Argon2id** (`memoryCost >= 19456 KiB`, `timeCost >= 2`, `parallelism >= 1`) or zero-dependency Node.js `crypto.scrypt` (`N = 131072`, `r = 8`, `p = 1`, raising `maxmem` above 128 MiB because Node's 32 MiB default fails); if legacy **bcrypt** (`cost >= 12`) is required, reject or explicitly cap input passwords at `<= 72` UTF-8 bytes (or migrate to Argon2id on login). Screen new/changed passwords against breached-password corpora (NIST SP 800-63B-4 / ASVS `V6.2.4`, e.g., HIBP k-anonymity 5-char SHA-1 prefix API) rather than forcing brittle complexity rules. Generate reset/API tokens (`>= 128-bit` / 32 bytes) and OTPs exclusively from OS CSPRNGs (`crypto.randomBytes`/`randomInt`, Python `secrets`, Go `crypto/rand`, PHP `random_bytes`/`random_int`, Rust `OsRng`), store reset/API tokens as SHA-256/HMAC digests, and protect short OTPs with Argon2id or HMAC-pepper plus `3–5` max attempts and a `5–10 min` TTL (`SEC-05`, `SEC-28`).

### JWT Forgery & JWE Pitfalls: Algorithm Confusion, `kid`/`jku`/`x5u` Injection, `p2c` DoS & Invalid Curves (`SEC-06`, `SEC-01`, `SEC-08`, `SEC-27`)

- **Tell:** Calling `jwt.decode()` without signature verification, accepting `alg: "none"`, omitting an explicit algorithm allowlist (`RS256` vs `HS256`), resolving `header.kid` directly into a filesystem path or SQL query, fetching remote JWKS/certs from untrusted `jku`/`x5u` headers, trusting embedded `jwk` headers, omitting `typ`/`aud` checks so a refresh or ID token is accepted as an access token, or decrypting untrusted JWE (`PBES2-*` / `ECDH-ES`) tokens without capping PBKDF2 iteration counts (`p2c`) or using a patched JOSE library enforcing curve-point validation.
- **Why:** Unpinned algorithms let attackers sign forged tokens with an RSA public key as an HMAC secret; `kid` traversal to `/dev/null` forces an empty HMAC key (or triggers SQLi in key lookup tables); untrusted `jku`/`x5u` enables SSRF and verification against attacker-hosted keys; missing `typ`/`aud` permits cross-endpoint token confusion; uncapped JWE `p2c` headers (`p2c: 2147483647`) cause instant CPU DoS, and missing ECDH invalid-curve checks leak static decryption keys (`SEC-06`, `SEC-27`, ASVS V9).
- **Fix:** Verify every JWT against a server-pinned JWKS/key map (never fetch URLs from `jku`/`x5u` and never trust inline `jwk`), validate `kid` strictly against an in-memory map of server-owned key IDs, pin `algorithms`, `issuer`, `audience`, and expected `typ`, and verify server-side revocation state for sensitive sessions. When accepting JWE, forbid `PBES2-*` unless required (and cap `maxPBES2Count` strictly, e.g., `<= 100_000`), use maintained JOSE libraries enforcing on-curve ECDH validation, and keep TLS runtimes (`OpenSSL 3.5+` / BoringSSL / Go `crypto/tls` / `aws-lc-rs`) current for hybrid post-quantum TLS readiness (`X25519MLKEM768`) (`SEC-06`, `SEC-27`, `SEC-31`):
  ```ts
  // Hardened JWT verification (Node.js `jose` — pins alg, iss, aud, typ; ignores jku/x5u/jwk; fails closed if env unset)
  import { createRemoteJWKSet, jwtVerify } from 'jose';

  function requireEnv(name: string): string {
    const val = process.env[name]?.trim();
    if (!val) throw new Error(`Missing required env var: ${name}`);
    return val;
  }

  const IDP_ISSUER = requireEnv('IDP_ISSUER');
  const API_AUDIENCE = requireEnv('API_AUDIENCE');
  const JWKS = createRemoteJWKSet(new URL(requireEnv('IDP_JWKS_URL'))); // server-pinned URL only

  export async function verifyAccessToken(token: string) {
    const { payload, protectedHeader } = await jwtVerify(token, JWKS, {
      algorithms: ['EdDSA', 'ES256', 'RS256'], // explicit asymmetric allowlist; never HS* + RS* mix
      issuer: IDP_ISSUER,
      audience: API_AUDIENCE,
      typ: 'at+jwt', // RFC 9068 access token; match your IdP's exact typ (e.g., 'JWT' if non-RFC 9068) + aud/iss to block ID/refresh substitution
    });
    if (!protectedHeader.kid || typeof payload.sub !== 'string') {
      throw new Error('Malformed token claims');
    }
    return payload;
  }
  ```

### OAuth 2.0 / OIDC Flaws: Missing PKCE, Mix-Up, Pre-ATO & Refresh Reuse (`SEC-06`, `SEC-28`)

- **Tell:** Using OAuth 2.0 Implicit (`response_type=token`) or ROPC grants, skipping PKCE (`S256`) or `state`/`nonce`, sharing a single token store across OAuth `state` and Magic Links/verification tokens without purpose/type scoping (`CVE-2026-110862`), using wildcard/prefix `redirect_uri` checks, omitting `iss` validation across multiple IdPs, skipping client authentication on OIDC/MCP refresh-token grants (`CVE-2026-53512`), accepting OAuth client assertions (`private_key_jwt` / RFC 7522) across non-token endpoints (PAR, Device, Revocation) without strict issuer `aud` scoping or validating RFC 8693 Token Exchange `iss`/`aud`, skipping strict OAuth 2.1 access-token claims/issuer validation (`GHSA-3vm6-7667-4q5h`), auto-linking an OAuth login to an existing password account purely by matching `email` (ignoring `email_verified` or unverified pre-registration), allowing unverified phone numbers or partially-confirmed accounts to be claimed and trusted by OTP sign-in (`CVE-2026-134322`, `GHSA-r7g6-jjgr-mh3q`), or issuing non-rotating refresh tokens.
- **Why:** Missing PKCE enables authorization-code interception/injection; missing `iss` enables multi-IdP **mix-up attacks** (RFC 9207); un-scoped verification/state tables allow an OAuth `state` token to be replayed as a Magic Link for cross-account takeover (`CVE-2026-110862`); missing refresh-token client authentication permits replay across OIDC/MCP plugins (`CVE-2026-53512`); loose client-assertion `aud` or RFC 8693 trust checks allow cross-endpoint assertion replay and IdP token substitution; improper OAuth 2.1 access-token validation (`GHSA-3vm6-7667-4q5h`) accepts unverified/mismatched tokens; auto-linking unverified emails, claiming unverified phone numbers (`CVE-2026-134322` in `better-auth`), or allowing login/recovery on partially-confirmed accounts (`GHSA-r7g6-jjgr-mh3q` in `supabase/gotrue`) enables **Pre-Account Takeover (Pre-ATO)** where an attacker pre-binds a victim's email or phone number to an attacker account so the victim's subsequent OAuth or OTP sign-in yields a session controlled by the attacker; unrotated refresh tokens grant silent indefinite access after theft (`SEC-06`, RFC 9700 / ASVS V10).
- **Fix:**
  - Require **Authorization Code + PKCE (`S256`)** for all clients (public and confidential), forbid Implicit and ROPC, enforce **exact `redirect_uri` matching**, validate CSPRNG `state`, OIDC `nonce`, `iss` (RFC 9207), and `aud`, enforce strict **token-purpose domain separation** (never allowing OAuth `state` tokens to redeem Magic Link or password-reset flows), require client authentication on confidential/OIDC/MCP refresh grants, and bind client assertions (`private_key_jwt`) and RFC 8693 Token Exchange strictly to the exact authorization-server issuer `aud` (never reusing tokens across endpoints or unverified issuers).
  - **Block Pre-ATO (Email, Phone & Partially-Confirmed Accounts):** Never auto-link a federated login to an existing account unless both the provider asserts `email_verified === true` AND the local account email was already verified (otherwise prompt authenticated explicit linking, or invalidate unverified local credentials on verified IdP takeover). Never persist or look up a phone number as a login identifier until OTP verification succeeds (`phone_verified = true`), and reject account-recovery or linking shortcuts on partially-confirmed accounts (`CVE-2026-134322`, `GHSA-r7g6-jjgr-mh3q`).
  - Enforce **Atomic Single-Use Redemption & Refresh Token Rotation with Reuse Detection** (or sender-constrained DPoP/mTLS): consume authorization codes, device codes, and rotating refresh tokens in a single atomic SQL update (`WHERE used_at IS NULL`) so concurrent redemption bursts cannot fork token families or redeem one code twice (`CVE-2026-53517`/`53518`, `CVE-2026-59402`/`59421`); if an already-rotated refresh token is presented again, revoke the entire token family immediately (`SEC-06`, `SEC-24`):
  ```sql
  -- Atomic refresh-token consumption & reuse-family revocation (PostgreSQL)
  UPDATE refresh_tokens
     SET used_at = now()
   WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()
  RETURNING id, family_id, user_id;
  -- If 0 rows returned and token_hash exists with used_at IS NOT NULL:
  -- UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $family_id;
  ```

### TOTP Replay, MFA Recovery Codes & OAuth DCR / Device Flow / RP-Initiated Logout (`SEC-06`, `SEC-14`, `SEC-26`, `SEC-28`)

- **Tell:** Verifying 6-digit TOTP codes without recording the last accepted time-step; storing plaintext or reusable MFA recovery codes without user alerts on use/regeneration; exposing open OAuth 2.0 Dynamic Client Registration (**RFC 7591**) accepting `javascript:`/`data:` or private-network `redirect_uris`/`jwks_uri` (`GHSA-vg67-6p2g-mfhc`); running OAuth 2.0 Device Authorization (**RFC 8628**) without strict polling rate limits or explicit device confirmation; or implementing OIDC **RP-Initiated Logout** with an unvalidated `post_logout_redirect_uri` or missing `id_token_hint`.
- **Why:** Replaying a shoulder-surfed or phished TOTP code within its 30–90s acceptance window hijacks a second session; plaintext or multi-use backup codes bypass MFA permanently on DB read leaks; unvalidated RFC 7591 DCR URLs trigger stored XSS and SSRF during OAuth redirects/JWKS fetches; unconstrained RFC 8628 Device Flow invites device-code phishing and polling DoS; and unvalidated logout redirects enable open-redirect phishing and forced logout CSRF (`SEC-06`, `SEC-14`, `SEC-26`, ASVS V6/V10).
- **Fix:** Atomically record and advance `last_used_totp_step` in the database on every successful TOTP login (`UPDATE mfa_devices SET last_used_step = $step WHERE user_id = $uid AND last_used_step < $step`) so each code executes once. Generate 8–10 single-use CSPRNG recovery codes (`>= 64-bit` entropy each), store only SHA-256/HMAC-peppered digests, mark consumed codes atomically, and trigger an immediate out-of-band security alert on use or regeneration. Restrict/authenticate RFC 7591 DCR endpoints and enforce exact `https:` public URL validation (plus SSRF IP pinning on `jwks_uri`/`logo_uri`); enforce RFC 8628 `interval` throttling (`slow_down`), short expiry (`<= 10 min`), and explicit user verification displaying device context; and in OIDC RP-Initiated Logout, verify `id_token_hint` (signature + issuer) and match `post_logout_redirect_uri` strictly against pre-registered exact client URIs (`SEC-06`, `SEC-26`, `SEC-28`).

### WebAuthn / Passkey Server Verification Pitfalls (`SEC-06`, `SEC-28`, `SEC-34`)

- **Tell:** Validating WebAuthn assertions by checking only `rpId` while accepting loose `origin` suffixes (`.endsWith("example.com")`), exposing passkey registration/enrollment endpoints without an authenticated session and recent re-authentication, requesting `userVerification: "required"` in client options without inspecting the `UV` bit (`0x04`) in server-side `authenticatorData` (or losing `UV` state across distributed session serialization), reusing or failing to expire/delete challenges atomically, or treating `signCount === 0` as a cloning error on cloud-synced passkeys.
- **Why:** Loose origin checks allow lookalike phishing proxies; unauthenticated or un-reauthenticated enrollment endpoints let attackers bind their own passkey to a victim account (**Passkey Enrollment Injection**, e.g. `CVE-2026-54460`, `CVE-2026-55196`); omitting server-side `UV` validation or breaking `UV` session serialization (`CVE-2026-47841`) lets modified clients downgrade biometric/PIN login to silent presence-only auth; unconsumed challenges allow assertion replay; naive `signCount` enforcement either ignores real hardware-key cloning or locks out legitimate synced-passkey users (`SEC-06`, ASVS V6.7).
- **Fix:** Require an authenticated session plus recent re-authentication before enrolling a new passkey; generate a `>= 16-byte` CSPRNG challenge stored server-side (`60–120s` TTL) and delete it atomically on first verification attempt; verify exact `clientDataJSON.origin` allowlist, `clientDataJSON.type` (`webauthn.create`/`webauthn.get`), `rpIdHash === SHA256(expectedRpId)`, `UP` (`0x01`) + required `UV` (`0x04`) flags (preserving `UV` integrity across session stores), and enforce monotonic `signCount` checks on **device-bound** credentials (flagging regression when both stored and new counters are `> 0`, without breaking `0`-counter synced passkeys) (`SEC-06`, `SEC-28`):
  ```ts
  // Server-side WebAuthn assertion guard (paired with @simplewebauthn/server or fido2-lib)
  const challenge = await consumeChallengeAtomically(req.session.id); // single-use, <= 120s TTL
  if (!challenge) throw new AuthError('Missing or replayed WebAuthn challenge');

  const verification = await verifyAuthenticationResponse({
    response: body,
    expectedChallenge: challenge,
    expectedOrigin: ALLOWED_ORIGINS, // exact string[] allowlist e.g. ['https://app.example.com'], never endsWith()
    expectedRPID: 'app.example.com',
    requireUserVerification: true,   // enforces authenticatorData UV flag (0x04) + UP flag (0x01)
    credential: storedPasskey,
  });
  if (!verification.verified) throw new AuthError('Invalid passkey assertion');
  const nextCounter = verification.authenticationInfo.newCounter;
  if (storedPasskey.counter > 0 && nextCounter <= storedPasskey.counter) {
    await flagClonedHardwareKey(storedPasskey.id); // device-bound clone signal (synced keys stay 0)
    throw new AuthError('Possible cloned hardware authenticator');
  }
  await updatePasskeyCounter(storedPasskey.id, nextCounter); // persist updated counter so clone detection stays active
  ```

### SAML 2.0 XML Signature Wrapping (XSW) & Parser Differentials (`SEC-06`, `SEC-01`)

- **Tell:** Parsing SAML assertions with one XML library for signature verification and another (or loose XPath like `//Assertion`) for extracting `NameID`/roles, permitting DTD/XML comments inside `NameID`, or running unpatched SAML/XML-signature libraries (`CVE-2025-29774` in `xml-crypto` multiple `SignedInfo` references; `CVE-2025-25291` in `ruby-saml` REXML vs Nokogiri differential).
- **Why:** Attackers wrap a legitimately signed assertion in an ignored node while placing a forged admin assertion where application logic reads it, or exploit XML parser differentials and comment truncation (`admin<!-- -->@evil.com`) for full enterprise SSO bypass (`SEC-06`, `SEC-01`).
- **Fix:** Use a single maintained, patched SAML library (verified via lockfile audit), disable DTD/external entities completely, enforce strict schema validation and single-assertion/single-`SignedInfo` rules, extract `NameID`/attributes **exclusively from the exact signed node validated by the signature verifier**, verify `InResponseTo`, `AudienceRestriction`, `Destination`, and `NotBefore`/`NotOnOrAfter`, and reject replayed assertion IDs (`SEC-06`, `SEC-01`).

### Object/Function/Property Authorization (BOLA, BFLA, BOPLA) & Multi-Tenant Pool Leaks (`SEC-03`, `SEC-04`, `SEC-13`, `SEC-34`)

- **Tell:** Fetching/mutating records by primary key alone (`WHERE id = $1`), protecting admin/staff routes only in UI navigation or coarse middleware without per-action role checks (**BFLA**), binding raw request bodies (`req.body`, `$request->all()`) straight into ORM models (**BOPLA**), or calling session-level `SET app.current_tenant = ...` on pooled PostgreSQL connections (e.g., PgBouncer transaction pooling) or sharing mutable tenant globals across async requests.
- **Why:** Missing DAL predicates let any user hijack peer/cross-tenant records (BOLA); missing endpoint role guards let standard users call `/api/admin/*` or destructive tenant actions (BFLA); raw body binding lets attackers set `role: "admin"` or `credits: 999999` (BOPLA); session-level `SET` on a pooled DB connection bleeds Tenant A's RLS context into Tenant B's next request (`SEC-03`, `SEC-04`, `SEC-13`, ASVS V8).
- **Fix:** Enforce object ownership + tenant predicates inside every DAL query, require explicit per-action role/policy guards on every privileged handler, parse all inputs through strict allowlist DTOs (`Zod .strict()`, Pydantic `extra="forbid"`, Go `DisallowUnknownFields`, Laravel `validated()`), and scope multi-tenant DB sessions strictly inside explicit transactions using **`set_config(..., true)`** (`SET LOCAL`) paired with fail-closed `current_setting('app.current_tenant', false)` and request-scoped `AsyncLocalStorage.run()` (`SEC-03`, `SEC-04`, `SEC-34`):
  ```sql
  -- Multi-tenant fail-closed transaction + DAL BOLA guard (safe under PgBouncer transaction mode)
  BEGIN;
  SELECT set_config('app.current_tenant', $1, true); -- is_local = true: auto-clears on COMMIT/ROLLBACK
  -- RLS policy uses current_setting('app.current_tenant', false) so unset context errors instead of matching NULL
  DELETE FROM orders WHERE id = $2 AND tenant_id = $1 AND user_id = $3 RETURNING id;
  COMMIT;
  ```

### Session Fixation, Cookie Hardening, Constant-Time Equality & AEAD Key Lifecycle (`SEC-07`, `SEC-21`, `SEC-26`; ASVS V7, V11, V14)

- **Tell:** Setting session cookies without `HttpOnly`, `Secure`, `SameSite`, or `__Host-` prefix; keeping the same session ID across login/privilege escalation; leaving existing sessions active after password reset or MFA change; comparing API keys/HMACs with `===`/`==`; encrypting data at rest with `AES-ECB`, unauthenticated `AES-CBC`, static IVs/nonces, or a single unversioned master key without KMS envelope wrapping or AAD binding.
- **Why:** Weak cookie flags expose sessions to XSS, CSRF, and subdomain cookie tossing (`Domain=.example.com`); static IDs enable session fixation; non-constant-time equality leaks timing side channels; unauthenticated ciphers allow ciphertext tampering and padding oracles; unversioned keys block emergency rotation, missing AAD allows cross-row ciphertext swapping between records/tenants, and reusing or exceeding `2^32` random 96-bit `AES-256-GCM` nonces under one key breaks GCM authenticity (`SEC-07`, `SEC-21`, `SEC-26`, ASVS V7 / V11 / V14).
- **Fix:** Name session cookies with `__Host-` (forces `Secure`, `Path=/`, and omits `Domain`) alongside `HttpOnly; SameSite=Lax` (or `Strict`) and bounded idle + absolute TTLs; regenerate session IDs on login/privilege change and revoke active sessions/refresh families on password or MFA changes (`SEC-26`). Compare all secrets/HMACs in constant time (`crypto.timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare`, `hash_equals`, `subtle::ConstantTimeEq`) (`SEC-07`). For application encryption (`SEC-21`), use **AEAD** (`AES-256-GCM` or `ChaCha20-Poly1305`) with a fresh 12-byte CSPRNG nonce per write, explicitly enforce a 16-byte authentication tag (`{ authTagLength: 16 }` in Node.js `createDecipheriv` to block `CWE-347` tag-truncation forgery), prefix every ciphertext with a **versioned `key_id`** for zero-downtime key rotation (decrypt with prior keys, encrypt with active key), use **KMS envelope encryption** (per-record/per-tenant DEK wrapped by a KMS/HSM KEK) so KEK rotation avoids bulk re-encryption, bind version + `key_id` + record context (`v2|key_id|tenant_id|record_id|column`) as **AAD**, and rotate random-nonce `AES-256-GCM` keys well before `2^32` encryptions (or use `XChaCha20-Poly1305` / `AES-GCM-SIV` for high-volume random nonces):
  ```ts
  // Versioned AEAD field encryption with AAD binding & strict 16-byte GCM tag (ASVS V11, CWE-347)
  import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

  export function encryptField(plaintext: string, keyId: string, dek: Buffer, aadContext: string): string {
    if (dek.length !== 32) throw new Error('Invalid AES-256 DEK length');
    const iv = randomBytes(12); // rotate DEK well before 2^32 random AES-GCM writes (or use KMS DEK per record)
    const cipher = createCipheriv('aes-256-gcm', dek, iv, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(`v2|${keyId}|${aadContext}`, 'utf8')); // binds version, keyId & record/tenant context
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return `v2:${keyId}:${iv.toString('base64url')}:${ct.toString('base64url')}:${cipher.getAuthTag().toString('base64url')}`;
  }

  export function decryptField(envelope: string, keyring: Map<string, Buffer>, aadContext: string): string {
    const parts = envelope.split(':');
    if (parts.length !== 5) throw new Error('Invalid ciphertext envelope');
    const [ver, keyId, ivB64, ctB64, tagB64] = parts;
    const dek = ver === 'v2' ? keyring.get(keyId) : undefined;
    if (!dek || dek.length !== 32) throw new Error('Invalid or retired key');
    const iv = Buffer.from(ivB64, 'base64url');
    const ct = Buffer.from(ctB64, 'base64url');
    const tag = Buffer.from(tagB64, 'base64url');
    if (iv.length !== 12 || tag.length !== 16) throw new Error('Invalid GCM IV or authentication tag length');
    const decipher = createDecipheriv('aes-256-gcm', dek, iv, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(`${ver}|${keyId}|${aadContext}`, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  }
  ```

### Account Enumeration, OTP/SMS Bombing, Magic-Link `GET` Pre-Consumption & Unicode ATO (`SEC-14`, `SEC-15`, `SEC-27`)

- **Tell:** Returning distinct login/reset errors (`"Email not found"` vs `"Wrong password"`), leaving `/send-otp`, `/magic-link`, or `/invite` uncapped against SMS/email bombing, consuming single-use magic-link or verification tokens on a `GET` request, building reset/magic links from `req.headers.host` / `X-Forwarded-Host`, sending auth emails from domains lacking `SPF`/`DKIM`/`DMARC` (`p=reject`) alignment, trusting `X-Forwarded-For` blindly (`trust proxy: true`), validating email syntax **before** Unicode normalization (`CVE-2026-73420` homoglyph `@` bypass) or omitting canonical Unicode NFKC/confusable checks (e.g., Turkish `ı`/`İ`, Kelvin `K` → `k`, `ß` → `ss`, or Cyrillic/Latin homoglyphs colliding with existing usernames/emails), or checking `if (session)` truthiness when an auth library returns an error-populated object on configuration failure (`CVE-2026-73421`).
- **Why:** Distinct errors/timing leak valid accounts; uncapped OTP/invite routes rack up massive SMS/email bills (cost DoS); corporate email scanners (Microsoft Safe Links, Proofpoint) pre-fetch `GET` links and burn single-use tokens (or trigger unintended auth state mutations); spoofed `Host` headers hijack reset links to attacker domains; normalizing Unicode *after* email validation allows fullwidth/homoglyph `@` spoofing (`CVE-2026-73420`), and existence-only auth checks fail open when error objects are truthy (`CVE-2026-73421`) (`SEC-14`, `SEC-15`, `SEC-27`, `SEC-34`, ASVS V6.4).
- **Fix:**
  - Return uniform responses (`"Invalid credentials"`, `"If that account exists, a link was sent"`) with constant-work dummy password verification on unknown accounts, and apply layered per-IP, per-account, and per-phone/email cooldown + exponential backoff (avoiding permanent lockout DoS).
  - **Magic Links, Email Verification & Email Change:** Make `GET /auth/verify?token=...` strictly idempotent/read-only (render a lightweight confirmation page), and consume the single-use hashed token only on explicit **`POST`** submission (`SEC-14`). For email-address changes, require recent re-authentication/MFA, verify ownership of the **new** email via `POST` before cutting over, send an immediate security alert (with rollback/support guidance) to the **old** email, and rotate active sessions (`SEC-14`, `SEC-26`).
  - **Canonical Identifiers, Email Auth & Fail-Closed Auth Checks:** Normalize Unicode (NFKC + ASCII lowercase domain via Punycode/IDNA) **before** email/username syntax validation, reject mixed-script confusables and control characters, enforce DB-level `UNIQUE` on the canonical normalized column, enforce `SPF` + `DKIM` + `DMARC` (`p=reject`) alignment on transactional auth-sending domains, and guard protected routes by asserting explicit authenticated principal fields (`session?.user?.id && !session.error`) rather than bare object truthiness (`SEC-34`).
  - Construct all absolute auth/reset URLs from a pinned server-side `APP_BASE_URL` env config, and pin exact trusted proxy hop counts or CIDRs (`SEC-15`). Require phishing-resistant MFA (Passkeys/WebAuthn or TOTP with hashed backup codes) on admin/billing accounts.

## Identity & Access Checklist

- [ ] Passwords use Argon2id, `crypto.scrypt` (`N = 2^17`, `maxmem > 128 MiB`), or length-capped (`<= 72` UTF-8 bytes) bcrypt (`cost >= 12`) with breached-password screening (HIBP k-anonymity / ASVS V6.2.4); high-entropy reset/API tokens and single-use MFA recovery codes are hashed at rest and all tokens/OTPs use OS CSPRNGs (`SEC-05`, `SEC-28`).
- [ ] JWTs pin `algorithms`, `iss`, `aud`, `exp`, and `typ` against server-configured keys/JWKS (ignoring `jku`/`x5u`/`jwk` and validating `kid` against a static key map), and JWE caps PBES2 `p2c` iterations and enforces on-curve ECDH validation (`SEC-06`, `SEC-27`).
- [ ] OAuth/OIDC enforces Auth Code + PKCE (`S256`), exact `redirect_uri`, `state`/`nonce`, `iss` (RFC 9207), refresh-token rotation with reuse-family revocation, blocks Pre-ATO auto-linking on unverified emails, hardens RFC 7591 DCR / RFC 8628 Device Flow / RP-Initiated Logout (`id_token_hint` + exact `post_logout_redirect_uri`), and prevents TOTP time-step replay atomically (`SEC-06`, `SEC-26`, `SEC-28`).
- [ ] WebAuthn/Passkey verification checks exact `origin`, `type`, `rpIdHash`, server-side `UP` + `UV` flags, atomic single-use `60–120s` challenges, and device-bound `signCount` regression (`SEC-06`, `SEC-28`).
- [ ] SAML SSO uses a single patched XML parser with DTD disabled, extracts claims only from the verified signed node, and blocks assertion replay (`SEC-06`, `SEC-01`).
- [ ] Every DAL query enforces `user_id`/`tenant_id` (BOLA), every privileged action enforces role/policy checks (BFLA), DTOs strip/forbid unknown fields (BOPLA), and pooled multi-tenant DB sessions use transaction-local `set_config(..., true)` + fail-closed `current_setting(..., false)` (`SEC-03`, `SEC-04`, `SEC-13`, `SEC-34`).
- [ ] Session cookies use `__Host-`, `HttpOnly`, `Secure`, `SameSite`, rotate on login/privesc, and revoke on password/MFA change; secret comparisons are constant-time and at-rest encryption uses AEAD with unique nonces, versioned `key_id` rotation, KMS DEK/KEK wrapping, and per-record AAD binding (`SEC-07`, `SEC-21`, `SEC-26`, ASVS V11).
- [ ] Auth/OTP/invite endpoints enforce uniform errors, per-IP + per-account rate/bombing limits, `POST`-only magic-link consumption, re-authenticated email changes with old-email alerts, canonical Unicode identifier normalization, pinned `APP_BASE_URL`, and exact trusted-proxy CIDRs (`SEC-14`, `SEC-15`, `SEC-26`, `SEC-27`).
