# web-security-identity

> Backend Security: Rules for AI Coding Agents. Multi-Language Identity, Access & Session Module
> Part of `sevia` (`web-security`) v1.0.0. Read together with `SKILL.md` (the core).

This module deep-dives identity, authentication, OAuth 2.0 / OIDC (RFC 9700), object/property-level authorization (BOLA/BOPLA), session cookies, constant-time comparisons, and AEAD cryptography across **Node.js/TypeScript, Python (FastAPI/Django), Go, and PHP (Laravel)**. For Next.js Edge cookie leaks and Supabase `getUser()` / RLS specifics, see `resources/stacks/baas-nextjs-payments.md`.

## How to Use This Module

- Load together with `SKILL.md` whenever building or auditing login flows, tokens, permissions, session cookies, or encryption.
- Every entry follows **Tell** (vulnerable pattern), **Why** (exploitation mechanism), and **Fix** (cross-ecosystem remediation) citing `SEC-XX`.

## Patterns

### Weak Password or Token Hashing (`SEC-05`)

- **Tell:** Passwords hashed with `md5`, `sha1`, unsalted `sha256`, or `bcrypt` with cost `< 10`; password-reset tokens or API keys stored in plaintext in the database; or low-entropy 6-digit OTPs hashed with plain SHA-256.
- **Why:** Fast hashes crack at billions of guesses per second on GPUs, plain SHA-256 on short OTPs is trivially brute-forced, and plaintext reset tokens allow instant account takeover if a read-replica or backup leaks (`SEC-05`).
- **Fix:** Hash passwords with **Argon2id** (`memoryCost >= 19456 KiB`, `timeCost >= 2`, `parallelism >= 1`) as the primary default, **bcrypt** (`cost >= 12`), or zero-dependency Node.js `crypto.scrypt` at OWASP Password Storage Cheat Sheet minimum (`N = 2^17 = 131072`, `r = 8`, `p = 1`, raising `maxmem` above 128 MiB because Node's 32 MiB default fails); hash high-entropy (`>= 128-bit` / 32-byte CSPRNG) reset/API tokens with SHA-256/HMAC before DB storage, and protect low-entropy OTPs with Argon2id/HMAC-pepper + strict attempt caps (`SEC-05`, `SEC-28`):
  - **Node.js:** `argon2.hash(pw, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2 })` (or zero-dep `crypto.scrypt(pw, salt, 64, { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 }, cb)`) / `crypto.createHash('sha256').update(rawToken).digest('hex')`
  - **Python:** `argon2.PasswordHasher(memory_cost=19456, time_cost=2).hash(pw)` / `hashlib.sha256(raw_token.encode()).hexdigest()`
  - **Go:** `argon2.IDKey([]byte(pw), salt, 2, 19456, 1, 32)` / `sha256.Sum256([]byte(rawToken))`
  - **PHP/Laravel:** `Hash::driver('argon2id')->make($pw, ['memory' => 19456, 'time' => 2])` / `hash('sha256', $rawToken)`

### Unverified JWTs & Algorithm Confusion (`SEC-06`)

- **Tell:** Calling `jwt.decode(token)` without signature verification, accepting `alg: "none"`, omitting an explicit algorithm allowlist (`RS256` vs `HS256`), or trusting unverified cookie claims on the server.
- **Why:** Attackers forge arbitrary user IDs and admin roles or sign tokens with a public RSA key treated as an HMAC secret (`SEC-06`).
- **Fix:** Always verify signatures with a pinned algorithm allowlist and validate `iss`, `aud`, `exp`, and `nbf`:
  - **Node.js (`jose`):** `await jwtVerify(token, jwks, { algorithms: ['RS256'], issuer, audience })`
  - **Python (`PyJWT`):** `jwt.decode(token, key, algorithms=["RS256"], audience=aud, issuer=iss)`
  - **Go (`golang-jwt/v5`):** `jwt.Parse(token, keyFunc, jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(aud))`
  - **PHP (`firebase/php-jwt`):** `JWT::decode($token, new Key($publicKey, 'RS256'))`

### Insecure OAuth 2.0 & OIDC Flows (ASVS V10 / RFC 9700) (`SEC-06`)

- **Tell:** Using OAuth 2.0 Implicit (`response_type=token`) or Resource Owner Password Credentials (ROPC) grants, omitting PKCE (`S256`) or `state`/`nonce` validation, allowing wildcard or prefix-matched `redirect_uri` values, or skipping `iss`/`aud` verification on authorization responses and ID tokens.
- **Why:** Implicit tokens leak via browser history, referrer headers, and XSS; missing PKCE enables authorization code interception/injection; wildcard `redirect_uri` allows code exfiltration via open redirects; and missing `iss` validation enables OAuth mix-up attacks across multiple IdPs (`SEC-06`, RFC 9700 / BCP 240).
- **Fix:**
  - Use **Authorization Code Flow + PKCE (`code_challenge_method=S256`)** for **all** client types (public and confidential); remove Implicit and ROPC grants.
  - Enforce **exact string matching** on pre-registered `redirect_uri` values (no wildcards or substring matches).
  - Bind every authorization request with a CSPRNG `state` (CSRF protection) and OIDC `nonce`, validate `iss` (RFC 9207) and `aud` on callback/ID tokens, keep access tokens short-lived, and rotate refresh tokens on use (`SEC-06`, `SEC-28`).

### ID-Only Lookup Without Ownership Scope: BOLA / IDOR (`SEC-03`)

- **Tell:** Fetching, updating, or deleting records by primary key alone (`WHERE id = $1`) or relying solely on router/edge middleware without scoping the Data Access Layer query.
- **Why:** Any authenticated user can swap an ID/UUID to read, modify, or delete another user's or tenant's private records (`SEC-03`).
- **Fix:** Enforce ownership/tenant predicates directly inside every data-layer query:
  - **SQL / Node.js:** `DELETE FROM orders WHERE id = $1 AND user_id = $2 AND tenant_id = $3`
  - **Python (SQLAlchemy / Django):** `Order.objects.filter(id=order_id, user=request.user).first()`
  - **Go (`database/sql`):** `db.ExecContext(ctx, "UPDATE docs SET title=$1 WHERE id=$2 AND owner_id=$3", title, id, userID)`
  - **PHP (Laravel):** `$request->user()->orders()->whereKey($id)->firstOrFail()` + Policy authorization (`$this->authorize('update', $order)`).

### Raw Body Mass Assignment: BOPLA (`SEC-04`, `SEC-13`)

- **Tell:** Passing `req.body`, `await request.json()`, `$request->all()`, or unvalidated dicts directly into ORM `.create()`/`.update()` calls.
- **Why:** Attackers inject extra fields (`{"role": "admin", "credits": 999999, "is_verified": true}`) to escalate privileges or mint balance (`SEC-04`, `SEC-13`).
- **Fix:** Parse inputs through strict allowlist DTOs that reject or strip unknown fields, and bind sensitive columns (`role`, `credits`, `tenant_id`) strictly from server state:
  - **Node.js:** `z.object({ displayName: z.string().min(1).max(80) }).strict().parse(body)`
  - **Python (Pydantic v2):** `class ProfileUpdate(BaseModel): model_config = ConfigDict(extra="forbid"); display_name: str`
  - **Go:** `dec := json.NewDecoder(r.Body); dec.DisallowUnknownFields()`
  - **PHP (Laravel):** `$user->update($request->validated())` with explicit `$fillable` on the Model (never `$guarded = []`).

### Predictable OTPs & Non-Cryptographic PRNGs (`SEC-28`)

- **Tell:** Generating OTP codes, reset tokens, or session IDs with `Math.random()`, `random.randint()`, `math/rand`, or `rand()`/`mt_rand()`.
- **Why:** Non-cryptographic PRNGs have predictable internal state, letting attackers guess valid OTPs or session identifiers (`SEC-28`).
- **Fix:** Always use OS-backed CSPRNG APIs (`crypto.randomInt` / `crypto.randomBytes` in Node.js, `secrets.randbelow` / `secrets.token_urlsafe` in Python, `crypto/rand` in Go, `random_int` / `random_bytes` in PHP) and cap OTP attempts at `3–5` with a `5–10 minute` TTL (`SEC-28`).

### Loose Session Cookie Attributes & Session Fixation (`SEC-26`)

- **Tell:** Setting session cookies without `HttpOnly`, `Secure`, or `SameSite`, or retaining the same session ID across login and privilege changes.
- **Why:** Missing `HttpOnly` exposes session tokens to XSS (`document.cookie`), missing `SameSite` enables CSRF, and static session IDs allow session fixation (`SEC-26`).
- **Fix:** Enforce `HttpOnly`, `Secure`, `SameSite=Lax` (or `Strict`), `__Host-` prefix over HTTPS, regenerate session IDs upon authentication/privilege change (`req.session.regenerate`, `request.session.cycle_key()`, `$request->session()->regenerate()`), and revoke refresh tokens on password reset (`SEC-26`).

### Non-Constant-Time Secret Comparison & Unauthenticated Ciphers (`SEC-07`, `SEC-21`)

- **Tell:** Comparing API keys or webhook signatures with `===` / `==`, or encrypting sensitive data with `AES-ECB`, unauthenticated `AES-CBC`, or static IVs/nonces.
- **Why:** Standard string comparison leaks timing side channels, and unauthenticated ciphers allow ciphertext tampering and padding-oracle attacks (`SEC-07`, `SEC-21`).
- **Fix:** Use constant-time comparison (`crypto.timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare`, `hash_equals`) (`SEC-07`), and encrypt at rest using **AEAD** (`AES-256-GCM` or `ChaCha20-Poly1305`) with a fresh 12-byte CSPRNG nonce per operation (`SEC-21`).

### Account Enumeration, Brute-Force Lockout & MFA (`SEC-14`, `SEC-27`)

- **Tell:** Returning distinct login/reset errors (`"Email not found"` vs `"Wrong password"`), skipping per-account + per-IP rate limiting on `/login`, `/otp`, or `/forgot-password`, or allowing password-only access to admin/billing panels without MFA.
- **Why:** Distinct responses or response-time differences let attackers harvest valid user emails (account enumeration), and uncapped login endpoints permit credential stuffing and brute-force attacks (`SEC-14`, `SEC-27`).
- **Fix:** Return uniform generic responses (`"Invalid credentials"`, `"If that account exists, a reset link was sent"`) with comparable server timing (run dummy password hash work on unknown users), enforce layered per-IP and per-account rate limits/backoff (avoiding permanent lockout DoS by pairing exponential backoff or step-up CAPTCHA), and require phishing-resistant MFA (WebAuthn/Passkeys or TOTP with hashed backup codes) on privileged accounts (`SEC-14`, `SEC-27`).

### Untrusted `Host` & `X-Forwarded-*` Header Injection (`SEC-15`)

- **Tell:** Generating password-reset, magic-link, or email-verification URLs from `req.headers.host` or `req.headers['x-forwarded-host']`, or enabling `app.set('trust proxy', true)` unconditionally so any client can spoof `X-Forwarded-For` to bypass IP rate limits.
- **Why:** Attackers send a forged `Host`/`X-Forwarded-Host: evil.example` header during password reset so the victim's email contains a reset token pointing to the attacker's domain, or spoof `X-Forwarded-For` to evade rate limits (`SEC-15`, `SEC-14`).
- **Fix:** Always build absolute auth/reset URLs from a pinned server-side `APP_BASE_URL` env config (never request `Host` headers), and configure proxy trust explicitly to the exact hop count or trusted proxy CIDR (`app.set('trust proxy', 1)` in Express, `ALLOWED_HOSTS` in Django, `TrustedProxies` in Go/Laravel) (`SEC-15`).

## Identity & Access Checklist

- [ ] Passwords use Argon2id, bcrypt (`cost >= 12`), or `crypto.scrypt` (`N = 2^17`); high-entropy reset/API tokens are hashed at rest (`SEC-05`).
- [ ] JWTs/sessions are cryptographically verified with pinned algorithms, and OAuth/OIDC flows follow RFC 9700 (Auth Code + PKCE `S256`, exact `redirect_uri`, `state`/`nonce`, `iss`/`aud`) (`SEC-06`).
- [ ] Every read/write query enforces `user_id` / `tenant_id` ownership in the DAL predicate (`SEC-03`).
- [ ] Input payloads pass strict DTO allowlists excluding `role`, `credits`, and `balance` (`SEC-04`, `SEC-13`).
- [ ] Auth endpoints prevent account enumeration, enforce per-account + per-IP brute-force controls and MFA on privileged accounts, and construct reset URLs from pinned `APP_BASE_URL` (`SEC-14`, `SEC-15`, `SEC-27`).
- [ ] Cookies enforce `HttpOnly`, `Secure`, `SameSite` with rotation (`SEC-26`), secrets use constant-time equality (`SEC-07`), and tokens use CSPRNG (`SEC-28`).
