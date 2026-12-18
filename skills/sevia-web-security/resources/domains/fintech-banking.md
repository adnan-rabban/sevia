# Fintech, Banking Ledgers, SCA Dynamic Linking & FAPI 2.0 Security

> Conditional domain pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (`SEC-03`, `SEC-06`, `SEC-07`, `SEC-13`, `SEC-18`, `SEC-20`, `SEC-21`, `SEC-23`, `SEC-24`, `SEC-25`, `SEC-31`, `SEC-34`; **FAPI 2.0 Security Profile (`RFC 9126` PAR, `RFC 9449` DPoP, `RFC 8705` mTLS, `RFC 9207` `iss`)**, **PSD2/SCA Dynamic Linking**, & **OWASP ASVS 5.0 V2, V6, V8, V10**).

**Activation Condition:** Load **ONLY** when building or auditing financial ledgers, wallet transfers, payouts/disbursements, treasury/maker-checker approvals, step-up transaction signing (SCA), or open-banking/FAPI 2.0 OAuth APIs. Pair with `resources/01-identity-access-session.md` (core OAuth/WebAuthn/KMS) and `resources/03-logic-concurrency-dos-infra.md` (general atomic SQL TOCTOU & idempotency).

## Fintech & Banking Control Matrix

| Surface | Standard / Spec | Mandatory Control |
| :--- | :---: | :--- |
| **Step-Up Auth & SCA (`SEC-06`, `SEC-13`)** | PSD2 RTS Dynamic Linking | Bind single-use MFA/WebAuthn challenge cryptographically to `SHA-256(amount, currency, destination, action, nonce)`; verify exact payload at execution |
| **Maker-Checker Dual Control (`SEC-03`, `SEC-18`, `SEC-24`)** | ASVS V2 / V8 | DB `CHECK (approver_id <> initiator_id)`, immutable `payload_sha256`, atomic `PENDING -> APPROVED -> EXECUTED` transition |
| **Financial OAuth (`SEC-06`, `SEC-31`)** | **FAPI 2.0 Final** | Confidential clients (`private_key_jwt`/`mTLS`), mandatory **PAR (`RFC 9126`)**, PKCE `S256`, **`iss` (`RFC 9207`)**, sender-constrained **DPoP (`RFC 9449`)** or **mTLS (`RFC 8705`)** |
| **Double-Entry Ledger (`SEC-13`, `SEC-24`, `SEC-25`)** | ASVS V2 | Append-only journal (`SUM(signed_amount_minor) = 0`), integer minor units (`BIGINT` / `NUMERIC`, never `FLOAT`), deterministic lock order, reversals only |
| **Payout & Beneficiary Controls (`SEC-14`, `SEC-34`)** | ASVS V2 / V8 | Dynamic-linked beneficiary creation, cooling-off/maker-checker on new destinations, per-tx/daily velocity caps & fail-closed circuit breaker |
| **Settlement Finality & Reconciliation (`SEC-18`, `SEC-20`)** | ASVS V16 | Credit strictly on verified settled webhooks, automated ledger-vs-PSP/bank drift checks, WORM/append-only audit trails |

## Patterns

### Step-Up Authentication & SCA Dynamic Linking (`SEC-06`, `SEC-13`, `SEC-24`)

- **Tell:** Authorizing wire transfers, wallet withdrawals, or beneficiary changes using only an existing login cookie or a generic session flag (`session.mfaVerifiedAt`), without cryptographically binding the MFA/WebAuthn challenge to the specific transaction parameters.
- **Why:** If an attacker hijacks an authenticated session (or uses browser malware/MitM) after the user completes a generic MFA prompt, they can silently swap the destination account or inflate the transfer amount while reusing the generic MFA state (**Dynamic Linking bypass**, `SEC-06`, `SEC-13`).
- **Fix:** Generate a short-lived (`<= 2–5 min`), single-use server-side step-up challenge containing `payloadHash = SHA-256(canonical({ tenantId, userId, action, amountMinor, currency, destinationAccount, challengeId }))`, pass that digest into the WebAuthn/FIDO2 assertion challenge (or out-of-band push/hardware signing payload showing exact amount and payee), and atomically verify and consume the challenge against the exact execution payload inside the transfer transaction (`SEC-06`, `SEC-24`):
  ```ts
  // Transaction-bound SCA Dynamic Linking challenge hash & constant-time verification
  import crypto from 'node:crypto';

  export interface TransferIntent {
    tenantId: string;
    userId: string;
    action: 'PAYOUT_TRANSFER';
    amountMinor: string; // integer minor units as string (e.g., "150000" = 1500.00)
    currency: string;
    destinationAccount: string;
    challengeId: string;
  }

  export function computeDynamicLinkDigest(intent: TransferIntent): Buffer {
    const canonical = JSON.stringify([
      intent.tenantId,
      intent.userId,
      intent.action,
      intent.amountMinor,
      intent.currency.toUpperCase(),
      intent.destinationAccount,
      intent.challengeId,
    ]);
    return crypto.createHash('sha256').update(canonical, 'utf8').digest();
  }
  // Bind WebAuthn challenge = computeDynamicLinkDigest(intent).toString('base64url').
  // At execution: recompute digest from submitted transfer params, verify timingSafeEqual against stored
  // verified challenge digest, and UPDATE step_up_challenges SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL.
  ```

### Maker-Checker (Dual Control / Four-Eyes Approval) (`SEC-03`, `SEC-18`, `SEC-24`, `SEC-34`)

- **Tell:** Enforcing dual approval for treasury payouts, fee overrides, or limit increases only in UI buttons, allowing an admin to approve their own proposal (`initiator_id === approver_id`), allowing payload edits between creation and approval, or failing to lock approval status transitions.
- **Why:** Compromised single-operator accounts or direct API calls bypass UI-only dual control; mutating the payee after approval defeats four-eyes review; concurrent approval requests trigger double disbursement (`SEC-03`, `SEC-18`, `SEC-24`).
- **Fix:** Enforce `approver_id <> initiator_id` in both API logic and database `CHECK` constraints, persist an immutable canonical `payload_sha256` when the maker creates the proposal, require the checker to hold a distinct approval role and approve that exact `payload_sha256` with fresh step-up auth, re-verify the digest before execution, and transition states atomically (`PENDING -> APPROVED -> EXECUTED`) (`SEC-03`, `SEC-18`, `SEC-24`):
  ```sql
  -- Database-enforced Maker-Checker table + atomic approval transition
  CREATE TABLE payout_approvals (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    initiator_id    UUID NOT NULL,
    approver_id     UUID,
    payload_json    JSONB NOT NULL,
    payload_sha256  TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXECUTED')),
    expires_at      TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_distinct_maker_checker CHECK (approver_id IS NULL OR approver_id <> initiator_id)
  );

  -- Atomic checker approval: blocks self-approval, payload tampering, expiry, and double approval
  UPDATE payout_approvals
     SET status = 'APPROVED', approver_id = $3
   WHERE id = $1 AND tenant_id = $2
     AND status = 'PENDING' AND expires_at > now()
     AND initiator_id <> $3 AND payload_sha256 = $4
  RETURNING id; -- require rowCount === 1
  ```

### FAPI 2.0 Security Profile: PAR (`RFC 9126`), DPoP (`RFC 9449`) / mTLS (`RFC 8705`) & `iss` (`RFC 9207`) (`SEC-06`, `SEC-31`)

- **Tell:** Protecting open-banking or high-value financial APIs with plain bearer OAuth 2.0 tokens (`Authorization: Bearer <jwt>`), passing authorization parameters directly in browser redirect query strings, allowing public clients or `client_secret_basic`, or omitting `iss` validation in OAuth callbacks.
- **Why:** Stolen bearer tokens are freely replayable from attacker infrastructure; front-channel authorization parameters can be tampered with or leaked in browser history/proxies; missing `iss` enables OAuth mix-up attacks across multi-IdP integrations (`SEC-06`).
- **Fix:** Implement **FAPI 2.0 Security Profile** controls: require confidential clients authenticating with `private_key_jwt` or mTLS (`RFC 8705`), make **Pushed Authorization Requests (PAR, `RFC 9126`)** mandatory (`POST /par` returns a short-lived single-use `request_uri`), require PKCE `S256` and `iss` verification (`RFC 9207`), pin asymmetric JWS algorithms (`PS256`, `ES256`, `EdDSA`; never `none` or `HS256`), and sender-constrain access and refresh tokens via **DPoP (`RFC 9449`)** or **mTLS certificate binding (`cnf.x5t#S256`)** (`SEC-06`, `SEC-31`):
  ```ts
  // FAPI 2.0 DPoP (RFC 9449) resource-server proof verification essentials
  import crypto from 'node:crypto';

  export async function verifyDpopRequest(opts: {
    dpopHeader: string;
    accessToken: string;
    expectedCnfJkt: string; // cnf.jkt thumbprint bound into access token
    httpMethod: string;
    httpUrlNoQuery: string; // exact scheme://host/path (no query/fragment)
    verifyDpopJwt: (jwt: string) => Promise<{ jwkThumbprint: string; header: Record<string, any>; payload: Record<string, any> }>;
    claimJtiOnce: (jti: string, ttlSec: number) => Promise<boolean>;
  }) {
    const { jwkThumbprint, header, payload } = await opts.verifyDpopJwt(opts.dpopHeader);
    if (header.typ !== 'dpop+jwt' || !['ES256', 'PS256', 'EdDSA'].includes(String(header.alg))) {
      throw new Error('Invalid DPoP header typ/alg');
    }
    if (jwkThumbprint !== opts.expectedCnfJkt) throw new Error('DPoP key thumbprint mismatch');
    if (String(payload.htm).toUpperCase() !== opts.httpMethod.toUpperCase()) throw new Error('DPoP htm mismatch');
    if (payload.htu !== opts.httpUrlNoQuery) throw new Error('DPoP htu mismatch');
    const expectedAth = crypto.createHash('sha256').update(opts.accessToken, 'ascii').digest('base64url');
    if (payload.ath !== expectedAth) throw new Error('DPoP access token hash (ath) mismatch');
    const ageSec = Math.abs(Math.floor(Date.now() / 1000) - Number(payload.iat));
    if (!Number.isFinite(ageSec) || ageSec > 60) throw new Error('DPoP iat outside 60s window');
    if (!payload.jti || !(await opts.claimJtiOnce(String(payload.jti), 120))) throw new Error('Replayed DPoP jti');
  }
  ```

### Append-Only Double-Entry Ledger, Integer Minor Units & Zero-Sum Invariants (`SEC-13`, `SEC-24`, `SEC-25`)

- **Tell:** Storing money in IEEE-754 floating-point columns/variables (`DOUBLE PRECISION`, JS `Number` decimals), mutating `accounts.balance` directly without journal rows, allowing `UPDATE`/`DELETE` on posted transactions, or locking source/destination accounts in arbitrary order.
- **Why:** Floating-point rounding errors cause penny-shaving drift (`0.1 + 0.2 !== 0.3`); mutable balances without double-entry journals hide accounting discrepancies and unauthorized adjustments; arbitrary row lock order causes deadlocks under concurrent bidirectional transfers (`SEC-13`, `SEC-24`).
- **Fix:** Store monetary values in exact integer minor units (`BIGINT` cents/subunits, or fixed-scale `NUMERIC(20, 8)` for high-precision FX/crypto—never `FLOAT`/`DOUBLE`). Record every balance movement in an **append-only double-entry ledger** where every transaction's signed legs sum strictly to `0`, forbid `UPDATE`/`DELETE` on posted entries (reverse errors only via compensating journal entries), acquire account row locks in deterministic `ORDER BY account_id ASC` (`SELECT ... FOR UPDATE`), enforce `UNIQUE (tenant_id, idempotency_key)` (`SEC-25`), and assert `balance >= 0` on non-credit accounts (`SEC-13`, `SEC-24`):
  ```sql
  -- Append-only double-entry journal: every posted transaction balances to 0
  CREATE TABLE ledger_transactions (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    currency        CHAR(3) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key)
  );

  CREATE TABLE ledger_entries (
    id              UUID PRIMARY KEY,
    tx_id           UUID NOT NULL REFERENCES ledger_transactions(id),
    account_id      UUID NOT NULL,
    amount_minor    BIGINT NOT NULL CHECK (amount_minor <> 0), -- negative = debit, positive = credit
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
  );
  -- Enforce via DEFERRABLE INITIALLY DEFERRED trigger: SUM(amount_minor) = 0 per tx_id,
  -- REVOKE UPDATE, DELETE ON ledger_entries FROM app_role (use compensating entries for reversals).
  ```

### Payout Destination Tampering, Cooling-Off & Velocity Circuit Breakers (`SEC-13`, `SEC-14`, `SEC-24`, `SEC-34`)

- **Tell:** Allowing a newly authenticated session to immediately register a new external bank account/wallet address and drain 100% of available funds in one request without step-up verification, cooling-off delays, or velocity/circuit-breaker ceilings.
- **Why:** Account takeover via phishing or infostealers converts immediately into irreversible outbound fund loss within seconds unless destination changes and outflow velocity are gated (`SEC-14`, `SEC-34`).
- **Fix:** Require Dynamic-Linked step-up auth to create or modify payout destinations (and send out-of-band security notifications), apply a cooling-off period or maker-checker gate on newly added high-risk beneficiaries, enforce server-side per-transaction, daily, and rolling velocity limits per account and tenant, and wire an automatic fail-closed circuit breaker that halts automated disbursements on abnormal outflow spikes (`SEC-14`, `SEC-34`).

### Settlement Finality, Reconciliation & Tamper-Evident Audit Trails (`SEC-18`, `SEC-20`, `SEC-23`, `SEC-25`)

- **Tell:** Crediting withdrawable balances on non-final events (`payment_intent.created`, unconfirmed ACH/bank pull, or client redirect query params `?status=paid`), skipping automated ledger-vs-PSP/bank reconciliation, or letting the application DB role `UPDATE`/`DELETE` financial audit records.
- **Why:** Reversed/failed provisional deposits let attackers withdraw unbacked funds before settlement bounces (`SEC-13`, `SEC-20`); unmonitored reconciliation drift hides bugs or silent ledger tampering for months (`SEC-18`).
- **Fix:** Separate `pending_minor` from `available_minor` and release withdrawable funds strictly upon verified, idempotent settlement webhooks (`SEC-20`, `SEC-25`); schedule automated reconciliation jobs comparing internal double-entry balances against external PSP/bank settlement reports (alerting immediately on any non-zero discrepancy); and write financial security audit records (actor, approver, `payload_sha256`, challenge ID, ledger `tx_id`) to an append-only, WORM-backed, or hash-chained audit store (`SEC-18`).

## Fintech & Banking Security Checklist

- [ ] High-risk transfers and beneficiary changes enforce SCA Dynamic Linking binding a short-lived single-use MFA/WebAuthn challenge to `SHA-256(amount, currency, destination, action, nonce)` (`SEC-06`, `SEC-13`).
- [ ] Privileged financial/treasury mutations enforce Maker-Checker dual control in API and SQL (`CHECK (approver_id <> initiator_id)`), pinning immutable `payload_sha256` across atomic state transitions (`SEC-03`, `SEC-18`, `SEC-24`).
- [ ] Financial OAuth APIs follow **FAPI 2.0**: confidential clients (`private_key_jwt`/`mTLS`), mandatory PAR (`RFC 9126`), PKCE `S256`, `iss` check (`RFC 9207`), and sender-constrained tokens via DPoP (`RFC 9449`) or mTLS (`RFC 8705`) (`SEC-06`, `SEC-31`).
- [ ] Money uses exact integer minor units (`BIGINT`) or fixed `NUMERIC` (never IEEE-754 floats) inside an append-only double-entry ledger with zero-sum enforcement, deterministic lock ordering, and compensating reversals (`SEC-13`, `SEC-24`, `SEC-25`).
- [ ] New payout destinations require Dynamic-Linked step-up auth plus cooling-off/maker-checker controls, backed by server-side velocity caps and fail-closed outflow circuit breakers (`SEC-14`, `SEC-34`).
- [ ] Withdrawable balances credit strictly on verified settled webhooks (never provisional events or client redirects), with automated ledger-vs-PSP reconciliation and append-only tamper-evident audit trails (`SEC-18`, `SEC-20`, `SEC-25`).
