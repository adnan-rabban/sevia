# E-Commerce Anti-Abuse, Checkout Velocity & PCI-DSS Code Boundary

> Conditional domain pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (`SEC-02`, `SEC-04`, `SEC-11`, `SEC-13`, `SEC-14`, `SEC-20`, `SEC-24`, `SEC-25`, `SEC-27`, `WEB-03`, `WEB-07`; **OWASP Automated Threats `OAT-001` / `OAT-005` / `OAT-010` / `OAT-012` / `OAT-019` / `OAT-021`** & **PCI-DSS v4.0.1 SAQ A / `6.4.3` / `11.6.1`**).

**Activation Condition:** Load **ONLY** when building or auditing e-commerce carts, promo/voucher/referral logic, flash-sale inventory reservations, payment checkout velocity, partial refunds/chargebacks, or cardholder tokenization boundaries. Pair with `resources/03-logic-concurrency-dos-infra.md` (general atomic SQL TOCTOU & HTTP/2 single-packet races) and `resources/06-frontend-client-web.md` (CSP/SRI/Anti-Magecart).

## E-Commerce Anti-Abuse Control Matrix

| Attack Surface | Standard / Threat | Mandatory Control |
| :--- | :---: | :--- |
| **Promo & Coupon Stacking (`SEC-13`, `SEC-24`)** | `OAT-012` | Server-side single-transaction price recomputation, mutual-exclusion promo groups, DB `CHECK (discount_cents <= subtotal_cents)` |
| **Multi-Account Promo / Referral Farming (`SEC-13`, `SEC-14`)** | `OAT-019` | Canonical identity normalization, payment-instrument fingerprint / verified-phone / address-hash uniqueness, post-settlement reward grant |
| **Flash-Sale Hoarding & Scalping (`SEC-24`, `SEC-27`)** | `OAT-005`, `OAT-021` | Short TTL checkout holds (`5–10 min`), atomic reclamation + allocation SQL, per-user/per-address/per-card SKU caps |
| **Carding & Card Cracking (`SEC-14`, `SEC-27`)** | `OAT-001`, `OAT-010` | Atomic Redis Lua multi-key sliding window (account, session, IPv4 / IPv6 `/64`, card fingerprint), generic user decline copy |
| **PCI-DSS v4.0.1 SAQ A Boundary (`SEC-02`, `WEB-07`)** | `PCI 6.4.3`, `11.6.1` | Hosted redirect or PSP hosted fields only (zero PAN/CVV on merchant backend/logs), third-party script ban + CSP/SRI/tamper detection on payment pages |
| **Refund & Chargeback Loops (`SEC-13`, `SEC-25`)** | `OAT-012` | Prorated discount deduction, `CHECK (refunded_cents <= net_paid_cents)`, `FOR UPDATE` + idempotent refund key, auto-clawback on dispute |

## Patterns

### Coupon Stacking, Mutual Exclusion & Discount Floor Invariants (`SEC-13`, `SEC-24`, `OAT-012`)

- **Tell:** Allowing multiple voucher codes to be applied sequentially to a cart without mutual-exclusion groups, trusting client-submitted `discountAmount` or `finalTotal`, or combining percentage vouchers, fixed-amount promos, and loyalty points without enforcing a server-side floor and campaign cap.
- **Why:** Attackers stack incompatible coupons (`WELCOME50` + `VIP50` + loyalty credits) to drive order totals to `$0` or negative values, or apply expired/single-use codes across parallel checkout requests (**Cashing Out**, `OAT-012`). General single-statement SQL anti-TOCTOU lives in `resources/03-logic-concurrency-dos-infra.md`; this invariant governs multi-discount business math (`SEC-13`, `SEC-24`).
- **Fix:** Recompute the entire pricing breakdown server-side inside the checkout transaction from authoritative catalog prices, enforce mutual-exclusion rules (`stackable_group`), cap total discount (`discount_cents <= subtotal_cents`, `net_total_cents >= 0`) at both application and SQL `CHECK` constraint levels, and guard per-order and per-user redemptions with `UNIQUE` indexes (`SEC-13`, `SEC-24`):
  ```sql
  -- Enforce non-negative order totals and mutually exclusive promo groups in SQL
  ALTER TABLE orders
    ADD CONSTRAINT chk_order_discount_bounds
    CHECK (subtotal_cents >= 0 AND discount_cents >= 0 AND discount_cents <= subtotal_cents);

  -- Prevent stacking two vouchers from the same exclusivity group on one order
  CREATE UNIQUE INDEX uniq_order_promo_group
    ON order_redemptions (order_id, exclusivity_group);

  -- Enforce single redemption per user per campaign even under concurrent bursts
  CREATE UNIQUE INDEX uniq_campaign_user_redemption
    ON order_redemptions (campaign_id, user_id);
  ```

### Multi-Account New-User Promo & Referral Farming (`SEC-13`, `SEC-14`, `OAT-019`)

- **Tell:** Determining "new customer" promo eligibility or referral bonuses solely from a freshly registered email address (`alice+1@gmail.com`, `a.l.i.c.e@gmail.com`, disposable domains), or crediting referral rewards immediately on signup or before order settlement.
- **Why:** Automated account farms (**Account Creation**, `OAT-019`) mint unlimited first-order vouchers or self-referral credit loops, draining marketing budgets and cashing out via digital goods or rapid cancel/refund cycles (`SEC-13`, `SEC-14`).
- **Fix:** Canonicalize email identifiers (lowercase, strip provider-specific `+alias` and dot tricks for eligibility checks without breaking login lookup), require verified phone or payment-instrument fingerprint (`card_fingerprint` / bank account hash from PSP) + normalized shipping-address hash uniqueness for one-per-customer campaigns, block self-referral (matching referrer/referee user ID, card fingerprint, device, or shipping hash), grant referral rewards only *after* settled non-refunded fulfillment, and automatically claw back pending credits if the qualifying order is refunded or disputed (`SEC-13`, `SEC-14`, `SEC-20`).

### Flash-Sale Cart Hoarding (Denial of Inventory) & Scalper Bots (`SEC-24`, `SEC-27`, `OAT-005`, `OAT-021`)

- **Tell:** Decrementing live SKU inventory immediately on `POST /cart/add` with long or indefinite holds, allowing unbounded reservations per account/session, or running flash-sale checkout without per-customer SKU purchase caps and bot friction.
- **Why:** Bots repeatedly add scarce items to carts and let them expire without paying (**Denial of Inventory**, `OAT-021`), locking legitimate buyers out, or buy up entire drops in milliseconds (**Scalping**, `OAT-005`) (`SEC-24`, `SEC-27`).
- **Fix:** Do not reserve stock on passive cart adds—create short TTL reservations (`5–10 minutes`) only when an authenticated user enters checkout, reclaim expired holds atomically before allocating stock, enforce per-account, per-payment-fingerprint, and per-shipping-address SKU quantity caps inside SQL, and gate high-demand drops with server-verified queue/challenge tokens (`SEC-24`, `SEC-27`):
  ```sql
  -- Run sequentially inside one BEGIN ... COMMIT transaction (avoid same-snapshot CTE visibility on reclaimed rows)
  SELECT available_qty FROM sku_inventory WHERE sku_id = $1 FOR UPDATE;

  WITH reclaimed AS (
    DELETE FROM inventory_holds
     WHERE sku_id = $1 AND expires_at < now()
    RETURNING qty
  )
  UPDATE sku_inventory
     SET available_qty = available_qty + COALESCE((SELECT SUM(qty) FROM reclaimed), 0)
   WHERE sku_id = $1;

  -- Now insert user $2's hold only if stock >= $3 (succeeds even when $2's own expired hold was just reclaimed)
  WITH inserted AS (
    INSERT INTO inventory_holds (sku_id, user_id, qty, expires_at)
    SELECT sku_id, $2, $3, now() + interval '7 minutes'
      FROM sku_inventory
     WHERE sku_id = $1 AND $3 > 0 AND $3 <= $4 AND available_qty >= $3 -- $4 = max_per_customer cap
    ON CONFLICT (sku_id, user_id) DO NOTHING
    RETURNING id, qty
  )
  UPDATE sku_inventory
     SET available_qty = available_qty - (SELECT qty FROM inserted)
   WHERE sku_id = $1 AND EXISTS (SELECT 1 FROM inserted)
  RETURNING (SELECT id FROM inserted) AS hold_id, available_qty; -- require rowCount === 1
  ```

### Anti-Carding, Card Cracking & Atomic Checkout Velocity Guards (`SEC-14`, `SEC-27`, `OAT-001`, `OAT-010`)

- **Tell:** Rate-limiting checkout/card-validation endpoints only by raw client IP (or using non-atomic Redis `GET` + `INCR` check-then-increment calls), allowing unlimited failed card attempts per session/account, or returning detailed PSP decline reasons (`incorrect_cvc`, `expired_card`, `insufficient_funds`) to unauthenticated callers.
- **Why:** Attackers test bulk stolen card lists (**Carding**, `OAT-001`) or brute-force missing CVV/expiry fields (**Card Cracking**, `OAT-010`) across your checkout—incurring PSP dispute fees and merchant account termination. IPv6 clients trivially rotate `/128` host addresses inside a single `/64` subnet, non-atomic counters fail under concurrent bursts, and granular decline messages act as a card-validity oracle (`SEC-14`, `SEC-27`).
- **Fix:** Normalize IPv6 addresses to their `/64` network prefix for rate limiting, enforce an **atomic Redis Lua sliding-window / fixed-window counter** across multiple independent keys (user/session ID, IPv4 or IPv6 `/64`, checkout email hash, and card fingerprint/BIN+last4), escalate to step-up challenge or hard temporary lockout after low failure thresholds (e.g., `>= 3–5` failed authorizations in 15 minutes), and return a generic user-facing payment error while storing exact PSP decline codes only in private fraud logs (`SEC-11`, `SEC-14`, `SEC-27`):
  ```ts
  // Atomic Redis Lua multi-key checkout velocity guard (prevents race & IPv6 /128 rotation)
  const VELOCITY_LUA = `
    local limit = tonumber(ARGV[1])
    local windowSec = tonumber(ARGV[2])
    for i = 1, #KEYS do
      local count = redis.call('INCR', KEYS[i])
      if count == 1 then redis.call('EXPIRE', KEYS[i], windowSec) end
      if count > limit then return 0 end
    end
    return 1
  `;

  export function normalizeClientPrefix(rawIp: string): string {
    const ip = rawIp.trim().toLowerCase().split('%')[0]; // strip optional IPv6 zone ID
    if (!ip.includes(':')) return ip; // plain IPv4
    // Normalize dotted-quad IPv4-mapped suffix (e.g., ::ffff:192.0.2.1 or 0:0:0:0:0:ffff:192.0.2.1)
    const dotted = ip.replace(/:(\d+\.\d+\.\d+\.\d+)$/, (_, v4: string) => {
      const o = v4.split('.').map(Number);
      return `:${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
    });
    const parts = dotted.split('::');
    const left = parts[0] ? parts[0].split(':') : [];
    const right = parts[1] ? parts[1].split(':') : [];
    const fill = Array(Math.max(0, 8 - left.length - right.length)).fill('0');
    const full = [...left, ...fill, ...right].slice(0, 8).map((g) => g.padStart(4, '0'));
    // Unwrap hex/expanded IPv4-mapped IPv6 (0000:0000:0000:0000:0000:ffff:XXXX:YYYY) to dotted IPv4
    if (full.slice(0, 5).every((g) => g === '0000') && full[5] === 'ffff') {
      const hi = parseInt(full[6], 16), lo = parseInt(full[7], 16);
      return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
    }
    return `${full.slice(0, 4).join(':')}::/64`; // native IPv6 /64 prefix
  }
  ```

### PCI-DSS v4.0.1 SAQ A Tokenization Boundary & Script-Tamper Eligibility (`SEC-02`, `SEC-11`, `WEB-03`, `WEB-07`)

- **Tell:** Receiving raw Primary Account Numbers (PAN) or CVV/CVC values in merchant backend JSON endpoints, proxying card payloads to a PSP from app servers, logging full request bodies on checkout errors, or loading third-party analytics, chat, A/B testing, or tag-manager scripts on pages hosting payment iframes.
- **Why:** Raw card data touching merchant servers expands scope out of SAQ A into full PCI-DSS CDE auditing and exposes cardholders if logs/APM traces leak (`SEC-02`, `SEC-11`). Under **PCI-DSS v4.0.1** (effective March 31, 2025), Requirements **`6.4.3`** (payment-page script authorization, inventory, and integrity) and **`11.6.1`** (tamper detection for HTTP headers and payment-page contents) target Magecart/e-skimming; the January 2025 SAQ A revision removed `6.4.3`/`11.6.1` checkboxes from SAQ A *only* by adding a strict **eligibility attestation that the merchant's site is not susceptible to script-based attacks** affecting the payment flow (`WEB-07`).
- **Fix:** Collect card data exclusively via full PSP-hosted checkout redirects or cross-origin PSP hosted fields/Elements so merchant servers handle only opaque tokens (`payment_method_id` / `payment_intent_id`). Explicitly reject unexpected `cardNumber`/`pan`/`cvv`/`cvc` fields in backend DTOs and scrub Luhn/PAN-shaped strings in loggers and APM/Session Replay hooks (`SEC-04`, `SEC-11`). On any page embedding a payment iframe, ban third-party marketing/analytics/tag-manager scripts, enforce strict nonce CSP + SRI (`WEB-03`, `WEB-07`), and run automated script/header integrity monitoring (`6.4.3`/`11.6.1` controls) so SAQ A script-safety eligibility is verifiable.

### Partial Refund, Discount Proration & Chargeback Clawback Invariants (`SEC-13`, `SEC-20`, `SEC-24`, `SEC-25`)

- **Tell:** Refunding the undiscounted line-item price on partial returns, failing to track cumulative `refunded_cents` under row locks, or omitting automated entitlement/loyalty/gift-card revocation when a payment dispute (`charge.dispute.created`) arrives.
- **Why:** Attackers buy multi-item carts with a threshold coupon (`$50 off $100`), return one item at full pre-discount list price, or race two partial refund requests simultaneously to extract more money than they paid (**Cashing Out**, `OAT-012`), or keep digital goods/gift cards after filing a chargeback (`SEC-13`, `SEC-24`).
- **Fix:** Prorate cart-level discounts across line items at order creation, track `net_paid_cents` and `refunded_cents` with a SQL `CHECK (refunded_cents >= 0 AND refunded_cents <= net_paid_cents)`, lock the order row (`SELECT ... FOR UPDATE`) with a unique `refund_idempotency_key` before calling the PSP refund API (`SEC-24`, `SEC-25`), and bind verified dispute/refund webhooks (`SEC-20`) to immediately revoke digital entitlements, gift-card balances, and pending referral rewards.

## E-Commerce Anti-Abuse Checklist

- [ ] Cart/checkout pricing recomputes entirely server-side inside an ACID transaction with mutual-exclusion promo groups and `CHECK (discount_cents <= subtotal_cents)` (`SEC-13`, `SEC-24`).
- [ ] First-order promos and referral bonuses check normalized identity, PSP payment-instrument fingerprint, and shipping-address hash, granting rewards only post-settlement with refund/dispute clawback (`SEC-13`, `SEC-14`, `OAT-019`).
- [ ] Flash-sale inventory holds are created only at checkout with short TTL (`<= 10 min`), atomic expired-hold reclamation, and per-user/per-address/per-card SKU caps (`SEC-24`, `SEC-27`, `OAT-005`, `OAT-021`).
- [ ] Checkout velocity limits run atomically (Redis Lua) across user/session, IPv4 or IPv6 `/64` prefix, email hash, and card fingerprint, returning generic decline copy (`SEC-14`, `SEC-27`, `OAT-001`, `OAT-010`).
- [ ] Raw PAN/CVV never touch merchant backend DTOs, databases, logs, or APM/Session Replay; only PSP hosted redirects or cross-origin hosted fields are used (`SEC-02`, `SEC-11`).
- [ ] Payment-hosting pages ban third-party marketing/analytics/tag-manager scripts and enforce strict CSP, SRI, and script/header integrity monitoring aligned with PCI-DSS v4.0.1 `6.4.3`/`11.6.1` & SAQ A eligibility (`WEB-03`, `WEB-07`).
- [ ] Partial refunds deduct prorated discounts, enforce `CHECK (refunded_cents <= net_paid_cents)` under `SELECT ... FOR UPDATE` with idempotent refund keys, and revoke digital/loyalty entitlements on verified dispute webhooks (`SEC-13`, `SEC-20`, `SEC-24`, `SEC-25`).
