# Privacy-by-Code Engineering (`UU PDP` / `GDPR` / `NIST Privacy`, `DAT-13`–`DAT-16`)

> Load when auditing **PII database schemas**, **consent flows**, **data retention / TTL policies**, **Right to Erasure / crypto-shredding**, **DSAR portability exports**, **dynamic masking**, **automated profiling/children's data/DPIA**, **LLM training governance**, **regional data residency**, or **breach notification telemetry** under **UU PDP (Indonesia Law No. 27 of 2022 & PP 33/2026)**, **GDPR**, **NIST Privacy Framework (`ID-P`/`GV-P`/`CT-P`/`CM-P`/`PR-P`)**, and **NIST CSF (`RS`)**.

## Core Attack & Compliance Classes (Tell / Why / Fix)

### 1. Over-Collection & Unclassified PII Schemas (`DAT-13`, `UU PDP Art. 20`, `GDPR Art. 5/30`, `NIST ID.IM-P`, `CT.DM-P`)
- **Tell:** Ingestion handlers persist full third-party KYC/OAuth JSON blobs into generic `metadata JSONB` columns without field allowlisting, or tables store national IDs (`nik`/`ssn`), phone numbers, and health attributes without classification or purpose metadata.
- **Why:** Unbounded PII collection violates data minimization and purpose limitation, expands breach blast radius, and makes Records of Processing Activities (ROPA) and automated erasure discovery impossible.
- **Fix:** Allowlist exact required fields at API/schema boundaries, reject unrequested sensitive attributes, and annotate every PII table/column with data class (`DIRECT_PII`, `SPECIFIC_PII`), processing purpose, and retention class.

### 2. Mutable Boolean Consent Flags Without Lawful-Basis Audit Ledger (`DAT-13`, `UU PDP Art. 20-21`, `GDPR Art. 7`)
- **Tell:** Application stores consent solely as `marketing_opt_in BOOLEAN` or `terms_accepted BOOLEAN` updated in place via `UPDATE users SET ...`.
- **Why:** Overwriting a boolean destroys proof of when consent was granted or revoked, which privacy-notice version the data subject agreed to, and which lawful basis authorized processing (`CWE-778`).
- **Fix:** Store every consent grant and withdrawal in an append-only `consent_ledger` table (`subject_id`, `purpose`, `lawful_basis`, `notice_version`, `status`, `recorded_at`, `evidence_hash`) and check active consent before downstream marketing, profiling, or sharing jobs run.

### 3. Indefinite PII Retention & Missing Automated TTLs (`DAT-14`, `UU PDP Art. 43-44`, `GDPR Art. 5(1)(e)`, `NIST CT.DM-P5`)
- **Tell:** Tables holding OTP codes, KYC documents, audit IP addresses, support tickets, or inactive user profiles lack `retention_expires_at` columns, scheduled purge jobs, PostgreSQL time-partition drops, MongoDB TTL indexes (`expireAfterSeconds`), or Redis `EX` expiries.
- **Why:** Retaining personal data longer than necessary violates storage limitation (`UU PDP Art. 43-44`; note Art. 29 governs data accuracy/completeness) and multiplies regulatory exposure when a historical database or replica is compromised.
- **Fix:** Bind every PII entity to an automated retention expiry (`retention_expires_at` + scheduled partition drop/purge, MongoDB TTL index, Redis `EX`). Exempt records only via explicit, audited `legal_hold_reason` flags backed by statutory mandates (`UU PDP Art. 15/50`, e.g., tax/AML retention).

### 4. Soft-Delete Illusion & Unverifiable Right to Erasure (`DAT-14`, `UU PDP Art. 8, 43-45; Art. 15/50 exception`, `GDPR Art. 17`, `NIST CT.DM-P4`/`P5`)
- **Tell:** Erasure endpoints execute `UPDATE users SET deleted_at = NOW()` while leaving plaintext PII intact in primary tables, read replicas, Redis caches, Elasticsearch/Vector indexes, analytics warehouses, and immutable WORM backups (or storing per-subject DEKs inside the same primary DB covered by WORM snapshots).
- **Why:** Soft-deleting does not erase personal data; backups and secondary stores resurrect deleted subjects on restore or leak their records through search/BI pipelines. Keeping per-subject DEKs inside the same backed-up database defeats crypto-shredding because old snapshots retain both key and ciphertext.
- **Fix:** Combine **crypto-shredding** (encrypt each subject's PII with a unique per-subject KMS-wrapped DEK stored in an **isolated key vault outside primary DB backup scope**, and irreversibly destroy that DEK on erasure so historical WORM backups become cryptographically unrecoverable) with an idempotent event-driven cascade (`DataDeletionRequested` outbox event) purging caches, search/vector stores, and lakes, honoring explicit `legal_hold_reason` exceptions (`UU PDP Art. 15/50`, `GDPR Art. 17(3)`) and writing a verifiable `erasure_receipts` audit entry stamped `COMPLETED` only after DEK destruction and downstream purge confirm.

### 5. Insecure DSAR Portability Exports, 3x24h Access/Correction SLA & Dynamic Masking (`DAT-15`, `UU PDP Art. 6-7, 13 & PP 33/2026`, `GDPR Art. 15/20`, `NIST PR.DS-P`, `CT.DM-P1`–`P3`)
- **Tell:** Data Subject Access Request (DSAR) download or correction endpoints return full user profiles without step-up MFA, rely on client-supplied `user_id` parameters, serve exports from long-lived public object URLs, lack workflow SLA tracking for statutory access/rectification windows (**3x24 hours** under UU PDP Art. 6–7 & PP 33/2026), or grant BI/support roles raw `SELECT` on unmasked PII tables.
- **Why:** Weak DSAR authorization turns compliance endpoints into high-impact IDOR/account-takeover exfiltration oracles (`CWE-639`), missing access/correction workflows violate UU PDP **3x24 hours** rectification/access mandates, and raw support/BI queries leak full PII into CSV downloads, APM traces, and LLM prompts.
- **Fix:** Require fresh step-up authentication before queuing DSAR access/correction/portability requests strictly bound to the authenticated `subject_id` (tracking completion within the **3x24 hours** UU PDP SLA), deliver encrypted archives via single-use short-lived signed URLs (`<= 15 min`), restrict support/BI roles to dynamically masked views, and scrub PII at SDK/gateway boundaries before APM, analytics, or LLM inference.

### 6. Uncontrolled Cross-Border Replication & Residency Drift (`DAT-16`, `UU PDP Art. 56 & PP 33/2026`, `GDPR Art. 44-49`)
- **Tell:** Database read replicas, backup replication buckets, third-party SaaS webhooks, or LLM gateways stream regulated regional PII across jurisdictions without region pinning, transfer safeguards, or sub-processor allowlists.
- **Why:** Unchecked cross-border transfers violate statutory adequacy/contractual safeguard rules (UU PDP Art. 56 / PP 33/2026 and GDPR Chapter V) and expose data to conflicting legal regimes.
- **Fix:** Pin regional tenant shards, replicas, and backup KMS keys to approved cloud regions in IaC and tenant-routing metadata; enforce egress allowlists for third-party webhooks/LLMs and maintain a versioned sub-processor transfer registry.

### 7. Blind Data-Plane Breaches Missing 3x24h / 72h Notification Telemetry (`DAT-16`, `UU PDP Art. 46 & PP 33/2026`, `GDPR Art. 33`, `NIST CSF RS`)
- **Tell:** Databases emit no real-time SIEM alerts on bulk table scans/exports (`COPY`, `pg_dump`, large `SELECT` spikes), `ALTER ROLE` / `GRANT`, `DISABLE ROW LEVEL SECURITY`, or `sslmode` downgrades.
- **Why:** Both **UU PDP (3x24 hours)** and **GDPR (72 hours)** mandate rapid breach notification to regulators and affected data subjects upon discovery; lacking data-plane telemetry delays detection for weeks.
- **Fix:** Stream immutable DB audit logs (`pgaudit`, cloud DB audit streams, MongoDB `auditLog`) to SIEM with automated high-severity alerts for anomalous row-read volumes, mass exports, privilege changes, and TLS/RLS policy modifications linked to an incident response playbook.

### 8. Automated Profiling Without Objection, Children's Data & Missing High-Risk DPIA (`DAT-13`, `DAT-15`, `UU PDP Art. 4, 10, 25, 34 & PP 33/2026`, `GDPR Art. 8/22/35`)
- **Tell:** Executing solely automated legal/financial/scoring decisions or behavioral profiling without an objection/human-review flag (`UU PDP Art. 10`, `GDPR Art. 22`), onboarding minor/child accounts without verifiable parental/guardian consent (`UU PDP Art. 4 & 25`, `GDPR Art. 8`), or deploying high-risk AI/ML, biometric, or IoT processing pipelines without a recorded Data Protection Impact Assessment (`DPIA`, `UU PDP Art. 34`, `GDPR Art. 35`).
- **Why:** Unchecked automated profiling, unverified minor data collection (children's data is Specific/Sensitive PII under UU PDP Art. 4), and unassessed high-risk AI/IoT processing breach statutory duties and carry escalated administrative/civil penalties.
- **Fix:** Persist a per-subject `automated_decision_opt_out` flag routing flagged decisions to deterministic human review (`UU PDP Art. 10`), enforce age-gating plus verifiable guardian consent entries in `consent_ledger` for minors (`UU PDP Art. 25`), and require a versioned DPIA gate before launching high-risk AI/ML, biometric, or large-scale tracking schemas (`UU PDP Art. 34`).

### 9. Unconsented PII Ingestion into LLM Fine-Tuning & RAG Pipelines (`DAT-13`, `DAT-14`, `DAT-15`, `UU PDP Art. 20-21`, `GDPR Art. 5/6/17`)
- **Tell:** Exporting raw customer chats, support tickets, or uploaded documents into LLM fine-tuning corpora or shared RAG vector indexes without explicit consent-ledger checks and automated PII scrubbing.
- **Why:** Personal data absorbed into model weights or shared vector indexes can leak across tenants via memorization/extraction and cannot be cleanly erased upon a subject's Right to Erasure request without full retraining.
- **Fix:** Enforce explicit purpose-scoped consent checks (`ai_training_opt_in`) before ML dataset export, run automated PII detection and redaction/pseudonymization prior to fine-tuning or embedding generation, isolate RAG vector corpora per tenant with `DataDeletionRequested` purge hooks, and record dataset lineage (`DAT-13`, `DAT-14`, `DAT-15`).

## Hardened Reference Snippets

### 1. Append-Only Consent Ledger & Retention-Tagged Schema (`DAT-13`, `DAT-14`)
```sql
CREATE TABLE privacy.consent_ledger (
  consent_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL,
  subject_id      UUID NOT NULL,
  purpose         TEXT NOT NULL CHECK (purpose IN ('core_service', 'marketing_email', 'analytics')),
  lawful_basis    TEXT NOT NULL CHECK (lawful_basis IN ('consent', 'contract', 'legal_obligation')),
  notice_version  TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('GRANTED', 'WITHDRAWN')),
  evidence_hash   TEXT NOT NULL,
  recorded_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE privacy.consent_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE privacy.consent_ledger FORCE ROW LEVEL SECURITY;
-- Prevent mutation, deletion, truncation, or PUBLIC access on consent audit evidence
REVOKE ALL ON privacy.consent_ledger FROM PUBLIC;
GRANT SELECT, INSERT ON privacy.consent_ledger TO app_runtime;
```

### 2. Crypto-Shredding + Event-Driven Cascade Erasure (`DAT-14`)
```ts
// Safe: tenant-scoped, fail-closed, stores per-subject DEKs OUTSIDE primary DB WORM backup scope,
// and records DEK_SHREDDED after key destruction (outbox worker marks COMPLETED once downstream purges finish)
export async function executeRightToErasure(
  db: DbPool,
  isolatedKeyVault: SubjectKeyVaultClient, // separate KMS/key-store NOT snapshotted with primary DB backups
  tenantId: string,
  subjectId: string,
  requestId: string
) {
  await db.transaction(async (tx) => {
    await tx.query("SELECT set_config('app.current_tenant', $1, true)", [tenantId]);
    // 1. Verify subject exists in this tenant and check statutory legal hold (UU PDP Art. 50 / GDPR Art. 17(3))
    const hold = await tx.query(
      'SELECT legal_hold_reason FROM app.users WHERE tenant_id = $1 AND id = $2 FOR UPDATE',
      [tenantId, subjectId]
    );
    if (hold.rowCount === 0) throw new Error('Subject not found in tenant');
    if (hold.rows[0].legal_hold_reason) throw new Error('Subject under statutory legal hold');

    // 2. Scrub direct PII columns AND blind indexes while preserving financial ledger FK integrity
    await tx.query(
      `UPDATE app.users
          SET email_enc = NULL, email_blind_idx = NULL, phone_enc = NULL, phone_blind_idx = NULL,
              full_name_enc = NULL, erased_at = now(), status = 'ERASED'
        WHERE tenant_id = $1 AND id = $2`,
      [tenantId, subjectId]
    );
    // 3. Record IN_PROGRESS receipt + durable outbox cascade (retryable for DEK shred + Redis/Search/Lake purge)
    await tx.query(
      `INSERT INTO privacy.erasure_receipts (request_id, tenant_id, subject_id, status, requested_at)
       VALUES ($1, $2, $3, 'IN_PROGRESS', now()) ON CONFLICT (request_id) DO NOTHING`,
      [requestId, tenantId, subjectId]
    );
    await tx.query(
      `INSERT INTO privacy.outbox_events (event_type, tenant_id, subject_id, correlation_id)
       VALUES ('DataDeletionRequested', $1, $2, $3) ON CONFLICT (correlation_id, event_type) DO NOTHING`,
      [tenantId, subjectId, requestId]
    );
  });

  // 4. Strictly AFTER primary DB COMMIT succeeds: destroy subject DEK (idempotent; also retried by outbox worker)
  await isolatedKeyVault.destroySubjectKey(tenantId, subjectId);
  await db.transaction(async (tx) => {
    await tx.query("SELECT set_config('app.current_tenant', $1, true)", [tenantId]);
    await tx.query(
      `UPDATE privacy.erasure_receipts SET status = 'DEK_SHREDDED', dek_shredded_at = now()
        WHERE request_id = $1 AND tenant_id = $2`,
      [requestId, tenantId]
    );
  });
}
```

### 3. Dynamically Masked Support View (`DAT-15`)
```sql
-- Narrow DAT-15 exception: definer view owned by a dedicated non-superuser view-owner role with
-- security_barrier = true + fail-closed tenant predicate (grant matching RLS SELECT policy to view owner,
-- and invoke only via app/proxy sessions where support_readonly cannot run arbitrary SET commands).
CREATE VIEW support.v_customer_masked WITH (security_barrier = true) AS
SELECT
  id,
  tenant_id,
  CASE
    WHEN email IS NULL THEN NULL
    WHEN position('@' in email) = 0 THEN '***'
    WHEN position('@' in email) <= 3 THEN '*@' || split_part(email, '@', 2)
    ELSE left(split_part(email, '@', 1), 2) || '***@' || split_part(email, '@', 2)
  END AS email_masked,
  CASE
    WHEN phone_last4 IS NULL THEN NULL
    ELSE '****-' || right(phone_last4, 4)
  END AS phone_masked,
  created_at
FROM app.customers
WHERE tenant_id = pg_catalog.current_setting('app.current_tenant', false)::uuid;

REVOKE ALL ON app.customers FROM support_readonly;
GRANT SELECT ON support.v_customer_masked TO support_readonly;
```

## Verification Checklist

- [ ] Every PII table and column has documented classification, lawful basis, and automated retention expiry (`retention_expires_at`, MongoDB TTL, or Redis `EX`).
- [ ] Consent grants and withdrawals are recorded in an immutable append-only `consent_ledger` with notice version and timestamp (no mutable boolean-only consent).
- [ ] Right to Erasure (`UU PDP Art. 8, 43-45; Art. 15/50 legal hold` / `GDPR Art. 17`) destroys per-subject encryption keys in an isolated key vault (crypto-shredding) and cascades via idempotent events to caches, search/vector stores, and lakes.
- [ ] DSAR access, correction (**3x24 hours** UU PDP Art. 6-7 SLA), and portability exports require step-up MFA, enforce authenticated `subject_id` scoping, and use short-lived single-use signed URLs.
- [ ] Automated profiling/decisions honor objection & human-review flags (`UU PDP Art. 10`), minor accounts enforce verifiable guardian consent (`UU PDP Art. 4 & 25`), high-risk AI/ML/IoT schemas complete DPIA review (`UU PDP Art. 34`), and LLM fine-tuning/RAG pipelines enforce consent checks + PII scrubbing.
- [ ] Support/BI roles query dynamically masked views only, and APM/analytics/LLM pipelines scrub PII before egress.
- [ ] Regional residency rules pin DB replicas, KMS keys, and backups to approved jurisdictions with documented cross-border transfer safeguards.
- [ ] SIEM alerts fire on mass exports, bulk PII reads, privilege changes, and RLS/TLS disables to support 3x24h (UU PDP) / 72h (GDPR) breach reporting (`NIST CSF RS`).
