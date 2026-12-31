# Database Encryption, Tokenization, Backups & Audit Integrity

> Core cryptographic & operational integrity resource for [`sevia-data-security/SKILL.md`](../SKILL.md) (`DAT-02`, `DAT-07`, `DAT-08`, `DAT-10`, `DAT-11`).

**Activation Condition:** Load this module when designing or reviewing database TLS configurations, column/field-level encryption (`pgcrypto` / KMS envelope encryption), PII tokenization vaults, blind indexes, database backup/restore pipelines, non-production data masking, or database audit log hygiene.

## Data Protection Control Matrix (CIS / NIST / PCI-DSS 4.0.1)

| Layer | Standard Anchor | Mandatory Engineering Control | `DAT-*` |
| :--- | :--- | :--- | :--- |
| **In-Transit TLS** | CIS / PCI-DSS 4.2 / NIST `PR.DS-P2` | `sslmode=verify-full` / `VERIFY_IDENTITY` / `rediss://` with pinned CA cert (`TLSv1.2+`) | `DAT-02` |
| **Field Encryption** | NIST `PR.DS-P1` / PCI-DSS 3.5 | Application AEAD (`AES-256-GCM`) + KMS DEK/KEK envelope + per-record AAD + `key_id` | `DAT-07` |
| **Tokenization & Lookup** | NIST `CT.DP-P2` / UU PDP | Isolated Tokenization Vault or KMS-keyed HMAC-SHA-256 blind index for exact lookups | `DAT-08` |
| **Audit & Query Logs** | CIS / UU PDP Art. 35 | WORM audit log sink (`pgaudit`/AuditLog), zero bind-parameter PII or prod ORM query dumps | `DAT-10` |
| **Backups & Staging** | CIS / GDPR Art. 32 | Cross-account isolated KMS-encrypted WORM snapshots (Object Lock), restore drills, automated non-prod anonymization | `DAT-11` |
| **Forensic IR & Containment** | NIST CSF `RS` / UU PDP / GDPR | Immutable WAL/snapshot legal hold, credential rotation + session kill (`pg_terminate_backend`), blast-radius subject query | `DAT-10`, `DAT-11`, `DAT-16` |

## Patterns

### Cleartext or Unverified Database TLS (`sslmode=disable`/`prefer`/`require` vs `verify-full`) (`DAT-02`)

- **Tell:** Configuring production connection strings with `sslmode=disable`, `sslmode=allow`, `sslmode=prefer`, `ssl-mode=DISABLED`, `tls=false`, `tlsAllowInvalidCertificates=true`, assuming PostgreSQL `sslmode=require` verifies server certificates, passing `sslmode=verify-ca` without a pinned root CA or `ssl=verify-full` without explicit `sslmode=verify-full` (JDBC), or relying on client `channel_binding=require` / SCRAM while `pg_hba.conf` or the DB driver still permits non-SCRAM auth downgrade.
- **Why:** `disable`/`allow`/`prefer` silently downgrade to plaintext under active network tampering; PostgreSQL's `sslmode=require` encrypts the channel **without verifying the CA chain or hostname**; and buggy drivers silently weaken TLS or server authentication—including `jackc/pgx` `configTLS()` skipping host verification under `sslmode=verify-ca` without a root cert (**`CVE-2026-160082`**), `pgjdbc` silently downgrading `ssl=1/on/yes/verify-full` to `sslmode=prefer` when `sslmode` is unset (**`CVE-2026-134845`**), and drivers ignoring `channel_binding=require` outside SCRAM so an on-path attacker impersonates PostgreSQL (**`CVE-2026-153824`**, **`CVE-2026-151446`**) (`CIS`, `CWE-295`, `CWE-287`, `CWE-319`).
- **Fix:** Enforce explicit **`sslmode=verify-full&channel_binding=require`** (PostgreSQL, paired with strict `hostssl ... scram-sha-256` rules in `pg_hba.conf` and patched DB drivers per `baselines.json`) and **`ssl-mode=VERIFY_IDENTITY`** (MySQL) with an explicit pinned CA certificate bundle (`sslrootcert=/etc/ssl/certs/db-ca.pem`) and `TLSv1.2+`/`TLSv1.3` across all non-local environments (`DAT-02`):
  ```ini
  # Verified full-certificate + hostname + SCRAM channel-binding TLS connection string (PostgreSQL)
  DATABASE_URL="postgresql://app_dml@db.internal.example.com:5432/app_prod?sslmode=verify-full&channel_binding=require&sslrootcert=/etc/ssl/certs/rds-global-bundle.pem"
  ```

### Hardcoded SQL `pgcrypto` Keys & Unversioned Column Encryption (`DAT-07`)

- **Tell:** Calling `pgp_sym_encrypt(ssn, 'hardcoded_secret_key')` inside SQL queries/migrations, passing encryption keys as unparameterized SQL literals (recorded in `pg_stat_statements` and query logs!), using `AES-ECB` or static IVs, or encrypting PII columns without a `key_id` version prefix or record-bound AAD.
- **Why:** SQL literal keys leak permanently into `pg_stat_statements`, slow-query logs, WAL/audit trails, and Git history; unauthenticated ciphers allow ciphertext tampering (and unpatched PostgreSQL `pgcrypto` under FIPS/OpenSSL 3 disabled-cipher policies silently fell back to recoverable cleartext — **`CVE-2026-14663`**); missing AAD lets a DB attacker swap ciphertext from User A's row into User B's row; and unversioned keys prevent zero-downtime key rotation (`CWE-321`, `CWE-327`, `NIST PR.DS-P1`).
- **Fix:** Perform field-level AEAD encryption (`AES-256-GCM` or `ChaCha20-Poly1305`) **in the application tier** using **KMS envelope encryption** (per-tenant or per-subject DEK wrapped by a KMS/HSM KEK), validate short opaque `keyId` tokens (never raw colon-bearing KMS ARNs), store `key_id`, fresh 12-byte nonce, auth tag, and ciphertext, and bind `${tenant_id}|${record_id}|${column}` as **AAD** (`DAT-07`):
  ```ts
  import { createCipheriv, randomBytes } from 'node:crypto';

  const KEY_ID_RE = /^[A-Za-z0-9._-]{1,64}$/; // opaque key version/alias (never raw ARN containing ':')

  export function encryptPiiColumn(plaintext: string, keyId: string, dek: Buffer, aad: string): string {
    if (dek.length !== 32) throw new Error('Invalid AES-256 DEK length');
    if (!KEY_ID_RE.test(keyId) || !aad.trim()) throw new Error('Invalid keyId or AAD');
    const iv = randomBytes(12); // rotate DEK well before 2^32 random AES-GCM writes (or use per-subject/record DEK)
    const cipher = createCipheriv('aes-256-gcm', dek, iv, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(`v1|${keyId}|${aad}`, 'utf8')); // e.g., `${tenantId}|${userId}|nik`
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    // On decrypt, always pass `{ authTagLength: 16 }` to createDecipheriv and verify iv.length === 12 && tag.length === 16
    return `v1:${keyId}:${iv.toString('base64url')}:${ct.toString('base64url')}:${cipher.getAuthTag().toString('base64url')}`;
  }
  ```

### Searching Encrypted PII via Weak Plain Hashes Instead of Keyed Blind Indexes / Tokenization (`DAT-08`)

- **Tell:** Indexing national IDs (NIK/SSN), emails, or phone numbers by storing raw `SHA256(nik)` alongside ciphertext so apps can search encrypted rows, or propagating raw NIK/PAN/phone values across every downstream microservice and analytics warehouse.
- **Why:** Unkeyed `SHA-256` over structured low-entropy identifiers (16-digit NIK, 9-digit SSN, phone numbers) is trivially reversed via precomputed rainbow tables in seconds once a DB snapshot leaks (`CWE-328`, `NIST CT.DP-P2`). Replicating raw PII across services multiplies breach blast radius and erasure complexity.
- **Fix:** For exact-match lookups on encrypted columns, compute a **domain-separated keyed HMAC-SHA-256 blind index** using a 256-bit secret pepper stored in KMS (length-checked, NFKC-normalized, bound to `keyId` + `tenantId` + `columnName`), or isolate high-sensitivity identifiers (NIK, PAN) inside a dedicated **Tokenization Vault** returning opaque random UUID tokens for internal services (`DAT-08`):
  ```ts
  import { createHmac } from 'node:crypto';

  // Truncated (128-bit) KMS-keyed domain-separated blind index; pair with a Tokenization Vault
  // or slow keyed KDF (scrypt/Argon2id with KMS pepper) for ultra-low-entropy IDs (9-digit SSN / 16-digit NIK)
  export function computeBlindIndex(
    canonicalValue: string,
    tenantId: string,
    columnName: string,
    indexKey: Buffer,
    keyId: string
  ): string {
    if (indexKey.length < 32) throw new Error('Blind-index key must be at least 32 bytes');
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) throw new Error('Invalid keyId');
    const normalized = canonicalValue.normalize('NFKC').trim().toLowerCase();
    const payload = JSON.stringify([keyId, tenantId, columnName, normalized]);
    const tag = createHmac('sha256', indexKey).update(payload, 'utf8').digest().subarray(0, 16).toString('hex');
    return `${keyId}:${tag}`;
  }
  ```

### Celery / Job Queue `pickle` Serialization & Unencrypted Data Pipelines (`DAT-07`, `DAT-08`)

- **Tell:** Passing sensitive database records or PII objects through Python Celery (`accept_content=['pickle']`), RQ, or Redis caches serialized with `pickle`, `marshal`, or unencrypted JSON blobs containing raw payment cards/secrets.
- **Why:** `pickle` payloads yield immediate worker RCE if a broker or cache is compromised (`CWE-502`), and unencrypted queue/cache payloads bypass database column encryption and retention policies (`DAT-07`).
- **Fix:** Enforce JSON-only serialization (`accept_content=['json']`, `task_serializer='json'`), pass opaque record IDs (never raw PII blobs) across message queues, and re-fetch/decrypt sensitive fields only inside authorized workers (`DAT-07`, `DAT-08`).

### Unencrypted Backups, Same-Account Backup KMS Keys, Mutable Snapshots & Raw Production Dumps in Staging/Dev (`DAT-11`)

- **Tell:** Running `pg_dump` / `mysqldump` / `mongodump` to unencrypted object storage or local disks, keeping backups or backup KMS keys in the same cloud account/IAM admin domain as the primary DB without Object Lock immutability, skipping restore verification, or restoring raw production snapshots into `dev`, `staging`, QA, or developer laptops.
- **Why:** Ransomware and compromised production cloud admins routinely delete mutable backups—or schedule deletion of same-account backup KMS KEKs, rendering even Object-Locked ciphertext unrecoverable—before wiping primary clusters. Restoring unmasked production dumps into lower-security staging/developer environments exposes full customer PII to broad teams, debug logs, and weaker credentials—directly violating **UU PDP Art. 35** and **GDPR Art. 32** (`CIS`, `CWE-312`).
- **Fix:** Encrypt every backup, snapshot, and WAL archive with **cross-account isolated KMS CMEK** keys owned by a segregated backup/security account (separate IAM admins + SCP denying `kms:ScheduleKeyDeletion` / bucket policy weakening) backed by **WORM Object Lock** (Compliance/Governance retention), run automated restore-verification drills on a schedule (restoring untrusted archives only in isolated sandboxes with `\restrict` keys and `NOSUPERUSER` roles against restore-time command injection `CVE-2026-116314`/`CVE-2026-6464`), and gate all non-production database refreshes through an automated deterministic anonymization/synthetic-masking pipeline followed by `ANALYZE` (and `pg_stat_statements_reset()`) so original pre-masking PII histograms do not persist in `pg_stats` (**`CVE-2026-110183`**) (`DAT-11`).

### Slow-Query Log, `pg_stat_statements` & ORM Debug PII Leakage (`DAT-10`)

- **Tell:** Enabling ORM query logging (`prisma.$on('query')` / `log: ['query']`, SQLAlchemy `echo=True`, TypeORM `logging: true`, Hibernate `show_sql=true`) or PostgreSQL `log_min_duration_statement = 0` with full bind parameters in production, or storing DB audit logs only on local mutable DB host disks.
- **Why:** Production SQL query logs capture raw passwords, reset tokens, NIK/SSN values, emails, and addresses in plaintext inside centralized log aggregators accessible to support and ops teams (`CWE-532`). Local-only DB logs are erased when a database host is compromised.
- **Fix:** Disable verbose ORM query logging in production (`echo=False`, omit `'query'` from Prisma prod logs), redact bind parameters in slow-query/audit configs (`pgaudit.log_parameter = off`), route DB audit logs (`pgaudit`, MySQL Audit, MongoDB `auditLog`) to an append-only remote WORM sink, and enforce log retention TTLs matching legal policy (`DAT-10`, `DAT-14`).

### Data-Plane Forensic Preservation, Session Kill & Breach Blast-Radius Triage (`DAT-10`, `DAT-11`, `DAT-16`; NIST CSF `RS`)

- **Tell:** Overwriting or deleting affected DB logs, WAL segments, or snapshots during incident recovery; rotating leaked database passwords without terminating existing pooled sessions; or lacking pre-built audit queries to enumerate affected `subject_id` records and data classes after suspected exfiltration.
- **Why:** Destroying WAL/audit artifacts eliminates forensic evidence needed for root-cause analysis and regulatory proof; rotating a DB password does not disconnect already-authenticated attacker connections (`pg_stat_activity`), allowing continued exfiltration; and ad-hoc manual scoping causes organizations to miss statutory **3x24 hours** (UU PDP) / **72 hours** (GDPR) breach notification deadlines (`NIST CSF RS`).
- **Fix:** Immediately snapshot compromised volumes, WAL archives, and audit logs into an immutable forensic legal-hold bucket before destructive cleanup; rotate compromised DB/KMS credentials **and** force-terminate active sessions (`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid();` or MySQL `KILL`); and maintain pre-tested read-only forensic queries mapping compromised roles/time windows to exact affected subjects and PII categories (`DAT-10`, `DAT-11`, `DAT-16`).

## Encryption, Backups & Audit Verification Checklist

- [ ] Every non-local database connection enforces explicit `sslmode=verify-full&channel_binding=require` (with strict `hostssl ... scram-sha-256` on PostgreSQL and patched drivers — `CVE-2026-160082`, `CVE-2026-134845`, `CVE-2026-153824`, `CVE-2026-151446`) / `VERIFY_IDENTITY` / `rediss://` with pinned CA roots (zero `disable`/`allow`/`prefer`/`tlsAllowInvalidCertificates`) (`DAT-02`).
- [ ] Regulated PII/PCI columns use application AEAD + KMS DEK/KEK envelope encryption with `key_id` versioning and record-bound AAD—zero hardcoded SQL key literals in `pgp_sym_encrypt` (`DAT-07`).
- [ ] Encrypted PII search relies on KMS-keyed HMAC-SHA-256 blind indexes (never plain `SHA-256`) or a dedicated Tokenization Vault emitting opaque tokens (`DAT-08`).
- [ ] Message/cache workers enforce JSON-only serialization (zero `pickle`) and pass opaque IDs rather than raw PII records (`DAT-07`).
- [ ] Backups, snapshots, and WAL archives are encrypted with cross-account isolated KMS keys in segregated WORM/Object-Lock storage with tested restores, and `dev`/`staging` never ingest raw unmasked production dumps (`DAT-11`).
- [ ] Production disables ORM `echo=True`/`log: ['query']` and bind-parameter PII logging while streaming `pgaudit`/DB audit trails to append-only remote storage, and incident playbooks enforce forensic WAL/log preservation, post-rotation session termination (`pg_terminate_backend`), and blast-radius subject queries (`DAT-10`, `DAT-11`, `DAT-16`).
