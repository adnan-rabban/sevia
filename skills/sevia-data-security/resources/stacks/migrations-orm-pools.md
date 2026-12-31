# Migrations, ORMs & Connection Pool Security (`DAT-01`, `DAT-02`, `DAT-03`, `DAT-04`, `DAT-10`, `DAT-12`)

> Load when auditing **Prisma**, **Drizzle**, **TypeORM**, **SQLAlchemy / Alembic**, **Flyway**, **Liquibase**, **PgBouncer**, **RDS Proxy**, or **ProxySQL** schemas, migration scripts, seed files, or connection-pool configs.

## Core Attack Classes (Tell / Why / Fix)

### 1. Shared Superuser or DDL Owner Role for Runtime Connections (`DAT-01`, `DAT-12`)
- **Tell:** Application `DATABASE_URL` authenticates as `postgres`, `root`, `sa`, or the same schema-owning migration role (`app_migrator`) used by Prisma Migrate, Drizzle Kit, Alembic, or Flyway.
- **Why:** Any SQL injection, ORM raw-query flaw, or compromised app worker inherits DDL ownership—allowing `ALTER TABLE ... DISABLE ROW LEVEL SECURITY`, trigger injection, or `CREATE FUNCTION` escalation.
- **Fix:** Split credentials into two distinct DB principals: `app_migrator` (used strictly inside CI/CD deployment jobs with `CREATE`/`ALTER`) and `app_runtime` (`NOSUPERUSER NOBYPASSRLS`, granted `SELECT/INSERT/UPDATE/DELETE` on application tables only).

### 2. Session-Level Tenant Variables Leaking Across PgBouncer Transaction Pools (`DAT-04`, `DAT-12`)
- **Tell:** Application code sets RLS tenant context using session-scoped `SET app.current_tenant = ...` or `SELECT set_config('app.current_tenant', $1, false)` while running behind PgBouncer (`pool_mode = transaction`) or RDS Proxy.
- **Why:** In transaction pooling, the underlying DB session is immediately handed to another user's transaction after `COMMIT`. Session-scoped variables persist across transactions, leaking Tenant A's RLS identity to Tenant B (`CWE-639`).
- **Fix:** Wrap every tenant-scoped query in an explicit transaction and set the variable strictly transaction-local via `SELECT set_config('app.current_tenant', $1, true)` (`is_local = true`). Configure `server_reset_query = DISCARD ALL` for any session-pooled endpoints.

### 3. Unverified Connection-String & Pooler TLS (`DAT-02`)
- **Tell:** ORM `DATABASE_URL` or pooler config sets `sslmode=disable`, `sslmode=allow`, `sslmode=prefer`, `ssl-mode=DISABLED`, `tlsAllowInvalidCertificates=true`, `server_tls_sslmode = prefer`, or `ssl: { rejectUnauthorized: false }`.
- **Why:** `prefer` and `require` (without CA + hostname verification) allow silent plaintext downgrade or active MITM certificate spoofing on shared VPCs, Kubernetes clusters, or cross-AZ hops (`CWE-319`), and driver bugs can silently weaken partial TLS flags—such as `jackc/pgx` `sslmode=verify-ca` without a root CA (`CVE-2026-160082`) or `pgjdbc` treating `ssl=verify-full` without `sslmode` as `prefer` (`CVE-2026-134845`).
- **Fix:** Enforce explicit `sslmode=verify-full` (`PGSSLMODE=verify-full`, never bare `ssl=verify-full` or unpinned `verify-ca`), PgBouncer `server_tls_sslmode = verify-full` + `client_tls_sslmode = require`, and MySQL `ssl-mode=VERIFY_IDENTITY` with a pinned managed-DB CA certificate bundle and patched drivers (`baselines.json`).

### 4. Blocking DDL Migrations & Missing Pool Timeouts (`DAT-12`)
- **Tell:** Migrations execute `CREATE INDEX` (without `CONCURRENTLY`), table-rewriting `ALTER TABLE` statements, or ORM pools connect without `lock_timeout`, `statement_timeout`, and `idle_in_transaction_session_timeout`.
- **Why:** Unbounded DDL queues an `ACCESS EXCLUSIVE` lock behind long-running reads, blocking every subsequent read and write until connection pools saturate and cause cascading auth/payment outages (`CWE-400`).
- **Fix:** Prefix migration transactions with strict `SET lock_timeout = '3s'; SET statement_timeout = '30s';`, configure `idle_in_transaction_session_timeout` on the runtime role, build PostgreSQL indexes with `CREATE INDEX CONCURRENTLY`, and use expand-and-contract migrations for column drops/renames.

### 5. Production ORM Raw-Query & Bind-Parameter Logging (`DAT-10`)
- **Tell:** Production code initializes Prisma with `log: ['query']`, TypeORM with `logging: true` / `'all'`, SQLAlchemy with `create_engine(..., echo=True)`, or Drizzle with `logger: true`.
- **Why:** Full query logging emits bound PII, session tokens, password reset codes, and secrets into container stdout, APM spans, and shared log indices (`CWE-532`).
- **Fix:** Gate verbose SQL logging strictly to local development (`NODE_ENV === 'development'`). In production, log only `'error'` / `'warn'` and capture parameterized slow-query fingerprints without raw bind parameters.

### 6. Hardcoded Admin Credentials & Live PII in Migrations or `seed.sql` (`DAT-11`, `DAT-12`)
- **Tell:** Files under `migrations/`, `prisma/seed.*`, `db/seeds/`, or Flyway repeatable scripts hardcode default admin passwords (`admin123`, static password hashes) or insert real production customer records.
- **Why:** Version-controlled credentials grant permanent backdoor access across staging and production deployments, while production PII in seed files spreads regulated data to Git history, CI runners, and developer laptops.
- **Fix:** Ban static passwords and live PII in migrations and seeds. Pull bootstrap administrator secrets from KMS/Secrets Manager during one-time deployment setup, and guard synthetic seed runners so they abort immediately if `APP_ENV=production`.

### 7. ORM Raw Escape Hatches, Simple-Protocol Driver SQLi & Dynamic Identifiers (`DAT-03`, `DAT-12`)
- **Tell:** Code interpolates user input into `prisma.$queryRawUnsafe(...)`, Drizzle `sql.raw(...)`, TypeORM `manager.query(\`...\`)`, SQLAlchemy `text(f"...")`, passes untrusted column/table names into dynamic query builders (or Hibernate `json_*` HQL / Grails GORM tenant discriminators), or enables **PostgreSQL simple-query protocol** (`pgx` `QueryExecModeSimpleProtocol`, `pgjdbc` `preferQueryMode=simple`) to work around PgBouncer prepared statements.
- **Why:** Raw escape hatches disable ORM parameterization and enable SQL injection; client-side simple-protocol sanitizers repeatedly desync on `E''` continuations, `$tag$` inside unquoted identifiers, and `standard_conforming_strings` mismatches (**`GHSA-m6r9-8553-h4xj`**, **`GHSA-xj8m-whmx-jxhc`**, **`CVE-2026-134841`**, **`CVE-2026-134842`**), while NUL-byte startup injection (**`CVE-2026-134848`**), Drizzle identifier misquoting (**`CVE-2026-39356`**), Hibernate HQL SQLi (**`CVE-2026-133442`**), and client-side SQL read-only parser bypasses (`EXPLAIN ANALYZE` — **`CVE-2026-134803`**, **`CVE-2026-142224`**) compromise data isolation.
- **Fix:** Use exclusively bound extended/binary parameterized queries (enable PgBouncer 1.21+ `max_prepared_statements > 0` instead of simple-protocol client interpolation; patch drivers per `baselines.json`), map any user-selected sort column or table name through a strict static allowlist dictionary, never pass untrusted input into DB startup parameters, and enforce read-only AI/MCP/BI query access at the DB role level (`GRANT SELECT` + `default_transaction_read_only = on`).

## Hardened Reference Snippets

### 1. Transaction-Local Tenant Scoping for Prisma / Drizzle + PgBouncer (`DAT-04`, `DAT-12`)
```ts
// Safe: transaction-local set_config(..., true) prevents tenant bleed in PgBouncer transaction mode
export async function withTenantTx<T>(
  pool: PgPool,
  tenantId: string,
  fn: (client: PgPoolClient) => Promise<T>
): Promise<T> {
  const client = await pool.connect();
  let destroyOnRelease = false;
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.current_tenant', $1, true)", [tenantId]);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      destroyOnRelease = true; // never return a poisoned/unrolled-back connection to the pool
    }
    throw err;
  } finally {
    client.release(destroyOnRelease);
  }
}
```

### 2. Hardened PgBouncer Configuration (`pgbouncer.ini`, `DAT-01`, `DAT-02`, `DAT-12`)
```ini
[pgbouncer]
listen_addr = 127.0.0.1
pool_mode = transaction
auth_type = scram-sha-256
auth_file = /etc/pgbouncer/userlist.txt
client_tls_sslmode = require
client_tls_key_file = /etc/pgbouncer/tls/server.key
client_tls_cert_file = /etc/pgbouncer/tls/server.crt
client_tls_protocols = tlsv1.3
server_tls_sslmode = verify-full
server_tls_ca_file = /etc/ssl/certs/db-ca-bundle.pem
server_tls_protocols = tlsv1.3
max_prepared_statements = 200
ignore_startup_parameters = extra_float_digits
query_timeout = 30
idle_transaction_timeout = 15
```

### 3. Safe Non-Blocking Migration Header & DDL/DML Role Split (`DAT-01`, `DAT-12`)
```sql
-- Executed by CI-only app_migrator role (never by app_runtime).
-- Note: CREATE INDEX CONCURRENTLY cannot run inside a transaction block; configure your
-- migration runner as non-transactional for this file (e.g., Flyway transactional=false).
-- 1. Bounded lock + statement timeouts for fast schema DDL
SET lock_timeout = '3s';
SET statement_timeout = '30s';
ALTER TABLE app.invoices ADD COLUMN IF NOT EXISTS external_ref TEXT;

-- 2. Non-blocking index creation: keep lock_timeout short, lift statement_timeout only for the build,
--    then immediately restore statement_timeout so subsequent commands stay bounded
SET lock_timeout = '5s';
SET statement_timeout = '0';
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_invoices_tenant_created
  ON app.invoices (tenant_id, created_at DESC);
SET statement_timeout = '30s';

-- 3. Runtime role receives DML-only access (NOBYPASSRLS enforced at role creation)
GRANT SELECT, INSERT, UPDATE, DELETE ON app.invoices TO app_runtime;
```

## Verification Checklist

- [ ] Runtime app connects with a dedicated `NOSUPERUSER NOBYPASSRLS` DML role (`app_runtime`), separate from CI-only `app_migrator`.
- [ ] Every PgBouncer / pooled RLS call uses transaction-local `set_config('app.current_tenant', $1, true)` inside an explicit `BEGIN`/`COMMIT` block.
- [ ] All non-local `DATABASE_URL` strings and pooler configs enforce `sslmode=verify-full` (or MySQL `VERIFY_IDENTITY`) with pinned CA certs.
- [ ] Migrations enforce `lock_timeout` + `statement_timeout` and use `CREATE INDEX CONCURRENTLY` for live PostgreSQL tables.
- [ ] Production ORM clients disable raw-query/bind-parameter logging (`echo=False`, no `log: ['query']`).
- [ ] Zero hardcoded credentials, static admin hashes, or production PII rows exist in `migrations/` or `seed*` files.
- [ ] All ORM raw SQL uses bound parameters and maps dynamic sort/filter identifiers through a static allowlist.
