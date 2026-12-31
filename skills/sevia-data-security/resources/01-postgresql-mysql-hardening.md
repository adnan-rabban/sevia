# PostgreSQL, MySQL / MariaDB & SQL Server Data-Plane Hardening

> Core relational database resource for [`sevia-data-security/SKILL.md`](../SKILL.md) (`DAT-01`–`DAT-04`, `DAT-09`, `DAT-10`, `DAT-12`).

**Activation Condition:** Load this module when authoring or auditing PostgreSQL (`pg_hba.conf`, `postgresql.conf`, `*.sql`), MySQL/MariaDB (`my.cnf`, `mariadb.cnf`, `*.sql`), or SQL Server schemas, stored procedures, roles, or server configurations.

## Standards & Relational Threat Matrix (CIS / CWE / 2026 Advisories)

| Surface | CIS / CWE Anchor | Key Failure Modes & 2026 Advisories | `DAT-*` |
| :--- | :--- | :--- | :--- |
| **Auth & Roles** | CIS PG 3 / MySQL 7 / `CWE-287` | `pg_hba.conf` `trust`/`md5`, `hostnossl`, `'user'@'%'` `ALL PRIVILEGES`, superuser app roles | `DAT-01`, `DAT-02` |
| **Definer & `search_path`** | CIS PG 5 / `CWE-269` | `SECURITY DEFINER` without `SET search_path`, writable `public` schema (`CVE-2026-6472`), `RESET ROLE` job escape (`CVE-2026-160039`), client SQL read-only bypass (`CVE-2026-134803`, `CVE-2026-142224`) | `DAT-03` |
| **RLS & Multi-Tenancy** | `CWE-284`, `CWE-639` | Missing `FORCE RLS`, `USING (true)` writes, `SECURITY DEFINER` views, session `SET` pool leak | `DAT-04` |
| **OS / File Primitives** | CIS MySQL 4 / `CWE-78`, `CWE-22` | `local_infile=ON`, `secure_file_priv=""`, `COPY PROGRAM`, `pg_read_server_files` agent roles (`CVE-2026-132658`), `xp_cmdshell`, `plpythonu` | `DAT-03`, `DAT-09` |
| **Engine Patching & Audit** | CIS PG 3.1 / `CWE-778` | Unpatched PG (`CVE-2026-6460`, `CVE-2026-6471`, `CVE-2026-14680`), MySQL server/client (`CVE-2026-101770`, `CVE-2026-114952`, `CVE-2026-151070`), `mysql2` (`CVE-2026-139877`, `GHSA-3f6p-5ww8-9rcr`), missing `pgaudit` | `DAT-09`, `DAT-10` |

## Patterns

### Permissive `pg_hba.conf` Auth (`trust`/`md5`/`hostnossl`) & Superuser App Connections (`DAT-01`, `DAT-02`)

- **Tell:** Configuring `pg_hba.conf` with `trust`, plaintext `password`, legacy `md5`, or `hostnossl` rules (especially across `0.0.0.0/0` or broad VPC CIDRs); granting MySQL `GRANT ALL PRIVILEGES ON *.* TO 'app'@'%'`; or connecting web applications as `postgres`, `root`, or `sa`.
- **Why:** `trust` disables authentication entirely; `md5` uses unsalted/weak legacy hashes vulnerable to offline cracking and downgrade; `hostnossl` exposes credentials and rows on the wire; and superuser app roles turn any single SQL injection into instant `COPY ... TO PROGRAM` OS command execution or full cluster compromise (`CIS`, `CWE-287`, `CWE-250`).
- **Fix:** Mandate `hostssl` with `scram-sha-256` (or `cert` mTLS / cloud IAM auth) restricted to exact application subnet CIDRs in `pg_hba.conf`, enforce `ssl = on` + `ssl_min_protocol_version = 'TLSv1.3'` in `postgresql.conf`, and provision separate least-privilege `app_dml` (SELECT/INSERT/UPDATE/DELETE only) and `app_migrator` (DDL only) roles (`DAT-01`, `DAT-02`):
  ```conf
  # Hardened pg_hba.conf — TLS-only SCRAM-SHA-256 restricted to app subnet (reject all IPv4 & IPv6 fallback)
  local   all             postgres                                peer
  hostssl app_prod        app_dml         10.20.0.0/20            scram-sha-256
  hostssl app_prod        app_migrator    10.20.4.0/24            scram-sha-256
  host    all             all             all                     reject
  ```

### PostgreSQL `SECURITY DEFINER`, `search_path` Hijacking & Role-Boundary Escapes (`DAT-03`, `DAT-01`)

- **Tell:** Defining `CREATE FUNCTION ... SECURITY DEFINER` without an explicit `SET search_path = ...` clause, leaving `GRANT CREATE ON SCHEMA public TO PUBLIC` active, granting `EXECUTE` on privileged definer functions to `PUBLIC`, enabling untrusted procedural languages (`plpython3u`, `plperlu`, `plsh`), running logical replication subscriptions or FDWs as `SUPERUSER` against less-trusted publishers (`CVE-2026-120145`, `CVE-2026-120149`), running scheduled jobs or agent queries inside a superuser session downgraded via `SET ROLE` (where `RESET ROLE` restores superuser), or relying on client-side SQL string/AST filters in MCP/BI query tools to enforce "read-only" mode instead of a database read-only role.
- **Why:** A `SECURITY DEFINER` function runs with its owner's privileges (often superuser or migration role). Without a pinned `search_path`, a low-privilege caller who can create functions/operators/types in a schema ahead of `pg_catalog` (or exploit schema-creation / `vacuumdb` flaws like **`CVE-2026-6472`**, **`CVE-2026-116313`**) hijacks operator/function resolution inside the definer function for instant privilege escalation (`CIS`, `CWE-269`). Superuser-owned logical replication subscriptions let a compromised publisher execute arbitrary code on the subscriber (**`CVE-2026-120145`**); downgrading a superuser connection via `SET ROLE` lets untrusted SQL issue `RESET ROLE` to regain superuser (**`CVE-2026-160039`**); and client-side SQL read-only parsers are routinely bypassed via `EXPLAIN ANALYZE` (which executes DML/CTEs), escaped quotes, or file-writing statements (**`CVE-2026-134803`**, **`CVE-2026-142224`**, **`CVE-2026-138032`**). Untrusted languages execute arbitrary OS code inside the database process.
- **Fix:** Revoke `CREATE ON SCHEMA public` and `TEMPORARY ON DATABASE` from `PUBLIC`, always pin `SET search_path = ''` (with explicit schema-qualified names) on every `SECURITY DEFINER` function, enforce caller tenant authorization inside the function body (definer functions bypass RLS!), wrap DDL + `REVOKE ALL ON FUNCTION ... FROM PUBLIC` + `GRANT` in a single transaction, own logical replication subscriptions under dedicated `NOSUPERUSER` roles (`run_as_owner = true`), execute scheduled jobs and MCP/BI read-only tools over dedicated `NOSUPERUSER` connections with `GRANT SELECT` only and `ALTER ROLE ... SET default_transaction_read_only = on` (never `SET ROLE` inside superuser sessions or regex-only SQL guards), and ban untrusted languages (`DAT-01`, `DAT-03`):
  ```sql
  BEGIN;
  REVOKE CREATE ON SCHEMA public FROM PUBLIC;
  REVOKE TEMPORARY ON DATABASE app_prod FROM PUBLIC;

  CREATE OR REPLACE FUNCTION app.rotate_api_key(p_tenant_id uuid)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path = ''
  AS $$
  BEGIN
    IF p_tenant_id IS DISTINCT FROM pg_catalog.current_setting('app.current_tenant', false)::uuid THEN
      RAISE EXCEPTION 'cross-tenant access denied' USING ERRCODE = '42501';
    END IF;
    UPDATE app.api_keys SET rotated_at = pg_catalog.now() WHERE tenant_id = p_tenant_id;
  END;
  $$;

  REVOKE ALL ON FUNCTION app.rotate_api_key(uuid) FROM PUBLIC;
  GRANT EXECUTE ON FUNCTION app.rotate_api_key(uuid) TO app_dml;
  COMMIT;
  ```

### Missing `FORCE ROW LEVEL SECURITY`, Tautological Policies & `SECURITY DEFINER` Views (`DAT-04`)

- **Tell:** Enabling RLS without `FORCE ROW LEVEL SECURITY` (allowing table-owner roles to silently bypass policies), adding secondary `PERMISSIVE` policies alongside a tenant `PERMISSIVE` policy, issuing `ALTER TABLE ... DISABLE ROW LEVEL SECURITY`, writing `CREATE POLICY ... FOR ALL USING (true)` or `WITH CHECK (true)`, creating PostgreSQL `VIEW`s over RLS tables without `WITH (security_invoker = true)`, or calling session-level `set_config('app.current_tenant', $1, false)` / `SET app.current_tenant` on PgBouncer transaction-pooled connections.
- **Why:** In PostgreSQL, standard `ENABLE ROW LEVEL SECURITY` is bypassed by table owners, multiple `PERMISSIVE` policies are **OR'd** (so any second permissive policy silently bypasses tenant isolation), and `VIEW`s execute with the view owner's privileges by default—silently disabling RLS for every caller. Unpatched PostgreSQL also exposed cross-tenant RLS bypasses via `INSERT ... ON CONFLICT` / cached role-change RLS plans (**`CVE-2026-14666`**, **`CVE-2026-120154`**). Session-level `SET` (`is_local = false`) persists on pooled connections after `COMMIT`, leaking Tenant A's context into Tenant B's next request (`CWE-284`, `CWE-639`).
- **Fix:** Pair `ENABLE ROW LEVEL SECURITY` with `FORCE ROW LEVEL SECURITY`, enforce tenant isolation via an **`AS RESTRICTIVE`** policy (AND'd with every permissive policy) bound to fail-closed `current_setting('app.current_tenant', false)::uuid` plus composite `(tenant_id, id)` FKs, define views with `WITH (security_invoker = true)` (for `DAT-15` column-masked views, see the explicit `security_barrier` pattern in `resources/domains/privacy-by-code-pdp-gdpr.md`), and set tenant context exclusively inside explicit transactions via `SELECT set_config('app.current_tenant', $1, true)` (`DAT-04`):
  ```sql
  ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;
  ALTER TABLE app.invoices FORCE ROW LEVEL SECURITY;

  CREATE POLICY tenant_isolation ON app.invoices
    AS RESTRICTIVE
    FOR ALL TO app_dml
    USING (tenant_id = pg_catalog.current_setting('app.current_tenant', false)::uuid)
    WITH CHECK (tenant_id = pg_catalog.current_setting('app.current_tenant', false)::uuid);

  CREATE POLICY app_dml_allow ON app.invoices
    AS PERMISSIVE
    FOR ALL TO app_dml
    USING (tenant_id = pg_catalog.current_setting('app.current_tenant', false)::uuid)
    WITH CHECK (tenant_id = pg_catalog.current_setting('app.current_tenant', false)::uuid);

  CREATE VIEW app.invoice_totals WITH (security_invoker = true) AS
    SELECT id, tenant_id, total_cents FROM app.invoices;
  ```

### Dangerous Engine File & OS Primitives (`local_infile`, `secure_file_priv`, `COPY PROGRAM`, `xp_cmdshell`) (`DAT-09`)

- **Tell:** Enabling `local_infile = ON` (or `1`) or setting empty `secure_file_priv = ""` in MySQL/MariaDB `my.cnf`, granting PostgreSQL `pg_execute_server_program` / `pg_read_server_files` / `pg_write_server_files` to application or monitoring agent roles (`CVE-2026-132658`) / running `COPY ... TO/FROM PROGRAM`, restoring untrusted SQL/tar archives directly via superuser `pg_restore` / `psql` (`CVE-2026-116314`, `CVE-2026-6464`), or enabling SQL Server `sp_configure 'xp_cmdshell', 1` / `Ole Automation Procedures`.
- **Why:** `local_infile = ON` lets a rogue MySQL server or MITM read arbitrary files from the application client host; empty `secure_file_priv` permits `SELECT ... INTO OUTFILE` webshell writes and `LOAD_FILE('/etc/passwd')` reads; crafted non-plain `pg_restore` archives or `psql` `COPY FROM STDIN` error injection execute arbitrary OS commands (`\!`) as the restoring operator (**`CVE-2026-116314`**, **`CVE-2026-6464`**); `COPY PROGRAM` and `xp_cmdshell` give direct OS shell execution from SQL (`CIS`, `CWE-78`, `CWE-22`).
- **Fix:** Set `local_infile = OFF` and `secure_file_priv = /var/lib/mysql-files` (or `NULL` to disable file export entirely) in `my.cnf`, disable client-side `allowLoadLocalInfile`, revoke `pg_execute_server_program` / `pg_read_server_files` / `pg_write_server_files` from non-admin Postgres roles, run `pg_restore`/`psql` on untrusted dumps only inside isolated sandboxes with `\restrict` keys and `NOSUPERUSER` roles, and keep `xp_cmdshell = 0` on SQL Server (`DAT-09`):
  ```ini
  # Hardened MySQL my.cnf security section
  [mysqld]
  local_infile = OFF
  secure_file_priv = /var/lib/mysql-files
  require_secure_transport = ON
  tls_version = TLSv1.2,TLSv1.3
  character_set_server = utf8mb4
  ```

### Unpatched Relational Engine CVEs & Multibyte Charset Escaping Flaws (`DAT-01`, `DAT-03`, `DAT-09`)

- **Tell:** Running EOL or unpatched PostgreSQL, MySQL, MariaDB, or native DB clients/drivers (`mysql`, `mysqldump`, `libmysqlclient`, `mysql2`, `ext-mysqlnd`, `libpq`), enabling `NO_BACKSLASH_ESCAPES` with client-side escaping, or configuring legacy multibyte connection charsets (`gbk`, `gb18030`, `big5`) instead of `utf8mb4` / `UTF8`.
- **Why:** Unpatched PostgreSQL versions suffered critical authenticated RCE via `ALTER ... SET DATA TYPE` type confusion (`CVE-2026-6460`), backup/replication superuser escalation (`CVE-2026-6471` "PostGREShell", `CVE-2026-120145`), and `internal`-type function argument RCE (`CVE-2026-14680`). Unpatched MySQL Server/Shell/Client binaries and drivers exposed critical MySQL Shell HTTP RCE (**`CVE-2026-115557`**, CVSS 9.8), unauthenticated client-program compromise (**`CVE-2026-114952`**, CVSS 9.1 — requiring patching of CLI/backup tools and `libmysqlclient`, not just `mysqld`), authentication bypasses (`CVE-2026-101770`, `CVE-2026-101771`, `CVE-2026-101785`), multibyte `gb18030` escaping SQLi (`CVE-2026-151070`), and `mysql2` SQL injection under `NO_BACKSLASH_ESCAPES` (**`CVE-2026-139877`**), packet-boundary overreads (**`GHSA-c9h3-m48x-p3gh`**), plus auth-plugin downgrade to `mysql_clear_password` (**`GHSA-3f6p-5ww8-9rcr`**) (`CIS`, `CWE-89`, `CWE-287`).
- **Fix:** Patch PostgreSQL, MySQL/MariaDB servers **and** client binaries/drivers per `baselines.json` and live lockfile audits, standardize on `UTF8` / `utf8mb4` with parameterized server-side prepared statements (never client-emulated escaping on legacy multibyte charsets or `NO_BACKSLASH_ESCAPES`), and audit live server and client versions during operational reviews (`DAT-01`, `DAT-03`, `DAT-09`).

### Missing Relational Audit Logging (`pgaudit`) & Unbounded Connection Timeouts (`DAT-10`, `DAT-12`)

- **Tell:** Leaving PostgreSQL `log_connections = off`, `log_disconnections = off`, `log_statement = 'none'`, omitting `pgaudit` on sensitive tables/DDL/role grants, logging full bind parameters (`log_parameter_max_length`) containing PII into unredacted logs, or leaving `statement_timeout = 0` and `idle_in_transaction_session_timeout = 0`.
- **Why:** Without DDL/ROLE/auth audit records, rogue `GRANT SUPERUSER`, `DISABLE ROW LEVEL SECURITY`, or bulk table dumps leave no forensic trail (`CIS`, `CWE-778`). Unbounded query and idle-transaction timeouts let slow queries or abandoned transactions exhaust connection pools and block vacuuming (`CWE-400`).
- **Fix:** Enable `pgaudit` (`pgaudit.log = 'ddl, role'`, `pgaudit.log_parameter = off` on PII tables), `log_connections = on`, `log_disconnections = on`, and ship logs to immutable WORM storage; enforce role-level `statement_timeout` (e.g., `15s`), `lock_timeout` (`5s`), and `idle_in_transaction_session_timeout` (`30s`) (`DAT-10`, `DAT-12`).

## Relational Database Verification Checklist

- [ ] `pg_hba.conf` uses `hostssl` + `scram-sha-256` (zero `trust`, `password`, `md5`, or `hostnossl`), `postgresql.conf` sets `ssl = on`, and runtime apps never connect as `postgres`/`root`/`sa` (`DAT-01`, `DAT-02`).
- [ ] Every PostgreSQL `SECURITY DEFINER` function pins `SET search_path = ''` (or `pg_catalog, <schema>, pg_temp` with `TEMPORARY ON DATABASE` revoked) and revokes `PUBLIC` execute; `CREATE ON SCHEMA public` is revoked from `PUBLIC` (`CVE-2026-6472`), logical replication subscriptions run as `NOSUPERUSER` (`CVE-2026-120145`), and untrusted languages are disabled (`DAT-03`).
- [ ] Multi-tenant tables enable both `ENABLE` and `FORCE ROW LEVEL SECURITY` with `AS RESTRICTIVE` tenant policies and zero tautological `USING (true)` writes, views use `WITH (security_invoker = true)`, and pooled connections use transaction-local `set_config(..., true)` (`DAT-04`).
- [ ] MySQL sets `local_infile = OFF`, non-empty `secure_file_priv`, `require_secure_transport = ON`, and `utf8mb4`; PostgreSQL blocks `COPY ... PROGRAM` and SQL Server keeps `xp_cmdshell = 0` (`DAT-09`).
- [ ] Database engines, CLI/backup client binaries, and language drivers are patched against 2026 RCE/auth/escaping CVEs (`CVE-2026-6460`, `CVE-2026-6471`, `CVE-2026-14680`, `CVE-2026-101770`, `CVE-2026-114952`, `CVE-2026-151070`, `CVE-2026-139877`, `GHSA-3f6p-5ww8-9rcr`), and scheduled jobs / MCP read-only tools enforce DB-role isolation (`default_transaction_read_only = on`, zero `SET ROLE` downgrade from superuser — `CVE-2026-160039`, `CVE-2026-134803`, `CVE-2026-142224`) (`DAT-01`, `DAT-03`, `DAT-09`).
- [ ] `pgaudit` / MySQL Audit logs DDL, role changes, and connections to WORM storage without logging bind-parameter PII, and role-level `statement_timeout`/`lock_timeout` are enforced (`DAT-10`, `DAT-12`).
