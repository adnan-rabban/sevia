# Data Warehouses, Lakes, Event Streaming & DLP Security

> Conditional stack resource for [`sevia-data-security/SKILL.md`](../../SKILL.md) (`DAT-01`, `DAT-02`, `DAT-04`, `DAT-06`–`DAT-09`, `DAT-11`, `DAT-13`–`DAT-15`).

**Activation Condition:** Load this module **only** when the repository uses analytical warehouses or data lakes (**Snowflake**, **BigQuery**, **Databricks Unity Catalog**, **Amazon Redshift**, **Apache Iceberg**, **Delta Lake**, **Parquet**, **dbt**), event streaming / message brokers (**Apache Kafka**, **Redpanda**, **RabbitMQ**, **NATS**, **AWS SQS/SNS**, **GCP Pub/Sub**, **Schema Registry**), automated **DLP / Data Classification** pipelines, or **SQL Server / ClickHouse / DynamoDB** data-plane configurations.

## Analytical, Streaming & DLP Threat Matrix

| Platform / Layer | Primary Failure Mode | Mandatory Control | `DAT-*` |
| :--- | :--- | :--- | :--- |
| **Warehouses (`Snowflake`, `BigQuery`, `Databricks`, `Redshift`)** | Broad `ACCOUNTADMIN`/`BI` raw PII access, missing column masking or row-access policies | Dynamic column masking policies, row-access policies, dedicated non-admin service roles, short-lived OIDC/key-pair auth | `DAT-01`, `DAT-04`, `DAT-15` |
| **Data Lakes (`Iceberg`, `Delta Lake`, `Parquet`)** | Time-travel snapshots resurrecting erased PII (`Right to Erasure` violation), unencrypted object buckets | Rewrite affected data files + `expire_snapshots` / `VACUUM` (or per-subject crypto-shredding) + KMS CMEK buckets | `DAT-11`, `DAT-14` |
| **Streaming (`Kafka`, `RabbitMQ`, `NATS`, `SQS`/`PubSub`)** | Plaintext `PLAINTEXT://` brokers, anonymous auth, wildcard topic/group ACLs, raw PII in compacted topics/DLQs | TLS/mTLS + SASL/SCRAM-SHA-512 or cloud IAM, per-topic/group ACLs, claim-check / envelope encryption, bounded DLQ TTLs | `DAT-02`, `DAT-06`, `DAT-07`, `DAT-14` |
| **Schema Registry & DLP / Classification** | Unauthenticated Schema Registry tampering, unclassified PII columns leaking into lakes/BI | mTLS/RBAC on Schema Registry, 4-tier classification metadata enforced in CI, automated DLP scanning on exports/lakes | `DAT-08`, `DAT-13`, `DAT-15` |
| **SQL Server / ClickHouse / DynamoDB** | `TrustServerCertificate=true`, DDM treated as encryption, unauth ClickHouse HTTP, cross-tenant DynamoDB scans | `Encrypt=True;TrustServerCertificate=False`, Always Encrypted, ClickHouse TLS+RBAC+row policy, DynamoDB `LeadingKeys` IAM + CMEK | `DAT-01`, `DAT-02`, `DAT-06`, `DAT-07`, `DAT-09` |

## Patterns

### 1. Cloud Data Warehouse Raw PII Exposure & Missing Masking / Row-Access Policies (`DAT-01`, `DAT-04`, `DAT-15`)

- **Tell:** Running ETL/dbt or BI dashboards under `ACCOUNTADMIN` / `SYSADMIN` / BigQuery `roles/bigquery.admin` / Databricks metastore admin roles, granting analysts raw `SELECT` on production PII tables without dynamic column masking or row-access policies, relying on user-mutable session variables like `GETVARIABLE('APP_TENANT_ID')` for ad-hoc SQL/BI tenant isolation (any analyst can run `SET APP_TENANT_ID = '<victim>'`), or authenticating Snowflake/Redshift jobs with static passwords instead of OIDC/key-pair auth.
- **Why:** Data warehouses aggregate every domain's customer records into one analytical plane; a single compromised BI service account, spoofed session variable, or notebook token exfiltrates millions of raw PII rows across tenants (`CWE-284`, `UU PDP Art. 35`, `GDPR Art. 32`).
- **Fix:** Separate ingestion, transformation (`dbt`), and analyst roles under least privilege; authenticate service principals via OIDC Workload Identity or rotated RSA key-pair auth with network policies; attach fail-closed **Dynamic Data Masking / Policy Tags** (`Snowflake MASKING POLICY`, `BigQuery Policy Tags`, `Databricks Unity Catalog` column masks) and **Row-Access Policies** anchored to immutable governance role-to-tenant mapping tables (`IS_ROLE_IN_SESSION()` / `CURRENT_USER()`, never user-settable `GETVARIABLE('APP_TENANT_ID')` on interactive BI sessions) directly on warehouse tables so BI tools cannot bypass masking (`DAT-01`, `DAT-04`, `DAT-15`):
  ```sql
  -- Snowflake: fail-closed dynamic PII masking + role-anchored tenant row-access policy
  CREATE OR REPLACE MASKING POLICY governance.mask_email AS (val STRING) RETURNS STRING ->
    CASE
      WHEN val IS NULL THEN NULL
      WHEN IS_ROLE_IN_SESSION('PII_AUTHORIZED_ROLE') THEN val
      WHEN POSITION('@', val) > 3 THEN REGEXP_REPLACE(val, '^(.{2})[^@]+(@.+)$', '\\1***\\2')
      ELSE '***'
    END;

  CREATE OR REPLACE ROW ACCESS POLICY governance.tenant_isolation AS (row_tenant STRING) RETURNS BOOLEAN ->
    IS_ROLE_IN_SESSION('PLATFORM_AUDITOR')
    OR EXISTS (
      SELECT 1
      FROM governance.role_tenant_map m
      WHERE m.tenant_id = row_tenant
        AND IS_ROLE_IN_SESSION(m.role_name)
    );

  ALTER TABLE analytics.customers MODIFY COLUMN email SET MASKING POLICY governance.mask_email;
  ALTER TABLE analytics.customers ADD ROW ACCESS POLICY governance.tenant_isolation ON (tenant_id);
  ```

### 2. Data Lake Time-Travel Ghost PII (`Apache Iceberg`, `Delta Lake`, `Parquet`) (`DAT-11`, `DAT-14`)

- **Tell:** Executing `DELETE FROM lake.customers WHERE subject_id = '...'` on an Apache Iceberg or Delta Lake table while leaving historical Parquet snapshots and uncompacted delete vectors alive indefinitely (`history` / time-travel retention unpruned), or writing raw unencrypted PII into shared object-storage Parquet partitions.
- **Why:** Open table formats (`Iceberg`, `Delta Lake`) are append-only copy-on-write / merge-on-read engines; a logical `DELETE` writes a new snapshot while previous Parquet files still contain the erased subject's plaintext PII, silently violating **Right to Erasure** (`UU PDP Art. 8, 43-45`, `GDPR Art. 17`) whenever time-travel queries or historical copies are read.
- **Fix:** Pair subject-level **crypto-shredding** (pseudonymized tokens or isolated per-subject KMS DEKs — required when Delta `VACUUM` retention windows exceed UU PDP 3x24h timelines) with scheduled compaction and snapshot expiration: rewrite affected Parquet files (dropping deletion vectors), run Iceberg `rewrite_data_files` + `expire_snapshots` (`older_than => CURRENT_TIMESTAMP()`, `retain_last => 1`) + `remove_orphan_files` using full 3-part `catalog.namespace.table` names (or Delta Lake `VACUUM` aligned to SLA), and encrypt lake buckets with KMS CMEK + public-access blocks (`DAT-11`, `DAT-14`):
  ```sql
  -- Apache Iceberg (Spark SQL): 3-part catalog.namespace.table rewrite + expire pre-erasure snapshots + orphan purge
  DELETE FROM lake_prod.pii.customers WHERE subject_id = '00000000-0000-0000-0000-000000000042';
  CALL lake_prod.system.rewrite_data_files(
    table   => 'lake_prod.pii.customers',
    options => map('delete-file-threshold', '1', 'min-input-files', '1')
  );
  CALL lake_prod.system.expire_snapshots(
    table       => 'lake_prod.pii.customers',
    older_than  => CURRENT_TIMESTAMP(),
    retain_last => 1
  );
  CALL lake_prod.system.remove_orphan_files(table => 'lake_prod.pii.customers');
  -- Delta Lake (pair with per-subject crypto-shredding when retention > erasure SLA):
  -- OPTIMIZE lake_prod.pii.customers; VACUUM lake_prod.pii.customers RETAIN 168 HOURS;
  ```

### 3. Unencrypted Event Brokers, Missing SASL/IAM Auth & Wildcard Topic ACLs (`Kafka`, `RabbitMQ`, `NATS`, `SQS`/`PubSub`) (`DAT-01`, `DAT-02`, `DAT-06`)

- **Tell:** Running Kafka listeners on `PLAINTEXT://0.0.0.0:9092`, enabling `allow.everyone.if.no.acl.found=true`, granting wildcard topic/consumer-group ACLs (`--topic '*' --group '*'`), connecting RabbitMQ over unencrypted AMQP (`amqp://`) with default `guest`/`guest` or shared vhosts, leaving NATS JetStream without TLS/JWT NKeys, processing untrusted nested Kafka headers on unpatched consumers (`CVE-2026-59432`), or setting overly broad AWS SQS/SNS / GCP Pub/Sub topic policies (`Principal: "*"` or `allUsers`).
- **Why:** Event buses carry high-volume cross-service orders, auth events, and PII streams; an unauthenticated or wildcard-ACL broker lets any compromised microservice sniff every tenant's stream, inject forged payment/erasure events, or drain consumer groups (`CWE-284`, `CWE-319`).
- **Fix:** Enforce TLS 1.2+/mTLS (`SASL_SSL` / `amqps://` / `tls://`) end-to-end with explicit `ssl.enabled.protocols`, authenticate clients and inter-broker links via **SASL/SCRAM-SHA-512** (`sasl.mechanism.inter.broker.protocol=SCRAM-SHA-512`), **mTLS**, or **cloud IAM** (AWS MSK IAM, GCP Pub/Sub IAM), set Kafka `allow.everyone.if.no.acl.found=false`, grant narrow per-service producer/consumer ACLs bound to exact topic prefixes and consumer groups, isolate RabbitMQ tenants by vhost, and encrypt SQS/SNS/Pub/Sub topics with KMS CMEK (`DAT-01`, `DAT-02`, `DAT-06`):
  ```properties
  # Hardened Apache Kafka broker security baseline (server.properties)
  listeners=SASL_SSL://10.20.1.10:9093
  security.inter.broker.protocol=SASL_SSL
  sasl.mechanism.inter.broker.protocol=SCRAM-SHA-512
  sasl.enabled.mechanisms=SCRAM-SHA-512
  ssl.protocol=TLSv1.3
  ssl.enabled.protocols=TLSv1.3
  ssl.client.auth=required
  ssl.keystore.location=/etc/kafka/tls/broker.keystore.p12
  ssl.truststore.location=/etc/kafka/tls/ca.truststore.p12
  authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
  allow.everyone.if.no.acl.found=false
  super.users=User:kafka-admin
  ```

### 4. Raw PII in Immutable Topics, Dead-Letter Queues (DLQs) & Unauthenticated Schema Registry (`DAT-07`, `DAT-08`, `DAT-14`)

- **Tell:** Publishing raw national IDs, emails, payment details, or full customer payloads into Kafka compacted (`cleanup.policy=compact`) or long-retention topics and unmonitored DLQs, or running Confluent/Apicurio Schema Registry without authentication, TLS, or subject-level RBAC.
- **Why:** Immutable event logs and forgotten DLQs become shadow PII databases that defeat retention limits and Right to Erasure (`UU PDP Art. 8, 43-45`, `GDPR Art. 17`); an unauthenticated Schema Registry allows attackers to register breaking or poisoned schemas across downstream consumers (`CWE-284`, `CWE-312`).
- **Fix:** Prefer the **Claim-Check pattern** (publish opaque `event_id` + `subject_id` references and fetch authorized state from the primary store) or **envelope-encrypt** regulated event fields with per-subject KMS DEKs stored in an isolated key vault (crypto-shredding renders historical topic/DLQ payloads unreadable on erasure); enforce bounded `retention.ms` on both main topics and DLQs (avoiding infinite compaction on raw PII); and protect Schema Registry with TLS/mTLS + subject-level RBAC (`DAT-07`, `DAT-08`, `DAT-14`).

### 5. Missing 4-Tier Data Classification & Automated DLP / CI Schema Linting (`DAT-08`, `DAT-13`, `DAT-15`)

- **Tell:** Adding new database tables, Parquet exports, or event schemas containing PII without sensitivity classification metadata, retention TTL annotations, or automated Data Loss Prevention (DLP) scanning on data lakes, object exports, and analytics buckets.
- **Why:** Without machine-readable classification tags enforced at PR/CI time, engineering teams silently introduce shadow PII tables, omit masking/encryption, and lose visibility required for Records of Processing Activities (ROPA, `UU PDP Art. 31`, `GDPR Art. 30`) and breach scoping (`CWE-200`, `NIST ID-P`).
- **Fix:** Standardize a **4-tier data classification taxonomy** (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL_PII`, `RESTRICTED_SPECIFIC_PII` — covering health, biometric, financial, and children's data per `UU PDP Art. 4`), enforce a CI schema linter rejecting untagged PII columns or missing `retention_class` annotations (e.g., dbt `meta:` tags / SQL `COMMENT ON COLUMN`), and schedule automated DLP inspection (AWS Macie, GCP Sensitive Data Protection, Microsoft Purview, or Microsoft Presidio) over staging/analytics buckets and export feeds (`DAT-08`, `DAT-13`, `DAT-15`):
  ```yaml
  # dbt schema.yml — machine-readable 4-tier classification + retention + masking contract verified in CI
  models:
    - name: dim_customers
      columns:
        - name: customer_id
          meta: { data_class: INTERNAL, pii: false }
        - name: email
          meta: { data_class: CONFIDENTIAL_PII, pii: true, masking_policy: mask_email, retention_days: 730 }
        - name: national_id_token
          meta: { data_class: RESTRICTED_SPECIFIC_PII, pii: true, tokenized: true, retention_days: 1825 }
  ```

### 6. SQL Server (`TrustServerCertificate` / DDM), ClickHouse & DynamoDB Hardening (`DAT-01`, `DAT-02`, `DAT-06`, `DAT-07`, `DAT-09`)

- **Tell:** Connecting to SQL Server with `Encrypt=False` or `TrustServerCertificate=True`, leaving `xp_cmdshell = 1`, treating SQL Server **Dynamic Data Masking (DDM)** as cryptographic protection against ad-hoc SQL users; running ClickHouse HTTP `8123` / native `9000` without TLS or RBAC `row_policy` tenant filters; or granting broad `dynamodb:Scan`/`Query` IAM policies on multi-tenant DynamoDB tables without `dynamodb:LeadingKeys` conditions, KMS CMEK, or TTL expiry.
- **Why:** `TrustServerCertificate=True` accepts attacker MitM certificates (`CWE-295`); SQL Server DDM masks output text only and is bypassed by `WHERE` predicate brute-forcing (`WHERE ssn LIKE '123%'`) unless ad-hoc queries are restricted or **Always Encrypted** is used; unauthenticated ClickHouse leaks analytical PII; and unrestricted DynamoDB `Scan`/`Query` permissions allow cross-tenant data reads (`CWE-284`).
- **Fix:** On SQL Server, enforce `Encrypt=True;TrustServerCertificate=False` (or `Encrypt=Strict` on TDS 8.0), keep `xp_cmdshell = 0`, enable TDE + **Always Encrypted** (with secure enclaves/KMS) for high-sensitivity columns, and treat DDM strictly as UI/view-layer defense (never granting ad-hoc `WHERE` queries on masked columns). On ClickHouse, enforce TLS (`8443`/`9440`), SQL-driven RBAC (`access_management`), and immutable `CREATE ROW POLICY` tenant predicates. On DynamoDB, scope tenant IAM roles with **`dynamodb:LeadingKeys`** (`${aws:PrincipalTag/tenant_id}`), enable KMS CMEK, configure item **TTL** attributes for retention compliance, and enable Point-in-Time Recovery (PITR) (`DAT-01`, `DAT-02`, `DAT-06`, `DAT-07`, `DAT-09`).

## Warehouses, Streaming & DLP Verification Checklist

- [ ] Cloud warehouses (Snowflake, BigQuery, Databricks Unity Catalog, Redshift) use least-privilege non-admin service roles with OIDC/key-pair auth, dynamic column masking, and tenant row-access policies (`DAT-01`, `DAT-04`, `DAT-15`).
- [ ] Iceberg and Delta Lake erasure workflows physically rewrite affected Parquet files and execute `expire_snapshots` + `remove_orphan_files` / `VACUUM` (or per-subject crypto-shredding) so time-travel cannot resurrect deleted PII (`DAT-11`, `DAT-14`).
- [ ] Event brokers (Kafka, RabbitMQ, NATS, SQS/SNS, Pub/Sub) enforce TLS/mTLS + SASL/SCRAM-SHA-512 or cloud IAM, disable `allow.everyone.if.no.acl.found`, and lock per-service topic/consumer-group ACLs (`DAT-01`, `DAT-02`, `DAT-06`).
- [ ] Streaming topics and DLQs use the Claim-Check pattern or per-subject KMS envelope encryption with finite `retention.ms` TTLs, and Schema Registry enforces TLS + RBAC (`DAT-07`, `DAT-08`, `DAT-14`).
- [ ] All PII columns carry 4-tier data classification (`PUBLIC`/`INTERNAL`/`CONFIDENTIAL_PII`/`RESTRICTED_SPECIFIC_PII`) and retention metadata validated in CI, backed by scheduled DLP scanning across lakes and exports (`DAT-08`, `DAT-13`, `DAT-15`).
- [ ] SQL Server enforces `Encrypt=True;TrustServerCertificate=False`, `xp_cmdshell = 0`, and Always Encrypted (not relying on DDM against ad-hoc SQL); ClickHouse enforces TLS + RBAC + `ROW POLICY`; DynamoDB enforces `dynamodb:LeadingKeys` IAM scoping, KMS CMEK, TTL, and PITR (`DAT-01`, `DAT-02`, `DAT-06`, `DAT-07`, `DAT-09`).
