# NoSQL, Cache, Search & Vector Database Security

> Core non-relational data-plane resource for [`sevia-data-security/SKILL.md`](../SKILL.md) (`DAT-01`, `DAT-02`, `DAT-05`, `DAT-06`, `DAT-07`).

**Activation Condition:** Load this module when authoring or auditing Redis / Valkey (`redis.conf`, `valkey.conf`, `*.acl`), MongoDB (`mongod.conf`, CSFLE/Queryable Encryption), Elasticsearch / OpenSearch (`elasticsearch.yml`, `opensearch.yml`), ClickHouse, or Vector Databases (Qdrant, Milvus, Pinecone, Weaviate, pgvector).

## Non-Relational Threat Matrix (CIS / CWE / 2025–2026 Advisories)

| Engine | Primary Risk & Verified Advisories | Mandatory Control | `DAT-*` |
| :--- | :--- | :--- | :--- |
| **Redis / Valkey** | Unauth `protected-mode no`, Lua/`SCRIPT DEBUG`/`RESTORE`/`CLUSTER` escapes & RCE (`CVE-2025-49844` CVSS 10.0, `CVE-2025-46818`, `CVE-2026-136155`, `CVE-2026-125939`–`125947`), client-eviction UAF (`CVE-2026-130822`), cluster-bus OOB read (`CVE-2026-21863`), `valkey-search` recursion DoS (`CVE-2026-158720`), Sentinel config injection & post-discovery TLS downgrade (`CVE-2026-149635`/`149637`/`149653`/`149654`), stream/TLS UAF (`CVE-2026-63639`, `CVE-2026-56684`) | `protected-mode yes`, private bind + isolated cluster-bus port (`+10000`), `port 0` + `tls-replication yes` + `tls-cluster yes`, TLS `rediss://`/`valkeys://`, per-app ACLs denying `-@scripting`/`-@dangerous` (`-eval -evalsha -script -function -config -module -replicaof -restore -cluster`) | `DAT-02`, `DAT-05` |
| **MongoDB** | `authorization: disabled`, startup case-sensitivity auth bypass (`CVE-2026-82067`), unauth primary catch-up UAF (`CVE-2026-118383`), aggregation view leak (`CVE-2026-120825`), `$where` JS exec, CSFLE silent plaintext (`CVE-2026-114653`), QE metadata redirect (`CVE-2026-120805`), OIDC `ALLOWED_HOSTS` bypass (`CVE-2026-126835`), PyMongo `.sock` KMS SSRF (`CVE-2026-96747`, `CVE-2026-96748`) | `security.authorization: enabled`, `javascriptEnabled: false`, private VPC + TLS `verify`, patched server + CSFLE/OIDC drivers | `DAT-02`, `DAT-06`, `DAT-07` |
| **Elasticsearch / OpenSearch** | `xpack.security.enabled: false`, `plugins.security.disabled: true`, open HTTP `9200`, Ingest Simulation cross-index privilege bypass (`CVE-2026-56144`), query recursion DoS (`CVE-2026-119150`), shared-index cross-tenant read | Security plugin + TLS enabled, RBAC roles (restrict ingest simulate/pipeline privileges), server-injected `tenant_id` filter | `DAT-02`, `DAT-06` |
| **Vector DBs & ClickHouse** | Unauthenticated gRPC/HTTP ports, missing tenant metadata pre-filtering in RAG/KNN search | API key/mTLS auth, private VPC, mandatory `tenant_id` pre-filter on every vector query | `DAT-01`, `DAT-06` |

## Patterns

### Redis / Valkey Unauthenticated Exposure, `protected-mode no` & Lua Sandbox Escapes (`DAT-05`, `DAT-02`)

- **Tell:** Configuring `redis.conf` or `valkey.conf` with `protected-mode no`, `bind 0.0.0.0` or `bind ::`, leaving `user default on nopass ~* +@all`, connecting via cleartext `redis://` over shared networks, keeping plaintext `port 6379` open alongside `tls-port` in Sentinel/Cluster topologies (allowing post-discovery plaintext failover), or allowing application ACL users to execute `EVAL`, `EVALSHA`, `SCRIPT` (`SCRIPT DEBUG`), `FUNCTION`, `CONFIG`, `SLAVEOF`/`REPLICAOF`, `MODULE`, `RESTORE`, `CLUSTER`, `DEBUG`, or `FLUSHALL`.
- **Why:** Unauthenticated Redis/Valkey instances are exploited within minutes via `CONFIG SET dir` / `REPLICAOF` module loading for host RCE (and HA Pacemaker `redis` resource-agent `INFO` command injection **`CVE-2026-162399`** CVSS 9.8). Even authenticated low-privilege users achieved host RCE or memory corruption through Lua GC/`SCRIPT DEBUG` use-after-free and sandbox escapes (**`CVE-2025-49844`** CVSS 10.0, **`CVE-2025-46818`**, **`CVE-2026-136155`**, **`CVE-2026-125943`**, **`CVE-2026-125939`**), `RESTORE` RDB / Redis 8 Vector Sets parser flaws (**`CVE-2026-125940`**, **`CVE-2026-125941`**, **`CVE-2026-156562`**), `HSETEX` overflow (**`CVE-2026-125946`**), `CLUSTER` command & cluster-bus packet OOB flaws (**`CVE-2026-125947`**, **`CVE-2026-21863`**), client-eviction (`maxmemory-clients`) blocking-command UAF (**`CVE-2026-130822`**), `valkey-search` `FT.AGGREGATE` / `PopDouble` DoS (**`CVE-2026-158720`**, **`CVE-2026-148946`**), Sentinel `PUBLISH` config-directive injection (**`CVE-2026-125944`**, **`CVE-2026-125945`**), and Valkey stream/TLS UAF flaws (**`CVE-2026-63639`**, **`CVE-2026-56684`**). In addition, clients configured with `rediss://`/`valkeys://` against Sentinel or Cluster seed nodes silently downgraded subsequent master/replica data connections to cleartext when plaintext ports remained open (**`CVE-2026-149635`**, **`CVE-2026-149637`**, **`CVE-2026-149653`**, **`CVE-2026-149654`**) (`CWE-94`, `CWE-284`, `CWE-319`).
- **Fix:** Bind strictly to loopback or private VPC interfaces (and isolate the cluster-bus `+10000` port solely to cluster peers in VPC security groups/NetworkPolicies), keep `protected-mode yes`, enforce TLS across data, Sentinel, replication, and cluster bus (`port 0`, `tls-port 6379`, `tls-replication yes`, `tls-cluster yes`, `rediss://`/`valkeys://`), lock down the `default` user completely (`user default off resetpass resetkeys resetchannels -@all`), grant app ACL users strictly scoped key prefixes (`~app:tenant:*`) plus `+@connection` (for `PING`/`HELLO`/`SELECT`/`CLIENT SETINFO`) while explicitly denying `-@dangerous -@admin -@scripting` (`-eval -evalsha -script -function -config -module -replicaof -restore -cluster`), restrict Sentinel `PUBLISH` permissions, and patch Redis/Valkey, Pacemaker agents, search modules, and client drivers continuously (`DAT-02`, `DAT-05`):
  ```conf
  # Hardened redis.conf / valkey.conf + TLS certs (incl. replication/cluster) + ACL least privilege
  bind 127.0.0.1 ::1
  protected-mode yes
  port 0
  tls-port 6379
  tls-replication yes
  tls-cluster yes
  tls-cert-file /etc/redis/tls/server.crt
  tls-key-file /etc/redis/tls/server.key
  tls-ca-cert-file /etc/redis/tls/ca.crt
  tls-auth-clients yes
  tls-protocols "TLSv1.2 TLSv1.3"
  user default off resetpass resetkeys resetchannels -@all
  user app_worker on #REPLACE_WITH_SHA256_PASSWORD_HASH ~app:* resetchannels -@all +@read +@write +@connection -@scripting -@dangerous -@admin -script -function -restore -cluster
  ```

### MongoDB Disabled Authorization, Server-Side JS (`$where`) & Aggregation View Leaks (`DAT-06`, `DAT-01`)

- **Tell:** Running `mongod.conf` with `security.authorization: disabled` (or omitting `security.authorization`), enabling `security.javascriptEnabled: true`, passing user inputs into `$where`, `$function`, or `$accumulator`, granting `root`/`readWriteAnyDatabase` to application roles, or running unpatched MongoDB Server builds.
- **Why:** Without authorization, any network-reachable client reads/drops all collections. Unpatched MongoDB suffered an unauthenticated replica-set primary catch-up use-after-free enabling crash or RCE (**`CVE-2026-118383`**), a case-sensitivity config validation bug that silently failed to activate authorization at startup (**`CVE-2026-82067`**), and an aggregation pipeline bypass exposing unauthorized collection data through views (**`CVE-2026-120825`**). Server-side JavaScript (`$where`/`$function`) turns query injection into arbitrary JS execution and CPU DoS (`CIS`, `CWE-943`, `CWE-284`).
- **Fix:** Enforce `security.authorization: enabled`, `security.javascriptEnabled: false`, `net.bindIp: 127.0.0.1` (or private subnet), and `net.tls.mode: requireTLS` in `mongod.conf`; create per-database least-privilege roles; verify live `db.runCommand({ connectionStatus: 1 })` auth activation; and keep MongoDB Server patched (`DAT-01`, `DAT-02`, `DAT-06`):
  ```yaml
  # Hardened mongod.conf
  net:
    port: 27017
    bindIp: 127.0.0.1
    tls:
      mode: requireTLS
      certificateKeyFile: /etc/mongodb/tls/server.pem
      CAFile: /etc/mongodb/tls/ca.pem
  security:
    authorization: enabled
    javascriptEnabled: false
  ```

### MongoDB CSFLE & Queryable Encryption Silent Plaintext Fallbacks (`DAT-07`, `DAT-02`)

- **Tell:** Configuring MongoDB Client-Side Field Level Encryption (CSFLE) or Queryable Encryption with unpatched drivers, skipping server-side JSON schema validation (`$jsonSchema` enforcing `bsonType: "binData"` on encrypted fields), storing local master keys in source files instead of KMS, or connecting with `tlsAllowInvalidCertificates=true` / `tlsInsecure=true`.
- **Why:** Under **`CVE-2026-114653`** (MongoDB C# Driver), regex matching defects caused sensitive fields to be written silently in plaintext without raising an error; under **`CVE-2026-120805`**, crafted insert parameters redirected internal Queryable Encryption metadata writes across collections; unpatched MongoDB Node.js drivers suffered DNS SRV validation redirects outside the expected domain (**`CVE-2026-126837`**), OIDC `ENVIRONMENT` confusion bypassing `ALLOWED_HOSTS` (**`CVE-2026-126835`**), and timeout cross-user reply disclosure (**`CVE-2026-119179`**); and unpatched PyMongo suffered forced Unix domain socket connections via `.sock` KMS endpoints in CSFLE (**`CVE-2026-96747`**), percent-encoded connection-string host injection (**`CVE-2026-96748`**), stapled OCSP certificate mismatch acceptance (**`CVE-2026-135146`**), and BSON array decoding OOB reads (**`CVE-2026-135898`**). Disabling TLS certificate verification exposes encrypted queries and KMS tokens to active MitM (`CWE-311`, `CWE-295`).
- **Fix:** Keep MongoDB Server and all language drivers patched, enforce **server-side `$jsonSchema` validation** rejecting any non-`binData` write on encrypted columns (fail-closed against client-side plaintext fallback), back DEKs with AWS KMS / GCP Cloud KMS / Azure Key Vault, and reject `tlsAllowInvalidCertificates=true` (`DAT-02`, `DAT-07`).

### Unauthenticated Elasticsearch, OpenSearch & ClickHouse Clusters (`DAT-06`, `DAT-02`)

- **Tell:** Setting `xpack.security.enabled: false` in `elasticsearch.yml` or `plugins.security.disabled: true` in `opensearch.yml`, exposing HTTP `9200` or ClickHouse `8123`/`9000` without authentication/TLS, or granting shared search indices direct client queries without server-injected tenant filters.
- **Why:** Open Elasticsearch/OpenSearch/ClickHouse instances are among the fastest-ransomed internet assets; even inside a VPC, an unauthenticated search node lets any compromised microservice read every tenant's logs, documents, and PII (`CWE-284`, `CWE-306`). Even authenticated limited-privilege users bypassed search/index isolation through Elasticsearch Ingest Simulation (**`CVE-2026-56144`**, `CWE-863`), LZ4 transport exposure (**`CVE-2026-82303`**), query recursion DoS (**`CVE-2026-119150`**), OpenSearch DLS/FLS bypasses via aggregations & `terms_lookup` (**`CVE-2026-156607`**, **`CVE-2026-151802`**) or SQL cursor Java deserialization (**`CVE-2026-83497`**), and unpatched ClickHouse remote execution flaws (**`CVE-2026-116366`**).
- **Fix:** Enforce `xpack.security.enabled: true` + `xpack.security.http.ssl.enabled: true` + `xpack.security.transport.ssl.enabled: true` with `verification_mode: full` (or OpenSearch `plugins.security.disabled: false`), bind strictly to private networks, require least-privilege RBAC credentials per service (restricting ingest pipeline/simulate privileges and avoiding reliance on shared-index DLS/FLS alone), keep search/ClickHouse engines patched, and wrap every tenant search query in an immutable server-side `tenant_id` filter (`DAT-02`, `DAT-06`):
  ```yaml
  # Hardened elasticsearch.yml (full hostname/SAN transport verification + required keystores/truststores)
  network.host: 127.0.0.1
  xpack.security.enabled: true
  xpack.security.http.ssl.enabled: true
  xpack.security.http.ssl.keystore.path: certs/http.p12
  xpack.security.transport.ssl.enabled: true
  xpack.security.transport.ssl.verification_mode: full
  xpack.security.transport.ssl.keystore.path: certs/transport.p12
  xpack.security.transport.ssl.truststore.path: certs/transport-ca.p12
  ```

### Vector Database Multi-Tenant Isolation & Embedding Inversion Leakage (`DAT-06`, `DAT-08`)

- **Tell:** Running Qdrant, Milvus, Weaviate, or pgvector collections without API-key/mTLS auth, querying shared vector collections without a mandatory pre-retrieval `tenant_id` / ACL metadata filter (relying on post-filtering or prompt instructions), or indexing raw high-sensitivity PII (passwords, SSNs, payment tokens) directly into embeddings.
- **Why:** Post-filtering top-`k` results leaks cross-tenant chunk existence and reduces recall to zero under contention, while missing auth lets any lateral caller dump the entire corpus. Research demonstrates that dense text embeddings can be partially inverted back to original PII text (`CWE-284`, `CWE-200`).
- **Fix:** Require API keys or mTLS on private network endpoints, enforce mandatory `tenant_id` + `acl_scopes` **pre-filters inside the vector engine query** (or dedicated per-tenant namespaces/partitions), scrub/tokenize regulated PII before embedding generation, and propagate erasure events (`DataDeletionRequested`) to delete subject vectors immediately (`DAT-06`, `DAT-08`, `DAT-14`).

### Cache Poisoning, Key-Namespace Collisions & Stale Session/PII Retention (`DAT-05`, `DAT-14`)

- **Tell:** Sharing one flat Redis/Memcached key namespace across multiple tenants or environments (`user:42` without `tenant_id` prefix), caching sensitive PII indefinitely without `EX`/`TTL` expiry, or failing to invalidate cached user profiles/permissions on logout or erasure requests.
- **Why:** Missing tenant prefixes cause cross-tenant cache reads/overwrites when numeric IDs collide; missing TTLs violate UU PDP/GDPR storage-limitation mandates and leave erased users' PII alive in cache memory (`CWE-284`, `NIST CT.DM-P5`).
- **Fix:** Prefix every cache key deterministically with `env:tenant_id:entity:id`, attach explicit finite TTLs (`EX`) to every cache write, avoid caching raw highly sensitive PII unless encrypted, and subscribe cache invalidation handlers to logout, role-change, and erasure events (`DAT-05`, `DAT-14`).

## NoSQL, Cache & Vector Verification Checklist

- [ ] Redis/Valkey runs with `protected-mode yes`, private bind + isolated cluster-bus port (`CVE-2026-21863`), TLS-only (`port 0`, `tls-replication yes`, `tls-cluster yes`, `rediss://`/`valkeys://` so Sentinel/Cluster discovery cannot downgrade to cleartext — `CVE-2026-149635`/`149637`/`149653`/`149654`), `user default off`, per-app ACLs denying `EVAL`/`EVALSHA`/`SCRIPT`/`FUNCTION`/`CONFIG`/`MODULE`/`REPLICAOF`/`RESTORE`/`CLUSTER`, and patched server/search modules (`CVE-2025-49844`, `CVE-2026-136155`, `CVE-2026-125944`, `CVE-2026-130822`, `CVE-2026-158720`) (`DAT-02`, `DAT-05`).
- [ ] MongoDB enables `security.authorization: enabled`, disables `security.javascriptEnabled: false`, enforces private VPC + `requireTLS`, bans `$where`/`$function`, and is patched (`CVE-2026-82067`, `CVE-2026-118383`, `CVE-2026-120825`) (`DAT-02`, `DAT-06`).
- [ ] MongoDB CSFLE / Queryable Encryption enforces server-side `$jsonSchema` `binData` validation, uses KMS-managed master keys, runs patched drivers (`CVE-2026-114653`, `CVE-2026-120805`, `CVE-2026-126835`, `CVE-2026-96747`), and rejects `tlsAllowInvalidCertificates` (`DAT-02`, `DAT-07`).
- [ ] Elasticsearch (`xpack.security.enabled: true`), OpenSearch (`plugins.security.disabled: false`), and ClickHouse enforce TLS + least-privilege RBAC (restricting ingest simulate/pipeline privileges — `CVE-2026-56144`, `CVE-2026-119150`) on private networks with immutable server-side `tenant_id` filters (`DAT-02`, `DAT-06`).
- [ ] Vector DBs require auth/TLS, enforce `tenant_id`/ACL **pre-filters** before ANN retrieval, exclude raw regulated PII from embeddings, and purge vectors on erasure (`DAT-06`, `DAT-14`).
- [ ] Cache keys include `tenant_id` namespace prefixes, set finite `EX` TTLs, and purge immediately on logout or subject erasure (`DAT-05`, `DAT-14`).
