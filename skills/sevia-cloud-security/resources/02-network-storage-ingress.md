# Cloud Network, Object Storage & Telemetry Deep Dive

> Cloud network, storage & audit logging resource for [`sevia-cloud-security/SKILL.md`](../SKILL.md) (`CLD-03`, `CLD-04`, `CLD-14`).

**Activation Condition:** Load this module when writing or auditing AWS/GCP/Azure networking (Security Groups, NACLs, VPC Firewalls, NSGs, PrivateLink), object storage (S3, GCS, Azure Blob), managed databases (RDS, Cloud SQL, Cosmos/Azure SQL), Kubernetes API endpoint exposure, or cloud audit/flow logging.

## Standards Cross-Walk (OWASP K8s / CIS / MITRE ATT&CK / CWE)

| Standard Anchor | Control Scope | `CLD-*` Rules |
| :--- | :--- | :--- |
| **CIS AWS / GCP / Azure Foundations** | Public storage blocks, restricted ingress, KMS encryption, CloudTrail/Audit Logs | `CLD-03`, `CLD-04`, `CLD-14` |
| **OWASP K8s:2025 `K05`, `K06`, `K10` / MITRE `T1530`, `T1562.008`** | Network segmentation, overly exposed components, cloud storage exfiltration, audit log tampering | `CLD-03`, `CLD-04`, `CLD-14` |
| **CWE-284 / CWE-311 / CWE-319 / CWE-778** | Public buckets/DBs, unencrypted volumes, cleartext transport, missing telemetry | `CLD-03`, `CLD-04`, `CLD-14` |
| **NIST SSDF (`SP 800-218` `PW.9`/`RV.1`)** | Secure defaults for cloud network/storage and incident observability | `CLD-03`, `CLD-04`, `CLD-14` |

## Patterns

### Public Object Storage & Missing Public-Access Blocks (AWS S3, GCP GCS, Azure Blob) (`CLD-03`)

- **Tell:** Setting `acl = "public-read"` / `"public-read-write"` / `"authenticated-read"` on S3 buckets, omitting `aws_s3_bucket_public_access_block` (or setting any of its 4 booleans to `false`), granting GCP `allUsers` or `allAuthenticatedUsers` on GCS/IAM bindings without `public_access_prevention = "enforced"`, or setting `allow_nested_items_to_be_public = true` on Azure Storage accounts.
- **Why:** Misconfigured bucket ACLs and policies remain a leading cause of mass customer PII, backup, and credential exfiltration (`T1530`, `CWE-284`). Even `authenticated-read` on S3 means *any* authenticated AWS account worldwide, not just your organization.
- **Fix:** Enable account- and bucket-level S3 Public Access Blocks (all 4 booleans `true`), enforce bucket-owner-enforced object ownership (disabling legacy ACLs), attach a bucket policy denying `aws:SecureTransport == false`, pair writer IAM policies with `s3:ResourceAccount` / `aws:ResourceOrgID` against bucket squatting, set GCP `uniform_bucket_level_access = true` + `public_access_prevention = "enforced"`, and set Azure `allow_nested_items_to_be_public = false`, `shared_access_key_enabled = false`, `https_traffic_only_enabled = true`, and `min_tls_version = "TLS1_2"` (`CLD-03`):
  ```hcl
  resource "aws_s3_bucket_public_access_block" "exports" {
    bucket                  = aws_s3_bucket.exports.id
    block_public_acls       = true
    block_public_policy     = true
    ignore_public_acls      = true
    restrict_public_buckets = true
  }

  resource "aws_s3_bucket_server_side_encryption_configuration" "exports" {
    bucket = aws_s3_bucket.exports.id
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm     = "aws:kms"
        kms_master_key_id = aws_kms_key.exports.arn
      }
      bucket_key_enabled = true
    }
  }
  ```

### Unencrypted Databases, Block Volumes & Backups (`CLD-03`)

- **Tell:** Provisioning AWS RDS/Aurora with `storage_encrypted = false`, EBS/EFS volumes with `encrypted = false`, or unencrypted snapshots/storage accounts, or disabling TLS (`require_secure_transport` / `rds.force_ssl`) on database connections.
- **Why:** Unencrypted volumes, snapshots, and replicas leak sensitive customer rows if snapshots are mis-shared or disk media is compromised, violating CIS and compliance baselines (`CWE-311`, `CWE-319`).
- **Fix:** Enforce encryption at rest with KMS CMEK (`storage_encrypted = true`, `encrypted = true`), enable account-wide EBS default encryption (`aws_ebs_encryption_by_default`), and require TLS 1.2+ on all managed database endpoints (`CLD-03`).

### Mutable or Public Cloud Container Registries (ECR, Artifact Registry, ACR) (`CLD-03`, `CLD-12`)

- **Tell:** Provisioning AWS ECR repositories with default `image_tag_mutability = "MUTABLE"` or without KMS encryption / scan-on-push, exposing public ECR/Artifact Registry/ACR repositories for private images, or leaving Azure Container Registry with `admin_enabled = true` (static shared admin password) or `anonymous_pull_enabled = true`.
- **Why:** Mutable tags allow an attacker with push permissions to silently overwrite a deployed release tag (such as `v1.4.2`) so autoscaling nodes pull backdoored code without any Git commit (`SLSA v1.2`, `CWE-494`); ACR shared admin credentials bypass Entra ID RBAC and audit attribution (`CLD-03`, `CLD-12`).
- **Fix:** Set AWS ECR `image_tag_mutability = "IMMUTABLE"`, KMS encryption (`encryption_type = "KMS"`), and Inspector/scan-on-push; disable Azure ACR `admin_enabled = false` and `anonymous_pull_enabled = false` with Private Link + Entra RBAC; and lock GCP Artifact Registry to private IAM + VPC Service Controls (`CLD-03`, `CLD-12`).

### Security Groups, VPC Firewalls & NSGs Exposing Admin/Database Ports to `0.0.0.0/0` (`CLD-04`)

- **Tell:** Allowing `cidr_blocks = ["0.0.0.0/0"]` or `ipv6_cidr_blocks = ["::/0"]` (or GCP `source_ranges = ["0.0.0.0/0"]`, Azure `source_address_prefix = "*"`) on inbound ports `22` (SSH), `3389` (RDP), `5432` (PostgreSQL), `3306` (MySQL), `6379` (Redis), `27017` (MongoDB), `9200` (OpenSearch/Elasticsearch), `2375`/`2376` (Docker daemon), or unrestricted port ranges (`from_port = 0`, `to_port = 0` / `65535`).
- **Why:** Internet-wide scanners find and exploit exposed SSH, RDP, Redis, Docker daemon, and database ports within minutes, turning single weak credentials or protocol flaws into immediate compromise (`CWE-284`, `CIS`).
- **Fix:** Restrict ingress on data-plane and admin ports strictly to application Security Group IDs or private VPC CIDRs, eliminate direct SSH/RDP ingress in favor of **AWS SSM Session Manager**, **GCP IAP**, or **Azure Bastion**, and expose only ports `443` (and `80` strictly for HTTPS redirect) on public load balancers/CDNs (`CLD-04`):
  ```hcl
  resource "aws_vpc_security_group_ingress_rule" "postgres_from_app" {
    security_group_id            = aws_security_group.db.id
    referenced_security_group_id = aws_security_group.app.id
    from_port                    = 5432
    to_port                      = 5432
    ip_protocol                  = "tcp"
  }
  ```

### Publicly Accessible Managed Databases & Unrestricted Kubernetes Control Planes (`CLD-04`)

- **Tell:** Setting `publicly_accessible = true` on `aws_db_instance` / `aws_rds_cluster`, assigning public IPs to Cloud SQL without Cloud SQL Auth Proxy + private IP, or enabling EKS `endpoint_public_access = true` with `public_access_cidrs = ["0.0.0.0/0"]` (or GKE public control plane without `master_authorized_networks_config`).
- **Why:** Publicly routable database and Kubernetes API endpoints collapse defense-in-depth, exposing auth bugs, leaked kubeconfigs, or credential stuffing directly to the internet (`K05`, `CIS`).
- **Fix:** Deploy databases in private isolated subnets with `publicly_accessible = false` and PrivateLink / Private Service Connect; configure EKS/GKE/AKS API servers as private-only (`endpoint_private_access = true`, `endpoint_public_access = false`) or restrict public access strictly to corporate VPN/CI NAT egress CIDRs (`CLD-04`).

### Missing Egress Controls & Private Service Endpoints (`CLD-04`)

- **Tell:** Leaving unrestricted `0.0.0.0/0` egress on sensitive database/payment subnets and routing cloud API traffic (S3, Secrets Manager, ECR, Key Vault) over public NAT gateways without VPC Endpoint policies.
- **Why:** Unrestricted egress allows compromised workloads to exfiltrate dumps to arbitrary attacker C2 servers or pull unapproved payloads over the public internet (`K05`).
- **Fix:** Route AWS/GCP/Azure control-plane and storage traffic over VPC Endpoints (**PrivateLink**, **Private Service Connect**, **Azure Private Link**) with endpoint policies restricting access to your organization's buckets/registries, and apply egress filtering on sensitive subnets (`CLD-04`).

### Edge WAF, CloudFront OAC, Origin-Bypass Defense & DNS Firewall Egress (`CLD-03`, `CLD-04`)

- **Tell:** Placing AWS WAF / CloudFront / Cloudflare in front of a public ALB/API origin that still accepts direct `0.0.0.0/0` HTTPS traffic without origin authentication, using legacy CloudFront OAI (instead of OAC) on S3 origins, or allowing unrestricted outbound DNS resolution from private workloads.
- **Why:** Attackers bypass edge WAF rules, bot protection, and rate limits completely by discovering the origin ALB/IP (via DNS history or TLS certs) and connecting directly (**origin bypass**, `CWE-284`); unrestricted DNS egress lets compromised pods exfiltrate secrets or reach C2 domains over DNS tunneling even when HTTP egress is proxied.
- **Fix:** Lock S3 origins strictly to **CloudFront Origin Access Control (OAC)** (with `aws:SourceArn` bucket policy conditions); block direct origin bypasses by placing origins behind **CloudFront VPC Origins** or restricting ALB Security Groups to the CDN managed prefix list **plus** validating a rotated custom secret header (`X-Origin-Verify` checked in ALB listener rules); and deploy **DNS Firewall** egress policies (Route 53 Resolver DNS Firewall, GCP Cloud DNS Response Policies, or Azure Firewall DNS proxy) with allowlisted domains and threat-feed blocklists (`CLD-03`, `CLD-04`).

### Unauthenticated Serverless Function URLs, Public Triggers & Event Injection (`CLD-04`, `CLD-01`)

- **Tell:** Provisioning AWS Lambda Function URLs with `authorization_type = "NONE"` (or CloudFormation/SAM `AuthType: NONE`), deploying GCP Cloud Functions / Cloud Run services with `--allow-unauthenticated` (`allUsers` invoker), configuring Azure Functions HTTP triggers with `AuthorizationLevel.Anonymous` without API Management/gateway auth, or trusting S3/SQS/SNS/PubSub/EventBridge event fields (such as object keys or message attributes) without strict schema validation.
- **Why:** Public `NONE` Function URLs bypass SigV4 IAM authentication and lack native WAF/rate-limiting, enabling unauthorized execution, data exfiltration, and Denial-of-Wallet concurrency exhaustion (`CWE-306`, `CWE-284`). Asynchronous event triggers carry attacker-controlled filenames, headers, and payloads that trigger command/SQL injection or path traversal when interpolated unsafely inside serverless handlers.
- **Fix:** Default Lambda Function URLs to `authorization_type = "AWS_IAM"` (and GCP/Azure functions to authenticated IAM/Managed Identity invokers); when an unauthenticated third-party webhook is strictly required, front the endpoint with CloudFront + AWS WAF rate-limiting, enforce HMAC/JWT signature verification in the handler, validate every async event payload against a strict schema, and place internal functions in private VPC/VNet subnets (`CLD-04`, `CLD-01`):
  ```hcl
  resource "aws_lambda_function_url" "internal_api" {
    function_name      = aws_lambda_function.orders_worker.function_name
    authorization_type = "AWS_IAM"
  }
  ```

### Missing Immutable Cloud Audit Trails & VPC Flow Logs (`CLD-14`)

- **Tell:** Omitting multi-region **AWS CloudTrail** (`enable_log_file_validation = true`), **GCP Cloud Audit Logs** (Data Access logs for storage/IAM/KMS), **Azure Activity & Diagnostic settings**, Kubernetes API server audit logs, or **VPC Flow Logs**; or storing audit logs in the same production account where an attacker with admin access can delete them.
- **Why:** Without tamper-evident control-plane and network logs, cloud intrusions, IAM backdooring, and bulk bucket exfiltration go undetected and cannot be forensically reconstructed (`K10`, `T1562.008`, `CWE-778`).
- **Fix:** Stream multi-region CloudTrail (with log-file validation + KMS + S3 Object Lock Compliance/Governance mode), GCP Data Access audit logs, Azure Diagnostic Logs, K8s audit logs, and VPC Flow Logs to a dedicated, restricted security/logging account with automated alerts on root usage, IAM policy edits, and CloudTrail tampering (`CLD-14`):
  ```hcl
  resource "aws_cloudtrail" "org_audit" {
    name                       = "org-audit-trail"
    s3_bucket_name             = aws_s3_bucket.central_logs.id
    is_multi_region_trail      = true
    include_global_service_events = true
    enable_log_file_validation = true
    kms_key_id                 = aws_kms_key.logs.arn
  }
  ```

### CSPM, Cloud Threat Detection & Incident Containment Playbook (`CLD-14`, `CLD-01`)

- **Tell:** Operating production AWS/GCP/Azure accounts without managed cloud threat detection (**GuardDuty**, **Security Command Center**, **Microsoft Defender for Cloud**) or CSPM drift checks, or responding to compromised compute/IAM credentials by terminating instances immediately without forensic snapshots or forgetting to revoke live STS/session tokens.
- **Why:** Without automated behavioral threat detection, stolen IMDS/OIDC tokens, cryptomining, and anomalous S3/IAM enumeration go unnoticed for days (`K10`, `CWE-778`); terminating a compromised VM destroys volatile disk/memory evidence, and deleting an access key alone leaves already-minted STS temporary credentials valid until expiration.
- **Fix:** Enable **AWS GuardDuty + Security Hub**, **GCP Security Command Center**, or **Microsoft Defender for Cloud** org-wide with automated high-severity routing to SIEM/on-call. Maintain a pre-tested **Cloud IR Containment Playbook**: (1) swap the compromised instance/pod onto a zero-ingress/zero-egress quarantine Security Group or deny-all `NetworkPolicy`, (2) attach an explicit `Deny *` inline policy conditioned on `aws:TokenIssueTime < containment_timestamp` to revoke active STS sessions immediately, and (3) snapshot affected volumes/disks and preserve immutable audit logs *before* terminating compromised hosts (`CLD-01`, `CLD-14`).

## Network, Storage & Telemetry Verification Checklist

- [ ] Every S3/GCS/Azure storage bucket blocks public access (`aws_s3_bucket_public_access_block`, `public_access_prevention = "enforced"`, `allow_nested_items_to_be_public = false`) and requires TLS 1.2+ (`CLD-03`).
- [ ] All databases, block volumes, snapshots, buckets, and container registries enable KMS CMEK encryption (`storage_encrypted = true` / `encrypted = true`), immutable image tags (ECR `IMMUTABLE`), and private auth (ACR `admin_enabled = false`, `anonymous_pull_enabled = false`) (`CLD-03`, `CLD-12`).
- [ ] Zero Security Groups, VPC Firewalls, or NSGs expose ports `22`, `3389`, `5432`, `3306`, `6379`, `27017`, `9200`, `2375`, or `6443` to `0.0.0.0/0` or `::/0` (`CLD-04`).
- [ ] Managed databases set `publicly_accessible = false`, Kubernetes API endpoints are private or CIDR-restricted, and serverless Function URLs/triggers enforce `AWS_IAM`/authenticated invokers (or CloudFront + WAF + signed webhook auth) with strict async event validation (`CLD-04`).
- [ ] Sensitive VPC subnets route cloud API calls via PrivateLink / Private Service Connect / Azure Private Link with scoped endpoint policies, edge origins enforce CloudFront OAC + VPC Origin / prefix-list + `X-Origin-Verify` anti-bypass, and DNS Firewall filters workload egress (`CLD-03`, `CLD-04`).
- [ ] Multi-region CloudTrail (log validation + Object Lock), GCP/Azure audit logs, K8s API audit logs, and VPC Flow Logs ship to an isolated security account alongside active GuardDuty/SCC/Defender threat detection and a forensic IR containment playbook (`CLD-01`, `CLD-14`).
