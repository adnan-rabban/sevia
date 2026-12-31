# Cloud IAM, Identity Federation, IMDSv2 & Secrets Deep Dive

> Cloud identity & secrets resource for [`sevia-cloud-security/SKILL.md`](../SKILL.md) (`CLD-01`, `CLD-02`, `CLD-13`).

**Activation Condition:** Load this module when auditing or authoring cloud IAM policies, OIDC/Workload Identity trust relationships, EC2/GCE/VM instance metadata settings, KMS keys, or cloud secret managers (AWS IAM/KMS/Secrets Manager, GCP IAM/WIF/Secret Manager, Azure RBAC/Managed Identity/Key Vault, External Secrets Operator).

## Standards Cross-Walk (OWASP K8s / CIS / MITRE ATT&CK / CWE)

| Standard Anchor | Control Scope | `CLD-*` Rules |
| :--- | :--- | :--- |
| **OWASP K8s `K08` / MITRE `T1078.004`, `T1552.005`** | Cluster-to-cloud lateral movement, cloud accounts, IMDS credential theft | `CLD-01`, `CLD-02`, `CLD-13` |
| **CIS AWS / GCP / Azure Benchmarks** | Least-privilege IAM, OIDC federation, CMEK rotation, secret vaults | `CLD-01`, `CLD-13`, `CLD-14` |
| **CWE-269 / CWE-284 / CWE-798 / CWE-918** | Wildcard privileges, confused deputy, static cloud keys, SSRF to metadata | `CLD-01`, `CLD-02`, `CLD-13` |
| **NIST SSDF (`SP 800-218` `PS.1`/`PW.9`)** | Protect secrets/keys and enforce secure-by-default cloud configurations | `CLD-01`, `CLD-02`, `CLD-13` |

## Patterns

### Wildcard Cloud IAM Policies & Privilege Escalation Paths (`CLD-01`)

- **Tell:** Granting `"Action": "*"` with `"Resource": "*"`, attaching `AdministratorAccess` or GCP `roles/owner` / `roles/editor` to application or CI service accounts, sharing one broad execution role across multiple serverless functions, or granting `iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, or `sts:AssumeRole` on `"Resource": "*"`.
- **Why:** Any single RCE, SSRF, or compromised CI job running under an overprivileged identity immediately escalates to full cloud-account takeover, lateral data exfiltration across buckets/databases, and audit log tampering (`K08`, `CWE-269`, `T1098`). Shared serverless execution roles let a flaw in one low-trust webhook function access every other function's queues, buckets, and secrets; unbounded `iam:PassRole` lets an attacker attach an admin role to a new Lambda/EC2/ECS task.
- **Fix:** Scope every statement and per-function serverless execution role to exact actions and resource ARNs/projects, apply IAM Permission Boundaries / AWS SCPs / GCP Organization Policies to cap maximum effective privilege, and constrain `iam:PassRole` with `iam:PassedToService` and explicit role ARNs (`CLD-01`):
  ```hcl
  data "aws_iam_policy_document" "worker_s3" {
    statement {
      sid       = "ReadWriteOrderExports"
      actions   = ["s3:GetObject", "s3:PutObject"]
      resources = ["${aws_s3_bucket.exports.arn}/orders/*"]
    }
  }
  ```

### Static Long-Lived Cloud Credentials Instead of OIDC Federation (`CLD-01`, `CLD-13`)

- **Tell:** Creating IAM users with long-lived `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, exporting GCP JSON service account key files (`google_service_account_key`), storing Azure Service Principal client secrets inside CI/Kubernetes variables, or configuring GitHub OIDC trust policies with overly broad `token.actions.githubusercontent.com:sub` wildcards (`repo:org/*`, `repo:org/repo:*`, or `"*"`).
- **Why:** Static cloud keys do not expire automatically, leak routinely through CI logs, container layers, git history, or third-party action compromises, and lack workload-bound claims (`T1078.004`, `CWE-798`). Wildcard OIDC `sub` claims allow any sandbox repo or untrusted feature branch in the organization to assume production deploy roles; relying solely on mutable repository names without GitHub's immutable numeric `repository_owner_id` / `repository_id` claims also permits cross-account takeover if a repo or org is renamed and re-registered.
- **Fix:** Replace static keys with short-lived OIDC federation—**AWS IAM OIDC / EKS Pod Identity / IRSA**, **GCP Workload Identity Federation**, or **Azure Managed Identity / Federated Identity Credentials**—binding the trust policy with `StringEquals` to exact repository + protected branch/environment or exact Kubernetes namespace + ServiceAccount. Note that AWS IAM OIDC conditions expose only `:aud` and `:sub` (customize GitHub's OIDC `sub` template to embed immutable `repository_owner_id`/`repository_id` when repo-rename risk applies, whereas GCP WIF evaluates `assertion.repository_owner_id` and `assertion.repository_id` natively) (`CLD-01`):
  ```hcl
  data "aws_iam_policy_document" "gha_oidc_trust" {
    statement {
      actions = ["sts:AssumeRoleWithWebIdentity"]
      principals {
        type        = "Federated"
        identifiers = [aws_iam_openid_connect_provider.github.arn]
      }
      condition {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:aud"
        values   = ["sts.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:sub"
        values   = ["repo:org/service:environment:production"]
      }
    }
  }
  ```

### Cross-Account Confused Deputy on `sts:AssumeRole` Trust Policies (`CLD-01`)

- **Tell:** Defining cross-account or third-party vendor IAM role trust policies (`AssumeRole`) that check only `Principal: { AWS: "arn:aws:iam::<vendor>:root" }` or `Service: "s3.amazonaws.com"` without `sts:ExternalId`, `aws:SourceAccount`, or `aws:SourceArn` conditions.
- **Why:** In multi-tenant SaaS or AWS service integrations, another customer of the same vendor can supply your Role ARN and trick the vendor into assuming your role (**confused deputy**, `CWE-441` / `CWE-284`).
- **Fix:** Require a cryptographically random tenant-specific `sts:ExternalId` on third-party cross-account roles and `aws:SourceAccount` + `aws:SourceArn` on AWS service principals (`CLD-01`).

### Wildcard Resource-Based Policies (`Principal: "*"`) & S3 Bucket Squatting (`CLD-01`, `CLD-03`)

- **Tell:** Attaching resource-based policies with `Principal: "*"` (or `Principal: { AWS: "*" }`) without `aws:PrincipalOrgID`, `aws:SourceAccount`, or `aws:SourceArn` conditions on SQS queues, SNS topics, ECR repositories, Lambda permissions, or Secrets Manager secrets; or writing to predictable S3 bucket names without checking `s3:ResourceAccount` / `aws:ResourceOrgID`.
- **Why:** Unconstrained `Principal: "*"` on non-S3 services lets any external AWS account read queue messages, invoke internal Lambdas, push/pull container images, or enumerate secrets (`CWE-284`); predictable S3 bucket names deleted or pre-registered by an attacker allow silent cross-account data exfiltration (**bucket squatting**).
- **Fix:** Always constrain resource-based policies to explicit account/role ARNs or `aws:PrincipalOrgID` + `aws:SourceAccount`, and enforce `s3:ResourceAccount` (or `aws:ResourceOrgID`) on IAM write/backup policies and AWS SDK `ExpectedBucketOwner` calls (`CLD-01`, `CLD-03`).

### AWS IMDSv1 & Unprotected Instance Metadata Credential Theft (`CLD-02`)

- **Tell:** Launching EC2 instances, Auto Scaling Launch Templates, or EKS worker nodes with `metadata_options { http_tokens = "optional" }` (IMDSv1 enabled) or `http_put_response_hop_limit = 2` on non-containerized/unhardened hosts, or omitting `disable-legacy-endpoints = "true"` on GKE/GCE nodes.
- **Why:** Any single GET-based SSRF, reverse-proxy misconfiguration, or compromised container reaching `http://169.254.169.254/latest/meta-data/iam/security-credentials/` harvests the node's temporary IAM credentials in one request without custom headers (`T1552.005`, `CWE-918`).
- **Fix:** Mandate IMDSv2 (`http_tokens = "required"` and `http_put_response_hop_limit = 1`) across all EC2/Launch Templates/EKS node groups (with account-level EC2 IMDSv2 defaults enabled), set `disable-legacy-endpoints = "true"` on GCP/GKE, and block pod egress to `169.254.169.254/32` on **EKS** (IRSA uses projected files; Pod Identity uses `169.254.170.23`), **AKS Workload Identity**, and pods that never call GCP APIs. On **GKE Workload Identity (`GKE_METADATA`)** pods that call GCP APIs, do **not** block the GKE Metadata Server (`169.254.169.254:80` on Dataplane V2; `169.254.169.252:988` on Standard)—rely on `GKE_METADATA` replacing raw node metadata and allowlist only that metadata port under default-deny egress (`CLD-02`):
  ```hcl
  resource "aws_launch_template" "app_node" {
    name_prefix = "app-node-"
    metadata_options {
      http_endpoint               = "enabled"
      http_tokens                 = "required"
      http_put_response_hop_limit = 1
    }
  }
  ```

### Plaintext Secrets in IaC, Kubernetes Manifests & Container `ENV` (`CLD-13`)

- **Tell:** Committing base64-encoded Kubernetes `kind: Secret` manifests to Git, passing passwords/API tokens via `ARG`/`ENV` in Dockerfiles or Compose files, or hardcoding credentials inside Terraform variables/locals.
- **Why:** Base64 is encoding, not encryption; `ENV` values persist in `docker inspect`, process `/proc/*/environ`, crash dumps, and image layers, while Git history retains committed secrets permanently (`CWE-312`, `CWE-798`).
- **Fix:** Store secrets in **AWS Secrets Manager / SSM Parameter Store**, **GCP Secret Manager**, or **Azure Key Vault**, and project them into pods at runtime via **External Secrets Operator (ESO)** or the **Secrets Store CSI Driver** mounted on in-memory `tmpfs` volumes; keep ESO patched and restrict untrusted template functions, webhook-generator label boundaries, and cross-namespace `SecretStore` `CAProvider` references (`CVE-2026-26287`, `CVE-2026-34984`, `CVE-2026-42875`) (`CLD-13`).

### Customer-Managed KMS Key (CMEK) Policy & Rotation Gaps (`CLD-13`)

- **Tell:** Provisioning `aws_kms_key` without `enable_key_rotation = true`, using overly broad key policies (`Principal: "*"` without `kms:CallerAccount` / `kms:ViaService` conditions), or skipping KMS CMEK on regulated data stores and state buckets.
- **Why:** Wildcard KMS key policies allow principals outside the intended account/service to decrypt or grant access to encrypted data; missing rotation increases blast radius if key material is ever exposed (`CIS`, `CWE-320`).
- **Fix:** Enable automatic annual rotation (`enable_key_rotation = true`, `rotation_period_in_days`), scope key policies to explicit admin vs. usage principals with `kms:ViaService` conditions, and attach deletion-protection windows (`deletion_window_in_days = 30`) (`CLD-13`).

### AWS Root Account Lockdown & Organization Guardrails (SCP / RCP `aws:PrincipalOrgID`) (`CLD-01`, `CLD-14`)

- **Tell:** Leaving active AWS root account access keys, using root credentials for routine operations, omitting hardware MFA/root alerts, or running multi-account AWS Organizations without Service Control Policies (SCPs) and Resource Control Policies (RCPs) enforcing a cloud data perimeter.
- **Why:** Root credentials bypass every account-level IAM boundary and SCP; without org-level SCPs and RCPs, a compromised member-account admin can disable CloudTrail/GuardDuty, launch IMDSv1 instances, or exfiltrate S3/KMS/Secrets Manager assets to external attacker AWS accounts (`CWE-269`, `CIS AWS`).
- **Fix:** Delete all root access keys, require hardware FIDO2/TOTP MFA on root with centralized root-management and immediate SIEM alerts on root sign-in, enforce AWS Organizations **SCPs** denying `cloudtrail:StopLogging`, `ec2:ModifyInstanceMetadataOptions` (IMDSv1 downgrades), and unapproved regions, and attach **Resource Control Policies (RCPs)** requiring `aws:PrincipalOrgID` on S3, KMS, STS, and Secrets Manager so external accounts cannot access internal data even if a bucket/key policy is misconfigured (`CLD-01`, `CLD-14`).

## IAM & Secrets Verification Checklist

- [ ] Zero IAM policies grant `"Action": "*"` + `"Resource": "*"`, `AdministratorAccess`, or GCP `roles/owner`/`roles/editor` to workloads, serverless functions, or CI roles (`CLD-01`).
- [ ] All CI/CD pipelines and Kubernetes workloads authenticate via short-lived OIDC / Pod Identity / Workload Identity with exact `sub` pinning (no `repo:org/*` or `repo:org/repo:*` wildcards; immutable `repository_owner_id`/`repository_id` where supported) and zero static cloud keys (`CLD-01`).
- [ ] Cross-account, AWS service, and non-S3 resource-based policies (SQS/SNS/ECR/Lambda/Secrets Manager) enforce `sts:ExternalId`, `aws:PrincipalOrgID`, or `aws:SourceAccount` + `aws:SourceArn`, and S3 writes enforce `s3:ResourceAccount` / `ExpectedBucketOwner` (`CLD-01`, `CLD-03`).
- [ ] Every EC2/Launch Template/EKS node enforces IMDSv2 (`http_tokens = "required"`, `http_put_response_hop_limit = 1`), EKS/AKS/non-GCP pods block egress to `169.254.169.254/32`, and GKE disables legacy metadata endpoints with `GKE_METADATA` (`CLD-02`).
- [ ] No plaintext secrets or base64 Kubernetes `Secret` manifests exist in Git, Terraform files, or container `ENV`/`ARG` (`CLD-13`).
- [ ] Cloud secret managers (AWS/GCP/Azure) sync runtime secrets via ESO or CSI Driver, and KMS CMEKs enforce rotation and scoped key policies (`CLD-13`).
- [ ] AWS root accounts have zero access keys, hardware MFA enabled, and root-activity alerting; multi-account orgs enforce SCPs (blocking audit/IMDSv2 weakening) and RCPs (`aws:PrincipalOrgID` data perimeter) (`CLD-01`, `CLD-14`).
