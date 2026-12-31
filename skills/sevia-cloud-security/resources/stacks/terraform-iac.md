# Terraform, OpenTofu & Cloud IaC Deep Dive

> IaC stack resource for [`sevia-cloud-security/SKILL.md`](../../SKILL.md) (`CLD-10`, `CLD-11`, `CLD-01`–`CLD-04`).

**Activation Condition:** Load this module when authoring or auditing Terraform / OpenTofu (`*.tf`, `*.tfvars`, `*.tf.json`, `.terraform.lock.hcl`), Terragrunt (`terragrunt.hcl`), Pulumi (`Pulumi.yaml`), AWS CDK (`cdk.json`, `aws-cdk-lib`), Azure Bicep (`*.bicep`), Serverless Framework (`serverless.yml`), or CloudFormation / AWS SAM (`samconfig.toml`) templates.

## Standards & IaC Threat Model

| Risk Surface | Primary Failure Mode | `CLD-*` Controls |
| :--- | :--- | :--- |
| **State & Plan Files** | Plaintext DB passwords, API keys, and private keys persisted in `.tfstate` / `.tfplan` | `CLD-10`, `CLD-13` |
| **Provider & Module Supply Chain** | Floating `?ref=main` Git modules, uncommitted `.terraform.lock.hcl`, unpatched IaC CLI | `CLD-11`, `SLSA v1.2` |
| **IaC Drift & Privilege Escalation** | Direct manual apply without CI plan review, broad apply role shared by PRs & prod | `CLD-01`, `CLD-11`, `CLD-16` |
| **Default Resource Misconfig** | Default IMDSv1, public S3/RDS, unencrypted EBS/storage in generated IaC templates | `CLD-02`, `CLD-03`, `CLD-04` |

## Patterns

### Unencrypted or Committed Terraform State (`*.tfstate`) & Plan Artifacts (`CLD-10`)

- **Tell:** Storing state locally in the repo (`terraform.tfstate`, `terraform.tfstate.backup`), setting `encrypt = false` or omitting `encrypt = true` + `kms_key_id` on `backend "s3"`, disabling KMS key rotation (`enable_key_rotation = false` on `aws_kms_key`), omitting state locking (`use_lockfile = true` / DynamoDB), uploading raw `.tfplan` artifacts in CI without encryption, sharing one monolithic state via `data "terraform_remote_state"` across environments, or using OpenTofu without native client-side state encryption.
- **Why:** State and binary plan files store **every** resolved attribute—including database master passwords, TLS private keys, and OAuth client secrets—in plaintext JSON even when variables are marked `sensitive = true` (`CWE-312`, `CIS`). Anyone with `s3:GetObject` on an unencrypted state bucket compromises the entire environment, and `data "terraform_remote_state"` grants every consumer read access to every secret in the referenced state file.
- **Fix:** Forbid `*.tfstate*` and secret `*.tfvars` in `.gitignore`, split state per component/environment (passing non-secret IDs via SSM Parameter Store or scoped outputs instead of `terraform_remote_state`), store state in a dedicated KMS-encrypted, versioned, public-blocked remote backend with locking, and when using **OpenTofu**, enable native client-side state and plan encryption (`encryption { key_provider ... }`) so even cloud storage admins cannot read state plaintext (`CLD-10`):
  ```hcl
  terraform {
    encryption {
      key_provider "aws_kms" "state_key" {
        kms_key_id = "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000"
        region     = "us-east-1"
        key_spec   = "AES_256"
      }
      method "aes_gcm" "state_cipher" {
        keys = key_provider.aws_kms.state_key
      }
      state {
        method   = method.aes_gcm.state_cipher
        enforced = true
      }
      plan {
        method   = method.aes_gcm.state_cipher
        enforced = true
      }
    }
  }
  ```

### Persisting Runtime Secrets in State Instead of Ephemeral / Write-Only Resources (`CLD-10`, `CLD-13`)

- **Tell:** Fetching secrets via standard `data "aws_secretsmanager_secret_version"` or passing raw secret strings into `password = var.db_password` where the value is written directly into `terraform.tfstate`, or omitting `sensitive = true` on secret input variables and outputs (leaking secrets into CI plan logs).
- **Why:** Standard `data` sources and resource attributes persist decrypted credentials inside state snapshots indefinitely, expanding blast radius to every state reader and backup (`CWE-312`, `CWE-532`).
- **Fix:** Mark all secret variables and outputs `sensitive = true` and migrate to **ephemeral resources** (`ephemeral "aws_secretsmanager_secret_version"`) paired with provider **write-only attributes** (`password_wo` + `password_wo_version`, Terraform/OpenTofu 1.11+) or managed master passwords (`manage_master_user_password = true`) so credentials never enter state (`CLD-10`, `CLD-13`):
  ```hcl
  ephemeral "aws_secretsmanager_secret_version" "db_pw" {
    secret_id = aws_secretsmanager_secret.db.id
  }

  resource "aws_db_instance" "primary" {
    identifier          = "orders-prod"
    engine              = "postgres"
    instance_class      = "db.t4g.medium"
    allocated_storage   = 50
    username            = "orders_app"
    storage_encrypted   = true
    publicly_accessible = false
    password_wo         = ephemeral.aws_secretsmanager_secret_version.db_pw.secret_string
    password_wo_version = 1
  }
  ```

### Unpinned Remote IaC Modules & Missing `.terraform.lock.hcl` (`CLD-11`)

- **Tell:** Referencing Git Terraform modules with mutable branches (`source = "git::https://github.com/org/mod.git?ref=main"` or `?ref=master`), referencing registry modules without a `version` constraint, or omitting `.terraform.lock.hcl` from version control.
- **Why:** A compromised upstream module branch or provider registry release silently injects malicious IAM backdoors, `local-exec` shell commands, or exfiltration hooks during the next `terraform init` / `apply` (`SLSA v1.2`, `CWE-829`)—underscored by upstream provider-repo supply-chain incidents (`HCSEC-2026-64`) where compromised automation accounts pushed unauthorized workflows into IaC provider repositories.
- **Fix:** Pin every remote Git module to a full 40-character commit SHA (`?ref=<40-hex-sha>`), pin registry modules and providers to exact versions (`version = "5.1.0"`), disable unreviewed auto-upgrades, authenticate CI via short-lived OIDC, and commit `.terraform.lock.hcl` with verified provider hashes (`CLD-11`):
  ```hcl
  module "vpc" {
    source = "git::https://github.com/org/terraform-aws-vpc.git?ref=0123456789abcdef0123456789abcdef01234567"
  }
  ```

### `local-exec` / `external` Provisioner Command Injection & IaC Toolchain CVEs (`CLD-11`, `CLD-06`)

- **Tell:** Interpolating Terraform variables, tags, or outputs into `provisioner "local-exec" { command = "..." }` or `data "external"` shell commands, relying on SSH `bastion_host_key` pinning or installing unvetted third-party modules on unpatched OpenTofu releases (`GHSA-fcgm-g35j-h6rw`, `GHSA-6v8p-grxf-g7q5`, `GHSA-3mc8-9hxh-qf8w`, `GHSA-9jm2-7fph-28cr`), or running unpatched OpenTofu/Terraform/orchestrator binaries (e.g., archive/git URL extraction flaws `CVE-2026-74797`, `GO-2026-5571`, and orchestrator GPG/trust bypass `CVE-2026-87006`).
- **Why:** Untrusted PR variables or upstream tag metadata passed into `local-exec` executes arbitrary commands on the privileged CI runner that holds cloud admin apply credentials (`CWE-78`). In `GHSA-fcgm-g35j-h6rw`, OpenTofu silently ignored an explicitly configured `bastion_host_key`, allowing MITM SSH bastion impersonation during remote provisioning; under `GHSA-6v8p-grxf-g7q5` and its bypasses `GHSA-3mc8-9hxh-qf8w` / `GHSA-9jm2-7fph-28cr`, malicious third-party modules could obtain and transmit arbitrary local disk files during module installation (`init`), underscoring isolating `init`/`plan` in ephemeral zero-secret runners and keeping IaC binaries patched.
- **Fix:** Avoid `local-exec` and SSH provisioners whenever native provider resources or SSM/IAP exist; pass values strictly via environment variables (never string interpolation in `command`), patch OpenTofu/Terraform/Pulumi/CDK binaries on a strict SLA (past `GHSA-fcgm-g35j-h6rw` and `GHSA-9jm2-7fph-28cr`; see `baselines.json`), and run `init`/`plan` inside ephemeral isolated containers with a read-only role and zero ambient host secrets separate from the protected `apply` role (`CLD-01`, `CLD-11`).

### Separate Plan vs. Apply Identities & Automated Policy-as-Code Gates (`CLD-01`, `CLD-11`, `CLD-16`)

- **Tell:** Granting pull-request `terraform plan` workflows the same write-capable cloud IAM role used by `terraform apply`, or skipping automated IaC policy validation before merge.
- **Why:** A PR from a contributor (or compromised fork) can inject a `local-exec` or `external` data source executed during `terraform plan` to exfiltrate credentials or modify production infrastructure immediately (`CWE-269`).
- **Fix:** Split cloud IAM roles into a strictly read-only `iac-plan` OIDC role (bound to PRs) and a write-scoped `iac-apply` OIDC role bound strictly to the protected `main` branch / production environment after human approval and automated `trivy config` / `checkov` / `conftest` policy checks (`CLD-01`, `CLD-11`, `CLD-16`).

### AWS CDK Bootstrap, Azure Bicep `@secure()`, CloudFormation Dynamic Refs & Pulumi Secrets (`CLD-01`, `CLD-03`, `CLD-04`, `CLD-10`, `CLD-11`)

- **Tell:** Running `cdk bootstrap` with default `AdministratorAccess` CloudFormation execution policies and broad `--trust` accounts (or untrusted custom qualifiers), omitting `@secure()` on Azure Bicep secret parameters/outputs or leaving `allowBlobPublicAccess: true` / `publicNetworkAccess: 'Enabled'`, passing plaintext passwords in CloudFormation `Parameters` without `NoEcho: true` (or instead of dynamic Secrets Manager references), storing plaintext secrets in `Pulumi.<stack>.yaml` without `pulumi config set --secret`, or deploying CDK/Bicep/CloudFormation/Serverless stacks without automated policy-as-code gates.
- **Why:** Overly permissive CDK bootstrap execution roles or exposed bootstrap S3 staging buckets allow **CDK bootstrap takeover** (any principal able to write to the staging bucket or assume the deploy role escalates to account admin, `CWE-269`), while passing untrusted inputs into CDK Docker asset bundling (`NodejsFunction`/`GoFunction`/`PythonFunction` command injection `CVE-2026-13760`, `CVE-2026-151627`, `CVE-2026-151628`) or custom-resource SQL handlers (`CVE-2026-115418`) executes arbitrary code during `cdk synth`/`deploy`. Missing Bicep `@secure()` or CloudFormation `NoEcho` leaks passwords straight into deployment history and CloudTrail/Activity logs (`CWE-532`). High-level IaC abstractions also default to permissive security groups, unencrypted storage, or IMDSv1 unless locked down (`CWE-284`, `CWE-312`).
- **Fix:** Scope `cdk bootstrap` with a least-privilege `--cloudformation-execution-policies` policy, exact `--trust` account IDs, and KMS-encrypted staging buckets paired with **`cdk-nag`** (`AwsSolutionsChecks`); decorate all Azure Bicep secret inputs with **`@secure()`** (never emitting secrets in Bicep outputs) and verify with **`PSRule for Azure`**; replace CloudFormation secret parameters with **`{{resolve:secretsmanager:prod/db:SecretString:password}}`** dynamic references (or `NoEcho: true`) gated by **`cfn-lint` + `cfn-guard`**; encrypt Pulumi secrets via `pulumi config set --secret` backed by KMS/Vault + **CrossGuard**; and enable `deletion_protection` on production DBs and KMS keys (`CLD-01`, `CLD-03`, `CLD-10`, `CLD-11`).

### Helm Chart Security: Registry Credential Leaks, Fail-Closed Provenance, Template Injection & `$ref` SSRF (`CLD-11`, `CLD-12`, `CLD-13`)

- **Tell:** Passing OCI/chart registry credentials via global CLI flags (`helm dependency update --username ... --password ...` or `helm install --username`/`--password`), installing third-party Helm charts or plugins without `--verify` provenance checks or OCI `@sha256:` digests, rendering untrusted values directly into Helm YAML templates without quoting (`{{ .Values.env }}`) or calling `lookup` to read cluster `Secret` objects during template rendering, or validating untrusted chart `values.schema.json` files from unisolated CI runners.
- **Why:** Global Helm CLI `--username`/`--password` flags leaked credentials to **every external registry** referenced by subchart dependencies (`GHSA-qjw6-785x-f32h`); unpatched Helm suffered subchart provenance verification bypasses (`GHSA-pc4m-vgvp-h97q`) and fail-open plugin verification when `.prov` files were absent (`CVE-2026-35205`), plus blind SSRF and memory exhaustion via remote JSON Schema `$ref` resolution in untrusted charts (`GHSA-93vf-7wpc-3qjq`). Unquoted template interpolation enables YAML injection into pod `securityContext` or `env` blocks (`CWE-94`, `CWE-522`).
- **Fix:** Never pass `--username`/`--password` globally on Helm CLI commands—authenticate per host via `helm registry login <registry>` or isolated credential helpers; keep Helm patched, pin OCI charts by immutable `@sha256:` digest, and enforce fail-closed provenance verification (`helm pull --verify --keyring ...`) in CI; isolate CI egress when linting untrusted charts/schemas (rejecting remote `$ref` URLs); always quote or serialize Helm values safely (`{{ .Values.val | quote }}` / `toYaml | nindent`) and avoid reading secrets via `lookup` (`CLD-11`, `CLD-12`, `CLD-13`):
  ```bash
  # Safe Helm OCI workflow: per-host registry login + immutable digest pinning + provenance verification
  printf '%s' "$OCI_TOKEN" | helm registry login ghcr.io --username "$OCI_USER" --password-stdin
  helm pull oci://ghcr.io/org/charts/orders@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
    --verify --keyring ./pubring.gpg
  ```

## Terraform & IaC Verification Checklist

- [ ] `.gitignore` excludes `*.tfstate*`, `*.tfplan`, and secret `*.tfvars`; remote state uses encrypted, private, versioned backends with locking (plus OpenTofu client-side `encryption {}` when applicable) (`CLD-10`).
- [ ] Secret variables/outputs set `sensitive = true`, and new resources use `ephemeral` blocks + write-only attributes (`*_wo`) or provider-managed secrets (`CLD-10`, `CLD-13`).
- [ ] `.terraform.lock.hcl` is committed, and every remote Git/registry module is pinned to a 40-char commit SHA or exact semver version (`CLD-11`).
- [ ] No untrusted variables are interpolated into `local-exec` / `external` provisioners, and OpenTofu/Terraform/Pulumi/CDK/Helm binaries are patched (`CLD-11`).
- [ ] CI uses a read-only OIDC role for PR `plan` and a separate protected-environment OIDC role for `apply`; CDK bootstrap restricts execution policies/trust, Bicep marks secrets `@secure()`, CloudFormation uses dynamic Secrets Manager refs/`NoEcho`, and Helm uses per-host `helm registry login`, OCI `@sha256:` digests, `--verify` provenance, and quoted templates (`GHSA-qjw6-785x-f32h`, `GHSA-pc4m-vgvp-h97q`, `GHSA-93vf-7wpc-3qjq`) (`CLD-01`, `CLD-11`, `CLD-12`, `CLD-16`).
- [ ] Automated policy-as-code checks (`trivy config`, `checkov`, `cdk-nag`, `cfn-guard`, `PSRule for Azure`, CrossGuard, or `conftest`) gate every IaC merge (`CLD-11`).
