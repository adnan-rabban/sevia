# GCP & Azure Multi-Cloud Security Deep Dive

> Conditional multi-cloud stack resource for [`sevia-cloud-security/SKILL.md`](../../SKILL.md) (`CLD-01`–`CLD-05`, `CLD-07`–`CLD-10`, `CLD-13`, `CLD-14`, `CLD-16`).

**Activation Condition:** Load this module **only** when the repository deploys to **Google Cloud Platform (GCP)** (`provider "google"`, `google_*`, `cloudbuild.yaml`, GKE/Cloud Run/GCS) or **Microsoft Azure** (`provider "azurerm"`, `azurerm_*`, `*.bicep`, `azure-pipelines.yml`, AKS/Key Vault/App Service/Functions). Pair with `resources/01-iam-identity-secrets.md`, `resources/02-network-storage-ingress.md`, and `resources/03-kubernetes-containers.md` for shared baseline rules.

## GCP & Azure Parity Control Matrix (CIS GCP / CIS Azure / CWE)

| Surface | GCP Mandatory Control | Azure Mandatory Control | `CLD-*` |
| :--- | :--- | :--- | :--- |
| **Workload Identity & CI OIDC** | Workload Identity Federation with strict `attribute_condition` (pin `repository_owner_id`/`repository`/`ref`); zero `google_service_account_key` | User-Assigned Managed Identity + Entra Federated Identity Credentials (`subject` pinned to exact repo/env); Entra PIM for human admins | `CLD-01`, `CLD-16` |
| **Org Guardrails & Policy** | Organization Policies (`iam.disableServiceAccountKeyCreation`, `iam.automaticIamGrantsForDefaultServiceAccounts`, `storage.publicAccessPrevention`, `compute.vmExternalIpAccess`) | Azure Policy built-ins/custom deny assignments + Management Group guardrails | `CLD-01`, `CLD-03` |
| **Metadata & SSRF Isolation** | `disable-legacy-endpoints = "true"` + GKE Workload Identity (`GKE_METADATA`) | Require `Metadata: true` header + narrow User-Assigned Managed Identity (never broad System-Assigned Contributor) | `CLD-02` |
| **KMS & Secret Vaults** | Cloud KMS CMEK (`rotation_period`) + Secret Manager IAM per secret | Azure Key Vault with `rbac_authorization_enabled = true` (v3: `enable_rbac_authorization`), `purge_protection_enabled = true`, Private Endpoint | `CLD-03`, `CLD-13` |
| **Managed Kubernetes** | GKE private nodes, `master_authorized_networks_config`, Shielded Nodes, Workload Identity, Binary Authorization | AKS `private_cluster_enabled = true`, `local_account_disabled = true`, Entra RBAC, OIDC + Workload Identity, Azure Policy | `CLD-04`, `CLD-05`, `CLD-07` |
| **Serverless & Storage** | Cloud Run dedicated SA, `roles/run.invoker` (no `allUsers` on internal APIs), GCS `uniform_bucket_level_access` + VPC Service Controls | App Service/Functions `httpsOnly`, `minTlsVersion: '1.2'`, `ftpsState: 'Disabled'`, `allowBlobPublicAccess: false`, Private Link | `CLD-03`, `CLD-04` |

## Patterns

### 1. GCP Workload Identity Federation Missing `attribute_condition` & Static Service Account Keys (`CLD-01`, `CLD-13`, `CLD-16`)

- **Tell:** Provisioning `google_service_account_key` resources (long-lived JSON keys), granting `roles/owner` or `roles/editor` to application/CI service accounts, or configuring `google_iam_workload_identity_pool_provider` for GitHub/GitLab OIDC without an `attribute_condition` restricting exact organization/repository/environment claims.
- **Why:** Exported JSON SA keys never expire automatically and remain a top cloud-breach vector (`T1078.004`, `CWE-798`). Omitting `attribute_condition` on a GCP Workload Identity Pool Provider allows **any** external GitHub repository to mint federated tokens and impersonate service accounts bound to broad pool member principals (`CWE-284`).
- **Fix:** Enforce Organization Policies `constraints/iam.disableServiceAccountKeyCreation` and `constraints/iam.automaticIamGrantsForDefaultServiceAccounts`, bind narrow per-service IAM roles, and require strict `attribute_condition` expressions pinning immutable `assertion.repository_owner_id`, immutable `assertion.repository_id`, and protected branch/environment claims on every WIF provider (`CLD-01`, `CLD-16`):
  ```hcl
  resource "google_iam_workload_identity_pool_provider" "github_prod" {
    workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
    workload_identity_pool_provider_id = "github-prod"
    oidc {
      issuer_uri = "https://token.actions.githubusercontent.com"
    }
    attribute_mapping = {
      "google.subject"                = "assertion.sub"
      "attribute.repository_id"       = "assertion.repository_id"
      "attribute.repository_owner_id" = "assertion.repository_owner_id"
      "attribute.environment"         = "assertion.environment"
    }
    attribute_condition = "assertion.repository_owner_id == '12345678' && assertion.repository_id == '987654321' && assertion.environment == 'production'"
  }

  resource "google_org_policy_policy" "disable_sa_keys" {
    name   = "organizations/${var.org_id}/policies/iam.disableServiceAccountKeyCreation"
    parent = "organizations/${var.org_id}"
    spec {
      rules { enforce = "TRUE" }
    }
  }
  ```

### 2. GCP GKE Legacy Metadata, Public Control Planes & Unauthenticated Cloud Run Services (`CLD-02`, `CLD-04`, `CLD-05`)

- **Tell:** Launching GKE clusters with public nodes, missing `master_authorized_networks_config`, legacy metadata endpoints (`disable-legacy-endpoints = "false"`), default Compute Engine service account (`*-compute@developer.gserviceaccount.com` carrying `roles/editor`), or deploying internal Cloud Run services with `allUsers` bound to `roles/run.invoker`.
- **Why:** Legacy GCE metadata endpoints expose node credentials to simple SSRF without custom headers (`CLD-02`); default Compute Engine SAs hand over broad project-wide editor rights; and `allUsers` on internal Cloud Run services exposes private microservices directly to the public internet (`CWE-284`, `CWE-306`).
- **Fix:** Provision GKE with `private_cluster_config` (`enable_private_nodes = true`), `master_authorized_networks_config`, `workload_identity_config` (`GKE_METADATA`), `enable_shielded_nodes = true`, `disable-legacy-endpoints = "true"`, dedicated minimal node SAs, and Binary Authorization (`CLD-02`, `CLD-05`). For Cloud Run, assign a dedicated least-privilege SA, restrict `ingress = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"`, bind `roles/run.invoker` strictly to authenticated callers/gateways, and route outbound traffic through Direct VPC Egress (`CLD-04`).

### 3. GCP Cloud Storage Public Access, Missing VPC Service Controls & Cloud KMS CMEK (`CLD-03`, `CLD-13`, `CLD-14`)

- **Tell:** Creating `google_storage_bucket` resources without `uniform_bucket_level_access = true` or `public_access_prevention = "enforced"`, binding `allUsers`/`allAuthenticatedUsers`, omitting Cloud KMS CMEK or key rotation (`rotation_period`), omitting VPC Service Controls perimeters around regulated BigQuery/GCS/Secret Manager projects, or disabling Cloud Audit Data Access logs (`DATA_READ`/`DATA_WRITE`).
- **Why:** Fine-grained legacy GCS ACLs drift easily into public exposure (`CLD-03`); without VPC Service Controls, stolen credentials can exfiltrate GCS/BigQuery data directly from outside your corporate perimeter; and missing Data Access audit logs blind forensic triage (`CLD-14`, `CWE-778`).
- **Fix:** Enforce Org Policy `constraints/storage.publicAccessPrevention` alongside `uniform_bucket_level_access = true`, `public_access_prevention = "enforced"`, KMS CMEK (`google_kms_crypto_key` with `rotation_period = "7776000s"` and `lifecycle { prevent_destroy = true }`), VPC Service Controls perimeters for regulated projects, and Cloud Audit Data Access logs exported to a locked logging sink (`CLD-03`, `CLD-13`, `CLD-14`).

### 4. Azure RBAC Over-Privilege, Static SP Secrets, Entra PIM & IMDS Scoping (`CLD-01`, `CLD-02`, `CLD-16`)

- **Tell:** Storing Azure Service Principal client secrets (`AZURE_CLIENT_SECRET`) in CI or app env vars, assigning `Owner` or `Contributor` at subscription scope to application Managed Identities or permanent human admins, omitting Azure Policy deny guardrails, or assigning overly broad System-Assigned Managed Identities to internet-facing VMs/containers reachable via Azure IMDS (`169.254.169.254/metadata/identity/oauth2/token`).
- **Why:** Static SP secrets leak from pipelines and never self-expire; permanent subscription-wide `Owner`/`Contributor` roles amplify every compromise into tenant-wide destruction (`CWE-269`); and while Azure IMDS requires the `Metadata: true` header, header-injection SSRF or container RCE can still harvest any overprivileged Managed Identity attached to the host (`CLD-02`).
- **Fix:** Replace static SP secrets with **User-Assigned Managed Identities** and **Entra ID Federated Identity Credentials** pinned to exact GitHub/GitLab repo + protected environment `subject` claims; enforce **Entra ID PIM** (Just-In-Time approval + MFA + time-bound elevation) for human privileged roles; apply Azure Policy at Management Group scope (denying public storage/unencrypted DBs); and keep every VM/workload Managed Identity strictly scoped to its minimal resource group/resource (`CLD-01`, `CLD-02`, `CLD-16`).

### 5. Azure Key Vault Legacy Access Policies, Missing Purge Protection & Public Exposure (`CLD-03`, `CLD-04`, `CLD-13`)

- **Tell:** Provisioning `azurerm_key_vault` with `rbac_authorization_enabled = false` (or `azurerm` v3 `enable_rbac_authorization = false` legacy vault-wide access policies), `purge_protection_enabled = false`, `public_network_access_enabled = true` with `network_acls { default_action = "Allow" }`, or missing automatic key rotation policies.
- **Why:** Legacy access policies grant vault-wide access to **all** secrets/keys rather than per-secret RBAC least privilege; without `purge_protection_enabled = true`, an attacker with Key Vault admin rights can permanently purge KMS keys and crypto-shred production databases and backups irreversibly (`CWE-284`, `CIS Azure`).
- **Fix:** Always set `rbac_authorization_enabled = true` (`azurerm` v4+; v3: `enable_rbac_authorization = true`), `purge_protection_enabled = true`, `soft_delete_retention_days = 90`, `network_acls { default_action = "Deny" }`, Private Link endpoints, per-secret Azure RBAC roles (`Key Vault Secrets User`), and key rotation policies (`CLD-03`, `CLD-13`):
  ```hcl
  resource "azurerm_key_vault" "prod" {
    name                          = "kv-orders-prod-01"
    location                      = azurerm_resource_group.prod.location
    resource_group_name           = azurerm_resource_group.prod.name
    tenant_id                     = data.azurerm_client_config.current.tenant_id
    sku_name                      = "standard"
    rbac_authorization_enabled    = true
    purge_protection_enabled      = true
    soft_delete_retention_days    = 90
    public_network_access_enabled = false

    network_acls {
      bypass         = "AzureServices"
      default_action = "Deny"
    }
  }
  ```

### 6. AKS Local Admin Accounts, Public API Servers & Azure App Service / Functions Exposure (`CLD-04`, `CLD-05`, `CLD-07`, `CLD-08`)

- **Tell:** Deploying AKS (`azurerm_kubernetes_cluster`) with `local_account_disabled = false` (leaving static cluster-admin kubeconfig certificates active), `private_cluster_enabled = false` without `authorized_ip_ranges`, missing `workload_identity_enabled = true` or `azure_policy_enabled = true`; or deploying Azure App Service / Functions with `httpsOnly: false`, `minTlsVersion: '1.0'`, `scmMinTlsVersion: '1.0'`, `ftpsState: 'AllAllowed'`, enabled Kudu SCM/FTP `basicPublishingCredentialsPolicies`, `AuthorizationLevel.Anonymous` without API Management/EasyAuth, plaintext secrets in `appSettings`, or Storage Accounts leaving `allowBlobPublicAccess: true` or `shared_access_key_enabled = true` / `allowSharedKeyAccess: true`.
- **Why:** Enabled AKS local accounts bypass Entra ID RBAC, Conditional Access, and audit attribution permanently; Storage shared keys bypass Entra RBAC for any principal with `Contributor` or `listKeys`; cleartext `appSettings` expose secrets via `az webapp config appsettings list` even when passed via `@secure()` Bicep params; and exposed AKS API servers, Kudu basic-auth endpoints, or unauthenticated Function endpoints invite direct cluster/invocation takeover (`K06`, `K09`, `CWE-306`, `CWE-312`).
- **Fix:** Harden AKS with `private_cluster_enabled = true`, `local_account_disabled = true`, `azure_active_directory_role_based_access_control`, `oidc_issuer_enabled = true`, `workload_identity_enabled = true`, `azure_policy_enabled = true`, and Cilium eBPF overlay (`network_plugin = "azure"`, `network_plugin_mode = "overlay"`, `ebpf_data_plane = "cilium"`, `network_policy = "cilium"`). On Azure App Service / Functions and Storage in Bicep/Terraform, enforce `httpsOnly: true`, `minTlsVersion: '1.2'`, `scmMinTlsVersion: '1.2'`, `ftpsState: 'Disabled'`, disabled `basicPublishingCredentialsPolicies` (`scm` and `ftp` `allow: false`), `allowBlobPublicAccess: false`, `allowSharedKeyAccess: false` (`shared_access_key_enabled = false`), `publicNetworkAccess: 'Disabled'`, and Key Vault references (`@Microsoft.KeyVault(SecretUri=...)` via `keyVaultReferenceIdentity`) instead of raw secrets in `appSettings` (`CLD-03`, `CLD-04`, `CLD-05`, `CLD-07`, `CLD-13`):
  ```hcl
  resource "azurerm_kubernetes_cluster" "prod" {
    name                      = "aks-orders-prod"
    location                  = azurerm_resource_group.prod.location
    resource_group_name       = azurerm_resource_group.prod.name
    dns_prefix                = "aks-orders-prod"
    private_cluster_enabled   = true
    local_account_disabled    = true
    oidc_issuer_enabled       = true
    workload_identity_enabled = true
    azure_policy_enabled      = true

    azure_active_directory_role_based_access_control {
      azure_rbac_enabled = true
    }

    network_profile {
      network_plugin      = "azure"
      network_plugin_mode = "overlay"
      ebpf_data_plane     = "cilium"
      network_policy      = "cilium"
    }

    default_node_pool {
      name       = "system"
      node_count = 3
      vm_size    = "Standard_D4s_v5"
    }

    identity {
      type         = "UserAssigned"
      identity_ids = [azurerm_user_assigned_identity.aks_cp.id]
    }
  }
  ```
  ```bicep
  param serverFarmId string
  param managedIdentityId string
  param appInsightSecretUri string

  resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
    name: 'stordersprod001'
    location: resourceGroup().location
    sku: { name: 'Standard_GRS' }
    kind: 'StorageV2'
    properties: {
      supportsHttpsTrafficOnly: true
      minimumTlsVersion: 'TLS1_2'
      allowBlobPublicAccess: false
      allowSharedKeyAccess: false
      publicNetworkAccess: 'Disabled'
    }
  }

  resource functionApp 'Microsoft.Web/sites@2023-12-01' = {
    name: 'func-orders-prod'
    location: resourceGroup().location
    kind: 'functionapp,linux'
    identity: { type: 'UserAssigned', userAssignedIdentities: { '${managedIdentityId}': {} } }
    properties: {
      serverFarmId: serverFarmId
      httpsOnly: true
      publicNetworkAccess: 'Disabled'
      keyVaultReferenceIdentity: managedIdentityId
      siteConfig: {
        minTlsVersion: '1.2'
        scmMinTlsVersion: '1.2'
        ftpsState: 'Disabled'
        appSettings: [
          {
            name: 'APPLICATIONINSIGHTS_CONNECTION_STRING'
            value: '@Microsoft.KeyVault(SecretUri=${appInsightSecretUri})'
          }
        ]
      }
    }
  }

  resource disableScmBasicAuth 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2023-12-01' = {
    parent: functionApp
    name: 'scm'
    properties: { allow: false }
  }
  ```

## GCP & Azure Multi-Cloud Verification Checklist

- [ ] GCP uses Workload Identity Federation with exact immutable `attribute_condition` (`repository_owner_id` + `repository_id`; no `google_service_account_key` or `roles/owner`/`roles/editor` on workloads) and enforces `iam.disableServiceAccountKeyCreation`, `iam.automaticIamGrantsForDefaultServiceAccounts`, & `storage.publicAccessPrevention` Org Policies (`CLD-01`, `CLD-03`, `CLD-16`).
- [ ] GKE clusters run private shielded nodes with `master_authorized_networks_config`, Workload Identity (`GKE_METADATA`), and `disable-legacy-endpoints = "true"`; internal Cloud Run services restrict ingress and omit `allUsers` invokers (`CLD-02`, `CLD-04`, `CLD-05`).
- [ ] GCS buckets enable `uniform_bucket_level_access`, `public_access_prevention = "enforced"`, Cloud KMS CMEK with rotation, VPC Service Controls for regulated data, and Data Access audit logs (`CLD-03`, `CLD-13`, `CLD-14`).
- [ ] Azure workloads use narrow User-Assigned Managed Identities and Entra Federated Identity Credentials (zero static SP secrets), human admins elevate via Entra PIM, and Azure Policy enforces deny guardrails (`CLD-01`, `CLD-02`, `CLD-16`).
- [ ] Azure Key Vault enforces `rbac_authorization_enabled = true` (v3: `enable_rbac_authorization = true`), `purge_protection_enabled = true`, `soft_delete_retention_days = 90`, `default_action = "Deny"`, and Private Link endpoints (`CLD-03`, `CLD-13`).
- [ ] AKS enables `private_cluster_enabled = true`, `local_account_disabled = true`, Entra RBAC, Workload Identity, Azure Policy, and Cilium eBPF overlay (`ebpf_data_plane = "cilium"`, `network_plugin_mode = "overlay"`); Azure App Service / Functions / Storage enforce `httpsOnly: true`, `minTlsVersion: '1.2'`, `scmMinTlsVersion: '1.2'`, `ftpsState: 'Disabled'`, disabled `basicPublishingCredentialsPolicies`, `allowBlobPublicAccess: false`, `allowSharedKeyAccess: false`, and Key Vault secret references (`CLD-03`, `CLD-04`, `CLD-05`, `CLD-07`, `CLD-13`).
