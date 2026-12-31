# CI/CD Pipelines & GitOps (GitHub Actions, GitLab CI, ArgoCD, Flux) Deep Dive

> Pipeline & GitOps stack resource for [`sevia-cloud-security/SKILL.md`](../../SKILL.md) (`CLD-06`, `CLD-15`, `CLD-16`).

**Activation Condition:** Load this module when authoring or reviewing `.github/workflows/*.yml`, `.gitlab-ci.yml`, `cloudbuild.yaml`, `buildspec.yml`, `azure-pipelines.yml`, ArgoCD (`Application` / `AppProject`), or FluxCD (`Kustomization` / `HelmRelease`) manifests.

## Standards Cross-Walk (SLSA v1.2 / OWASP CI-CD / NIST SSDF / CWE)

| Standard Anchor | Pipeline Threat Surface | `CLD-*` Controls |
| :--- | :--- | :--- |
| **SLSA `v1.2` (Build & Source Tracks)** | Tampered actions/includes, unsigned releases, missing provenance | `CLD-06`, `CLD-12`, `CLD-15`, `CLD-16` |
| **MITRE ATT&CK `T1195.002`, `T1552`** | Supply-chain action compromise (`tj-actions`), secret exfiltration in CI | `CLD-06`, `CLD-16` |
| **OWASP K8s `K04` / CWE-78 / CWE-829** | `pull_request_target` pwn requests, workflow script injection, GitOps escalation | `CLD-06`, `CLD-15` |
| **NIST SSDF (`SP 800-218` `PS.1`, `PS.2`, `PW.4`)** | Protected release environments, verified third-party components, signed commits | `CLD-06`, `CLD-15`, `CLD-16` |

## Patterns

### GitHub Actions `pull_request_target`, `workflow_run` ("Pwn Request") & Script Injection (`CLD-06`)

- **Tell:** Using `on: pull_request_target` followed by `actions/checkout` of `github.event.pull_request.head.sha` / `head.ref` and running build/test commands; using a privileged `on: workflow_run` workflow to download and execute artifacts or check out `head_sha` from an untrusted fork PR workflow; or interpolating untrusted event fields (`${{ github.event.pull_request.title }}`, `body`, `head.ref`, `comment.body`, `issue.title`, `commits[*].message`) directly inside `run:` shell commands.
- **Why:** Both `pull_request_target` and `workflow_run` execute in the context of the default branch with **write `GITHUB_TOKEN`** and **repository secrets**; checking out PR code or running/unpacking untrusted fork artifacts hands full repo write and cloud deploy secrets to any external fork (`CWE-78`, `CWE-829`). Direct `${{ ... }}` interpolation inside `run:` allows shell metacharacter injection (`$(...)`, `` `...` ``) from PR titles, comments, or branch names.
- **Fix:** Use standard `on: pull_request` (unprivileged token, no secrets) whenever checking out or running PR code; if `pull_request_target` or `workflow_run` is required for commenting/labeling, **never** checkout or execute PR code or unpack untrusted artifacts as executables (validate `workflow_run.head_repository.full_name == github.repository` and parse only strict primitive JSON/text outputs); pass untrusted expressions strictly through `env:` variables double-quoted in shell scripts (`CLD-06`):
  ```yaml
  permissions:
    contents: read
  jobs:
    lint-title:
      runs-on: ubuntu-latest
      steps:
        - env:
            PR_TITLE: ${{ github.event.pull_request.title }}
          run: printf '%s\n' "$PR_TITLE" | grep -Eq '^(feat|fix|chore):'
  ```

### Mutable Third-Party Action Tags & Excessive `GITHUB_TOKEN` Permissions (`CLD-06`)

- **Tell:** Referencing third-party actions with mutable branches or tags (`uses: owner/action@main`, `@master`, `@v1`) instead of full 40-char commit SHAs, granting `permissions: write-all` (or omitting top-level `permissions:` on orgs with default read-write tokens), omitting `persist-credentials: false` on `actions/checkout`, sharing `actions/cache` keys across untrusted PRs and privileged release jobs, or writing untrusted inputs into `$GITHUB_ENV` / `$GITHUB_PATH`.
- **Why:** Real-world supply-chain compromises—including **`tj-actions/changed-files` (`CVE-2025-30066`)**, **`tj-actions/branch-names` (`CVE-2025-54416`)**, and tag-hijacked security-scanner actions—retroactively moved existing version tags to malicious commits that dumped `/proc/<pid>/mem` to exfiltrate cached cloud/K8s credentials and `GITHUB_TOKEN` (`T1195.002`, `SLSA v1.2`). Omitting `persist-credentials: false` leaves a live `GITHUB_TOKEN` in `.git/config` for postinstall scripts; poisoned PR caches hijack release builds; and untrusted writes to `$GITHUB_ENV`/`$GITHUB_PATH` enable `LD_PRELOAD`/`NODE_OPTIONS`/`PATH` hijacking.
- **Fix:** Pin every third-party action (and GitLab remote `include:`) to an immutable **40-character commit SHA** with a version comment updated by Renovate/Dependabot, set `persist-credentials: false` on `actions/checkout`, isolate `actions/cache` scopes away from privileged release workflows, never write untrusted data to `$GITHUB_ENV`/`$GITHUB_PATH`, and declare top-level `permissions: contents: read` with per-job least-privilege overrides (e.g., `id-token: write` only on the OIDC deploy job) (`CLD-06`):
  ```yaml
  permissions:
    contents: read
  jobs:
    build:
      runs-on: ubuntu-latest
      steps:
        - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6
          with:
            persist-credentials: false
  ```

### GitLab CI Insecure Docker-in-Docker (`DOCKER_TLS_CERTDIR: ""`), Shared BuildKit & Unprotected Variables (`CLD-06`, `CLD-16`)

- **Tell:** Setting `DOCKER_TLS_CERTDIR: ""` or running privileged `docker:dind` daemons in `.gitlab-ci.yml`, sharing a persistent `buildkitd` daemon across untrusted build jobs (`CVE-2026-147367`, `CVE-2026-147368`), referencing remote `include:` templates on mutable `main`/`master` refs, or exposing production cloud credentials in unprotected/unmasked CI variables available to feature branches.
- **Why:** Disabling `DOCKER_TLS_CERTDIR` exposes an unauthenticated plaintext Docker daemon on TCP port `2375` inside the runner network, privileged `dind` allows immediate runner host escape, and shared unpatched `buildkitd` instances let crafted build contexts overwrite host binaries outside the state directory (`CVE-2026-147367`, `CVE-2026-147368`, `CWE-250`, `CWE-319`). Unprotected variables allow any developer with branch push access to exfiltrate production keys.
- **Fix:** Build container images in **ephemeral per-job rootless BuildKit** (`buildctl`) or **Buildah** (never a shared persistent `buildkitd`, or enforce TLS certs via `DOCKER_TLS_CERTDIR: "/certs"` if DinD is unavoidable), mark production secrets **Protected + Masked** (or replace with GitLab `id_tokens` OIDC), and pin remote `include:` `ref:` values to exact commit SHAs (`CLD-06`, `CLD-16`).

### ArgoCD & FluxCD GitOps Wildcard `AppProject` & Multi-Tenant Escalation (`CLD-15`)

- **Tell:** Configuring ArgoCD `AppProject` with `clusterResourceWhitelist: [{ group: "*", kind: "*" }]` and `destinations: [{ namespace: "*", server: "*" }]`, leaving ArgoCD anonymous access or default local `admin` account enabled, enabling ArgoCD `ServerSideDiff`, extension proxies, `ApplicationSet` SCM/cluster generators, Jsonnet/Kustomize-Helm repo-server renderers, or `argocd-dex` on unpatched ArgoCD builds (`CVE-2026-42880`, `CVE-2026-159571` / `GHSA-fjhc-m6c2-3224`, `CVE-2026-159580`, `GHSA-hr74-g9pw-j38m`, `CVE-2026-159575`, `CVE-2026-113708`, `CVE-2026-113709`, `CVE-2026-113672`, `CVE-2026-55797`, `CVE-2026-45738`), exposing GitOps MCP servers (`argocd-mcp`) unauthenticated on `0.0.0.0` (`CVE-2026-82456`, `CVE-2026-108585`), or running Flux `Kustomization` / `HelmRelease` without a tenant-scoped `serviceAccountName` or `NetworkPolicy` isolation around notification controllers (`GHSA-mwcp-qpcg-fr7c`).
- **Why:** In multi-tenant clusters, a team with Git push access to one app repo can commit a `ClusterRoleBinding`, privileged `DaemonSet`, or cross-namespace `ExternalSecret` and take over the entire cluster when the GitOps controller reconciles with wildcard permissions (`K02`, `K04`, `CWE-269`). Unpatched ArgoCD releases exposed multiple critical boundary failures: `.git` symlink / Kustomize remote-ref & Helm release/config-home RCE (`GHSA-32j2-vqvw-hj3m`, `GHSA-43vj-mr2c-f2gw`, `CVE-2026-113708`, `CVE-2026-113709`), Jsonnet file read (`CVE-2026-113672`), SSH SOCKS5 proxy command injection (`CVE-2026-55797`), stored XSS in app links/charts (`CVE-2026-45738`, `GHSA-rxm8-qc6h-3c8h`), `PreDelete`/`PostDelete` hook destination bypasses (`CVE-2026-145491`), `ServerSideDiff` plaintext `etcd` Secret disclosure to read-only users (`CVE-2026-42880`), extension proxies forwarding client-supplied `Argocd-User-Groups` / `Argocd-Target-Cluster-URL` headers or bypassing namespace RBAC under `applications-in-any-namespace` (`CVE-2026-159571` / `GHSA-fjhc-m6c2-3224`, `GHSA-g3ff-q88g-chrj`), unenforced `--allowed-scm-providers` allowlists on Bitbucket Cloud / Azure DevOps `ApplicationSet` PR generators leaking `argocd-secret` (`CVE-2026-159580`), `ApplicationSet` cluster credentials leaked in `last-applied-configuration` (`GHSA-hr74-g9pw-j38m`), and `argocd-dex` writing plaintext `$secret` values to world-readable `0644` `/tmp/dex.yaml` (`CVE-2026-159575`). Exposing `argocd-mcp` on all interfaces without caller auth (`CVE-2026-82456`) hands cluster admin API tokens to any network peer, and on FluxCD missing network isolation on notification/webhook endpoints allowed event spoofing and unauthorized status updates (`GHSA-mwcp-qpcg-fr7c`).
- **Fix:** Lock every ArgoCD `AppProject` to explicit `sourceRepos`, `sourceNamespaces`, target `destinations` namespaces, and minimal `namespaceResourceWhitelist` (omitting cluster-scoped wildcards), enforce ArgoCD SSO + RBAC + disabled local `admin`, disable unused Jsonnet/Kustomize-Helm renderers and isolate `argocd-repo-server` with zero ambient cloud credentials + egress `NetworkPolicy`, strip untrusted `Argocd-*` headers at ingress/proxy boundaries, restrict `ApplicationSet` SCM providers (`--allowed-scm-providers`) and cluster-generator annotations, never bind GitOps MCP servers unauthenticated on `0.0.0.0`, keep ArgoCD and Flux patched (`govulncheck` / `baselines.json`), set Flux `spec.serviceAccountName` + `--no-cross-namespace-refs` + controller `NetworkPolicy` per tenant, and require GPG/SSH commit signature verification and Cosign OCI artifact verification (`CLD-15`):
  ```yaml
  apiVersion: argoproj.io/v1alpha1
  kind: AppProject
  metadata:
    name: payments-prod
    namespace: argocd
  spec:
    sourceRepos: ["https://github.com/org/payments-gitops.git"]
    destinations:
      - namespace: payments-prod
        server: https://kubernetes.default.svc
    clusterResourceWhitelist: []
    namespaceResourceWhitelist:
      - group: "apps"
        kind: "Deployment"
      - group: ""
        kind: "Service"
  ```

### Persistent Self-Hosted Runners on Public Pull Requests (`CLD-16`)

- **Tell:** Assigning `runs-on: self-hosted` (or persistent VM/K8s runners) to workflows triggered by public repository `pull_request` or `issue_comment` events, or granting self-hosted runners unrestricted access to internal VPC metadata/databases.
- **Why:** Any external user can open a PR that plants a backdoor daemon, reads cached credentials left by prior jobs, or pivots from the persistent runner into internal corporate networks (`T1078`, `CWE-284`).
- **Fix:** Use GitHub/GitLab-hosted or **ephemeral single-job** self-hosted runners (e.g., Actions Runner Controller ephemeral pods destroyed after 1 job) isolated in a dedicated zero-trust VPC subnet with egress filtering, and never allow unapproved fork PRs on self-hosted runners (`CLD-16`).

### Missing Protected Environments & SLSA `v1.2` Release Provenance (`CLD-12`, `CLD-16`)

- **Tell:** Deploying directly to production on any branch push without protected Environment reviewers or branch/tag protection rules, trusting overly broad OIDC `token.actions.githubusercontent.com:sub` wildcards (`repo:org/*` or `repo:org/repo:*`), or publishing container images / release artifacts without signed SLSA provenance attestations.
- **Why:** A single compromised developer token, sandbox repository, or feature branch push can trigger production deployments or assume cloud deploy roles without review, and downstream clusters cannot verify that an image was actually built by your trusted CI workflow from a reviewed commit (`SLSA v1.2`, `SP 800-218` `PS.2`).
- **Fix:** Gate production OIDC roles and secrets behind protected Environments (required reviewers + `main`/release tag deployment branch policy), pin cloud OIDC trust policies with `StringEquals` to exact `repo:<org>/<repo>:environment:production` (and immutable `repository_owner_id`/`repository_id` where supported), emit signed **SLSA `v1.2` provenance** via `actions/attest-build-provenance` or Cosign keyless OIDC, and verify attestations at Kubernetes admission (`CLD-01`, `CLD-12`, `CLD-16`).

## CI/CD & GitOps Verification Checklist

- [ ] Zero workflows combine `pull_request_target` or `workflow_run` with untrusted PR checkout/artifact execution, and all `${{ github.event.* }}` values flow through quoted `env:` variables (`CLD-06`).
- [ ] All third-party GitHub Actions and GitLab `include:` templates are pinned to immutable 40-char commit SHAs; `actions/checkout` sets `persist-credentials: false`, `actions/cache` is isolated from release jobs, `$GITHUB_ENV`/`$GITHUB_PATH` never receive untrusted input, and top-level `permissions: contents: read` is set (`CLD-06`).
- [ ] Container builds avoid privileged `docker:dind`, `DOCKER_TLS_CERTDIR: ""`, and shared persistent `buildkitd` daemons (preferring ephemeral per-job rootless BuildKit or Buildah) (`CLD-06`, `CLD-12`).
- [ ] ArgoCD `AppProject` blocks `clusterResourceWhitelist` wildcards (`*`/`*`), disables anonymous/local `admin`, isolates `argocd-repo-server` (no unused Jsonnet/Kustomize-Helm renderers, zero ambient cloud creds, egress `NetworkPolicy`), strips untrusted `Argocd-*` proxy headers, restricts `ApplicationSet` SCM providers/annotations, keeps GitOps MCP servers authenticated on loopback, and stays patched past `CVE-2026-42880` / `CVE-2026-159571` / `CVE-2026-159580` / `GHSA-hr74-g9pw-j38m` / `CVE-2026-159575` / `CVE-2026-113708` / `CVE-2026-113709`; Flux enforces per-tenant `serviceAccountName`, controller `NetworkPolicy` (`GHSA-mwcp-qpcg-fr7c`), and signed commits (`CLD-15`).
- [ ] Self-hosted CI runners are strictly ephemeral (1 job per VM/pod), isolated from internal networks, and never exposed to unapproved public PRs (`CLD-16`).
- [ ] Production deploys require protected Environments with reviewers, OIDC short-lived auth, and signed Cosign/SLSA `v1.2` attestations (`CLD-01`, `CLD-12`, `CLD-16`).
