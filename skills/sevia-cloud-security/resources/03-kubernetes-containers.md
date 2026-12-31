# Kubernetes, Containers & Ingress / Gateway API Deep Dive

> Container & cluster orchestration resource for [`sevia-cloud-security/SKILL.md`](../SKILL.md) (`CLD-05`, `CLD-07`, `CLD-08`, `CLD-09`, `CLD-12`).

**Activation Condition:** Load this module when authoring or reviewing Kubernetes manifests (`Deployment`, `DaemonSet`, `StatefulSet`, `Pod`, `CronJob`, `ClusterRole`, `Role`, `NetworkPolicy`, `Ingress`, `Gateway`/`HTTPRoute`), Helm charts (`Chart.yaml`), Kustomize overlays, Dockerfiles, or Docker Compose files.

## OWASP Kubernetes Top 10:2025 (`K01`–`K10`) & NSA-CISA Cross-Walk

| OWASP Kubernetes Top 10:2025 | Key Failure Mode | `CLD-*` Controls |
| :--- | :--- | :--- |
| **`K01`** Insecure Workload Configs / **`K02`** Overly Permissive Authz | Privileged pods, root `USER`, wildcard `ClusterRole`, `cluster-admin` bindings | `CLD-05`, `CLD-07` |
| **`K03`** Inadequate Secrets Management / **`K04`** Policy Enforcement | Plaintext Secrets in Git/env, missing Kyverno/OPA/`ValidatingAdmissionPolicy`/PSS | `CLD-13`, `CLD-09` |
| **`K05`** Inadequate Network Segmentation / **`K06`** Overly Exposed Components | Flat cluster network (no `NetworkPolicy`), public API server, retired `ingress-nginx` | `CLD-08`, `CLD-04` |
| **`K07`** Misconfigured & Vulnerable Components / **`K08`** Cluster-to-Cloud Lateral Movement | Mutable `:latest` tags, unsigned images, unpatched `runc`/`containerd`, IMDS/SA pivot | `CLD-12`, `CLD-01`, `CLD-02` |
| **`K09`** Broken Auth Mechanisms / **`K10`** Inadequate Logging & Monitoring | Auto-mounted SA tokens, weak webhook/anonymous auth, missing K8s API audit logs | `CLD-07`, `CLD-14` |

## Patterns

### Privileged Containers, Host Namespaces & `/var/run/docker.sock` Escapes (`CLD-05`)

- **Tell:** Setting `privileged: true`, `hostPID: true`, `hostNetwork: true`, `hostIPC: true`, `allowPrivilegeEscalation: true`, `runAsUser: 0` / `runAsNonRoot: false`, adding dangerous capabilities (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`), setting `seccompProfile.type: Unconfined`, or mounting `/var/run/docker.sock` or sensitive host directories via `hostPath` (`/`, `/etc`, `/etc/kubernetes`, `/proc`, `/sys`, `/root`, `/var/run`, `/var/log`, `/dev`) into Kubernetes pods or Docker Compose services.
- **Why:** Any privileged container, `SYS_ADMIN` capability, or mounted `/var/run/docker.sock` gives trivial one-command breakout to full host root (`T1611`, `K01`, `CWE-250`). Sensitive `hostPath` mounts expose node kubeconfigs/PKI (`/etc/kubernetes`), containerd sockets (`/var/run`), host `/etc/shadow`, and kernel interfaces (`/proc`, `/sys`, `/dev`), while `hostPID` leaks host `/proc/*/environ` and `hostNetwork` bypasses pod `NetworkPolicy`.
- **Fix:** Enforce Kubernetes **Pod Security Standards (`restricted`)** at both namespace (`pod-security.kubernetes.io/enforce: restricted`) and container `securityContext` levels, replace `hostPath` with `emptyDir`/PVCs, drop `ALL` capabilities, set `readOnlyRootFilesystem: true`, use `seccompProfile.type: RuntimeDefault`, and never mount container runtime sockets (`CLD-05`, `CLD-09`):
  ```yaml
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: ["ALL"]
    seccompProfile:
      type: RuntimeDefault
  ```

### Overly Permissive Kubernetes RBAC & Auto-Mounted ServiceAccount Tokens (`CLD-07`)

- **Tell:** Defining `ClusterRole` or `Role` rules with `verbs: ["*"]` or `resources: ["*"]`, binding `roleRef.name: cluster-admin` in a `ClusterRoleBinding`/`RoleBinding` to workload or CI ServiceAccounts, granting cluster-wide `get`/`list` on `secrets`, granting indirect escalation verbs (`create` on `serviceaccounts/token`, `bind`/`escalate` on `roles`/`clusterroles`, `pods/exec`/`attach`/`portforward`/`ephemeralcontainers`, `nodes/proxy`, `impersonate`, or `create`/`patch` on workloads/admission webhooks), binding `system:anonymous`/`system:authenticated`, creating non-expiring `kubernetes.io/service-account-token` Secrets manually, or leaving `automountServiceAccountToken` unset (defaults to `true`) on pods that never query the Kubernetes API.
- **Why:** An attacker with RCE or arbitrary file read inside a pod reads `/var/run/secrets/kubernetes.io/serviceaccount/token` and pivots to full cluster takeover via `cluster-admin` bindings, wildcard RBAC, TokenRequest minting (`serviceaccounts/token`), `nodes/proxy` (bypassing API pod audit), `secrets` enumeration, or `pods/exec`/`ephemeralcontainers` into privileged pods (`K02`, `K09`, `CWE-269`). Static `service-account-token` Secrets never expire automatically.
- **Fix:** Set `automountServiceAccountToken: false` on both the namespace `default` ServiceAccount and every pod spec that does not call the API server; when API access is required, use bound projected tokens (`expirationSeconds <= 3600` + explicit `audience`) instead of static token Secrets; forbid `cluster-admin`, wildcard verbs, and indirect escalation verbs (`serviceaccounts/token`, `bind`/`escalate`, `nodes/proxy`, `impersonate`) on workload roles, and create dedicated per-workload ServiceAccounts with minimal namespace-scoped `Role` rules (`CLD-07`).

### Missing `NetworkPolicy` & Retired `ingress-nginx` Annotation Injection (`CLD-08`)

- **Tell:** Running namespaces with no `NetworkPolicy` (flat pod-to-pod and unrestricted egress networking), enabling NGINX Ingress snippet annotations (`nginx.ingress.kubernetes.io/configuration-snippet`, `server-snippet`, `stream-snippet`), or continuing to run the retired community `ingress-nginx` controller on internet-facing clusters.
- **Why:** Without `NetworkPolicy`, any compromised front-end pod can directly scan internal databases, Redis caches, cluster control-plane endpoints, and `169.254.169.254` (`K05`). Community `ingress-nginx` suffered critical RCE, DoS, and annotation-injection CVEs (`CVE-2025-1974` "IngressNightmare", `CVE-2026-24512`, `CVE-2026-3288`, `CVE-2026-1580`, `CVE-2026-116472` `mirror-target` DoS) and reached official retirement by Kubernetes SIG Network; drop-in compatibility providers (such as unpatched Traefik Kubernetes `ingress-nginx` provider `CVE-2026-114640`, which forwarded client-supplied `Ssl-Client-*` mTLS headers) also carry auth-bypass traps during migration.
- **Fix:** Deploy a default-deny ingress and egress `NetworkPolicy` per namespace with explicit allowlists (DNS `53/UDP+TCP` + required upstream services), disable raw snippet annotations, and migrate to **Kubernetes Gateway API** (`Gateway` + `HTTPRoute`) backed by an actively maintained controller (`CLD-08`):
  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata:
    name: default-deny-all
  spec:
    podSelector: {}
    policyTypes: ["Ingress", "Egress"]
  ```

### Missing Admission Policy Enforcement (`ValidatingAdmissionPolicy`, Kyverno, OPA Gatekeeper) (`CLD-09`)

- **Tell:** Relying solely on developer code review or CI linters without in-cluster admission enforcement (`pod-security.kubernetes.io/enforce: restricted`, `ValidatingAdmissionPolicy`, Kyverno, or OPA Gatekeeper), or deploying admission webhooks / policy bindings with `failurePolicy: Ignore` on security-critical namespaces.
- **Why:** Any direct `kubectl apply`, Helm upgrade, compromised CI token, or operator bug can schedule privileged pods, unsigned images, or hostPath mounts if the cluster API server does not reject them at admission; `failurePolicy: Ignore` turns any policy-webhook outage or DoS into a silent fail-open bypass (`K04`).
- **Fix:** Label all application namespaces with `pod-security.kubernetes.io/enforce: restricted`, deploy built-in Kubernetes `ValidatingAdmissionPolicy` (CEL) or patched Kyverno/OPA policies with **`failurePolicy: Fail`** blocking `:latest` tags, unverified image signatures, hostPath mounts, and `0.0.0.0` hostPorts (excluding `kube-system` safely to avoid deadlock; never delegate write RBAC on Kyverno policy CRDs, `CleanupPolicy`, `PolicyException`, `generate`, `mutate-existing`, or `apiCall` `urlPath` to namespace tenants — `CVE-2026-122313`, `GHSA-4pqm-wqq6-h9q2`, `GHSA-3xfv-vq8x-qhg4`, `GHSA-h3pm-q9ww-f439`, `GHSA-qc9c-3fgf-cgq8`, `GHSA-m8p2-qqmx-j53x`, `GHSA-2r43-6962-xcw5`, `GHSA-39w8-hv5g-f73w`, `GHSA-fcfr-fr8g-qjqv`, `GHSA-vjfx-fp68-rh4v`, `GHSA-jcw5-3wcg-fqx5` — require Cosign certificate SANs alongside `subject` checks, and enforce `@sha256:` digests across `containers`, `initContainers`, and `ephemeralContainers`), and isolate untrusted workloads with gVisor/Kata runtimes (`CLD-09`):
  ```yaml
  # Native Kubernetes CEL ValidatingAdmissionPolicy + fail-closed Binding (blocks unpinned digests across all container arrays)
  apiVersion: admissionregistration.k8s.io/v1
  kind: ValidatingAdmissionPolicy
  metadata:
    name: require-image-digest
  spec:
    failurePolicy: Fail
    matchConstraints:
      resourceRules:
        - apiGroups: [""]
          apiVersions: ["v1"]
          operations: ["CREATE", "UPDATE"]
          resources: ["pods", "pods/ephemeralcontainers"]
    validations:
      - expression: >-
          object.spec.containers.all(c, c.image.matches('^.+@sha256:[0-9a-f]{64}$')) &&
          (!has(object.spec.initContainers) || object.spec.initContainers.all(c, c.image.matches('^.+@sha256:[0-9a-f]{64}$'))) &&
          (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, c.image.matches('^.+@sha256:[0-9a-f]{64}$')))
        message: "All container, initContainer, and ephemeralContainer images must be pinned by a 64-hex @sha256 digest."
  ---
  apiVersion: admissionregistration.k8s.io/v1
  kind: ValidatingAdmissionPolicyBinding
  metadata:
    name: require-image-digest-apps
  spec:
    policyName: require-image-digest
    validationActions: [Deny]
    matchResources:
      namespaceSelector:
        matchExpressions:
          - key: kubernetes.io/metadata.name
            operator: NotIn
            values: ["kube-system"]
  ```

### Kubernetes Control Plane (`etcd` KMS v2, `kube-apiserver`, `kubelet`), Pod mTLS, Quotas & eBPF Runtime Detection (`CLD-07`, `CLD-08`, `CLD-09`, `CLD-13`, `CLD-14`)

- **Tell:** Running self-managed or cluster-managed Kubernetes without `etcd` secret encryption at rest (`EncryptionConfiguration` KMS v2) or peer/client mTLS; leaving `kube-apiserver` with `--anonymous-auth=true` or missing API audit policy, or `KubeletConfiguration` with `authentication.anonymous.enabled: true` / `readOnlyPort: 10255`; running unpatched control-plane/CNI components (e.g., `kube-apiserver` CRD `additionalPrinterColumns` JSONPath RCE `CVE-2026-124275`, `kube-controller-manager` GC `ownerReference` SA token disclosure `CVE-2026-126533`, or legacy FlexVolume path traversal `CVE-2026-129109`); exposing cross-namespace Gateway API routes without explicit `ReferenceGrant` scoping; running plaintext pod-to-pod east-west traffic without service-mesh/CNI mTLS; omitting namespace `ResourceQuota`/`LimitRange`; or running clusters with zero runtime syscall/eBPF anomaly detection.
- **Why:** Unencrypted `etcd` snapshots expose every cluster `Secret` and ServiceAccount credential in plaintext (`K03`); anonymous `kube-apiserver` or `kubelet` ports allow unauthenticated pod exec and credential extraction (`K09`), while unpatched control-plane flaws (`CVE-2026-124275`, `CVE-2026-126533`) and legacy FlexVolume plugins (`CVE-2026-129109`) escalate CRD/namespace writers to cluster takeover or host rootfs mounts; unguarded cross-namespace Gateway API routes risk confused-deputy backend exposure (`K06`); missing `ResourceQuota`/`LimitRange` lets one compromised pod starve the entire node; and missing eBPF runtime telemetry blinds detection of post-compromise container escapes (`K10`).
- **Fix:** Encrypt `etcd` at rest via **`EncryptionConfiguration` (`kms` v2)** + mutual TLS; enforce `kube-apiserver --anonymous-auth=false` + structured Audit Policy and **`KubeletConfiguration`** (`authentication.anonymous.enabled: false`, `authorization.mode: Webhook`, `readOnlyPort: 0`); patch control-plane/CNI components promptly, restrict CRD write RBAC, and ban legacy FlexVolume plugins; enforce strict pod-to-pod mTLS (**Istio `PeerAuthentication: STRICT`** or **Cilium WireGuard/SPIFFE**); apply `ResourceQuota` + `LimitRange` per namespace; gate cross-namespace Gateway API `HTTPRoute` backends explicitly via GA **`ReferenceGrant`** (`gateway.networking.k8s.io/v1`); and deploy eBPF runtime threat detection (**Falco** / **Cilium Tetragon**) forwarding alerts to SIEM (`CLD-07`, `CLD-08`, `CLD-09`, `CLD-13`, `CLD-14`):
  ```yaml
  # Gateway API HTTPRoute + explicit GA ReferenceGrant (replaces retired ingress-nginx safely across namespaces)
  apiVersion: gateway.networking.k8s.io/v1
  kind: HTTPRoute
  metadata:
    name: checkout-route
    namespace: edge-gateway
  spec:
    parentRefs: [{ name: prod-gateway }]
    hostnames: ["api.example.com"]
    rules:
      - matches: [{ path: { type: PathPrefix, value: /v1/checkout } }]
        backendRefs: [{ name: checkout-svc, namespace: payments, port: 8443 }]
  ---
  apiVersion: gateway.networking.k8s.io/v1
  kind: ReferenceGrant
  metadata:
    name: allow-edge-to-checkout
    namespace: payments
  spec:
    from: [{ group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: edge-gateway }]
    to: [{ group: "", kind: Service, name: checkout-svc }]
  ```

### Insecure Dockerfiles, Mutable `:latest` Tags & Unverified Image Supply Chain (`CLD-12`)

- **Tell:** Using mutable base tags (`FROM node:latest`, `FROM python:3.12` without `@sha256:`), running the final stage as `root` (omitting `USER`), fetching remote scripts via `ADD https://...` or `curl -fsSL ... | sh`, pushing to mutable container registry tags, sharing a privileged `buildkitd` daemon across untrusted build jobs (`CVE-2026-147367`, `CVE-2026-147368`), or omitting Cosign/Sigstore signature verification and SBOM generation.
- **Why:** Mutable tags allow silent upstream registry poisoning; `ADD` over HTTP/HTTPS executes without checksum verification and auto-unpacks archives; shared unpatched `buildkitd` instances allowed crafted build contexts to write outside the BuildKit state directory onto host binaries (`CVE-2026-147367`, `CVE-2026-147368`); and running as root inside containers amplifies kernel/runtime escape impact (`K07`, `SLSA v1.2`, `CWE-494`).
- **Fix:** Use multi-stage builds targeting distroless or minimal final images pinned by immutable `@sha256:` digest, make the binary root-owned read/exec (`--chown=0:0 --chmod=0555`) and switch to an explicit numeric non-root `USER 65532:65532`, verify downloaded binaries against pinned SHA-256 hashes, isolate untrusted builds in ephemeral rootless BuildKit per job, enable immutable registry tags (ECR `IMMUTABLE`), sign images with **Cosign/Sigstore** + SBOM/SLSA provenance, and enforce signature checks in cluster admission (`CLD-12`):
  ```dockerfile
  # Final runtime stage (assumes earlier AS builder stage compiled /out/server)
  FROM gcr.io/distroless/static-debian12@sha256:0000000000000000000000000000000000000000000000000000000000000000
  COPY --from=builder --chown=0:0 --chmod=0555 /out/server /server
  USER 65532:65532
  ENTRYPOINT ["/server"]
  ```

### Container Runtime & Docker Compose Host Exposure (`CLD-05`, `CLD-12`)

- **Tell:** Setting `network_mode: host`, `privileged: true`, or mounting `/var/run/docker.sock` in `docker-compose.yml`, publishing internal database/cache ports (`5432`, `3306`, `6379`, `27017`, `9200`, `1433`) on all interfaces (`"5432:5432"` instead of `"127.0.0.1:5432:5432"`), enabling container **CRIU checkpoint/restore** for untrusted workloads, or running outdated `containerd`, `runc`, Helm, or Docker Engine/CLI releases affected by symlink/CRI escapes and cache-key poisoning (`CVE-2026-156993` `containerd` arbitrary host binary execution during checkpoint restore, `CVE-2026-151720` `runc` `tmpcopyup` symlink host read/write, `CVE-2026-119101` `runc` CRIU restore host escape, `GHSA-7jrj-346p-74mh` Helm v4 unverified repository-supplied digest cache key, `CVE-2026-95837`, `CVE-2026-53488`, `CVE-2026-46680`, `CVE-2026-41579`, `CVE-2026-17106`).
- **Why:** Docker Compose port mappings like `"5432:5432"` bind `0.0.0.0` and bypass UFW iptables rules on Linux hosts; unpatched `containerd` (arbitrary host binary execution during checkpoint restore in `CVE-2026-156993` and CRI security-context bypass in `CVE-2026-95837`), `runc` (`tmpcopyup` symlink traversal across shared volumes in `CVE-2026-151720` and CRIU checkpoint/restore host breakout in `CVE-2026-119101`), and Docker CLI binaries allow container-to-host file overwrites or escapes, while unpatched Helm v4 accepts unverified chart digests as cache keys (`K01`, `K07`).
- **Fix:** Bind local Compose database/cache services strictly to `127.0.0.1:<port>:<port>`, drop capabilities (`cap_drop: ["ALL"]`), set `security_opt: ["no-new-privileges:true"]` and `read_only: true`, disable/restrict CRIU checkpoint/restore on untrusted workloads, verify Helm charts via OCI digests/provenance on patched Helm releases, and patch Kubernetes nodes, `containerd`, `runc`, and Docker Engine on a strict SLA (`CLD-05`, `CLD-12`).

## Kubernetes & Container Verification Checklist

- [ ] Every workload enforces PSS `restricted` (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `readOnlyRootFilesystem: true`, `seccompProfile.type: RuntimeDefault`) (`CLD-05`).
- [ ] Zero pods or Compose services use `privileged: true`, `hostPID`/`hostNetwork`/`hostIPC`, dangerous capabilities, or `/var/run/docker.sock` mounts (`CLD-05`).
- [ ] `automountServiceAccountToken: false` is set on default ServiceAccounts and non-API pods (using short-lived projected tokens when API access is needed); zero wildcard RBAC `verbs`/`resources`, indirect escalation verbs (`serviceaccounts/token`, `bind`/`escalate`, `nodes/proxy`), or workload `cluster-admin` bindings exist (`CLD-07`).
- [ ] Default-deny ingress/egress `NetworkPolicy` is deployed per namespace, snippet annotations are disabled, and retired `ingress-nginx` is migrated to Gateway API (`CLD-08`).
- [ ] Cluster admission policies (`pod-security.kubernetes.io/enforce: restricted` + Kyverno/OPA/`ValidatingAdmissionPolicy` with `failurePolicy: Fail` checking `containers`, `initContainers`, and `ephemeralContainers` with regex `@sha256:` digest matching) verify Cosign image signatures and restrict policy CRD authorship to cluster admins (`CLD-09`, `CLD-12`).
- [ ] Control plane hardens `etcd` (`EncryptionConfiguration` KMS v2 + mTLS), `kube-apiserver` (`--anonymous-auth=false` + audit policy), and `KubeletConfiguration` (`anonymous.enabled: false`, `Webhook` authz, `readOnlyPort: 0`); workloads enforce pod-to-pod mTLS (Istio/Cilium), `ResourceQuota`/`LimitRange`, explicit GA `gateway.networking.k8s.io/v1` `ReferenceGrant`, and eBPF runtime detection (Falco/Tetragon) (`CLD-07`, `CLD-08`, `CLD-09`, `CLD-13`, `CLD-14`).
- [ ] Dockerfiles use multi-stage minimal/distroless bases pinned by `@sha256:`, `--chown=0:0 --chmod=0555` binaries with non-root `USER`, zero `ADD https://` or `curl | sh`, isolated rootless BuildKit per job, CRIU checkpoint/restore disabled for untrusted workloads, and `containerd`/`runc` nodes patched past `CVE-2026-156993` / `CVE-2026-151720` (`CLD-12`).
