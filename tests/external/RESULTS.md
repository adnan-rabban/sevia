# External Third-Party Benchmark Results

> Generated on **2026-12-26** with **sevia `v2.1.0`** via `node tests/external/run-external-bench.mjs --target all --write-results`.
> Target repositories are shallow-cloned at exact pinned commit SHAs into an external temp/cache directory (never vendored into `sevia` or the npm tarball, and zero target repo code is ever executed).

## Pass 1 Offline Guard Telemetry vs. Pass 2 Agent Scope

| Target | Pinned Commit | Platform(s) | Files Walked | Files Scanned | Pass 1 Entry Points | Pass 1 Red Flags | Documented Classes Hit (Pass 1) | Agent + sevia (Pass 2) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | `2ce4a9b3f6ea` | `web` | 1471 | 633 | 410 | 5 | 1/8 (SEC-01) | _Unmeasured (not in 2-repo pilot)_ |
| [Damn Vulnerable GraphQL Application (DVGA)](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | `a961308c02d1` | `web` | 129 | 69 | 39 | 1 | 0/6 | _Pilot pre-registered ([`pilot/PROTOCOL.md`](pilot/PROTOCOL.md))_ |
| [OWASP crAPI](https://github.com/OWASP/crAPI) | `4f7d4cb8cb65` | `web`, `data` | 539 | 407 | 325 | 45 | 2/7 (SEC-08, DAT-02) | _Unmeasured (not in 2-repo pilot)_ |
| [Oversecured Vulnerable Android App (OVAA)](https://github.com/oversecured/ovaa) | `78e4de814c91` | `mobile` | 74 | 52 | 130 | 18 | 6/8 (MOB-02, MOB-03, MOB-05, MOB-07, MOB-09, MOB-11) | _Unmeasured (not in 2-repo pilot)_ |
| [Damn Vulnerable Electron App (DVEA)](https://github.com/Exfiltra/DVEA) | `d2505ef7a02e` | `desktop` | 104 | 22 | 126 | 3 | 1/7 (DSK-01) | _Pilot pre-registered ([`pilot/PROTOCOL.md`](pilot/PROTOCOL.md))_ |
| [Bridgecrew TerraGoat](https://github.com/bridgecrewio/terragoat) | `729f8da62c6a` | `cloud` | 72 | 57 | 175 | 18 | 3/7 (CLD-03, CLD-04, CLD-13) | _Unmeasured (not in 2-repo pilot)_ |
| [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) | `723a0db478f0` | `cloud` | 379 | 51 | 150 | 51 | 3/7 (CLD-05, CLD-07, CLD-12) | _Unmeasured (not in 2-repo pilot)_ |

_Note: For multi-platform targets (such as OWASP crAPI across `web` + `data`), `Files Scanned` reports the maximum per-platform pattern-scanned file count, and `Pass 1 Red Flags` reflects cross-skill deduplicated active flags (matching `npx sevia inventory`)._

**Headline Pass 1 documented-class recall (external benchmark):** `16/50` (`32.0%`) across 7 pinned third-party targets. Full 7-repo Pass 2 (`agent + sevia`) recall remains **unmeasured**; a controlled 2-repo Pass 2 pilot on DVGA (`web`) and DVEA (`desktop`) is pre-registered in [`pilot/PROTOCOL.md`](pilot/PROTOCOL.md) (results will be published in a clearly labelled pilot section below without replacing the `16/50` 7-repo Pass 1 headline).

## Explicit Pass 1 Guard Limitations & Out-of-Scope Classes

Offline `*-guard.cjs` scripts intentionally stay within `<= 40` unambiguous high-signal rules per platform (`0%` false-positive stop-line). Classes below are **not hidden**—they require Pass 2 LLM semantic falsification using the corresponding `SKILL.md` + `resources/*.md` modules:

### OWASP Juice Shop (`2ce4a9b3f6ea`)
- **Pass 1 rules triggered:** SEC-01, SEC-02, SEC-32
- **Documented classes requiring Pass 2 agent reasoning:** SEC-03, SEC-08, SEC-12, SEC-13, SEC-19, WEB-01, WEB-06
- **Explicitly out-of-scope for deterministic regex guards:**
  - Cross-file BOLA / IDOR ownership checks (SEC-03)
  - Business logic, coupon/basket manipulation, and race conditions (SEC-13 / SEC-24)
  - SQL/NoSQL injection assembled across multi-line ORM/helper layers (SEC-01)
  - Weak cryptographic JWT key/algorithm confusion requiring runtime config flow (SEC-06)

### Damn Vulnerable GraphQL Application (DVGA) (`a961308c02d1`)
- **Pass 1 rules triggered:** SEC-06
- **Documented classes requiring Pass 2 agent reasoning:** SEC-08, SEC-12, SEC-14, SEC-15, SEC-19, SEC-29
- **Explicitly out-of-scope for deterministic regex guards:**
  - GraphQL introspection, batching, alias overloading, and depth-limit DoS (SEC-15)
  - Missing resolver-level authorization / BOLA across GraphQL mutations (SEC-03)
  - Multi-line SQL injection and OS command injection through helper functions (SEC-01)

### OWASP crAPI (`4f7d4cb8cb65`)
- **Pass 1 rules triggered:** DAT-02, SEC-02, SEC-06, SEC-08, SEC-11, SEC-15
- **Documented classes requiring Pass 2 agent reasoning:** SEC-01, SEC-03, SEC-12, SEC-19, DAT-01
- **Explicitly out-of-scope for deterministic regex guards:**
  - API1 BOLA / API3 BOPLA / API5 BFLA across Go, Python, and Java microservices
  - Coupon race conditions, SSRF callback chaining, and JWT kid/jku abuse
  - Database role separation and RLS policies enforced outside static code

### Oversecured Vulnerable Android App (OVAA) (`78e4de814c91`)
- **Pass 1 rules triggered:** MOB-02, MOB-03, MOB-05, MOB-07, MOB-09, MOB-11
- **Documented classes requiring Pass 2 agent reasoning:** MOB-01, MOB-04
- **Explicitly out-of-scope for deterministic regex guards:**
  - Intent redirection and PendingIntent mutability across multi-file Activities (MOB-04)
  - Insecure BroadcastReceiver / ContentProvider SQLi and path traversal dataflow (MOB-07)
  - Hardcoded credentials and insecure SharedPreferences dataflow across helper wrappers (MOB-01)

### Damn Vulnerable Electron App (DVEA) (`d2505ef7a02e`)
- **Pass 1 rules triggered:** DSK-01
- **Documented classes requiring Pass 2 agent reasoning:** DSK-02, DSK-03, DSK-05, DSK-07, DSK-08, DSK-10
- **Explicitly out-of-scope for deterministic regex guards:**
  - Context-bridge over-exposure and IPC handler authorization across renderer/main files (DSK-02)
  - Custom protocol / deep-link URI argument injection across handler functions (DSK-05)
  - Missing @electron/fuses build hardening and updater signature verification (DSK-08)

### Bridgecrew TerraGoat (`729f8da62c6a`)
- **Pass 1 rules triggered:** CLD-03, CLD-04, CLD-06, CLD-13
- **Documented classes requiring Pass 2 agent reasoning:** CLD-01, CLD-02, CLD-10, CLD-14
- **Explicitly out-of-scope for deterministic regex guards:**
  - Cross-module Terraform variable indirection and remote state IAM drift (CLD-10)
  - Absence-of-resource checks (missing VPC flow logs, CloudTrail, or GuardDuty modules) (CLD-14)
  - Dynamic provider/policy evaluation across nested modules and workspaces

### Kubernetes Goat (`723a0db478f0`)
- **Pass 1 rules triggered:** CLD-05, CLD-07, CLD-12, CLD-13
- **Documented classes requiring Pass 2 agent reasoning:** CLD-06, CLD-08, CLD-09, CLD-15
- **Explicitly out-of-scope for deterministic regex guards:**
  - Cluster-level runtime misconfigurations (missing default-deny NetworkPolicies, etcd access) (CLD-08)
  - Multi-document Helm template interpolation resolved only after `helm template` (CLD-05)
  - Runtime container escape chains and SSRF to cloud metadata inside live pods (CLD-02)
