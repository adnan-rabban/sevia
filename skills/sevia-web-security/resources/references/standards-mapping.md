# Web Security Standards & Compliance Mapping

> Optional compliance reference for [`sevia-web-security/SKILL.md`](../../SKILL.md) (**OWASP Top 10:2025**, **OWASP LLM Top 10:2026**, **OWASP Agentic Top 10 `ASI01`–`ASI10`**, **OWASP Agentic Skills Top 10 `AST01`–`AST10`**, **OWASP ASVS 5.0.0 `L1`–`L3`**, **OWASP API Security Top 10:2023**, **2026 CWE Top 25 (KEV + EPSS weighted)**, and **NIST SSDF `SP 800-218 v1.1` / `SP 800-218A`**).

**Activation Condition:** Load **only** when mapping findings to external compliance frameworks, ASVS assurance levels, CWE Top 25 rankings, or NIST SSDF practices. Skip during routine feature edits (`during` mode) and standard code audits (`after` mode).

## OWASP Top 10 (2025), LLM (2026), Agentic (ASI 2026) & ASVS 5.0 Mapping

| OWASP Category | Governing `sevia-web-security` Rules |
| :--- | :--- |
| **A01: Broken Access Control (BOLA/BFLA/BOPLA/SSRF/RLS/Server Actions)** | `SEC-03`, `SEC-04`, `SEC-08`, `SEC-09`, `SEC-15`, `SEC-18`, `SEC-23`, `SEC-36`, `SEC-37` |
| **A02: Security Misconfiguration (Public Env Leaks, Docker/Proxy/BaaS Defaults)** | `SEC-11`, `SEC-15`, `SEC-29`, `SEC-31`, `SEC-34`, `SEC-35`, `SEC-36` |
| **A03: Software Supply Chain Failures (Runtime CVEs, Dependency Confusion, CI/CD, Provenance)** | `SEC-12`, `SEC-32` |
| **A04: Cryptographic & TLS Failures (Hardcoded Secrets, Weak Hashing, mTLS/TLS Key Leaks)** | `SEC-02`, `SEC-05`, `SEC-07`, `SEC-08`, `SEC-21`, `SEC-28`, `SEC-31`, `SEC-35` |
| **A05: Injection (SQL, NoSQL, OS Command, SSTI, XXE, XSS, Email/SSE CRLF, CSV, Response Framing)** | `SEC-01`, `SEC-08`, `SEC-11`, `SEC-19`, `SEC-22`, `WEB-01` |
| **A06: Insecure Design (HTTP/2 Single-Packet Races, Workflow Skipping, Client Price Trust)** | `SEC-13`, `SEC-14`, `SEC-16`, `SEC-24`, `SEC-25` |
| **A07: Authentication & Session Failures (JWT, OAuth/OIDC, WebAuthn, SAML, `getUser()`)** | `SEC-05`, `SEC-06`, `SEC-26`, `SEC-27`, `SEC-37` |
| **A08: Software & Data Integrity Failures (Webhooks, Cache Poisoning/WCD, Idempotency)** | `SEC-04`, `SEC-12`, `SEC-13`, `SEC-20`, `SEC-25`, `SEC-32` |
| **A09: Security Logging & Alerting Failures (PII/Token/Proxy Credential Redaction)** | `SEC-11`, `SEC-18` |
| **A10:2025: Mishandling of Exceptional Conditions (Fail-Open Catch, Partial Rollback, Error Oracles, DoS)** | `SEC-11`, `SEC-24`, `SEC-27`, `SEC-30`, `SEC-33`, `SEC-34` |
| **OWASP LLM Top 10:2026 (`LLM01`–`LLM10`)** *(Prompt Injection, Sensitive Info Disclosure, Excessive Agency, Supply Chain, Poisoning, Unbounded Consumption, Misinformation, Hidden Context, Vector/Embedding, Output Handling)* | `SEC-01`, `SEC-02`, `SEC-03`, `SEC-08`, `SEC-10`, `SEC-11`, `SEC-12`, `SEC-14`, `SEC-19`, `SEC-24`, `SEC-27`, `SEC-33`, `SEC-34`, `WEB-01` |
| **OWASP Agentic Top 10 (`ASI01`–`ASI10`, 2026)** *(Goal Hijack, Tool Misuse, Privilege Abuse, Agentic Supply Chain, Sandbox RCE, Memory Poisoning, Inter-Agent/A2A, Cascading Failures, Human-Agent Trust, Rogue Agents)* | `SEC-01`, `SEC-03`, `SEC-06`, `SEC-08`, `SEC-10`, `SEC-12`, `SEC-15`, `SEC-18`, `SEC-19`, `SEC-27`, `SEC-31`, `SEC-33`, `SEC-34` |
| **OWASP Agentic Skills Top 10 (`AST01`–`AST10`, 2026)** *(Malicious Skills, Supply Chain Compromise, Over-Privileged Skills, Insecure Metadata, Untrusted External Instructions, Weak Isolation, Update Drift, Poor Scanning, No Governance, Cross-Platform Reuse)* | `SEC-02`, `SEC-10`, `SEC-12`, `SEC-18`, `SEC-19`, `SEC-31`, `SEC-32`, `SEC-34` |
| **OWASP ASVS 5.0.0** *(V1–V17, incl. V3 Web Frontend, V4 API, V6 Auth/WebAuthn, V9 Tokens, V10 OAuth/OIDC, V11 Crypto, V15 Supply Chain, V16 Logging, V17 WebRTC)* | `SEC-01`–`SEC-37`, `WEB-01`–`WEB-07` |

### OWASP ASVS 5.0.0 Cumulative Level Alignment (`L1`–`L3` ↔ `EXPOSURE` / `PRIVILEGE` Dials)

Map `SKILL.md`'s Threat Surface Dials (`1`–`5`) directly to ASVS 5.0 cumulative assurance tiers:

| ASVS 5.0 Level | Typical Application Scope | `sevia` Dials (`1`–`5`) | Mandatory `sevia` Verification Rigor |
| :--- | :--- | :---: | :--- |
| **`L1` (Baseline, ~20%)** | Internal tools, low-sensitivity read-only APIs | `EXPOSURE 1–2` & `PRIVILEGE 1–2` | Tier 1 Hard Gate (`SEC-01`–`SEC-13`), Compact Gate, live lockfile audit (`SEC-12`) |
| **`L2` (Standard, ~50% cumulative)** | Authenticated SaaS, PII, B2B APIs, standard payments | `EXPOSURE 3–4` or `PRIVILEGE 3–4` | Full Tier 1–3 (`SEC-01`–`SEC-37`, `WEB-01`–`WEB-07`), Full 5-Block Gate, Security TDD, SLSA Build `L2` + signed SBOM |
| **`L3` (High Assurance, 100% cumulative)** | Financial/healthcare/critical multi-tenant systems, admin/`service_role`, AI agentic execution | `EXPOSURE 5` and/or `PRIVILEGE 5` | All `L2` controls + KMS DEK/KEK rotation & AAD (`SEC-21`), Passkey UV/mTLS (`SEC-06`/`SEC-31`), atomic SQL races (`SEC-24`), SLSA Build `L3` + Source Track + deploy-time attestation verification + OpenVEX |

### OWASP API Security Top 10 (`2023`) Mapping

| OWASP API Category | Governing `sevia-web-security` Rules | Primary Resource(s) |
| :--- | :--- | :--- |
| **`API1:2023` Broken Object Level Authorization (BOLA)** | `SEC-03`, `SEC-36` | `01`, `02`, `stacks/baas-nextjs-payments.md` |
| **`API2:2023` Broken Authentication** | `SEC-05`, `SEC-06`, `SEC-14`, `SEC-26`, `SEC-37` | `01` |
| **`API3:2023` Broken Object Property Level Authorization (BOPLA)** | `SEC-04`, `SEC-11`, `SEC-13` | `01`, `02` |
| **`API4:2023` Unrestricted Resource Consumption** | `SEC-14`, `SEC-27`, `SEC-30`, `SEC-33` | `02`, `03`, `04` |
| **`API5:2023` Broken Function Level Authorization (BFLA)** | `SEC-03`, `SEC-18`, `SEC-23`, `SEC-36` | `01`, `03` |
| **`API6:2023` Unrestricted Access to Sensitive Business Flows** | `SEC-13`, `SEC-14`, `SEC-24`, `SEC-25` | `01`, `03` |
| **`API7:2023` Server Side Request Forgery (SSRF)** | `SEC-08` | `02`, `stacks/*.md` |
| **`API8:2023` Security Misconfiguration** | `SEC-11`, `SEC-15`, `SEC-29`, `SEC-31`, `SEC-34`, `SEC-35` | `03`, `06` |
| **`API9:2023` Improper Inventory Management** | `SEC-14`, `SEC-15`, `SEC-27`, `SEC-32` | `02`, `05` |
| **`API10:2023` Unsafe Consumption of APIs** | `SEC-04`, `SEC-08`, `SEC-27`, `SEC-33`, `SEC-01`, `WEB-01` | `02` |

### MITRE 2026 CWE Top 25 Mapping (`#1`–`#25`, KEV + EPSS Weighted)

All 25 ranked weaknesses from the **2026 CWE Top 25** (first edition incorporating **CISA KEV** active exploitation counts and **EPSS** likelihood alongside CVE prevalence/severity — 20 Web/App + 5 Memory-Safety, adding `CWE-287`, `CWE-288`, `CWE-269`, `CWE-693`, and `CWE-98`) map directly to `sevia-web-security` rules and patched native runtimes *(prior 2025 entries `CWE-352` CSRF, `CWE-639` IDOR, `CWE-770` Resource Exhaustion, `CWE-476` NULL Deref, and `CWE-120` Classic Buffer Overflow remain enforced by `WEB-04`, `SEC-03`, `SEC-14`/`SEC-27`, and `SEC-12`)*:

| Rank(s) | CWE ID(s) | Weakness Class | Governing `sevia-web-security` Rules & Packs |
| :---: | :--- | :--- | :--- |
| **#1** | `CWE-79` | Cross-site Scripting (XSS) | `WEB-01`, `WEB-03`, `SEC-01`, `SEC-09` (`06`, `02`) |
| **#2, #6, #24** | `CWE-78`, `CWE-94`, `CWE-77` | OS Command, Code & Generic Command Injection | `SEC-01`, `SEC-09`, `SEC-10` (`02`, `04`) |
| **#3** | `CWE-89` | SQL Injection | `SEC-01`, `SEC-22` (`02`, `stacks/*.md`) |
| **#4, #14, #17** | `CWE-306`, `CWE-287`, `CWE-288` | Missing/Improper Auth & Alternate-Path Auth Bypass | `SEC-05`, `SEC-06`, `SEC-14`, `SEC-15`, `SEC-17`, `SEC-26`, `SEC-37` (`01`, `03`, `stacks/*.md`) |
| **#5, #10, #18, #22** | `CWE-284`, `CWE-862`, `CWE-269`, `CWE-863` | Access Control, Missing/Incorrect Authz & Privilege Mgmt | `SEC-03`, `SEC-10`, `SEC-18`, `SEC-23`, `SEC-31`, `SEC-34`, `SEC-36`, `SEC-37` (`01`, `02`, `03`, `04`) |
| **#7, #25** | `CWE-22`, `CWE-98` | Path Traversal (Zip Slip / proxy `alias`) & PHP File Inclusion | `SEC-01`, `SEC-09`, `SEC-15` (`02`, `03`, `stacks/php.md`, `stacks/rust.md`) |
| **#8** | `CWE-502` | Deserialization of Untrusted Data | `SEC-01`, `SEC-04`, `SEC-12` (`02`, `stacks/*.md`) |
| **#11** | `CWE-20` | Improper Input Validation | `SEC-04`, `SEC-13`, `SEC-16`, `SEC-22` (`01`, `02`, `03`) |
| **#13** | `CWE-918` | Server-Side Request Forgery (SSRF) | `SEC-08` (`02`, `stacks/*.md`) |
| **#15** | `CWE-434` | Unrestricted Upload of File with Dangerous Type | `SEC-09`, `SEC-16` (`02`) |
| **#21** | `CWE-200` | Exposure of Sensitive Information | `SEC-11`, `SEC-35`, `WEB-07` (`02`, `03`, `06`) |
| **#23** | `CWE-693` | Protection Mechanism Failure (Fail-Open / Disabled Controls) | `SEC-08`, `SEC-34`, `WEB-01`, `WEB-03`, `WEB-04` (`03`, `06`) |
| **#9, #12, #16, #19, #20** | `CWE-416`, `CWE-787`, `CWE-122`, `CWE-121`, `CWE-125` | Native Memory Safety (UAF, OOB Write/Read, Heap/Stack Overflows) | `SEC-12`, `SEC-32`, `SEC-34` (patched native runtimes/parsers in `baselines.json`), `stacks/rust.md` (`unsafe` soundness & checked `rkyv`) |

### NIST SSDF Engineering Mapping (`SP 800-218 v1.1` Final & `SP 800-218A` GenAI Final)

Scoped strictly to coding-agent-executable engineering practices (`PS`/`PW`/`RV` + `SP 800-218A`; organizational/HR `PO.*` governance is excluded). *(Note: `NIST SP 800-218 Rev. 1` / SSDF `v1.2` is tracked as an Initial Public Draft and re-verified on release.)*

| NIST SSDF Practice | Engineering Scope | Governing `sevia-web-security` Controls |
| :--- | :--- | :--- |
| **`PS.1` / `PS.2` / `PS.3`** *(Protect Software)* | Protected branch/tag controls (`SLSA Source`), verifiable artifact digests, signed provenance & SBOMs | `SEC-32` (`05`: SHA-pinned Actions, OIDC, SLSA `v1.2`, CycloneDX/SPDX, `gh attestation verify`) |
| **`PW.4` / `PW.5` / `PW.6`** *(Reuse, Code & Build)* | Vetted libraries (`baselines.json` + live lockfile audits), secure coding rules, hardened container/CI builds | `SEC-01`–`SEC-37`, `WEB-01`–`WEB-07`, `SEC-12`, `SEC-31`, `SEC-32` (`01`–`06`, `stacks/*.md`) |
| **`PW.7` / `PW.8` / `PW.9`** *(Review, Test & Defaults)* | Structured `after` mode 2-pass audit + falsification (`audit-guard.cjs`), negative **Security TDD**, fail-closed defaults | `after` mode, Security TDD (`references/security-tdd.md`), `SEC-31`, `SEC-34` (`03`) |
| **`RV.1` / `RV.2` / `RV.3`** *(Respond to Vulns)* | Continuous live lockfile audits, SBOM + **OpenVEX** impact triage, **3-Gate Rollout** + exploit regression tests | `SEC-12`, `SEC-32` (`05`: 3-Gate Rollout, OpenVEX, `references/security-tdd.md`) |
| **`SP 800-218A`** *(GenAI & Foundation Models)* | RAG/memory provenance & poisoning defense, AI/MCP tool pinning, output sanitization, sandboxed execution | `SEC-10`, `SEC-12`, `SEC-19`, `SEC-27`, `SEC-31`, `WEB-01` (`04-ai-llm-mcp-agentic.md`) |
