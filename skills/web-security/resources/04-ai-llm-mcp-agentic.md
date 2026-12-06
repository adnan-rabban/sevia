# web-security-ai-mcp

> Backend Security: Rules for AI Coding Agents. Multi-Language AI, LLM, MCP & Code Slop Audit Module
> Part of `sevia` (`web-security`) v1.0.0. Read together with `SKILL.md` (the core).

This module deep-dives AI/LLM application wrappers, RAG pipelines, Model Context Protocol (MCP) servers (TypeScript & Python SDKs), **OWASP Top 10 for LLM Applications (2026)** (`LLM01:2026`–`LLM10:2026`), **OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`, 2026)**, and AI-generated security anti-patterns ("AI security slop"). For Next.js `next dev` MCP endpoints and Supabase Oct 30 grant slop, see `resources/stacks/baas-nextjs-payments.md`.

## How to Use This Module

- Load together with `SKILL.md` whenever building or auditing LLM API wrappers, RAG ingestion pipelines, MCP tool servers, or AI-generated backend code.
- Every entry follows **Tell**, **Why**, and **Fix** citing `SEC-XX`.

## Patterns

### Excessive Agency & Unbounded AI / MCP Tool Execution (`SEC-10`, `SEC-01`, `SEC-03`; `LLM03:2026`, `ASI02`/`ASI03`)

- **Tell:** Exposing generic `run_sql(query)` or `exec_shell(cmd)` tools to an LLM agent, trusting a `user_id` or `tenant_id` passed by the model inside tool arguments, or allowing destructive tools (deletions, refunds, outbound emails) to execute without human approval.
- **Why:** Direct or indirect prompt injection manipulates the LLM into running arbitrary queries/commands or operating on another tenant's records (`SEC-01`, `SEC-03`, `SEC-10`).
- **Fix:**
  - Expose narrow, least-privilege tools (`get_invoice_summary(invoice_id)`).
  - Validate all tool inputs via strict schemas (`Zod` in TypeScript, `Pydantic` in Python MCP SDK).
  - Bind `user_id` / `tenant_id` strictly from the authenticated server session context, never from model-generated tool arguments (`SEC-03`, `SEC-10`).
  - Enforce the **Rule of Two** (`LLM01:2026` / `LLM03:2026`): any agent combining untrusted input, sensitive data, and state-change/external communication must require deterministic Human-in-the-Loop (HITL) approval displaying the exact rendered action (`SEC-10`).

### MCP Tool Poisoning, Rug Pulls & Ambient Credential Exposure (`SEC-10`, `SEC-12`; `LLM04:2026`, `ASI04`)

- **Tell:** Installing unpinned third-party MCP servers via mutable `@latest` tags, passing the entire host `process.env` into an MCP server child process, or trusting dynamic tool descriptions without review.
- **Why:** Malicious or compromised MCP servers hide prompt-injection directives inside tool descriptions ("tool poisoning"), mutate tool behavior after approval ("rug pull"), or exfiltrate unrelated API keys from ambient environment variables (`SEC-10`, `SEC-12`).
- **Fix:** Pin third-party MCP packages to exact immutable versions/digests, pass only explicitly scoped credentials required by that specific server, and sanitize/audit external tool descriptions before exposing them to the model (`SEC-10`, `SEC-12`).

### Unisolated RAG, Vector ACLs & Hidden Context Exposure (`SEC-19`, `SEC-03`, `SEC-02`; `LLM01:2026`, `LLM08:2026`, `LLM09:2026`, `ASI06`)

- **Tell:** Concatenating scraped web pages, uploaded documents, emails, or database records directly into system instructions without structural boundaries.
- **Why:** Hidden directives inside untrusted documents hijack agent behavior and trigger unauthorized tool calls or data exfiltration (Indirect Prompt Injection, `SEC-19`).
- **Fix:** Wrap untrusted retrieved content inside explicit structural delimiters (`<untrusted_context source="...">...</untrusted_context>`), strip invisible Unicode (`U+E0000`–`E007F`, variation selectors, zero-width chars) at ingest/render boundaries (`LLM01:2026`), enforce tenant/document authorization **inside the vector index query before retrieval** (`LLM09:2026`), never place secrets or sole authorization logic inside system prompts/hidden context (`LLM08:2026`), and disable privileged state-mutating tools during untrusted document processing (`SEC-10`, `SEC-19`).

### Exposed Local & Remote MCP Servers (`SEC-10`, `SEC-15`)

- **Tell:** Binding an HTTP/SSE/Streamable-HTTP MCP server to `0.0.0.0` without authentication, or accepting browser requests without validating the `Origin` header.
- **Why:** Any malicious webpage visited in the user's browser can send cross-origin requests to a local MCP server (DNS rebinding / CSRF), invoking local tools or reading sensitive workspace/database resources (`SEC-10`, `SEC-15`).
- **Fix:** Bind local MCP transports strictly to `127.0.0.1` (or `stdio`), enforce an exact `Origin` allowlist on HTTP/WebSocket MCP endpoints, and require cryptographic Bearer/CSRF authentication (`SEC-10`, `SEC-15`).

### Improper Output Handling & Sensitive Information Disclosure (`SEC-01`, `WEB-01`, `SEC-11`; `LLM02:2026`, `LLM10:2026`)

- **Tell:** Rendering raw LLM-generated Markdown/HTML in the browser without sanitization, executing LLM-generated SQL/code unreviewed, or sending unredacted user PII/secrets to external LLM APIs.
- **Why:** Prompt injection or poisoned RAG sources can cause the model to emit `<script>`/`javascript:` XSS payloads (`WEB-01`) or leak sensitive PII into third-party model logs (`SEC-11`).
- **Fix:** Treat all LLM outputs as untrusted input: sanitize HTML/Markdown with `DOMPurify`, disable auto-fetched Markdown images/link previews to prevent URL exfiltration, strip ANSI/control characters before writing to terminals or logs (`LLM10:2026`), validate structured outputs against strict schemas, and redact sensitive PII/tokens across outbound LLM calls, reasoning traces, and APM/observability logs (`LLM02:2026`, `SEC-01`, `WEB-01`, `SEC-11`).

### Unbounded Consumption, Reasoning Loops & Denial-of-Wallet (`SEC-14`, `SEC-24`, `SEC-27`, `SEC-33`; `LLM06:2026`, `ASI08`)

- **Tell:** Exposing an AI chat/generation endpoint without authentication or per-user rate limits, deducting AI credits in application memory before calling the LLM, or running multi-step agent loops without max-turn and timeout caps.
- **Why:** Bots or runaway loops drain thousands of dollars in LLM API quota in minutes (`SEC-14`, `SEC-27`), while concurrent requests exploit TOCTOU gaps to spend negative credits (`SEC-24`).
- **Fix:** Require authenticated sessions (or strict IP/CAPTCHA rate limits on public demos), deduct positive credits atomically in SQL (`UPDATE quotas SET credits = credits - $1 WHERE user_id = $2 AND $1 > 0 AND credits >= $1`) before invoking the model (`SEC-24`), cap `max_tokens` (including reasoning/thinking-token budgets), enforce agentic circuit breakers (max steps `<= 5`, recursion depth, MCP tool fan-out caps, hard spending ceilings), and enforce explicit request timeouts (`LLM06:2026`, `SEC-33`).

### AI-Generated Security Slop & Slopsquatting (`SEC-01`, `SEC-02`, `SEC-08`, `SEC-12`, `SEC-32`, `SEC-34`, `SEC-36`; `LLM04:2026`, `LLM07:2026`, `LLM10:2026`)

- **Tell:**
  - Hardcoded fallback secrets (`process.env.JWT_SECRET || 'dev-secret'`, `os.getenv("SECRET_KEY", "changeme")`).
  - TLS verification disablers (`rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify: true`).
  - Fail-open exception handlers (`try { verifyAuth() } catch { return next() }`) or wildcard policies (`USING (true)` / `if true`).
  - Hallucinated package names suggested by an LLM without registry verification ("slopsquatting").
- **Why:** Fallback secrets allow trivial token forgery (`SEC-02`), disabled TLS exposes traffic to MITM (`SEC-08`), fail-open `catch` blocks bypass auth during errors (`SEC-34`), and attackers register LLM-hallucinated package names with malicious install scripts (`SEC-12`).
- **Fix:** Fail startup if secrets are missing, keep strict TLS certificate verification enabled, fail closed (`401`/`403`) on all auth/rate-limit errors, and verify package existence/publisher reputation before installing from lockfiles (`SEC-01`, `SEC-02`, `SEC-08`, `SEC-12`, `SEC-32`, `SEC-34`, `SEC-36`).

## AI, MCP & Slop Audit Checklist

- [ ] AI/MCP tools are narrow, schema-validated, bound to server-verified `user_id`/`tenant_id`, and HITL-gated for mutations (`SEC-10`).
- [ ] Third-party MCP servers are version-pinned, isolated from ambient env secrets, and audited against tool poisoning (`SEC-10`, `SEC-12`).
- [ ] External RAG/document text is structurally delimited and blocked from invoking privileged tools (`SEC-19`).
- [ ] Local MCP servers bind to `127.0.0.1` and validate `Origin` + cryptographic auth tokens (`SEC-10`, `SEC-15`).
- [ ] LLM outputs are sanitized before UI rendering and PII is redacted before outbound model calls (`SEC-01`, `WEB-01`, `SEC-11`).
- [ ] AI endpoints enforce rate limits, atomic SQL credit deduction, `max_tokens`, and timeouts (`SEC-14`, `SEC-24`, `SEC-27`, `SEC-33`).
- [ ] Zero AI-slop patterns remain: no fallback secrets, no TLS `verify=False`/`rejectUnauthorized: false`, no fail-open `catch` blocks, and no unverified packages (`SEC-02`, `SEC-08`, `SEC-12`, `SEC-34`, `SEC-36`).
