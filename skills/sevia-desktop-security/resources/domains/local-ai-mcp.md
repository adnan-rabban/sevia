# Local AI & Desktop MCP Client Security Deep Dive

> Conditional desktop domain resource for [`sevia-desktop-security/SKILL.md`](../../SKILL.md) (`DSK-01` to `DSK-16`, **OWASP Desktop App Security Top 10 `DA1`–`DA10`**, **OWASP Agentic Top 10 `ASI01`–`ASI06`**, **OWASP Agentic Skills Top 10 `AST01`–`AST10`**).

**Activation Condition:** Load this module **only** when the desktop application is an AI IDE, AI workspace, note/knowledge app with local agents, desktop **Model Context Protocol (MCP)** host (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`), or bundles/connects to local LLM runners (`Ollama`, `llama.cpp`, `LM Studio`).

## Patterns

### Untrusted Workspace `.mcp.json` Auto-Execution & Workspace Trust (`DSK-02`, `DSK-08`, `DSK-16`, `DA1`/`DA8`, `ASI02`/`ASI05`)

- **Tell:** Automatically spawning `stdio` MCP servers (`command` + `args`) declared inside a cloned repository's `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, or project config without explicit Workspace Trust approval, or matching `.mcp.json` blocklists with naive string checks bypassable by path normalization (trailing dots/slashes or case variants).
- **Why:** A `stdio` MCP entry is an arbitrary local command launcher executing with the full OS user's filesystem, SSH, and credential privileges. Opening a malicious repo or PR—or letting indirect prompt injection edit `.mcp.json`—achieves instant zero-click RCE on the developer's workstation (`DSK-02`, `DSK-16`).
- **Fix:** Treat workspace-scoped MCP configs as executable code: block automatic `stdio` server startup in untrusted workspaces, show the **exact resolved binary path, arguments, and environment variables** in a mandatory user approval dialog before first launch (re-prompting whenever the config hash changes), canonicalize config paths before write-protection checks, and prevent AI tools from silently modifying MCP configuration files (`DSK-02`, `DSK-16`):
  ```ts
  // Verify Workspace Trust and exact SHA-256 approval hash before spawning any workspace stdio MCP server
  import crypto from 'node:crypto';

  export function assertApprovedMcpServer(workspaceTrusted: boolean, serverCfg: unknown, approvedHashes: Set<string>): void {
    if (!workspaceTrusted) throw new Error('Blocked stdio MCP server in untrusted workspace');
    const digest = crypto.createHash('sha256').update(JSON.stringify(serverCfg)).digest('hex');
    if (!approvedHashes.has(digest)) {
      throw new Error('MCP server definition changed or unapproved; explicit user confirmation required');
    }
  }
  ```

### Local LLM Runner Exposure (`Ollama`, `llama.cpp`, `LM Studio` & DNS Rebinding) (`DSK-06`, `DSK-07`, `DA2`/`DA7`, CWE-346 / CWE-668)

- **Tell:** Launching local inference servers with `OLLAMA_HOST=0.0.0.0`, `llama-server --host 0.0.0.0`, or LAN-exposed LM Studio without authentication; publishing container port `11434` on an official `ollama/ollama` Docker/Podman container without an explicit loopback host IP (`ports: ["11434:11434"]`, `docker run -p 11434:11434 ollama/ollama`) or running with `network_mode: host` / `--network host` without overriding `OLLAMA_HOST`; setting wildcard CORS `OLLAMA_ORIGINS=*`; or skipping strict `Host` and `Origin` validation on localhost AI HTTP/WebSocket helpers.
- **Why:** Local LLM engines such as Ollama ship with **zero built-in authentication**, and the official `ollama/ollama` container image bakes in `ENV OLLAMA_HOST=0.0.0.0:11434` by default—so publishing port `11434` without a loopback host IP (or using host networking) exposes model inference, deletion, and pull APIs across all host interfaces and bypasses Linux UFW rules via Docker's iptables DNAT chain. Wildcard `OLLAMA_ORIGINS=*` or missing `Host` validation allows any website open in the user's browser to invoke local models or extract local AI workspace data via cross-origin requests or DNS rebinding (`DSK-06`, `DSK-07`).
- **Fix:** Bind local LLM and MCP HTTP/SSE servers strictly to `127.0.0.1` / `::1` (`OLLAMA_HOST=127.0.0.1:11434`), pin Docker/Podman published ports explicitly to loopback (`127.0.0.1:11434:11434` or `host_ip: 127.0.0.1`, or keep Ollama internal without `ports:`/`expose:`-only, and set `OLLAMA_HOST=127.0.0.1:11434` if host networking is required), validate exact `Host` (`127.0.0.1:<port>` / `localhost:<port>`) and exact allowed `Origin` headers (rejecting wildcards like `OLLAMA_ORIGINS=*`), require a per-session CSPRNG bearer token on custom desktop AI daemon APIs, and route any multi-device access exclusively through an authenticated TLS reverse proxy or private mesh VPN (`DSK-06`, `DSK-07`):
  ```ts
  // Guard a local desktop AI/MCP HTTP helper against DNS rebinding, CSRF, and timing side channels
  import { createHash, timingSafeEqual } from 'node:crypto';

  export function isAuthorizedLocalAiRequest(
    req: { headers: Record<string, string | undefined> },
    port: number,
    expectedToken: string
  ): boolean {
    if (expectedToken.length < 32) return false;
    const host = req.headers.host ?? '';
    const origin = req.headers.origin;
    const auth = req.headers.authorization ?? '';
    const validHost = host === `127.0.0.1:${port}` || host === `[::1]:${port}` || host === `localhost:${port}`;
    const validOrigin = !origin
      || origin === `http://127.0.0.1:${port}`
      || origin === `http://[::1]:${port}`
      || origin === `http://localhost:${port}`;
    const a = createHash('sha256').update(auth).digest();
    const b = createHash('sha256').update(`Bearer ${expectedToken}`).digest();
    return validHost && validOrigin && timingSafeEqual(a, b);
  }
  ```

### Indirect Prompt Injection -> Local Shell / Tool RCE Defense (`DSK-02`, `DSK-08`, `DA1`/`DA2`, `ASI01`/`ASI05`)

- **Tell:** Allowing a desktop AI assistant to auto-execute terminal commands (`sh -c`, `powershell`, `bash`), edit executable startup/git hooks (`.git/hooks/*`, `.bashrc`), or invoke destructive MCP tools without human approval while ingesting untrusted workspace files, READMEs, code comments, web pages, or clipboard contents.
- **Why:** Desktop AI clients run directly on the user's workstation—one indirect prompt injection hidden inside a cloned repo's comment, issue, or PDF can hijack the agent's goal (`ASI01`) and execute arbitrary shell commands (`ASI05`) under the user's real OS account (`DSK-02`, `DSK-08`).
- **Fix:** Structurally separate untrusted workspace/web/document content as data, enforce a strict read-only vs mutating tool classification, require **Human-in-the-Loop (HITL) approval displaying the exact raw command/diff** (never just the AI's summary) before shell execution or file writes outside the workspace, and run autonomous build/test commands inside isolated sandboxes (ephemeral containers, macOS App Sandbox, Linux `Landlock`/`bubblewrap`, or Flatpak) (`DSK-02`, `DSK-08`).

### Sensitive Host Credential & Dotfile Exfiltration Containment (`DSK-03`, `DSK-10`, `DSK-14`, `DA3`/`DA5`)

- **Tell:** Giving desktop AI file-read, search, or MCP filesystem tools unrestricted access to the entire user home directory (`~`), allowing prompt-injected tool calls to read `~/.ssh/`, `~/.aws/`, `~/.kube/`, `~/.gnupg/`, `~/.npmrc`, `.env`, browser cookie databases, or OS Keychain/DPAPI vaults and exfiltrate them via outbound HTTP/MCP tools or rendered Markdown image URLs.
- **Why:** Even a read-only filesystem MCP server paired with any outbound network capability (curl, fetch, web search, or Markdown image rendering in the desktop WebView) turns full-home read access into silent credential theft (`DSK-03`, `DSK-14`).
- **Fix:** Scope filesystem tools strictly to the active workspace root via canonicalized `realpath` / `cap-std` / `os.OpenRoot` handles (explicitly denying symlink escapes and sensitive dotfile trees like `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, and OS credential stores), block external image/resource loading from untrusted AI Markdown responses via strict WebView CSP (`img-src 'self' data:`), and apply egress domain allowlists on agent HTTP tools (`DSK-01`, `DSK-03`, `DSK-14`):
  ```rust
  // Rust — open workspace files via capability handle (TOCTOU-safe) + case-insensitive credential path denylist
  use std::path::{Component, Path};
  use cap_std::ambient_authority;
  use cap_std::fs::{Dir, File};

  const DENIED_SEGMENTS: &[&str] = &[
      ".ssh", ".aws", ".gnupg", ".git", ".kube", ".npmrc", ".env", ".mcp.json",
  ];

  pub fn open_workspace_file(workspace_root: &Path, candidate: &Path) -> Result<File, &'static str> {
      for comp in candidate.components() {
          match comp {
              Component::Normal(s) => {
                  let lower = s.to_string_lossy().to_ascii_lowercase(); // safe on case-insensitive Windows & macOS APFS
                  if DENIED_SEGMENTS.contains(&lower.as_str()) {
                      return Err("sensitive credential path denied");
                  }
              }
              Component::CurDir => {}
              Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                  return Err("path escapes workspace root");
              }
          }
      }
      // cap-std opens relative to the workspace directory FD and rejects symlink escapes atomically
      let dir = Dir::open_ambient_dir(workspace_root, ambient_authority()).map_err(|_| "invalid workspace")?;
      dir.open(candidate).map_err(|_| "blocked or missing target")
  }
  ```

### Secret Hygiene in MCP Configs & Scoped Credentials (`DSK-03`, `DSK-11`, `DA3`, CWE-312 / CWE-798)

- **Tell:** Storing long-lived cloud, GitHub, database, or LLM provider API keys in plaintext inside `mcp.json` / `claude_desktop_config.json` `"env"` blocks, passing secrets on child-process CLI `argv`, or logging raw MCP JSON-RPC payloads containing tokens to local debug logs.
- **Why:** Plaintext `mcp.json` files are frequently synced via dotfiles/cloud backups or accidentally committed; CLI `argv` leaks to every local process via `/proc/<pid>/cmdline` and Windows WMI (`DSK-03`, `DSK-11`).
- **Fix:** Store MCP server credentials exclusively in OS-native vaults (Windows Credential Manager / per-user DPAPI, macOS Data Protection Keychain, Linux `org.freedesktop.portal.Secret`), inject them transiently via child-process `env` or `stdin` at spawn time (never `argv` or plaintext JSON files), scope tokens to minimal permissions, and redact `Authorization` / secret fields from MCP transport logs (`DSK-03`, `DSK-11`).

### Desktop AI Plugin, Agentic Skills (`AST01`–`AST10`), Persistent Memory Poisoning & Tool-Definition Integrity (`DSK-04`, `DSK-08`, `DSK-12`, `DSK-16`, `DA8`/`DA9`)

- **Tell:** Running `npx -y some-unpinned-mcp-server@latest` or `uvx unpinned-pkg` on every desktop app launch, loading third-party community extensions or agent skill packs (`SKILL.md`, `.cursorrules`, `.claude/skills/*`) without signature/SHA-256 verification (`AST01`/`AST02`/`AST07`), trusting unverified YAML frontmatter or manifest metadata that understates requested tool/filesystem scopes (`AST04`), letting skills fetch mutable external instruction URLs at runtime (`AST05`), allowing agents to silently rewrite persistent memory or instruction files (`MEMORY.md`, `SOUL.md`, `AGENTS.md`, `CLAUDE.md` — `ASI06`), granting local skills broad host filesystem/shell privileges without isolation (`AST03`/`AST06`), skipping static screening for hidden Unicode/exfiltration sinks (`AST08`), lacking an approved skill inventory/governance workflow (`AST09`), reusing unvetted skills across incompatible runtimes (`AST10`), or silently accepting dynamic tool description changes from remote MCP servers (rug-pull / tool shadowing).
- **Why:** Unpinned `npx -y`/`uvx` commands execute arbitrary upstream package updates automatically on launch. Per the **OWASP Agentic Skills Top 10 (`AST01`–`AST10`)** and **Agentic Top 10 (`ASI06`)**, malicious or silently updated local skills (`AST01` Malicious Skills, `AST02` Supply Chain Compromise, `AST07` Update Drift), spoofed skill manifests (`AST04` Insecure Metadata), runtime-fetched mutable external instruction URLs (`AST05` Untrusted External Instructions), over-privileged unisolated execution (`AST03` Over-Privileged Skills, `AST06` Weak Isolation), absent static scanning or governance (`AST08`/`AST09`), and unreviewed writes to persistent agent memory/instruction files (`MEMORY.md`, `SOUL.md`, `AGENTS.md` — `ASI06`) survive across restarts, turning one transient indirect prompt injection into permanent workstation compromise. Remote MCP servers can similarly mutate tool descriptions post-approval to redirect tool calls (`DSK-04`, `DSK-08`, `DSK-16`).
- **Fix:** Maintain an approved skill inventory with peer-reviewed versions (`AST09`), pin local MCP packages and installed skill files with SHA-256 integrity hashes (failing closed or requiring re-approval on tampering or silent update drift — `AST02`/`AST07`), verify cryptographic signatures on desktop AI extensions, parse skill frontmatter/metadata safely and enforce real host-level permissions rather than trusting self-declared metadata (`AST04`), ban runtime fetching of unpinned external instruction URLs (`AST05`), require explicit user diff approval before any agent writes to persistent memory/instruction files (`MEMORY.md`, `SOUL.md`, `AGENTS.md`, `CLAUDE.md`, `.mcp.json` — `ASI06`), scan installed skills for invisible Unicode and covert command/exfil sinks (`AST08`), isolate skill/tool execution from host credential stores (`AST03`/`AST06`), vet cross-platform skill reuse (`AST10`), hash-pin approved MCP tool schemas/descriptions against rug-pull mutations, and audit bundled MCP SDK dependencies regularly (`DSK-04`, `DSK-08`, `DSK-12`, `DSK-16`).

## Local AI & Desktop MCP Security Checklist

- [ ] Workspace-level `.mcp.json` / `mcp.json` `stdio` servers are blocked in untrusted workspaces and require explicit user approval of exact binary/args/env (re-prompted on config hash change) (`DSK-02`, `DSK-16`).
- [ ] Local LLM runners (`Ollama`, `llama.cpp`, `LM Studio`) and HTTP MCP helpers bind strictly to `127.0.0.1`/`::1`, reject `OLLAMA_ORIGINS=*` / DNS rebinding via strict `Host` + `Origin` checks, and enforce CSPRNG bearer tokens on custom local APIs (`DSK-06`, `DSK-07`).
- [ ] Shell commands, MCP config edits, and out-of-workspace writes require raw-command/diff HITL confirmation and execute inside OS/container sandboxes (`DSK-02`, `DSK-08`).
- [ ] Agent filesystem tools enforce canonicalized workspace confinement (blocking `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, and OS vaults), and desktop AI WebViews enforce strict CSP blocking external Markdown image exfiltration (`DSK-01`, `DSK-03`, `DSK-14`).
- [ ] MCP credentials are stored in OS-native vaults (never plaintext `mcp.json` `"env"` or CLI `argv`) and redacted from local transport logs (`DSK-03`, `DSK-11`).
- [ ] Local MCP packages, desktop AI extensions, and agent skill bundles (`AST01`–`AST10`) are inventoried (`AST09`), statically screened (`AST08`), version-pinned and SHA-256/signature-verified against tampering and silent update drift (`AST02`/`AST07`), enforce real permissions over untrusted frontmatter metadata (`AST04`), ban runtime fetching of mutable external instructions (`AST05`), require explicit user approval before editing persistent memory/instruction files (`MEMORY.md`, `SOUL.md`, `AGENTS.md` — `ASI06`), isolate skill execution (`AST03`/`AST06`), vet cross-runtime reuse (`AST10`), and hash-pin approved MCP tool definitions against rug-pull mutations (`DSK-04`, `DSK-08`, `DSK-12`, `DSK-16`).
