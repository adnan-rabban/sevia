# Windows Desktop Security Deep Dive (Windows 11 Baseline)

> Platform OS resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets Windows (`.wixproj`, `.nsi`, `*.manifest`, Win32/WPF/WinUI/.NET, Windows installer/signing configs, or a Windows-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks.

## 0. Target OS Baseline

Target **Windows 11** as the primary baseline. **Windows 10 (22H2) reached standard End of Support on October 14, 2025** (ongoing patches require paid Commercial/Consumer ESU enrollment through 2027). Do not rely on legacy Windows 10 assumptions; enforce Authenticode signing, least-privilege per-user installs, and hardened DLL/IPC boundaries.

## 1. Credential Storage: DPAPI & Credential Manager (`DSK-03`, `DSK-10`)

- **Never Use Machine-Scoped DPAPI for User Secrets:** When encrypting tokens or local DB keys via Windows DPAPI (`CryptProtectData` / .NET `ProtectedData.Protect`), always use **per-user scope** (`DataProtectionScope.CurrentUser` / omit `CRYPTPROTECT_LOCAL_MACHINE`). Passing `CRYPTPROTECT_LOCAL_MACHINE` lets **any** local user or low-privileged process on the machine decrypt the secret.
- **Vault & ACLs:** Prefer Windows Credential Manager or per-user DPAPI (paired with optional entropy) over plaintext JSON/INI/SQLite under `%APPDATA%` / `%LOCALAPPDATA%`. Enforce user-only NTFS DACLs on local encrypted SQLite/SQLCipher databases and temporary decrypted exports.

## 2. Named Pipes & Local Loopback IPC (`DSK-06`)

- **Block Remote SMB Access on Named Pipes:** Local Windows Named Pipes (`\\.\pipe\<name>`) are reachable over the network via SMB by default when the Server service runs. Always pass **`PIPE_REJECT_REMOTE_CLIENTS`** to `CreateNamedPipe` and attach an explicit user-only DACL/SDDL (never `NULL` / permissive default security descriptors).
- **Local Loopback Servers:** Bind ephemeral OAuth callback or daemon HTTP/WS servers strictly to `127.0.0.1` / `::1` (never `0.0.0.0`), require a per-session CSPRNG bearer token, validate `Origin`/`Host` against DNS rebinding, and close ephemeral listeners immediately after callback.

## 3. Custom URL Protocols, `ShellExecute` & Reserved Device Names (`DSK-02`, `DSK-05`)

- **Deep-Link Argument Smuggling (`myapp://`):** Windows passes the URI as a command-line argument to your binary. Register `"C:\Path\MyApp.exe" -- "%1"` in the Registry so attackers cannot smuggle Chromium or app flags (such as `--gpu-launcher=...`), and parse only the expected URI argument after `--`.
- **Safe External Launch:** Before calling `ShellExecute` / `openExternal`, parse the URL strictly and allow **only** `https:` (and `mailto:` if required); block `file:`, `smb:`, `ms-msdt:`, `search-ms:`, `javascript:`, and UNC paths (`\\attacker\share`).
- **Windows Reserved Device Names (`DSK-02`):** Whenever a desktop app or workspace accepts user-chosen filenames on Windows, reject or prefix reserved DOS/Win32 device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, **including** Unicode superscript variants `COM¹`–`COM³` and `LPT¹`–`LPT³`, case-insensitively with or without file extensions) as well as trailing dots and spaces.

## 4. DLL Hijacking, Installers (`%TEMP%` TOCTOU), Signing & MotW (`DSK-04`, `DSK-08`, `DSK-09`)

- **Safe DLL Search Order:** Call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` or `SetDllDirectory("")` early at startup and load native DLLs via verified absolute paths or `LOAD_LIBRARY_SEARCH_SYSTEM32`—never from the current working directory.
- **Least-Privilege Installs & Installer TOCTOU:** Install into per-user `%LOCALAPPDATA%\Programs\<App>` or ACL-protected `C:\Program Files\<App>`, never world-writable `C:\ProgramData`. In UAC-elevated installers (MSI/WiX/NSIS) or elevated updaters, **never** stage, verify, or execute payloads inside shared `C:\Windows\Temp` or unprivileged user `%TEMP%` (local attackers win `%TEMP%` TOCTOU races or symlink swaps for Local Privilege Escalation). Always quote Windows service and registry executable paths containing spaces.
- **Authenticode Signing & Mark-of-the-Web (MotW):** Sign all release executables, DLLs, and installers with **Windows Authenticode** (supporting Smart App Control / Azure Trusted Signing). When saving or extracting files downloaded from untrusted internet origins, propagate the **`Zone.Identifier` NTFS Alternate Data Stream (`ZoneId=3`)** rather than stripping Mark-of-the-Web protections.
