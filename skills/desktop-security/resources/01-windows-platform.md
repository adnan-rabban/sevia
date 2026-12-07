# Windows Desktop Security Deep Dive (Windows 11 Baseline)

> Platform OS resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets Windows (`.wixproj`, `.nsi`, `*.manifest`, Win32/WPF/WinUI/.NET, Windows installer/signing configs, or a Windows-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks—this file covers Windows OS controls with zero framework duplication.

## Target OS Baseline

Target **Windows 11** as the primary baseline. **Windows 10 (22H2) reached standard End of Support on October 14, 2025** (ongoing patches require paid Commercial/Consumer ESU enrollment through 2027). Prefer least-privilege per-user installs or MSIX / AppContainer isolation, Authenticode signing compatible with Windows 11 Smart App Control, and hardened Win32 DLL/IPC/filesystem boundaries.

## Patterns

### Machine-Scoped DPAPI & Plaintext Local Secrets (`DSK-03`, `DSK-10`)

- **Tell:** Storing OAuth tokens, API keys, or local DB keys in plaintext JSON/INI/SQLite under `%APPDATA%` / `%LOCALAPPDATA%`, or calling Windows DPAPI with `CRYPTPROTECT_LOCAL_MACHINE` (`DataProtectionScope.LocalMachine` in .NET) for user credentials.
- **Why:** Plaintext config files are trivially harvested by info-stealers and other local users. Passing `CRYPTPROTECT_LOCAL_MACHINE` binds encryption to the machine context rather than the user account, allowing **any** local user or low-privileged process on the machine to decrypt the secret via `CryptUnprotectData` (`DSK-03`).
- **Fix:** Use Windows Credential Manager or per-user DPAPI (`DataProtectionScope.CurrentUser` / omit `CRYPTPROTECT_LOCAL_MACHINE`, with app-specific optional entropy), and enforce user-only NTFS DACLs on encrypted local SQLite/SQLCipher stores and temporary decrypted exports (`DSK-03`, `DSK-10`):
  ```csharp
  using System.Security.Cryptography;

  byte[] ProtectUserSecret(byte[] plaintext, byte[] appEntropy) =>
      ProtectedData.Protect(plaintext, appEntropy, DataProtectionScope.CurrentUser);
  ```

### Named Pipe Squatting, Remote SMB Exposure & Client Impersonation (`DSK-06`)

- **Tell:** Creating Windows Named Pipes (`\\.\pipe\<name>`) without `PIPE_REJECT_REMOTE_CLIENTS`, without `FILE_FLAG_FIRST_PIPE_INSTANCE`, or with a `NULL` `SECURITY_ATTRIBUTES` DACL; connecting to a pipe from a client without `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`; or binding local HTTP/WebSocket helper servers to `0.0.0.0`.
- **Why:** Named Pipes are reachable remotely over SMB by default when the Server service is active. Omitting `FILE_FLAG_FIRST_PIPE_INSTANCE` allows a local attacker to *pre-create (squat)* the pipe name and intercept IPC traffic; connecting with default `SecurityImpersonation` allows a compromised or squatted pipe server to impersonate the client's security token (`DSK-06`).
- **Fix:** Pass `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS` with an explicit user-only SDDL DACL on the server, pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on the client `CreateFileW`, and bind any loopback HTTP/WS server strictly to `127.0.0.1` / `::1` with a CSPRNG bearer token and `Origin`/`Host` validation (`DSK-06`):
  ```c
  // Server: block remote SMB clients, prevent pipe squatting, enforce explicit user DACL
  HANDLE pipe = CreateNamedPipeW(
      L"\\\\.\\pipe\\MyAppPrivateIpc",
      PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
      1, 4096, 4096, 0, &userOnlySecurityAttrs);

  // Client: prevent a squatted/compromised server from impersonating the client token
  HANDLE client = CreateFileW(
      L"\\\\.\\pipe\\MyAppPrivateIpc",
      GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
      SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
  ```

### Custom URL Protocol Argument Smuggling & `ShellExecute` / UNC Coercion (`DSK-02`, `DSK-05`)

- **Tell:** Registering custom URI schemes (`myapp://`) as `"C:\Path\MyApp.exe" "%1"` without `--`, or forwarding user/IPC-controlled strings directly into `ShellExecute` / `Process.Start(UseShellExecute = true)` / `openExternal`.
- **Why:** Windows delivers URI payloads via process command-line arguments; without `--`, attackers can smuggle flags (such as `--gpu-launcher=...` or app config overrides). Passing unvalidated targets to `ShellExecute` enables local file execution (`file:`), handler exploits (`ms-msdt:`, `search-ms:`), or outbound SMB NTLM hash coercion via UNC paths (`\\attacker\share`) (`DSK-05`).
- **Fix:** Register protocol handlers with `--` before `"%1"`, parse only the URI argument following `--`, and strictly allowlist `https:` (plus `mailto:` if needed) before launching external URLs (`DSK-05`):
  ```reg
  [HKEY_CURRENT_USER\Software\Classes\myapp\shell\open\command]
  @="\"C:\\Users\\<User>\\AppData\\Local\\Programs\\MyApp\\MyApp.exe\" -- \"%1\""
  ```

### Windows Path Canonicalization, NTFS ADS & Reserved Device Names (`DSK-02`)

- **Tell:** Accepting user-chosen or archive-extracted filenames on Windows by checking only `..` or `/` without screening Windows device names, colons, trailing punctuation, or prefix syntax.
- **Why:** Win32 path parsing routes reserved DOS device names to hardware/null devices regardless of extension (`CON.txt`, `NUL.json`), silently strips trailing dots/spaces (bypassing extension allowlists), interprets `:` as NTFS Alternate Data Streams (`file.txt::$DATA`), treats `C:foo` as a drive-relative path, and bypasses Win32 normalization on `\\?\` extended-length/device paths (`DSK-02`).
- **Fix:** Reject any filename segment containing `:`, control characters, `\\?\` / `\\.\` / UNC prefixes, drive-relative paths (`C:foo`), trailing dots or spaces, or reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, **including** Unicode superscript variants `COM¹`–`COM³` and `LPT¹`–`LPT³`, case-insensitively with or without extensions); canonicalize and verify containment under the base directory (`DSK-02`).

### DLL Search-Order Hijacking, Process Image-Load Policy & COM Hijacking (`DSK-09`, `DSK-16`)

- **Tell:** Calling `LoadLibrary("helper.dll")` without safe search defaults, loading plugins from the current working directory or `%TEMP%`, or activating unregistered/fallback COM objects via `HKCR` without explicit isolation.
- **Why:** Default Win32 DLL search order can load attacker-planted DLLs from writable working directories or remote UNC paths. Similarly, COM resolution checks unprivileged `HKCU\Software\Classes\CLSID\<CLSID>\InprocServer32` before `HKLM`, allowing standard-user persistence or hijack into applications loading that CLSID (`DSK-09`).
- **Fix:** Call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` and enforce `ProcessImageLoadPolicy` (`NoRemoteImages`, `NoLowMandatoryLabelImages`, `PreferSystem32Images`) early at process startup, load native DLLs via verified absolute paths or `LOAD_LIBRARY_SEARCH_SYSTEM32`, avoid dynamic `HKCR`-merged COM lookups when direct APIs or absolute paths suffice, and use MSIX / AppContainer isolation where compatible (`DSK-09`, `DSK-16`):
  ```c
  SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);

  PROCESS_MITIGATION_IMAGE_LOAD_POLICY policy = { 0 };
  policy.NoRemoteImages = 1;
  policy.NoLowMandatoryLabelImages = 1;
  policy.PreferSystem32Images = 1;
  SetProcessMitigationPolicy(ProcessImageLoadPolicy, &policy, sizeof(policy));
  ```

### Elevated Service / Installer Reparse-Point (Junction & Symlink) LPE & Unquoted Paths (`DSK-08`, `DSK-10`)

- **Tell:** Installing into world-writable `C:\ProgramData`, staging or deleting files inside `C:\Windows\Temp` / user `%TEMP%` / `%LOCALAPPDATA%` directly from a `SYSTEM` Windows Service or UAC-elevated installer (MSI/WiX/NSIS) using path strings, or leaving spaces unquoted in Windows Service `ImagePath` / Run registry keys.
- **Why:** Standard users can create NTFS directory junctions or symlinks in user-writable folders. When a `SYSTEM` service or elevated updater opens, writes, or deletes paths without `FILE_FLAG_OPEN_REPARSE_POINT`, attackers win TOCTOU races to redirect writes or trigger **arbitrary file deletion** in `System32` for Local Privilege Escalation (classic Project Zero Windows LPE class). Unquoted service paths with spaces allow binary planting (`C:\Program.exe`) (`DSK-08`).
- **Fix:** Install into per-user `%LOCALAPPDATA%\Programs\<App>` or ACL-protected `C:\Program Files\<App>`, never stage elevated payloads in `%TEMP%` or `C:\Windows\Temp`, and quote all service/registry executable paths. When an elevated service must touch user-writable directories, impersonate the target user (`ImpersonateLoggedOnUser`), open handles with `FILE_FLAG_OPEN_REPARSE_POINT` (checking `FileAttributeTagInformation` to reject reparse points), perform handle-based operations, and lock down service log/cache DACLs (`DSK-08`, `DSK-10`).

### Command-Line Secret Exposure, Authenticode Signing & Mark-of-the-Web (`DSK-04`, `DSK-11`)

- **Tell:** Passing API keys, passwords, or bearer tokens to helper binaries via CLI flags (`helper.exe --token=SECRET`), shipping unsigned Windows binaries/DLLs/installers, or stripping `Zone.Identifier` when saving/extracting downloaded files.
- **Why:** Process command lines (`Win32_Process.CommandLine`) are readable by other processes via WMI, ETW, and diagnostic tools, exposing secrets in plaintext (`DSK-11`). Unsigned executables fail Windows 11 **Smart App Control** and cannot be verified via `WinVerifyTrust`; stripping Mark-of-the-Web (`Zone.Identifier`) bypasses SmartScreen and Office Protected View for downloaded payloads (`DSK-04`).
- **Fix:** Pass secrets to helper processes via stdin, a protected Named Pipe, or DPAPI/Credential Manager—never CLI arguments (`DSK-11`). Sign all release EXEs, DLLs, and installers with **Windows Authenticode** (e.g., **Azure Artifact Signing** / Microsoft Trusted Root CA) and verify updater signatures via `WinVerifyTrust`; propagate the NTFS `Zone.Identifier` ADS (`[ZoneTransfer]\r\nZoneId=3`) when saving or extracting untrusted internet downloads (`DSK-04`).

## Windows Desktop Security Checklist

- [ ] User secrets use Windows Credential Manager or per-user DPAPI (`DataProtectionScope.CurrentUser`), never `CRYPTPROTECT_LOCAL_MACHINE` or plaintext files under `%APPDATA%` (`DSK-03`, `DSK-10`).
- [ ] Named Pipes set `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and an explicit user-only SDDL DACL; clients pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`; loopback servers bind only `127.0.0.1`/`::1` (`DSK-06`).
- [ ] Custom URI handlers register `"..." -- "%1"` and external launches allowlist `https:` only (blocking `file:`, `smb:`, `ms-msdt:`, `search-ms:`, UNC paths) (`DSK-05`).
- [ ] User-supplied filenames reject NTFS ADS (`:`), `\\?\`, drive-relative paths (`C:foo`), trailing dots/spaces, and reserved device names including `COM¹`–`COM³` / `LPT¹`–`LPT³` (`DSK-02`).
- [ ] Process startup calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` and `SetProcessMitigationPolicy(ProcessImageLoadPolicy)` (`NoRemoteImages`, `NoLowMandatoryLabelImages`, `PreferSystem32Images`), avoiding untrusted `HKCU` COM fallbacks (`DSK-09`).
- [ ] Elevated installers/services never operate as `SYSTEM` in `%TEMP%`/`C:\Windows\Temp`/user-writable dirs without `FILE_FLAG_OPEN_REPARSE_POINT` + user impersonation, and all service paths are quoted (`DSK-08`).
- [ ] No secrets passed via CLI arguments; release binaries/installers carry valid Authenticode signatures (Smart App Control compatible); downloaded files preserve `Zone.Identifier` (`ZoneId=3`) (`DSK-04`, `DSK-11`).
