# Windows Desktop Security Deep Dive (Windows 11 Baseline)

> Platform OS resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets Windows (`.wixproj`, `.nsi`, `*.manifest`, Win32/WPF/WinUI/.NET, Windows installer/signing configs, or a Windows-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks—this file covers Windows OS controls with zero framework duplication.

## Target OS Baseline & Standards Cross-Walk

Target **Windows 11 (`24H2` / `25H2` / `26H2`)** as the primary baseline. **Windows 10 (22H2) reached standard End of Support on October 14, 2025** (ongoing patches require paid ESU). Design for **Windows 11 Administrator Protection** (temporary isolated System Managed Admin Account + Windows Hello approval instead of persistent admin token reuse), **MSIX / AppContainer** isolation, **Azure Artifact Signing** + **App Control for Business** (formerly WDAC) compatibility, and hardened Win32/WebView2/.NET boundaries.

| OWASP Desktop (`DA1`–`DA10`) | Key `CWE` / `NIST SSDF` Anchors | Windows `DSK-*` Controls |
| :--- | :--- | :--- |
| **`DA1`** Injections / **`DA2`** Broken Auth | `CWE-78`, `CWE-88`, `CWE-306` (`PW.5`) | `DSK-02`, `DSK-05`, `DSK-06` (`-- "%1"`, Named Pipes) |
| **`DA3`** Sensitive Data / **`DA4`** Crypto | `CWE-312`, `CWE-327`, `CWE-347` (`PS.2`) | `DSK-03`, `DSK-04`, `DSK-10`, `DSK-11` (DPAPI `CurrentUser`, Authenticode) |
| **`DA5`** Authorization / **`DA6`** Misconfig | `CWE-269`, `CWE-59`, `CWE-732` (`PW.9`) | `DSK-01`, `DSK-08`, `DSK-13` (WebView2, no `requireAdministrator`, reparse-point LPE) |
| **`DA7`** Insecure Comm / **`DA8`** Code Quality | `CWE-295`, `CWE-426`, `CWE-427`, `CWE-502` | `DSK-06`, `DSK-07`, `DSK-09`, `DSK-16` (TLS checks, DLL search, `ProcessImageLoadPolicy`) |
| **`DA9`** Vulnerable Components / **`DA10`** Logging | `CWE-1104`, `CWE-532`, `CWE-778` (`RV.1`) | `DSK-11`, `DSK-12` (live `dotnet`/`npm`/`cargo` audits, redacted logs) |

## Patterns

### Machine-Scoped DPAPI, Same-User Info-Stealers (ABE) & Clipboard/Recall Exposure (`DSK-03`, `DSK-10`, `DSK-11`)

- **Tell:** Storing OAuth tokens, API keys, or local DB keys in plaintext JSON/INI/SQLite under `%APPDATA%` / `%LOCALAPPDATA%`, calling Windows DPAPI with `CRYPTPROTECT_LOCAL_MACHINE` (`DataProtectionScope.LocalMachine` in .NET) for user credentials, assuming per-user DPAPI blocks same-user malware, copying passwords/OTPs to the Windows clipboard without concealment formats, or rendering sensitive credential windows without screen-capture protection against Windows 11 Recall.
- **Why:** Plaintext config files are trivially harvested by info-stealers and other local users. `CRYPTPROTECT_LOCAL_MACHINE` lets **any** local user decrypt the secret via `CryptUnprotectData`. Even `DataProtectionScope.CurrentUser` protects across users/offline disk theft—**not** against another process already running under the same user account. Unmarked clipboard entries are persisted in Windows Clipboard History / Cloud Sync, and unprotected windows can be snapshotted by Windows 11 Recall or screen-capture utilities (`DSK-03`, `DSK-11`).
- **Fix:** Use Windows Credential Manager or per-user DPAPI (`DataProtectionScope.CurrentUser` / omit `CRYPTPROTECT_LOCAL_MACHINE`, with app-specific entropy) and user-only NTFS DACLs on local SQLCipher stores; for high-value browser/session cookies against same-user info-stealers, adopt **App-Bound Encryption (ABE)** via a privileged elevation service that verifies caller executable path and Authenticode signature before unwrapping keys. Mark copied secrets with `ExcludeClipboardContentFromMonitorProcessing` and `CanIncludeInClipboardHistory = 0`, clear them on a short timer, and call `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` on vault/secret windows (`DSK-03`, `DSK-10`, `DSK-11`):
  ```csharp
  using System.Security.Cryptography;

  byte[] ProtectUserSecret(byte[] plaintext, byte[] appEntropy) =>
      ProtectedData.Protect(plaintext, appEntropy, DataProtectionScope.CurrentUser);
  ```

### Named Pipe Squatting, Remote SMB Exposure & Client Impersonation (`DSK-06`)

- **Tell:** Creating Windows Named Pipes (`\\.\pipe\<name>`) without `PIPE_REJECT_REMOTE_CLIENTS`, without `FILE_FLAG_FIRST_PIPE_INSTANCE`, or with a `NULL` `SECURITY_ATTRIBUTES` DACL; connecting to a pipe from a client without `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`; or binding local HTTP/WebSocket/MCP helper servers to `0.0.0.0` (or leaving loopback servers without auth and `Origin`/`Host` validation).
- **Why:** Named Pipes are reachable remotely over SMB by default when the Server service is active. Omitting `FILE_FLAG_FIRST_PIPE_INSTANCE` allows a local attacker to *pre-create (squat)* the pipe name and intercept IPC traffic; connecting with default `SecurityImpersonation` allows a compromised or squatted pipe server to impersonate the client's security token. Unauthenticated local HTTP/SSE/MCP loopback endpoints are vulnerable to browser CSRF and **DNS rebinding** from any open webpage (`DSK-06`).
- **Fix:** Pass `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS` with an explicit user-only SDDL DACL on the server, pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on the client `CreateFileW`, and bind any loopback HTTP/WS/MCP server strictly to `127.0.0.1` / `::1` with a CSPRNG bearer token and strict `Origin` + `Host` allowlist validation (`DSK-06`):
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

### Custom URL Protocol Smuggling, `.bat`/`.cmd` (`BatBadBut`), PowerShell Toast Injection & `ShellExecute` (`DSK-02`, `DSK-05`)

- **Tell:** Registering custom URI schemes (`myapp://`) as `"C:\Path\MyApp.exe" "%1"` without `--`, forwarding user/IPC-controlled strings directly into `ShellExecute` / `Process.Start(UseShellExecute = true)` / `openExternal`, spawning `.bat`/`.cmd` batch scripts with user-controlled arguments (even after `--`, `BatBadBut` / `CVE-2024-24576`), or rendering Windows toast notifications via PowerShell string interpolation (`go-toast` / `GHSA-c8qg-xhgr-798r`).
- **Why:** Windows delivers URI payloads via process command-line arguments; without `--`, attackers can smuggle flags (such as `--gpu-launcher=...`). Executing `.bat`/`.cmd` implicitly invokes `cmd.exe`, where `--` does **not** neutralize shell metacharacters (`&`, `|`, `%VAR%`, `^`, `>`), enabling immediate command injection (`CVE-2024-24576`). Interpolating notification text into PowerShell toast scripts lets `$(...)` payloads execute arbitrary commands (`GHSA-c8qg-xhgr-798r`). Unvalidated `ShellExecute` targets enable local execution (`file:`), handler exploits (`ms-msdt:`, `search-ms:`), or SMB NTLM coercion via UNC paths (`\\attacker\share`) (`DSK-02`, `DSK-05`).
- **Fix:** Register protocol handlers with `--` before `"%1"` and allowlist `https:` (plus `mailto:` if needed) before external launches; never spawn `.bat`/`.cmd` with untrusted input (invoke target `.exe` binaries directly via `CreateProcessW` / `UseShellExecute = false` with strict `ArgumentList`); and use native WinRT `ToastNotificationManager` XML APIs with proper XML escaping rather than PowerShell toast wrappers (`DSK-02`, `DSK-05`):
  ```reg
  [HKEY_CURRENT_USER\Software\Classes\myapp\shell\open\command]
  @="\"C:\\Users\\<User>\\AppData\\Local\\Programs\\MyApp\\MyApp.exe\" -- \"%1\""
  ```

### Windows Path Canonicalization, NTFS ADS & Reserved Device Names (`DSK-02`)

- **Tell:** Accepting user-chosen or archive-extracted filenames on Windows by checking only `..` or `/` without screening Windows device names, colons, trailing punctuation, or prefix syntax.
- **Why:** Win32 path parsing routes reserved DOS device names to hardware/null devices regardless of extension (`CON.txt`, `NUL.json`), silently strips trailing dots/spaces (bypassing extension allowlists), interprets `:` as NTFS Alternate Data Streams (`file.txt::$DATA`), treats `C:foo` as a drive-relative path, and bypasses Win32 normalization on `\\?\` extended-length/device paths (`DSK-02`).
- **Fix:** Reject any filename segment containing `:`, control characters, `\\?\` / `\\.\` / UNC prefixes, drive-relative paths (`C:foo`), trailing dots or spaces, or reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, **including** Unicode superscript variants `COM¹`–`COM³` and `LPT¹`–`LPT³`, case-insensitively with or without extensions); canonicalize and verify containment under the base directory (`DSK-02`).

### Native WebView2 Bridges, Virtual Host Mapping & .NET Desktop Surfaces (`DSK-01`, `DSK-02`, `DSK-07`, `DSK-09`)

- **Tell:** Exposing broad .NET/C++/COM services via WebView2 `AddHostObjectToScript`, mapping user-writable or config folders with `SetVirtualHostNameToFolderMapping`, launching WebView2 without scrubbing `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, and `WEBVIEW2_USER_DATA_FOLDER` or loading `WebView2Loader.dll` from relative paths, setting `DangerousAcceptAnyServerCertificateValidator` in .NET HTTP clients, or deserializing untrusted local files with `BinaryFormatter` / Newtonsoft `TypeNameHandling` / `XamlReader.Load`.
- **Why:** Any XSS or third-party script inside a WebView2 frame can invoke `AddHostObjectToScript` methods across origins unless strictly isolated, escalating directly to local RCE; mapping writable folders leaks local configs/logs; `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` injects `--remote-debugging-port`, while `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` and `WEBVIEW2_USER_DATA_FOLDER` redirect WebView2 to execute attacker-supplied browser binaries or read/poison untrusted profile directories; and unsafe .NET deserializers or TLS bypasses enable arbitrary code execution or MitM interception (`DSK-01`, `DSK-02`, `DSK-07`, `DSK-09`).
- **Fix:** Wrap WebView2 native bridges in minimal, strictly validated allowlisted methods (never exposing `Process.Start` or raw file I/O), map virtual hostnames only to immutable static asset folders with narrow `COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND`, scrub `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, and `WEBVIEW2_USER_DATA_FOLDER` at startup (or pin explicit executable/user-data folders programmatically), use `System.Text.Json` (never `BinaryFormatter` or unsafe `TypeNameHandling`), and never ship `DangerousAcceptAnyServerCertificateValidator` (`DSK-01`, `DSK-02`, `DSK-07`).

### DLL Search-Order Hijacking, Process Image-Load Policy & COM Hijacking (`DSK-09`, `DSK-16`)

- **Tell:** Calling `LoadLibrary("helper.dll")` without safe search defaults, loading plugins from the current working directory, `%TEMP%`, or unhardened NSIS `$PLUGINSDIR`, relying on WinSxS/side-by-side DLL search fallbacks (`CVE-2025-24076`, `CVE-2025-24994`, `CVE-2025-64669`), or activating unregistered/fallback COM objects via `HKCR` without explicit isolation.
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

### Elevated Service / Installer Reparse-Point (Junction & Symlink) LPE, Administrator Protection & Unquoted Paths (`DSK-08`, `DSK-10`)

- **Tell:** Shipping app manifests with `level="requireAdministrator"` for routine operation, installing into world-writable `C:\ProgramData`, staging or deleting files inside `C:\Windows\Temp` / user `%TEMP%` / `%LOCALAPPDATA%` directly from a `SYSTEM` Windows Service or UAC-elevated installer (MSI/WiX/NSIS) using path strings, or leaving spaces unquoted in Windows Service `ImagePath` / Run registry keys.
- **Why:** Under Windows 11 **Administrator Protection** (`24H2`–`26H2`), elevated tasks run inside an isolated temporary **System Managed Admin Account (SMAA)** gated by Windows Hello—apps expecting silent admin token reuse break or force insecure elevation habits. Standard users can plant NTFS directory junctions or symlinks in user-writable folders so a `SYSTEM` service or elevated NSIS/WiX installer without `FILE_FLAG_OPEN_REPARSE_POINT` redirects writes or triggers **arbitrary file deletion** in `System32` for LPE. Unquoted service paths with spaces allow binary planting (`C:\Program.exe`) (`DSK-08`).
- **Fix:** Run desktop apps as `asInvoker` (`DSK-08`), install into per-user `%LOCALAPPDATA%\Programs\<App>` or MSIX / ACL-protected `C:\Program Files\<App>`, never stage elevated payloads in `%TEMP%` or `C:\Windows\Temp`, and quote all service/registry executable paths. When an elevated service must touch user-writable directories, impersonate the target user (`ImpersonateLoggedOnUser`), open handles with `FILE_FLAG_OPEN_REPARSE_POINT` (checking `FileAttributeTagInformation` to reject reparse points)—**remembering `FILE_FLAG_OPEN_REPARSE_POINT` only checks the final path component, not intermediate parent directories**, so always verify the opened handle's resolved canonical path via `GetFinalPathNameByHandleW` (or walk components with relative handles), perform handle-based operations, and lock down service log/cache DACLs (`DSK-08`, `DSK-10`).

### Command-Line Secret Exposure, Azure Artifact Signing, EV SmartScreen Shift & Mark-of-the-Web (`DSK-04`, `DSK-11`)

- **Tell:** Passing API keys, passwords, or bearer tokens to helper binaries via CLI flags (`helper.exe --token=SECRET`), shipping unsigned Windows binaries/DLLs/installers or plain-HTTP Velopack/Squirrel/WinSparkle update feeds, assuming an EV certificate still grants instant SmartScreen bypass, or stripping `Zone.Identifier` when saving/extracting downloaded files.
- **Why:** Process command lines (`Win32_Process.CommandLine`) are readable by other processes via WMI, ETW, and diagnostic tools, exposing secrets in plaintext (`DSK-11`). Microsoft removed instant SmartScreen reputation bypass for newly issued/renewed EV certificates, while unsigned binaries fail Windows 11 **Smart App Control** and **App Control for Business** (formerly WDAC) and cannot be verified via `WinVerifyTrust`; stripping Mark-of-the-Web (`Zone.Identifier`) bypasses SmartScreen and Office Protected View for downloaded payloads (`DSK-04`).
- **Fix:** Pass secrets to helper processes via stdin, a protected Named Pipe, or DPAPI/Credential Manager—never CLI arguments (`DSK-11`). Sign all release EXEs, DLLs, and installers with **Windows Authenticode** via **Azure Artifact Signing** (cloud HSM CI signing) or **MSIX / Microsoft Store** (which leverages Microsoft Store signing and SmartScreen URL reputation checks), enforce HTTPS + Authenticode/signature verification in Velopack/WinSparkle/updater flows (`WinVerifyTrust`), and propagate NTFS `Zone.Identifier` (`[ZoneTransfer]\r\nZoneId=3`) when saving or extracting untrusted internet downloads (`DSK-04`).

## Windows Desktop Security Checklist

- [ ] User secrets use Windows Credential Manager, per-user DPAPI (`DataProtectionScope.CurrentUser`), or **App-Bound Encryption (ABE)** for same-user resistance—never `CRYPTPROTECT_LOCAL_MACHINE` or plaintext files; copied secrets set `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory = 0` and vault windows set `WDA_EXCLUDEFROMCAPTURE` (`DSK-03`, `DSK-10`, `DSK-11`).
- [ ] Named Pipes set `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and an explicit user-only SDDL DACL; clients pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`; loopback HTTP/WS/MCP servers bind `127.0.0.1`/`::1` with CSPRNG bearer auth + `Origin`/`Host` checks (`DSK-06`).
- [ ] Custom URI handlers register `"..." -- "%1"`, external launches allowlist `https:` only, untrusted args never hit `.bat`/`.cmd` (`CVE-2024-24576`), and notifications avoid PowerShell string interpolation (`GHSA-c8qg-xhgr-798r`) (`DSK-02`, `DSK-05`).
- [ ] User-supplied filenames reject NTFS ADS (`:`), `\\?\`, drive-relative paths (`C:foo`), trailing dots/spaces, and reserved device names including `COM¹`–`COM³` / `LPT¹`–`LPT³` (`DSK-02`).
- [ ] Native WebView2 apps narrowly scope `AddHostObjectToScript` and `SetVirtualHostNameToFolderMapping` (read-only static dirs only), scrub `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` / `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` / `WEBVIEW2_USER_DATA_FOLDER`, and .NET clients avoid `BinaryFormatter`/unsafe `TypeNameHandling`/`DangerousAcceptAnyServerCertificateValidator` (`DSK-01`, `DSK-02`, `DSK-07`).
- [ ] Process startup calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` and `SetProcessMitigationPolicy(ProcessImageLoadPolicy)` (`NoRemoteImages`, `NoLowMandatoryLabelImages`, `PreferSystem32Images`), avoiding untrusted `HKCU` COM fallbacks (`DSK-09`).
- [ ] App manifests run as `asInvoker` (Administrator Protection compatible); elevated installers/services never operate as `SYSTEM` in `%TEMP%`/`C:\Windows\Temp`/user-writable dirs without `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW` verification + user impersonation, and all service paths are quoted (`DSK-08`).
- [ ] No secrets passed via CLI arguments; release binaries/installers use **Azure Artifact Signing** / MSIX Authenticode (Smart App Control / App Control for Business compatible) with HTTPS signed updaters; downloaded files preserve `Zone.Identifier` (`ZoneId=3`) (`DSK-04`, `DSK-11`).
