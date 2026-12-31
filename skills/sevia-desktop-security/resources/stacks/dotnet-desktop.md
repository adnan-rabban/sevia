# .NET Desktop Security Deep Dive (WPF, WinUI 3, Avalonia & Windows Forms)

> Conditional framework stack resource for [`sevia-desktop-security/SKILL.md`](../../SKILL.md) (`DSK-01` to `DSK-16`, **OWASP Desktop App Security Top 10 `DA1`–`DA10`**, **CWE Top 25**).

**Activation Condition:** Load this module **only** when the desktop project targets `.NET` UI frameworks (`UseWPF`, `UseWinUI`, `UseWindowsForms`, or `Avalonia` in `*.csproj`, or `.cs` desktop client code). Pair with `resources/01-windows-platform.md` (and `02`/`03` for cross-platform Avalonia).

## Patterns

### Unsafe Binary & Polymorphic Deserialization (`BinaryFormatter` & `TypeNameHandling`) (`DSK-02`, `DA1`/`DA2`, CWE-502)

- **Tell:** Instantiating `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, or `ObjectStateFormatter` to read local project files, clipboard data, drag-and-drop payloads, or IPC streams; configuring `Newtonsoft.Json` with `TypeNameHandling.All`, `.Auto`, `.Objects`, or `.Arrays` without a strict allowlisting `ISerializationBinder`; or parsing untrusted XML project files with `XmlDocument` / `XmlReader` using a non-null `XmlResolver` or `DtdProcessing.Parse`.
- **Why:** Opening a malicious `.proj`, `.bak`, or IPC payload triggers arbitrary CLR gadget chains and immediate local RCE under the desktop user's account (`BinaryFormatter` is obsolete and removed from modern .NET 9/10 runtimes due to irremediable RCE risk), while DTD/XXE expansion reads local files or leaks NTLM hashes (`DSK-02`).
- **Fix:** Migrate entirely to `System.Text.Json` with strongly typed DTOs (using `[JsonDerivedType]` closed allowlists for polymorphism), keep `TypeNameHandling = TypeNameHandling.None` in `Newtonsoft.Json`, and configure XML parsers with `DtdProcessing = DtdProcessing.Prohibit` and `XmlResolver = null` (`DSK-02`):
  ```csharp
  using System.Text.Json;
  using System.Text.Json.Serialization;

  [JsonPolymorphic(TypeDiscriminatorPropertyName = "$type")]
  [JsonDerivedType(typeof(NoteBlock), "note")]
  public abstract record WorkspaceBlock;
  public sealed record NoteBlock(string Title, string Body) : WorkspaceBlock;

  public static class WorkspaceCodec
  {
      private static readonly JsonSerializerOptions Options = new()
      {
          MaxDepth = 32,
          PropertyNameCaseInsensitive = false,
      };

      public static WorkspaceBlock? Parse(string untrustedJson) =>
          JsonSerializer.Deserialize<WorkspaceBlock>(untrustedJson, Options);
  }
  ```

### Untrusted XAML Loading (`XamlReader.Load` / `AvaloniaRuntimeXamlLoader`) (`DSK-01`, `DSK-02`, `DA1`, CWE-94)

- **Tell:** Passing user-supplied theme files, downloaded plugin skins, or workspace documents into WPF `XamlReader.Load()` or runtime XAML loaders (`AvaloniaRuntimeXamlLoader.Load()`).
- **Why:** Dynamic XAML can instantiate arbitrary CLR classes (such as `ObjectDataProvider` invoking `System.Diagnostics.Process.Start`), turning a downloaded theme or document into one-click RCE (`DSK-02`).
- **Fix:** Restrict `XamlReader.Load` strictly to immutable compiled application resources (`Application.GetResourceStream`)—never external files, network streams, or user-editable paths. Represent user themes/layouts as pure declarative JSON/DTO tokens (colors, font sizes, spacing) applied to compiled templates (`DSK-02`).

### Safe Subprocess Execution (`ProcessStartInfo.ArgumentList` vs `Arguments` / `UseShellExecute`) (`DSK-02`, `DSK-05`, `DA1`/`DA2`, CWE-78)

- **Tell:** Building `ProcessStartInfo.Arguments` via string interpolation (`$"--open \"{userPath}\""`), invoking `cmd.exe /c` / `powershell.exe -Command`, or passing untrusted file paths/URLs directly to `Process.Start` with `UseShellExecute = true`.
- **Why:** Interpolated Windows command lines suffer quote/backslash/batch-file argument smuggling (`BatBadBut`, `CVE-2024-24576`), and `UseShellExecute = true` executes `.exe`, `.bat`, `.cmd`, `.lnk`, `.vbs`, or `smb://`/`ms-msdt:` handlers directly (`DSK-02`, `DSK-05`).
- **Fix:** Set `UseShellExecute = false`, pass discrete arguments through `ProcessStartInfo.ArgumentList` with `--` option delimiters, and validate `https:` scheme strictly before opening external URLs in the system browser (`DSK-02`, `DSK-05`):
  ```csharp
  using System.Diagnostics;

  var psi = new ProcessStartInfo
  {
      FileName = Path.Combine(AppContext.BaseDirectory, "tools", "exiftool.exe"),
      UseShellExecute = false,
      CreateNoWindow = true,
  };
  psi.ArgumentList.Add("--");
  psi.ArgumentList.Add(validatedCanonicalFilePath);
  using var proc = Process.Start(psi);
  ```

### Per-User DPAPI, Local IPC (`NamedPipeServerStream`), Credential Manager & Strict TLS (`DSK-03`, `DSK-06`, `DSK-07`, `DA3`/`DA7`, CWE-295 / CWE-312)

- **Tell:** Storing API tokens in plaintext `appsettings.json` / `%APPDATA%\*.json` / `Properties.Settings.Default`, calling `ProtectedData.Protect(..., DataProtectionScope.LocalMachine)` for per-user secrets, opening `NamedPipeServerStream` without `PipeOptions.CurrentUserOnly` / explicit `PipeSecurity` ACLs, or attaching `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator` (or `(_, _, _, _) => true`) or leaving `CheckCertificateRevocationList = false` (the .NET default) on sensitive TLS clients in release builds.
- **Why:** `LocalMachine` DPAPI lets any local user or low-privilege process on the host decrypt the secret; default `NamedPipeServerStream` grants broad access across local users and remote SMB clients; disabling TLS validation or omitting CRL/OCSP revocation checks allows MitM interception or acceptance of revoked server certificates (`DSK-03`, `DSK-06`, `DSK-07`).
- **Fix:** Encrypt per-user secrets with `DataProtectionScope.CurrentUser` + non-empty application entropy (or Windows Credential Manager / macOS Keychain / Linux Secret Service on Avalonia), harden local Named Pipes with `PipeOptions.CurrentUserOnly` (or `NamedPipeServerStreamAcl.Create` with a current-user `PipeSecurity` DACL and `PipeOptions.FirstPipeInstance`), and keep default OS certificate validation active with `CheckCertificateRevocationList = true` in `SocketsHttpHandler`/`HttpClientHandler` (`DSK-03`, `DSK-06`, `DSK-07`):
  ```csharp
  using System.Security.Cryptography;

  byte[] encrypted = ProtectedData.Protect(
      plaintextBytes,
      optionalEntropy: appEntropyBytes,
      scope: DataProtectionScope.CurrentUser
  );
  ```

### Embedded WebView2 Bridge & Environment Hardening (`DSK-01`, `DSK-07`, `DA6`, CWE-749)

- **Tell:** Exposing broad C# host objects via `CoreWebView2.AddHostObjectToScript` to pages that can navigate to untrusted origins, serving broad folders via `SetVirtualHostNameToFolderMapping`, or failing to scrub inherited `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` / `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` before creating `CoreWebView2Environment`.
- **Why:** A malicious parent process or environment variable can inject `--disable-web-security` or `--remote-debugging-port` into WebView2, and any XSS or navigation into an untrusted site can invoke exposed host objects directly (`DSK-01`, `DSK-07`).
- **Fix:** Scrub `WEBVIEW2_*` environment variables at app startup before WebView2 initialization, map virtual hosts strictly to an immutable static assets directory, enforce an exact HTTPS/virtual-host origin check in `NavigationStarting` and `WebMessageReceived` (preferring JSON message passing over broad COM host objects), and deny untrusted `PermissionRequested` events (`DSK-01`, `DSK-07`).

### Signed Updates (`Velopack` / MSIX / Authenticode) & Dependency Audits (`DSK-04`, `DSK-08`, `DSK-12`, `DA8`/`DA9`)

- **Tell:** Running self-built HTTP auto-updaters that execute downloaded `.exe`/`.msi` installers without Authenticode/digest verification, requesting `requireAdministrator` in `app.manifest`, or skipping NuGet vulnerability audits before release.
- **Why:** Unsigned updaters turn local network MitM or CDN compromise into silent RCE; `requireAdministrator` breaks Windows Administrator Protection and widens any UI/parser bug into full system compromise (`DSK-04`, `DSK-08`, `DSK-12`).
- **Fix:** Run standard desktop apps as `asInvoker`, sign binaries and installers via Authenticode / Azure Artifact Signing / MSIX, use **Velopack** (over HTTPS with signed releases and integrity verification) for cross-platform `.NET` updates, and run `dotnet list package --vulnerable --include-transitive` in CI (`DSK-04`, `DSK-08`, `DSK-12`).

## .NET Desktop Security Checklist

- [ ] Zero usage of `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, unsafe `TypeNameHandling` (`All`/`Auto`/`Objects`/`Arrays`), or DTD/XXE-enabled XML parsers (`DtdProcessing.Prohibit`, `XmlResolver = null`); deserialization uses `System.Text.Json` with strict DTOs (`DSK-02`).
- [ ] `XamlReader.Load` is never invoked on external, downloaded, or user-editable files (`DSK-02`).
- [ ] Subprocesses use `UseShellExecute = false` and `ProcessStartInfo.ArgumentList` with `--` delimiters; external URL launches validate `https:` scheme (`DSK-02`, `DSK-05`).
- [ ] Per-user secrets use `DataProtectionScope.CurrentUser` (or OS Credential Manager/Keychain), local Named Pipes enforce `PipeOptions.CurrentUserOnly` / `NamedPipeServerStreamAcl.Create`, and release `HttpClient` sets `CheckCertificateRevocationList = true` without `DangerousAcceptAnyServerCertificateValidator` (`DSK-03`, `DSK-06`, `DSK-07`).
- [ ] WebView2 startup scrubs `WEBVIEW2_*` env vars, restricts virtual host mappings, and validates origins in `NavigationStarting`/`WebMessageReceived` (`DSK-01`, `DSK-07`).
- [ ] `app.manifest` runs `asInvoker`, updates use signed HTTPS Velopack/MSIX releases, and `dotnet list package --vulnerable` passes in CI (`DSK-04`, `DSK-08`, `DSK-12`).
