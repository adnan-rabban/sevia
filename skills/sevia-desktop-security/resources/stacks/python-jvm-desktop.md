# Python & JVM Desktop Security Deep Dive (`PySide6`/`PyQt6`/`Tkinter`/`PyInstaller` & `JavaFX`/`Swing`/`Compose`/`JCEF`)

> Conditional stack resource for [`sevia-desktop-security/SKILL.md`](../../SKILL.md) (`DSK-01`–`DSK-04`, `DSK-07`–`DSK-12`, `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop application is built with **Python GUI/bundlers** (`PySide6`, `PyQt6`, `Tkinter`, `CustomTkinter`, `wxPython`, `Flet`, `PyInstaller` `*.spec`) or **JVM desktop toolkits** (`JavaFX`, `Swing`, `Compose Multiplatform Desktop`, `JCEF`, `jpackage`/`jlink`). Pair with `resources/01-windows-platform.md`, `resources/02-macos-platform.md`, `resources/03-linux-platform.md`, and `resources/stacks/qt-desktop.md` (for C++/QML Qt specifics).

## Python & JVM Desktop Threat Matrix (`DA1`–`DA10` / CWE)

| Runtime / Toolkit | Primary Failure Mode | Mandatory Control | `DSK-*` |
| :--- | :--- | :--- | :--- |
| **PyInstaller / Embedded Python** | `--onefile` `_MEIPASS` temp-dir TOCTOU/DLL planting, CWD `sys.path[0]` / `PYTHONPATH` hijacking | Prefer signed `--onedir` in read-only app dir; run Python in isolated mode (`-I` / `PYTHONSAFEPATH=1`), scrub `PYTHONPATH` | `DSK-08`, `DSK-09` |
| **Python State, IPC & Vaults** | `pickle`/`yaml.load`/`eval` on local project files, `subprocess(..., shell=True)`, plaintext `~/.config` tokens | JSON / `yaml.safe_load`, argument arrays (`shell=False`, `--`), fail-closed OS `keyring` vault | `DSK-02`, `DSK-03`, `DSK-10` |
| **`PySide6`/`PyQt6` `QWebChannel`** | Overbroad `@Slot` bridge exposed to untrusted pages, disabled Qt WebEngine sandbox | Minimal allowlisted `@Slot` handlers, exact trusted origin check, keep Chromium sandbox active, strict `acceptNavigationRequest` | `DSK-01`, `DSK-02`, `DSK-07` |
| **JVM Deserialization & State** | `ObjectInputStream.readObject()`, `XMLDecoder`, unrestricted `XStream` on project files/IPC | `Jackson` (no default typing) / `kotlinx.serialization`, strict `ObjectInputFilter` allowlist if legacy binary format is required | `DSK-02`, `DSK-10` |
| **`JavaFX WebEngine` / `JCEF` & TLS** | Unrestricted `JSObject.setMember` / `CefMessageRouter` bridges, empty `X509TrustManager` / wildcard `HostnameVerifier` | Origin-pinned minimal bridges, OS/default TLS trust store + `checkRevocation=true`, ban permissive trust managers | `DSK-01`, `DSK-02`, `DSK-07` |
| **JVM Packaging (`jpackage`/`jlink`)** | `JAVA_TOOL_OPTIONS` / `_JAVA_OPTIONS` agent injection, stale unpatched bundled JRE/JCEF builds | Strip/block untrusted JVM option env vars in launchers, sign `jpackage` installers, patch bundled JRE & JCEF every release | `DSK-04`, `DSK-09`, `DSK-12` |

## Patterns

### 1. PyInstaller `--onefile` `_MEIPASS` Temp-Dir Hijacking & Python Path Isolation (`DSK-08`, `DSK-09`, `DSK-10`)

- **Tell:** Packaging privileged or enterprise Python desktop apps with `PyInstaller --onefile` (extracting bundled `.dll`/`.so`/`.pyd` libraries into world-accessible or predictable `%TEMP%`/`/tmp/_MEI*` directories at launch), launching embedded Python helpers without isolated mode (`-I` / `PYTHONSAFEPATH=1`), or inheriting untrusted `PYTHONPATH` / `PYTHONSTARTUP` / `PYTHONHOME` environment variables.
- **Why:** On multi-user machines or under same-user malware, `--onefile` extraction creates a TOCTOU window where an attacker races or hijacks unpacked native DLLs/shared objects in temp folders (`CWE-377`, `CWE-427`). Without `-I` / `PYTHONSAFEPATH=1`, Python prepends the current working directory (`sys.path[0]`) and honors `PYTHONPATH`, letting a malicious `.py` file dropped next to a user-opened document execute arbitrary code immediately on startup (`DSK-09`).
- **Fix:** Prefer **`--onedir`** packaged inside a signed, read-only installation directory (`Program Files` / signed MSIX / notarized `.app` / Flatpak) so native extensions load from immutable paths rather than `%TEMP%`; pass `-I` (isolated mode) or set `PYTHONSAFEPATH=1` and scrub `PYTHON*`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, and `DYLD_*` before spawning helper processes (note: inside a frozen PyInstaller app where `getattr(sys, "frozen", False)` is `True`, `sys.executable` points to the frozen app binary rather than a standalone `python` interpreter—spawn a dedicated signed helper binary instead); and sign every bundled `.pyd`/`.dll`/`.dylib`/`.so` (`DSK-08`, `DSK-09`):
  ```python
  # Safe helper Python subprocess launch (unfrozen interpreter; frozen apps should spawn a signed helper binary)
  import os, subprocess, sys

  BLOCKED_PREFIXES = ("PYTHON", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_")
  SAFE_ENV = {k: v for k, v in os.environ.items() if not k.upper().startswith(BLOCKED_PREFIXES)}
  SAFE_ENV["PYTHONSAFEPATH"] = "1"

  def run_worker(script_path: str, user_file: str) -> None:
      if getattr(sys, "frozen", False):
          raise RuntimeError("Frozen app must invoke its signed worker binary, not sys.executable -I")
      subprocess.run(
          [sys.executable, "-I", script_path, "--", user_file],
          env=SAFE_ENV,
          shell=False,
          check=True,
      )
  ```

### 2. Python Desktop Unsafe Deserialization (`pickle`/`yaml.load`), Shell Injection & Plaintext Vaults (`DSK-02`, `DSK-03`, `DSK-10`)

- **Tell:** Saving or loading local workspace files, plugin configs, or drag-and-drop bundles via `pickle.loads()`, `shelve`, `marshal`, `yaml.load()` (without `SafeLoader`), or `eval()`; extracting untrusted tarballs via `tarfile.extractall()` without `filter="data"`; calling `subprocess.run(..., shell=True)` or `os.system()` on file paths/URIs; or storing OAuth refresh tokens in plaintext `~/.config/<app>/settings.json` (or accepting `keyring.backends.fail` / `NullKeyring` / plaintext keyrings silently, including wrapped inside `ChainerBackend`).
- **Why:** Opening a shared `.proj` file deserialized with `pickle` or unsafe `yaml.load` executes arbitrary OS commands instantly on the user's desktop (`CWE-502`), and unfiltered `tarfile.extractall()` enables Zip Slip / symlink escapes. Plaintext token files under `$HOME` (or a `ChainerBackend` silently delegating to a plaintext/null backend) expose credentials to any local reader or backup sync (`DSK-02`, `DSK-03`).
- **Fix:** Use JSON, TOML (`tomllib`), or `yaml.safe_load()` for all local files and IPC payloads; pass `filter="data"` to `tarfile.extractall()` (Python 3.12+); run subprocesses strictly with argument lists (`shell=False`, separating user paths with `--`); and store credentials via OS-native vaults using `keyring` while recursively unwrapping `ChainerBackend` and allowing only verified OS vault backends (explicitly rejecting `FailKeyring`/`NullKeyring` and plaintext backends) (`DSK-02`, `DSK-03`, `DSK-10`):
  ```python
  import keyring
  from keyring.backends.chainer import ChainerBackend
  from keyring.backends.fail import Keyring as FailKeyring
  from keyring.backends.null import Keyring as NullKeyring

  ALLOWED_OS_VAULTS = {
      "keyring.backends.Windows.WinVaultKeyring",
      "keyring.backends.macOS.Keyring",
      "keyring.backends.SecretService.Keyring",
      "keyring.backends.libsecret.Keyring",
      "keyring.backends.kwallet.DBusKeyring",
  }

  def _unwrap_backends(backend) -> list:
      return [b for sub in backend.backends for b in _unwrap_backends(sub)] if isinstance(backend, ChainerBackend) else [backend]

  def save_desktop_token(service: str, account: str, token: str) -> None:
      active = _unwrap_backends(keyring.get_keyring())
      if not active or any(
          isinstance(b, (FailKeyring, NullKeyring)) or f"{type(b).__module__}.{type(b).__qualname__}" not in ALLOWED_OS_VAULTS
          for b in active
      ):
          raise RuntimeError("No verified OS credential vault available; refusing insecure fallback")
      keyring.set_password(service, account, token)
  ```

### 3. `PySide6` / `PyQt6` `@Slot` `QWebChannel` Over-Exposure & Qt WebEngine Hardening (`DSK-01`, `DSK-02`, `DSK-07`)

- **Tell:** Registering a Python `QObject` on `QWebChannel` with `@Slot` methods that execute arbitrary shell commands, open unvalidated paths, or return OS-vault tokens; allowing `QWebEngineView` to navigate to remote URLs while the privileged `QWebChannel` remains attached; setting `QTWEBENGINE_DISABLE_SANDBOX=1`; or enabling `LocalContentCanAccessRemoteUrls` / `LocalContentCanAccessFileUrls`.
- **Why:** Any XSS or untrusted page loaded in `QWebEngineView` can call every registered `@Slot` method on the attached `QWebChannel`, escalating directly to local RCE (`DSK-01`, `DSK-02`). Disabling the Qt WebEngine Chromium sandbox strips OS renderer confinement (`DSK-01`).
- **Fix:** Expose only minimal, schema-validated `@Slot` functions (never raw `subprocess` or unconstrained filesystem writes), verify `self.page().url().scheme()` / exact origin inside every sensitive slot before acting, keep the Chromium sandbox enabled and `LocalContentCanAccessRemoteUrls` / `LocalContentCanAccessFileUrls` set to `False`, and subclass `QWebEnginePage.acceptNavigationRequest` to restrict external launches to `https:` on explicit user clicks (`DSK-01`, `DSK-02`, `DSK-07`).

### 4. JVM Desktop Unsafe Deserialization (`ObjectInputStream`, `XMLDecoder`, `XStream`) (`DSK-02`, `DSK-10`)

- **Tell:** Loading local workspace documents, clipboard data, drag-and-drop files, or loopback IPC messages in JavaFX, Swing, or Compose Desktop using `new ObjectInputStream(in).readObject()`, `java.beans.XMLDecoder`, `XStream` without explicit type allowlists, or `ObjectMapper.enableDefaultTyping()`, or persisting OAuth tokens/API keys in `java.util.prefs.Preferences`.
- **Why:** Java serialization gadget chains present on the desktop classpath turn opening an untrusted project file or receiving a local IPC message into immediate arbitrary code execution (`CWE-502`, `DA1`/`DA8`), while `java.util.prefs.Preferences` writes plaintext entries into the Windows Registry or `~/.java/.userPrefs` XML files (`DSK-03`).
- **Fix:** Use data-only formats (`Jackson` with default typing disabled, `kotlinx.serialization`, Protocol Buffers, or SQLite/SQLCipher), store tokens in OS vaults rather than `java.util.prefs.Preferences`, and if legacy Java serialization cannot be removed immediately, enforce a strict `ObjectInputFilter` class allowlist with explicit `maxbytes`/`maxrefs` limits rejecting everything outside exact value types (`DSK-02`, `DSK-03`, `DSK-10`):
  ```java
  // Hardened ObjectInputFilter allowlist with byte/ref caps when legacy Java binary state cannot yet migrate to JSON
  try (var ois = new java.io.ObjectInputStream(inputStream)) {
      ois.setObjectInputFilter(
          java.io.ObjectInputFilter.Config.createFilter(
              "com.example.app.model.*;java.lang.String;maxdepth=5;maxarray=1000;maxbytes=65536;maxrefs=2000;!*"
          )
      );
      return ois.readObject();
  }
  ```

### 5. `JavaFX WebEngine` (`JSObject.setMember`), `JCEF` Bridges & Permissive `X509TrustManager` (`DSK-01`, `DSK-02`, `DSK-07`)

- **Tell:** Binding Java/Kotlin objects into JavaFX `WebEngine` via `JSObject.setMember("app", backendService)` on any page that renders untrusted HTML or can navigate off-origin, attaching `JCEF` `CefMessageRouter` handlers without checking the active document origin or constraining methods, or bypassing TLS certificate/hostname verification in JVM desktop HTTP clients using an empty `X509TrustManager` (`checkServerTrusted` no-op) or `HostnameVerifier` returning `true`.
- **Why:** In JavaFX `WebEngine`, **every** Java object exposed via `JSObject.setMember` inherits `Object.getClass()`—meaning any XSS or untrusted script can call `window.app.getClass().forName("java.lang.Runtime")...` for instant reflection RCE even on a "minimal" facade class (`DSK-01`, `DSK-02`). Empty trust managers silently accept MitM certificates across updates and OAuth/API calls (`DSK-07`, `CWE-295`).
- **Fix:** **Never** expose Java objects via `JSObject.setMember` to pages that render untrusted content or can navigate to third-party origins; prefer pure string-only JSON message passing (`JCEF` `CefMessageRouter` or a dedicated CSPRNG-authenticated loopback/IPC handler) that parses the caller's exact `java.net.URI` origin (allowing `-1` or explicit `:443` on HTTPS, rejecting `userInfo`), validates inputs strictly, and dispatches `Desktop.getDesktop().browse(...)` **off** the JavaFX/UI thread (`CompletableFuture.runAsync`) to avoid GTK/AppKit deadlocks. Remove all custom no-op `X509TrustManager`/`HostnameVerifier` implementations and keep OS/default TLS trust stores and revocation checking (`System.setProperty("com.sun.net.ssl.checkRevocation", "true")`) enabled (`DSK-01`, `DSK-02`, `DSK-07`):
  ```java
  // String-only JCEF/IPC message handler (avoid JSObject.setMember on untrusted WebEngine pages due to getClass() reflection!)
  public final class SafeBrowserAction {
      private static final String TRUSTED_HOST = "app.example.com";

      public static void handleOpenDocsMessage(String callerOriginUrl, String slug) {
          java.net.URI current;
          try {
              current = callerOriginUrl == null ? null : new java.net.URI(callerOriginUrl);
          } catch (java.net.URISyntaxException e) {
              throw new SecurityException("Malformed caller origin", e);
          }
          int port = current == null ? -2 : current.getPort();
          if (current == null
                  || !"https".equalsIgnoreCase(current.getScheme())
                  || !TRUSTED_HOST.equalsIgnoreCase(current.getHost())
                  || (port != -1 && port != 443)
                  || current.getUserInfo() != null) {
              throw new SecurityException("Untrusted caller origin");
          }
          if (slug == null || !slug.matches("^[a-z0-9-]{1,64}$")) throw new IllegalArgumentException("Invalid slug");
          java.net.URI target = java.net.URI.create("https://docs.example.com/" + slug);
          // Dispatch off the JavaFX/AWT UI thread so Desktop.browse never deadlocks AppKit/GTK
          java.util.concurrent.CompletableFuture.runAsync(() -> {
              try {
                  java.awt.Desktop.getDesktop().browse(target);
              } catch (Exception ignored) { /* log redacted launcher failure */ }
          });
      }
  }
  ```

### 6. JVM `jpackage` / `jlink` Launcher `JAVA_TOOL_OPTIONS` Hijacking & Bundled JRE Patching (`DSK-04`, `DSK-09`, `DSK-12`)

- **Tell:** Distributing `jpackage` / `jlink` desktop apps whose launcher scripts or wrappers honor ambient `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, or `CLASSPATH` environment variables; installing `.cfg` launcher configs into user-writable directories; or shipping a statically bundled JRE and JCEF/Chromium binary without a scheduled runtime-patch cadence.
- **Why:** Setting `JAVA_TOOL_OPTIONS="-javaagent:/tmp/evil.jar"` injects arbitrary bytecode into any signed JVM desktop process inheriting that variable (inheriting its macOS TCC permissions or local trust, `DSK-09`, `CWE-426`). Because `jlink`/`jpackage` bundles a private copy of the JVM and native JCEF/WebKit libraries, OS package updates never patch CVEs inside your bundled runtime automatically (`DSK-12`).
- **Fix:** Use signed native `jpackage` launchers stored in read-only app bundles (with `.cfg` files protected by OS code signing / notarization / Authenticode), scrub `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, and `CLASSPATH` in any custom launcher or child JVM invocation, track bundled OpenJDK/Temurin + JCEF + Maven/Gradle dependencies via SBOM + live vulnerability scans (`dependency-check` / `pip-audit`), and ship signed auto-updates whenever upstream JRE or Chromium/JCEF security patches land (`DSK-04`, `DSK-09`, `DSK-12`).

## Python & JVM Desktop Security Checklist

- [ ] Python desktop apps package with signed `--onedir` in read-only install directories (avoiding `--onefile` `_MEIPASS` temp-dir races where feasible) and launch helpers with `-I` / `PYTHONSAFEPATH=1` and scrubbed `PYTHON*`/`LD_PRELOAD`/`LD_LIBRARY_PATH`/`DYLD_*` env vars (`DSK-08`, `DSK-09`).
- [ ] Python local file/IPC parsing uses JSON/`yaml.safe_load` and `tarfile.extractall(filter="data")` (zero `pickle`/`marshal`/`eval`), subprocesses pass arg arrays (`shell=False`, `--`), and `keyring` unwraps `ChainerBackend` against an explicit OS vault allowlist (`DSK-02`, `DSK-03`, `DSK-10`).
- [ ] `PySide6`/`PyQt6` `QWebChannel` `@Slot` handlers are minimal and origin-verified, `QTWEBENGINE_DISABLE_SANDBOX` is unset, `LocalContentCanAccessRemoteUrls` is `False`, and `acceptNavigationRequest` allowlists `https:` on user clicks (`DSK-01`, `DSK-02`, `DSK-07`).
- [ ] JVM desktop apps ban `ObjectInputStream.readObject()`, `XMLDecoder`, unrestricted `XStream`, and plaintext `java.util.prefs.Preferences` for tokens (using JSON/`kotlinx.serialization` or a bounded `ObjectInputFilter` allowlist with `maxbytes`/`maxrefs`) (`DSK-02`, `DSK-03`, `DSK-10`).
- [ ] `JavaFX WebEngine` avoids `JSObject.setMember` on untrusted pages (`Object.getClass()` reflection RCE), preferring string-only `JCEF` `CefMessageRouter`/IPC bridges with parsed `java.net.URI` origin checks and off-FX-thread `Desktop.browse()`; custom no-op `X509TrustManager` / `HostnameVerifier` bypasses are banned and TLS revocation stays enabled (`DSK-01`, `DSK-02`, `DSK-07`).
- [ ] Signed `jpackage`/`jlink` launchers protect `.cfg` files from tampering, scrub `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS` on child spawns, and track/patch the bundled JRE, JCEF, and lockfile dependencies on every security release (`DSK-04`, `DSK-09`, `DSK-12`).
