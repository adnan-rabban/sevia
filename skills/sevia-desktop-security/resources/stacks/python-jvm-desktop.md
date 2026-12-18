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
- **Fix:** Prefer **`--onedir`** packaged inside a signed, read-only installation directory (`Program Files` / signed MSIX / notarized `.app` / Flatpak) so native extensions load from immutable paths rather than `%TEMP%`; pass `-I` (isolated mode) or set `PYTHONSAFEPATH=1` and scrub `PYTHONPATH`/`PYTHONSTARTUP` before spawning helper Python processes; and sign every bundled `.pyd`/`.dll`/`.dylib`/`.so` (`DSK-08`, `DSK-09`):
  ```python
  # Safe helper Python subprocess launch: isolated mode (-I), scrubbed env, arg array + '--'
  import os, subprocess, sys

  SAFE_ENV = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
  SAFE_ENV["PYTHONSAFEPATH"] = "1"

  def run_worker(script_path: str, user_file: str) -> None:
      subprocess.run(
          [sys.executable, "-I", script_path, "--", user_file],
          env=SAFE_ENV,
          shell=False,
          check=True,
      )
  ```

### 2. Python Desktop Unsafe Deserialization (`pickle`/`yaml.load`), Shell Injection & Plaintext Vaults (`DSK-02`, `DSK-03`, `DSK-10`)

- **Tell:** Saving or loading local workspace files, plugin configs, or drag-and-drop bundles via `pickle.loads()`, `shelve`, `marshal`, `yaml.load()` (without `SafeLoader`), or `eval()`; calling `subprocess.run(..., shell=True)` or `os.system()` on file paths/URIs; or storing OAuth refresh tokens in plaintext `~/.config/<app>/settings.json` (or accepting `keyring.backends.fail` / plaintext file keyrings silently).
- **Why:** Opening a shared `.proj` file deserialized with `pickle` or unsafe `yaml.load` executes arbitrary OS commands instantly on the user's desktop (`CWE-502`). Plaintext token files under `$HOME` are harvested by any local reader or backup sync (`DSK-03`).
- **Fix:** Use JSON, TOML (`tomllib`), or `yaml.safe_load()` for all local files and IPC payloads; run subprocesses strictly with argument lists (`shell=False`, separating user paths with `--`); and store credentials via OS-native vaults using `keyring` while explicitly rejecting plaintext/null fallback backends (`DSK-02`, `DSK-03`, `DSK-10`):
  ```python
  import keyring
  from keyring.backends.fail import Keyring as FailKeyring
  from keyring.backends.null import Keyring as NullKeyring

  def save_desktop_token(service: str, account: str, token: str) -> None:
      backend = keyring.get_keyring()
      backend_id = f"{type(backend).__module__}.{type(backend).__qualname__}".lower()
      if (
          isinstance(backend, (FailKeyring, NullKeyring))
          or any(bad in backend_id for bad in ("plaintext", "unencrypted", ".null.", ".fail."))
      ):
          raise RuntimeError("No secure OS credential vault available; refusing insecure fallback")
      keyring.set_password(service, account, token)
  ```

### 3. `PySide6` / `PyQt6` `@Slot` `QWebChannel` Over-Exposure & Qt WebEngine Hardening (`DSK-01`, `DSK-02`, `DSK-07`)

- **Tell:** Registering a Python `QObject` on `QWebChannel` with `@Slot` methods that execute arbitrary shell commands, open unvalidated paths, or return OS-vault tokens; allowing `QWebEngineView` to navigate to remote URLs while the privileged `QWebChannel` remains attached; setting `QTWEBENGINE_DISABLE_SANDBOX=1`; or enabling `LocalContentCanAccessRemoteUrls` / `LocalContentCanAccessFileUrls`.
- **Why:** Any XSS or untrusted page loaded in `QWebEngineView` can call every registered `@Slot` method on the attached `QWebChannel`, escalating directly to local RCE (`DSK-01`, `DSK-02`). Disabling the Qt WebEngine Chromium sandbox strips OS renderer confinement (`DSK-01`).
- **Fix:** Expose only minimal, schema-validated `@Slot` functions (never raw `subprocess` or unconstrained filesystem writes), verify `self.page().url().scheme()` / exact origin inside every sensitive slot before acting, keep the Chromium sandbox enabled and `LocalContentCanAccessRemoteUrls` / `LocalContentCanAccessFileUrls` set to `False`, and subclass `QWebEnginePage.acceptNavigationRequest` to restrict external launches to `https:` on explicit user clicks (`DSK-01`, `DSK-02`, `DSK-07`).

### 4. JVM Desktop Unsafe Deserialization (`ObjectInputStream`, `XMLDecoder`, `XStream`) (`DSK-02`, `DSK-10`)

- **Tell:** Loading local workspace documents, clipboard data, drag-and-drop files, or loopback IPC messages in JavaFX, Swing, or Compose Desktop using `new ObjectInputStream(in).readObject()`, `java.beans.XMLDecoder`, `XStream` without explicit type allowlists, or `ObjectMapper.enableDefaultTyping()`.
- **Why:** Java serialization gadget chains present on the desktop classpath turn opening an untrusted project file or receiving a local IPC message into immediate arbitrary code execution (`CWE-502`, `DA1`/`DA8`).
- **Fix:** Use data-only formats (`Jackson` with default typing disabled, `kotlinx.serialization`, Protocol Buffers, or SQLite/SQLCipher); if legacy Java serialization cannot be removed immediately, enforce a strict `ObjectInputFilter` class allowlist rejecting everything outside exact value types (`DSK-02`, `DSK-10`):
  ```java
  // Hardened ObjectInputFilter allowlist when legacy Java binary state cannot yet be migrated to JSON
  try (var ois = new java.io.ObjectInputStream(inputStream)) {
      ois.setObjectInputFilter(
          java.io.ObjectInputFilter.Config.createFilter("com.example.app.model.*;java.lang.String;maxdepth=5;maxarray=1000;!*")
      );
      return ois.readObject();
  }
  ```

### 5. `JavaFX WebEngine` (`JSObject.setMember`), `JCEF` Bridges & Permissive `X509TrustManager` (`DSK-01`, `DSK-02`, `DSK-07`)

- **Tell:** Binding broad Java/Kotlin service objects into JavaFX `WebEngine` via `window.setMember("app", backendService)` or `JCEF` `CefMessageRouter` without checking the active document origin or constraining methods; or bypassing TLS certificate/hostname verification in JVM desktop HTTP clients using an empty `X509TrustManager` (`checkServerTrusted` no-op) or `HostnameVerifier` returning `true`.
- **Why:** Every `public` method (and reachable object graph) on a `JSObject.setMember` bridge becomes callable from page JavaScript — turning any XSS or navigated external URL into local RCE via `Runtime.getRuntime().exec()` (`DSK-01`, `DSK-02`). Empty trust managers silently accept MitM certificates across updates and OAuth/API calls (`DSK-07`, `CWE-295`).
- **Fix:** Expose a dedicated minimal facade class containing only allowlisted `@Bridge`-style methods that verify `webEngine.getLocation()` against an exact trusted origin and validate all parameters strictly (detaching the bridge before loading untrusted URLs); remove all custom no-op `X509TrustManager`/`HostnameVerifier` implementations, keep OS/default TLS trust stores and revocation checking (`System.setProperty("com.sun.net.ssl.checkRevocation", "true")`) enabled, and restrict external URL launches (`Desktop.getDesktop().browse(...)`) to exact `https:` URIs (`DSK-01`, `DSK-02`, `DSK-07`):
  ```java
  // Minimal JavaFX bridge facade: parses exact URI origin + validates schema before performing a narrow action
  public final class SafeBridge {
      private final javafx.scene.web.WebEngine engine;
      private static final String TRUSTED_HOST = "app.example.com";
      public SafeBridge(javafx.scene.web.WebEngine engine) { this.engine = engine; }

      public void openDocsPage(String slug) {
          String loc = engine.getLocation();
          java.net.URI current;
          try {
              current = loc == null ? null : new java.net.URI(loc);
          } catch (java.net.URISyntaxException e) {
              throw new SecurityException("Malformed WebEngine origin", e);
          }
          if (current == null
                  || !"https".equalsIgnoreCase(current.getScheme())
                  || !TRUSTED_HOST.equalsIgnoreCase(current.getHost())
                  || current.getPort() != -1
                  || current.getUserInfo() != null) {
              throw new SecurityException("Untrusted WebEngine origin");
          }
          if (slug == null || !slug.matches("^[a-z0-9-]{1,64}$")) throw new IllegalArgumentException("Invalid slug");
          try {
              java.awt.Desktop.getDesktop().browse(new java.net.URI("https://docs.example.com/" + slug));
          } catch (Exception e) { throw new IllegalStateException("Failed to open docs URL", e); }
      }
  }
  ```

### 6. JVM `jpackage` / `jlink` Launcher `JAVA_TOOL_OPTIONS` Hijacking & Bundled JRE Patching (`DSK-04`, `DSK-09`, `DSK-12`)

- **Tell:** Distributing `jpackage` / `jlink` desktop apps whose launcher scripts or wrappers honor ambient `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, or `CLASSPATH` environment variables; installing `.cfg` launcher configs into user-writable directories; or shipping a statically bundled JRE and JCEF/Chromium binary without a scheduled runtime-patch cadence.
- **Why:** Setting `JAVA_TOOL_OPTIONS="-javaagent:/tmp/evil.jar"` injects arbitrary bytecode into any signed JVM desktop process inheriting that variable (inheriting its macOS TCC permissions or local trust, `DSK-09`, `CWE-426`). Because `jlink`/`jpackage` bundles a private copy of the JVM and native JCEF/WebKit libraries, OS package updates never patch CVEs inside your bundled runtime automatically (`DSK-12`).
- **Fix:** Use signed native `jpackage` launchers stored in read-only app bundles (with `.cfg` files protected by OS code signing / notarization / Authenticode), scrub `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, and `CLASSPATH` in any custom launcher or child JVM invocation, track bundled OpenJDK/Temurin + JCEF + Maven/Gradle dependencies via SBOM + live vulnerability scans (`dependency-check` / `pip-audit`), and ship signed auto-updates whenever upstream JRE or Chromium/JCEF security patches land (`DSK-04`, `DSK-09`, `DSK-12`).

## Python & JVM Desktop Security Checklist

- [ ] Python desktop apps package with signed `--onedir` in read-only install directories (avoiding `--onefile` `_MEIPASS` temp-dir races where feasible) and launch helpers with `-I` / `PYTHONSAFEPATH=1` and scrubbed `PYTHON*` env vars (`DSK-08`, `DSK-09`).
- [ ] Python local file/IPC parsing uses JSON/`yaml.safe_load` (zero `pickle`/`marshal`/`eval`), subprocesses pass arg arrays (`shell=False`, `--`), and `keyring` fails closed if no OS credential vault is available (`DSK-02`, `DSK-03`, `DSK-10`).
- [ ] `PySide6`/`PyQt6` `QWebChannel` `@Slot` handlers are minimal and origin-verified, `QTWEBENGINE_DISABLE_SANDBOX` is unset, `LocalContentCanAccessRemoteUrls` is `False`, and `acceptNavigationRequest` allowlists `https:` on user clicks (`DSK-01`, `DSK-02`, `DSK-07`).
- [ ] JVM desktop apps ban `ObjectInputStream.readObject()`, `XMLDecoder`, and unrestricted `XStream` on untrusted files/IPC (using JSON/`kotlinx.serialization` or a strict `ObjectInputFilter` allowlist) (`DSK-02`, `DSK-10`).
- [ ] `JavaFX WebEngine` `JSObject.setMember` / `JCEF` bridges expose minimal origin-checked facades, custom no-op `X509TrustManager` / `HostnameVerifier` bypasses are banned, and TLS revocation checks stay enabled (`DSK-01`, `DSK-02`, `DSK-07`).
- [ ] Signed `jpackage`/`jlink` launchers protect `.cfg` files from tampering, scrub `JAVA_TOOL_OPTIONS`/`_JAVA_OPTIONS`/`JDK_JAVA_OPTIONS` on child spawns, and track/patch the bundled JRE, JCEF, and lockfile dependencies on every security release (`DSK-04`, `DSK-09`, `DSK-12`).
