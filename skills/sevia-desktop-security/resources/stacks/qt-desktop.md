# Qt Desktop Security Deep Dive (Qt 6 C++, PySide6 & PyQt6)

> Conditional framework stack resource for [`sevia-desktop-security/SKILL.md`](../../SKILL.md) (`DSK-01` to `DSK-16`, **OWASP Desktop App Security Top 10 `DA1`–`DA10`**, **CWE Top 25**).

**Activation Condition:** Load this module **only** when the desktop project uses Qt (`find_package(Qt6/Qt5)` in `CMakeLists.txt`, `QT +=` in `*.pro`, `*.qml`, or `PySide6`/`PyQt6` in Python dependencies). Pair with the matching OS modules (`01`–`03`).

## Patterns

### `QtWebEngine` Chromium Sandbox & Permissive Attribute Bans (`DSK-01`, `DSK-07`, `DSK-12`, `DA6`/`DA9`)

- **Tell:** Exporting `QTWEBENGINE_DISABLE_SANDBOX=1`, passing `--no-sandbox` / `--disable-web-security` / `--allow-running-insecure-content` via `QTWEBENGINE_CHROMIUM_FLAGS`, enabling `QWebEngineSettings::LocalContentCanAccessRemoteUrls` or `LocalContentCanAccessFileUrls`, serving disk files in custom `QWebEngineUrlSchemeHandler` without canonical path checks or strict `Content-Security-Policy` / CORS headers, or shipping stale Qt 6 / QtWebEngine versions with unpatched Chromium/QtWebEngine CVEs (`CVE-2026-111497` Brotli buffer overflow, `CVE-2026-124750` TLS certificate validation).
- **Why:** Qt's official security model assumes loaded web/QML content is trusted unless isolated; disabling the Chromium sandbox or enabling `LocalContentCanAccessRemoteUrls` allows compromised web content or local HTML files to read local files and escape renderer isolation. Uncanonicalized `QWebEngineUrlSchemeHandler` implementations expose arbitrary local file read (`../`), and stale QtWebEngine builds carry high-severity Chromium/QtWebEngine RCE and TLS bypass CVEs (`CVE-2026-111497`, `CVE-2026-124750`) (`DSK-01`, `DSK-07`, `DSK-12`).
- **Fix:** Keep the Chromium sandbox enabled at all times, scrub inherited `QTWEBENGINE_CHROMIUM_FLAGS` / `QTWEBENGINE_DISABLE_SANDBOX` at startup, leave `LocalContentCanAccessRemoteUrls`, `LocalContentCanAccessFileUrls`, and `AllowRunningInsecureContent` set to `false`, confine custom `QWebEngineUrlSchemeHandler` paths via `QFileInfo::canonicalFilePath()` prefix checks with strict CSP headers, and track Qt 6 patch releases for QtWebEngine security backports (`DSK-01`, `DSK-12`):
  ```cpp
  // C++ (Qt 6) — harden QtWebEngine attributes before loading any content
  auto *settings = view->settings();
  settings->setAttribute(QWebEngineSettings::LocalContentCanAccessRemoteUrls, false);
  settings->setAttribute(QWebEngineSettings::LocalContentCanAccessFileUrls, false);
  settings->setAttribute(QWebEngineSettings::AllowRunningInsecureContent, false);
  settings->setAttribute(QWebEngineSettings::JavascriptCanOpenWindows, false);
  ```

### `QWebChannel` Origin Isolation & Minimal Exposed C++ Slots (`DSK-01`, `DSK-02`, `DA1`/`DA6`, CWE-749)

- **Tell:** Registering powerful C++ objects (`QObject` subclasses exposing filesystem access, `QProcess`, or raw SQL) on a `QWebChannel` attached to a `QWebEnginePage` that loads remote sites or fails to block cross-origin navigation in `acceptNavigationRequest()`.
- **Why:** Any JavaScript executing in the `QWebEnginePage` (including navigated third-party origins or XSS in rendered HTML) can invoke every `Q_INVOKABLE` / `public slots:` method and read every `Q_PROPERTY` registered on `QWebChannel`, escalating directly to native RCE (`DSK-01`, `DSK-02`).
- **Fix:** Override `QWebEnginePage::acceptNavigationRequest()` to keep `QWebChannel`-attached pages locked exclusively to your bundled custom scheme (`QWebEngineUrlScheme`) or trusted first-party origin (opening external `https:` links via `QDesktopServices::openUrl` after scheme validation), expose only a narrow facade `QObject` with strict input validation, and never expose generic file/shell helpers (`DSK-01`, `DSK-02`):
  ```cpp
  bool HardenedPage::acceptNavigationRequest(const QUrl &url, NavigationType type, bool isMainFrame) {
      if (!url.isValid()) {
          return false;
      }
      if (isMainFrame && url.scheme() == QStringLiteral("app") && url.host() == QStringLiteral("bundle")) {
          return true;
      }
      // Open external HTTPS links ONLY on explicit top-level user clicks with a real host (blocks hostless https:foo)
      if (isMainFrame && type == QWebEnginePage::NavigationTypeLinkClicked
          && url.scheme() == QStringLiteral("https") && !url.host().isEmpty() && url.userInfo().isEmpty()) {
          QDesktopServices::openUrl(url);
      }
      return false;
  }
  ```

### Banning Untrusted Remote QML Loading (`QQmlApplicationEngine` / `Loader`) (`DSK-01`, `DSK-04`, `DA1`/`DA8`, CWE-94)

- **Tell:** Passing remote `http://` / `https://` URLs or user-writable plugin paths into `QQmlApplicationEngine::load()`, `QQmlComponent`, or QML `Loader { source: untrustedUrl }`.
- **Why:** QML executes JavaScript with direct access to registered C++ context properties and Qt modules—loading untrusted remote or tampered local QML is direct code execution (`DSK-01`, `DSK-04`).
- **Fix:** Restrict all QML sources strictly to compiled application resources (`qrc:/...`) bundled inside the signed binary, reject non-`qrc` schemes in custom `QQmlAbstractUrlInterceptor`, and never fetch unverified QML scripts over the network (`DSK-01`, `DSK-04`).

### Safe `QProcess` Execution vs Shell Interpolation (`DSK-02`, `DSK-05`, `DA1`/`DA2`, CWE-78)

- **Tell:** Invoking `QProcess::startCommand()` with interpolated user strings, spawning `/bin/sh -c` or `cmd.exe /c`, or passing unvalidated URLs/paths into `QDesktopServices::openUrl()`.
- **Why:** `startCommand()` tokenizes strings and shell wrappers interpret metacharacters (`;`, `|`, `$(...)`, `&`), turning filename/URL inputs into OS command injection. Unvalidated `QDesktopServices::openUrl()` launches `file://`, `smb://`, or executable handlers (`DSK-02`, `DSK-05`).
- **Fix:** Always use the discrete argument-list overload `QProcess::start(program, QStringList{...})` with an explicit binary path and `--` option delimiter, and allowlist `https` (and `mailto` if needed) before calling `QDesktopServices::openUrl()` (`DSK-02`, `DSK-05`):
  ```cpp
  auto *proc = new QProcess(parentObj); // heap-parented so QProcess outlives this scope cleanly
  proc->setProgram(QStringLiteral("/usr/bin/exiftool"));
  proc->setArguments({QStringLiteral("--"), validatedCanonicalPath});
  QObject::connect(proc, &QProcess::finished, proc, &QObject::deleteLater);
  // Only delete on FailedToStart; transient ReadError/Timedout still emit finished() later
  QObject::connect(proc, &QProcess::errorOccurred, proc, [proc](QProcess::ProcessError err) {
      if (err == QProcess::FailedToStart) proc->deleteLater();
  });
  proc->start();
  ```

### Strict TLS Verification (Banning `ignoreSslErrors`) (`DSK-07`, `DA7`, CWE-295)

- **Tell:** Calling `QNetworkReply::ignoreSslErrors()`, `QSslSocket::ignoreSslErrors()`, or overriding `QWebEnginePage::certificateError()` to call `error.acceptCertificate()` unconditionally.
- **Why:** Ignoring TLS errors lets passive/active MitM attackers inject malicious API responses, steal session credentials, or tamper with downloaded assets (`DSK-07`).
- **Fix:** Reject all TLS certificate errors in `QNetworkAccessManager`, `QSslSocket`, and `QWebEnginePage::certificateError()` (`error.rejectCertificate()`), enforce `QSsl::TlsV1_3OrLater` where supported, and never ship blanket `ignoreSslErrors()` calls in release builds (`DSK-07`).

### OS-Native Secret Storage (`QtKeychain`), `QLocalServer` & `QDataStream` Safety (`DSK-02`, `DSK-03`, `DSK-06`, `DSK-10`, `DA3`, CWE-312)

- **Tell:** Persisting OAuth tokens, database passwords, or API keys in `QSettings` (plaintext INI under `~/.config`, Windows Registry `HKCU`, or unencrypted macOS `.plist`), listening on `QLocalServer` with default `NoOptions` socket permissions, deserializing untrusted local files/IPC messages via raw `QDataStream` without version pinning or size caps, or leaving `QWebEngineProfile::defaultProfile()` disk caches populated after logout.
- **Why:** `QSettings` stores values completely unencrypted on every OS, exposing credentials to local backups, sync tools, and other user-space processes (`DSK-03`). Default `QLocalServer` permissions can allow other local users to connect to the IPC socket (`DSK-06`), and `QDataStream` trusts declared length prefixes on `QByteArray`/`QString`, enabling trivial OOM crashes on malformed inputs (`DSK-02`).
- **Fix:** Reserve `QSettings` strictly for non-sensitive UI preferences. Store credentials via **`QtKeychain`** (backed by Windows Credential Manager, macOS Keychain, and Linux `org.freedesktop.portal.Secret` / Secret Service), call `server.setSocketOptions(QLocalServer::UserAccessOption)` before `listen()`, prefer schema-validated JSON/CBOR over raw `QDataStream` (or cap input buffer size and pin `setVersion()`), use off-the-record `QWebEngineProfile` instances for sensitive sessions, and clear `QWebEngineCookieStore` + HTTP cache on logout (`DSK-02`, `DSK-03`, `DSK-06`, `DSK-10`).

## Qt Desktop Security Checklist

- [ ] `QtWebEngine` keeps the Chromium sandbox enabled (no `QTWEBENGINE_DISABLE_SANDBOX` or `--no-sandbox`/`--disable-web-security`), disables `LocalContentCanAccessRemoteUrls`/`LocalContentCanAccessFileUrls`, confines custom `QWebEngineUrlSchemeHandler` paths, and stays patched on current Qt 6 releases (`CVE-2026-111497`, `CVE-2026-124750`) (`DSK-01`, `DSK-12`).
- [ ] `QWebChannel` pages lock navigation to trusted app origins in `acceptNavigationRequest()` (requiring `url.isValid()` and non-empty host on `https:`) and expose only validated, least-privilege facade slots (`DSK-01`, `DSK-02`).
- [ ] QML loaders (`QQmlApplicationEngine`, `QQmlComponent`, `Loader`) load strictly compiled `qrc:/` resources—never remote HTTP/HTTPS URLs (`DSK-01`, `DSK-04`).
- [ ] Subprocesses use `QProcess::setProgram()` + `setArguments(QStringList)` with `--` delimiters, and `QDesktopServices::openUrl()` enforces an explicit `https` allowlist (`DSK-02`, `DSK-05`).
- [ ] Zero unconditional `ignoreSslErrors()` or `acceptCertificate()` bypasses exist in release builds (`DSK-07`).
- [ ] Secrets use `QtKeychain` (Windows Credential Manager / macOS Keychain / Linux Secret Service) rather than plaintext `QSettings`, `QLocalServer` sets `UserAccessOption`, untrusted inputs avoid unbounded `QDataStream`, and WebEngine cookies/caches clear on logout (`DSK-02`, `DSK-03`, `DSK-06`, `DSK-10`).
