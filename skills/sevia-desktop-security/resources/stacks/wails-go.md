# Wails (Go) Desktop Security Deep Dive (Wails v2 & v3)

> Conditional framework stack resource for [`sevia-desktop-security/SKILL.md`](../../SKILL.md) (`DSK-01` to `DSK-16`, **OWASP Desktop App Security Top 10 `DA1`–`DA10`**, **CWE Top 25**).

**Activation Condition:** Load this module **only** when the repository builds a Wails desktop app (`wails.json` or `github.com/wailsapp/wails` in `go.mod`). Pair with the matching OS modules (`01`–`03`).

## Patterns

### 2026 Wails IPC, Frame Origin & Server-Mode Advisories (`DSK-01`, `DSK-07`, `DSK-12`, `DA1`/`DA6`, CWE-346)

- **Tell:** Running unpatched Wails releases vulnerable to **`CVE-2026-136628`** (`GHSA-r5j2-ghh9-2jqw`, Linux WebKitGTK iframe IPC origin bypass), **`GHSA-vfcr-9mmf-hc6m`** (Wails v3 macOS child-frame control-channel access), **`CVE-2026-34157`** (`BindingsAllowedOrigins` wildcard suffix bypass), **`GHSA-r7hq-45w4-mfcx`** (Wails v3 `/wails/runtime` GET CSRF), or **`GHSA-qg59-r6hv-pvm6`** (dev WebSocket IPC accepting any origin), or embedding third-party iframes inside Wails windows without strict isolation.
- **Why:** Under `CVE-2026-136628`, WebKitGTK checked the top-level WebView URI instead of the calling frame's origin, allowing scripts inside embedded iframes to bypass `OriginValidator` and invoke arbitrary bound Go methods directly (`DSK-01`, `DSK-12`).
- **Fix:** Upgrade to patched Wails releases verified clean via `govulncheck ./...`, ban untrusted third-party iframes in Wails windows (or restrict via CSP `frame-src 'none'`), never expose dev server mode in production builds, and configure exact origin allowlists rather than loose suffix wildcards (`DSK-01`, `DSK-12`).

### Bound Go Method Input Validation & `os.OpenRoot` Path Confinement (`DSK-02`, `DA1`/`DA2`, CWE-22)

- **Tell:** Exposing Go struct methods via `Bind: []interface{}{app}` that accept raw file paths, `filepath.Join(baseDir, userPath)`, or shell strings directly from the JavaScript frontend (`window.go.main.App.*`).
- **Why:** Any frontend XSS or compromised JS dependency can call every exported method on every bound Go struct with arbitrary attacker arguments; `filepath.Join` alone does not stop `../../` traversal or symlink escapes outside `baseDir` (`DSK-02`).
- **Fix:** Bind only a minimal facade struct with narrow, validated methods, reject raw absolute paths/NUL bytes, and confine all file access using Go 1.24+ **`os.OpenRoot(baseDir)`** (which blocks `..` and symlink escapes atomically at the OS level) or `filepath.EvalSymlinks` prefix verification (`DSK-02`):
  ```go
  // Go 1.24+ — confine bound Wails file reads safely with os.OpenRoot + bounded io.LimitReader
  func (a *App) ReadExport(relName string) ([]byte, error) {
      const maxExportBytes = 10 << 20 // 10 MiB cap prevents OOM on large/special files
      if relName == "" || strings.ContainsAny(relName, "\x00\\") {
          return nil, errors.New("invalid filename")
      }
      root, err := os.OpenRoot(a.exportsDir)
      if err != nil {
          return nil, err
      }
      defer root.Close()
      f, err := root.Open(relName)
      if err != nil {
          return nil, err
      }
      defer f.Close()
      data, err := io.ReadAll(io.LimitReader(f, maxExportBytes+1))
      if err != nil {
          return nil, err
      }
      if len(data) > maxExportBytes {
          return nil, errors.New("export exceeds maximum size")
      }
      return data, nil
  }
  ```

### `AssetServer` Traversal Guards & Strict CSP Middleware (`DSK-01`, `DSK-02`, `DA6`, CWE-22 / CWE-79)

- **Tell:** Attaching a custom `AssetServer.Handler` that serves files from disk using `http.ServeFile(w, r, filepath.Join(dir, r.URL.Path))` without containment, or omitting a strict Content-Security-Policy header on Wails responses.
- **Why:** A custom `AssetServer.Handler` bypassing `embed.FS` exposes arbitrary local user files to traversal requests (`/../`), and missing CSP lets frontend XSS invoke bound Go methods immediately (`DSK-01`, `DSK-02`).
- **Fix:** Serve bundled UI assets strictly from Go `//go:embed` (`embed.FS`), confine any dynamic disk asset handler with `os.OpenRoot` / `http.FS(root.FS())`, and attach a strict CSP header (`default-src 'self'; script-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'none'`) inside `AssetServer.Middleware` (`DSK-01`, `DSK-02`):
  ```go
  assetOpts := &assetserver.Options{
      Assets: embeddedDistFS,
      Middleware: func(next http.Handler) http.Handler {
          return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
              w.Header().Set("Content-Security-Policy",
                  "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'none'")
              next.ServeHTTP(w, r)
          })
      },
  }
  ```

### `runtime.BrowserOpenURL` Scheme Allowlisting & Navigation Locking (`DSK-05`, `DSK-07`, `DA1`/`DA6`)

- **Tell:** Passing unvalidated URLs from frontend links, notifications, or deep links directly into `runtime.BrowserOpenURL(ctx, rawUrl)`, or allowing the main Wails WebView to navigate to untrusted external URLs.
- **Why:** `BrowserOpenURL` delegates to OS URL openers (`ShellExecute` / `open` / `xdg-open`), which can execute `file://`, `smb://`, `ms-msdt:`, or local executables; navigating the main WebView to an external site risks exposing the JS-to-Go bridge (`DSK-05`, `DSK-07`).
- **Fix:** Parse URLs with `net/url.Parse()` in Go before invoking `runtime.BrowserOpenURL`, allowing strictly `https` (and `mailto` if explicitly needed) with non-empty host and no control characters, and block external main-window navigation in frontend/router handlers (`DSK-05`, `DSK-07`):
  ```go
  func (a *App) OpenExternal(raw string) error {
      u, err := url.Parse(raw)
      if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
          return errors.New("only https URLs with a valid host are permitted")
      }
      runtime.BrowserOpenURL(a.ctx, u.String())
      return nil
  }
  ```

### Windows Toast PowerShell Injection (`GHSA-c8qg-xhgr-798r`) & Safe `os/exec` (`DSK-02`, `DA1`/`DA2`, CWE-78)

- **Tell:** Passing untrusted text (chat messages, filenames, webhook titles) into Wails notification APIs on unpatched Wails builds (`GHSA-c8qg-xhgr-798r`), or invoking `exec.Command("sh", "-c", ...)` / `exec.Command("cmd", "/c", ...)` inside bound Go methods.
- **Why:** Under **`GHSA-c8qg-xhgr-798r`**, Windows notification text containing `$(...)` was interpolated into PowerShell when falling back to `go-toast`'s PowerShell script path, yielding direct RCE from untrusted notification content. Shell-wrapped `exec.Command` enables command injection (`DSK-02`).
- **Fix:** Upgrade Wails to a release verified clean by `govulncheck ./...`, strip control characters from notification strings, invoke external tools strictly via `exec.CommandContext(ctx, binaryPath, "--", arg)` with explicit argument slices, and scrub `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`, `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`, and `WEBVIEW2_USER_DATA_FOLDER` at Windows startup (`DSK-01`, `DSK-02`).

### OS Keychain Storage, Loopback Helpers & Signed Binaries (`DSK-03`, `DSK-04`, `DSK-06`, `DA3`/`DA7`/`DA8`)

- **Tell:** Saving API tokens in plaintext JSON under `os.UserConfigDir()`, binding local OAuth callback listeners to `:8080` (`0.0.0.0` / `::`), skipping TLS verification (`InsecureSkipVerify: true`), or distributing unsigned Go binaries without verified updates.
- **Why:** Plaintext config files expose credentials to any local process/backup; `:8080` exposes local helper endpoints to the LAN; unsigned updates enable MitM binary substitution (`DSK-03`, `DSK-04`, `DSK-06`).
- **Fix:** Store tokens in OS vaults (`go-keyring` backed by Windows Credential Manager / macOS Keychain / Linux Secret Service), bind local OAuth listeners strictly to `127.0.0.1:0` with single-use state/PKCE closing immediately after callback, keep `http.Transport` TLS verification intact, sign binaries (Authenticode / macOS Developer ID + Notarization), verify Ed25519/SHA-256 signatures before applying self-updates, and run `govulncheck ./...` in CI (`DSK-03`, `DSK-04`, `DSK-06`, `DSK-12`).

## Wails (Go) Desktop Security Checklist

- [ ] Wails is patched against `CVE-2026-136628`, `CVE-2026-34157`, `GHSA-c8qg-xhgr-798r`, `GHSA-r7hq-45w4-mfcx`, and `GHSA-qg59-r6hv-pvm6`, with `govulncheck ./...` green in CI (`DSK-01`, `DSK-12`).
- [ ] Bound Go structs expose only minimal validated facade methods; filesystem reads/writes are confined with Go 1.24+ `os.OpenRoot` or `filepath.EvalSymlinks` containment (`DSK-02`).
- [ ] `AssetServer` serves bundled `embed.FS` assets, confines any custom disk handler, and sets a strict CSP header (`frame-src 'none'`, no `unsafe-inline`/`unsafe-eval`) via middleware (`DSK-01`, `DSK-02`).
- [ ] `runtime.BrowserOpenURL` validates `https` scheme + host via `net/url.Parse()`, and main-window external navigation is blocked (`DSK-05`, `DSK-07`).
- [ ] Bound Go methods never call `exec.Command` via shell interpreters (`sh -c`/`cmd /c`), and Windows builds scrub `WEBVIEW2_*` env vars at startup (`DSK-01`, `DSK-02`).
- [ ] Secrets reside in OS vaults (not `os.UserConfigDir()` plaintext), loopback OAuth listeners bind strictly to `127.0.0.1:0`, and distributed binaries/updates are cryptographically signed (`DSK-03`, `DSK-04`, `DSK-06`).
