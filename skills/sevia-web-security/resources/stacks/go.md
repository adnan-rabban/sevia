# Go Backend Security (`net/http`, `Gin`, `Echo`, `Chi`, `Fiber`, `GORM`)

> Conditional stack pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project contains Go backend code (`go.mod` or `.go` files using `net/http`, Gin, Echo, Chi, Fiber, or GORM). All exact minimum patched runtime/module versions and advisories live exclusively in `baselines.json` (`ecosystems.go.runtime_baselines`, `ecosystems.go.packages`, and `ecosystems.go.advisories`).

## Patterns

### Path Traversal & Zip Slip: `filepath.Join` vs `os.OpenRoot` (`SEC-09`, `SEC-12`)

- **Tell:** Opening user-selected files with `filepath.Join(baseDir, userPath)` (even after `filepath.Clean`), serving directories via unpatched Echo static middleware (`CVE-2026-118654`, `CVE-2026-118655`), or extracting `archive/tar` / `archive/zip` entries directly onto disk.
- **Why:** `filepath.Join` does not prevent symlink escapes or prefix-matching mistakes across OS path separators, unpatched Echo static middleware allows double-unescape traversal and route-protection bypasses, and raw archive extraction allows Zip Slip file overwrites (`SEC-09`, `SEC-12`).
- **Fix:** Confine all filesystem reads/writes to an **`*os.Root`** handle (`root, err := os.OpenRoot(baseDir)`, Go 1.24+), which enforces kernel-level directory confinement against `../` and symlink escapes (`root.Open`, `root.Create`, `root.Mkdir`). During tar/zip extraction, reject symlinks/hardlinks (`tar.TypeSymlink`, `tar.TypeLink`), cap decompressed bytes with `io.LimitReader`, write strictly via `*os.Root`, and keep `labstack/echo/v4` >= `baselines.json` (`SEC-09`, `SEC-12`, `SEC-27`):
  ```go
  // Confined file read via os.OpenRoot (blocks ../ and symlink escapes) + parameterized GORM BOLA
  root, err := os.OpenRoot(uploadDir)
  if err != nil { return err }
  defer root.Close()
  f, err := root.Open(safeRelName) // kernel-enforced directory containment

  // GORM: never db.First(&order, userIDStr); bind placeholders + explicit .Select() allowlist
  res := db.Model(&Order{}).
      Where("id = ? AND tenant_id = ? AND user_id = ?", orderID, tenantID, userID).
      Select("Title").Updates(UpdateOrderDTO{Title: dto.Title})
  ```

### SSRF IP Pinning (`net.Dialer.Control`), Redirects & TLS Verification (`SEC-08`, `SEC-33`)

- **Tell:** Calling `http.Get(url)` or `&http.Client{}` with default infinite timeout (`Timeout: 0`) and automatic redirects, validating DNS before calling `http.Get`, setting `tls.Config{InsecureSkipVerify: true}`, or forwarding stored API keys to caller-supplied `base_url`s / cross-origin redirects.
- **Why:** Check-then-fetch is bypassed by DNS rebinding and 3xx redirects to `169.254.169.254` / `127.0.0.1`, default `http.Client` hangs indefinitely on stalled peers (`SEC-33`), and `InsecureSkipVerify: true` disables certificate validation for MITM (`SEC-08`).
- **Fix:** Use a dedicated `http.Client` with an explicit `Timeout`, `CheckRedirect` returning `http.ErrUseLastResponse` (or re-validating targets while stripping `Authorization`/`Cookie` headers on cross-origin hops), verified TLS (`MinVersion: tls.VersionTLS13` where compatible), and a `net.Dialer.Control` hook that unmaps IPv4-mapped IPv6 (`addr.Unmap()`) and rejects all non-public CIDRs (loopback, private, link-local, multicast, unspecified, and CGNAT `100.64.0.0/10`) (`SEC-08`, `SEC-33`):
  ```go
  var (
      zeroPrefix     = netip.MustParsePrefix("0.0.0.0/8")
      cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
      reservedPrefix = netip.MustParsePrefix("240.0.0.0/4")
      nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
      nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48")
  )

  func isBlockedAddr(addr netip.Addr) bool {
      a := addr.Unmap()
      return !a.IsValid() || a.IsLoopback() || a.IsPrivate() ||
          a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
          a.IsMulticast() || a.IsUnspecified() ||
          zeroPrefix.Contains(a) || cgnatPrefix.Contains(a) || reservedPrefix.Contains(a) ||
          nat64WellKnown.Contains(a) || nat64Local.Contains(a)
  }

  func ssrfSafeClient() *http.Client {
      dialer := &net.Dialer{
          Timeout: 5 * time.Second,
          Control: func(network, address string, c syscall.RawConn) error {
              host, _, err := net.SplitHostPort(address)
              if err != nil {
                  return err
              }
              addr, err := netip.ParseAddr(host)
              if err != nil || isBlockedAddr(addr) {
                  return fmt.Errorf("blocked outbound address: %s", host)
              }
              return nil
          },
      }
      return &http.Client{
          Timeout:   10 * time.Second,
          Transport: &http.Transport{DialContext: dialer.DialContext},
          CheckRedirect: func(*http.Request, []*http.Request) error {
              return http.ErrUseLastResponse
          },
      }
  }
  ```

### Default `http.Server` Slowloris DoS & Unbounded Request Bodies (`SEC-12`, `SEC-27`, `SEC-33`)

- **Tell:** Calling `http.ListenAndServe(":8080", mux)` or `&http.Server{Addr: ":8080"}` without timeout fields, reading `io.ReadAll(r.Body)` without a cap, or running Go below `ecosystems.go.runtime_baselines` in `baselines.json`.
- **Why:** Default `http.Server` leaves `ReadHeaderTimeout`, `ReadTimeout`, and `IdleTimeout` at `0` (trivially exhausted by Slowloris connections), uncapped `io.ReadAll` causes OOM crashes (`SEC-27`, `SEC-33`), and unpatched Go stdlib exposes `net/http` HTTP/1 connection desynchronization (`CVE-2026-94439`), HTTP/2 HPACK crash (`CVE-2026-97032`), and `MaxBytesReader` header race (`CVE-2026-97054`) (`SEC-12`).
- **Fix:** Always configure explicit timeouts (`ReadHeaderTimeout: 5 * time.Second`, `ReadTimeout: 15 * time.Second`, `WriteTimeout: 30 * time.Second`, `IdleTimeout: 60 * time.Second`), cap request bodies with `r.Body = http.MaxBytesReader(w, r.Body, maxBytes)` before decoding JSON/forms, and meet `ecosystems.go.runtime_baselines` in `baselines.json` (`SEC-12`, `SEC-27`, `SEC-33`).

### GORM SQL Injection, Mass Assignment & BOLA (`SEC-01`, `SEC-03`, `SEC-04`, `SEC-22`)

- **Tell:** Passing a raw user string as the inline condition argument to `db.First(&user, userIDStr)` / `db.Take` / `db.Find`, interpolating `fmt.Sprintf` into `Where()`/`Order()`/`Raw()`, binding request JSON directly into a GORM model struct (`db.Updates(&user)`), or fetching records without tenant/owner predicates.
- **Why:** GORM interprets a `string` second argument to `First`/`Take`/`Last`/`Find` as a raw SQL condition (`SELECT * FROM users WHERE 1=1; ...`), causing SQLi (`SEC-01`); direct model binding lets callers overwrite `Role` or `Credits` (`SEC-04`, `SEC-13`).
- **Fix:** Always use explicit placeholders (`db.Where("id = ? AND tenant_id = ?", id, tenantID).First(&order)`) or convert numeric IDs via `strconv.ParseInt`, map dynamic `Order(...)` columns against a hardcoded allowlist (`SEC-22`), decode JSON into a dedicated DTO with `dec.DisallowUnknownFields()`, and update explicitly via `db.Model(&u).Select("DisplayName").Updates(dto)` (`SEC-01`, `SEC-03`, `SEC-04`).

### `text/template` XSS & `http.NewCrossOriginProtection` Bypass Traps (`SEC-01`, `WEB-01`, `WEB-04`)

- **Tell:** Rendering HTML responses with `text/template` instead of `html/template`, casting untrusted strings to `template.HTML(userInput)` / `template.JS(...)`, skipping CSRF checks on cookie-authenticated endpoints, or registering broad subtree patterns in Go 1.25+ `http.NewCrossOriginProtection().AddInsecureBypassPattern(...)` (such as `/api/`).
- **Why:** `text/template` performs zero contextual HTML/JS/URL escaping (instant XSS), `template.HTML` explicitly bypasses `html/template` escaping (`WEB-01`), and broad `ServeMux` bypass patterns silently exempt entire authenticated route trees from `Sec-Fetch-Site`/`Origin` CSRF checks (`WEB-04`).
- **Fix:** Always use `html/template` for HTML output without wrapping untrusted strings in `template.HTML`/`template.URL`/`template.JS`; wrap cookie-authenticated handlers with `http.NewCrossOriginProtection()`, adding exact `AddTrustedOrigin(...)` values only when required and scoping `AddInsecureBypassPattern(...)` strictly to exact signature-verified webhook paths (`SEC-01`, `WEB-01`, `WEB-04`):
  ```go
  // Hardened Go http.Server (Slowloris timeouts + CrossOriginProtection CSRF + MaxBytesReader)
  cop := http.NewCrossOriginProtection()
  cop.AddInsecureBypassPattern("POST /webhooks/stripe") // exact signed webhook path only, never /api/

  srv := &http.Server{
      Addr:              ":8080",
      Handler:           cop.Handler(mux),
      ReadHeaderTimeout: 5 * time.Second,
      ReadTimeout:       15 * time.Second,
      WriteTimeout:      30 * time.Second,
      IdleTimeout:       60 * time.Second,
  }
  ```

### Framework Proxy Spoofing & Middleware CVEs: Gin, Chi, Echo, Fiber (`SEC-12`, `SEC-15`, `SEC-28`, `WEB-06`)

- **Tell:** Leaving Gin's default trusted proxies unset (`SetTrustedProxies` omitted), attaching `chi/middleware.RealIP` on internet-facing servers without an edge proxy stripping spoofed headers (`CVE-2026-72816`, `CVE-2026-72817`, `CVE-2026-114437`), trusting `X-Forwarded-Proto`/`Host` unconditionally in Echo (`CVE-2026-118657`) or Fiber `BalancerForward` (`CVE-2026-45045`), or running Gin, Chi, Echo, or Fiber below `baselines.json`.
- **Why:** Spoofed `X-Forwarded-For`/`X-Real-IP`/`Host` headers bypass rate limits, IP allowlists, and HTTPS/HSTS enforcement or trigger Open Redirects (`CVE-2025-71405` in Chi, `CVE-2026-118656` in Echo); unpatched Echo also allows rejected WebSocket upgrades to bypass route-level access controls (`CVE-2026-118264`); and unpatched Fiber exposes route-param panic DoS (`CVE-2026-25882`), `AutoFormat` XSS (`CVE-2026-42554`), BasicAuth timing enumeration (`CVE-2026-44332`), and `utils.UUIDv4()` all-zero fallback on `crypto/rand` error (`CVE-2025-66630`) (`SEC-03`, `SEC-12`, `SEC-15`, `SEC-28`).
- **Fix:** Call `router.SetTrustedProxies(nil)` in Gin when directly exposed (or pass exact proxy CIDRs), configure explicit trusted-proxy IP extractors in Echo/Fiber, enforce authentication/authorization middleware strictly **before** WebSocket upgrade handlers (never relying on post-upgrade errors to short-circuit auth), strip untrusted forwarding headers at the reverse proxy before using Chi `RealIP`, and keep `gin`, `chi/v5`, `echo/v4`, and `fiber/v2` or `v3` >= `baselines.json` (`SEC-03`, `SEC-12`, `SEC-15`, `WEB-06`).

### Subprocess Injection, Deprecated `x/crypto/openpgp` & Go Supply Chain (`SEC-01`, `SEC-06`, `SEC-12`, `SEC-32`)

- **Tell:** Invoking `exec.Command("sh", "-c", ...)` with untrusted input, passing user flags without a `--` delimiter, importing deprecated `golang.org/x/crypto/openpgp` (`GO-2026-5932`), omitting `jwt.WithValidMethods(...)` in `golang-jwt/jwt/v5`, or skipping `go mod verify` / `govulncheck`.
- **Why:** Shell invocation yields command injection and missing `--` enables `-flag` option injection (`SEC-01`); unpatched `x/crypto` (`CVE-2026-56854/56855/78662`), `x/net` (`CVE-2026-78661/97045`), `x/oauth2` (`CVE-2025-22868`), and `golang-jwt/jwt/v5` (`CVE-2025-30204`) expose SSH auth bypass/DoS, quadratic HTML parser DoS, and token memory exhaustion (`SEC-06`, `SEC-12`).
- **Fix:** Execute binaries directly via `exec.CommandContext(ctx, bin, "--", arg)` without a shell, pin JWT algorithms (`jwt.WithValidMethods([]string{"RS256"})`), replace `x/crypto/openpgp` with modern primitives (`crypto/ed25519`, AEAD, `age`), build with `go mod verify && go build -mod=readonly ./...`, run `govulncheck -json ./...`, and meet `ecosystems.go` in `baselines.json` (`SEC-01`, `SEC-06`, `SEC-12`, `SEC-32`).

## Go Backend Security Checklist

- [ ] Filesystem access and archive extractions use `os.OpenRoot()` (`*os.Root`), reject symlinks, and cap decompressed bytes (`SEC-09`, `SEC-27`).
- [ ] Outbound HTTP uses a custom `http.Client` with explicit `Timeout`, `net.Dialer.Control` IP validation (`addr.Unmap()` + CGNAT/private/metadata blocks), restricted `CheckRedirect`, and verified TLS (`SEC-08`, `SEC-33`).
- [ ] `http.Server` sets `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout`, and request bodies use `http.MaxBytesReader` + `DisallowUnknownFields()` (`SEC-04`, `SEC-27`, `SEC-33`).
- [ ] GORM queries use explicit placeholders with `tenant_id`/`user_id` ownership predicates (never raw string inline `First(&u, str)`), allowlisted `Order()`, and explicit `.Select(...)` DTO updates (`SEC-01`, `SEC-03`, `SEC-04`, `SEC-22`).
- [ ] HTML rendering uses `html/template` (never `text/template` or untrusted `template.HTML`), cookie mutations use `http.NewCrossOriginProtection()` with narrow bypasses, and Gin/Echo/Chi/Fiber restrict trusted proxies (`SEC-15`, `WEB-01`, `WEB-04`).
- [ ] `go mod verify`, `go build -mod=readonly ./...`, and `govulncheck -json ./...` pass, with Go stdlib and tracked modules >= `ecosystems.go` in `baselines.json` (`SEC-12`, `SEC-32`).
