# PHP Backend Security (`Laravel`, `Livewire`, `Symfony`, `Twig`, `Guzzle`, `cURL`)

> Conditional stack pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project contains PHP backend code (`composer.json`, `.php`, or `.twig` files using Laravel, Livewire, Symfony, Twig, or Guzzle). All exact minimum patched runtime/Packagist versions and advisories live exclusively in `baselines.json` (`ecosystems.php.runtime_baselines`, `ecosystems.php.packages`, and `ecosystems.php.advisories`).

## Patterns

### Type Juggling, `unserialize()`, `phar://` & Dynamic File Inclusion (`CWE-98`) (`SEC-01`, `SEC-04`, `SEC-07`, `SEC-09`)

- **Tell:** Comparing secrets, hashes, or roles with loose `==` / `!=`, calling `in_array($val, $allowed)` without strict `true`, deserializing untrusted input via `unserialize($payload)`, passing user-controlled paths into `include`/`require`/`include_once`/`require_once` (**PHP File Inclusion / `CWE-98`**), or passing untrusted paths into filesystem calls (`file_exists`, `fopen`, `stat`, `getimagesize`) without rejecting stream wrappers.
- **Why:** Loose comparisons allow `"0e..."` magic-hash and type-coercion auth bypasses (`SEC-07`); dynamic `include`/`require` (`CWE-98`, ranked in the 2026 CWE Top 25) yields instant Local/Remote File Inclusion RCE via traversal, log poisoning, or `php://filter`/`data://` wrappers; and `unserialize()` / `phar://` stream wrappers trigger POP gadget chains (`__destruct`, `__wakeup`) across Laravel/Symfony vendor classes for instant RCE (`SEC-01`, `SEC-04`, `SEC-09`).
- **Fix:** Enable `declare(strict_types=1);`, use strict `===` and `in_array($val, $allowed, true)`, compare secrets/HMACs with `hash_equals()` (`SEC-07`), never pass user input into `include`/`require` (map logical module/view names through a static server allowlist array to fixed PHP file paths and enforce `allow_url_include=Off`), interchange untrusted data as JSON (`json_decode(..., true, 512, JSON_THROW_ON_ERROR)`) instead of `unserialize()`, and reject stream-wrapper prefixes (`phar://`, `php://`, `file://`, `data://`) on file paths (`SEC-01`, `SEC-04`, `SEC-09`).

### Laravel Mass Assignment, Eloquent `*Raw()`, Signed URLs & Blade `{!! !!}` (`SEC-01`, `SEC-03`, `SEC-04`, `SEC-12`, `WEB-01`)

- **Tell:** Declaring `protected $guarded = [];`, passing `$request->all()` into `Model::create()`/`update()`, interpolating input into `DB::raw()` / `whereRaw()` / `orderByRaw()`, rendering untrusted data with Blade `{!! $html !!}`, remaining on EOL Laravel 11, or running Laravel 12/13 below `baselines.json`.
- **Why:** `$guarded = []` with `$request->all()` lets callers overwrite `role`/`balance` (`SEC-04`, `SEC-13`), interpolated `*Raw()` queries cause SQLi (`SEC-01`), `{!! !!}` disables HTML escaping (`WEB-01`), and unpatched Laravel exposes `TokenGuard` authentication bypass via non-string/array API credentials (`CVE-2026-114509`), Sanctum lowest-ID user resolution (`CVE-2026-142636`), broadcasting JSONP auth token leaks (`CVE-2026-142622`), temporary signed URL expiration bypass via `max_input_vars` (`CVE-2026-142645`), and MySQL `exists` validation bypass (`CVE-2026-142643`) (`SEC-12`).
- **Fix:** Declare explicit `$fillable` allowlists (enable `Model::preventSilentlyDiscardingAttributes()` in non-production), pass only `$request->validated()` from a `FormRequest`, enforce strict `is_string()` checks on custom token/API-key guards (rejecting query/body array inputs), enforce ownership via Policies plus scoped relations (`$request->user()->orders()->whereKey($id)->firstOrFail()`), bind parameters in `whereRaw('status = ?', [$status])` with allowlisted `orderBy` columns (`SEC-22`), use `{{ }}` in Blade, and upgrade off EOL Laravel 11 to `laravel_12` or `laravel_13` >= `baselines.json` (`SEC-01`, `SEC-03`, `SEC-04`, `SEC-12`).

### Livewire Property Tampering, `#[Locked]` & Hydration RCE (`SEC-03`, `SEC-04`, `SEC-12`, `SEC-13`)

- **Tell:** Storing sensitive IDs, prices, or roles in unlocked public Livewire properties (`public int $orderId;`), omitting authorization checks inside Livewire action methods, or running Livewire v3/v4 below `baselines.json`.
- **Why:** Public Livewire properties are client-modifiable on every update round-trip unless locked (`SEC-04`, `SEC-13`); unpatched Livewire v3 suffers unauthenticated property-hydration RCE (`CVE-2025-54068`, CVSS 9.8) and upload RCE (`CVE-2024-47823`), while unpatched Livewire v4 suffers unauthenticated RCE on paginated components using `WithPagination` via unsafe hydration class reflection (`GHSA-cj62-77f8-5j8p` / `PKSA-knp3-g5f8-1pwv`) and `#[Authorize]` bypass via reordered parameter keys (`GHSA-mhf7-xp6r-6qrc`) (`SEC-03`, `SEC-12`).
- **Fix:** Mark immutable state with `#[Locked]`, call `$this->authorize(...)` / `Gate::authorize(...)` inside every Livewire action method, compute prices and roles server-side, and keep `livewire/livewire` >= `baselines.json` (`SEC-03`, `SEC-04`, `SEC-12`, `SEC-13`):
  ```php
  declare(strict_types=1);

  use Livewire\Attributes\Locked;
  use Livewire\Component;

  final class EditOrder extends Component
  {
      #[Locked]
      public int $orderId; // client cannot tamper with orderId across Livewire round-trips

      public string $note = '';

      public function save(): void
      {
          $order = auth()->user()->orders()->whereKey($this->orderId)->firstOrFail();
          $this->authorize('update', $order); // re-verify authorization inside every action
          $validated = $this->validate(['note' => ['required', 'string', 'max:500']]);
          $order->update($validated);         // explicit $fillable on Order model (never $guarded = [])
      }
  }
  ```

### Symfony Voters (`#[IsGranted]`), `TrustedProxies`, Fragments & `Process` (`SEC-01`, `SEC-03`, `SEC-12`, `SEC-15`)

- **Tell:** Relying on coarse role checks without object-level `#[IsGranted('edit', 'order')]` Symfony Voters, configuring wildcard proxy trust (`trusted_proxies: '*'` or Laravel `$middleware->trustProxies(at: '*')`) on internet-facing apps, invoking `Process::fromShellCommandline("... $arg")` with user data, or running Symfony components below `baselines.json`.
- **Why:** Wildcard proxy trust permits `X-Forwarded-For`/`X-Forwarded-Host` spoofing (`SEC-15`), `fromShellCommandline` enables shell injection (`SEC-01`), and unpatched Symfony exposes `PdoSessionHandler` dropping PostgreSQL URL TLS options and sending DB passwords in cleartext (`CVE-2026-151726`), crafted multipart `FileBag` pointing `UploadedFile` to arbitrary server files (`CVE-2026-149603`), `UriSigner` parameter-name bypass (`CVE-2026-149628`), Remember-Me cross-provider login (`CVE-2026-149632`), `IpUtils::PRIVATE_SUBNETS` IPv6 transition bypass (`CVE-2026-48736`), `HeaderUtils::split()` ReDoS (`CVE-2026-108082`), Inline Fragment Host/Scheme injection (`CVE-2026-123339`), `X509Authenticator` DN spoofing (`CVE-2026-45063`, `CVE-2026-118513`), and skipped `checkPostAuth()` on programmatic logins (`CVE-2026-123746`) (`SEC-12`).
- **Fix:** Enforce object-level authorization with `#[IsGranted('edit', 'post')]` + Voters (`SEC-03`), pin exact proxy IPs/CIDRs in Laravel `bootstrap/app.php` (`$middleware->trustProxies(at: ['10.0.0.0/8'])`) and Symfony `framework.trusted_proxies` (`SEC-15`), run subprocesses with array arguments (`new Process(['exiftool', '--', $safePath])`), and keep `symfony/http-foundation`, `symfony/security-http`, and `symfony/http-kernel` >= `baselines.json` (`SEC-01`, `SEC-12`, `SEC-15`):
  ```php
  declare(strict_types=1);

  use Symfony\Component\Process\Process;
  use Symfony\Component\Security\Http\Attribute\IsGranted;

  #[IsGranted('ORDER_EXPORT', subject: 'order')]
  public function export(Order $order, string $safeUuidPath): Response
  {
      if (preg_match('#^(?:phar|php|file|data)://#i', $safeUuidPath) === 1) {
          throw new \InvalidArgumentException('Disallowed stream wrapper');
      }
      $process = new Process(['exiftool', '-all=', '--', $safeUuidPath]); // arg array + --, never shell
      $process->setTimeout(10)->mustRun();
      return $this->json(['exported' => true]);
  }
  ```

### Twig SSTI, `|raw` Filter & Sandbox Breakouts (`SEC-01`, `SEC-12`, `WEB-01`)

- **Tell:** Compiling untrusted strings as template sources (`$twig->createTemplate($userInput)`), printing untrusted variables with `{{ content|raw }}`, disabling `autoescape`, or running Twig sandboxes below `baselines.json`.
- **Why:** Compiling user strings as templates yields immediate RCE (`SEC-01`), `|raw` bypasses autoescaping (`WEB-01`), and unpatched Twig permits sandbox escapes via interleaved async/fiber renders (`CVE-2026-156287` in AMPHP/Revolt/ReactPHP/Swoole where exiting a `sandbox` tag or sandboxed `include()` cleared sandbox state globally for concurrent renders), `SourcePolicyInterface` (`CVE-2026-24425`), `use` tag PHP code injection (`CVE-2026-46633`), `__toString()` coercion (`CVE-2026-47732`), and `column` filter allowlist bypass (`CVE-2026-46635`) (`SEC-12`).
- **Fix:** Load templates exclusively from static files on disk with HTML autoescaping enabled, sanitize unavoidable HTML server-side before `|raw`, and keep `twig/twig` >= `baselines.json` (`SEC-01`, `SEC-12`, `WEB-01`).

### SSRF IP Pinning (cURL / Guzzle / Laravel `Http`) & Proxy Downgrade (`SEC-08`, `SEC-12`, `SEC-33`)

- **Tell:** Fetching caller-supplied URLs via `file_get_contents($url)`, `Http::withoutVerifying()`, or Guzzle `'verify' => false` / `'allow_redirects' => true`, relying solely on `FILTER_FLAG_NO_PRIV_RANGE` (which misses CGNAT `100.64.0.0/10` and `::ffff:` IPv4-mapped IPv6), forwarding stored secrets to caller-supplied `base_url`s, or running `guzzlehttp/guzzle` below `baselines.json`.
- **Why:** DNS rebinding, CGNAT/IPv6-mapped addresses, and 3xx redirects reach internal services and `169.254.169.254`, while unpatched Guzzle permits `Proxy` HTTP request header hijacking on CLI application servers (`PKSA-m2sm-vwsc-j9wy`, e.g., RoadRunner/FrankenPHP/Swoole), silent HTTPS-proxy downgrade to cleartext (`CVE-2026-55568`), and host-only cookie leakage (`CVE-2026-67355`) (`SEC-08`, `SEC-12`).
- **Fix:** Validate literal IP hosts directly or resolve DNS, unwrap IPv4-mapped IPv6 (`::ffff:`), reject private/reserved/multicast/CGNAT/NAT64 IPs, disable ambient proxy inheritance (`CURLOPT_PROXY => ''`), pin non-IP hostnames to the resolved IP via `CURLOPT_RESOLVE` with `CURLOPT_PROTOCOLS_STR => 'https'` (libcurl `>= 7.85`; never cleartext `HTTP`), `CURLOPT_FOLLOWLOCATION => false`, explicit `CURLOPT_TIMEOUT`, verified TLS, and keep `guzzlehttp/guzzle` >= `baselines.json` (`SEC-08`, `SEC-12`, `SEC-33`):
  ```php
  function resolvePublicIp(string $host): string
  {
      $trimmed = trim($host, '[]');
      $ips = filter_var($trimmed, FILTER_VALIDATE_IP) !== false
          ? [$trimmed]
          : array_merge(
              array_column(dns_get_record($host, DNS_A) ?: [], 'ip'),
              array_column(dns_get_record($host, DNS_AAAA) ?: [], 'ipv6')
          );
      foreach ($ips as $ip) {
          $packed = @inet_pton($ip);
          if ($packed === false) {
              throw new \RuntimeException("Unparseable IP address: {$ip}");
          }
          if (strlen($packed) === 16) {
              if (ord($packed[0]) === 0xff) {
                  throw new \RuntimeException("Blocked IPv6 multicast address: {$ip}");
              }
              if (substr($packed, 0, 12) === "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00"
                  || substr($packed, 0, 6) === "\x00\x64\xff\x9b\x00\x01") {
                  throw new \RuntimeException("Blocked NAT64 address: {$ip}");
              }
              if (substr($packed, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff") {
                  $ip = inet_ntop(substr($packed, 12)); // unwrap ::ffff:127.0.0.1
              }
          }
          $isPublic = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
          $isCgnat = str_contains($ip, '.') && (ip2long($ip) & 0xFFC00000) === 0x64400000;
          if ($isPublic === false || $isCgnat) {
              throw new \RuntimeException("Blocked non-public address: {$ip}");
          }
      }
      if ($ips === []) {
          throw new \RuntimeException('DNS resolution failed');
      }
      return $ips[0];
  }
  ```
  Set `CURLOPT_PROXY => ''` (blocks ambient `HTTPS_PROXY`/`ALL_PROXY` bypasses), `CURLOPT_PROTOCOLS_STR => 'https'`, `CURLOPT_FOLLOWLOCATION => false`, `CURLOPT_SSL_VERIFYPEER => true`, `CURLOPT_SSL_VERIFYHOST => 2`, and `CURLOPT_TIMEOUT => 10`. For non-IP hostnames (`filter_var(trim($host, '[]'), FILTER_VALIDATE_IP) === false`), format `$resolveIp = str_contains($pinnedIp, ':') ? "[{$pinnedIp}]" : $pinnedIp;` and pass `["{$host}:{$port}:{$resolveIp}"]` (using the validated HTTPS URL `$port`, e.g., `443`) to `CURLOPT_RESOLVE`.

### PHP Production Hardening, Upload Execution & Composer Supply Chain (`SEC-09`, `SEC-11`, `SEC-12`, `SEC-32`)

- **Tell:** Running production with `APP_DEBUG=true`, `display_errors=On`, `expose_php=On`, or `allow_url_include=On`, saving uploads inside `public/` where PHP-FPM/Apache can execute `.php`/`.phtml` files, running an EOL PHP runtime (below `ecosystems.php.runtime_baselines.supported_min` in `baselines.json`), or deploying with `composer update` instead of a locked `composer.lock`.
- **Why:** `APP_DEBUG=true` dumps `.env` secrets (`APP_KEY`, DB credentials) and exposes debug page XSS (`CVE-2026-102279`) (`SEC-11`), web-root uploads enable webshell RCE (`SEC-09`), and unlocked installs allow dependency substitution (`SEC-12`, `SEC-32`).
- **Fix:** Enforce `APP_DEBUG=false`, `display_errors=Off`, `expose_php=Off`, `allow_url_include=Off`, store uploaded files outside `public/` under random UUID names after verifying MIME magic bytes with `finfo_file`, install via `composer install --no-dev --no-interaction --prefer-dist`, run `composer audit --format=json`, and meet `ecosystems.php` in `baselines.json` (`SEC-09`, `SEC-11`, `SEC-12`, `SEC-32`).

## PHP Backend Security Checklist

- [ ] `declare(strict_types=1);`, strict `===` / `in_array(..., true)`, `hash_equals()`, zero `unserialize()` on untrusted data, and stream wrappers (`phar://`, `php://`) rejected on file paths (`SEC-01`, `SEC-04`, `SEC-07`, `SEC-09`).
- [ ] Laravel uses explicit `$fillable` (no `$guarded = []`), `$request->validated()`, parameterized `*Raw()` queries, Policies + scoped relations, `{{ }}` escaping, and a supported Laravel branch >= `baselines.json` (`SEC-01`, `SEC-03`, `SEC-04`, `SEC-12`, `WEB-01`).
- [ ] Livewire locks immutable public properties (`#[Locked]`), enforces authorization in every action, and meets `baselines.json` (`SEC-03`, `SEC-04`, `SEC-12`).
- [ ] Symfony enforces object-level `#[IsGranted]` Voters, exact `trusted_proxies` CIDRs, array-argument `Process`, and static autoescaped Twig templates without untrusted `|raw` (`SEC-01`, `SEC-03`, `SEC-15`, `WEB-01`).
- [ ] Outbound cURL/Guzzle/Laravel `Http` calls validate + pin public IPs (`CURLOPT_RESOLVE`, blocking CGNAT and `::ffff:`), disable auto-redirects, verify TLS, and set explicit timeouts (`SEC-08`, `SEC-33`).
- [ ] Production sets `APP_DEBUG=false` and `display_errors=Off`, uploads live outside `public/`, `composer audit --format=json` passes, and PHP + Packagist versions meet `ecosystems.php` in `baselines.json` (`SEC-09`, `SEC-11`, `SEC-12`, `SEC-32`).
