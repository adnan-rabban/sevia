# Python Backend Security (`FastAPI`, `Starlette`, `Django`, `Flask/Werkzeug`, `SQLAlchemy`, `httpx`, `PyTorch`)

> Conditional stack pack for [`sevia-web-security/SKILL.md`](../../SKILL.md) (paired with `baselines.json`).

**Activation Condition:** Load this module **only** when the project contains Python backend code (`pyproject.toml`, `requirements*.txt`, `.py` using FastAPI, Starlette, Django, Flask, SQLAlchemy, or `httpx`). All exact minimum patched runtime/PyPI versions and advisories live exclusively in `baselines.json` (`ecosystems.python.runtime_baselines`, `ecosystems.python.packages`, and `ecosystems.python.advisories`).

## Patterns

### `assert` Stripped in Optimized Production Runs (`SEC-03`, `SEC-08`, `SEC-34`)

- **Tell:** Enforcing authorization, ownership, input bounds, or SSRF IP checks with `assert user.is_admin` or `assert ip.is_global`.
- **Why:** Running Python with `-O` or `PYTHONOPTIMIZE=1` silently compiles away every `assert` statement, turning security checks into no-ops (`SEC-34`).
- **Fix:** Always enforce security invariants with explicit `if ...: raise PermissionError(...)` / `HTTPException(status_code=403)` checks (`SEC-03`, `SEC-34`).

### `tarfile` / `zipfile` Zip Slip & `CVE-2025-4517` (`SEC-09`, `SEC-12`)

- **Tell:** Extracting untrusted archives via `tar.extractall(dest)` without `filter="data"`, running unpatched Python runtimes below `ecosystems.python.runtime_baselines` in `baselines.json`, or extracting `zipfile.ZipFile` members without verifying resolved destination paths.
- **Why:** Unfiltered extraction writes arbitrary files via `../` or symlinks, and unpatched Python runtimes suffer **CVE-2025-4517** (CVSS 9.4) where paths exceeding `PATH_MAX` bypass `filter="data"` `os.path.realpath()` checks (`SEC-09`, `SEC-12`).
- **Fix:** Meet `ecosystems.python.runtime_baselines` in `baselines.json`, pass `tar.extractall(dest, filter="data")` with explicit path-length/member caps, reject symlinks/hardlinks, and verify `Path(dest, member).resolve().is_relative_to(Path(dest).resolve())` for ZIP archives (`SEC-09`, `SEC-12`):
  ```python
  from pathlib import Path
  import zipfile

  def extract_zip_safely(zip_path: Path, dest_dir: Path, max_total_bytes: int = 50 * 1024 * 1024) -> None:
      real_dest = dest_dir.resolve()
      total = 0
      with zipfile.ZipFile(zip_path) as zf:
          for info in zf.infolist():
              if (info.external_attr >> 16) & 0o170000 == 0o120000:  # reject symlinks
                  raise ValueError("Symlink entry blocked")
              target = (real_dest / info.filename).resolve()
              if not target.is_relative_to(real_dest):
                  raise ValueError(f"Zip Slip blocked: {info.filename}")
              if info.is_dir():
                  target.mkdir(parents=True, exist_ok=True)
                  continue
              target.parent.mkdir(parents=True, exist_ok=True)
              if target.is_symlink():
                  raise ValueError("Existing target symlink blocked")
              # Stream and count actual decompressed bytes (never trust spoofable info.file_size headers)
              with zf.open(info) as src, target.open("wb") as dst:
                  while chunk := src.read(65_536):
                      total += len(chunk)
                      if total > max_total_bytes:
                          dst.close()
                          target.unlink(missing_ok=True)
                          raise ValueError("Archive exceeds decompression cap")
                      dst.write(chunk)
  ```

### Unsafe Deserialization: `pickle`, `yaml.load()` & `torch.load()` (`SEC-01`, `SEC-04`)

- **Tell:** Deserializing untrusted HTTP, cache, or queue payloads with `pickle.loads()`, `shelve`, `marshal`, `yaml.load(data)` without `SafeLoader`, or loading untrusted ML checkpoints via `torch.load(path)` without `weights_only=True`.
- **Why:** Python `pickle` (also used internally by `torch.load()` when `weights_only=False`) executes arbitrary `__reduce__` callables during deserialization, giving immediate RCE (`SEC-01`, `SEC-04`).
- **Fix:** Use JSON or `safetensors` for untrusted data/weights; always call `yaml.safe_load()`, `defusedxml` for XML, and `torch.load(path, map_location="cpu", weights_only=True)` when loading PyTorch weights (`SEC-01`, `SEC-04`).

### IP-Pinned Outbound `httpx` / `urllib3` SSRF & Credential Forwarding (`SEC-08`, `SEC-12`)

- **Tell:** Calling `httpx.get(url)` / `requests.get(url)` with `verify=False`, default redirect following, check-then-fetch DNS rebinding gaps, forwarding stored API keys to a caller-supplied `base_url`, or running `urllib3` below `baselines.json`.
- **Why:** DNS can rebind between validation and connect, redirects pivot to `169.254.169.254` / `127.0.0.1`, forwarding stored secrets leaks keys even over public hosts, and unpatched `urllib3` leaks sensitive headers cross-origin via `ProxyManager` (`CVE-2026-44431`) (`SEC-08`, `SEC-12`).
- **Fix:** Resolve all addresses with `socket.getaddrinfo()`, unwrap IPv4-mapped IPv6 (`ipv4_mapped`), reject non-global/multicast IPs explicitly (never via `assert`), connect directly to the pinned IP via `httpx.Client(trust_env=False, follow_redirects=False, timeout=10.0)` (disabling ambient `HTTP_PROXY`/`HTTPS_PROXY` inheritance) with `extensions={"sni_hostname": host}`, never attach stored server credentials to caller-supplied origins, and keep `urllib3` >= `baselines.json` (`SEC-08`, `SEC-12`, `SEC-33`):
  ```python
  import ipaddress, socket, httpx

  NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))

  def resolve_public_ips(host: str, port: int) -> list[str]:
      infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
      safe: list[str] = []
      for *_, sockaddr in infos:
          ip = ipaddress.ip_address(sockaddr[0])
          if getattr(ip, "ipv4_mapped", None):  # ::ffff:127.0.0.1 -> 127.0.0.1
              ip = ip.ipv4_mapped
          is_nat64 = ip.version == 6 and any(ip in net for net in NAT64_NETS)
          if (not ip.is_global) or ip.is_multicast or is_nat64:
              raise ValueError(f"blocked non-public address: {ip}")
          safe.append(str(ip))
      if not safe:
          raise ValueError("no address resolved")
      return safe

  def fetch_pinned_https(host: str, path: str, port: int = 443) -> httpx.Response:
      if not path.startswith("/") or path.startswith("//") or any(c in path for c in ("\r", "\n", "@", "\\")):
          raise ValueError("invalid request path")
      if not (1 <= port <= 65535):
          raise ValueError("invalid port")
      pinned_ip = resolve_public_ips(host, port)[0]
      ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
      host_header = host if port == 443 else f"{host}:{port}"
      with httpx.Client(trust_env=False, follow_redirects=False, timeout=10.0) as client:
          return client.get(
              f"https://{ip_host}:{port}{path}",
              headers={"Host": host_header},
              extensions={"sni_hostname": host},
          )
  ```

### Django Production Hardening, `RawSQL`/`extra()` & `mark_safe()` (`SEC-01`, `SEC-02`, `SEC-11`, `SEC-15`, `WEB-01`)

- **Tell:** Deploying Django with `DEBUG = True`, `ALLOWED_HOSTS = ["*"]`, a hardcoded `SECRET_KEY`, string-interpolated `RawSQL(...)` / `.extra(where=...)`, unpacking untrusted dicts directly into `.filter(**params)` / `Q(**params)` (exposing `_connector` or relational filter leaks), `mark_safe(user_input)`, or Django versions below `baselines.json`.
- **Why:** `DEBUG = True` leaks settings and tracebacks (`SEC-11`), `ALLOWED_HOSTS = ["*"]` allows Host header poisoning (`SEC-15`), interpolated `RawSQL`/`extra()` causes SQLi (`SEC-01`), `mark_safe()` disables template autoescaping (`WEB-01`), and unpatched Django exposes critical SQL injection in `range`/`in` lookups involving percent signs (`CVE-2026-132092`) and `_connector` dict-expansion SQLi (`CVE-2025-64459`) alongside `RasterField` file-write and `truncatechars_html` XSS CVEs (`SEC-01`, `SEC-12`).
- **Fix:** Enforce `DEBUG = False`, explicit `ALLOWED_HOSTS`, env-loaded `SECRET_KEY`, `SECURE_SSL_REDIRECT = True`, `SESSION_COOKIE_SECURE = True`, pass user values only via explicit allowlisted filter keys and `params` tuples (never `**request.GET` dict expansion or string interpolation in `RawSQL`/`.extra()`), avoid `mark_safe()` on untrusted strings, and keep `Django` >= `baselines.json` (`SEC-01`, `SEC-02`, `SEC-11`, `SEC-12`, `SEC-15`).

### FastAPI / Starlette Middleware, `Depends()` & Request Limits (`SEC-03`, `SEC-04`, `SEC-11`, `SEC-15`, `SEC-27`)

- **Tell:** Mounting `TrustedHostMiddleware` with default `allowed_hosts=["*"]`, combining `CORSMiddleware(allow_origins=["*"], allow_credentials=True)`, returning raw SQLAlchemy models without `response_model`, skipping ownership checks inside `Depends(...)` / DAL queries, or running unpatched `starlette`, `python-multipart`, or `Werkzeug` below `baselines.json`.
- **Why:** Wildcard `allowed_hosts` allows Host header injection (`SEC-15`), unframed ORM objects leak password hashes (`SEC-11`), and unpatched Starlette/Werkzeug/python-multipart versions expose form-limit DoS (`CVE-2026-54283`), Windows UNC `StaticFiles` SSRF (`CVE-2026-48818`), and Windows device-name DoS in `safe_join()` (`CVE-2026-102598`) (`SEC-12`, `SEC-27`).
- **Fix:** Configure `TrustedHostMiddleware(allowed_hosts=["api.example.com"])`, parse bodies with Pydantic v2 `ConfigDict(extra="forbid")`, serialize responses via explicit `response_model`, enforce auth + owner predicates in `Depends(...)` and queries (never via `assert`), and keep `starlette`, `python-multipart`, and `Werkzeug` >= `baselines.json` (`SEC-03`, `SEC-04`, `SEC-11`, `SEC-12`, `SEC-15`, `SEC-27`):
  ```python
  from fastapi import Depends, FastAPI, HTTPException
  from pydantic import BaseModel, ConfigDict

  class ProfilePatch(BaseModel):
      model_config = ConfigDict(extra="forbid")  # rejects injected role/credits (SEC-04)
      display_name: str

  class ProfileOut(BaseModel):
      id: str
      display_name: str  # explicit output DTO excludes password_hash / mfa_secret (SEC-11)

  @app.patch("/orders/{order_id}", response_model=ProfileOut)
  async def update_order(order_id: str, body: ProfilePatch, user=Depends(get_current_user), db=Depends(get_db)):
      row = await db.fetch_order(order_id=order_id, tenant_id=user.tenant_id, user_id=user.id)
      if row is None:
          raise HTTPException(status_code=404, detail="Not found")  # explicit raise, never assert
      return await db.update_display_name(row.id, body.display_name)
  ```

### Jinja2 SSTI, `Markup()` & `SandboxedEnvironment` Breakout (`SEC-01`, `SEC-12`, `WEB-01`)

- **Tell:** Building templates from untrusted input (`jinja2.Template(user_input)`), wrapping untrusted strings with `markupsafe.Markup(user_input)`, or running `SandboxedEnvironment` on `Jinja2` below `baselines.json`.
- **Why:** Direct template compilation yields immediate RCE (`SEC-01`), `Markup()` bypasses HTML escaping (`WEB-01`), and unpatched Jinja2 permits sandbox breakout via the `|attr` filter (`CVE-2025-27516`, CVSS 8.8) (`SEC-12`).
- **Fix:** Load templates strictly from static files with `autoescape=True`, pass untrusted values only as template context variables, and keep `Jinja2` >= `baselines.json` (`SEC-01`, `SEC-12`, `WEB-01`).

### PyPI Supply Chain, `.pth` Persistence & Auth/Image Packages (`SEC-12`, `SEC-32`)

- **Tell:** Installing unpinned PyPI dependencies in CI without hashes/lockfiles, ignoring unexpected `.pth` files in `site-packages`, reusing a shared mutable `options` dict across `PyJWT` `jwt.decode()` calls or mixing HMAC with asymmetric algorithms, or running `Authlib` / `PyJWT` / `Pillow` below patched versions in `baselines.json` / `pip-audit`.
- **Why:** Compromised PyPI packages plant `.pth` files that auto-execute on every Python startup without an explicit `import`, while unpatched `PyJWT` suffers algorithm confusion with mutated PEM keys (`CVE-2026-102268`) and mutable `options` dict pollution leaving `exp`/`aud` checks permanently disabled (`CVE-2026-103001`), and unpatched `Authlib` (`CVE-2026-27962` JWK header injection) and `Pillow` (`CVE-2026-42310`/`112900` parser DoS/heap flaws) compromise authentication and image pipelines (`SEC-06`, `SEC-09`, `SEC-12`).
- **Fix:** Install deterministically with `uv sync --locked --no-dev` or `pip install --require-hashes -r requirements.txt`, pass fresh immutable `options` dicts and single-family `algorithms` lists to `jwt.decode()`, run `pip-audit --format json`, and keep `Authlib`, `PyJWT`, and `Pillow` patched (`SEC-06`, `SEC-12`, `SEC-32`).

## Python Backend Security Checklist

- [ ] Zero `assert` statements used for authorization, ownership, or SSRF guards (`SEC-34`).
- [ ] `tarfile.extractall()` uses `filter="data"` on a patched Python runtime (`>= baselines.json`) and `zipfile` validates canonical destination prefixes (`SEC-09`, `SEC-12`).
- [ ] No `pickle.loads()`, `yaml.load()`, or `torch.load(..., weights_only=False)` on untrusted inputs (`SEC-01`, `SEC-04`).
- [ ] Outbound `httpx`/`requests` pins resolved public IPs (`sni_hostname`, `follow_redirects=False`, strict TLS) and never forwards stored secrets to caller-supplied `base_url`s (`SEC-08`).
- [ ] Django enforces `DEBUG = False`, explicit `ALLOWED_HOSTS`, parameterized `RawSQL`, and no untrusted `mark_safe()`; FastAPI enforces `TrustedHostMiddleware`, Pydantic `extra="forbid"`, and `response_model` (`SEC-01`, `SEC-04`, `SEC-11`, `SEC-15`).
- [ ] Templates load from static files with `autoescape=True` and no untrusted `Markup()`; `pip-audit` passes and PyPI packages meet `ecosystems.python.packages` in `baselines.json` (`SEC-01`, `SEC-12`, `SEC-32`).
