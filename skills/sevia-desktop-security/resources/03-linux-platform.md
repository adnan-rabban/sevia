# Linux Desktop Security Deep Dive (Wayland, Flatpak, Snap, Polkit & IPC)

> Platform OS resource for [`sevia-desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets Linux (`flatpak/*.json`/`*.yml`, `snapcraft.yaml`, `.desktop`, AppImage/Debian/RPM packaging, Polkit `.policy`, GTK/Qt/Wayland, or a Linux-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks—this file covers Linux OS controls with zero framework duplication.

## Target OS Baseline & Standards Cross-Walk

Target **Wayland + `xdg-desktop-portal`** first (using `fallback-x11` only when required), strict package confinement (**Flatpak** or **strict Snap**), per-app portal secret storage (**`org.freedesktop.portal.Secret`** in Flatpak, or Secret Service `libsecret` / KWallet natively), and kernel-enforced peer/process boundaries (`SO_PEERCRED`, Polkit `system-bus-name`, `PR_SET_DUMPABLE`).

| OWASP Desktop (`DA1`–`DA10`) | Key `CWE` / `NIST SSDF` Anchors | Linux `DSK-*` Controls |
| :--- | :--- | :--- |
| **`DA1`** Injections / **`DA2`** Broken Auth | `CWE-78`, `CWE-88`, `CWE-367` (`PW.5`) | `DSK-02`, `DSK-05`, `DSK-06` (`.desktop -- %u`, `SO_PEERCRED`, Polkit `system-bus-name`) |
| **`DA3`** Sensitive Data / **`DA4`** Crypto | `CWE-312`, `CWE-214`, `CWE-347` (`PS.2`) | `DSK-03`, `DSK-04`, `DSK-10`, `DSK-11` (`org.freedesktop.portal.Secret`, `PR_SET_DUMPABLE`, GPG/Ed25519) |
| **`DA5`** Authorization / **`DA6`** Misconfig | `CWE-269`, `CWE-59`, `CWE-732` (`PW.9`) | `DSK-08`, `DSK-14` (Flatpak/Snap strict confinement, Polkit no `<allow_any>yes</allow_any>`) |
| **`DA7`** Insecure Comm / **`DA8`** Code Quality | `CWE-295`, `CWE-426`, `CWE-427` | `DSK-06`, `DSK-07`, `DSK-09` (`$XDG_RUNTIME_DIR` `0700`, no empty `LD_LIBRARY_PATH`/writable `RPATH`) |
| **`DA9`** Vulnerable Components / **`DA10`** Logging | `CWE-1104`, `CWE-532`, `CWE-778` (`RV.1`) | `DSK-11`, `DSK-12` (patched `flatpak`/`xdg-desktop-portal`/`app-builder-lib`, redacted logs) |

## Patterns

### Flatpak Sandbox Escapes, Portal CVEs, X11 Sniffing & Snap Confinement (`DSK-07`, `DSK-12`, `DSK-14`)

- **Tell:** Shipping Flatpak `finish-args` containing `--filesystem=host`, `--filesystem=host-os`, `--filesystem=home`, `--filesystem=xdg-config` / `xdg-config/autostart`, `--socket=session-bus`, `--socket=system-bus`, `--socket=x11` without Wayland preference, `--socket=pulseaudio` when audio is unneeded, `--allow=devel`, `--device=all`, `--talk-name=org.freedesktop.Flatpak`, `--talk-name=org.freedesktop.systemd1`, direct `--talk-name=org.freedesktop.secrets`, or `--talk-name=org.a11y.Bus` when accessibility automation is unneeded; or packaging Snaps with `confinement: classic`.
- **Why:** Granting `org.freedesktop.Flatpak` (`flatpak-spawn --host`), `org.freedesktop.systemd1`, `--allow=devel` (`ptrace`), or raw `session-bus` bypasses Bubblewrap isolation for immediate host command execution. Direct `--talk-name=org.freedesktop.secrets` exposes **every other app's** keyring entries instead of isolating per-app secrets, while broad `org.a11y.Bus` (AT-SPI) access can read accessible UI trees and input events across desktop windows. Writable `xdg-config/autostart` lets a compromised app drop an unsandboxed `.desktop` launcher. Under legacy X11, any client can globally sniff keystrokes. Moreover, 2026 Flatpak / `xdg-desktop-portal` / PipeWire sandbox escapes (`CVE-2026-34078` CVSS 10.0 & `CVE-2026-55888` portal symlink/`SaveFiles` traversal, `CVE-2026-40354` `g_file_trash` symlink host-file trashing, `CVE-2026-55889` predictable `FileTransfer` key drag-and-drop/copy-paste theft, `CVE-2026-90616` internal cache/tmp symlink redirect, `CVE-2026-97023` & `CVE-2026-97024` deploy-dir path traversal root delete/write, `CVE-2026-133842` `flatpak-system-helper` `EMFILE` extra-data LPE, `CVE-2026-133845` `flatpak-portal Spawn()` FD conflict sandbox escape, and `CVE-2026-5674` PipeWire PulseAudio socket cookie trust) underscore keeping both manifest grants minimal and host portal/Flatpak runtimes patched (`DSK-07`, `DSK-12`, `DSK-14`).
- **Fix:** Prefer `--socket=wayland` (`--socket=fallback-x11` only when required) and `xdg-desktop-portal` (`FileChooser`, `OpenURI`, and **`org.freedesktop.portal.Secret`** for per-app master secrets—never raw `org.freedesktop.secrets`); omit unnecessary `--socket=pulseaudio`, `--device=all`, and `--allow=devel`; audit manifests with `flatpak info --show-permissions <app-id>`; enforce `confinement: strict` with minimal `plugs` (`network`, `desktop`, `password-manager-service`) in `snapcraft.yaml`; and keep `flatpak` / `xdg-desktop-portal` patched (`DSK-12`, `DSK-14`):
  ```yaml
  # Flatpak least-privilege finish-args (no host/home/session-bus/Flatpak/systemd1)
  finish-args:
    - --share=ipc
    - --share=network
    - --socket=wayland
    - --socket=fallback-x11
    - --device=dri
  ```

### AppImage Unsandboxed Execution, Distro Maintainer Scripts, `Landlock`/`seccomp-bpf`, `LD_LIBRARY_PATH` & WebKitGTK/Wails (`DSK-01`, `DSK-04`, `DSK-08`, `DSK-09`, `DSK-14`)

- **Tell:** Distributing unsigned AppImages (or enabling unsigned `AppImageUpdate`/`zsync` delta updates lacking TUF freeze/rollback protection and trusting mutable `/tmp/.mount_*` FUSE mount paths) as the sole Linux artifact, building AppImages with outdated `app-builder-lib` (`CVE-2026-54672`), shipping `.deb`/`.rpm` `postinst`/`preinst` root scripts that run `chmod 777`, `chown -R` on user-owned paths, or `curl | sh`, setting `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1`, instructing users on Ubuntu 24.04+ (`kernel.apparmor_restrict_unprivileged_userns`) to pass `--no-sandbox` or disable user namespaces globally, or shipping unpatched WebKitGTK/Wails IPC bridges (`GHSA-r5j2-ghh9-2jqw`, `CVE-2026-34157`, `GHSA-r7hq-45w4-mfcx`, `GHSA-qg59-r6hv-pvm6`).
- **Why:** AppImages mount a SquashFS bundle via FUSE under `/tmp/.mount_*` with **no built-in OS sandbox** and no OS-enforced signature verification at launch—unsigned `AppImageUpdate`/`zsync` flows allow silent binary replacement, and unpatched `app-builder-lib` injected empty path elements into AppImage `LD_LIBRARY_PATH` (`CVE-2026-54672`), permitting local CWD `.so` hijacking. Reckless `.deb`/`.rpm` `postinst`/`preinst` scripts run as `root` and are trivially abused via user-dir symlinks (`chown -R` / `chmod` LPE) or network MitM (`curl | sh`). Passing `--no-sandbox` or disabling the WebKitGTK sandbox strips renderer isolation completely, turning any XSS or argument-injection flaw into unconfined host-user RCE. In Go/Wails desktop apps, unpatched bridges exposed Linux WebKitGTK iframe origin-validation bypasses (`GHSA-r5j2-ghh9-2jqw`), `BindingsAllowedOrigins` suffix bypasses (`CVE-2026-34157`), `/wails/runtime` GET CSRF (`GHSA-r7hq-45w4-mfcx`), and dev WebSocket IPC missing `Origin` checks (`GHSA-qg59-r6hv-pvm6`) (`DSK-01`, `DSK-04`, `DSK-08`, `DSK-09`, `DSK-14`).
- **Fix:** Prefer Flatpak, strict Snap, or signed distro packages (`.deb`/`.rpm` with native AppArmor profiles and declarative `systemd-tmpfiles`/package metadata—keeping any unavoidable `postinst`/`preinst` scripts free of `chmod 777`, recursive `chown -R` on user-writable paths, or remote shell pipes) whenever sandboxing is required; for standalone native/AppImage binaries or untrusted media/plugin workers, apply Linux **`Landlock`** filesystem rules + **`seccomp-bpf`** syscall filters for self-sandboxing, require embedded TUF-aligned signature/expiry/anti-rollback verification before applying any `AppImageUpdate` delta, and never treat `/tmp/.mount_*` paths as persistent trust anchors. Never default to `--no-sandbox` or disable WebKitGTK sandboxing, upgrade `electron-builder`/`app-builder-lib` (`CVE-2026-54672`) and Wails (`govulncheck`), publish detached GPG/Ed25519 signatures, and pin updater public keys inside the app binary (`DSK-04`, `DSK-08`, `DSK-09`, `DSK-14`).

### Polkit, D-Bus, `systemd` Service Sandboxing & SUID / `setcap` Minimization (`DSK-02`, `DSK-06`, `DSK-08`)

- **Tell:** Privileged Linux helper daemons authenticating D-Bus callers using bare PIDs, shipping `/etc/dbus-1/system.d/*.conf` policies with overly broad `<policy context="default"><allow send_destination="..."/>` rules lacking interface/method restrictions or Polkit checks, writing Polkit `.policy` files with `<allow_any>yes</allow_any>`, installing `SUID root` helper binaries or broad file capabilities (`setcap cap_sys_admin,cap_dac_override+ep`), shipping `systemd` helper units running as unconfined `root` without sandboxing directives, or forwarding unvalidated D-Bus parameters into file paths or shell commands.
- **Why:** Bare PID checks suffer from *PID-recycling race* spoofing. A broad `<policy context="default"><allow send_destination="..."/>` rule in D-Bus system `.conf` lets any unprivileged local user, container, or compromised service invoke every method on the privileged system-bus helper unless each sensitive method enforces Polkit authorization. In Polkit `.policy` files, `allow_any` matches **non-session callers** (containers, cron jobs, web daemons, background services)—setting `<allow_any>yes</allow_any>` lets restricted non-desktop processes bypass console authorization. `SUID root` helpers, broad `setcap` binaries, and unsandboxed `systemd` services turn any local parser/env bug directly into root LPE (`DSK-06`, `DSK-08`).
- **Fix:** Identify D-Bus callers via **`system-bus-name`** (kernel-bound `SO_PEERCRED` tracked by the D-Bus daemon) or the full `(pid, start-time, uid)` triplet when `unix-process` is unavoidable, scope `/etc/dbus-1/system.d/*.conf` rules explicitly by `send_interface`/`send_member` (denying privileged methods under `context="default"` or gating every handler behind Polkit), set `<allow_any>` and `<allow_inactive>` to `no` or `auth_admin` in `.policy` files, eliminate `SUID root` helpers and broad `setcap` capabilities (preferring Polkit + narrow D-Bus/portal), validate all D-Bus arguments strictly, and harden helper `systemd` units (`DSK-02`, `DSK-06`, `DSK-08`):
  ```ini
  [Service]
  DynamicUser=yes
  NoNewPrivileges=yes
  ProtectSystem=strict
  ProtectHome=yes
  PrivateTmp=yes
  CapabilityBoundingSet=
  SystemCallFilter=@system-service
  ```

### Unix Domain Sockets (`SO_PEERCRED`), Abstract Sockets, Loopback MCP & `$XDG_RUNTIME_DIR` (`DSK-03`, `DSK-06`, `DSK-10`)

- **Tell:** Binding local IPC Unix sockets or creating temp/lock files at predictable paths under `/tmp`, using Linux **abstract namespace Unix sockets** (`\0name`) without peer authentication, binding local HTTP/WebSocket/MCP helper servers to `0.0.0.0` (or leaving `127.0.0.1` servers without auth + `Origin`/`Host` validation), trusting client-sent UIDs on sockets, or storing tokens in plaintext under `~/.config` / `~/.local/share`.
- **Why:** Predictable paths in world-writable `/tmp` enable symlink/TOCTOU overwrites and local socket hijacking. Abstract namespace Unix sockets (`\0name`) have **no filesystem DAC permissions**, allowing any local user or container sharing the network namespace to connect unless `SO_PEERCRED` is enforced. Unauthenticated loopback HTTP/SSE/MCP servers are exposed to browser CSRF and **DNS rebinding**. Plaintext config files expose session tokens to any local reader (`DSK-03`, `DSK-06`, `DSK-10`).
- **Fix:** Place pathname Unix sockets inside a verified user-owned **`0700`** directory under `$XDG_RUNTIME_DIR/<app>/` with `0600` socket permissions (avoid abstract sockets, or strictly enforce kernel **`SO_PEERCRED`** `cred.uid == geteuid()`), bind loopback HTTP/WS/MCP servers strictly to `127.0.0.1`/`::1` with a CSPRNG bearer token and strict `Origin` + `Host` allowlist checks, create temporary/decrypted files atomically with `mkstemp()` / `open(..., O_CREAT | O_EXCL | O_NOFOLLOW, 0600)` (deleting decrypted exports immediately), and store secrets via Secret Service (`libsecret` / GNOME Keyring / KWallet), failing closed if no keyring daemon exists (see Electron `basic_text` trap in `resources/stacks/electron.md`) (`DSK-03`, `DSK-06`, `DSK-10`):
  ```c
  // Compile with -D_GNU_SOURCE (required for struct ucred in <sys/socket.h>)
  struct ucred cred;
  socklen_t len = sizeof(cred);
  if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0
      || len != sizeof(cred)
      || cred.uid != geteuid()) {
      close(client_fd); // Reject cross-UID local peer and abort handler
      return;
  }
  ```

### `ptrace` / Core-Dump Memory Extraction, `/proc/<pid>/cmdline`, TLS Revocation & Security Audit Logs (`DSK-07`, `DSK-10`, `DSK-11`, `CWE-778`)

- **Tell:** Passing passwords, API keys, or bearer tokens via CLI arguments (`argv`), leaving default process dumpability (`SUID_DUMP_USER`) enabled in credential vaults/agents, logging unredacted tokens under `~/.local/share/<app>/logs`, disabling OCSP/CRL certificate revocation checks on custom OpenSSL/`rustls` TLS clients, or omitting security event logging (`CWE-778`) on updater, Polkit/IPC, or TLS verification failures.
- **Why:** `/proc/<pid>/cmdline` is world-readable on most distros without `hidepid=2`, exposing CLI secrets to every local user. Default dumpability allows same-user processes to attach via `ptrace(PTRACE_ATTACH)` or harvest plaintext RAM secrets from crash core dumps. Skipping revocation checks accepts revoked certificates, and missing security logs obscure local attack attempts (`DSK-07`, `DSK-10`, `DSK-11`, `CWE-778`).
- **Fix:** Call **`prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)`** paired with **`setrlimit(RLIMIT_CORE, &{0, 0})`** early in secret-handling vaults/daemons (blocks non-root `ptrace`, suppresses core dumps even under `systemd-coredump` pipe handlers, and hardens `/proc/<pid>/` ownership), pass secrets via stdin, `0600` sockets, or Secret Service (never `argv`), mark copied desktop passwords with MIME hint **`x-kde-passwordManagerHint`** (`"secret"`, plus clearing after a short timer) so KDE/Wayland clipboard history managers exclude them, keep certificate revocation/OCSP stapling validation active on custom TLS stacks, and emit secret-redacted `CWE-778` security audit events (updater verification failures, Polkit/D-Bus/IPC denials, TLS errors) to `systemd-journald` / structured logs (`DSK-07`, `DSK-10`, `DSK-11`):
  ```c
  #include <sys/prctl.h>
  #include <sys/resource.h>
  // Early in main() for vaults/daemons: block non-root ptrace and core dumps
  const struct rlimit no_core = { 0, 0 };
  setrlimit(RLIMIT_CORE, &no_core);
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  ```

### `.desktop` URI Argument Injection (`%u`), `xdg-open`, Env Plugin Hijacking & ELF Hardening (`DSK-05`, `DSK-09`)

- **Tell:** Registering `x-scheme-handler` entries as `Exec=/usr/bin/myapp %u` without `--`, quoting field codes (`"%u"` violates the FreeDesktop Desktop Entry Spec), wrapping `Exec=` in `sh -c` / `eval "$@"`, passing unvalidated URLs to `xdg-open`, inheriting untrusted `LD_PRELOAD`/`LD_LIBRARY_PATH`/`GTK_MODULES`/`QT_PLUGIN_PATH` or relative `RPATH`/`RUNPATH` entries, or shipping native C/C++ ELF binaries without `PIE` / `Full RELRO` / `_FORTIFY_SOURCE=3`.
- **Why:** Malicious links starting with `-` can smuggle CLI flags (such as `--inspect-brk` or config overrides) into the binary; quoting `%u` causes undefined launcher behavior under the FreeDesktop specification (launchers already pass `%u` as one argv token); unvalidated `xdg-open` launches `file://` or `smb://` payloads; writable `RPATH`, empty `LD_LIBRARY_PATH`, or untrusted `GTK_MODULES` / `QT_PLUGIN_PATH` load attacker `.so` plugins into the app process; and unhardened ELF binaries make memory corruption trivially exploitable (`DSK-05`, `DSK-09`).
- **Fix:** Separate positional URI inputs with `--` and keep `%u` unquoted in `.desktop` entries, validate parsed URIs against an explicit allowlist (rejecting leading `-` options), allowlist `https:` (plus `mailto:` if needed) before calling `xdg-open`, scrub `GTK_MODULES`/`QT_PLUGIN_PATH`/`LD_PRELOAD`/`LD_LIBRARY_PATH` when spawning privileged helpers or packaged launchers, link `.so` dependencies strictly from immutable system/package paths without writable `RPATH`, and compile native C/C++ desktop binaries with `-fPIE -pie -Wl,-z,relro,-z,now -D_FORTIFY_SOURCE=3 -fstack-protector-strong` (`PIE`, `Full RELRO`) (`DSK-05`, `DSK-09`):
  ```ini
  [Desktop Entry]
  Name=MyApp
  Exec=/usr/bin/myapp -- %u
  Type=Application
  MimeType=x-scheme-handler/myapp;
  ```

## Linux Desktop Security Checklist

- [ ] Flatpak manifests prefer `--socket=wayland` + `xdg-desktop-portal` (`org.freedesktop.portal.Secret`, not raw `org.freedesktop.secrets`) and omit `--filesystem=host`/`host-os`/`home`/`xdg-config/autostart`, `--socket=session-bus`, `--allow=devel`, `--device=all`, and `--talk-name=org.freedesktop.Flatpak`/`systemd1`; Snaps enforce `confinement: strict`; host `flatpak`/`xdg-desktop-portal` stay patched (`CVE-2026-34078`, `CVE-2026-40354`, `CVE-2026-55888`, `CVE-2026-55889`, `CVE-2026-90616`, `CVE-2026-97023`, `CVE-2026-97024`, `CVE-2026-133842`, `CVE-2026-133845`) (`DSK-07`, `DSK-12`, `DSK-14`).
- [ ] Linux distribution prefers sandboxed Flatpak/strict Snap/signed distro packages (`.deb`/`.rpm` `postinst`/`preinst` free of `chmod 777`, user-dir `chown -R`, or `curl | sh`, or `Landlock` + `seccomp-bpf` self-sandboxing for standalone binaries); AppImages never default to `--no-sandbox` or disable WebKitGTK sandboxing, use patched `app-builder-lib` (`CVE-2026-54672`) / Wails (`GHSA-r5j2-ghh9-2jqw`, `CVE-2026-34157`), and ship TUF-aligned cryptographic signatures (`DSK-04`, `DSK-08`, `DSK-09`, `DSK-14`).
- [ ] Polkit helpers authenticate via `system-bus-name` (not bare PID) and never set `<allow_any>yes</allow_any>` on sensitive actions; helper binaries avoid `SUID root` and broad `setcap` grants, and `systemd` services enforce `DynamicUser=yes`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=`, and `SystemCallFilter=@system-service` (`DSK-06`, `DSK-08`).
- [ ] Unix sockets live in user-owned `0700` `$XDG_RUNTIME_DIR/<app>/` (`0600` mode, no unauthenticated abstract `\0` sockets) with kernel `SO_PEERCRED` checks; loopback HTTP/WS/MCP servers bind `127.0.0.1`/`::1` with CSPRNG auth + `Origin`/`Host` validation; temp files use `mkstemp()` / `O_CREAT | O_EXCL | O_NOFOLLOW`; secrets use `org.freedesktop.portal.Secret` / Secret Service (`DSK-03`, `DSK-06`, `DSK-10`).
- [ ] Vault/secret processes call `prctl(PR_SET_DUMPABLE, 0)` + `setrlimit(RLIMIT_CORE, 0)`, pass zero secrets via `argv`, tag copied secrets with `x-kde-passwordManagerHint` (`"secret"`), keep TLS certificate revocation checks intact, and emit secret-redacted `CWE-778` security audit events while scrubbing tokens from `~/.local/share/<app>/logs` and crash reports (`DSK-07`, `DSK-10`, `DSK-11`).
- [ ] `.desktop` URI handlers use unquoted `Exec=... -- %u`, `xdg-open` allowlists `https:` only, launchers/helpers sanitize `LD_LIBRARY_PATH`/`GTK_MODULES`/`QT_PLUGIN_PATH`/writable `RPATH`, and native C/C++ ELFs compile with `PIE`, `Full RELRO`, and `_FORTIFY_SOURCE=3` (`DSK-05`, `DSK-09`).
