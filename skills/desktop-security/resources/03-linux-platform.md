# Linux Desktop Security Deep Dive (Wayland, Flatpak, Snap, Polkit & IPC)

> Platform OS resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets Linux (`flatpak/*.json`/`*.yml`, `snapcraft.yaml`, `.desktop`, AppImage/Debian/RPM packaging, Polkit `.policy`, GTK/Qt/Wayland, or a Linux-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks—this file covers Linux OS controls with zero framework duplication.

## Target OS Baseline

Target **Wayland + `xdg-desktop-portal`** first (using `fallback-x11` only when required), strict package confinement (**Flatpak** or **strict Snap**), explicit Secret Service (`libsecret` / KWallet) availability checks, and kernel-enforced peer/process boundaries (`SO_PEERCRED`, Polkit `system-bus-name`, `PR_SET_DUMPABLE`).

## Patterns

### Flatpak Sandbox Escapes, X11 Sniffing & Snap Confinement (`DSK-07`, `DSK-14`)

- **Tell:** Shipping Flatpak `finish-args` containing `--filesystem=host`, `--filesystem=home`, `--filesystem=xdg-config` / `xdg-config/autostart`, `--socket=session-bus`, `--socket=system-bus`, `--socket=x11` without Wayland preference, `--talk-name=org.freedesktop.Flatpak`, or `--talk-name=org.freedesktop.systemd1`; or packaging Snaps with `confinement: classic`.
- **Why:** Granting `org.freedesktop.Flatpak` (`flatpak-spawn --host`), `org.freedesktop.systemd1`, or raw `session-bus` bypasses Bubblewrap isolation for immediate host command execution. Writable `xdg-config/autostart` lets a compromised app drop a `.desktop` launcher into `~/.config/autostart/` that runs unsandboxed on next login. Under legacy X11, any connected client shares the display trust domain and can globally sniff keystrokes and read other windows (`DSK-07`, `DSK-14`).
- **Fix:** Prefer `--socket=wayland` (`--socket=fallback-x11` only when required) and `xdg-desktop-portal` for file pickers, URI launching, notifications, and `org.freedesktop.secrets`; audit manifests with `flatpak info --show-permissions <app-id>`; enforce `confinement: strict` with minimal `plugs` (`network`, `desktop`, `password-manager-service`) in `snapcraft.yaml` (`DSK-14`):
  ```yaml
  # Flatpak least-privilege finish-args (no host/home/session-bus/Flatpak/systemd1)
  finish-args:
    - --share=ipc
    - --share=network
    - --socket=wayland
    - --socket=fallback-x11
    - --device=dri
  ```

### AppImage Unsandboxed Execution & User-Namespace `--no-sandbox` Trap (`DSK-04`, `DSK-08`, `DSK-14`)

- **Tell:** Distributing unsigned AppImages as the sole Linux artifact, or instructing users on Ubuntu 24.04+ (`kernel.apparmor_restrict_unprivileged_userns`) to pass `--no-sandbox` or disable user namespaces globally when bundled Chromium/WebView SUID helpers fail inside FUSE mounts.
- **Why:** AppImages mount a SquashFS bundle with **no built-in OS sandbox** and no OS-enforced signature check at launch. Passing `--no-sandbox` strips internal renderer isolation completely, turning any renderer/XSS or argument-injection flaw into immediate unconfined host-user code execution (`DSK-04`, `DSK-14`).
- **Fix:** Prefer Flatpak, strict Snap, or signed distro packages (`.deb`/`.rpm` with native AppArmor profiles) whenever sandboxing is required. When shipping AppImages, never default to `--no-sandbox`, publish detached GPG/Ed25519 signatures, and pin updater public keys inside the app binary (`DSK-04`, `DSK-14`).

### Polkit & D-Bus Privilege Boundaries (`system-bus-name` & `allow_any`) (`DSK-02`, `DSK-06`, `DSK-08`)

- **Tell:** Privileged Linux helper daemons authenticating D-Bus callers using bare PIDs, writing Polkit `.policy` files with `<allow_any>yes</allow_any>`, or forwarding unvalidated D-Bus parameters into file paths or shell commands.
- **Why:** Bare PID checks suffer from *PID-recycling race* spoofing. In Polkit `.policy` files, `allow_any` matches **non-session callers** (containers, cron jobs, web daemons, background services)—setting `<allow_any>yes</allow_any>` lets restricted non-desktop processes bypass console authorization (`DSK-06`, `DSK-08`).
- **Fix:** Identify D-Bus callers via **`system-bus-name`** (kernel-bound `SO_PEERCRED` tracked by the D-Bus daemon) or the full `(pid, start-time, uid)` triplet when `unix-process` is unavoidable, set `<allow_any>` and `<allow_inactive>` to `no` or `auth_admin` in `.policy` files, and validate all D-Bus arguments strictly (`DSK-02`, `DSK-06`, `DSK-08`).

### Unix Domain Sockets (`SO_PEERCRED`), `$XDG_RUNTIME_DIR` & Symlink Races (`DSK-03`, `DSK-06`, `DSK-10`)

- **Tell:** Binding local IPC Unix sockets or creating temp/lock files at predictable paths under `/tmp`, trusting client-sent UIDs on sockets, or storing tokens in plaintext under `~/.config` / `~/.local/share`.
- **Why:** Predictable paths in world-writable `/tmp` enable symlink/TOCTOU overwrites and local socket hijacking by other users. Plaintext config files expose session tokens to any local reader (`DSK-03`, `DSK-06`, `DSK-10`).
- **Fix:** Place Unix sockets inside a verified user-owned **`0700`** directory under `$XDG_RUNTIME_DIR/<app>/` with `0600` socket permissions, authenticate peers via kernel **`SO_PEERCRED`** (`struct ucred`), create temporary/decrypted files atomically with `mkstemp()` / `open(..., O_CREAT | O_EXCL | O_NOFOLLOW, 0600)` (deleting decrypted exports immediately), and store secrets via Secret Service (`libsecret` / GNOME Keyring / KWallet), failing closed if no keyring daemon exists (see Electron `basic_text` trap in `resources/stacks/electron.md`) (`DSK-03`, `DSK-06`, `DSK-10`):
  ```c
  struct ucred cred;
  socklen_t len = sizeof(cred);
  if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 || cred.uid != geteuid()) {
      close(client_fd); // Reject cross-UID local peer
  }
  ```

### `ptrace` / Core-Dump Memory Extraction & `/proc/<pid>/cmdline` Exposure (`DSK-10`, `DSK-11`)

- **Tell:** Passing passwords, API keys, or bearer tokens via CLI arguments (`argv`), leaving default process dumpability (`SUID_DUMP_USER`) enabled in credential vaults/agents, or logging unredacted tokens under `~/.local/share/<app>/logs`.
- **Why:** `/proc/<pid>/cmdline` is world-readable on most distros without `hidepid=2`, exposing CLI secrets to every local user. Default dumpability allows same-user processes to attach via `ptrace(PTRACE_ATTACH)` or harvest plaintext RAM secrets from crash core dumps (`DSK-10`, `DSK-11`).
- **Fix:** Call **`prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)`** early in secret-handling vaults/daemons (blocks non-root `ptrace`, suppresses core dumps, and hardens `/proc/<pid>/` ownership), pass secrets via stdin, `0600` sockets, or Secret Service (never `argv`), and scrub tokens/keys from local logs and crash uploads (`DSK-10`, `DSK-11`):
  ```c
  #include <sys/prctl.h>
  // Early in main() for vaults/daemons: block non-root ptrace and core dumps
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  ```

### `.desktop` URI Argument Injection (`%u`), `xdg-open` & Dynamic Linking (`DSK-05`, `DSK-09`)

- **Tell:** Registering `x-scheme-handler` entries as `Exec=/usr/bin/myapp %u` without `--` (or wrapping in `sh -c` / `eval "$@"`), passing unvalidated URLs to `xdg-open`, or loading `.so` helpers via untrusted `LD_PRELOAD`/`LD_LIBRARY_PATH` or relative `RPATH`/`RUNPATH` entries.
- **Why:** Malicious links starting with `-` can smuggle CLI flags (such as `--inspect-brk` or config overrides) into the binary; unvalidated `xdg-open` launches `file://` or `smb://` payloads; writable `RPATH` or `LD_LIBRARY_PATH` allows local `.so` preloading (`DSK-05`, `DSK-09`).
- **Fix:** Separate positional URI inputs with `--` in `.desktop` entries, validate parsed URIs against an explicit allowlist (rejecting leading `-` options), allowlist `https:` (plus `mailto:` if needed) before calling `xdg-open`, and link `.so` dependencies strictly from immutable system/package paths without writable `RPATH`/`LD_LIBRARY_PATH` (`DSK-05`, `DSK-09`):
  ```ini
  [Desktop Entry]
  Name=MyApp
  Exec=/usr/bin/myapp -- "%u"
  Type=Application
  MimeType=x-scheme-handler/myapp;
  ```

## Linux Desktop Security Checklist

- [ ] Flatpak manifests prefer `--socket=wayland` + `xdg-desktop-portal` and omit `--filesystem=host`/`home`/`xdg-config/autostart`, `--socket=session-bus`, and `--talk-name=org.freedesktop.Flatpak`/`systemd1`; Snaps enforce `confinement: strict` (`DSK-07`, `DSK-14`).
- [ ] Linux distribution prefers sandboxed Flatpak/strict Snap/signed distro packages; AppImages never default to `--no-sandbox` and ship cryptographic signatures (`DSK-04`, `DSK-14`).
- [ ] Polkit helpers authenticate via `system-bus-name` (not bare PID) and never set `<allow_any>yes</allow_any>` on sensitive actions (`DSK-06`, `DSK-08`).
- [ ] Unix sockets live in user-owned `0700` `$XDG_RUNTIME_DIR/<app>/` (`0600` mode) with kernel `SO_PEERCRED` checks; temp files use `mkstemp()` / `O_CREAT | O_EXCL | O_NOFOLLOW`; secrets use Secret Service (`DSK-03`, `DSK-06`, `DSK-10`).
- [ ] Vault/secret processes call `prctl(PR_SET_DUMPABLE, 0)`, pass zero secrets via `argv`, and scrub tokens from `~/.local/share/<app>/logs` and crash reports (`DSK-10`, `DSK-11`).
- [ ] `.desktop` URI handlers use `Exec=... -- "%u"`, `xdg-open` allowlists `https:` only, and binaries avoid untrusted `LD_LIBRARY_PATH`/writable `RPATH` (`DSK-05`, `DSK-09`).
