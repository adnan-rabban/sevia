# Linux Desktop Security Deep Dive (Wayland, Flatpak, Snap & IPC)

> Platform OS resource for [`desktop-security/SKILL.md`](../SKILL.md) (`DSK-01` to `DSK-16`).

**Activation Condition:** Load this module **only** when the desktop project targets Linux (`flatpak/*.json`/`*.yml`, `snapcraft.yaml`, `.desktop`, AppImage/Debian/RPM packaging, GTK/Qt/Wayland, or a Linux-scoped request). Pair with `resources/stacks/electron.md` or `resources/stacks/tauri.md` when using those frameworks.

## 0. Target OS Baseline

Target **Wayland + `xdg-desktop-portal`** first (with `fallback-x11` only when required), strict package confinement (Flatpak or strict Snap), and explicit Secret Service (`libsecret` / KWallet) availability checks rather than assuming a keyring daemon exists on every distro.

## 1. Wayland vs X11 Input Isolation (`DSK-07`, `DSK-14`)

- **X11 Keystroke & Screen Sniffing Risk:** Under legacy X11, all connected clients share the display server trust domain—any X11 app (including a Flatpak granted `--socket=x11`) can globally sniff keystrokes and read window contents from other applications.
- **Prefer Wayland:** Target **`--socket=wayland`** (focus-scoped input isolation + Wayland Security Context) with `--socket=fallback-x11` only when X11 fallback is strictly required by users.

## 2. Flatpak, Snap & AppImage Sandbox Boundaries (`DSK-04`, `DSK-08`, `DSK-14`)

- **Flatpak (`finish-args`):**
  - Never grant `--filesystem=host`, `--filesystem=home`, `--socket=session-bus`, or **`--talk-name=org.freedesktop.Flatpak`** (allows immediate sandbox escape via `flatpak-spawn --host`).
  - Use `xdg-desktop-portal` for file open/save pickers, URI launching, notifications, and `org.freedesktop.secrets`.
- **Snap (`snapcraft.yaml`):**
  - Enforce **`confinement: strict`** (avoid `classic` unless building an IDE/compiler that genuinely requires unrestricted host access).
  - Declare only minimal `plugs` (`network`, `desktop`, `password-manager-service`) and avoid auto-connecting `home` or `removable-media` unless required.
- **AppImage Caveats:** AppImages provide **no built-in sandbox** (they mount a SquashFS bundle and run with full host-user privileges) and do not enforce cryptographic signature verification at launch by OS default. Distribute detached GPG/Ed25519 signatures for integrity verification, pin updater public keys inside the app, and recommend Flatpak or signed distro repositories when sandboxing is required.

## 3. Unix Domain Sockets (`SO_PEERCRED`), Permissions & Secret Service (`DSK-03`, `DSK-06`, `DSK-10`)

- **Local IPC Sockets:** Create Unix domain sockets inside a user-private **`0700`** directory (e.g., `$XDG_RUNTIME_DIR/<app>/`) with `0600` socket permissions, never in world-writable `/tmp` with predictable names. Verify connecting peer UID/GID via kernel **`SO_PEERCRED`** (`getsockopt`), never trusting client-asserted identifiers.
- **Secret Storage:** Persist tokens and local DB keys via Secret Service (`libsecret` / GNOME Keyring / KWallet) rather than plaintext files under `~/.config` or `~/.local/share`. Explicitly fail closed or warn the user if no keyring daemon is available (see Electron `basic_text` fallback caveat in `resources/stacks/electron.md`).
- **Temp Files & Logs:** Create decrypted temporary exports with `0600` mode in user-private temp directories, delete them immediately after use, and redact tokens/keys from `~/.local/share/<app>/logs`.

## 4. `.desktop` Protocol Handlers & Dynamic Linking (`DSK-05`, `DSK-09`)

- **Custom URI Argument Smuggling:** In `.desktop` entries registering custom URL schemes (`MimeType=x-scheme-handler/myapp;`), separate positional URI inputs with `--` (`Exec=/usr/bin/myapp -- %u`) so attackers cannot smuggle CLI flags, and validate URLs strictly (`https:` allowlist) before calling `xdg-open`.
- **Shared-Library Hygiene:** Never rely on untrusted `LD_LIBRARY_PATH` values or relative `RPATH` entries pointing to writable directories when loading `.so` helper libraries.
