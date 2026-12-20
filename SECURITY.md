# Security Policy

## Supported Versions

Security fixes and baseline updates are maintained on the latest `2.x` release line.

| Version | Supported |
| :--- | :---: |
| `2.x` | Yes |
| `< 2.0` | No |

## Reporting a Vulnerability

### Vulnerabilities in `sevia` (`cli/` or `*-guard.cjs`)
If you discover a security vulnerability in the CLI installer, any offline guard script (`audit-guard.cjs`, `mobile-guard.cjs`, `desktop-guard.cjs`, `cloud-guard.cjs`, `data-guard.cjs`), or GitHub Actions workflows (for example: path traversal, command injection, or unintended file deletion):

- Please report it privately via **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` on [adnan-rabban/sevia](https://github.com/adnan-rabban/sevia/security/advisories)).
- Do **not** open a public issue for exploitable vulnerabilities in the tooling.
- Include reproduction steps, Node.js version, OS, and expected vs. actual behavior.

### Missing Security Rules or Outdated CVE Baselines
If you notice an outdated runtime/package version in any platform `baselines.json` (`skills/sevia-*-security/baselines.json`) or want to suggest an improvement to `SEC-*`, `WEB-*`, `MOB-*`, `DSK-*`, `CLD-*`, or `DAT-*` rules:

- Open a regular [GitHub Issue](https://github.com/adnan-rabban/sevia/issues) or Pull Request citing the upstream advisory/CVE or standard reference.
