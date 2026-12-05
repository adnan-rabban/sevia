# Security Policy

## Supported Versions

Security fixes and baseline updates are maintained on the latest `1.x` release line.

| Version | Supported |
| :--- | :---: |
| `1.x` | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

### Vulnerabilities in `sevia` (`cli/` or `audit-guard.cjs`)
If you discover a security vulnerability in the CLI installer, `audit-guard.cjs`, or GitHub Actions workflows (for example: path traversal, command injection, or unintended file deletion):

- Please report it privately via **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` on [adnan-rabban/sevia](https://github.com/adnan-rabban/sevia/security/advisories)).
- Do **not** open a public issue for exploitable vulnerabilities in the tooling.
- Include reproduction steps, Node.js version, OS, and expected vs. actual behavior.

### Missing Security Rules or Outdated CVE Baselines
If you notice an outdated runtime/package version in `skills/web-security/baselines.json` or want to suggest an improvement to `SEC-*`, `WEB-*`, `MOB-*`, or `DSK-*` rules:

- Open a regular [GitHub Issue](https://github.com/adnan-rabban/sevia/issues) or Pull Request citing the upstream advisory/CVE or standard reference.
