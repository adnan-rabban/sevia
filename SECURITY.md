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

## Supply-Chain Controls & Verification

`sevia` is built with zero runtime npm dependencies and zero npm install/publish lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`, `prepack`, `postpack`, `prepublish`, `prepublishOnly`, etc.) and no root `binding.gyp` native addon build trigger (enforced in CI by `scripts/check-lifecycle-scripts.mjs`).

### Verifying Published Releases & Installed Skills

- **Pin an exact version and disable scripts when invoking via npm:**
  ```bash
  npx --ignore-scripts sevia@<version> --skill all --target agents
  ```
- **Verify npm OIDC Trusted Publishing provenance** (protects against unauthorized npm publishes) or check the `SHA256SUMS.txt` file attached to each GitHub Release:
  ```bash
  npm audit signatures
  ```
- **Detect post-install drift or tampering in consumer workspaces:** Every install verifies the copied files and records canonical SHA-256 digests (LF-normalized for cross-OS consistency) inside `.sevia.json`. Run `npx sevia --doctor` (or `npx sevia --doctor --strict` to exit non-zero in CI) to verify installed skills have not been modified, deleted, or supplemented with unexpected files on disk—and when the installed version matches the running CLI, `--doctor` also cross-checks live against the pristine `skills/` directory inside the running package so co-editing both `SKILL.md` and `.sevia.json` is still caught.
- **Threat-model boundary:** `.sevia.json` hashes and live package cross-checks detect copy corruption and post-install workspace drift/tampering. Protecting against a compromised upstream npm release relies on npm OIDC provenance (`npm audit signatures`), GitHub Release `SHA256SUMS.txt`, version pinning, and `--ignore-scripts`.

## Automated Baseline PR Governance & Token Policy

- **Branch protection:** Protect `main` with required Pull Request reviews and passing CI checks (including `scripts/check-baseline-downgrades.mjs`, which fails PRs that lower any numeric baseline floor or roll back `last_updated`). Do **not** block force-push on the rolling `chore/security-baselines` branch, which `.github/workflows/check-baselines.yml` updates via `git push --force-with-lease`.
- **Least-privilege `PR_USER_TOKEN` scope:** When configuring an optional fine-grained PAT for automated baseline PRs and the rolling Security Radar issue, scope it strictly to `adnan-rabban/sevia` with only:
  - `Contents: Read and write` (push `chore/security-baselines`)
  - `Pull requests: Read and write` (open/update the rolling baseline PR)
  - `Issues: Read and write` *(optional — only needed to author the rolling `security-radar` issue as the bot account; workflow falls back to `GITHUB_TOKEN` otherwise)*
  - Never grant `Workflows`, `Administration`, or multi-repository scopes.
