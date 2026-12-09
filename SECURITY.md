# Security Policy

## Reporting a vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions or pull requests.

Report them privately to the Palo Alto Networks Product Security Incident Response Team (PSIRT) at
[psirt@paloaltonetworks.com](mailto:psirt@paloaltonetworks.com). Include:

- A description of the issue and its impact
- Steps to reproduce, or a proof of concept
- The affected version (`cortex-sync --version` or the commit)

See <https://security.paloaltonetworks.com/> for the Palo Alto Networks vulnerability disclosure policy.

## Supported versions

Security fixes are made on the latest release only.

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Handling secrets

`cortex-sync` never prints or logs API keys. Keep `cortex-sync.ini`, `.env` and credentials files out of Git (they are
in `.gitignore`), restrict them with `chmod 600`, and use pipeline secrets in CI. If a key is exposed, revoke it in
XSIAM under Settings > Configurations > API Keys and create a new one.
