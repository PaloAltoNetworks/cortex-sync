# Security

To report a vulnerability, see [SECURITY.md](../SECURITY.md). Please do not use public GitHub issues.

## Secrets are never shown

- API keys are never printed or logged. `config check` shows the key ID only.
- Log lines say where each setting came from (a variable name or a file), never the value.
- Every XSIAM API key is exactly 128 letters and digits, and the key ID is a whole number. A key of another length or
  with other characters (often a copy-paste mistake) is rejected before any call, with its length or the position of
  the bad character; the key itself is never shown.
- A key put in the wrong place is not shown either: a config file that cannot be parsed is reported by line number
  only, and an invalid auth mode names where it came from, not the value.
- Replies from the tenant are cleaned before they are shown or saved: the key and the `Authorization` value sent are
  replaced with `[REDACTED]`. A 401 or 403 gets a fixed message without the reply body.
- The XSIAM URL is not logged, even at `DEBUG`; debug lines show the API endpoint only.

## Files and transport

- Keep `cortex-sync.ini`, `.env` and credentials files out of Git, and keep credentials files outside the rules
  repository.
- A warning is shown when the credentials file or `.env` is readable by group or others; restrict it with
  `chmod 600`.
- TLS certificates are always verified.
- In CI, use the platform's secret store, and give the secrets only to the cortex-sync step where the platform
  allows it (see [CI](ci.md)).

If a key is exposed, revoke it in XSIAM under Settings > Configurations > API Keys and create a new one.
