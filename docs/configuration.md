# Configuration

Each setting is read from its environment variable first, then from the config file (INI), then the default. The
config file is `-c`, then `CORTEX_SYNC_CONFIG`, then `./cortex-sync.ini` if it exists. It is optional, so a CI job
runs on variables only (see [CI](ci.md)). An INFO line says where each setting came from; it never shows the value.

| Setting | Environment variable | In the config file | Default |
|---|---|---|---|
| XSIAM API URL | `CORTEX_SYNC_XSIAM_URL` | `[instance:<name>] xsiam_url` | required |
| API key ID | `CORTEX_SYNC_API_KEY_ID` | `api_key_id` in the instance's `credentials_file` | required |
| API key | `CORTEX_SYNC_API_KEY` | `api_key` in the instance's `credentials_file` | required |
| Auth mode | `CORTEX_SYNC_AUTH_MODE` | `auth_mode` in the instance's `credentials_file` | `standard` |
| Rules folder | `CORTEX_SYNC_CORRELATIONS_DIR` (relative to the current directory) | `[content] correlations_dir` (relative to the config file) | `correlations` next to the config file, or in the current directory without one |
| Batch size | `CORTEX_SYNC_BATCH_SIZE` | `[settings] batch_size` | `10` (1-100) |
| Parallel calls | `CORTEX_SYNC_MAX_WORKERS` | `[settings] max_workers` | `5` (1-32) |
| Request timeout (seconds) | `CORTEX_SYNC_REQUEST_TIMEOUT` | `[settings] request_timeout` | `300` (10-3600) |
| Log level | `LOGGING_LEVEL` | `[settings] log_level` | `INFO` (or `DEBUG`) |
| Config file | `-c/--config`, then `CORTEX_SYNC_CONFIG` (must exist) | | `./cortex-sync.ini` if it exists |

## The config file

```ini
[instance:prod]
xsiam_url = <XSIAM API URL>
credentials_file = /path/to/prod_api_key.json

[content]
correlations_dir = ./correlations

[settings]
batch_size = 10
max_workers = 5
request_timeout = 300
log_level = INFO
```

A full sample with comments: [`cortex-sync.ini.example`](../cortex-sync.ini.example).

```
my-dac-repo/
├── .gitignore
├── cortex-sync.ini            (optional, git-ignored)
└── correlations/
    ├── aws_root_login.yaml
    ├── okta_mfa_bypass.yaml
    └── ...
```

- **XSIAM API URL**: the Public API URL of the tenant (Settings > Configurations > API Keys > Copy API URL), used
  exactly as given (https only). The web console URL does not work.
- **Credentials file**: JSON, `{"api_key_id": "...", "api_key": "...", "auth_mode": "standard"}`, relative to the
  config file. It is read only for values not set in the environment. Keep it outside the repository, with
  `chmod 600`.
- **Auth mode**: `standard` or `advanced`, the security level of the key in XSIAM (see
  [Authentication](ci.md#authentication)).

## Instances

In the config file, each tenant is an `[instance:<name>]` section with its own `xsiam_url` and `credentials_file`.
`-i/--instance NAME` chooses one. It can go before the command group or after the command:
`cortex-sync -i prod correlations push` and `cortex-sync correlations push -i prod` are the same.

- With a single section, you never need `-i`.
- With two or more, a command without `-i` stops and lists them.
- Without sections (variables only, as in CI), `-i` names the tenant; without `-i` it counts as `prod`.
- The name chooses the tenant's [versions file](commands.md#the-versions-files), so use the same name on your computer
  and in CI. `pull`, `status` and `push` accept 1 to 64 letters, digits, `_` and `-`; case does not matter, and two
  sections may not differ only in case.
- `status` needs no URL or key, but takes `-i` to know which tenant to compare with. `new` takes `-c` (for
  `correlations_dir`) but not `-i`. The `utils` commands take neither.

**Dev and prod on one machine.** Copy [`examples/local/dev-prod/cortex-sync.ini`](../examples/local/dev-prod/cortex-sync.ini)
and give each instance its own credentials file (format:
[`credentials.example.json`](../examples/local/dev-prod/credentials.example.json)). Keep it as `cortex-sync.ini` in
the folder you run from, and it is used without `-c`:

```bash
cortex-sync -i dev config check
cortex-sync -i prod config check
cortex-sync -i dev correlations pull --update    # rules created or changed in the dev UI
cortex-sync -i prod correlations verify --all    # would prod accept them?
```

The branches and pipelines that go with it: [Dev and prod](ci.md#dev-and-prod).

Environment variables win over the config file for every instance, so don't set `CORTEX_SYNC_XSIAM_URL` or the key
variables locally when you use the config file: `-i dev` would then read and write another tenant with dev's versions
file. cortex-sync does not check that a versions file belongs to the URL in use.

## `.env` file

Variables can also go in a `.env` file in the directory you run `cortex-sync` from (keep it out of Git). Only that
one file is read, and variables already set in the environment win over it, so CI secrets always take precedence.
`--help` and usage errors never read it.

**One tenant, no config file.** Copy [`examples/local/single-tenant/env.example`](../examples/local/single-tenant/env.example)
to `.env` in your rules repository and fill it in.

## Checking the setup

`config check` prints the resolved settings (the key ID only, never the key) and makes one read-only API call.
`Config file` is `none (environment only)` when no config file was used, and `Instance` is shown only when the tenant
has a name. It tries `/api_keys/validate/` and falls back to `correlations/get` if the tenant does not serve that
route:

```console
$ cortex-sync config check
INFO | Using xsiam_url from 'xsiam_url' in [instance:prod] of cortex-sync.ini
INFO | Using API key ID from credentials file /home/me/.config/cortex-sync/prod.json
INFO | Using API key from credentials file /home/me/.config/cortex-sync/prod.json
Config file: cortex-sync.ini
Instance: prod
XSIAM URL: <XSIAM API URL>
Auth mode: standard
API key ID: 42
Correlations dir: /home/me/dac/correlations
Connection OK (/api_keys/validate/)
```

The tenant answers a wrong key and a wrong auth mode with the same HTTP 401. So after a 401, `config check` tries the
other auth mode once (read-only) and tells you which problem it is:

```console
Error: The API key is an advanced key, but auth_mode is standard. Set "auth_mode": "advanced" in the credentials file, or CORTEX_SYNC_AUTH_MODE=advanced
```

```console
Error: /api_keys/validate/ (HTTP 401): authentication failed: check the API key ID, the key and the auth mode (standard/advanced). The key was also rejected in advanced mode, so the key ID or the key is wrong, or the key has expired or was deleted. Check them in Settings > Configurations > API Keys
```

## Errors

If the instance or a setting is missing, the message names it and where it can be set:

```console
$ cortex-sync correlations push
Error: cortex-sync.ini defines several instances (dev, prod); choose one with --instance
$ cortex-sync correlations push -i staging
Error: Unknown instance 'staging' in cortex-sync.ini. Defined instances: dev, prod
$ cortex-sync correlations push
Error: No XSIAM URL: set CORTEX_SYNC_XSIAM_URL, or create ./cortex-sync.ini (no config file was found; name another file with -c)
```

Keys are checked before any call; see [Security](security.md).
