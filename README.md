# cortex-sync

`cortex-sync` is a command line tool for Detection as Code with Cortex XSIAM. It keeps correlation rules in files
that you track in Git, and syncs them with an XSIAM tenant through the Public API. You can run it on your machine or
from a CI/CD pipeline.

> Status: the config reader, the authenticated API client, `config check`, `utils uuid` and all the
> correlations commands (`pull`, `status`, `push`, `verify`, `test` and `new`) work.

## Install

Python 3.12 or later is required. Install cortex-sync once on your machine; it then works in any folder, including
your rules repository. Runtime dependencies: `requests` (HTTP), `python-dotenv` (`.env` file) and `ruamel.yaml`
(rule files).

**With uv** (recommended):

```bash
uv tool install "cortex-sync @ git+https://github.com/PaloAltoNetworks/cortex-sync.git"
cortex-sync --help
uv tool upgrade cortex-sync        # later: get the newest version
```

If the shell cannot find `cortex-sync`, run `uv tool update-shell` and open a new terminal.

**With pip**, in a virtual environment inside your rules repository:

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install "cortex-sync @ git+https://github.com/PaloAltoNetworks/cortex-sync.git"
cortex-sync --help
```

To get the newest version later, add `--upgrade --force-reinstall --no-deps` to the same `pip install` command
(`--upgrade` alone keeps an installed git version). To pin a version with either tool, add `@<commit SHA>` to the URL.

**For development**, from a clone of this repository: `pip install -e ".[dev]"`, then `pre-commit install`. Checks:
`ruff check src tests`, `mypy`, `pytest` and `pre-commit run --all-files`.

## Set up a rules repository

Your correlation rules live in their own Git repository, separate from cortex-sync. From an empty folder:

```bash
mkdir my-dac-repo && cd my-dac-repo
git init
printf 'cortex-sync.ini\n*api_key*.json\n.env\n.venv/\n' > .gitignore
# Create cortex-sync.ini (see Configuration). Keep the credentials file outside the repository, with chmod 600.
cortex-sync config check                   # settings and a test call
cortex-sync correlations pull --init       # every tenant rule into ./correlations
git add .gitignore correlations
git commit -m "Correlation rules from the tenant"
```

- Commit `correlations/`, including `.correlations-versions`: `status` and `push` compare the files with it. Never
  commit `cortex-sync.ini`, the credentials file or `.env`.
- For CI, copy one of the [examples](#ci) to `.github/workflows/cortex-sync.yml`, `.gitlab-ci.yml` or
  `bitbucket-pipelines.yml` and set the three variables in the CI system's secret store.
- For everyday work, see [Local work](#local-work).

## Configuration

Each setting is read from its environment variable first, then from the config file (INI), then the default. The
config file is `-c`, then `CORTEX_SYNC_CONFIG`, then `./cortex-sync.ini` if it exists. It is optional, so a CI job
runs on variables only. An INFO line says where each setting came from; it never shows the value.

| Setting | Environment variable | In the config file | Default |
|---|---|---|---|
| XSIAM API URL | `CORTEX_SYNC_XSIAM_URL` | `[instance:<name>] xsiam_url` | required |
| API key ID | `CORTEX_SYNC_API_KEY_ID` | `api_key_id` in the instance's `credentials_file` | required |
| API key | `CORTEX_SYNC_API_KEY` | `api_key` in the instance's `credentials_file` | required |
| Auth mode | `CORTEX_SYNC_AUTH_MODE` | `auth_mode` in the instance's `credentials_file` | `standard` |
| Rules folder | `CORTEX_SYNC_CORRELATIONS_DIR` (relative to the current directory) | `[content] correlations_dir` (relative to the config file) | `correlations` next to the config file, or in the current directory without one |
| Batch size | `CORTEX_SYNC_BATCH_SIZE` | `[settings] batch_size` | `10` (1-100) |
| Parallel calls | `CORTEX_SYNC_MAX_WORKERS` | `[settings] max_workers` | `5` (1-32) |
| Log level | `LOGGING_LEVEL` | `[settings] log_level` | `INFO` (or `DEBUG`) |
| Config file | `-c/--config`, then `CORTEX_SYNC_CONFIG` (must exist) | | `./cortex-sync.ini` if it exists |

```ini
[instance:prod]
xsiam_url = <XSIAM API URL>
credentials_file = /path/to/prod_api_key.json

[content]
correlations_dir = ./correlations

[settings]
batch_size = 10
max_workers = 5
log_level = INFO
```

```
my-dac-repo/
├── .gitignore
├── cortex-sync.ini            (optional, git-ignored)
└── correlations/
    ├── .correlations-versions
    ├── okta_mfa_bypass.yaml
    └── ...
```

- **XSIAM API URL**: the Public API URL of the tenant, used exactly as given (https only).
- **Instances.** In the config file, each tenant is an `[instance:<name>]` section with its own `xsiam_url` and
  `credentials_file`. `-i` chooses one; with a single section it is used without `-i`. Without sections, `-i` only
  names the tenant in the output.
- **Credentials file**: JSON, `{"api_key_id": "...", "api_key": "...", "auth_mode": "standard"}`, relative to the
  config file. It is read only for values not set in the environment.
- Every XSIAM API key is exactly 128 letters and digits, and the key ID is a whole number. A key of another length or
  with other characters (often a copy-paste mistake) is rejected before any call, with its length or the position of
  the bad character; the key itself is never shown. Secrets are never printed or logged.
- A key put in the wrong place is not shown either: a config file that cannot be parsed is reported by line number
  only, and an invalid auth mode names where it came from, not the value.
- A warning is shown when the credentials file or `.env` is readable by group or others; restrict it with `chmod 600`.
- TLS certificates are always verified.

### `.env` file

Variables can also go in a `.env` file in the directory you run `cortex-sync` from (keep it out of Git). Only that
one file is read, and variables already set in the environment win over it, so CI secrets always take precedence.
`--help` and usage errors never read it.

## Local work

Fetch the tenant's rules, change them on a branch, and open a merge request. Pushing to the tenant is CI's job, after
the merge.

**One tenant, no config file.** Copy [`examples/local/single-tenant/env.example`](examples/local/single-tenant/env.example)
to `.env` in your rules repository and fill it in:

```bash
cortex-sync config check                     # settings and a test call
cortex-sync correlations pull --update       # bring the tenant's current rules into ./correlations
git switch -c add-okta-rule
cortex-sync correlations new                 # correlations/<new id>.yaml with empty fields; fill them in
cortex-sync correlations status --detailed   # what you added, changed and deleted
cortex-sync correlations verify --all        # ask the tenant whether it would accept the rules
cortex-sync correlations test -f correlations/<id>.yaml --relative-time 1d
git add correlations && git commit -m "Add Okta rule" && git push   # then open the merge request
```

**Dev and prod.** Copy [`examples/local/dev-prod/cortex-sync.ini`](examples/local/dev-prod/cortex-sync.ini) and give
each instance its own credentials file (format:
[`credentials.example.json`](examples/local/dev-prod/credentials.example.json)). Keep it as `cortex-sync.ini` in the
folder you run from, and it is used without `-c`:

```bash
cortex-sync -i dev config check
cortex-sync -i prod config check
cortex-sync -i dev correlations pull --update    # rules created or changed in the dev UI
cortex-sync -i prod correlations verify --all    # would prod accept them?
```

Environment variables win over the config file for every instance, so don't set `CORTEX_SYNC_XSIAM_URL` or the key
variables locally when you use the config file.

## CI

No config file is needed in CI. Each job gets the tenant from three variables, set in the CI system's secret store:
`CORTEX_SYNC_XSIAM_URL`, `CORTEX_SYNC_API_KEY_ID` and `CORTEX_SYNC_API_KEY`. The rules are read from `./correlations`
(set `CORTEX_SYNC_CORRELATIONS_DIR` for another folder).

- **Pull or merge request**: `cortex-sync correlations verify --all`.
- **Merge to main**: `verify --all`, `status --detailed` (shows what will change), then `push`. Deploys run one at a
  time.

| | Single tenant | Dev and prod |
|---|---|---|
| GitHub Actions | [`single-tenant.yml`](examples/ci/github/single-tenant.yml) | [`dev-prod.yml`](examples/ci/github/dev-prod.yml) |
| GitLab CI/CD | [`single-tenant.yml`](examples/ci/gitlab/single-tenant.yml) | [`dev-prod.yml`](examples/ci/gitlab/dev-prod.yml) |
| Bitbucket Pipelines | [`single-tenant.yml`](examples/ci/bitbucket/single-tenant.yml) | [`dev-prod.yml`](examples/ci/bitbucket/dev-prod.yml) |

**Single tenant**: set the three variables at repository level, or in one environment used by both jobs.

**Dev and prod**: each job runs in its own environment, which sets the same three names to its own tenant's values;
`-i dev` / `-i prod` only names the tenant in the output.

| Platform | Per-environment variables | Keep the prod key on main |
|---|---|---|
| GitHub Actions | Settings > Environments (`environment:` in the job); the cortex-sync step maps the secrets to the `CORTEX_SYNC_*` names, so no other step gets them | deployment branch rule on `production` |
| GitLab CI/CD | Settings > CI/CD > Variables, with an environment scope (`environment:` in the job) | mark the `production` variables Protected |
| Bitbucket Pipelines | Repository settings > Deployments (`deployment:` in the step) | deployment permissions (Premium) |
| Others (Azure DevOps, Jenkins, CircleCI ...) | any secret store that sets environment variables for a job | the platform's branch or approval rules |

CI jobs install cortex-sync with pip, as in the examples: the latest version, or add `@<commit SHA>` to the URL to pin
one.

### Authentication

Every request sends `x-xdr-auth-id` (the key ID) and an `Authorization` header:

- `standard`: `Authorization` is the API key itself.
- `advanced`: the request also sends `x-xdr-nonce` (64 letters and digits, new on every request) and
  `x-xdr-timestamp` (milliseconds since the epoch). `Authorization` is the SHA-256 hex digest of
  key + nonce + timestamp.

The key's security level in XSIAM must match `auth_mode`; otherwise the tenant answers 401.

## Usage

```
cortex-sync <group> <command> [flags]
```

Groups: `config` (the setup), `correlations` (correlation rules) and `utils` (general tools that need no tenant or
config file).

| Command | What it does | Flags |
|---|---|---|
| `config check` | Show the settings in use and test the connection | |
| `correlations pull` | Download rules from the tenant into local files | `--init` or `--update` (choose one) |
| `correlations status` | Show local changes since the last pull (no tenant, no API call) | `--detailed` |
| `correlations push` | Upload local changes to the tenant | `--fail-fast` |
| `correlations verify` | Check rule files with the tenant, without saving them | `-a/--all` or `-f FILE` (choose one) |
| `correlations test` | Run a rule's XQL over a time range, without saving | `-f FILE (--relative-time 10m \| --start-time T --end-time T) [--output FILE] [--timeout S]` |
| `correlations new` | Create an empty rule file with a new `global_rule_id` (no tenant, no API call) | |
| `utils uuid` | Print a new random ID, e.g. for a rule's `global_rule_id` (no config, no API call) | |

Global flags, accepted before the group or after the command: `-c, --config PATH` (default `$CORTEX_SYNC_CONFIG`,
then `./cortex-sync.ini` if it exists) and `-i, --instance NAME`. `status` and `new` work on local files only: they
take `-c` (for `correlations_dir`) but not `-i`. The `utils` commands take neither.

`cortex-sync --help` shows a getting-started guide and every command. `cortex-sync <group> <command> --help`
shows the command's flags, examples and (for `push`) exit codes. Help never needs a config file.

`-i/--instance NAME` chooses an `[instance:<name>]` section of the config file. It can go before the command group
or after the command: `cortex-sync -i prod correlations push` and `cortex-sync correlations push -i prod` are the
same. With a single section you never need it; with two or more, a command without it stops and lists them. In CI
the deployment gives the tenant through `CORTEX_SYNC_XSIAM_URL`, and `-i` only names it in the output.

`config check` prints the resolved settings (the key ID only, never the key) and makes one read-only API call.
`Config file` is `none (environment only)` when no config file was used.
It tries `/api_keys/validate/` and falls back to `correlations/get` if the tenant does not serve that route:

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

`test` times are ISO 8601 with a timezone, e.g. `2026-09-01T05:30:00Z`. Set `LOGGING_LEVEL=DEBUG` for more
detail (default `INFO`).

### `correlations pull`

`pull` reads the tenant's custom correlation rules and writes them to `correlations_dir`, one YAML file per rule,
so they can be committed to Git. It never changes the tenant. Exactly one option is required:

- `--init` makes the rule files an exact copy of the tenant. It reads every rule first, then **deletes every
  `.yaml` file in the folder** and the versions file, and writes one file per rule and a new versions file. Other
  files and subfolders (READMEs, notes) are kept; a warning lists the kept files, except hidden ones (`.name`). Symlinks are never followed: a `.yaml`
  symlink is removed (not its target), others are kept. If the tenant has no custom rules, nothing changes.
- `--update` matches local files to tenant rules by the `global_rule_id` inside the file. A new rule gets a new
  file, a changed rule's file is rewritten in place (it keeps its name), and an unchanged one is skipped (the tenant
  wins). A rule deleted in the tenant (in the versions file but no longer in the tenant) has its file removed; files
  of rules never pulled are left alone. Content is compared after parsing, so formatting-only differences do not
  count. Running it twice in a row changes nothing the second time.

```console
$ cortex-sync correlations pull --init
INFO | Attempting to pull correlations from XSIAM and update local files
INFO | Retrieved a total of 82 correlation rules
INFO | Writing 82 rule files to /home/me/dac/correlations
```

Rules are identified by `global_rule_id` only. It is the file name (`<global_rule_id>.yaml`) and the key that links
a file to a tenant rule. The tenant-local `rule_id` and the fields the server sets (`created_by`, `insert_time`,
`modify_time`, `hits`) are never written. A tenant rule without a `global_rule_id` is skipped with a warning that
names it.

To add a rule by copying a file, change both `global_rule_id` and `name` in the copy. The file name alone does not
matter: the `global_rule_id` inside the file is what links it to a tenant rule, so a renamed copy that keeps the old ID
claims the same rule and every command stops with an error that names the copy. A warning is also shown for any file
not named `<global_rule_id>.yaml`.

Rule files are block-style YAML with a fixed key order (the order the API returns), so Git diffs stay small.
Multi-line text such as `xql_query` keeps its line breaks:

```yaml
global_rule_id: okta_mfa_bypass
name: Okta MFA bypass attempt
severity: SEV_040_HIGH
xql_query: |
  dataset = okta_sso_raw
  | filter eventType = "user.mfa.attempt_bypass"
is_enabled: true
...
```

`pull` also writes `.correlations-versions` in the same folder: each tenant rule's `global_rule_id` with the
SHA-256 of its content (ignoring formatting), as pulled. Only `pull` writes it. `status` compares the files with it,
and `push` deletes from the tenant the rules it lists that no longer have a file. Commit it with the rule files and do
not edit it. After `--update`, the IDs of rules deleted in the tenant stay in it until the next `--init`, so `status`
shows them as deleted and a push to another tenant (dev to prod) deletes them there too.

```yaml
# Generated by cortex-sync. Do not edit.
aws_root_console_login: 3f1c9e0a7b2d...
okta_mfa_bypass: e4d3c2b1a09f...
```

Local files are never left half-updated:

- The tenant is read completely (100 rules per call) before any file changes. If a call fails, the command stops.
- Rules are returned newest-modified first, so a rule edited during the pull can be read twice. When the number of
  distinct `global_rule_id` values does not match the number of rules read, the whole read is repeated once; if it
  still does not match, the command stops.
- Every `global_rule_id` must be a safe file name: 1 to 64 characters from `A-Z a-z 0-9 . _ -`, not starting
  with `.`. Two IDs that differ only in case are also rejected (they would share a file on macOS and Windows).
- `--update` first checks the local files: a file that cannot be parsed, has no `global_rule_id`, or shares one
  with another file stops the command, naming the files. A `global_rule_id` that looks like a number must be quoted
  (`global_rule_id: '1234'`).
- Files are written atomically (temp file, then rename). `--init` builds the new folder next to the old one and
  swaps the two only when every file is written, so a failure leaves the old folder in place.
- `--init` refuses to clear a folder whose `.yaml` files may not be rules: one that holds the config file
  in use (for example `correlations_dir = .`), one with a `.git` entry (a repository root), your home folder or a
  filesystem root. This is checked before the tenant is read.
- Rate-limited calls (HTTP 429) are retried, waiting for the server's `Retry-After` (up to 30 seconds).

In all these cases the command exits `1` and the local files are unchanged.

### `correlations status`

`status` shows how many rule files were added, modified and deleted since the last `pull`, by comparing the files
with `.correlations-versions`. It needs no tenant settings (no URL, key or instance; only the rules folder), makes
no API call and changes nothing. Formatting-only edits do not
count. `--detailed` also lists each changed `global_rule_id`:

```console
$ cortex-sync correlations status --detailed
new_rule  added
okta_mfa_bypass  modified
old_rule  deleted
Added: 1, Modified: 1, Deleted: 1
```

- **added**: a rule file whose `global_rule_id` is not in the versions file.
- **modified**: a rule file whose content differs from the versions file.
- **deleted**: a `global_rule_id` in the versions file with no rule file.

Without a versions file every rule counts as added. A rule file that cannot be parsed stops the command (exit `1`).

### `correlations push`

`push` makes the tenant match the rule files. It never changes local files, including the versions file. It is
meant to run in CI after a merge to `main` (see [CI](#ci)); a local run gives the same result.

1. **Before any write**, it loads every rule file (same checks as `pull --update`, plus no two IDs that differ only
   in case), reads the versions file and reads every tenant rule. It then asks the tenant to verify every rule it
   will create or update. Any problem, including one invalid rule, stops the command with exit `2` and nothing is
   sent.
2. **For each rule**, by `global_rule_id`:
   - a rule file not in the tenant: the rule is **created**;
   - a rule file that differs from the tenant rule: the tenant rule is **updated** (local wins; where the rule was
     last edited is not checked);
   - identical: skipped;
   - in the versions file but with no rule file (deleted in Git since the last pull) and still in the tenant: the
     tenant rule is **deleted**.

   Tenant rules that are neither in the rule files nor in the versions file (for example created in the UI and not
   pulled yet) are left alone.
3. Creates and updates are sent with `correlations/insert`, then deletes with `correlations/delete`, several rules
   per call and several calls at a time. The server matches rules by `global_rule_id`, so a call can be
   sent again safely: HTTP 429, 502/503/504, timeouts and connection errors are retried; other errors (for example a
   rule the server rejects) are not. A failure fails only its rule (or every rule in the batch when the whole call
   fails), and the push goes on. `--fail-fast` stops sending new batches after the first failure; the rules not sent
   are reported as `skipped`. Nothing is rolled back.

```console
$ cortex-sync -i prod correlations push
INFO | Loading local files from .../correlations
INFO | Loaded 83 correlations from .../correlations
INFO | Retrieved a total of 82 correlation rules
INFO | Checking if any correlation updates are required
INFO | Correlation adfs_named_pipe - XQL text is different. Updating rule
INFO | Local correlation github_secret_scanning not found in remote rules
INFO | Validating 2 correlations with the tenant before writing
INFO | Created new correlation github_secret_scanning
INFO | Correlations created: 1
INFO | Correlations updated: 1
INFO | Correlations deleted: 0
GLOBAL_RULE_ID          NAME                    ACTION   STATUS  ERROR
adfs_named_pipe         ADFS named pipe         updated  ok
github_secret_scanning  GitHub secret scanning  created  ok
```

To recover from a partial push, fix the cause and run `push` again: it compares the files with the tenant again and
sends only what still differs.

Pull before you start a change: deletes are found against the versions file you pulled. A rule another merge
request added after your last pull is not in your versions file, so deleting its file deletes nothing. To remove a
rule that was added by a merge request, pull, delete its file, and merge; reverting the merge request that added it
does not delete it.

### `correlations verify`

`verify` asks the tenant whether it would accept each rule file, without creating or changing anything. It uses
`/public_api/v1/correlations/verify/` (XSIAM 6.1.0 or later, with the correlations Public API enabled; otherwise the
command stops with a clear message). The server checks a rule exactly as `insert` would: allowed fields, the
`global_rule_id`, the XQL, and that no different tenant rule already uses the name.

- `-a`/`--all` checks every rule file in `correlations_dir`. `-f FILE` checks only the files named (repeat it for
  more); they can be anywhere, which suits CI jobs that check only the files changed in a merge request. A bare file
  name (no folder, e.g. `-f okta_mfa.yaml`) is used from the current folder when it is there, else from
  `correlations_dir`. A path with a folder is used as given.
- First, local checks with no API call: each file must parse as YAML and hold a valid `global_rule_id`, and no two
  selected files may share a `global_rule_id` (or IDs that differ only in case) or a `name`. A file that fails is
  reported as `invalid` and is not sent.
- The other rules are sent 10 per call at most (the server's limit), several calls at a time. The server fields (`rule_id`, `created_by`, ...) are never sent.
- A call that fails after retries marks its rules as `error` and the other calls go on. A wrong key, a missing
  permission or a tenant without the API stops the command (exit `1`).
- One row is printed for each rule that is `invalid`, `error` or has a `warning` (the server's non-fatal XQL
  notes); clean rules are only counted. Exit `0` when every rule is valid (warnings allowed), else `1`.

```console
$ cortex-sync correlations verify --all
INFO | Verifying 3 rules with the tenant (1 call)
FILE                                      GLOBAL_RULE_ID  STATUS   DETAILS
correlations/aws_root_login.yaml  aws_root_login  warning  dataset x has no data in the last 7 days
correlations/bad_xql.yaml         bad_xql         invalid  XQL error: unknown stage 'datasett' at line 1
correlations/broken.yaml                          invalid  cannot be read as YAML (ParserError)
correlations/dup.yaml             dup             invalid  name 'Rule aws_root_login' is also used by correlations/aws_root_login.yaml
Valid: 2 (1 with warnings), Invalid: 3
$ echo $?
1
```

### `correlations test`

`test` runs the XQL query of one rule file over a time range and shows what it finds. It uses the XQL Public API
in read-only mode, so the tenant saves nothing: no alerts, no rule, no dataset (a query with a `target` stage is
rejected).

- `-f FILE` is found the same way as in `verify`: a bare file name is used from the current folder when it is
  there, else from `correlations_dir`.
- The range is either `--relative-time` (the last `30s`, `10m`, `2h`, `7d`, ending when the query runs) or
  `--start-time` and `--end-time` in ISO 8601 with a timezone (`2026-09-01T00:00:00Z`,
  `2026-09-01T02:00:00+02:00`).
- Without `--output`: prints the hit count and the first 50 rows (at most 8 columns, long cells cut). The count is
  exact up to 1000; above that it says `1000 or more`.
- `--output FILE`: writes every row to FILE as JSON lines (one object per line) and prints the count. Above 1000
  rows the tenant exports the results first, which takes longer. The file is replaced only when the whole download
  succeeds, so a failure never leaves a partial file.
- `--timeout SECONDS` (default 300, 10 to 3600): how long to wait for the query and any export.
- **Each run uses XQL compute units** from the tenant's quota. A run is never retried automatically. The tenant
  allows only a few queries at the same time.
- Exit `0` when the query ran, with any number of hits. Exit `1` when the file has no `xql_query`, the XQL has an
  error (the line and column are printed), the query fails, or it is still running at the timeout.

```console
$ cortex-sync correlations test -f correlations/okta_mfa.yaml --relative-time 1d
Rule: okta_mfa (correlations/okta_mfa.yaml)
Range: last 1d
INFO | Query started; waiting up to 300s for results
Hits: 2
_time                 user   src_ip
2026-09-01T08:12:40Z  alice  10.0.0.7
2026-09-01T09:03:11Z  bob    10.0.0.9
(showing 2 of 2)
```

### `correlations new`

`new` creates `<new id>.yaml` in `correlations_dir` with the fields of the first rule file (by name), every value
empty except a new `global_rule_id` (a random UUID). Fill in the fields, then `verify` it; an unfilled file fails
`verify` and stops `push`. It never overwrites a file and does not change the versions file, so `status` shows the
rule as added. With no rule files to copy, it creates nothing and suggests `pull --init`. It needs no tenant: it
reads only the rules folder (`CORTEX_SYNC_CORRELATIONS_DIR`, or `[content] correlations_dir`), takes no
`-i`, and makes no API call.

```console
$ cortex-sync correlations new
INFO | Created new rule template file correlations/3f6c1d2e-8a4b-4c7d-9e21-5b0a7f3c9d11.yaml
```

### `utils uuid`

Prints a new random UUID (version 4, lowercase). It is not tied to one content type: use it for the
`global_rule_id` of a new correlation rule, or any other content ID. It is always a valid `global_rule_id` and
file name. No config file or API call is needed.

```console
$ cortex-sync utils uuid
3f2b8c1e-7a4d-4e9b-8c2f-1d5e6a7b8c9d
$ cp my_rule.yaml correlations/$(cortex-sync utils uuid).yaml
```

Set the same value as `global_rule_id` inside the file (the file name must match it).

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (`push`: every rule was pushed, or nothing to do; `verify`: every rule is valid; `test`: the query ran) |
| `1` | Expected failure: config, API, rule files, a failed query (`push`: some rules failed or were skipped; `verify`: some rules are invalid or could not be checked) |
| `2` | Usage error: unknown command or option, missing or conflicting options (`push`: stopped before writing anything) |

Example run:

```console
$ cortex-sync correlations test -f correlations/missing.yaml \
    --start-time 2026-09-01T00:00:00Z --end-time 2026-09-02T00:00:00Z
Error: Rule file not found: correlations/missing.yaml
$ echo $?
1
```

If the instance or a setting is missing, the message names it and where it can be set:

```console
$ cortex-sync correlations push
Error: cortex-sync.ini defines several instances (dev, prod); choose one with --instance
$ cortex-sync correlations push -i staging
Error: Unknown instance 'staging' in cortex-sync.ini. Defined instances: dev, prod
$ cortex-sync correlations push
Error: No XSIAM URL: set CORTEX_SYNC_XSIAM_URL, or create ./cortex-sync.ini (no config file was found; name another file with -c)
```

## Security

Please do not report security vulnerabilities through public GitHub issues. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
