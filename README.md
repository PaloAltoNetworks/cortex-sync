# cortex-sync

`cortex-sync` is a command line tool for Detection as Code with Cortex XSIAM. It keeps correlation rules in files
that you track in Git, and syncs them with an XSIAM tenant through the Public API. You can run it on your machine or
from a CI/CD pipeline.

> Status: `config check`, `utils uuid` and all the correlations commands (`pull`, `status`, `push`, `verify`, `test`
> and `new`) work.

## Install

Python 3.12 or later is required. Install cortex-sync once on your machine; it then works in any folder, including
your rules repository.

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

## Quick start

Your correlation rules live in their own Git repository, separate from cortex-sync.

**1. Create the repository and a config file.** Keep the credentials file outside the repository, with `chmod 600`.

```bash
mkdir my-dac-repo && cd my-dac-repo
git init
printf 'cortex-sync.ini\n*api_key*.json\n.env\n.venv/\n' > .gitignore
```

`prod_api_key.json`:

```json
{"api_key_id": "<key id>", "api_key": "<key>", "auth_mode": "standard"}
```

`cortex-sync.ini`:

```ini
[instance:prod]
xsiam_url = <XSIAM API URL>
credentials_file = /path/to/prod_api_key.json
```

**2. Check the setup and download the rules.**

```bash
cortex-sync config check                   # settings and a test call
cortex-sync correlations pull --init       # every tenant rule into ./correlations
git add .gitignore correlations && git commit -m "Correlation rules from the tenant"
```

Commit `correlations/` as a whole, including the hidden `.correlations-versions` file. Never commit
`cortex-sync.ini`, the credentials file or `.env`.

**3. Change rules on a branch and open a merge request.** Pushing to the tenant is CI's job, after the merge.

```bash
cortex-sync correlations pull --update       # bring in the tenant's latest rules
git switch -c add-okta-rule
cortex-sync correlations new                 # correlations/<new id>.yaml with empty fields; fill them in
cortex-sync correlations status --detailed   # what you added, changed and deleted
cortex-sync correlations verify --all        # ask the tenant whether it would accept the rules
cortex-sync correlations test -f <id>.yaml --relative-time 1d
git add correlations && git commit -m "Add Okta rule" && git push
```

**4. Set up CI.** Copy an [example pipeline](docs/ci.md#examples) and set three variables in the CI system's secret
store. Pull requests run `verify`; merges to `main` run `verify`, `status` and `push`.

## Commands

| Command | What it does |
|---|---|
| [`config check`](docs/commands.md#config-check) | Show the settings in use and test the connection |
| [`correlations pull`](docs/commands.md#correlations-pull) | Download rules from the tenant into local files (`--init` or `--update`) |
| [`correlations status`](docs/commands.md#correlations-status) | Show local changes since the last pull (no tenant needed) |
| [`correlations push`](docs/commands.md#correlations-push) | Make the tenant match the local files |
| [`correlations verify`](docs/commands.md#correlations-verify) | Check rule files with the tenant, without saving them (`-a` or `-f FILE`) |
| [`correlations test`](docs/commands.md#correlations-test) | Run a rule's XQL over a time range, without saving |
| [`correlations new`](docs/commands.md#correlations-new) | Create an empty rule file with a new `global_rule_id` (no tenant needed) |
| [`utils uuid`](docs/commands.md#utils-uuid) | Print a new random ID |

`cortex-sync --help` and `cortex-sync <group> <command> --help` show every flag with examples.

## Documentation

- [Configuration](docs/configuration.md): all settings, the config file, several tenants (`-i`), `.env`, errors.
- [Commands](docs/commands.md): each command with example output, exit codes, and how pull and push work.
- [CI](docs/ci.md): pipelines for GitHub, GitLab and Bitbucket, per-environment secrets, authentication.
- [Security](docs/security.md): how keys are protected. To report a vulnerability, see [SECURITY.md](SECURITY.md).
- [Examples](examples/): config files and CI pipelines to copy.

## Development

From a clone of this repository: `pip install -e ".[dev]"`, then `pre-commit install`. Checks:
`ruff check src tests`, `mypy`, `pytest` and `pre-commit run --all-files`. Runtime dependencies: `requests` (HTTP),
`python-dotenv` (`.env` file) and `ruamel.yaml` (rule files).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
