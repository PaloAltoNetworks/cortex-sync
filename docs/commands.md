# Commands

```
cortex-sync <group> <command> [flags]
```

Groups: `config` (the setup), `correlations` (correlation rules) and `utils` (general tools that need no tenant or
config file).

| Command | What it does | Flags |
|---|---|---|
| [`config check`](#config-check) | Show the settings in use and test the connection | |
| [`correlations pull`](#correlations-pull) | Download rules from the tenant into local files | `--init` or `--update` (choose one) |
| [`correlations status`](#correlations-status) | Show local changes since the last pull or push (no key, no API call) | `--detailed` |
| [`correlations push`](#correlations-push) | Upload local changes to the tenant | `--fail-fast`, `--allow-delete-all` |
| [`correlations verify`](#correlations-verify) | Check rule files with the tenant, without saving them | `-a/--all` or `-f FILE` (choose one) |
| [`correlations test`](#correlations-test) | Run a rule's XQL over a time range, without saving | `-f FILE (--relative-time 10m \| --start-time T --end-time T) [--output FILE] [--timeout S]` |
| [`correlations new`](#correlations-new) | Create an empty rule file with a name and a new `global_rule_id` (no tenant, no API call) | `-n NAME` |
| [`utils uuid`](#utils-uuid) | Print a new random ID, e.g. for a rule's `global_rule_id` (no config, no API call) | |

Global flags, accepted before the group or after the command: `-c, --config PATH` (default `$CORTEX_SYNC_CONFIG`,
then `./cortex-sync.ini` if it exists) and `-i, --instance NAME` (see [Instances](configuration.md#instances)).
`status` and `new` take `-c` but not `-i`; the `utils` commands take neither.

`cortex-sync --help` shows a getting-started guide and every command. `cortex-sync <group> <command> --help` shows
the command's flags, examples and exit codes. Help never needs a config file. Set `LOGGING_LEVEL=DEBUG` for more
detail (default `INFO`).

## `config check`

Prints the settings in use and makes one read-only API call. See
[Checking the setup](configuration.md#checking-the-setup) for the output and the auth mode diagnosis.

## `correlations pull`

`pull` reads the tenant's custom correlation rules and writes them to `correlations_dir`, one YAML file per rule,
so they can be committed to Git. It never changes the tenant. Exactly one option is required:

- `--init` makes the rule files an exact copy of the tenant. It reads every rule first, then **deletes every
  `.yaml` file in the folder** and writes one file per rule. Other files and subfolders (READMEs, notes) are kept, and
  a warning lists the kept files (hidden ones are not listed). If the tenant has no custom rules, nothing changes.
  The rule files are shared by all instances: a rule that only another tenant has loses its file, and the next push to
  that tenant would delete it. A warning lists those rules; run `pull --update` from that tenant before you commit to
  keep them.
- `--update` matches local files to tenant rules by the `global_rule_id` inside the file. A new rule gets a new
  file, a changed rule's file is rewritten, a rule renamed in the tenant has its file renamed to match, and an
  unchanged one is skipped (the tenant wins). A rule deleted in the tenant has its file removed; files of rules
  never pulled from this tenant (new ones, or another tenant's) are left alone, and their file names are never
  given to tenant rules. New files are written before old ones are removed. Formatting-only differences do not
  count, so running it twice in a row changes nothing the second time. Pull before you edit: your edits to rules the
  tenant has are overwritten.

```console
$ cortex-sync correlations pull --init
INFO | Attempting to pull correlations from XSIAM and update local files
INFO | Retrieved a total of 82 correlation rules
INFO | Writing 82 rule files to /home/me/dac/correlations
```

Each rule file is named after the rule's `name` in snake case (see [File names](#file-names)), e.g.
`okta_mfa_bypass_attempt.yaml`. Rule files are block-style YAML with a fixed key order (the order the API returns),
so Git diffs stay small. Multi-line text such as `xql_query` keeps its line breaks:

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

`pull` also records the tenant's rules in the instance's versions file,
`.cortex-sync-internals/.correlations-versions.<instance>` in the same folder. Commit it with the rule files and do not
edit it: `status` and `push` compare the files with it (see [The versions files](#the-versions-files)).

If anything goes wrong, the command exits `1` and the local files are unchanged (see
[How pull keeps files safe](#how-pull-keeps-files-safe)).

## `correlations status`

`status` shows how many rule files were added, modified and deleted since the last `pull` or `push` of the instance, by
comparing the files with its versions file. It needs no URL or key, makes no API call and changes nothing; with several
instances, choose one with `-i`. Formatting-only edits do not count. `--detailed` also lists each changed
`global_rule_id`:

```console
$ cortex-sync correlations status --detailed
new_rule  added
okta_mfa_bypass  modified
old_rule  deleted
Added: 1, Modified: 1, Deleted: 1
```

- **added**: a rule file whose `global_rule_id` is not in the versions file, or is marked `deleted` there (restored).
- **modified**: a rule file whose content differs from the versions file.
- **deleted**: a `global_rule_id` in the versions file with no rule file. Rules marked `deleted` are already done and
  are not shown.

Without a versions file every rule counts as added. A rule file that cannot be parsed stops the command (exit `1`).

## `correlations push`

`push` makes the tenant match the rule files (local wins), then records the result in the instance's versions file. It
never changes the rule files. It is meant to run in CI after a merge (see [CI](ci.md)); a local run gives the same
result.

- A rule file not in the tenant is **created**; one that differs from the tenant rule is **updated**; identical
  rules are skipped.
- A tenant rule with no rule file is **deleted** only when this instance's versions file lists it: it was pulled from or
  pushed to this tenant before, so its file was deleted in Git. This includes rules marked `deleted`: one that comes
  back in the tenant with the same `global_rule_id` (pushed from an old branch, or inserted by hand) is deleted again.
- A tenant rule with no rule file that the versions file does not list is **drift** (for example created in the UI and
  not pulled yet): push names it in the log and leaves it alone. Rules handled only in another tenant count as drift
  too, so deleting a rule pulled from dev deletes it in prod only if Git pulled it from or pushed it to prod as well.
- Everything is checked before the first write, including asking the tenant to verify each rule to send. Any
  problem stops the command with exit `2` and nothing is sent.
- When no rule file is left for any rule in the versions file (an emptied folder, a checkout without the rule
  files, files renamed to `.yml`), push would delete them all: it stops with exit `2` unless you add
  `--allow-delete-all`. Deleting some of the rules needs no flag.
- A rule the tenant rejects fails only that rule, and the push goes on. `--fail-fast` stops after the first
  failure; the rules not sent are reported as `skipped`. Nothing is rolled back.
- Afterwards the versions file holds the hash of each rule file now in the tenant (created, updated or already
  identical) and marks each deleted rule `deleted`, so `status` is clean. Failed and skipped rules keep their line, and
  drift is not recorded. Commit the file: the [example pipelines](ci.md) do it after each deploy.

```console
$ cortex-sync -i prod correlations push
INFO | Attempting to push local correlations to XSIAM
INFO | Loading local files from .../correlations
INFO | Loaded 83 correlations from .../correlations
INFO | Retrieved a total of 82 correlation rules
INFO | Checking if any correlation updates are required
INFO | Correlation adfs_named_pipe - XQL text is different. Updating rule
INFO | Local correlation github_secret_scanning not found in remote rules
INFO | Validating 2 correlations with the tenant before writing
INFO | Updated correlation adfs_named_pipe
INFO | Created new correlation github_secret_scanning
GLOBAL_RULE_ID          NAME                    ACTION   STATUS  ERROR
adfs_named_pipe         ADFS named pipe         updated  ok
github_secret_scanning  GitHub secret scanning  created  ok
INFO | Logging summary of rule changes...
INFO | Correlations created: 1
INFO | Correlations updated: 1
INFO | Correlations deleted: 0
INFO | Correlations unchanged: 81
```

To recover from a partial push, fix the cause and run `push` again: it compares the files with the tenant again and
sends only what still differs. If the versions file could not be written (exit `1`), run `push` again too: it sends
nothing new and writes the file.

**Commit the versions file after every push.** Deletes are found against the committed file. If a push added a rule and
its versions file was never committed, deleting that rule's file later deletes nothing: the rule is drift. The next push
or pull while the rule file still exists records it again.

## `correlations verify`

`verify` asks the tenant whether it would accept each rule file, without creating or changing anything. The server
checks a rule exactly as `insert` would: allowed fields, the `global_rule_id`, the XQL, and that no different tenant
rule already uses the name. It uses `/public_api/v1/correlations/verify/`, which needs XSIAM 6.1.0 or later with the
correlations Public API enabled; otherwise it stops with a clear message.

- `-a`/`--all` checks every rule file in `correlations_dir`. With no rule files (for example after deleting every
  rule) it logs that there is nothing to verify and exits `0`.
- `-f FILE` checks only the files named (repeat it for more), which suits CI jobs that check only the files changed
  in a merge request. A bare file name (no folder, e.g. `-f okta_mfa.yaml`) is used from the current folder when it
  is there, else from `correlations_dir`. A path with a folder is used as given.
- Files that cannot be parsed, have no valid `global_rule_id`, or share an ID or a `name` with another selected file
  fail locally as `invalid` and are not sent.
- One row is printed for each rule that is `invalid`, `error` (the call failed) or has a `warning` (the server's
  non-fatal XQL notes); clean rules are only counted.
- Exit `0` when every rule is valid (warnings allowed), else `1`.

```console
$ cortex-sync correlations verify --all
INFO | Verifying 3 rules with the tenant (1 call)
FILE                              GLOBAL_RULE_ID  STATUS   DETAILS
correlations/aws_root_login.yaml  aws_root_login  warning  dataset x has no data in the last 7 days
correlations/bad_xql.yaml         bad_xql         invalid  XQL error: unknown stage 'datasett' at line 1
correlations/broken.yaml                          invalid  cannot be read as YAML (ParserError)
correlations/dup.yaml             dup             invalid  name 'Rule aws_root_login' is also used by correlations/aws_root_login.yaml
Valid: 2 (1 with warnings), Invalid: 3
$ echo $?
1
```

## `correlations test`

`test` runs the XQL query of one rule file over a time range and shows what it finds. It uses the XQL Public API in
read-only mode, so the tenant saves nothing: no alerts, no rule, no dataset (a query with a `target` stage is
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
$ cortex-sync correlations test -f okta_mfa.yaml --relative-time 1d
Rule: okta_mfa (correlations/okta_mfa.yaml)
Range: last 1d
INFO | Query started; waiting up to 300s for results
Hits: 2
_time                 user   src_ip
2026-09-01T08:12:40Z  alice  10.0.0.7
2026-09-01T09:03:11Z  bob    10.0.0.9
(showing 2 of 2)
```

## `correlations new`

`new -n NAME` creates a rule file in `correlations_dir`, named after `NAME` in snake case (see
[File names](#file-names)). The file has the fields of the first rule file (by file name), every value empty except
`name` (`NAME`, without leading or trailing spaces) and a new `global_rule_id` (a random UUID). Fill in the fields,
then `verify` it; an unfilled file fails `verify` and stops `push`.

- `-n, --name NAME` is required. An empty name, or a name another rule file already has, is an error (exit `1`).
- When the file name is taken, `_2`, `_3`... is added. It never overwrites a file.
- It does not change the versions file, so `status` shows the rule as added.
- With no rule files to copy, it creates nothing and suggests `pull --init`. Unreadable rule files are skipped with
  a warning.
- It needs no tenant and makes no API call.

```console
$ cortex-sync correlations new -n "Okta MFA bypass"
INFO | Created new rule file correlations/okta_mfa_bypass.yaml
```

## `utils uuid`

Prints a new random UUID (version 4, lowercase), for the `global_rule_id` of a new rule or any other content ID. It
is always a valid `global_rule_id` and file name. No config file or API call is needed.

```console
$ cortex-sync utils uuid
3f2b8c1e-7a4d-4e9b-8c2f-1d5e6a7b8c9d
```

Use it as the `global_rule_id` of a copied rule file (see [Rule identity](#rule-identity)).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (`push`: every rule was pushed, or nothing to do; `verify`: every rule is valid; `test`: the query ran) |
| `1` | Expected failure: config, API, rule files, a failed query (`push`: some rules failed or were skipped, or the versions file could not be written; `verify`: some rules are invalid or could not be checked) |
| `2` | Usage error: unknown command or option, missing or conflicting options (`push`: stopped before writing anything) |

```console
$ cortex-sync correlations test -f correlations/missing.yaml \
    --start-time 2026-09-01T00:00:00Z --end-time 2026-09-02T00:00:00Z
Error: Rule file not found: correlations/missing.yaml
$ echo $?
1
```

## How it works

### Rule identity

Rules are identified by `global_rule_id` only: it is the key that links a file to a tenant rule. The file name does
not matter for that. The tenant-local `rule_id` and the fields the server sets (`created_by`, `insert_time`,
`modify_time`, `hits`) are never written or sent. A tenant rule without a `global_rule_id` is skipped with a warning
that names it.

To add a rule, prefer `correlations new -n NAME`. To add one by copying a file, change both `global_rule_id`
(`cortex-sync utils uuid`) and `name` in the copy: a copy that keeps the old ID claims the same rule, and every
command stops with an error that names both files.

Every `global_rule_id` must be 1 to 64 characters from `A-Z a-z 0-9 . _ -`, not starting with `.`. Two IDs that
differ only in case are rejected. A `global_rule_id` that looks like a number must be quoted
(`global_rule_id: '1234'`).

### File names

`pull` and `new` name each rule file after the rule's `name` in snake case:

- Accents are dropped (`é` becomes `e`) and other non-ASCII characters removed.
- camelCase is split into words (`OktaMFABypass` becomes `okta_mfa_bypass`).
- The text is lowercased, and every run of characters other than `a-z 0-9` becomes one `_`, with none at the start
  or end. The result is cut to 100 characters.
- When nothing is left (no name, or a name without ASCII letters or digits), the `global_rule_id` is used.
- When two rules would get the same file name (compared ignoring case, as macOS and Windows do), the first by
  `global_rule_id` gets `<name>.yaml` and the others `<name>_2.yaml`, `<name>_3.yaml`... A rule keeps its suffix on
  later pulls as long as its name does not change.

| `name` | File |
|---|---|
| `Okta MFA bypass attempt` | `okta_mfa_bypass_attempt.yaml` |
| `AWS Root-Login (console)` | `aws_root_login_console.yaml` |
| `Détection réseau` | `detection_reseau.yaml` |

`pull --update` renames a file when its rule is renamed in the tenant. `status`, `push`, `verify` and `test` read any
`.yaml` file in the folder, whatever its name.

### The versions files

Each instance has its own versions file in the rules folder, `.cortex-sync-internals/.correlations-versions.<instance>`
(`.prod` when the tenant has no name). It lists every rule Git ever handled in that tenant: each `global_rule_id` with
the SHA-256 of its content (ignoring formatting) as last pulled or pushed, or `deleted` once the rule was deleted.
`pull` and `push` write it. `status` compares the files with it, and `push` deletes from the tenant only rules it lists.

```yaml
# Generated by cortex-sync. Do not edit.
aws_root_console_login: 3f1c9e0a7b2d...
okta_mfa_bypass: e4d3c2b1a09f...
old_rule: deleted
```

- **Commit the folder.** Without the file, push cannot tell a rule deleted in Git from one created in the UI: it warns
  and deletes nothing.
- IDs are never removed, not even by `pull --init`. An ID belongs to one rule for good, so give a new rule a new one.
- A pull from or push to one instance never changes another instance's file.
- Restoring the file of a rule marked `deleted` makes the next push create it again and clears the mark.
- A versions file that cannot be read stops `pull`, `status` and `push`. When two branches change it and Git reports a
  conflict, keep the lines from both sides (one line per rule), then run `pull --update`.

### How pull keeps files safe

- The tenant is read completely (100 rules per call) before any file changes. If a call fails, the command stops.
- Rules are returned newest-modified first, so a rule edited during the pull can be read twice. When the number of
  distinct `global_rule_id` values does not match the number of rules read, the whole read is repeated once; if it
  still does not match, the command stops.
- `--update` first checks the local files: a file that cannot be parsed, has no `global_rule_id`, or shares one
  with another file stops the command, naming the files.
- Files are written atomically (temp file, then rename). `--init` builds the new folder next to the old one and
  swaps the two only when every file is written, so a failure leaves the old folder in place.
- `--init` refuses to clear a folder whose `.yaml` files may not be rules: one that holds the config file in use
  (for example `correlations_dir = .`), one with a `.git` entry (a repository root), your home folder or a
  filesystem root. This is checked before the tenant is read.
- Symlinks are never followed: a `.yaml` symlink is removed (not its target), others are kept.

### How push decides and sends

1. **Before any write**, it loads every rule file (same checks as `pull --update`), reads the versions file of
   the instance and every tenant rule. It then asks the tenant to verify every rule it will create or update.
2. **For each rule**, by `global_rule_id`: a file not in the tenant is created; a file that differs is updated
   (where the rule was last edited is not checked); identical is skipped; a tenant rule with no file is deleted
   when it is in the versions file, else left alone. If no file is left for any rule in the versions file, it stops
   here unless `--allow-delete-all`.
3. Creates and updates are sent with `correlations/insert`, then deletes with `correlations/delete`, `batch_size`
   rules per call and `max_workers` calls at a time. The server matches rules by `global_rule_id`, so a call can be
   sent again safely.
4. The instance's versions file is written: the hash of every rule file now in the tenant, `deleted` for every listed
   rule deleted (or already gone from the tenant). It is not rewritten when nothing changed.

### Retries and batching

- HTTP 429 (rate limited), 502/503/504, timeouts and connection errors are retried (3 attempts). A 429 waits for the
  server's `Retry-After`, up to 30 seconds. Other errors, for example a rule the server rejects, are not retried.
- Each call waits up to `request_timeout` seconds (default 300) for the tenant to answer. On a slow tenant, raise it,
  or lower `batch_size` and `max_workers` so each call has less to do (see [Configuration](configuration.md)).
- A push call that fails after retries fails every rule in its batch, and the other batches go on.
- `verify` sends 10 rules per call at most (the server's limit), several calls at a time. A call that fails after
  retries marks its rules as `error`. A wrong key, a missing permission or a tenant without the API stops the
  command (exit `1`).
- `test` never retries starting a query, because each start uses compute units.
