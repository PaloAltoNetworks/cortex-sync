# CI

No config file is needed in CI. Each job gets the tenant from three variables, set in the CI system's secret store:
`CORTEX_SYNC_XSIAM_URL`, `CORTEX_SYNC_API_KEY_ID` and `CORTEX_SYNC_API_KEY`. The rules are read from `./correlations`
(for another folder, set `CORTEX_SYNC_CORRELATIONS_DIR` and change `correlations` everywhere in the pipeline: a deploy
runs only when a rule file in that path changes). All settings: [Configuration](configuration.md).

- **Pull or merge request**: `cortex-sync correlations verify --all`.
- **Merge**: `verify --all`, `status --detailed` (what changed in Git since the last pull or push of the tenant), then
  `push`, then commit the versions file to the branch that was merged into. Deploys to one tenant should run one at a
  time: the GitHub and GitLab examples make sure of it; on Bitbucket, let one deploy finish before the next merge.

`push` records what it created, updated and deleted in the tenant's
[versions file](commands.md#the-versions-files), and deletes only rules listed there. The deploy job commits that file,
so nobody needs to pull from prod:

- It starts from the latest commit of the branch, so it has the file of the previous deploy.
- It commits after a partial failure too, then fails the job with push's exit code.
- Its commit starts no other deploy: deploys run only when a rule file changes. (Bitbucket may run once more; that run
  finds nothing to push.) Don't use `[skip ci]` for this: it would also skip the checks of a pull request that ends
  with that commit.
- It needs permission to push to the branch; each example says how. If the commit fails, the tenant is already updated:
  run the job again before you delete any rule file. Push records the same result without sending anything twice.

The first push to a tenant deletes nothing, because it has no versions file yet. Rules whose files were deleted before
that stay in the tenant until you delete them there.

## Dev and prod

Each tenant follows a branch: dev follows `dev`, prod follows `master` (use your own names).

| Event | CI runs | CI commits |
|---|---|---|
| Pull request into `dev` | `verify` with dev | |
| Merge to `dev` | `push` to dev | `.correlations-versions.dev` to `dev` |
| Pull request `dev` into `master` | `verify` with prod | |
| Merge to `master` | `push` to prod | `.correlations-versions.prod` to `master` |

**Set up.** Pull the rules from dev on a branch of `dev`, merge it, then merge `dev` into `master`:

```bash
git switch dev && git switch -c first-pull
cortex-sync -i dev correlations pull --init
git add correlations && git commit -m "Correlation rules from dev" && git push -u origin first-pull
```

The first merge to `master` updates the prod rules that have the same `global_rule_id`, creates the others, and leaves
prod's own rules alone. Prod rejects a rule whose name another prod rule already has, and then nothing is sent.

**Change rules.** Start every change from the latest `dev`:

```bash
git switch dev && git pull && git switch -c my-change
cortex-sync -i dev correlations pull --update   # also brings in what changed in the dev UI
# edit, add or delete rule files, then open a pull request into dev
```

**Release.** Open a pull request from `dev` into `master`. It releases everything in `dev`, not one rule.

Rules for the team:

- **Wait for the dev deploy to succeed before you pull from dev.** Until then dev still has the old rules, and the pull
  takes them: merged edits are undone and deleted rules come back in your branch.
- **Pull before you edit, not after.** `pull --update` overwrites your edits to rules the tenant has. To update a branch
  later, merge `dev` into it.
- **Merge `dev` into `master` with a merge commit, not a squash.** After a squash, Git no longer knows what was already
  released, and later releases conflict.
- **After a hotfix on `master`, merge `master` back into `dev`.** To bring a rule made in the prod UI into Git, pull
  from prod on a branch of `master` and do the same.
- **Change rules in Git, or pull and merge UI changes soon.** The next deploy overwrites an edit made in a tenant's UI
  to a rule that is in Git. Rules made in the UI and never pulled are left alone.
- **Let only CI push.** If a versions file still conflicts, keep the lines from both sides, one per rule.

## Examples

Copy one to `.github/workflows/cortex-sync.yml`, `.gitlab-ci.yml` or `bitbucket-pipelines.yml` in your rules
repository.

| | Single tenant | Dev and prod |
|---|---|---|
| GitHub Actions | [`single-tenant.yml`](../examples/ci/github/single-tenant.yml) | [`dev-prod.yml`](../examples/ci/github/dev-prod.yml) |
| GitLab CI/CD | [`single-tenant.yml`](../examples/ci/gitlab/single-tenant.yml) | [`dev-prod.yml`](../examples/ci/gitlab/dev-prod.yml) |
| Bitbucket Pipelines | [`single-tenant.yml`](../examples/ci/bitbucket/single-tenant.yml) | [`dev-prod.yml`](../examples/ci/bitbucket/dev-prod.yml) |

**Single tenant**: set the three variables at repository level, or in one environment used by both jobs. Without `-i`
the tenant is called `prod`; if your local config file names it differently, add `-i <name>` to `status` and `push`.

**Dev and prod**: each job runs in its own environment, which sets the same three names to its own tenant's values;
`-i dev` / `-i prod` names the tenant and chooses its versions file. Pull requests into `master` use the environment
`production-verify`: give it a prod key with the lowest role that can run `verify`, so the key that writes to prod stays
limited to `master`.

| Platform | Per-environment variables | Keep the prod key on its branch |
|---|---|---|
| GitHub Actions | Settings > Environments (`environment:` in the job); the cortex-sync step maps the secrets to the `CORTEX_SYNC_*` names, so no other step gets them | deployment branch rule on `production` |
| GitLab CI/CD | Settings > CI/CD > Variables, with an environment scope (`environment:` in the job) | mark the `production` variables Protected |
| Bitbucket Pipelines | Repository settings > Deployments (`deployment:` in the step) | deployment permissions (Premium) |
| Others (Azure DevOps, Jenkins, CircleCI ...) | any secret store that sets environment variables for a job | the platform's branch or approval rules |

CI jobs install cortex-sync with pip, as in the examples: the latest version, or add `@<commit SHA>` to the URL to pin
one.

## Authentication

Every request sends `x-xdr-auth-id` (the key ID) and an `Authorization` header:

- `standard`: `Authorization` is the API key itself.
- `advanced`: the request also sends `x-xdr-nonce` (64 letters and digits, new on every request) and
  `x-xdr-timestamp` (milliseconds since the epoch). `Authorization` is the SHA-256 hex digest of
  key + nonce + timestamp.

The key's security level in XSIAM must match `auth_mode`; otherwise the tenant answers 401.
