# CI

No config file is needed in CI. Each job gets the tenant from three variables, set in the CI system's secret store:
`CORTEX_SYNC_XSIAM_URL`, `CORTEX_SYNC_API_KEY_ID` and `CORTEX_SYNC_API_KEY`. The rules are read from `./correlations`
(set `CORTEX_SYNC_CORRELATIONS_DIR` for another folder). All settings: [Configuration](configuration.md).

- **Pull or merge request**: `cortex-sync correlations verify --all`.
- **Merge to main**: `verify --all`, `status --detailed` (shows what will change), then `push`. Deploys run one at a
  time.

## Examples

Copy one to `.github/workflows/cortex-sync.yml`, `.gitlab-ci.yml` or `bitbucket-pipelines.yml` in your rules
repository.

| | Single tenant | Dev and prod |
|---|---|---|
| GitHub Actions | [`single-tenant.yml`](../examples/ci/github/single-tenant.yml) | [`dev-prod.yml`](../examples/ci/github/dev-prod.yml) |
| GitLab CI/CD | [`single-tenant.yml`](../examples/ci/gitlab/single-tenant.yml) | [`dev-prod.yml`](../examples/ci/gitlab/dev-prod.yml) |
| Bitbucket Pipelines | [`single-tenant.yml`](../examples/ci/bitbucket/single-tenant.yml) | [`dev-prod.yml`](../examples/ci/bitbucket/dev-prod.yml) |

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

## Authentication

Every request sends `x-xdr-auth-id` (the key ID) and an `Authorization` header:

- `standard`: `Authorization` is the API key itself.
- `advanced`: the request also sends `x-xdr-nonce` (64 letters and digits, new on every request) and
  `x-xdr-timestamp` (milliseconds since the epoch). `Authorization` is the SHA-256 hex digest of
  key + nonce + timestamp.

The key's security level in XSIAM must match `auth_mode`; otherwise the tenant answers 401.
