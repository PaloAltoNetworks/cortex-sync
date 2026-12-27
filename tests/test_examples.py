# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""The examples stay runnable.

CI: each job's cortex-sync lines parse and, with only the variables that job's environment gets (no config file),
reach the intended command, tenant and folder; a deploy always verifies before it pushes.
Local: the example config and .env files load the tenants they describe.
"""

import json
import os
import re
import shlex
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from cortex_sync.__main__ import main
from cortex_sync.content.correlations import commands as correlations
from cortex_sync.core.config import load_config

_EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_CI_FILES = sorted((_EXAMPLES / "ci").glob("*/*.yml"))
_KEY = "Ab3" * 42 + "Cd"
_TENANT_VARIABLES = {"CORTEX_SYNC_XSIAM_URL", "CORTEX_SYNC_API_KEY_ID", "CORTEX_SYNC_API_KEY"}


def _load_yaml(path: Path) -> Any:  # noqa: ANN401
    return YAML(typ="safe", pure=True).load(path.read_text(encoding="utf-8"))


def _scripts(job: dict[str, Any]) -> list[str]:
    lines = [*job.get("before_script", []), *job.get("script", [])]
    lines += [step["run"] for step in job.get("steps", []) if "run" in step]
    return [str(line) for line in lines]


def _jobs(path: Path) -> dict[str, tuple[str | None, list[list[str]]]]:
    """Job name -> (environment, the arguments of each cortex-sync line), for the three platforms' formats."""
    data = _load_yaml(path)
    jobs: dict[str, tuple[str | None, list[list[str]]]] = {}
    if "pipelines" in data:  # Bitbucket
        steps = [(f"pr {source}", s[0]["step"]) for source, s in data["pipelines"]["pull-requests"].items()]
        steps += [(f"merge {branch}", s[0]["step"]) for branch, s in data["pipelines"]["branches"].items()]
        raw = {name: (step.get("deployment"), _scripts(step)) for name, step in steps}
    elif "jobs" in data:  # GitHub
        raw = {name: (job.get("environment"), _scripts(job)) for name, job in data["jobs"].items()}
    else:  # GitLab
        before = data.get("default", {}).get("before_script", [])
        raw = {
            name: ((job.get("environment") or {}).get("name"), [*before, *_scripts(job)])
            for name, job in data.items()
            if isinstance(job, dict) and "script" in job
        }
    for name, (environment, lines) in raw.items():
        split = [line for block in lines for line in block.splitlines()]  # a run: | block holds several commands
        commands = [shlex.split(line.split("||")[0])[1:] for line in split if line.startswith("cortex-sync ")]
        jobs[name] = (environment, commands)
    return jobs


@pytest.fixture(autouse=True)
def _empty_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    saved = dict(os.environ)
    monkeypatch.chdir(tmp_path)
    yield
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, Any]]:
    recorded: list[tuple[str, Any]] = []

    def recorder(name: str) -> Any:  # noqa: ANN401
        def record(*args: Any, **_kwargs: Any) -> int:  # noqa: ANN401 - AppConfig; status: rules folder, instance
            recorded.append((name, args if name == "status" else args[0]))
            return 0

        return record

    for name in ("verify", "status", "push"):
        monkeypatch.setattr(correlations, name, recorder(name))
    return recorded


def test_there_is_a_single_tenant_and_a_dev_prod_example_per_platform() -> None:
    assert [f"{path.parent.name}/{path.name}" for path in _CI_FILES] == [
        f"{platform}/{kind}.yml"
        for platform in ("bitbucket", "github", "gitlab")
        for kind in ("dev-prod", "single-tenant")
    ]


@pytest.mark.parametrize("path", _CI_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_pull_requests_verify_and_merges_verify_then_push(path: Path) -> None:
    for job, (_environment, commands) in _jobs(path).items():
        actions = [next(arg for arg in args if arg in ("verify", "status", "push")) for args in commands]
        if job.startswith(("pr", "verify")):
            assert actions == ["verify"], job
        else:
            assert actions == ["verify", "status", "push"], job


_DEV_PROD_JOBS = {  # job -> (environment, instance)
    "bitbucket": {
        "pr dev": ("production-verify", "prod"),  # the source branch: dev is merged into master
        "pr hotfix/*": ("production-verify", "prod"),
        "pr **": ("dev", "dev"),
        "merge dev": ("dev", "dev"),
        "merge master": ("production", "prod"),
    },
    "github": {
        "verify-dev": ("dev", "dev"),
        "verify-prod": ("production-verify", "prod"),
        "deploy-dev": ("dev", "dev"),
        "deploy-prod": ("production", "prod"),
    },
}
_DEV_PROD_JOBS["gitlab"] = _DEV_PROD_JOBS["github"]


@pytest.mark.parametrize("platform", sorted(_DEV_PROD_JOBS))
def test_dev_prod_jobs_use_the_environment_and_instance_of_their_tenant(platform: str) -> None:
    jobs = _jobs(_EXAMPLES / "ci" / platform / "dev-prod.yml")

    assert {
        job: (environment, *{args[args.index("-i") + 1] for args in commands})
        for job, (environment, commands) in jobs.items()
    } == _DEV_PROD_JOBS[platform]


def test_dev_prod_jobs_run_for_the_branch_of_their_tenant() -> None:
    """dev -> the dev tenant, master -> prod. (On Bitbucket the job names above are the branches.)"""
    github = _load_yaml(_EXAMPLES / "ci" / "github" / "dev-prod.yml")["jobs"]
    gitlab = _load_yaml(_EXAMPLES / "ci" / "gitlab" / "dev-prod.yml")
    for tenant, branch in (("dev", "dev"), ("prod", "master")):
        assert (
            github[f"verify-{tenant}"]["if"] == f"github.event_name == 'pull_request' && github.base_ref == '{branch}'"
        )
        assert github[f"deploy-{tenant}"]["if"] == f"github.event_name == 'push' && github.ref_name == '{branch}'"
        [verify], [deploy] = gitlab[f"verify-{tenant}"]["rules"], gitlab[f"deploy-{tenant}"]["rules"]
        assert verify["if"].endswith(f'$CI_MERGE_REQUEST_TARGET_BRANCH_NAME == "{branch}"')
        assert deploy["if"].startswith(f'$CI_COMMIT_BRANCH == "{branch}" ')
    # A dev deploy and a prod deploy never cancel or wait for each other.
    assert github["deploy-dev"]["concurrency"] != github["deploy-prod"]["concurrency"]
    assert gitlab["deploy-dev"]["resource_group"] != gitlab["deploy-prod"]["resource_group"]


@pytest.mark.parametrize("kind", ["dev-prod", "single-tenant"])
def test_the_commit_of_a_deploy_starts_no_other_deploy(kind: str) -> None:
    """Deploys run only for rule files; pull request checks always run, so a required check is never left waiting.
    (Bitbucket has no such filter: the extra run finds nothing to push and commits nothing.)"""
    github = YAML(typ="rt").load((_EXAMPLES / "ci" / "github" / f"{kind}.yml").read_text(encoding="utf-8"))["on"]
    gitlab = _load_yaml(_EXAMPLES / "ci" / "gitlab" / f"{kind}.yml")
    rules = {name: job["rules"][0] for name, job in gitlab.items() if isinstance(job, dict) and "rules" in job}

    assert github["push"]["paths"] == ["correlations/*.yaml"]
    assert "paths" not in (github["pull_request"] or {})
    for name, rule in rules.items():
        assert rule.get("changes") == (["correlations/*.yaml"] if name.startswith("deploy") else None), name


@pytest.mark.parametrize("path", _CI_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_each_job_reaches_its_tenant_with_its_variables_only(
    path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, calls: list[tuple[str, Any]]
) -> None:
    for job, (environment, commands) in _jobs(path).items():
        tenant = environment or job
        monkeypatch.setenv("CORTEX_SYNC_XSIAM_URL", f"https://{tenant}.example.invalid")
        monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
        monkeypatch.setenv("CORTEX_SYNC_API_KEY", _KEY)
        calls.clear()

        for args in commands:
            assert main(args) == 0, (job, args)

        assert calls, job
        rules_dir = (tmp_path / "correlations").resolve()
        for name, config in calls:
            if name == "status":  # local only: it gets the rules folder and the instance name, not the tenant
                assert config == (rules_dir, args[args.index("-i") + 1] if "-i" in args else None)
                continue
            assert config.config_path is None
            assert config.instance.xsiam_url == f"https://{tenant}.example.invalid"
            assert config.content.correlations_dir == rules_dir


@pytest.mark.parametrize("path", _CI_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_comments_name_exactly_the_tenant_variables(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    named = set(re.findall(r"\bCORTEX_SYNC_[A-Z_]+\b", text)) - {"CORTEX_SYNC_CORRELATIONS_DIR"}

    assert named == _TENANT_VARIABLES


@pytest.mark.parametrize("path", sorted((_EXAMPLES / "ci" / "github").glob("*.yml")), ids=lambda p: p.stem)
def test_github_gives_each_secret_only_to_the_steps_that_need_it(path: Path) -> None:
    """Not to checkout, setup-python or pip install (which runs code downloaded at install time)."""
    data = _load_yaml(path)
    assert "env" not in data
    for job in data["jobs"].values():
        assert "env" not in job
        for step in job["steps"]:
            if "secrets." in json.dumps(step):
                lines = str(step.get("run", "")).splitlines()
                command = next(line for line in lines if not line.startswith("mkdir ")).split()[0]
                assert set(step["env"]) == {"cortex-sync": _TENANT_VARIABLES, "git": {"GIT_PUSH_TOKEN"}}[command]


def _deploys() -> list[Any]:
    """(file, deploy job, branch) for every deploy job."""
    single = {"bitbucket": "merge main", "github": "deploy", "gitlab": "deploy"}
    found = []
    for path in _CI_FILES:
        jobs = [(single[path.parent.name], "main")]
        if path.stem == "dev-prod":
            bitbucket = path.parent.name == "bitbucket"
            jobs = (
                [("merge dev", "dev"), ("merge master", "master")]
                if bitbucket
                else [("deploy-dev", "dev"), ("deploy-prod", "master")]
            )
        found += [
            pytest.param(path, job, branch, id=f"{path.parent.name}/{path.stem}/{branch}") for job, branch in jobs
        ]
    return found


def _deploy_script(path: Path, job: str, branch: str) -> str:
    """The shell lines of a deploy job from the push on (GitHub: the push and the commit step, which always runs)."""
    data = _load_yaml(path)
    if "jobs" in data:
        steps = data["jobs"][job]["steps"]
        assert steps[-1]["if"] == "${{ !cancelled() }}"
        assert steps[0]["with"]["ref"] == branch
        push = str(steps[-2]["run"]).splitlines()[-1]
        return f"code=0\n(set -e; {push}) || code=$?\n(set -e\n{steps[-1]['run']}) || code=$?\nexit $code\n"
    body = data[job] if job in data else data["pipelines"]["branches"][branch][0]["step"]
    assert f"git fetch origin {branch} && git checkout -B {branch} FETCH_HEAD" in body["script"]
    return "set -e\n" + str(body["script"][-1])


@pytest.mark.parametrize("push_code", [0, 1])
@pytest.mark.parametrize("changed", [True, False], ids=["changed", "unchanged"])
@pytest.mark.parametrize(("path", "job", "branch"), _deploys())
def test_deploy_commits_the_versions_file_and_keeps_the_exit_code(
    path: Path, job: str, branch: str, tmp_path: Path, push_code: int, changed: bool
) -> None:
    """git and cortex-sync are stubs that log their arguments; the shell logic is the example's own."""
    log = tmp_path / "log"
    stubs = tmp_path / "bin"
    stubs.mkdir()
    for name, body in (
        ("cortex-sync", f"exit {push_code}"),
        ("git", f'if [ "$1" = diff ]; then exit {int(changed)}; fi'),
    ):
        (stubs / name).write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\n{body}\n', encoding="utf-8")
        (stubs / name).chmod(0o755)

    result = subprocess.run(  # noqa: S603
        ["/bin/bash", "-c", _deploy_script(path, job, branch)],
        env={"PATH": f"{stubs}:/usr/bin:/bin", "GIT_PUSH_TOKEN": "t", "CI_SERVER_HOST": "h", "CI_PROJECT_PATH": "g/p"},
        check=False,
    )

    calls = log.read_text(encoding="utf-8").splitlines()
    assert result.returncode == push_code
    assert calls[0].startswith("cortex-sync ")
    assert calls[1:3] == ["git add correlations", "git diff --cached --quiet"]
    verbs = [call.split()[1] for call in calls[3:] if not call.startswith("git remote set-url ")]
    assert verbs == (["config", "config", "commit", "pull", "push"] if changed else [])
    if changed:
        [commit] = [call for call in calls if call.startswith("git commit ")]
        assert "skip" not in commit  # it would also skip the checks of a pull request from dev into master
        assert calls[-2] == f"git pull --rebase origin {branch}"
        assert calls[-1].endswith(f" HEAD:{branch}")


# --- local examples ---------------------------------------------------------------------------------------------------


def _parse_env(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_local_single_tenant_env_defines_a_tenant_without_config_file(monkeypatch: pytest.MonkeyPatch) -> None:
    values = _parse_env(_EXAMPLES / "local" / "single-tenant" / "env.example")
    assert set(values) == _TENANT_VARIABLES
    assert values["CORTEX_SYNC_XSIAM_URL"] == "<XSIAM API URL>"
    monkeypatch.setenv("CORTEX_SYNC_XSIAM_URL", "https://tenant.example.invalid")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", values["CORTEX_SYNC_API_KEY_ID"])
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _KEY)

    config = load_config(None)

    assert config.config_path is None
    assert config.instance.xsiam_url == "https://tenant.example.invalid"


def test_local_dev_prod_config_gives_each_tenant_its_own_key_file(tmp_path: Path) -> None:
    source = _EXAMPLES / "local" / "dev-prod"
    text = (source / "cortex-sync.ini").read_text(encoding="utf-8")
    template = json.loads((source / "credentials.example.json").read_text(encoding="utf-8"))
    for name, key_id in (("dev", "11"), ("prod", "22")):
        key_file = tmp_path / f"{name}.json"
        key_file.write_text(json.dumps({**template, "api_key_id": key_id, "api_key": _KEY}), encoding="utf-8")
        key_file.chmod(0o600)
        text = text.replace(f"/home/me/.config/cortex-sync/{name}.json", str(key_file))
        text = text.replace("<XSIAM API URL>", f"https://{name}.example.invalid", 1)
    ini = tmp_path / "cortex-sync.ini"
    ini.write_text(text, encoding="utf-8")

    dev, prod = load_config(ini, "dev"), load_config(ini, "prod")

    assert (dev.instance.name, dev.credentials.api_key_id) == ("dev", "11")
    assert (prod.instance.name, prod.credentials.api_key_id) == ("prod", "22")
    assert dev.instance.xsiam_url != prod.instance.xsiam_url
