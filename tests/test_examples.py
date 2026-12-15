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
        steps = [("pr", s["step"]) for s in data["pipelines"]["pull-requests"]["**"]]
        steps += [("main", s["step"]) for s in data["pipelines"]["branches"]["main"]]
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
        commands = [shlex.split(line)[1:] for line in split if line.startswith("cortex-sync ")]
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
        def record(config: Any, **_kwargs: Any) -> int:  # noqa: ANN401 - AppConfig, or the rules folder (status)
            recorded.append((name, config))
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
def test_pull_request_verifies_and_main_verifies_then_pushes(path: Path) -> None:
    jobs = list(_jobs(path).values())
    assert len(jobs) == 2
    (_, pr), (_, deploy) = jobs
    actions = [[arg for arg in args if not arg.startswith("-") and arg not in ("dev", "prod")] for args in deploy]

    assert [args[-2:] for args in pr] == [["verify", "--all"]]
    assert actions == [["correlations", "verify"], ["correlations", "status"], ["correlations", "push"]]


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
            if name == "status":  # local only: it gets the rules folder, not the tenant
                assert config == rules_dir
                continue
            assert config.config_path is None
            assert config.instance.xsiam_url == f"https://{tenant}.example.invalid"
            assert config.content.correlations_dir == rules_dir
        if path.stem == "dev-prod":
            names = {config.instance.name for name, config in calls if name != "status"}
            assert names == {"dev" if environment == "dev" else "prod"}


@pytest.mark.parametrize("path", _CI_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_comments_name_exactly_the_tenant_variables(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    named = set(re.findall(r"\bCORTEX_SYNC_[A-Z_]+\b", text)) - {"CORTEX_SYNC_CORRELATIONS_DIR"}

    assert named == _TENANT_VARIABLES


@pytest.mark.parametrize("path", _CI_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_dev_prod_examples_use_a_separate_environment_per_tenant(path: Path) -> None:
    environments = [environment for environment, _commands in _jobs(path).values()]

    if path.stem == "dev-prod":
        assert environments == ["dev", "production"]


@pytest.mark.parametrize("path", sorted((_EXAMPLES / "ci" / "github").glob("*.yml")), ids=lambda p: p.stem)
def test_github_gives_the_secrets_only_to_the_cortex_sync_steps(path: Path) -> None:
    """Not to checkout, setup-python or pip install (which runs code downloaded at install time)."""
    data = _load_yaml(path)
    assert "env" not in data
    for job in data["jobs"].values():
        assert "env" not in job
        for step in job["steps"]:
            if "secrets." in json.dumps(step):
                assert str(step.get("run", "")).startswith("cortex-sync "), step
                assert set(step["env"]) == _TENANT_VARIABLES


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
