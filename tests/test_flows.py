# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Whole team flows with a dev and a prod tenant, as docs/ci.md describes them.

Feature branch -> PR into ``dev`` -> CI pushes to the dev tenant -> PR ``dev`` into ``master`` -> CI pushes to prod.
After each push CI commits the tenant's versions file to the branch it deployed.

The real command line and HTTP client run against two tenants in memory. Branches are snapshots of the rules folder
with their parents, merged per file with ``git merge-file`` from their common ancestor.
"""

import json as _json
import os
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from correlation_rules import load_versions, rule_file_names, to_yaml

from cortex_sync.__main__ import main
from cortex_sync.content.engine.files import DELETED
from cortex_sync.content.engine.files import parse_item_text as parse_rule_text
from cortex_sync.core.cortex_api import client as client_module

type Rule = dict[str, Any]

_KEY = "k" * 128
_TENANT_OF = {"dev": "dev", "master": "prod"}  # branch -> the tenant CI deploys it to


def _rule(global_rule_id: str, severity: str = "HIGH") -> Rule:
    return {
        "global_rule_id": global_rule_id,
        "name": f"Rule {global_rule_id}",
        "severity": severity,
        "xql_query": "dataset = x\n| fields a\n",
        "is_enabled": True,
    }


class _Response:
    def __init__(self, body: dict[str, Any], status_code: int = 200) -> None:
        self.status_code = status_code
        self.text = _json.dumps(body)
        self.headers: dict[str, str] = {}
        self.reason = ""


class Tenant:
    """The correlations API of one tenant, over a dict of rules."""

    def __init__(self, *rule_ids: str) -> None:
        self.rules = {rule_id: _rule(rule_id) for rule_id in rule_ids}
        self.reject: set[str] = set()  # IDs insert fails for

    def answer(self, action: str, data: Any) -> _Response:  # noqa: ANN401
        if action == "get":
            return _Response({"objects": list(self.rules.values())[data["search_from"] : data["search_to"]]})
        if action == "verify":
            return _Response({"results": [{"global_rule_id": r["global_rule_id"], "status": "VALID"} for r in data]})
        if action == "delete":
            for rule_id in data["filters"][0]["value"]:
                self.rules.pop(rule_id, None)
            return _Response({})
        assert action == "insert"
        errors = [{"index": i, "status": "rejected"} for i, r in enumerate(data) if r["global_rule_id"] in self.reject]
        saved = [rule for rule in data if rule["global_rule_id"] not in self.reject]
        self.rules |= {rule["global_rule_id"]: dict(rule) for rule in saved}
        updated = [{"global_rule_id": rule["global_rule_id"]} for rule in saved]
        return _Response({"updated_objects": updated, "errors": errors}, 207 if errors else 200)


@dataclass(frozen=True, eq=False)
class Commit:
    files: dict[str, bytes]  # path in the rules folder -> content
    parents: tuple["Commit", ...] = ()

    def history(self) -> list["Commit"]:
        """This commit and its ancestors, nearest first."""
        seen: list[Commit] = [self]
        for commit in seen:
            seen += [parent for parent in commit.parents if parent not in seen]
        return seen


class Team:
    """A repository with the branches ``dev`` and ``master``, its CI, and the two tenants."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tenants = {"dev": Tenant(), "prod": Tenant()}
        self.branches = {"dev": Commit({}), "master": Commit({})}
        self.branches["dev"] = self.branches["master"]
        self.deploys: list[str] = []
        self._tmp = tmp_path
        self._monkeypatch = monkeypatch
        self._folders = 0
        for name in self.tenants:
            (tmp_path / f"{name}.json").write_text(_json.dumps({"api_key_id": "1", "api_key": _KEY}), encoding="utf-8")
            (tmp_path / f"{name}.json").chmod(0o600)

    # --- people

    def branch(self, source: str, name: str = "feature") -> Path:
        """Check out a new branch. Returns the working folder."""
        self.branches[name] = self.branches[source]
        folder = self._checkout(self.branches[name])
        sections = [
            f"[instance:{t}]\nxsiam_url = https://{t}.example.invalid\ncredentials_file = {self._tmp / t}.json\n"
            for t in self.tenants
        ]
        (folder / "cortex-sync.ini").write_text("".join(sections), encoding="utf-8")
        return folder

    def run(self, folder: Path, *args: str) -> None:
        with self._monkeypatch.context() as patch:
            patch.chdir(folder)
            assert main(list(args)) == 0

    def merge(self, folder: Path, into: str, name: str = "feature") -> None:
        """Commit the working folder to its branch, open a PR, and merge it."""
        self.branches[name] = Commit(_read(folder), (self.branches[name],))
        self.merge_branch(name, into)

    def merge_branch(self, source: str, into: str) -> None:
        """Merge (a merge commit, not a squash). CI deploys when a rule file changed."""
        before = self.branches[into]
        self.branches[into] = Commit(self._merged(before, self.branches[source]), (before, self.branches[source]))
        if _rule_files(before.files) != _rule_files(self.branches[into].files) and into in _TENANT_OF:
            self.deploy(into)

    def change(self, *rules: Rule, delete: tuple[str, ...] = (), into: str = "dev") -> None:
        """One pull request that writes ``rules`` and deletes the files of ``delete``."""
        folder = self.branch(into)
        for rule in rules:
            write(folder, rule)
        for rule_id in delete:
            remove(folder, rule_id)
        self.merge(folder, into)

    def release(self) -> None:
        self.merge_branch("dev", "master")

    # --- CI

    def deploy(self, branch: str) -> int:
        """The deploy job: check out the branch, push to its tenant, commit the versions file even after a failure."""
        tenant = _TENANT_OF[branch]
        folder = self._checkout(self.branches[branch])
        with self._monkeypatch.context() as patch:
            patch.chdir(folder)
            patch.setenv("CORTEX_SYNC_XSIAM_URL", f"https://{tenant}.example.invalid")
            patch.setenv("CORTEX_SYNC_API_KEY_ID", "1")
            patch.setenv("CORTEX_SYNC_API_KEY", _KEY)
            code = main(["-i", tenant, "correlations", "push"])
        before = self.branches[branch]
        after = _read(folder)
        assert _rule_files(after) == _rule_files(before.files)  # so CI's own commit starts no other deploy
        if after != before.files:
            self.branches[branch] = Commit(after, (before,))
        self.deploys.append(f"{branch}:{code}")
        return code

    # --- what is where

    def tenant(self, name: str) -> str:
        return " ".join(sorted(self.tenants[name].rules))

    def severity(self, name: str, rule_id: str) -> str:
        return str(self.tenants[name].rules[rule_id]["severity"])

    def git(self, branch: str) -> str:
        files = _rule_files(self.branches[branch].files).values()
        return " ".join(sorted(parse_rule_text(content.decode())["global_rule_id"] for content in files))

    def versions(self, tenant: str, branch: str) -> dict[str, str]:
        return load_versions(self._checkout(self.branches[branch]) / "correlations", tenant)

    # --- the repository

    def _checkout(self, commit: Commit) -> Path:
        self._folders += 1
        folder = self._tmp / f"checkout{self._folders}"
        (folder / "correlations").mkdir(parents=True)
        for name, content in commit.files.items():
            path = folder / "correlations" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        return folder

    def _merged(self, ours: Commit, theirs: Commit) -> dict[str, bytes]:
        our_history = ours.history()
        common = [commit for commit in theirs.history() if commit in our_history]
        # As git does: the common ancestor that is not itself an ancestor of another one.
        [best] = [c for c in common if not any(c in other.history() for other in common if other is not c)]
        base = best.files
        merged = {}
        for name in base.keys() | ours.files.keys() | theirs.files.keys():
            old, mine, other = base.get(name), ours.files.get(name), theirs.files.get(name)
            result = other if mine == old else mine
            if mine != other and old not in (mine, other):
                assert mine is not None, f"conflict: {name}"
                assert other is not None, f"conflict: {name}"
                result = self._merge_file(name, mine, old or b"", other)
            if result is not None:
                merged[name] = result
        return merged

    def _merge_file(self, name: str, *versions: bytes) -> bytes:
        paths = [self._tmp / f"merge{index}" for index in range(3)]
        for path, content in zip(paths, versions, strict=True):
            path.write_bytes(content)
        result = subprocess.run(["git", "merge-file", "-p", *map(str, paths)], capture_output=True, check=False)  # noqa: S603, S607
        assert result.returncode == 0, f"conflict: {name}"
        return result.stdout


def _read(folder: Path) -> dict[str, bytes]:
    rules = folder / "correlations"
    return {str(path.relative_to(rules)): path.read_bytes() for path in rules.rglob("*") if path.is_file()}


def _rule_files(files: dict[str, bytes]) -> dict[str, bytes]:
    return {name: content for name, content in files.items() if name.endswith(".yaml")}


def write(folder: Path, rule: Rule) -> None:
    name = rule_file_names([rule])[rule["global_rule_id"]]
    (folder / "correlations" / name).write_text(to_yaml(rule), encoding="utf-8")


def remove(folder: Path, rule_id: str) -> None:
    (folder / "correlations" / rule_file_names([_rule(rule_id)])[rule_id]).unlink()


@pytest.fixture
def new_team(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Team]:
    """Empty repository and tenants."""
    team = Team(tmp_path, monkeypatch)

    class Session:
        def post(self, url: str, *, json: dict[str, Any], **_kwargs: Any) -> _Response:  # noqa: ANN401
            host, _, path = url.removeprefix("https://").partition("/")
            return team.tenants[host.split(".")[0]].answer(path.strip("/").split("/")[-1], json["request_data"])

    monkeypatch.setattr(client_module.requests, "Session", Session)
    saved = dict(os.environ)
    yield team
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture
def team(new_team: Team) -> Team:
    """After the first setup: rules a and b come from dev and were released. Each tenant also has a UI-only rule."""
    new_team.tenants["dev"] = Tenant("a", "b")
    new_team.tenants["prod"] = Tenant("a", "b", "prod-ui")
    folder = new_team.branch("dev")
    new_team.run(folder, "-i", "dev", "correlations", "pull", "--init")
    new_team.merge(folder, "dev")
    new_team.release()
    new_team.tenants["dev"].rules["dev-ui"] = _rule("dev-ui")
    return new_team


def test_first_setup(team: Team) -> None:
    assert team.deploys == ["dev:0", "master:0"]
    assert team.git("master") == "a b"
    assert team.tenant("prod") == "a b prod-ui"
    assert set(team.versions("dev", "master")) == {"a", "b"}
    assert set(team.versions("prod", "master")) == {"a", "b"}  # not prod-ui: Git never handled it


def test_a_merge_to_dev_reaches_only_dev_until_the_release(team: Team) -> None:
    team.change(_rule("new"), _rule("a", "LOW"), delete=("b",))

    assert team.tenant("dev") == "a dev-ui new"
    assert team.severity("dev", "a") == "LOW"
    assert team.tenant("prod") == "a b prod-ui"
    assert team.severity("prod", "a") == "HIGH"

    team.release()

    assert team.tenant("prod") == "a new prod-ui"
    assert team.severity("prod", "a") == "LOW"
    assert team.versions("prod", "master")["b"] == DELETED


def test_add_then_delete_then_restore_over_several_releases(team: Team) -> None:
    team.change(_rule("new"))
    team.release()
    assert team.tenant("prod") == "a b new prod-ui"

    team.change(delete=("new",))
    team.release()
    assert team.tenant("dev") == "a b dev-ui"
    assert team.tenant("prod") == "a b prod-ui"

    team.change(_rule("new"))
    team.release()
    assert team.tenant("dev") == "a b dev-ui new"
    assert team.tenant("prod") == "a b new prod-ui"


def test_a_rule_added_and_deleted_before_the_release_never_reaches_prod(team: Team) -> None:
    team.change(_rule("new"))
    team.change(delete=("new",))
    team.release()

    assert team.tenant("dev") == "a b dev-ui"
    assert "new" not in team.versions("prod", "master")


def test_a_rule_deleted_before_the_first_release_is_left_in_prod(new_team: Team) -> None:
    """Prod has it too, but Git never handled it in prod."""
    new_team.tenants = {"dev": Tenant("a", "b"), "prod": Tenant("a", "b")}
    folder = new_team.branch("dev")
    new_team.run(folder, "-i", "dev", "correlations", "pull", "--init")
    new_team.merge(folder, "dev")
    new_team.change(delete=("b",))
    new_team.release()

    assert new_team.tenant("dev") == "a"
    assert new_team.tenant("prod") == "a b"


def test_changes_made_in_the_dev_ui_reach_prod_through_a_pull(team: Team) -> None:
    folder = team.branch("dev")
    del team.tenants["dev"].rules["b"]
    team.tenants["dev"].rules["a"]["severity"] = "LOW"
    team.run(folder, "-i", "dev", "correlations", "pull", "--update")
    team.merge(folder, "dev")
    team.release()

    assert team.git("master") == "a dev-ui"
    assert team.tenant("prod") == "a dev-ui prod-ui"
    assert team.severity("prod", "a") == "LOW"


@pytest.mark.parametrize("mode", ["--update", "--init"])
@pytest.mark.parametrize("released", [True, False], ids=["released", "not-released"])
def test_a_pull_from_dev_undoes_nothing_that_was_merged(team: Team, mode: str, released: bool) -> None:
    team.change(_rule("new"), _rule("a", "LOW"), delete=("b",))
    if released:
        team.release()

    folder = team.branch("dev")
    team.run(folder, "-i", "dev", "correlations", "pull", mode)
    team.merge(folder, "dev")
    team.release()

    assert team.git("master") == "a dev-ui new"
    assert team.tenant("prod") == "a dev-ui new prod-ui"
    assert team.severity("prod", "a") == "LOW"


def test_two_pull_requests_opened_at_the_same_time(team: Team) -> None:
    first, second = team.branch("dev", "first"), team.branch("dev", "second")
    write(first, _rule("one"))
    write(second, _rule("two"))
    remove(second, "b")
    team.merge(first, "dev", "first")
    team.merge(second, "dev", "second")
    team.release()

    assert team.tenant("dev") == "a dev-ui one two"
    assert team.tenant("prod") == "a one prod-ui two"


def test_hotfix_on_master_merged_back_into_dev(team: Team) -> None:
    team.change(_rule("next"))  # waiting for the next release
    team.change(_rule("hotfix"), _rule("a", "LOW"), delete=("b",), into="master")
    assert team.tenant("prod") == "a hotfix prod-ui"

    team.merge_branch("master", "dev")
    assert team.tenant("dev") == "a dev-ui hotfix next"
    assert team.severity("dev", "a") == "LOW"

    team.release()
    assert team.tenant("prod") == "a hotfix next prod-ui"


def test_hotfix_not_merged_back_survives_the_next_release(team: Team) -> None:
    team.change(_rule("hotfix"), delete=("b",), into="master")
    folder = team.branch("dev")
    team.run(folder, "-i", "dev", "correlations", "pull", "--update")
    write(folder, _rule("next"))
    team.merge(folder, "dev")
    team.release()

    assert team.tenant("prod") == "a dev-ui hotfix next prod-ui"


def test_a_rule_made_in_the_prod_ui_is_adopted_from_a_branch_of_master(team: Team) -> None:
    folder = team.branch("master")
    team.run(folder, "-i", "prod", "correlations", "pull", "--update")
    team.merge(folder, "master")
    team.merge_branch("master", "dev")
    assert team.tenant("dev") == "a b dev-ui prod-ui"

    team.change(delete=("prod-ui",))
    team.release()

    assert team.tenant("prod") == "a b"


def test_a_partly_failed_prod_deploy_is_finished_by_a_rerun(team: Team) -> None:
    team.tenants["prod"].reject = {"bad"}
    team.change(_rule("bad"), _rule("good"), delete=("b",))
    team.release()
    assert team.deploys[-1] == "master:1"
    assert team.tenant("prod") == "a good prod-ui"
    assert "bad" not in team.versions("prod", "master")

    team.tenants["prod"].reject = set()
    assert team.deploy("master") == 0
    assert team.tenant("prod") == "a bad good prod-ui"
    assert "bad" in team.versions("prod", "master")


def test_a_pull_after_a_failed_dev_deploy_undoes_the_merged_edit(team: Team) -> None:
    """Why docs/ci.md says to wait for the dev deploy: the tenant still has the old rule, and pull takes it."""
    team.tenants["dev"].reject = {"a"}
    team.change(_rule("a", "LOW"))
    assert team.deploys[-1] == "dev:1"

    folder = team.branch("dev")
    team.run(folder, "-i", "dev", "correlations", "pull", "--update")
    team.merge(folder, "dev")
    team.release()

    assert team.severity("prod", "a") == "HIGH"
