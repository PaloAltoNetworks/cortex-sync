# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``correlations push``: plan by ``global_rule_id``, deletes from the versions file, the guard against
deleting every rule, validation before any write, partial failures, and the versions file push writes.

The tenant is a fake client holding rules in memory (the network edge); the files and the versions file are real.
The scenario IDs in the comments (A5, B1 ...) label the cases from the push design; each test's name says what it
checks.
"""

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from cortex_sync.common.exceptions import PushAbortedError
from cortex_sync.content.correlations import push as push_module
from cortex_sync.content.correlations.commands import get_correlations, status
from cortex_sync.content.correlations.files import (
    DELETED,
    VERSIONS_FILE,
    load_versions,
    rule_file_names,
    rule_hash,
    to_yaml,
)
from cortex_sync.content.correlations.push import update_remote_correlations
from cortex_sync.core.cortex_api.client import VerifyResult

type Rule = dict[str, Any]


def _rule(global_rule_id: str, **overrides: Any) -> Rule:  # noqa: ANN401
    rule: Rule = {
        "global_rule_id": global_rule_id,
        "name": f"Rule {global_rule_id}",
        "severity": "SEV_040_HIGH",
        "xql_query": "dataset = xdr_data\n| filter event_type = 1\n",
        "is_enabled": True,
    }
    rule.update(overrides)
    return rule


class Tenant:
    """A tenant in memory: get (paged), insert (create or update by global_rule_id), delete and verify."""

    def __init__(self, *rules: Rule, invalid: Sequence[str] = (), fail_insert: Sequence[str] = ()) -> None:
        self.rules = {rule["global_rule_id"]: dict(rule) for rule in rules}
        self.invalid = set(invalid)
        self.fail_insert = set(fail_insert)
        self.writes: list[tuple[str, list[str]]] = []
        self.verified: list[str] = []

    def get_correlations_page(self, search_from: int, search_to: int) -> list[Rule]:
        return [dict(rule, rule_id=7) for rule in list(self.rules.values())[search_from:search_to]]

    def insert_correlations(self, rules: Sequence[Mapping[str, Any]]) -> dict[str, str]:
        self.writes.append(("insert", [rule["global_rule_id"] for rule in rules]))
        errors = {}
        for rule in rules:
            if rule["global_rule_id"] in self.fail_insert:
                errors[rule["global_rule_id"]] = "rejected"
            else:
                self.rules[rule["global_rule_id"]] = dict(rule)
        return errors

    def delete_correlations(self, global_rule_ids: Sequence[str]) -> None:
        self.writes.append(("delete", list(global_rule_ids)))
        for rule_id in global_rule_ids:
            self.rules.pop(rule_id, None)

    def verify_correlations(self, rules: Sequence[Mapping[str, Any]]) -> list[VerifyResult]:
        assert 0 < len(rules) <= 10
        self.verified += [rule["global_rule_id"] for rule in rules]
        return [
            VerifyResult("INVALID", "XQL error")
            if rule["global_rule_id"] in self.invalid
            else VerifyResult("VALID", "")
            for rule in rules
        ]


def _pull(tenant: Tenant, directory: Path, *, init: bool = True) -> None:
    get_correlations(tenant, directory, init=init)


def _push(tenant: Tenant, directory: Path, **kwargs: Any) -> int:  # noqa: ANN401
    return update_remote_correlations(tenant, directory, **kwargs)


def _write(directory: Path, rule: Rule) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    file_name = rule_file_names([rule])[rule["global_rule_id"]]  # the name pull gives it
    (directory / file_name).write_text(to_yaml(rule), encoding="utf-8")


def _snapshot(directory: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in directory.iterdir()}


@pytest.fixture
def rules_dir(tmp_path: Path) -> Path:
    return tmp_path / "correlations"


# --- create, update, skip ---------------------------------------------------------------------------------------------


def test_nothing_changed_sends_nothing(rules_dir: Path) -> None:  # A1
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)

    assert _push(tenant, rules_dir) == 0

    assert tenant.writes == []
    assert tenant.verified == []  # identical rules are skipped, so not validated either


def test_edited_file_updates_the_tenant(rules_dir: Path) -> None:  # A2
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("a", severity="SEV_020_LOW"))

    assert _push(tenant, rules_dir) == 0

    assert tenant.rules["a"]["severity"] == "SEV_020_LOW"
    assert tenant.writes == [("insert", ["a"])]


@pytest.mark.parametrize("ui_change", ["edit", "delete"])
def test_git_wins_over_ui_changes(rules_dir: Path, ui_change: str) -> None:  # A3, A7
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    if ui_change == "edit":
        tenant.rules["a"]["severity"] = "SEV_010_INFO"
    else:
        del tenant.rules["a"]

    assert _push(tenant, rules_dir) == 0

    assert tenant.rules["a"]["severity"] == "SEV_040_HIGH"


def test_edited_in_git_and_deleted_in_ui_is_recreated_with_the_edit(rules_dir: Path) -> None:  # A9
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("a", severity="SEV_020_LOW"))
    del tenant.rules["a"]

    assert _push(tenant, rules_dir) == 0

    assert tenant.rules["a"]["severity"] == "SEV_020_LOW"


def test_new_file_is_created(rules_dir: Path) -> None:  # B1
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("new"))

    assert _push(tenant, rules_dir) == 0

    assert "new" in tenant.rules


def test_rule_only_in_another_tenant_is_created(rules_dir: Path) -> None:  # F: dev rule never pushed to prod
    dev, prod = Tenant(_rule("a"), _rule("b")), Tenant(_rule("a"))
    _pull(dev, rules_dir)

    assert _push(prod, rules_dir) == 0

    assert set(prod.rules) == {"a", "b"}


# --- deletes ----------------------------------------------------------------------------------------------------------


def test_file_deleted_in_git_deletes_the_rule(rules_dir: Path) -> None:  # A5
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()

    assert _push(tenant, rules_dir) == 0

    assert set(tenant.rules) == {"a"}
    assert tenant.writes == [("delete", ["b"])]


def test_rule_recreated_in_the_ui_after_the_delete_is_kept(rules_dir: Path) -> None:  # A6
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()
    _push(tenant, rules_dir)
    tenant.rules["b2"] = _rule("b2", name="Rule b")  # recreated in the UI: the UI gives it a new global_rule_id

    assert _push(tenant, rules_dir) == 0

    assert set(tenant.rules) == {"a", "b2"}


def test_rule_created_in_the_ui_and_never_pulled_is_not_touched(rules_dir: Path) -> None:  # C1
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    tenant.rules["ui"] = _rule("ui")

    assert _push(tenant, rules_dir) == 0

    assert set(tenant.rules) == {"a", "ui"}
    assert tenant.writes == []


def test_deleted_in_git_and_in_the_ui_sends_nothing(rules_dir: Path) -> None:  # A10
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()
    del tenant.rules["b"]

    assert _push(tenant, rules_dir) == 0

    assert tenant.writes == []


def test_rule_deleted_in_dev_is_deleted_in_prod(rules_dir: Path) -> None:  # spec scenario 1: dev -> Git -> prod
    dev, prod = Tenant(_rule("a"), _rule("b")), Tenant(_rule("a"), _rule("b"))
    _pull(dev, rules_dir)
    del dev.rules["b"]  # deleted in the dev UI
    _pull(dev, rules_dir, init=False)  # removes b.yaml, keeps b in the versions file

    assert _push(prod, rules_dir) == 0

    assert set(prod.rules) == {"a"}


def test_without_a_versions_file_nothing_is_deleted(rules_dir: Path) -> None:  # D6, D7
    tenant = Tenant(_rule("a"), _rule("b"))
    _write(rules_dir, _rule("a"))

    assert _push(tenant, rules_dir) == 0

    assert set(tenant.rules) == {"a", "b"}


# --- validation before writing ----------------------------------------------------------------------------------------


def test_an_invalid_rule_stops_the_push_before_any_write(rules_dir: Path) -> None:  # P1
    tenant = Tenant(_rule("a"), _rule("b"), invalid=["bad"])
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("a", severity="SEV_020_LOW"))
    _write(rules_dir, _rule("bad"))
    (rules_dir / "rule_b.yaml").unlink()

    with pytest.raises(PushAbortedError, match=r"(?s)before writing anything.*1 rule is not valid.*bad: XQL error"):
        _push(tenant, rules_dir)

    assert tenant.writes == []
    assert sorted(tenant.verified) == ["a", "bad"]  # only rules to create or update are validated


def test_validation_is_batched_by_ten(rules_dir: Path) -> None:
    tenant = Tenant()
    for index in range(23):
        _write(rules_dir, _rule(f"r{index:02d}"))

    assert _push(tenant, rules_dir, max_workers=3) == 0

    assert len(tenant.verified) == 23
    assert len(tenant.rules) == 23


# --- partial failures and local files ---------------------------------------------------------------------------------


def test_a_failed_rule_exits_1_and_the_rest_are_pushed(rules_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tenant = Tenant(fail_insert=["b"])
    _write(rules_dir, _rule("a"))
    _write(rules_dir, _rule("b"))

    assert _push(tenant, rules_dir) == 1

    assert set(tenant.rules) == {"a"}
    out = capsys.readouterr().out
    assert "created" in out
    assert "rejected" in out


def test_rerun_after_a_partial_failure_sends_only_what_still_differs(rules_dir: Path) -> None:  # D9
    tenant = Tenant(fail_insert=["b"])
    _write(rules_dir, _rule("a"))
    _write(rules_dir, _rule("b"))
    _push(tenant, rules_dir)
    tenant.fail_insert.clear()
    tenant.writes.clear()

    assert _push(tenant, rules_dir) == 0

    assert tenant.writes == [("insert", ["b"])]


def test_push_changes_only_the_versions_file(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("a", severity="SEV_020_LOW"))
    _write(rules_dir, _rule("new"))
    (rules_dir / "rule_b.yaml").unlink()
    before = _snapshot(rules_dir)

    assert _push(tenant, rules_dir) == 0

    after = _snapshot(rules_dir)
    assert {name: data for name, data in after.items() if name != VERSIONS_FILE} == {
        name: data for name, data in before.items() if name != VERSIONS_FILE
    }
    assert load_versions(rules_dir) == {
        "a": rule_hash(_rule("a", severity="SEV_020_LOW")),
        "b": DELETED,
        "new": rule_hash(_rule("new")),
    }


# --- the versions file after a push -----------------------------------------------------------------------------------


def _status(directory: Path, capsys: pytest.CaptureFixture[str]) -> str:
    capsys.readouterr()
    status(directory)
    return capsys.readouterr().out.strip()


def test_status_is_clean_after_a_push(rules_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("a", severity="SEV_020_LOW"))
    _write(rules_dir, _rule("new"))
    (rules_dir / "rule_b.yaml").unlink()

    _push(tenant, rules_dir)

    assert _status(rules_dir, capsys) == "Added: 0, Modified: 0, Deleted: 0"


def test_a_rule_created_by_push_is_deleted_when_its_file_is_deleted(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("new"))
    _push(tenant, rules_dir)
    (rules_dir / "rule_new.yaml").unlink()

    assert _push(tenant, rules_dir) == 0

    assert set(tenant.rules) == {"a"}


def test_a_deleted_rule_that_comes_back_in_the_tenant_is_deleted_again(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()
    _push(tenant, rules_dir)
    tenant.rules["b"] = _rule("b")  # pushed back from an old branch, or inserted with the same ID: Git wins
    tenant.writes.clear()

    assert _push(tenant, rules_dir) == 0

    assert tenant.writes == [("delete", ["b"])]
    assert load_versions(rules_dir)["b"] == DELETED


def test_a_deleted_rule_is_deleted_in_the_next_tenant(rules_dir: Path) -> None:  # dev -> prod, both pushed from Git
    dev, prod = Tenant(_rule("a"), _rule("b")), Tenant(_rule("a"), _rule("b"))
    _pull(dev, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()
    _push(dev, rules_dir)  # marks b deleted

    assert _push(prod, rules_dir) == 0

    assert set(prod.rules) == {"a"}


def test_restoring_the_file_of_a_deleted_rule_recreates_it(rules_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()
    _push(tenant, rules_dir)
    _write(rules_dir, _rule("b"))

    assert _status(rules_dir, capsys) == "Added: 1, Modified: 0, Deleted: 0"
    assert _push(tenant, rules_dir) == 0

    assert "b" in tenant.rules
    assert load_versions(rules_dir)["b"] == rule_hash(_rule("b"))


def test_failed_and_skipped_rules_keep_their_line(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"), _rule("b"), fail_insert=["a"])
    _pull(tenant, rules_dir)
    pulled = load_versions(rules_dir)
    _write(rules_dir, _rule("a", severity="SEV_020_LOW"))
    _write(rules_dir, _rule("c"))
    (rules_dir / "rule_b.yaml").unlink()

    assert _push(tenant, rules_dir, batch_size=1, fail_fast=True) == 1

    versions = load_versions(rules_dir)
    assert versions["a"] == pulled["a"]  # failed: sent again next time
    assert "c" not in versions  # skipped by --fail-fast
    assert versions["b"] == pulled["b"]  # skipped by --fail-fast
    assert "b" in tenant.rules


def test_a_rule_already_identical_in_the_tenant_gets_its_hash(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"))
    _write(rules_dir, _rule("a"))  # no versions file: e.g. a CI push whose versions file was not committed

    assert _push(tenant, rules_dir) == 0

    assert tenant.writes == []
    assert load_versions(rules_dir) == {"a": rule_hash(_rule("a"))}


def test_deleted_in_git_and_already_gone_from_the_tenant_is_marked(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()
    del tenant.rules["b"]

    assert _push(tenant, rules_dir) == 0

    assert tenant.writes == []
    assert load_versions(rules_dir)["b"] == DELETED


def test_nothing_to_do_does_not_touch_the_versions_file(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    before = (rules_dir / VERSIONS_FILE).stat().st_mtime_ns

    assert _push(tenant, rules_dir) == 0

    assert (rules_dir / VERSIONS_FILE).stat().st_mtime_ns == before


def test_a_versions_file_that_cannot_be_written_exits_1_and_a_rerun_fixes_it(
    rules_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant = Tenant(_rule("a"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("new"))

    def fail(*_args: Any) -> bool:  # noqa: ANN401
        raise PermissionError("read-only")

    with monkeypatch.context() as patch:
        patch.setattr(push_module, "write_version_hashes", fail)
        assert _push(tenant, rules_dir) == 1
    assert "new" in tenant.rules
    tenant.writes.clear()

    assert _push(tenant, rules_dir) == 0

    assert tenant.writes == []  # nothing sent again
    assert load_versions(rules_dir)["new"] == rule_hash(_rule("new"))


# --- deleting every rule ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("how", ["delete", "rename"])
def test_no_rule_file_left_stops_the_push(rules_dir: Path, how: str) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    for path in rules_dir.glob("*.yaml"):
        if how == "delete":
            path.unlink()
        else:
            path.rename(path.with_suffix(".yml"))
    before = _snapshot(rules_dir)

    with pytest.raises(PushAbortedError, match=r"no rule file is left for all 2 rules.*--allow-delete-all"):
        _push(tenant, rules_dir)

    assert tenant.writes == []
    assert _snapshot(rules_dir) == before


def test_allow_delete_all_deletes_every_rule(rules_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tenant = Tenant(_rule("a"), _rule("b"), _rule("ui"))
    _pull(tenant, rules_dir)
    tenant.rules["never-pulled"] = _rule("never-pulled")
    for path in rules_dir.glob("*.yaml"):
        path.unlink()

    assert _push(tenant, rules_dir, allow_delete_all=True) == 0

    assert set(tenant.rules) == {"never-pulled"}
    assert load_versions(rules_dir) == dict.fromkeys(("a", "b", "ui"), DELETED)
    assert _status(rules_dir, capsys) == "Added: 0, Modified: 0, Deleted: 0"
    tenant.writes.clear()
    assert _push(tenant, rules_dir) == 0  # nothing left to delete: the guard does not stop it
    assert tenant.writes == []


def test_deleting_some_rules_needs_no_flag(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    (rules_dir / "rule_b.yaml").unlink()

    assert _push(tenant, rules_dir) == 0

    assert set(tenant.rules) == {"a"}


def test_ci_and_local_give_the_same_result(tmp_path: Path) -> None:
    """Two checkouts of the same merged state (a laptop and a CI job) make the same calls."""
    laptop, ci = tmp_path / "laptop", tmp_path / "ci"
    source = Tenant(_rule("a"), _rule("b"))
    _pull(source, laptop)
    _write(laptop, _rule("a", severity="SEV_020_LOW"))
    _write(laptop, _rule("new"))
    (laptop / "rule_b.yaml").unlink()
    ci.mkdir()
    for path in laptop.iterdir():
        (ci / path.name).write_bytes(path.read_bytes())
    first, second = Tenant(_rule("a"), _rule("b")), Tenant(_rule("a"), _rule("b"))

    assert _push(first, laptop) == _push(second, ci) == 0

    assert first.writes == second.writes
    assert first.rules == second.rules
