# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``correlations push``: plan by ``global_rule_id``, deletes from the versions file, validation before any
write, partial failures, and that push never changes local files.

The tenant is a fake client holding rules in memory (the network edge); the files and the versions file are real.
The scenario IDs in the comments (A5, B1 ...) label the cases from the push design; each test's name says what it
checks.
"""

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from cortex_sync.common.exceptions import PushAbortedError
from cortex_sync.content.correlations.commands import get_correlations
from cortex_sync.content.correlations.files import VERSIONS_FILE, rule_file_names, to_yaml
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


def test_push_never_changes_local_files(rules_dir: Path) -> None:
    tenant = Tenant(_rule("a"), _rule("b"))
    _pull(tenant, rules_dir)
    _write(rules_dir, _rule("a", severity="SEV_020_LOW"))
    _write(rules_dir, _rule("new"))
    (rules_dir / "rule_b.yaml").unlink()
    before = _snapshot(rules_dir)

    assert _push(tenant, rules_dir) == 0

    assert _snapshot(rules_dir) == before
    assert VERSIONS_FILE in before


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
