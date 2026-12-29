# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``correlations pull``: paging, the count check, --init, --update, the YAML format and the versions file.

The tenant is a fake page reader (the network edge); everything else is the real code on a temp folder.
"""

import json as _json
import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from correlation_rules import get_correlations as _get_correlations
from correlation_rules import load_local_rules, rule_file_names, rule_hash, status, to_yaml, versions_path
from correlation_rules import load_versions as _load_versions

from cortex_sync.__main__ import main
from cortex_sync.common.exceptions import ApiError, ContentError
from cortex_sync.content.correlations.remote import PAGE_SIZE, get_remote_correlations
from cortex_sync.content.engine import pull as pull_module
from cortex_sync.content.engine.files import DELETED, INTERNALS_DIR, snake_case
from cortex_sync.content.engine.files import parse_item_text as parse_rule_text
from cortex_sync.core.cortex_api import client as client_module
from cortex_sync.core.cortex_api import endpoints

type Rule = dict[str, Any]


def get_correlations(tenant: "FakeTenant", directory: Path, *, instance: str | None = "dev", **kwargs: Any) -> None:  # noqa: ANN401
    """Pull from the dev instance unless the test names another one."""
    _get_correlations(tenant, directory, instance=instance, **kwargs)


def load_versions(directory: Path, instance: str | None = "dev") -> dict[str, str]:
    return _load_versions(directory, instance)


def _rule(global_rule_id: str | None, **overrides: Any) -> Rule:  # noqa: ANN401
    rule: Rule = {
        "rule_id": 1000 + len(str(global_rule_id)),
        "global_rule_id": global_rule_id,
        "name": f"Rule {global_rule_id}",
        "severity": "SEV_040_HIGH",
        "xql_query": "dataset = xdr_data\n| filter event_type = 1\n| fields actor_process_image_name\n",
        "is_enabled": True,
        "description": None,
        "alert_fields": {"zeta": "z", "alpha": "a"},
        "mitre_defs": {"TA0006 - Credential Access": ["T1556 - Modify Authentication Process"]},
        "dataset": "alerts",
    }
    rule.update(overrides)
    return rule


class FakeTenant:
    """Answers get_correlations_page from a list of rules, the way the server pages them."""

    def __init__(self, rules: list[Rule], *, fail_on_call: int | None = None) -> None:
        self.rules = rules
        self.calls: list[tuple[int, int]] = []
        self._fail_on_call = fail_on_call
        self.before_page: Callable[[int], None] | None = None

    def get_correlations_page(self, search_from: int, search_to: int) -> list[Rule]:
        assert 0 < search_to - search_from <= PAGE_SIZE
        self.calls.append((search_from, search_to))
        if self._fail_on_call is not None and len(self.calls) == self._fail_on_call:
            raise ApiError("boom", endpoint=endpoints.CORRELATIONS_GET, status_code=500)
        if self.before_page is not None:
            self.before_page(len(self.calls))
        return [dict(rule) for rule in self.rules[search_from:search_to]]


def _snapshot(directory: Path) -> dict[str, tuple[str, int]]:
    """Every file under ``directory`` with its content and mtime, to prove nothing changed."""
    return {
        str(path.relative_to(directory)): (path.read_text(encoding="utf-8"), path.stat().st_mtime_ns)
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def _yaml_names(directory: Path) -> list[str]:
    return sorted(path.name for path in directory.glob("*.yaml"))


# --- reading from the tenant ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("count", "expected_calls"),
    [(0, 1), (1, 1), (99, 1), (100, 2), (101, 2), (250, 3), (2345, 24)],
)
def test_reads_every_page_until_a_short_one(count: int, expected_calls: int) -> None:
    tenant = FakeTenant([_rule(f"r{i}") for i in range(count)])

    rules = get_remote_correlations(tenant)

    assert [r["global_rule_id"] for r in rules] == [f"r{i}" for i in range(count)]
    assert tenant.calls == [(i * PAGE_SIZE, (i + 1) * PAGE_SIZE) for i in range(expected_calls)]


def test_rule_without_global_rule_id_is_skipped_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    tenant = FakeTenant([_rule("a"), _rule(None, name="Legacy rule"), _rule("b")])

    with caplog.at_level(logging.WARNING):
        rules = get_remote_correlations(tenant)

    assert [r["global_rule_id"] for r in rules] == ["a", "b"]
    assert "Legacy rule" in caplog.text


def test_duplicate_read_is_retried_once_then_succeeds(caplog: pytest.LogCaptureFixture) -> None:
    rules = [_rule(f"r{i}") for i in range(150)]
    tenant = FakeTenant(rules)

    def shift_once(call: int) -> None:
        # r120 is edited after page 1 is read and moves to the top (newest first). Everything shifts down by one:
        # page 2 shows r99 again and r120 is never seen.
        if call == 2:
            tenant.rules = [rules[120], *rules[:120], *rules[121:]]
        if call == 3:
            tenant.rules = rules

    tenant.before_page = shift_once

    with caplog.at_level(logging.WARNING):
        result = get_remote_correlations(tenant)

    assert sorted(r["global_rule_id"] for r in result) == sorted(f"r{i}" for i in range(150))
    assert len(tenant.calls) == 4
    assert "reading again" in caplog.text


def test_duplicate_read_twice_stops(tmp_path: Path) -> None:
    rules = [_rule(f"r{i}") for i in range(150)]
    rules[120] = _rule("r99")  # every read sees r99 twice
    tenant = FakeTenant(rules)
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "keep.yaml").write_text("global_rule_id: keep\n", encoding="utf-8")
    before = _snapshot(directory)

    with pytest.raises(ContentError, match="kept changing"):
        get_correlations(tenant, directory, init=True)

    assert _snapshot(directory) == before
    assert len(tenant.calls) == 4  # two full reads of two pages


@pytest.mark.parametrize("init", [True, False], ids=["init", "update"])
def test_api_error_mid_read_leaves_files_untouched(tmp_path: Path, init: bool) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "old.yaml").write_text(to_yaml(_rule("old")), encoding="utf-8")
    before = _snapshot(directory)
    tenant = FakeTenant([_rule(f"r{i}") for i in range(250)], fail_on_call=2)

    with pytest.raises(ApiError):
        get_correlations(tenant, directory, init=init)

    assert _snapshot(directory) == before


@pytest.mark.parametrize("bad_id", ["../evil", ".hidden", "a" * 65, "with space", "", "a/b"])
@pytest.mark.parametrize("init", [True, False], ids=["init", "update"])
def test_unsafe_global_rule_id_stops_before_any_change(tmp_path: Path, bad_id: str, init: bool) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "old.yaml").write_text(to_yaml(_rule("old")), encoding="utf-8")
    before = _snapshot(directory)
    tenant = FakeTenant([_rule("good"), _rule(bad_id, name="Bad one")])

    with pytest.raises(ContentError, match="Bad one"):
        get_correlations(tenant, directory, init=init)

    assert _snapshot(directory) == before


def test_ids_differing_only_in_case_stop(tmp_path: Path) -> None:
    tenant = FakeTenant([_rule("Rule_A"), _rule("rule_a")])

    with pytest.raises(ContentError, match="differ only in case"):
        get_correlations(tenant, tmp_path / "rules", init=True)

    assert not (tmp_path / "rules").exists()


# --- --init --------------------------------------------------------------------------------------------------------


def test_init_replaces_yaml_files_and_keeps_the_rest(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    directory = tmp_path / "rules"
    (directory / "notes" / "deeper").mkdir(parents=True)
    (directory / "notes" / "x.yaml").write_text("old\n", encoding="utf-8")
    (directory / "README.md").write_text("readme\n", encoding="utf-8")
    (directory / ".hidden").write_text("hidden\n", encoding="utf-8")
    (directory / "stale.yaml").write_text(to_yaml(_rule("stale")), encoding="utf-8")
    (directory / "hand-named.yaml").write_text(to_yaml(_rule("a")), encoding="utf-8")
    (directory / INTERNALS_DIR).mkdir()
    versions_path(directory, "dev").write_text("stale: abc\n", encoding="utf-8")
    tenant = FakeTenant([_rule("a"), _rule("b"), _rule("c")])

    with caplog.at_level(logging.INFO):
        get_correlations(tenant, directory, init=True)

    assert sorted(path.name for path in directory.iterdir()) == [
        ".cortex-sync-internals",
        ".hidden",
        "README.md",
        "notes",
        "rule_a.yaml",
        "rule_b.yaml",
        "rule_c.yaml",
    ]
    assert (directory / "README.md").read_text(encoding="utf-8") == "readme\n"
    assert (directory / "notes" / "x.yaml").read_text(encoding="utf-8") == "old\n"  # subfolders are not touched
    assert (directory / "notes" / "deeper").is_dir()
    assert load_versions(directory) == {r: rule_hash(_rule(r)) for r in ("a", "b", "c")} | {"stale": DELETED}
    assert sorted(path.name for path in tmp_path.iterdir()) == ["rules"]  # no staging or backup folder left behind
    assert "Keeping 1 files in" in caplog.text
    assert "that are not .yaml rule files: README.md\n" in caplog.text  # no hidden files or folders
    assert "Deleting" not in caplog.text
    assert "Retrieved a total of 3 correlation rules" in caplog.text
    assert f"Writing 3 rule files to {directory}" in caplog.text


def test_init_does_not_warn_about_hidden_files_or_folders(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    directory = tmp_path / "rules"
    (directory / "notes").mkdir(parents=True)
    (directory / ".gitkeep").write_text("", encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        get_correlations(FakeTenant([_rule("a")]), directory, init=True)

    assert caplog.records == []
    assert sorted(path.name for path in directory.iterdir()) == [INTERNALS_DIR, ".gitkeep", "notes", "rule_a.yaml"]


def test_init_on_folder_with_only_rule_files_does_not_warn(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a")]), directory, init=True)

    with caplog.at_level(logging.WARNING):
        get_correlations(FakeTenant([_rule("b")]), directory, init=True)

    assert sorted(path.name for path in directory.iterdir()) == [INTERNALS_DIR, "rule_b.yaml"]
    assert "Keeping" not in caplog.text


def test_init_never_follows_symlinks(tmp_path: Path) -> None:
    """A .yaml symlink is removed (the link, not its target); any other symlink is kept as a link."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("keep me\n", encoding="utf-8")
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "link-to-dir").symlink_to(outside, target_is_directory=True)
    (directory / "link-to-file.yaml").symlink_to(outside / "precious.txt")

    get_correlations(FakeTenant([_rule("a")]), directory, init=True)

    assert sorted(path.name for path in directory.iterdir()) == [INTERNALS_DIR, "link-to-dir", "rule_a.yaml"]
    assert (directory / "link-to-dir").is_symlink()
    assert sorted(path.name for path in outside.iterdir()) == ["precious.txt"]
    assert (outside / "precious.txt").read_text(encoding="utf-8") == "keep me\n"


def test_init_keeps_a_subfolder_named_like_a_rule_file(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    (directory / "archive.yaml").mkdir(parents=True)
    (directory / "archive.yaml" / "old.yaml").write_text("old\n", encoding="utf-8")

    get_correlations(FakeTenant([_rule("a")]), directory, init=True)

    assert (directory / "archive.yaml" / "old.yaml").read_text(encoding="utf-8") == "old\n"


def test_update_keeps_other_files_too(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a")]), directory, init=True)
    (directory / "README.md").write_text("readme\n", encoding="utf-8")

    get_correlations(FakeTenant([_rule("b")]), directory, init=False)

    assert (directory / "README.md").read_text(encoding="utf-8") == "readme\n"


def test_init_through_symlinked_folder_keeps_the_link(tmp_path: Path) -> None:
    real = tmp_path / "real-rules"
    real.mkdir()
    (real / "old.txt").write_text("old\n", encoding="utf-8")
    (real / "old.yaml").write_text(to_yaml(_rule("old")), encoding="utf-8")
    link = tmp_path / "rules"
    link.symlink_to(real, target_is_directory=True)

    get_correlations(FakeTenant([_rule("a")]), link, init=True)

    assert link.is_symlink()
    assert sorted(path.name for path in real.iterdir()) == [INTERNALS_DIR, "old.txt", "rule_a.yaml"]


def test_init_keeps_folder_permissions(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    directory.mkdir(mode=0o750)
    directory.chmod(0o750)

    get_correlations(FakeTenant([_rule("a")]), directory, init=True)

    assert directory.stat().st_mode & 0o777 == 0o750


def test_init_write_failure_leaves_folder_untouched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = tmp_path / "rules"
    (directory / "notes").mkdir(parents=True)
    (directory / "notes" / "n.txt").write_text("note\n", encoding="utf-8")
    (directory / "old.yaml").write_text(to_yaml(_rule("old")), encoding="utf-8")
    before = _snapshot(directory)
    calls = {"n": 0}
    real_write = pull_module.write_text_atomic

    def failing_write(path: Path, text: str) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError(28, "No space left on device")
        real_write(path, text)

    monkeypatch.setattr(pull_module, "write_text_atomic", failing_write)

    with pytest.raises(ContentError, match="No space left"):
        get_correlations(FakeTenant([_rule("a"), _rule("b"), _rule("c")]), directory, init=True)

    assert _snapshot(directory) == before
    assert sorted(path.name for path in tmp_path.iterdir()) == ["rules"]


def test_init_swap_failure_puts_the_old_folder_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Kept files were moved into the new folder before the swap; a failed swap moves them back."""
    directory = tmp_path / "rules"
    (directory / "notes").mkdir(parents=True)
    (directory / "notes" / "n.txt").write_text("note\n", encoding="utf-8")
    (directory / "README.md").write_text("readme\n", encoding="utf-8")
    (directory / "old.yaml").write_text(to_yaml(_rule("old")), encoding="utf-8")
    before = _snapshot(directory)
    real_rename = Path.rename

    def rename(self: Path, target: Path) -> Path:
        if self.name.startswith(".rules-new-"):
            raise OSError(13, "Permission denied")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", rename)

    with pytest.raises(ContentError, match="Permission denied"):
        get_correlations(FakeTenant([_rule("a")]), directory, init=True)

    assert _snapshot(directory) == before
    assert sorted(path.name for path in tmp_path.iterdir()) == ["rules"]


@pytest.mark.parametrize(
    "case",
    ["config-inside", "config-deeper", "git-root", "home"],
)
def test_init_refuses_to_clear_unsafe_folders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    directory = tmp_path / "repo"
    (directory / "sub").mkdir(parents=True)
    config_path = None
    if case == "config-inside":
        config_path = directory / "cortex-sync.ini"
    elif case == "config-deeper":
        config_path = directory / "sub" / "cortex-sync.ini"
    elif case == "git-root":
        (directory / ".git").mkdir()
    else:
        monkeypatch.setattr(Path, "home", lambda: directory)
    if config_path is not None:
        config_path.write_text("[instance:dev]\n", encoding="utf-8")
    (directory / "keep.txt").write_text("keep\n", encoding="utf-8")
    before = _snapshot(directory)
    tenant = FakeTenant([_rule("a")])

    with pytest.raises(ContentError, match="Refusing to clear"):
        get_correlations(tenant, directory, init=True, config_path=config_path)

    assert _snapshot(directory) == before
    assert tenant.calls == []  # checked before the tenant is read


def test_init_refuses_filesystem_root() -> None:
    with pytest.raises(ContentError, match="filesystem root"):
        get_correlations(FakeTenant([_rule("a")]), Path("/"), init=True)


def test_update_does_not_apply_the_clear_guards(tmp_path: Path) -> None:
    directory = tmp_path / "repo"
    (directory / ".git").mkdir(parents=True)

    get_correlations(FakeTenant([_rule("a")]), directory, init=False)

    assert (directory / "rule_a.yaml").is_file()
    assert (directory / ".git").is_dir()


def test_init_creates_missing_folder(tmp_path: Path) -> None:
    directory = tmp_path / "deep" / "rules"

    get_correlations(FakeTenant([_rule("a")]), directory, init=True)

    assert _yaml_names(directory) == ["rule_a.yaml"]


def test_init_on_empty_tenant_changes_nothing(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "keep.yaml").write_text(to_yaml(_rule("keep")), encoding="utf-8")
    before = _snapshot(directory)

    with caplog.at_level(logging.INFO):
        get_correlations(FakeTenant([]), directory, init=True)

    assert _snapshot(directory) == before
    assert "no custom correlation rules" in caplog.text


def test_init_on_empty_tenant_does_not_create_folder(tmp_path: Path) -> None:
    get_correlations(FakeTenant([]), tmp_path / "rules", init=True)

    assert not (tmp_path / "rules").exists()


def test_init_with_thousands_of_rules(tmp_path: Path) -> None:
    directory = tmp_path / "rules"

    get_correlations(FakeTenant([_rule(f"r{i:04d}") for i in range(1234)]), directory, init=True)

    assert len(_yaml_names(directory)) == 1234
    assert len(load_versions(directory)) == 1234


# --- --update ------------------------------------------------------------------------------------------------------


def test_update_creates_rewrites_skips_and_keeps_local_only_files(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "rule_changed.yaml").write_text(to_yaml(_rule("changed", severity="SEV_020_LOW")), encoding="utf-8")
    (directory / "rule_same.yaml").write_text(to_yaml(_rule("same")), encoding="utf-8")
    (directory / "local-only.yaml").write_text(to_yaml(_rule("local-only")), encoding="utf-8")
    same_mtime = (directory / "rule_same.yaml").stat().st_mtime_ns
    tenant = FakeTenant([_rule("changed"), _rule("same"), _rule("new")])

    get_correlations(tenant, directory, init=False)

    assert _yaml_names(directory) == ["local-only.yaml", "rule_changed.yaml", "rule_new.yaml", "rule_same.yaml"]
    changed = parse_rule_text((directory / "rule_changed.yaml").read_text(encoding="utf-8"))
    assert changed["severity"] == "SEV_040_HIGH"
    assert (directory / "rule_same.yaml").stat().st_mtime_ns == same_mtime
    # The versions file records the tenant, so a rule file never pulled stays "added" for status.
    assert load_versions(directory) == {r: rule_hash(_rule(r)) for r in ("changed", "same", "new")}


def test_update_removes_files_of_rules_deleted_in_the_tenant(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("keep"), _rule("gone")]), directory, init=True)
    (directory / "new-local.yaml").write_text(to_yaml(_rule("new-local")), encoding="utf-8")

    get_correlations(FakeTenant([_rule("keep")]), directory, init=False)

    assert _yaml_names(directory) == ["new-local.yaml", "rule_keep.yaml"]  # a rule never pulled is not touched
    # The ID is never dropped: it is marked deleted, so status is clean.
    assert load_versions(directory) == {"keep": rule_hash(_rule("keep")), "gone": DELETED}


def test_update_after_a_delete_in_the_tenant_leaves_status_clean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("keep"), _rule("gone")]), directory, init=True)
    get_correlations(FakeTenant([_rule("keep")]), directory, init=False)
    capsys.readouterr()

    status(directory, "dev")

    assert capsys.readouterr().out == "Added: 0, Modified: 0, Deleted: 0\n"


def test_update_keeps_a_restored_file_of_a_deleted_rule(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("keep"), _rule("gone")]), directory, init=True)
    get_correlations(FakeTenant([_rule("keep")]), directory, init=False)  # gone: deleted
    (directory / "rule_gone.yaml").write_text(to_yaml(_rule("gone")), encoding="utf-8")  # restored locally

    get_correlations(FakeTenant([_rule("keep")]), directory, init=False)

    assert _yaml_names(directory) == ["rule_gone.yaml", "rule_keep.yaml"]  # push will re-create it
    assert load_versions(directory)["gone"] == DELETED


def test_update_clears_the_mark_when_the_rule_is_back_in_the_tenant(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("keep"), _rule("back")]), directory, init=True)
    get_correlations(FakeTenant([_rule("keep")]), directory, init=False)

    get_correlations(FakeTenant([_rule("keep"), _rule("back")]), directory, init=False)

    assert _yaml_names(directory) == ["rule_back.yaml", "rule_keep.yaml"]
    assert load_versions(directory)["back"] == rule_hash(_rule("back"))


def test_update_recreates_a_file_deleted_locally(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a")]), directory, init=True)
    (directory / "rule_a.yaml").unlink()

    get_correlations(FakeTenant([_rule("a")]), directory, init=False)

    assert _yaml_names(directory) == ["rule_a.yaml"]


@pytest.mark.parametrize("init", [True, False], ids=["init", "update"])
def test_ids_are_never_removed_from_the_versions_file(tmp_path: Path, init: bool) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("keep"), _rule("gone")]), directory, init=True)

    get_correlations(FakeTenant([_rule("other")]), directory, init=init)
    get_correlations(FakeTenant([_rule("keep")]), directory, init=init)

    assert load_versions(directory) == {"keep": rule_hash(_rule("keep")), "gone": DELETED, "other": DELETED}


def test_second_update_changes_no_file(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    tenant = FakeTenant([_rule("a"), _rule("b", xql_query="dataset = x\n\n| filter y\n")])
    get_correlations(tenant, directory, init=False)
    before = _snapshot(directory)

    get_correlations(tenant, directory, init=False)

    assert _snapshot(directory) == before


def test_update_after_init_changes_no_file(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    tenant = FakeTenant([_rule("a"), _rule("b")])
    get_correlations(tenant, directory, init=True)
    before = _snapshot(directory)

    get_correlations(tenant, directory, init=False)

    assert _snapshot(directory) == before


def test_update_ignores_formatting_only_differences(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    hand_written = (
        "# my comment\n"
        "name: 'Rule a'\n"
        "global_rule_id: a\n"
        "dataset: alerts\n"
        'xql_query: "dataset = xdr_data\\n| filter event_type = 1\\n| fields actor_process_image_name\\n"\n'
        "severity: SEV_040_HIGH\n"
        "is_enabled: true\n"
        "description: ~\n"
        "alert_fields: {alpha: a, zeta: z}\n"
        "mitre_defs: {'TA0006 - Credential Access': ['T1556 - Modify Authentication Process']}\n"
    )
    (directory / "rule_a.yaml").write_text(hand_written, encoding="utf-8")
    before = _snapshot(directory)

    get_correlations(FakeTenant([_rule("a")]), directory, init=False)

    assert _snapshot(directory)["rule_a.yaml"] == before["rule_a.yaml"]


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ({"a.yaml": "name: [unclosed\n"}, "cannot be read as YAML"),
        ({"a.yaml": "- just\n- a list\n"}, "does not hold a single rule"),
        ({"a.yaml": "name: no id\n"}, "has no global_rule_id"),
        ({"a.yaml": "global_rule_id: 1234\n"}, "quote it if it is a number"),
        ({"a.yaml": "global_rule_id: x\n", "b.yaml": "global_rule_id: x\n"}, "is also in a.yaml"),
        ({"a.yaml": "global_rule_id: x\nglobal_rule_id: y\n"}, "cannot be read as YAML"),
    ],
    ids=["unparsable", "not-mapping", "no-id", "numeric-id", "duplicate-id", "duplicate-key"],
)
def test_update_stops_on_bad_local_files(tmp_path: Path, files: dict[str, str], message: str) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    before = _snapshot(directory)
    tenant = FakeTenant([_rule("x"), _rule("new")])

    with pytest.raises(ContentError, match=re.escape(message)):
        get_correlations(tenant, directory, init=False)

    assert _snapshot(directory) == before
    assert tenant.calls == []  # local files are checked before the tenant is read


def test_update_never_takes_the_file_of_a_rule_never_pulled(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    local = to_yaml(_rule("other", name="Rule new"))
    (directory / "rule_new.yaml").write_text(local, encoding="utf-8")

    get_correlations(FakeTenant([_rule("new")]), directory, init=False)

    assert _yaml_names(directory) == ["rule_new.yaml", "rule_new_2.yaml"]
    assert (directory / "rule_new.yaml").read_text(encoding="utf-8") == local
    assert parse_rule_text((directory / "rule_new_2.yaml").read_text(encoding="utf-8"))["global_rule_id"] == "new"


def test_update_renames_the_file_of_a_renamed_rule(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a", name="Okta MFA")]), directory, init=True)

    with caplog.at_level(logging.INFO):
        get_correlations(FakeTenant([_rule("a", name="Okta MFA bypass")]), directory, init=False)

    assert _yaml_names(directory) == ["okta_mfa_bypass.yaml"]
    assert parse_rule_text((directory / "okta_mfa_bypass.yaml").read_text(encoding="utf-8"))["name"] == (
        "Okta MFA bypass"
    )
    assert "0 new, 0 changed, 1 renamed, 0 unchanged" in caplog.text


def test_update_swaps_the_files_of_two_rules_that_swapped_names(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a", name="First"), _rule("b", name="Second")]), directory, init=True)

    get_correlations(FakeTenant([_rule("a", name="Second"), _rule("b", name="First")]), directory, init=False)

    assert _yaml_names(directory) == ["first.yaml", "second.yaml"]
    assert parse_rule_text((directory / "first.yaml").read_text(encoding="utf-8"))["global_rule_id"] == "b"
    assert parse_rule_text((directory / "second.yaml").read_text(encoding="utf-8"))["global_rule_id"] == "a"


def test_update_renames_a_file_whose_name_differs_only_in_case(tmp_path: Path) -> None:
    """On macOS and Windows Okta.yaml and okta.yaml are one file: the rewrite keeps the old case, then it is fixed."""
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "Okta.yaml").write_text(to_yaml(_rule("a", name="Okta")), encoding="utf-8")

    get_correlations(FakeTenant([_rule("a", name="Okta")]), directory, init=False)

    assert [path.name for path in directory.glob("*.yaml")] == ["okta.yaml"]
    assert parse_rule_text((directory / "okta.yaml").read_text(encoding="utf-8"))["global_rule_id"] == "a"


def test_update_keeps_the_suffix_of_each_rule(tmp_path: Path) -> None:
    """Two rules with the same name: their suffixes do not move when one changes or a third one comes."""
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("b", name="Okta"), _rule("c", name="Okta")]), directory, init=True)
    assert _yaml_names(directory) == ["okta.yaml", "okta_2.yaml"]

    tenant = FakeTenant([_rule("a", name="Okta"), _rule("b", name="Okta"), _rule("c", name="Okta", severity="X")])
    get_correlations(tenant, directory, init=False)

    ids = {
        name: parse_rule_text((directory / name).read_text(encoding="utf-8"))["global_rule_id"]
        for name in _yaml_names(directory)
    }
    assert ids == {"okta.yaml": "b", "okta_2.yaml": "c", "okta_3.yaml": "a"}


def test_update_write_failure_removes_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rename writes the new file before the old one is removed: a failure never leaves a rule without a file."""
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a", name="Old"), _rule("b", name="Gone")]), directory, init=True)
    before = _snapshot(directory)

    def failing_write(_path: Path, _text: str) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(pull_module, "write_text_atomic", failing_write)

    with pytest.raises(ContentError, match="No space left"):
        get_correlations(FakeTenant([_rule("a", name="New")]), directory, init=False)

    assert _snapshot(directory) == before


def test_update_on_missing_folder_creates_it(tmp_path: Path) -> None:
    directory = tmp_path / "rules"

    get_correlations(FakeTenant([_rule("a")]), directory, init=False)

    assert _yaml_names(directory) == ["rule_a.yaml"]


# --- file format ---------------------------------------------------------------------------------------------------


def test_rule_file_format() -> None:
    text = to_yaml({"zzz_unknown": 1, **_rule("a"), "created_by": "me", "modify_time": 1, "hits": 3})

    assert text == (
        "global_rule_id: a\n"
        "name: Rule a\n"
        "severity: SEV_040_HIGH\n"
        "xql_query: |\n"
        "  dataset = xdr_data\n"
        "  | filter event_type = 1\n"
        "  | fields actor_process_image_name\n"
        "is_enabled: true\n"
        "description:\n"
        "alert_fields:\n"
        "  alpha: a\n"
        "  zeta: z\n"
        "dataset: alerts\n"
        "mitre_defs:\n"
        "  TA0006 - Credential Access:\n"
        "    - T1556 - Modify Authentication Process\n"
        "zzz_unknown: 1\n"
    )


@pytest.mark.parametrize(
    "value",
    [
        "no newline at end\nsecond",
        "trailing blank lines\n\n\n",
        "  leading indent\nnext",
        "\nstarts with newline",
        "trailing space \nnext",
        "windows\r\nline",
        "tab\tinside\nnext",
        "line\u2028separator\nnext",
        "bell\x07\nnext",
        "unicode שלום 😀\nnext",
        "x " * 300,
        "a: b\n- c\n# not a comment",
        "",
    ],
)
def test_strings_round_trip(value: str) -> None:
    rule = _rule("a", xql_query=value)

    assert parse_rule_text(to_yaml(rule))["xql_query"] == value


@pytest.mark.parametrize("rule_id", ["20240117", "true", "on", "null", "1e5", "0x1F", "2024-01-01", "1_000", "-"])
def test_number_like_ids_stay_strings(tmp_path: Path, rule_id: str) -> None:
    directory = tmp_path / "rules"

    get_correlations(FakeTenant([_rule(rule_id)]), directory, init=True)

    [path] = directory.glob("*.yaml")
    assert parse_rule_text(path.read_text(encoding="utf-8"))["global_rule_id"] == rule_id
    assert load_versions(directory) == {rule_id: rule_hash(_rule(rule_id))}


def test_rule_id_is_never_written(tmp_path: Path) -> None:
    directory = tmp_path / "rules"

    get_correlations(FakeTenant([_rule("a", rule_id=987654)]), directory, init=True)

    text = (directory / "rule_a.yaml").read_text(encoding="utf-8")
    assert "rule_id: 987654" not in text
    assert "987654" not in text
    assert "rule_id" not in parse_rule_text(text)


# --- versions file -------------------------------------------------------------------------------------------------


def test_versions_file_format(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    rules = [_rule("b"), _rule("a"), _rule("c")]

    get_correlations(FakeTenant(rules), directory, init=True)

    lines = versions_path(directory, "dev").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# Generated by cortex-sync. Do not edit."
    assert lines[1:] == [f"{r}: {rule_hash(_rule(r))}" for r in ("a", "b", "c")]


def test_hash_ignores_formatting_rule_id_and_key_order() -> None:
    rule = _rule("a")
    reordered = dict(reversed(list(rule.items())))

    assert rule_hash(rule) == rule_hash({**reordered, "rule_id": 1, "modify_time": 2})
    assert rule_hash(rule) == rule_hash(parse_rule_text(to_yaml(rule)))
    assert rule_hash(rule) != rule_hash({**rule, "severity": "SEV_020_LOW"})


def test_versions_file_tracks_update(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a")]), directory, init=True)
    first = load_versions(directory)

    get_correlations(FakeTenant([_rule("a", severity="SEV_020_LOW"), _rule("b")]), directory, init=False)

    second = load_versions(directory)
    assert set(second) == {"a", "b"}
    assert second["a"] != first["a"]
    assert second["a"] == rule_hash(_rule("a", severity="SEV_020_LOW"))


@pytest.mark.parametrize("init", [True, False], ids=["init", "update"])
def test_pull_leaves_the_versions_files_of_other_instances_alone(tmp_path: Path, init: bool) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a"), _rule("p")]), directory, init=True, instance="prod")
    before = versions_path(directory, "prod").read_bytes()

    get_correlations(FakeTenant([_rule("a"), _rule("d")]), directory, init=init, instance="dev")

    assert versions_path(directory, "prod").read_bytes() == before
    assert set(load_versions(directory, "dev")) == {"a", "d"}
    assert sorted(path.name for path in (directory / INTERNALS_DIR).iterdir()) == [
        ".correlations-versions.dev",
        ".correlations-versions.prod",
    ]


def test_update_keeps_the_files_of_rules_pulled_only_from_another_instance(tmp_path: Path) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a"), _rule("p")]), directory, init=True, instance="prod")

    get_correlations(FakeTenant([_rule("a")]), directory, init=False, instance="dev")

    assert _yaml_names(directory) == ["rule_a.yaml", "rule_p.yaml"]


def test_init_warns_about_rules_of_other_instances_left_without_a_file(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a"), _rule("p")]), directory, init=True, instance="prod")

    with caplog.at_level(logging.WARNING):
        get_correlations(FakeTenant([_rule("a")]), directory, init=True, instance="dev")

    assert "1 rules in .correlations-versions.prod have no rule file now" in caplog.text
    assert caplog.text.rstrip().endswith("before you commit: p")


def test_init_failure_leaves_every_versions_file_as_it_was(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("p")]), directory, init=True, instance="prod")
    get_correlations(FakeTenant([_rule("d")]), directory, init=False, instance="dev")
    before = _snapshot(directory)
    real_rename = Path.rename

    def rename(self: Path, target: Path) -> Path:
        if self.name.startswith(".rules-new-"):
            raise OSError(13, "Permission denied")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", rename)

    with pytest.raises(ContentError, match="Permission denied"):
        get_correlations(FakeTenant([_rule("x")]), directory, init=True, instance="dev")

    assert _snapshot(directory) == before


@pytest.mark.parametrize("init", [True, False], ids=["init", "update"])
def test_an_unreadable_versions_file_stops_the_pull(tmp_path: Path, init: bool) -> None:
    """Going on would write a new file without the IDs the old one lists."""
    directory = tmp_path / "rules"
    get_correlations(FakeTenant([_rule("a")]), directory, init=True)
    versions_path(directory, "dev").write_text("<<<<<<< HEAD\na: 00\n", encoding="utf-8")
    before = _snapshot(directory)
    tenant = FakeTenant([_rule("b")])

    with pytest.raises(ContentError, match="restore it from Git"):
        get_correlations(tenant, directory, init=init)

    assert _snapshot(directory) == before
    assert tenant.calls == []


@pytest.mark.parametrize(
    ("instance", "name"),
    [(None, "prod"), ("dev", "dev"), ("Prod", "prod"), ("eu-1_a", "eu-1_a")],
)
def test_versions_file_name(tmp_path: Path, instance: str | None, name: str) -> None:
    assert versions_path(tmp_path, instance) == tmp_path / INTERNALS_DIR / f".correlations-versions.{name}"


@pytest.mark.parametrize("instance", ["", "../x", "a/b", "a b", "a.b", "é", "x" * 65, "dev\n"])
def test_an_instance_name_unsafe_in_a_file_name_stops_before_any_call(tmp_path: Path, instance: str) -> None:
    tenant = FakeTenant([_rule("a")])

    with pytest.raises(ContentError, match="cannot be used in a versions file name"):
        get_correlations(tenant, tmp_path / "rules", init=True, instance=instance)

    assert tenant.calls == []
    assert not (tmp_path / "rules").exists()


# --- command line --------------------------------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, body: dict[str, Any], status_code: int = 200) -> None:
        self.status_code = status_code
        self.headers: dict[str, str] = {}
        self.text = _json.dumps(body)
        self.reason = "OK"


class _FakeSession:
    """Stands in for requests.Session: serves correlations/get pages and records request bodies."""

    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self.bodies: list[dict[str, Any]] = []
        self.urls: list[str] = []

    def post(self, url: str, *, json: dict[str, Any], **_kwargs: Any) -> _FakeResponse:  # noqa: ANN401
        self.urls.append(url)
        self.bodies.append(json)
        data = json["request_data"]
        page = self.rules[data["search_from"] : data["search_to"]]
        return _FakeResponse({"objects_count": len(page), "objects": page, "objects_type": "correlations"})


def test_cli_pull_init_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "k" * 128)
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "cortex-sync.ini")
    monkeypatch.setenv("CORTEX_SYNC_MAX_WORKERS", "1")  # one page at a time, so the exact calls are known
    (tmp_path / "cortex-sync.ini").write_text(
        "[instance:dev]\nxsiam_url = https://dev.example.invalid\n"
        "[content]\ncorrelations_dir = ./content/correlations\n",
        encoding="utf-8",
    )
    session = _FakeSession([_rule(f"r{i:03d}") for i in range(150)])
    monkeypatch.setattr(client_module.requests, "Session", lambda: session)

    code = main(["correlations", "pull", "--init"])

    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert len(_yaml_names(tmp_path / "content" / "correlations")) == 150
    assert len(load_versions(tmp_path / "content" / "correlations", "dev")) == 150  # named after the only instance
    assert all(url.endswith(endpoints.CORRELATIONS_GET) for url in session.urls)
    assert [b["request_data"] for b in session.bodies] == [
        {"search_from": 0, "search_to": 100},
        {"search_from": 100, "search_to": 200},
    ]
    assert "INFO | Attempting to pull correlations from XSIAM" in captured.err
    assert "INFO | Retrieved a total of 150 correlation rules" in captured.err
    assert "INFO | Writing 150 rule files to" in captured.err


def test_cli_pull_failure_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "k" * 128)
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "cortex-sync.ini")
    (tmp_path / "cortex-sync.ini").write_text(
        "[instance:dev]\nxsiam_url = https://dev.example.invalid\n"
        "[content]\ncorrelations_dir = ./content/correlations\n",
        encoding="utf-8",
    )
    (tmp_path / "content" / "correlations").mkdir(parents=True)
    (tmp_path / "content" / "correlations" / "bad.yaml").write_text("name: no id\n", encoding="utf-8")
    monkeypatch.setattr(client_module.requests, "Session", lambda: _FakeSession([]))

    code = main(["correlations", "pull", "--update"])

    assert code == 1
    assert "bad.yaml: has no global_rule_id" in capsys.readouterr().err


@pytest.mark.parametrize("correlations_dir", [".", "./", ".."])
def test_cli_pull_init_refuses_to_clear_the_config_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], correlations_dir: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "k" * 128)
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "cortex-sync.ini")
    (project / "cortex-sync.ini").write_text(
        f"[instance:dev]\nxsiam_url = https://dev.example.invalid\n[content]\ncorrelations_dir = {correlations_dir}\n",
        encoding="utf-8",
    )
    before = _snapshot(tmp_path)
    session = _FakeSession([_rule("a")])
    monkeypatch.setattr(client_module.requests, "Session", lambda: session)

    code = main(["correlations", "pull", "--init"])

    assert code == 1
    assert "Refusing to clear" in capsys.readouterr().err
    assert _snapshot(tmp_path) == before
    assert session.urls == []


# --- file names: rule_file_names, snake_case, copies -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Okta MFA bypass", "okta_mfa_bypass"),
        ("  Okta -- MFA (v2)!  ", "okta_mfa_v2"),
        ("oktaMfaBypass", "okta_mfa_bypass"),
        ("OktaMFABypass", "okta_mfa_bypass"),
        ("S3Bucket public", "s3_bucket_public"),
        ("already_snake_case", "already_snake_case"),
        ("Détection Réseau", "detection_reseau"),
        ("../../etc/passwd", "etc_passwd"),
        (".hidden", "hidden"),
        ("שלום", ""),
        ("", ""),
        ("---", ""),
        ("a" * 150, "a" * 100),
        ("a" * 99 + " b", "a" * 99),
    ],
)
def test_snake_case(text: str, expected: str) -> None:
    assert snake_case(text) == expected


def test_file_names_follow_the_rule_name() -> None:
    names = rule_file_names([_rule("a", name="Okta MFA bypass"), _rule("b", name="AWS root login")])

    assert names == {"a": "okta_mfa_bypass.yaml", "b": "aws_root_login.yaml"}


@pytest.mark.parametrize(
    "name", ["שלום", "", "!!!", None, 42], ids=["non-ascii", "empty", "punctuation", "none", "int"]
)
def test_a_rule_without_a_usable_name_is_named_after_its_id(name: object) -> None:
    assert rule_file_names([_rule("3f6c1d2e-8a4b", name=name)]) == {"3f6c1d2e-8a4b": "3f6c1d2e-8a4b.yaml"}


def test_same_file_name_gets_a_suffix_in_id_order() -> None:
    rules = [_rule("c", name="Okta MFA"), _rule("a", name="okta-mfa"), _rule("b", name="OKTA mfa")]

    assert rule_file_names(rules) == {"a": "okta_mfa.yaml", "b": "okta_mfa_2.yaml", "c": "okta_mfa_3.yaml"}


def test_file_names_are_compared_ignoring_case() -> None:
    names = rule_file_names([_rule("a", name="Okta")], reserved=["OKTA.yaml"])

    assert names == {"a": "okta_2.yaml"}


def test_a_rule_keeps_its_current_file_when_it_still_fits() -> None:
    rules = [_rule("a", name="Okta"), _rule("b", name="Okta")]

    names = rule_file_names(rules, current={"a": "okta_2.yaml", "b": "okta.yaml"})

    assert names == {"a": "okta_2.yaml", "b": "okta.yaml"}


@pytest.mark.parametrize("current", ["okta_mfa.yaml", "okta_1.yaml", "okta_02.yaml", "okta_x.yaml", "Okta.yaml"])
def test_a_current_file_that_does_not_fit_is_not_kept(current: str) -> None:
    assert rule_file_names([_rule("a", name="Okta")], current={"a": current}) == {"a": "okta.yaml"}


def test_an_exact_name_wins_over_a_suffix() -> None:
    """okta_2.yaml is the exact name of "Okta 2" and a suffixed name of "Okta": "Okta 2" keeps it."""
    rules = [_rule("a", name="Okta"), _rule("b", name="Okta 2")]

    names = rule_file_names(rules, current={"a": "okta_2.yaml", "b": "okta_2.yaml"})

    assert names == {"a": "okta.yaml", "b": "okta_2.yaml"}


def test_duplicate_id_says_how_to_fix_a_copy(tmp_path: Path) -> None:
    (tmp_path / "okta_mfa.yaml").write_text(to_yaml(_rule("okta_mfa")), encoding="utf-8")
    (tmp_path / "okta_mfa_v2.yaml").write_text(to_yaml(_rule("okta_mfa", name="Copy")), encoding="utf-8")

    with pytest.raises(ContentError) as excinfo:
        load_local_rules(tmp_path)

    assert (
        "okta_mfa_v2.yaml: global_rule_id 'okta_mfa' is also in okta_mfa.yaml; if one is a copy, give it its own "
        "global_rule_id (cortex-sync utils uuid) and name"
    ) in str(excinfo.value)


def test_a_file_not_named_after_its_rule_loads_without_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "anything.yaml").write_text(to_yaml(_rule("a")), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        rules = load_local_rules(tmp_path)

    assert sorted(rules) == ["a"]
    assert caplog.records == []
