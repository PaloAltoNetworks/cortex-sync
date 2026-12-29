# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests that the engine works for a content type other than correlation rules.

``NOTES`` is made up: it is matched by name, the tenant deletes by its own ID, a delete can fail for one item, and the
tenant cannot verify it.
"""

import logging
import re
from collections.abc import Sequence
from pathlib import Path

import pytest

from cortex_sync.content.correlations.content_type import CORRELATIONS
from cortex_sync.content.engine.content_type import Change, ContentType, Item, ServerVerify
from cortex_sync.content.engine.files import DELETED, load_versions, to_yaml, versions_path
from cortex_sync.content.engine.pull import pull_items
from cortex_sync.content.engine.push import push_items
from cortex_sync.content.engine.verify import verify_files

NOTES = ContentType(
    name="saved-notes",
    noun="note",
    nouns="notes",
    label="saved note",
    title="saved notes",
    key_field="title",
    key_pattern=re.compile(r"[^\n]{1,64}"),
    key_help="1-64 characters",
    copy_hint="",
    name_field="title",
    field_order=("title", "query"),
    server_fields=frozenset({"id"}),
    xql_field="query",
)


class NotesTenant:
    """A tenant in memory with its own ``id`` for each note."""

    def __init__(self, first_id: int, *titles: str, undeletable: Sequence[str] = ()) -> None:
        self.notes: dict[int, Item] = {first_id + n: _note(title) for n, title in enumerate(titles)}
        self.next_id = first_id + len(titles)
        self.undeletable = undeletable
        self.changes: list[Change] = []

    def fetch_all(self, *, max_workers: int) -> list[Item]:
        return [{"id": note_id, **note} for note_id, note in self.notes.items()]

    def upsert(self, changes: Sequence[Change]) -> dict[str, str]:
        self.changes += changes
        for change in changes:
            note_id = self.next_id if change.remote is None else change.remote["id"]
            self.next_id += change.remote is None
            self.notes[note_id] = change.content
        return {}

    def delete(self, items: Sequence[Item]) -> dict[str, str]:
        errors = {item["title"]: "in use" for item in items if item["title"] in self.undeletable}
        for item in items:
            if item["title"] not in errors:
                del self.notes[item["id"]]
        return errors

    def titles(self) -> list[str]:
        return sorted(note["title"] for note in self.notes.values())


def _note(title: str, query: str = "dataset = a") -> Item:
    return {"title": title, "query": query}


def _write(directory: Path, name: str, note: Item) -> None:
    (directory / name).write_text(to_yaml(NOTES, note), encoding="utf-8")


def test_pull_leaves_out_the_tenant_id_and_uses_the_types_own_versions_file(tmp_path: Path) -> None:
    pull_items(NOTES, NotesTenant(1, "My Note"), tmp_path, instance="dev", init=True)

    assert (tmp_path / "my_note.yaml").read_text(encoding="utf-8") == "title: My Note\nquery: dataset = a\n"
    assert versions_path(NOTES, tmp_path, "dev").name == ".saved-notes-versions.dev"
    assert versions_path(NOTES, tmp_path, "dev") != versions_path(CORRELATIONS, tmp_path, "dev")
    assert set(load_versions(NOTES, tmp_path, "dev")) == {"My Note"}


def test_dev_to_prod_where_the_same_item_has_different_ids(tmp_path: Path) -> None:
    dev, prod = NotesTenant(1, "a", "b"), NotesTenant(100, "a")
    pull_items(NOTES, dev, tmp_path, instance="dev", init=True)
    _write(tmp_path, "a.yaml", _note("a", "dataset = changed"))

    assert push_items(NOTES, prod, tmp_path, instance="prod") == 0

    assert prod.notes == {100: _note("a", "dataset = changed"), 101: _note("b")}
    remote = {change.key: change.remote for change in prod.changes}
    assert remote == {"a": {"id": 100, **_note("a")}, "b": None}  # an update knows the tenant's own ID

    prod.changes.clear()
    assert push_items(NOTES, prod, tmp_path, instance="prod") == 0
    assert prod.changes == []


def test_a_failed_delete_fails_only_its_item_and_is_tried_again(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    tenant = NotesTenant(1, "a", "b", "keep", undeletable=["a"])
    pull_items(NOTES, tenant, tmp_path, instance="dev", init=True)
    (tmp_path / "a.yaml").unlink()
    (tmp_path / "b.yaml").unlink()

    assert push_items(NOTES, tenant, tmp_path, instance="dev") == 1

    assert tenant.titles() == ["a", "keep"]
    assert re.search(r"^a +a +delete +failed +in use$", capsys.readouterr().out, re.MULTILINE)
    assert "Failed to delete saved note a: in use" in caplog.text
    versions = load_versions(NOTES, tmp_path, "dev")
    assert versions["b"] == DELETED
    assert versions["a"] != DELETED

    tenant.undeletable = ()
    assert push_items(NOTES, tenant, tmp_path, instance="dev") == 0
    assert tenant.titles() == ["keep"]


def test_an_item_never_synced_is_left_alone(tmp_path: Path) -> None:
    tenant = NotesTenant(1, "a")
    pull_items(NOTES, tenant, tmp_path, instance="dev", init=True)
    tenant.notes[9] = _note("made in the UI")

    assert push_items(NOTES, tenant, tmp_path, instance="dev") == 0

    assert tenant.titles() == ["a", "made in the UI"]


def test_verify_without_a_server_check_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    tenant = NotesTenant(1)
    assert not isinstance(tenant, ServerVerify)
    _write(tmp_path, "a.yaml", _note("a"))

    with caplog.at_level(logging.WARNING):
        assert verify_files(NOTES, tenant, tmp_path) == 0
    assert "not the XQL" in caplog.text
    assert "Valid: 1" in capsys.readouterr().out

    (tmp_path / "broken.yaml").write_text("query: x\n", encoding="utf-8")
    assert verify_files(NOTES, tenant, tmp_path) == 1
    assert "has no title" in capsys.readouterr().out
