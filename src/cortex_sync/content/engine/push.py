# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""``push``: make the tenant match the local files.

1. Before any write: load the files and the versions file of this instance, and read every tenant item.
2. Plan by key (local wins): a file not in the tenant is created, one that differs is updated, an identical one is
   skipped. A tenant item with no file is deleted when this instance's versions file lists it (it was pulled from or
   pushed to this tenant before, so its file was deleted in Git). When it is not listed (created in the UI and never
   pulled) it is drift: logged and left alone.
3. Check: when no file is left for any item the versions file manages (an emptied folder, files renamed to ``.yml``),
   stop unless ``allow_delete_all``. When the tenant can verify the type (``ServerVerify``), every item to create or
   update is checked; one invalid item stops the push.
   Any problem in steps 1-3 raises ``PushAbortedError`` (exit code 2): nothing was sent.
4. Send creates/updates, then deletes, in batches of ``batch_size``, ``max_workers`` batches at a time. A failure
   fails only its item (or its whole batch when the call fails) and the push goes on; with ``fail_fast`` no new batch
   starts and the rest are skipped. Nothing is rolled back: fix and rerun, a rerun only sends what still differs.
5. Print a per-item report and a summary.
6. Record the result in this instance's versions file: the hash of each file now in the tenant (created, updated or
   already identical) and ``deleted`` for each item deleted (or already gone from the tenant). Failed and skipped items
   keep their line. No key is removed, drift is not recorded, and the local files are never changed.

Return 0 when every item was pushed and the versions file was written, else 1.
"""

import logging
import textwrap
import threading
from collections.abc import Callable, Mapping, Set
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from cortex_sync.common.exceptions import ContentError, CortexSyncError, PushAbortedError
from cortex_sync.content.engine.content_type import Change, ContentApi, ContentType, Item, ServerVerify
from cortex_sync.content.engine.files import (
    DELETED,
    LocalItem,
    check_case_collisions,
    item_hash,
    load_local_items,
    normalize,
    read_versions,
    same_item,
    shown_path,
    versions_path,
    write_versions,
)
from cortex_sync.core.cortex_api.client import INVALID, VerifyResult

logger = logging.getLogger(__name__)

CREATE, UPDATE, DELETE = "create", "update", "delete"
OK, FAILED, SKIPPED = "ok", "failed", "skipped"
_MAX_LISTING = 300  # characters of keys shown when tenant items are ignored
_DONE = {CREATE: "created", UPDATE: "updated", DELETE: "deleted"}


@dataclass
class PushItem:
    """One item to send. It belongs to exactly one batch, so only one thread updates it."""

    key: str
    action: str
    content: Item  # the local item (create, update) or the tenant's item (delete)
    remote: Item | None = None  # the tenant's item (update)
    status: str = ""
    error: str = ""


type _Send = Callable[[list[PushItem]], dict[str, str]]


def push_items(
    ct: ContentType,
    api: ContentApi,
    directory: Path,
    *,
    instance: str | None,
    batch_size: int = 10,
    max_workers: int = 1,
    fail_fast: bool = False,
    allow_delete_all: bool = False,
) -> int:
    """Push the files in ``directory`` to the tenant and record the result in the versions file of ``instance``.

    Return the exit code (0 or 1). The versions file (``prod``'s when ``instance`` is None) says which items were
    pulled from or pushed to this tenant; only those can be deleted. ``allow_delete_all`` lets the push go on when no
    file is left for any item the versions file manages.
    """
    logger.info("Loading local files from %s", directory)
    try:
        local = load_local_items(ct, directory)
        logger.info("Loaded %d %s from %s", len(local), ct.labels, directory)
        versions_file = versions_path(ct, directory, instance)
        versions = read_versions(ct, versions_file)
        if not versions_file.exists():
            logger.warning(
                "%s not found, so this push deletes nothing from the tenant; it creates the file: commit it",
                shown_path(versions_file),
            )
        remote = {str(item[ct.key_field]): item for item in api.fetch_all(max_workers=max_workers)}
        check_case_collisions(ct, local.keys() | remote.keys())
        _log_drift(ct, remote.keys() - local.keys() - versions.keys())
        logger.info("Checking if any %s updates are required", ct.label)
        items, unchanged = _plan(ct, local, versions, remote)
        if not items:
            logger.info("No %s updates are required", ct.label)
        upserts = [item for item in items if item.action != DELETE]
        deletes = [item for item in items if item.action == DELETE]
        if not allow_delete_all:
            _check_not_deleting_all(ct, local, versions, deletes, versions_file)
        _validate(ct, api, upserts, max_workers)
    except CortexSyncError as exc:
        raise PushAbortedError(f"push stopped before writing anything to the tenant: {exc}") from exc

    def upsert(batch: list[PushItem]) -> dict[str, str]:
        return api.upsert([Change(item.key, normalize(ct, item.content), item.remote) for item in batch])

    def delete(batch: list[PushItem]) -> dict[str, str]:
        return api.delete([item.content for item in batch])

    groups: tuple[tuple[list[PushItem], _Send], ...] = ((upserts, upsert), (deletes, delete))  # deletes last
    stop = threading.Event()  # set by the first failure when fail_fast
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="push") as pool:
        for group, send in groups:
            batches = [group[start : start + batch_size] for start in range(0, len(group), batch_size)]
            list(pool.map(partial(_send, ct, send, fail_fast, stop), batches))
    _print_report(ct, items)
    _log_summary(ct, items, len(unchanged))
    recorded = _record_versions(ct, versions_file, local, versions, items)
    return 0 if recorded and all(item.status == OK for item in items) else 1


def _record_versions(
    ct: ContentType,
    path: Path,
    local: Mapping[str, LocalItem],
    versions: Mapping[str, str],
    items: list[PushItem],
) -> bool:
    """Write the versions file after the push. Return False (and log an error) when it cannot be written.

    A file now matching the tenant (created, updated, or identical) gets its hash; a listed item deleted from the
    tenant, or with no file and already gone from it, gets ``deleted``. Failed and skipped items keep their line. The
    file is not touched when nothing changed.
    """
    not_sent = {item.key for item in items if item.status != OK}
    recorded = dict(versions)
    recorded |= {key: item_hash(ct, item.content) for key, item in local.items() if key not in not_sent}
    recorded |= dict.fromkeys(versions.keys() - local.keys() - not_sent, DELETED)
    if recorded == versions:
        return True
    try:
        write_versions(path, recorded)
    except OSError as exc:
        logger.error("The tenant was updated but %s could not be written: %s", shown_path(path), exc)
        logger.error("Run push again to write it; it sends nothing that is already in the tenant")
        return False
    logger.info("Updated %s; commit it", shown_path(path))
    return True


def _log_drift(ct: ContentType, keys: Set[str]) -> None:
    """Name the tenant items push leaves alone: no file, and never pulled from or pushed to this tenant."""
    if keys:
        logger.info(
            "Ignoring %d tenant %s not in Git and never pulled from or pushed to this tenant (drift): %s",
            len(keys),
            ct.nouns,
            textwrap.shorten(", ".join(sorted(keys)), width=_MAX_LISTING, placeholder=" ..."),
        )


def _plan(
    ct: ContentType, local: Mapping[str, LocalItem], versions: Mapping[str, str], remote: Mapping[str, Item]
) -> tuple[list[PushItem], list[str]]:
    """Return the items to send and the keys of the items already identical in the tenant."""
    label = ct.label.capitalize()
    items: list[PushItem] = []
    unchanged: list[str] = []
    for key, item in sorted(local.items()):
        current = remote.get(key)
        if current is None:
            logger.info("Local %s %s not found in remote %s", ct.label, key, ct.nouns)
            items.append(PushItem(key, CREATE, item.content))
        elif not same_item(ct, item.content, current):
            logger.info("%s %s - %s. Updating %s", label, key, _difference(ct, item.content, current), ct.noun)
            items.append(PushItem(key, UPDATE, item.content, current))
        else:
            unchanged.append(key)
    for key in sorted((versions.keys() - local.keys()) & remote.keys()):
        logger.info("%s %s was deleted locally. Deleting %s", label, key, ct.noun)
        items.append(PushItem(key, DELETE, remote[key]))
    return items, unchanged


def _check_not_deleting_all(
    ct: ContentType,
    local: Mapping[str, LocalItem],
    versions: Mapping[str, str],
    deletes: list[PushItem],
    versions_file: Path,
) -> None:
    """Raise ContentError when no file is left for any item the versions file manages (has a hash for) and the
    push would delete some of them.

    That is what an emptied folder, a checkout without the files or files renamed to ``.yml`` look like, and a
    push would delete every one of those items from the tenant.
    """
    managed = {key for key, digest in versions.items() if digest != DELETED}
    if managed.isdisjoint(local) and any(item.key in managed for item in deletes):
        count = f"the only {ct.noun}" if len(managed) == 1 else f"all {len(managed)} {ct.nouns}"
        raise ContentError(
            f"no {ct.noun} file is left for {count} in {versions_file.name}, so push would delete them all from the "
            f"tenant. Check the {ct.nouns} folder ({ct.noun} files end in .yaml); to delete them, run push again with "
            "--allow-delete-all"
        )


def _validate(ct: ContentType, api: ContentApi, items: list[PushItem], max_workers: int) -> None:
    """Check every item to create or update with the tenant. Raise ContentError listing the invalid ones.

    An API error (after retries) stops the push too: nothing is sent unless every item was checked. Does nothing but
    warn when the tenant cannot verify this type.
    """
    if not items:
        return
    if not isinstance(api, ServerVerify):
        logger.warning("The tenant cannot check %s before writing; errors show up while pushing", ct.labels)
        return
    server = api
    size = server.verify_batch_size
    batches = [items[start : start + size] for start in range(0, len(items), size)]
    logger.info("Validating %d %s with the tenant before writing", len(items), ct.labels)

    def check(batch: list[PushItem]) -> list[VerifyResult]:
        return server.verify([normalize(ct, item.content) for item in batch])

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="validate") as pool:
        answers = list(pool.map(check, batches))
    invalid = [
        f"{item.key}: {' '.join(result.details.split())}"
        for batch, results in zip(batches, answers, strict=True)
        for item, result in zip(batch, results, strict=True)
        if result.status == INVALID
    ]
    if invalid:
        count = f"1 {ct.noun} is" if len(invalid) == 1 else f"{len(invalid)} {ct.nouns} are"
        raise ContentError(f"{count} not valid; fix them (see '{ct.name} verify'):\n  " + "\n  ".join(invalid))


def _difference(ct: ContentType, local: Mapping[str, Any], remote: Mapping[str, Any]) -> str:
    left, right = normalize(ct, local), normalize(ct, remote)
    fields = sorted(
        key for key in left.keys() | right.keys() if key not in left or key not in right or left[key] != right[key]
    )
    if ct.xql_field in fields:
        return "XQL text is different"
    return f"{', '.join(fields)} different"


def _send(ct: ContentType, send: _Send, fail_fast: bool, stop: threading.Event, batch: list[PushItem]) -> None:
    """Send one batch and set the status of its items."""
    if stop.is_set():
        for item in batch:
            item.status, item.error = SKIPPED, "not sent: --fail-fast stopped the push"
        return
    try:
        errors = send(batch)
    except CortexSyncError as exc:  # the whole call failed (retries used up, auth, ...): every item in it failed
        logger.error("A batch of %d %s failed: %s", len(batch), ct.labels, exc)
        for item in batch:
            item.status, item.error = FAILED, str(exc)
    else:
        for item in batch:
            _set_result(ct, item, errors.get(item.key))
    if fail_fast and any(item.status == FAILED for item in batch):
        stop.set()


def _set_result(ct: ContentType, item: PushItem, error: str | None) -> None:
    if error is not None:
        item.status, item.error = FAILED, error
        verb = "delete" if item.action == DELETE else "save"
        logger.error("Failed to %s %s %s: %s", verb, ct.label, item.key, error)
        return
    item.status = OK
    verb = {CREATE: "Created new", UPDATE: "Updated", DELETE: "Deleted"}[item.action]
    logger.info("%s %s %s", verb, ct.label, item.key)


def _print_report(ct: ContentType, items: list[PushItem]) -> None:
    """Print one row per item sent (or not sent), sorted by key. Unchanged items are only counted."""
    if not items:
        return
    rows = [(ct.key_field.upper(), "NAME", "ACTION", "STATUS", "ERROR")] + [
        (
            item.key,
            str(item.content.get(ct.name_field) or ""),
            _DONE[item.action] if item.status == OK else item.action,
            item.status,
            textwrap.shorten(item.error, width=160, placeholder=" ...") if item.error else "",
        )
        for item in sorted(items, key=lambda item: item.key)
    ]
    widths = [max(len(row[column]) for row in rows) for column in range(4)]
    for row in rows:
        print("  ".join([*(cell.ljust(width) for cell, width in zip(row, widths, strict=False)), row[4]]).rstrip())


def _log_summary(ct: ContentType, items: list[PushItem], unchanged: int) -> None:
    def count(action: str) -> int:
        return sum(1 for item in items if item.status == OK and item.action == action)

    labels = ct.labels.capitalize()
    logger.info("Logging summary of %s changes...", ct.noun)
    logger.info("%s created: %d", labels, count(CREATE))
    logger.info("%s updated: %d", labels, count(UPDATE))
    logger.info("%s deleted: %d", labels, count(DELETE))
    logger.info("%s unchanged: %d", labels, unchanged)
    for status in (FAILED, SKIPPED):
        if number := sum(1 for item in items if item.status == status):
            logger.error("%s %s: %d", labels, status, number)
