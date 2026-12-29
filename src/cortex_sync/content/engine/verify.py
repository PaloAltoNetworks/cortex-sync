# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""``verify``: check files the way the tenant would on insert, without creating or changing anything.

1. Local checks, no API call: each file must parse and hold a valid key; no two selected files may share a key (or keys
   that differ only in case) or a name. A file that fails is reported as invalid and is not sent.
2. The other items go to the tenant in batches (at most ``verify_batch_size`` per call), ``max_workers`` calls at a
   time. When the tenant cannot verify the type (no ``ServerVerify``), only the local checks run and a warning says so.
3. Print one row per item that is invalid or has warnings, then a summary. Return 0 when every item is valid, else 1.

A failed call (after retries) marks its items as errors and the others go on; an answer that means no call can work
(bad key, no permission, verify not available) stops the command.
"""

import logging
import textwrap
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from cortex_sync.common.exceptions import ApiError, ContentError
from cortex_sync.content.engine.content_type import ContentApi, ContentType, Item, ServerVerify
from cortex_sync.content.engine.files import (
    find_item_file,
    normalize,
    not_found_hint,
    read_item_file,
    shown_path,
    yaml_files,
)
from cortex_sync.core.cortex_api.client import INVALID

logger = logging.getLogger(__name__)

VALID, WARNING, FAILED, ERROR = "valid", "warning", "invalid", "error"
_SERVER_WARNING_PREFIX = "Warning: "
_FATAL_STATUS = frozenset({401, 403, 404})  # every other call would fail the same way


@dataclass
class VerifyItem:
    """One selected file. It belongs to at most one batch, so only one thread updates it."""

    path: Path
    key: str = ""
    content: Item | None = None  # None when the local checks failed: not sent
    status: str = ""
    details: str = ""


def verify_files(
    ct: ContentType,
    api: ContentApi,
    directory: Path,
    files: Sequence[Path] = (),
    *,
    batch_size: int = 10,
    max_workers: int = 1,
) -> int:
    """Verify ``files``, or every file in ``directory`` when ``files`` is empty. Return the exit code (0 or 1)."""
    paths = _select(directory, files)
    if not paths:
        logger.info("No %s files (*.yaml) found in %s; no changes to verify", ct.noun, directory)
        return 0
    items = [_load(ct, path, directory) for path in paths]
    _check_duplicates(ct, items)
    to_send = [item for item in items if item.content is not None]
    if isinstance(api, ServerVerify):
        _verify_with_tenant(ct, api, to_send, batch_size, max_workers)
    else:
        logger.warning("The tenant cannot check %s: only the files were checked, not the XQL", ct.labels)
        for item in to_send:
            item.status = VALID

    _print_report(ct, items)
    counts = {status: sum(1 for item in items if item.status == status) for status in (VALID, WARNING, FAILED, ERROR)}
    summary = f"Valid: {counts[VALID] + counts[WARNING]} ({counts[WARNING]} with warnings), Invalid: {counts[FAILED]}"
    if counts[ERROR]:
        summary += f", Not checked (API error): {counts[ERROR]}"
    print(summary)
    return 0 if counts[FAILED] == counts[ERROR] == 0 else 1


def _verify_with_tenant(
    ct: ContentType, api: ServerVerify, items: list[VerifyItem], batch_size: int, max_workers: int
) -> None:
    if not items:
        return
    size = min(batch_size, api.verify_batch_size)
    batches = [items[start : start + size] for start in range(0, len(items), size)]
    calls = f"{len(batches)} call" + ("s" if len(batches) != 1 else "")
    logger.info("Verifying %d %s with the tenant (%s)", len(items), ct.nouns, calls)
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="verify") as pool:
        list(pool.map(partial(_send, ct, api), batches))


def _select(directory: Path, files: Sequence[Path]) -> list[Path]:
    """The files to verify, each once, in the order given (``--all``: sorted by name).

    A bare file name that is not in the current folder is taken from the type's folder (``find_item_file``).
    """
    if not files:
        return yaml_files(directory)
    seen: set[Path] = set()
    unique = []
    for given in files:
        path = find_item_file(given, directory)
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def _load(ct: ContentType, path: Path, directory: Path) -> VerifyItem:
    if not path.exists():
        return VerifyItem(path, status=FAILED, details=f"file not found{not_found_hint(path, directory)}")
    try:
        item = read_item_file(ct, path)
    except ContentError as exc:
        return VerifyItem(path, status=FAILED, details=str(exc))
    return VerifyItem(path, key=item.key, content=item.content)


def _check_duplicates(ct: ContentType, items: Iterable[VerifyItem]) -> None:
    """Fail every file after the first that reuses a key (case-insensitive) or a name.

    Push would match both files to one tenant item, or the tenant would reject the second name. The server only catches
    duplicate names within one call, so this is checked here across all of them.
    """
    keys: dict[str, VerifyItem] = {}
    names: dict[str, VerifyItem] = {}
    for item in items:
        if item.content is None:
            continue
        first = keys.setdefault(item.key.casefold(), item)
        name = item.content.get(ct.name_field)
        if first is not item:
            if first.key == item.key:
                _fail_locally(item, f"the same {ct.key_field} as {shown_path(first.path)}{ct.copy_hint}")
            else:
                _fail_locally(item, f"an ID differing only in case from the {ct.key_field} of {shown_path(first.path)}")
        elif isinstance(name, str) and (other := names.setdefault(name, item)) is not item:
            _fail_locally(item, f"name {name!r} is also used by {shown_path(other.path)}")


def _fail_locally(item: VerifyItem, details: str) -> None:
    item.content, item.status, item.details = None, FAILED, details


def _send(ct: ContentType, api: ServerVerify, batch: list[VerifyItem]) -> None:
    try:
        results = api.verify([normalize(ct, item.content or {}) for item in batch])
    except ApiError as exc:
        if exc.status_code in _FATAL_STATUS:
            raise
        logger.error("A verify call for %d %s failed: %s", len(batch), ct.nouns, exc)
        for item in batch:
            item.status, item.details = ERROR, str(exc)
        return
    for item, result in zip(batch, results, strict=True):
        if result.status == INVALID:
            item.status, item.details = FAILED, result.details
        elif result.details.startswith(_SERVER_WARNING_PREFIX):
            item.status, item.details = WARNING, result.details.removeprefix(_SERVER_WARNING_PREFIX)
        else:
            item.status, item.details = VALID, result.details


def _print_report(ct: ContentType, items: list[VerifyItem]) -> None:
    """One row per file that is not cleanly valid, in the order checked. Clean files are only counted."""
    problems = [item for item in items if item.status != VALID]
    if not problems:
        return
    rows = [("FILE", ct.key_field.upper(), "STATUS", "DETAILS")] + [
        (
            shown_path(item.path),
            item.key,
            item.status,
            textwrap.shorten(" ".join(item.details.split()), width=400, placeholder=" ..."),
        )
        for item in problems
    ]
    widths = [max(len(row[column]) for row in rows) for column in range(3)]
    for row in rows:
        print("  ".join([*(cell.ljust(width) for cell, width in zip(row, widths, strict=False)), row[3]]).rstrip())
