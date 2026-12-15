# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""``correlations verify``: check rule files the way the tenant would on insert, without creating or changing anything.

1. Local checks, no API call: each file must parse and hold a valid ``global_rule_id``; no two selected files may
   share a ``global_rule_id`` (or IDs that differ only in case) or a ``name``. A file that fails is reported as
   invalid and is not sent.
2. The other rules go to ``correlations/verify`` in batches (at most 10 per call, the server's limit), ``max_workers``
   calls at a time. The server checks the fields, the ID, the XQL, and that no different tenant rule has the name.
3. Print one row per rule that is invalid or has warnings, then a summary. Return 0 when every rule is valid, else 1.

A failed call (after retries) marks its rules as errors and the others go on; an answer that means no call can work
(bad key, no permission, verify not available) stops the command.
"""

import logging
import textwrap
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Protocol

from cortex_sync.common.exceptions import ApiError, ContentError
from cortex_sync.content.correlations.files import (
    GLOBAL_RULE_ID,
    copy_hint,
    find_rule_file,
    normalize,
    not_found_hint,
    read_rule_file,
    shown_path,
    warn_if_misnamed,
    yaml_files,
)
from cortex_sync.core.cortex_api.client import INVALID, VERIFY_MAX_RULES, VerifyResult

logger = logging.getLogger(__name__)

VALID, WARNING, FAILED, ERROR = "valid", "warning", "invalid", "error"
_SERVER_VALID_DETAILS = "Rule is valid"
_SERVER_WARNING_PREFIX = "Warning: "
_FATAL_STATUS = frozenset({401, 403, 404})  # every other call would fail the same way


class CorrelationsVerifier(Protocol):
    """The client call verify needs; CortexClient provides it."""

    def verify_correlations(self, rules: Sequence[Mapping[str, Any]]) -> list[VerifyResult]: ...


@dataclass
class VerifyItem:
    """One selected file. It belongs to at most one batch, so only one thread updates it."""

    path: Path
    global_rule_id: str = ""
    content: dict[str, Any] | None = None  # None when the local checks failed: not sent
    status: str = ""
    details: str = ""


def verify_rule_files(
    client: CorrelationsVerifier,
    directory: Path,
    files: Sequence[Path] = (),
    *,
    batch_size: int = VERIFY_MAX_RULES,
    max_workers: int = 1,
) -> int:
    """Verify ``files``, or every rule file in ``directory`` when ``files`` is empty. Return the exit code (0 or 1)."""
    paths = _select(directory, files)
    items = [_load(path, directory) for path in paths]
    _check_duplicates(items)
    to_send = [item for item in items if item.content is not None]

    size = min(batch_size, VERIFY_MAX_RULES)
    batches = [to_send[start : start + size] for start in range(0, len(to_send), size)]
    if to_send:
        calls = f"{len(batches)} call" + ("s" if len(batches) != 1 else "")
        logger.info("Verifying %d rules with the tenant (%s)", len(to_send), calls)
        with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="verify") as pool:
            list(pool.map(partial(_send, client), batches))

    _print_report(items)
    counts = {status: sum(1 for item in items if item.status == status) for status in (VALID, WARNING, FAILED, ERROR)}
    summary = f"Valid: {counts[VALID] + counts[WARNING]} ({counts[WARNING]} with warnings), Invalid: {counts[FAILED]}"
    if counts[ERROR]:
        summary += f", Not checked (API error): {counts[ERROR]}"
    print(summary)
    return 0 if counts[FAILED] == counts[ERROR] == 0 else 1


def _select(directory: Path, files: Sequence[Path]) -> list[Path]:
    """The files to verify, each once, in the order given (``--all``: sorted by name).

    A bare file name that is not in the current folder is taken from the rules folder (``find_rule_file``).
    """
    if not files:
        found = yaml_files(directory)
        if not found:
            raise ContentError(f"No rule files (*.yaml) found in {directory}; check correlations_dir in [content]")
        return found
    seen: set[Path] = set()
    unique = []
    for given in files:
        path = find_rule_file(given, directory)
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def _load(path: Path, directory: Path) -> VerifyItem:
    if not path.exists():
        return VerifyItem(path, status=FAILED, details=f"file not found{not_found_hint(path, directory)}")
    try:
        rule = read_rule_file(path)
    except ContentError as exc:
        return VerifyItem(path, status=FAILED, details=str(exc))
    warn_if_misnamed(rule)
    return VerifyItem(path, global_rule_id=rule.global_rule_id, content=rule.content)


def _check_duplicates(items: Iterable[VerifyItem]) -> None:
    """Fail every file after the first that reuses a ``global_rule_id`` (case-insensitive) or a ``name``.

    Push would match both files to one tenant rule, or insert would reject the second name. The server only catches
    duplicate names within one call, so this is checked here across all of them.
    """
    ids: dict[str, VerifyItem] = {}
    names: dict[str, VerifyItem] = {}
    for item in items:
        if item.content is None:
            continue
        first = ids.setdefault(item.global_rule_id.casefold(), item)
        name = item.content.get("name")
        if first is not item:
            if first.global_rule_id == item.global_rule_id:
                hint = copy_hint((first.path, item.path), item.global_rule_id)
                _fail_locally(item, f"the same {GLOBAL_RULE_ID} as {shown_path(first.path)}{hint}")
            else:
                _fail_locally(
                    item, f"an ID differing only in case from the {GLOBAL_RULE_ID} of {shown_path(first.path)}"
                )
        elif isinstance(name, str) and (other := names.setdefault(name, item)) is not item:
            _fail_locally(item, f"name {name!r} is also used by {shown_path(other.path)}")


def _fail_locally(item: VerifyItem, details: str) -> None:
    item.content, item.status, item.details = None, FAILED, details


def _send(client: CorrelationsVerifier, batch: list[VerifyItem]) -> None:
    try:
        results = client.verify_correlations([normalize(item.content or {}) for item in batch])
    except ApiError as exc:
        if exc.status_code in _FATAL_STATUS:
            raise
        logger.error("A verify call for %d rules failed: %s", len(batch), exc)
        for item in batch:
            item.status, item.details = ERROR, str(exc)
        return
    for item, result in zip(batch, results, strict=True):
        if result.status == INVALID:
            item.status, item.details = FAILED, result.details
        elif result.details.startswith(_SERVER_WARNING_PREFIX):
            item.status, item.details = WARNING, result.details.removeprefix(_SERVER_WARNING_PREFIX)
        else:
            item.status, item.details = VALID, "" if result.details == _SERVER_VALID_DETAILS else result.details


def _print_report(items: list[VerifyItem]) -> None:
    """One row per file that is not cleanly valid, in the order checked. Clean files are only counted."""
    problems = [item for item in items if item.status != VALID]
    if not problems:
        return
    rows = [("FILE", "GLOBAL_RULE_ID", "STATUS", "DETAILS")] + [
        (
            shown_path(item.path),
            item.global_rule_id,
            item.status,
            textwrap.shorten(" ".join(item.details.split()), width=400, placeholder=" ..."),
        )
        for item in problems
    ]
    widths = [max(len(row[column]) for row in rows) for column in range(3)]
    for row in rows:
        print("  ".join([*(cell.ljust(width) for cell, width in zip(row, widths, strict=False)), row[3]]).rstrip())
