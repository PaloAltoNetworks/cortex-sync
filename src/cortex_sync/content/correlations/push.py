# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""``correlations push``: make the tenant match the local rule files.

1. Before any write: load the rule files and the versions file, and read every tenant rule.
2. Plan by ``global_rule_id`` (local wins): a rule file not in the tenant is created, one that differs is updated,
   an identical one is skipped. An ID in the versions file with no rule file (deleted in Git since the last pull)
   is deleted from the tenant. Tenant rules in neither (created in the UI and never pulled) are left alone.
3. Validate: every rule to create or update is checked with ``correlations/verify``. One invalid rule stops the push.
   Any problem in steps 1-3 raises ``PushAbortedError`` (exit code 2): nothing was sent.
4. Send creates/updates, then deletes, in batches of ``batch_size``, ``max_workers`` batches at a time. A failure
   fails only its rule (or its whole batch when the call fails) and the push goes on; with ``fail_fast`` no new batch
   starts and the rest are skipped. Nothing is rolled back: fix and rerun, a rerun only sends what still differs.
5. Print a per-rule report and a summary. Return 0 when every rule was pushed, else 1.

Push never changes local files, including the versions file: only ``pull`` writes it.
"""

import logging
import textwrap
import threading
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Protocol

from cortex_sync.common.exceptions import ContentError, CortexSyncError, PushAbortedError
from cortex_sync.content.correlations.files import (
    GLOBAL_RULE_ID,
    LocalRule,
    check_case_collisions,
    load_local_rules,
    load_versions,
    normalize,
    same_rule,
)
from cortex_sync.content.correlations.remote import CorrelationsReader, get_remote_correlations
from cortex_sync.core.cortex_api.client import INVALID, VERIFY_MAX_RULES, VerifyResult

logger = logging.getLogger(__name__)

CREATE, UPDATE, DELETE = "create", "update", "delete"
OK, FAILED, SKIPPED = "ok", "failed", "skipped"
_DONE = {CREATE: "created", UPDATE: "updated", DELETE: "deleted"}


class CorrelationsWriter(CorrelationsReader, Protocol):
    """The client calls push needs; CortexClient provides them."""

    def insert_correlations(self, rules: Sequence[Mapping[str, Any]]) -> dict[str, str]: ...

    def delete_correlations(self, global_rule_ids: Sequence[str]) -> None: ...

    def verify_correlations(self, rules: Sequence[Mapping[str, Any]]) -> list[VerifyResult]: ...


@dataclass
class PushItem:
    """One rule to send. It belongs to exactly one batch, so only one thread updates it."""

    global_rule_id: str
    action: str
    content: dict[str, Any]  # the local rule (create, update) or the tenant rule (delete)
    status: str = ""
    error: str = ""


def update_remote_correlations(
    client: CorrelationsWriter,
    directory: Path,
    *,
    batch_size: int = 10,
    max_workers: int = 1,
    fail_fast: bool = False,
) -> int:
    """Push the rule files in ``directory`` to the tenant. Return the exit code (0 or 1)."""
    logger.info("Loading local files from %s", directory)
    try:
        local = load_local_rules(directory)
        logger.info("Loaded %d correlations from %s", len(local), directory)
        versions = load_versions(directory)
        remote = {str(rule[GLOBAL_RULE_ID]): rule for rule in get_remote_correlations(client, max_workers=max_workers)}
        check_case_collisions(local.keys() | remote.keys())
        logger.info("Checking if any correlation updates are required")
        items, unchanged = _plan(local, versions, remote)
        if not items:
            logger.info("No correlation updates are required")
        inserts = [item for item in items if item.action != DELETE]
        deletes = [item for item in items if item.action == DELETE]
        _validate(client, inserts, max_workers)
    except CortexSyncError as exc:
        raise PushAbortedError(f"push stopped before writing anything to the tenant: {exc}") from exc

    stop = threading.Event()  # set by the first failure when fail_fast
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="push") as pool:
        for group, send in ((inserts, _insert_batch), (deletes, _delete_batch)):  # deletes after inserts
            batches = [group[start : start + batch_size] for start in range(0, len(group), batch_size)]
            list(pool.map(partial(_send, client, send, fail_fast, stop), batches))
    _print_report(items)
    log_summary(items, len(unchanged))
    return 0 if all(item.status == OK for item in items) else 1


def _plan(
    local: Mapping[str, LocalRule], versions: Mapping[str, str], remote: Mapping[str, dict[str, Any]]
) -> tuple[list[PushItem], list[str]]:
    """Return the rules to send and the IDs of the rules already identical in the tenant."""
    items: list[PushItem] = []
    unchanged: list[str] = []
    for rule_id, rule in sorted(local.items()):
        current = remote.get(rule_id)
        if current is None:
            logger.info("Local correlation %s not found in remote rules", rule_id)
            items.append(PushItem(rule_id, CREATE, rule.content))
        elif not same_rule(rule.content, current):
            logger.info("Correlation %s - %s. Updating rule", rule_id, _difference(rule.content, current))
            items.append(PushItem(rule_id, UPDATE, rule.content))
        else:
            unchanged.append(rule_id)
    for rule_id in sorted((versions.keys() - local.keys()) & remote.keys()):
        logger.info("Correlation %s was deleted locally. Deleting rule", rule_id)
        items.append(PushItem(rule_id, DELETE, remote[rule_id]))
    return items, unchanged


def _validate(client: CorrelationsWriter, items: list[PushItem], max_workers: int) -> None:
    """Check every rule to create or update with the tenant. Raise ContentError listing the invalid ones.

    An API error (after retries) stops the push too: nothing is sent unless every rule was checked.
    """
    if not items:
        return
    batches = [items[start : start + VERIFY_MAX_RULES] for start in range(0, len(items), VERIFY_MAX_RULES)]
    logger.info("Validating %d correlations with the tenant before writing", len(items))

    def check(batch: list[PushItem]) -> list[VerifyResult]:
        return client.verify_correlations([normalize(item.content) for item in batch])

    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="validate") as pool:
        answers = list(pool.map(check, batches))
    invalid = [
        f"{item.global_rule_id}: {' '.join(result.details.split())}"
        for batch, results in zip(batches, answers, strict=True)
        for item, result in zip(batch, results, strict=True)
        if result.status == INVALID
    ]
    if invalid:
        count = "1 rule is" if len(invalid) == 1 else f"{len(invalid)} rules are"
        raise ContentError(f"{count} not valid; fix them (see 'correlations verify'):\n  " + "\n  ".join(invalid))


def _difference(local: Mapping[str, Any], remote: Mapping[str, Any]) -> str:
    left, right = normalize(local), normalize(remote)
    fields = sorted(
        key for key in left.keys() | right.keys() if key not in left or key not in right or left[key] != right[key]
    )
    if "xql_query" in fields:
        return "XQL text is different"
    return f"{', '.join(fields)} different"


def _send(
    client: CorrelationsWriter,
    send: Callable[[CorrelationsWriter, list[PushItem]], None],
    fail_fast: bool,
    stop: threading.Event,
    batch: list[PushItem],
) -> None:
    if stop.is_set():
        for item in batch:
            item.status, item.error = SKIPPED, "not sent: --fail-fast stopped the push"
        return
    try:
        send(client, batch)
    except CortexSyncError as exc:  # the whole call failed (retries used up, auth, ...): every rule in it failed
        logger.error("A batch of %d correlations failed: %s", len(batch), exc)
        for item in batch:
            item.status, item.error = FAILED, str(exc)
    if fail_fast and any(item.status == FAILED for item in batch):
        stop.set()


def _insert_batch(client: CorrelationsWriter, batch: list[PushItem]) -> None:
    errors = client.insert_correlations([normalize(item.content) for item in batch])
    for item in batch:
        if item.global_rule_id in errors:
            item.status, item.error = FAILED, errors[item.global_rule_id]
            logger.error("Failed to save correlation %s: %s", item.global_rule_id, item.error)
        else:
            item.status = OK
            logger.info("%s correlation %s", "Created new" if item.action == CREATE else "Updated", item.global_rule_id)


def _delete_batch(client: CorrelationsWriter, batch: list[PushItem]) -> None:
    client.delete_correlations([item.global_rule_id for item in batch])
    for item in batch:
        item.status = OK
        logger.info("Deleted correlation %s", item.global_rule_id)


def _print_report(items: list[PushItem]) -> None:
    """Print one row per rule sent (or not sent), sorted by ID. Unchanged rules are only counted."""
    if not items:
        return
    rows = [("GLOBAL_RULE_ID", "NAME", "ACTION", "STATUS", "ERROR")] + [
        (
            item.global_rule_id,
            str(item.content.get("name") or ""),
            _DONE[item.action] if item.status == OK else item.action,
            item.status,
            textwrap.shorten(item.error, width=160, placeholder=" ...") if item.error else "",
        )
        for item in sorted(items, key=lambda item: item.global_rule_id)
    ]
    widths = [max(len(row[column]) for row in rows) for column in range(4)]
    for row in rows:
        print("  ".join([*(cell.ljust(width) for cell, width in zip(row, widths, strict=False)), row[4]]).rstrip())


def log_summary(items: list[PushItem], unchanged: int) -> None:
    def count(action: str) -> int:
        return sum(1 for item in items if item.status == OK and item.action == action)

    logger.info("Logging summary of rule changes...")
    logger.info("Correlations created: %d", count(CREATE))
    logger.info("Correlations updated: %d", count(UPDATE))
    logger.info("Correlations deleted: %d", count(DELETE))
    logger.info("Correlations unchanged: %d", unchanged)
    for status in (FAILED, SKIPPED):
        if number := sum(1 for item in items if item.status == status):
            logger.error("Correlations %s: %d", status, number)
