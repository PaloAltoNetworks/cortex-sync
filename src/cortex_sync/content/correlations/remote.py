# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Read every custom correlation rule from the tenant, page by page (several pages at a time when ``max_workers`` > 1).
Never changes the tenant."""

import logging
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from typing import Any, Protocol

from cortex_sync.common.exceptions import ContentError
from cortex_sync.content.correlations.files import GLOBAL_RULE_ID

logger = logging.getLogger(__name__)

PAGE_SIZE = 100  # the server's maximum for one correlations/get call
# Stops a server that never returns a short page from looping forever (1,000,000 rules).
MAX_PAGES = 10_000


class CorrelationsReader(Protocol):
    """The one client call this module needs; CortexClient provides it."""

    def get_correlations_page(self, search_from: int, search_to: int) -> list[dict[str, Any]]: ...


def _read_page(client: CorrelationsReader, page: int) -> list[dict[str, Any]]:
    search_from = page * PAGE_SIZE
    batch = client.get_correlations_page(search_from, search_from + PAGE_SIZE)
    logger.debug("Read %d rules from offset %d", len(batch), search_from)
    return batch


def _read_all_pages(client: CorrelationsReader, max_workers: int = 1) -> list[dict[str, Any]]:
    """Read pages of PAGE_SIZE until one comes back short. Any API error propagates (nothing local is touched).

    The first page is read alone (most tenants fit in one), then the rest in waves of ``max_workers`` pages at once.
    Pages after the first short one are discarded. Pages are joined in offset order, as a one-by-one read would.
    """
    rules: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="pull") as pool:
        page = 0
        while page < MAX_PAGES:
            wave = range(page, min(page + (max_workers if page else 1), MAX_PAGES))
            for batch in pool.map(partial(_read_page, client), wave):
                rules.extend(batch)
                if len(batch) < PAGE_SIZE:
                    return rules
            page = wave.stop
    raise ContentError(f"Stopped after {MAX_PAGES} pages of {PAGE_SIZE} rules without reaching the end")


def _distinct_ids(rules: list[dict[str, Any]]) -> int:
    return len({rule.get(GLOBAL_RULE_ID) for rule in rules if rule.get(GLOBAL_RULE_ID) is not None})


def _with_ids(rules: list[dict[str, Any]]) -> int:
    return sum(1 for rule in rules if rule.get(GLOBAL_RULE_ID) is not None)


def get_remote_correlations(client: CorrelationsReader, *, max_workers: int = 1) -> list[dict[str, Any]]:
    """Return all custom rules that have a ``global_rule_id``, in the server's order.

    The server's order is modify_time (newest first), so a rule edited during the read can move between pages and
    be read twice or skipped. After the last page the number of distinct IDs must equal the number of rules read;
    if not, the whole read is retried once, then the command stops. Rules with a null ID are skipped with a warning.
    ``max_workers`` pages are read at the same time.
    """
    rules = _read_all_pages(client, max_workers)
    if _distinct_ids(rules) != _with_ids(rules):
        logger.warning(
            "Rules changed while reading (%d rules, %d distinct %s); reading again",
            _with_ids(rules),
            _distinct_ids(rules),
            GLOBAL_RULE_ID,
        )
        rules = _read_all_pages(client, max_workers)
        if _distinct_ids(rules) != _with_ids(rules):
            raise ContentError(
                f"Rules kept changing while reading ({_with_ids(rules)} rules, {_distinct_ids(rules)} distinct "
                f"{GLOBAL_RULE_ID}); local files were not changed. Try again when no one is editing rules."
            )

    usable: list[dict[str, Any]] = []
    for rule in rules:
        if rule.get(GLOBAL_RULE_ID) is None:
            logger.warning("Skipping rule %r: it has no %s", rule.get("name", "<no name>"), GLOBAL_RULE_ID)
            continue
        usable.append(rule)
    logger.info("Retrieved a total of %d correlation rules", len(usable))
    return usable
