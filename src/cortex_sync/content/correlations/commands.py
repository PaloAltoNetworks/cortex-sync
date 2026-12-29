# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Correlations CLI verbs: ``new``, ``pull``, ``status``, ``push``, ``verify`` and ``test``. The work is done by the
engine; this connects it to the config and the tenant."""

import logging
from collections.abc import Mapping
from pathlib import Path

from cortex_sync.content.correlations.content_type import CORRELATIONS, CorrelationsApi
from cortex_sync.content.engine.pull import new_item, print_status, pull_items
from cortex_sync.content.engine.push import push_items
from cortex_sync.content.engine.query import run_file_query
from cortex_sync.content.engine.verify import verify_files
from cortex_sync.core.config import AppConfig
from cortex_sync.core.cortex_api.client import CortexClient

logger = logging.getLogger(__name__)


def _client(config: AppConfig) -> CortexClient:
    return CortexClient(config.instance, config.credentials, timeout=config.sync.request_timeout)


def new(directory: Path, name: str) -> None:
    """Create an empty rule file. Needs no tenant."""
    new_item(CORRELATIONS, directory, name)


def pull(config: AppConfig, *, init: bool, update: bool) -> None:
    """Retrieve rules from the tenant and write them to local rule files. Never changes the tenant."""
    if init == update:
        raise ValueError("exactly one of init or update must be set")
    pull_items(
        CORRELATIONS,
        CorrelationsApi(_client(config)),
        config.content.correlations_dir,
        instance=config.instance.name,
        init=init,
        config_path=config.config_path,
        max_workers=config.sync.max_workers,
    )


def status(directory: Path, instance: str | None, *, detailed: bool = False) -> None:
    """Print the local changes since the last pull or push of ``instance``. Needs no URL, key or API call."""
    print_status(CORRELATIONS, directory, instance, detailed=detailed)


def push(config: AppConfig, *, fail_fast: bool = False, allow_delete_all: bool = False) -> int:
    """Update the tenant from the local rule files and record the result in the instance's versions file.

    Return the exit code: 0 all pushed, 1 some rules failed or the versions file could not be written.
    Raises PushAbortedError (exit code 2) when it stops before writing anything.
    """
    logger.info("Attempting to push local correlations to XSIAM")
    return push_items(
        CORRELATIONS,
        CorrelationsApi(_client(config)),
        config.content.correlations_dir,
        instance=config.instance.name,
        batch_size=config.sync.batch_size,
        max_workers=config.sync.max_workers,
        fail_fast=fail_fast,
        allow_delete_all=allow_delete_all,
    )


def verify(config: AppConfig, *, verify_all: bool, files: tuple[Path, ...]) -> int:
    """Check rule files with the tenant, without creating or changing anything. Return 0 all valid, else 1.

    ``verify_all`` checks every rule file in the rules folder; otherwise only ``files``.
    """
    if verify_all == bool(files):
        raise ValueError("exactly one of verify_all or files must be set")
    return verify_files(
        CORRELATIONS,
        CorrelationsApi(_client(config)),
        config.content.correlations_dir,
        () if verify_all else files,
        batch_size=config.sync.batch_size,
        max_workers=config.sync.max_workers,
    )


def test(
    config: AppConfig,
    *,
    file: Path,
    timeframe: Mapping[str, int],
    range_text: str,
    output: Path | None,
    timeout: float,
) -> int:
    """Run a rule's XQL over a time range, without saving anything in the tenant. Return 0 when the query ran."""
    return run_file_query(
        CORRELATIONS,
        _client(config),
        file,
        timeframe,
        range_text,
        directory=config.content.correlations_dir,
        output=output,
        timeout=timeout,
    )
