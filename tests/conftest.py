# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Shared test setup."""

import logging
import os
from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def _no_cortex_sync_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove every CORTEX_SYNC_* variable (and LOGGING_LEVEL) from the environment, so a variable set in the
    developer's shell (for example CORTEX_SYNC_PROD_XSIAM_URL, which defines an instance) cannot change a test."""
    for name in list(os.environ):
        if name.startswith("CORTEX_SYNC_") or name == "LOGGING_LEVEL":
            monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def _restore_root_logging() -> Iterator[None]:
    """main() points the root logger at the test's (captured) stderr; undo that so later tests do not log to a
    closed stream."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)
