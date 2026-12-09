# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Shared test setup."""

import logging
from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def _restore_root_logging() -> Iterator[None]:
    """main() points the root logger at the test's (captured) stderr; undo that so later tests do not log to a
    closed stream."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)
