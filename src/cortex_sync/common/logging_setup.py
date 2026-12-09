# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Logging setup. Verbosity comes from the LOGGING_LEVEL environment variable (INFO or DEBUG)."""

import logging
import os
import sys

LOG_FORMAT = "%(levelname)s | %(funcName)s | %(message)s"
_ALLOWED_LEVELS = {"INFO", "DEBUG"}


def setup_logging() -> None:
    """Configure the root logger to write PRD-format lines to stderr."""
    requested = os.environ.get("LOGGING_LEVEL", "INFO").strip().upper()
    level = requested if requested in _ALLOWED_LEVELS else "INFO"
    logging.basicConfig(level=level, format=LOG_FORMAT, stream=sys.stderr, force=True)
    if requested not in _ALLOWED_LEVELS:
        logging.getLogger(__name__).warning("Invalid LOGGING_LEVEL %r, using INFO. Allowed: INFO, DEBUG", requested)
    # urllib3 debug output can include request details; keep it quiet.
    logging.getLogger("urllib3").setLevel(logging.WARNING)
