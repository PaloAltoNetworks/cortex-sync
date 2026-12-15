# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Logging setup. The level (INFO or DEBUG) comes from LOGGING_LEVEL or ``log_level`` in ``[settings]``."""

import logging
import sys

LOG_FORMAT = "%(levelname)s | %(message)s"
_ALLOWED_LEVELS = ("INFO", "DEBUG")


def setup_logging(requested: str = "INFO", source: str = "default") -> None:
    """Configure the root logger to write ``LEVEL | message`` lines to stderr at ``requested`` level."""
    requested = requested.strip().upper()
    level = requested if requested in _ALLOWED_LEVELS else "INFO"
    logging.basicConfig(level=level, format=LOG_FORMAT, stream=sys.stderr, force=True)
    log = logging.getLogger(__name__)
    if requested not in _ALLOWED_LEVELS:
        allowed = ", ".join(_ALLOWED_LEVELS)
        log.warning("Invalid log level %r from %s, using INFO. Allowed: %s", requested, source, allowed)
    elif source != "default":
        log.info("Using log_level from %s", source)
    # urllib3 debug output can include request details; keep it quiet.
    logging.getLogger("urllib3").setLevel(logging.WARNING)
