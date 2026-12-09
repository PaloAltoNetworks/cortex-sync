# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Exceptions raised by cortex-sync. The CLI turns any CortexSyncError into a clean message and exit code 1
(``PushAbortedError``: exit code 2)."""

from typing import Any


class CortexSyncError(Exception):
    """Base class for all expected cortex-sync failures."""


class ConfigError(CortexSyncError):
    """The config file, an instance, or the credentials are missing or invalid."""


class ApiError(CortexSyncError):
    """A call to the XSIAM Public API failed."""

    def __init__(
        self,
        message: str,
        *,
        endpoint: str,
        status_code: int | None = None,
        body: Any = None,  # noqa: ANN401 - the parsed JSON error body, if any
    ) -> None:
        super().__init__(message)
        self.endpoint = endpoint
        self.status_code = status_code
        self.body = body

    def __str__(self) -> str:
        status = f" (HTTP {self.status_code})" if self.status_code is not None else ""
        return f"{self.endpoint}{status}: {super().__str__()}"


class ContentError(CortexSyncError):
    """Local rule files or the rules read from the tenant cannot be processed safely; nothing was changed."""


class PushAbortedError(CortexSyncError):
    """``push`` stopped before writing anything to the tenant (exit code 2)."""
