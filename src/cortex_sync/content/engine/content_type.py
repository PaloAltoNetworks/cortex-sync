# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""What a content type (correlation rules, ...) provides so the engine can pull, push, verify and test it.

- ``ContentType`` describes the items as they are in files: identity, fields, and the words used in messages. It needs
  no tenant.
- ``ContentApi`` reads and writes the items of one tenant. ``ServerVerify`` is optional, for types whose items the
  tenant can check without saving them.

The engine holds everything else (files, comparison, the versions file, delete protection, batches, reports) and never
checks which type it handles.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from cortex_sync.core.cortex_api.client import VerifyResult

type Item = dict[str, Any]


@dataclass(frozen=True)
class ContentType:
    """The local side of a content type."""

    name: str  # the command group, e.g. "correlations"; also names the default folder and the versions files
    noun: str  # "rule"
    nouns: str  # "rules"
    label: str  # "correlation"
    title: str  # "correlation rules"

    key_field: str  # identifies an item; must be the same in every tenant
    key_pattern: re.Pattern[str]
    key_help: str  # the pattern in words, for errors
    copy_hint: str  # how to fix two files with the same key, one a copy of the other
    name_field: str  # names the item's file

    field_order: tuple[str, ...]  # key order in files; unknown keys follow, sorted
    server_fields: frozenset[str]  # never written to files and ignored when comparing, e.g. a tenant's own ID
    xql_field: str

    @property
    def labels(self) -> str:
        return self.name.replace("-", " ")

    @property
    def folder_setting(self) -> str:
        """The key of the type's folder in ``[content]`` of the config file."""
        return f"{self.name.replace('-', '_')}_dir"

    @property
    def versions_prefix(self) -> str:
        """The versions file name, followed by ``.<instance>``."""
        return f".{self.name}-versions"

    def is_valid_key(self, value: object) -> bool:
        return isinstance(value, str) and self.key_pattern.fullmatch(value) is not None


@dataclass(frozen=True)
class Change:
    """One item to create or update."""

    key: str
    content: Item  # the local item, without server fields
    remote: Item | None  # the tenant's item as ``fetch_all`` returned it (with server fields); None: create it


class ContentApi(Protocol):
    """The tenant side of a content type, bound to one tenant.

    ``upsert`` and ``delete`` return the error of each item that failed, by key; an item that is not in the result
    succeeded. They raise a CortexSyncError when the whole call failed. Several threads may call them at once.
    """

    def fetch_all(self, *, max_workers: int) -> list[Item]:
        """Every item Git may manage, each with a key. Raise when the read is not complete: a missing item looks
        deleted."""
        ...

    def upsert(self, changes: Sequence[Change]) -> dict[str, str]: ...

    def delete(self, items: Sequence[Item]) -> dict[str, str]:
        """Delete these items, given as ``fetch_all`` returned them. An item already gone is not an error."""
        ...


@runtime_checkable
class ServerVerify(Protocol):
    """A tenant that can check items without saving them."""

    @property
    def verify_batch_size(self) -> int:
        """The most items per ``verify`` call."""
        ...

    def verify(self, contents: Sequence[Mapping[str, Any]]) -> list[VerifyResult]:
        """One result per item, in order."""
        ...
