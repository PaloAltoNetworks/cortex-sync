# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Correlation rules as a content type. Rules are matched by ``global_rule_id``, the same in every tenant."""

import re
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from cortex_sync.content.correlations.remote import GLOBAL_RULE_ID, CorrelationsReader, get_remote_correlations
from cortex_sync.content.engine.content_type import Change, ContentType, Item
from cortex_sync.core.cortex_api.client import VERIFY_MAX_RULES, VerifyResult

_SERVER_VALID_DETAILS = "Rule is valid"

# The order ``correlations/get`` emits (without rule_id).
_FIELD_ORDER = (
    "global_rule_id",
    "name",
    "severity",
    "xql_query",
    "is_enabled",
    "description",
    "alert_name",
    "alert_category",
    "alert_type",
    "alert_description",
    "alert_domain",
    "alert_fields",
    "execution_mode",
    "search_window",
    "simple_schedule",
    "timezone",
    "crontab",
    "suppression_enabled",
    "suppression_duration",
    "suppression_fields",
    "dataset",
    "user_defined_severity",
    "user_defined_category",
    "mitre_defs",
    "investigation_query_link",
    "drilldown_query_timeframe",
    "mapping_strategy",
    "action",
    "lookup_mapping",
    "grouping_status",
    "artifacts_metadata",
)

CORRELATIONS = ContentType(
    name="correlations",
    noun="rule",
    nouns="rules",
    label="correlation",
    title="correlation rules",
    key_field=GLOBAL_RULE_ID,
    key_pattern=re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}"),  # the same rule as the server
    key_help="1-64 of A-Z a-z 0-9 . _ -, not starting with '.'",
    copy_hint=f"; if one is a copy, give it its own {GLOBAL_RULE_ID} (cortex-sync utils uuid) and name",
    name_field="name",
    field_order=_FIELD_ORDER,
    server_fields=frozenset({"rule_id", "created_by", "insert_time", "modify_time", "hits"}),
    xql_field="xql_query",
)


class CorrelationsClient(CorrelationsReader, Protocol):
    """The client calls correlation rules need; CortexClient provides them."""

    def insert_correlations(self, rules: Sequence[Mapping[str, Any]]) -> dict[str, str]: ...

    def delete_correlations(self, global_rule_ids: Sequence[str]) -> None: ...

    def verify_correlations(self, rules: Sequence[Mapping[str, Any]]) -> list[VerifyResult]: ...


class CorrelationsApi:
    """``ContentApi`` and ``ServerVerify`` for the correlation rules of one tenant."""

    verify_batch_size = VERIFY_MAX_RULES

    def __init__(self, client: CorrelationsClient) -> None:
        self._client = client

    def fetch_all(self, *, max_workers: int) -> list[Item]:
        return get_remote_correlations(self._client, max_workers=max_workers)

    def upsert(self, changes: Sequence[Change]) -> dict[str, str]:
        """One insert call: the server creates or updates each rule by its ``global_rule_id``."""
        return self._client.insert_correlations([change.content for change in changes])

    def delete(self, items: Sequence[Item]) -> dict[str, str]:
        self._client.delete_correlations([str(item[GLOBAL_RULE_ID]) for item in items])
        return {}

    def verify(self, contents: Sequence[Mapping[str, Any]]) -> list[VerifyResult]:
        return [
            VerifyResult(result.status, "") if result.details == _SERVER_VALID_DETAILS else result
            for result in self._client.verify_correlations(contents)
        ]
