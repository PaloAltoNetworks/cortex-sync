# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""The engine functions bound to correlation rules, so tests can call them with rules only."""

from functools import partial
from pathlib import Path
from typing import Any

from cortex_sync.content.correlations.content_type import CORRELATIONS, CorrelationsApi, CorrelationsClient
from cortex_sync.content.engine import files
from cortex_sync.content.engine.pull import print_status, pull_items
from cortex_sync.content.engine.push import push_items
from cortex_sync.content.engine.query import run_file_query
from cortex_sync.content.engine.verify import verify_files

is_valid_global_rule_id = CORRELATIONS.is_valid_key
load_local_rules = partial(files.load_local_items, CORRELATIONS)
load_versions = partial(files.load_versions, CORRELATIONS)
rule_file_names = partial(files.item_file_names, CORRELATIONS)
rule_hash = partial(files.item_hash, CORRELATIONS)
to_yaml = partial(files.to_yaml, CORRELATIONS)
versions_path = partial(files.versions_path, CORRELATIONS)
status = partial(print_status, CORRELATIONS)
run_rule_query = partial(run_file_query, CORRELATIONS)


def get_correlations(client: CorrelationsClient, directory: Path, **kwargs: Any) -> None:  # noqa: ANN401
    pull_items(CORRELATIONS, CorrelationsApi(client), directory, **kwargs)


def update_remote_correlations(client: CorrelationsClient, directory: Path, **kwargs: Any) -> int:  # noqa: ANN401
    return push_items(CORRELATIONS, CorrelationsApi(client), directory, **kwargs)


def verify_rule_files(client: CorrelationsClient, directory: Path, *args: Any, **kwargs: Any) -> int:  # noqa: ANN401
    return verify_files(CORRELATIONS, CorrelationsApi(client), directory, *args, **kwargs)
