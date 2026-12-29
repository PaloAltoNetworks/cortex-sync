# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""``test``: run one file's XQL over a time range, without saving anything in the tenant.

1. Load the file (no API call) and check it has a query.
2. Start the query over the time range in read-only mode (the tenant rejects a query that would save results), then
   poll until it ends or ``timeout`` passes.
3. Without an output file: print the hit count (exact up to 1000) and the first 50 rows. With one: write every row
   to it as JSON lines; more than 1000 rows are exported by the tenant and downloaded as a stream. The file is
   written atomically, so a failure never leaves a partial file.

Return 0 when the query ran (any number of hits); failures raise and exit 1.
"""

import json
import logging
import os
import shutil
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cortex_sync.common.exceptions import ContentError, CortexSyncError
from cortex_sync.content.engine.content_type import ContentType
from cortex_sync.content.engine.files import (
    current_umask,
    find_item_file,
    not_found_hint,
    read_item_file,
    shown_path,
)
from cortex_sync.core.cortex_api.client import CortexClient

logger = logging.getLogger(__name__)

CONSOLE_ROWS = 50
DIRECT_ROWS_LIMIT = 1000  # the most rows the tenant returns without exporting them first
DEFAULT_TIMEOUT_SECONDS = 300
_POLL_SECONDS = 2.0
_MAX_COLUMNS = 8
_MAX_CELL = 40


def run_file_query(
    ct: ContentType,
    client: CortexClient,
    file: Path,
    timeframe: Mapping[str, int],
    range_text: str,
    *,
    directory: Path = Path(),
    output: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> int:
    """Run the XQL of ``file`` over ``timeframe`` (the API's ``from``/``to`` or ``relativeTime``, in milliseconds).

    A bare file name that is not in the current folder is taken from ``directory`` (the type's folder).
    ``range_text`` describes the range for the user. Return the exit code (0).
    """
    given, file = file, find_item_file(file, directory)
    if not file.exists():
        raise ContentError(f"{ct.noun.capitalize()} file not found: {given}{not_found_hint(given, directory)}")
    item = read_item_file(ct, file)
    query = item.content.get(ct.xql_field)
    if not isinstance(query, str) or not query.strip():
        raise ContentError(f"{shown_path(file)} has no {ct.xql_field}")

    print(f"{ct.noun.capitalize()}: {item.key} ({shown_path(file)})")
    print(f"Range: {range_text}")
    query_id = client.start_xql_query(query, timeframe)
    logger.info("Query started; waiting up to %ds for results", timeout)
    reply = _wait(client, query_id, None if output else DIRECT_ROWS_LIMIT, timeout)

    if reply["status"] == "PARTIAL_SUCCESS":
        logger.warning("The query only partly succeeded: %s", _errors(reply))
    hits = reply.get("number_of_results")
    hits = hits if isinstance(hits, int) else 0
    results = reply.get("results")
    results = results if isinstance(results, dict) else {}
    if output is None:
        capped = "+" if hits >= DIRECT_ROWS_LIMIT else ""
        print(f"Hits: {hits}{' or more' if capped else ''}")
        _print_table(_rows(results)[:CONSOLE_ROWS], shown_of=f"{hits}{capped}")
    else:
        print(f"Hits: {hits}")
        written = _write_output(client, results, output)
        print(f"Wrote {written} rows to {shown_path(output)}")
    return 0


def _wait(client: CortexClient, query_id: str, limit: int | None, timeout: float) -> dict[str, Any]:
    """Poll until the query is no longer pending. Raise on failure or when ``timeout`` passes."""
    started = time.monotonic()
    while True:
        reply = client.get_xql_results(query_id, limit)
        status = reply["status"]
        if status in ("SUCCESS", "PARTIAL_SUCCESS"):
            return reply
        if status != "PENDING":
            detail = _errors(reply)
            raise CortexSyncError(f"The query ended with status {status}" + (f": {detail}" if detail else ""))
        elapsed = time.monotonic() - started
        if elapsed >= timeout:
            raise CortexSyncError(f"The query is still running after {int(timeout)}s; rerun with a larger --timeout")
        time.sleep(min(_POLL_SECONDS, timeout - elapsed))


def _write_output(client: CortexClient, results: Mapping[str, Any], output: Path) -> int:
    """Write every row to ``output`` as JSON lines, through a temp file in the same folder. Return the row count."""
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=output.parent, prefix=f".{output.name}-", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            stream_id = results.get("stream_id")
            if isinstance(stream_id, str) and stream_id:
                logger.info("Downloading the exported results")
                written = client.download_xql_stream(stream_id, handle)
            else:
                rows = _rows(results)
                handle.writelines(json.dumps(row, ensure_ascii=False, default=str).encode() + b"\n" for row in rows)
                written = len(rows)
        tmp.chmod(0o666 & ~current_umask())
        tmp.replace(output)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return written


def _rows(results: Mapping[str, Any]) -> list[dict[str, Any]]:
    data = results.get("data")
    return [row for row in data if isinstance(row, dict)] if isinstance(data, list) else []


def _print_table(rows: list[dict[str, Any]], *, shown_of: str) -> None:
    """The rows as a table: the first row's columns (at most 8), cells cut to 40 characters, fitted to the terminal."""
    if not rows:
        return
    columns = list(rows[0])[:_MAX_COLUMNS]
    cells = [[_cell(row.get(column)) for column in columns] for row in rows]
    widths = [max(len(column), *(len(line[index]) for line in cells)) for index, column in enumerate(columns)]
    room = shutil.get_terminal_size().columns
    for line in [columns, *cells]:
        print("  ".join(cell.ljust(width) for cell, width in zip(line, widths, strict=True)).rstrip()[:room])
    hidden = len(rows[0]) - len(columns)
    print(f"(showing {len(rows)} of {shown_of}" + (f"; {hidden} more columns not shown)" if hidden else ")"))


def _cell(value: Any) -> str:  # noqa: ANN401 - any JSON value
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    text = " ".join(text.split())
    return text if len(text) <= _MAX_CELL else text[: _MAX_CELL - 3] + "..."


def _errors(reply: Mapping[str, Any]) -> str:
    """The server's per-tenant error messages as one line."""
    error = reply.get("error")
    if isinstance(error, dict):
        return "; ".join(str(message) for message in error.values() if message)
    return str(error) if error else ""
