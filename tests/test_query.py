# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``correlations test``: running a rule's XQL, polling, the console table, the output file and errors.

The tenant is a fake HTTP session that answers the XQL Public API the way the server does; the real client, query
code and CLI run on top of it.
"""

import io
import json
from pathlib import Path
from typing import Any

import pytest
import requests

from cortex_sync.__main__ import main
from cortex_sync.common.exceptions import ApiError, ContentError, CortexSyncError
from cortex_sync.content.correlations import query as query_module
from cortex_sync.content.correlations.files import to_yaml
from cortex_sync.content.correlations.query import run_rule_query
from cortex_sync.core.config import Credentials, InstanceConfig
from cortex_sync.core.cortex_api import client as client_module
from cortex_sync.core.cortex_api import endpoints
from cortex_sync.core.cortex_api.client import CortexClient

_API_URL = "https://tenant.example.invalid"
_RANGE = {"from": 1_788_220_800_000, "to": 1_788_307_200_000}  # 2026-09-01 .. 2026-09-02 UTC
_RANGE_TEXT = "2026-09-01T00:00:00Z .. 2026-09-02T00:00:00Z"
_QUERY = "dataset = xdr_data\n| filter event_type = 1\n"


def _response(status: int, body: Any = None, *, raw: bytes | None = None) -> requests.Response:  # noqa: ANN401
    response = requests.Response()
    response.status_code = status
    if raw is not None:
        response.raw = io.BytesIO(raw)  # read in chunks by iter_content, like a streamed download
    else:
        response._content = json.dumps(body).encode()
    return response


class FakeTenant:
    """Answers start / get results / stream like the XQL Public API, from a list of rows.

    ``pending`` polls answer PENDING first. Up to 1000 rows (or ``limit``) come back as ``data``; more than 1000 with
    no limit come back as a ``stream_id`` (the server exported them). ``start_status`` / ``final`` inject failures.
    """

    def __init__(
        self,
        rows: list[dict[str, Any]],
        *,
        pending: int = 0,
        final: dict[str, Any] | None = None,
        start_status: int = 200,
        start_body: Any = None,  # noqa: ANN401
        stream_status: int = 200,
    ) -> None:
        self.rows = rows
        self.pending = pending
        self.final = final
        self.start_status = start_status
        self.start_body = start_body
        self.stream_status = stream_status
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def post(self, url: str, **kwargs: Any) -> requests.Response:  # noqa: ANN401
        path = url.removeprefix(_API_URL)
        data = kwargs["json"]["request_data"]
        self.calls.append((path, data))
        if path == endpoints.XQL_START_QUERY:
            if self.start_status != 200:
                return _response(self.start_status, self.start_body)
            return _response(200, {"reply": "query-1"})
        if path == endpoints.XQL_GET_RESULTS:
            if self.pending:
                self.pending -= 1
                return _response(200, {"reply": {"status": "PENDING"}})
            if self.final is not None:
                return _response(200, {"reply": self.final})
            limit = data.get("limit")
            count = min(len(self.rows), limit) if limit else len(self.rows)
            results: dict[str, Any] = (
                {"stream_id": "stream-1"} if count > 1000 and not limit else {"data": self.rows[:count]}
            )
            reply = {
                "status": "SUCCESS",
                "number_of_results": count,
                "query_cost_charged": {"tenant-1": 0.25},  # the server sends it; we don't show it
                "results": results,
            }
            return _response(200, {"reply": reply})
        if path == endpoints.XQL_GET_RESULTS_STREAM:
            if self.stream_status != 200:
                return _response(self.stream_status, {"reply": {"err_msg": "stream expired"}})
            lines = b"".join(json.dumps(row).encode() + b"\n" for row in self.rows)
            return _response(200, raw=lines)
        raise AssertionError(f"unexpected call {path}")

    def paths(self) -> list[str]:
        return [path for path, _data in self.calls]


@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Make polling instant: sleep advances a fake clock instead of waiting (the client shares the time module)."""
    clock = [0.0]
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    monkeypatch.setattr(query_module.time, "sleep", sleep)
    monkeypatch.setattr(query_module.time, "monotonic", lambda: clock[0])
    return slept


def _client(tenant: FakeTenant, monkeypatch: pytest.MonkeyPatch) -> CortexClient:
    monkeypatch.setattr(client_module.requests, "Session", lambda: tenant)
    instance = InstanceConfig(name="prod", xsiam_url=_API_URL)
    return CortexClient(instance, Credentials("1", "k" * 128, "standard"))


def _rule_file(tmp_path: Path, **overrides: Any) -> Path:  # noqa: ANN401
    rule = {"global_rule_id": "okta_mfa", "name": "Okta MFA", "xql_query": _QUERY, **overrides}
    path = tmp_path / "okta_mfa.yaml"
    path.write_text(to_yaml(rule), encoding="utf-8")
    return path


def _rows(count: int) -> list[dict[str, Any]]:
    return [
        {"_time": f"2026-09-01T00:00:{i % 60:02}Z", "user": f"user{i}", "src_ip": f"10.0.0.{i % 250}"}
        for i in range(count)
    ]


def _run(
    tenant: FakeTenant,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timeframe: dict[str, int] = _RANGE,
    range_text: str = _RANGE_TEXT,
    **kwargs: Any,  # noqa: ANN401
) -> int:
    return run_rule_query(_client(tenant, monkeypatch), _rule_file(tmp_path), timeframe, range_text, **kwargs)


# --- the request ----------------------------------------------------------------------------------------------------


def test_sends_the_rule_query_read_only_over_the_range(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    tenant = FakeTenant(_rows(3))

    _run(tenant, tmp_path, monkeypatch)

    path, start = tenant.calls[0]
    assert path == endpoints.XQL_START_QUERY
    assert start == {
        "query": _QUERY,
        "timeframe": {"from": 1_788_220_800_000, "to": 1_788_307_200_000},
        "read_only_mode": True,
    }
    assert tenant.calls[1] == (
        endpoints.XQL_GET_RESULTS,
        {"query_id": "query-1", "pending_flag": True, "format": "json", "limit": 1000},
    )


def test_relative_time_sends_relative_millis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    tenant = FakeTenant(_rows(1))

    _run(tenant, tmp_path, monkeypatch, {"relativeTime": 600_000}, "last 10m")

    assert tenant.calls[0][1]["timeframe"] == {"relativeTime": 600_000}
    assert "Range: last 10m" in capsys.readouterr().out


def test_a_file_without_xql_query_stops_before_any_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tenant = FakeTenant([])
    path = _rule_file(tmp_path, xql_query="  ")

    with pytest.raises(ContentError, match="has no xql_query"):
        run_rule_query(_client(tenant, monkeypatch), path, _RANGE, _RANGE_TEXT)

    assert tenant.calls == []


def test_a_missing_file_stops_before_any_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tenant = FakeTenant([])

    with pytest.raises(ContentError, match="Rule file not found"):
        run_rule_query(_client(tenant, monkeypatch), tmp_path / "nope.yaml", _RANGE, _RANGE_TEXT)

    assert tenant.calls == []


def test_a_bare_file_name_is_taken_from_the_rules_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sleep: list[float], capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    rules = tmp_path / "rules"
    rules.mkdir()
    _rule_file(rules)
    tenant = FakeTenant(_rows(1))

    run_rule_query(_client(tenant, monkeypatch), Path("okta_mfa.yaml"), _RANGE, _RANGE_TEXT, directory=rules)

    assert "Rule: okta_mfa (rules/okta_mfa.yaml)" in capsys.readouterr().out
    assert tenant.calls[0][1]["query"] == _QUERY


def test_a_missing_bare_name_says_where_it_was_looked_for(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    tenant = FakeTenant([])

    with pytest.raises(
        ContentError, match=r"^Rule file not found: nope.yaml \(not in the current folder or in rules\)$"
    ):
        run_rule_query(
            _client(tenant, monkeypatch), Path("nope.yaml"), _RANGE, _RANGE_TEXT, directory=tmp_path / "rules"
        )

    assert tenant.calls == []


# --- console output -------------------------------------------------------------------------------------------------


def test_console_shows_the_count_and_the_first_50_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    code = _run(FakeTenant(_rows(120)), tmp_path, monkeypatch)

    out = capsys.readouterr().out.splitlines()
    assert code == 0
    assert out[0].startswith("Rule: okta_mfa (")
    assert out[1] == "Range: 2026-09-01T00:00:00Z .. 2026-09-02T00:00:00Z"
    assert out[2] == "Hits: 120"
    assert out[3].split() == ["_time", "user", "src_ip"]
    assert sum(1 for line in out if line.startswith("2026-09-01")) == 50
    assert out[-1] == "(showing 50 of 120)"


def test_console_with_no_hits_prints_no_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    assert _run(FakeTenant([]), tmp_path, monkeypatch) == 0

    out = capsys.readouterr().out.splitlines()
    assert out[-1] == "Hits: 0"


def test_console_says_or_more_when_the_count_is_capped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    tenant = FakeTenant(_rows(1500))

    _run(tenant, tmp_path, monkeypatch)

    out = capsys.readouterr().out
    assert "Hits: 1000 or more" in out
    assert "(showing 50 of 1000+)" in out
    assert endpoints.XQL_GET_RESULTS_STREAM not in tenant.paths()  # never exports for the console


def test_console_limits_columns_and_cell_width(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    monkeypatch.setenv("COLUMNS", "300")
    row = {f"col{i}": "x" * 100 if i == 0 else {"nested": i} for i in range(10)}

    _run(FakeTenant([row]), tmp_path, monkeypatch)

    out = capsys.readouterr().out.splitlines()
    header, line = out[3], out[4]
    assert header.split() == [f"col{i}" for i in range(8)]
    assert line.startswith("x" * 37 + "...")
    assert '{"nested": 1}' in line
    assert out[-1] == "(showing 1 of 1; 2 more columns not shown)"


# --- output file ----------------------------------------------------------------------------------------------------


def test_output_file_gets_every_row_as_json_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    rows = _rows(30)
    tenant = FakeTenant(rows)
    output = tmp_path / "out" / "hits.jsonl"

    code = _run(tenant, tmp_path, monkeypatch, output=output)

    assert code == 0
    assert [json.loads(line) for line in output.read_text().splitlines()] == rows
    assert "limit" not in tenant.calls[1][1]
    out = capsys.readouterr().out
    assert "Hits: 30" in out
    assert "Wrote 30 rows to" in out
    assert "_time" not in out  # no table when writing a file


def test_output_file_downloads_the_stream_for_large_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    rows = _rows(2500)
    tenant = FakeTenant(rows, pending=3)  # PENDING while the server exports
    output = tmp_path / "hits.jsonl"

    _run(tenant, tmp_path, monkeypatch, output=output)

    assert tenant.paths()[-1] == endpoints.XQL_GET_RESULTS_STREAM
    assert tenant.calls[-1][1] == {"stream_id": "stream-1", "is_gzip_compressed": False}
    lines = output.read_text().splitlines()
    assert len(lines) == 2500
    assert json.loads(lines[-1]) == rows[-1]
    assert "Wrote 2500 rows" in capsys.readouterr().out


def test_a_failed_download_leaves_no_file_and_keeps_an_old_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    output = tmp_path / "hits.jsonl"
    output.write_text("old\n", encoding="utf-8")

    with pytest.raises(ApiError, match="stream expired"):
        _run(FakeTenant(_rows(2000), stream_status=500), tmp_path, monkeypatch, output=output)

    assert output.read_text() == "old\n"
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_the_stream_download_is_not_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    tenant = FakeTenant(_rows(2000), stream_status=503)

    with pytest.raises(ApiError):
        _run(tenant, tmp_path, monkeypatch, output=tmp_path / "hits.jsonl")

    assert tenant.paths().count(endpoints.XQL_GET_RESULTS_STREAM) == 1


# --- waiting --------------------------------------------------------------------------------------------------------


def test_polls_until_the_results_are_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]
) -> None:
    tenant = FakeTenant(_rows(2), pending=4)

    assert _run(tenant, tmp_path, monkeypatch) == 0

    assert tenant.paths().count(endpoints.XQL_GET_RESULTS) == 5
    assert no_sleep == [2.0] * 4


def test_gives_up_after_the_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sleep: list[float]) -> None:
    tenant = FakeTenant(_rows(2), pending=10_000)

    with pytest.raises(CortexSyncError, match=r"still running after 10s; rerun with a larger --timeout"):
        _run(tenant, tmp_path, monkeypatch, timeout=10)

    assert sum(no_sleep) == pytest.approx(10)


# --- errors ---------------------------------------------------------------------------------------------------------


def test_syntax_error_shows_line_column_and_message(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    parse_err = {"line": 2, "column": 7, "text": "fliter", "message": "unknown stage 'fliter'"}
    body = {
        "reply": {
            "err_code": 500,
            "err_msg": "XQL error",
            "err_extra": {"err_msg": "bad query syntax", "parse_err": parse_err},
        }
    }
    tenant = FakeTenant([], start_status=500, start_body=body)

    with pytest.raises(ApiError, match=r"XQL syntax error at line 2, column 7: unknown stage 'fliter'"):
        _run(tenant, tmp_path, monkeypatch)

    assert tenant.paths() == [endpoints.XQL_START_QUERY]  # never retried: each start is charged


def test_start_is_not_retried_after_a_server_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tenant = FakeTenant([], start_status=503, start_body={"reply": {"err_msg": "busy"}})

    with pytest.raises(ApiError, match="busy"):
        _run(tenant, tmp_path, monkeypatch)

    assert tenant.paths() == [endpoints.XQL_START_QUERY]


@pytest.mark.parametrize(
    ("final", "message"),
    [
        ({"status": "FAIL", "error": {"t1": "Dataset foo not found"}}, "status FAIL: Dataset foo not found"),
        ({"status": "TIMEOUT", "error": {"t1": "took too long"}}, "status TIMEOUT: took too long"),
        ({"status": "CANCELLED"}, "status CANCELLED"),
    ],
)
def test_a_failed_query_raises_with_the_server_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_sleep: list[float], final: dict[str, Any], message: str
) -> None:
    with pytest.raises(CortexSyncError, match=message):
        _run(FakeTenant([], final=final), tmp_path, monkeypatch)


def test_partial_success_warns_and_still_shows_rows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    no_sleep: list[float],
) -> None:
    final = {
        "status": "PARTIAL_SUCCESS",
        "error": {"t1": "one chunk failed"},
        "number_of_results": 1,
        "results": {"data": [{"user": "alice"}]},
    }

    assert _run(FakeTenant([], final=final), tmp_path, monkeypatch) == 0

    assert "only partly succeeded: one chunk failed" in caplog.text
    assert "alice" in capsys.readouterr().out


# --- through the command line ---------------------------------------------------------------------------------------


def test_cli_runs_the_query_and_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_sleep: list[float]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "1")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "k" * 128)
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "cortex-sync.ini")
    (tmp_path / "cortex-sync.ini").write_text(
        "[instance:prod]\nxsiam_url = https://tenant.example.invalid\n", encoding="utf-8"
    )
    _rule_file(tmp_path)
    monkeypatch.setattr(client_module.requests, "Session", lambda: FakeTenant(_rows(2)))

    code = main(["correlations", "test", "-f", "okta_mfa.yaml", "--relative-time", "1h", "-o", "hits.jsonl"])

    assert code == 0, capsys.readouterr()
    assert len((tmp_path / "hits.jsonl").read_text().splitlines()) == 2


@pytest.mark.parametrize("flag", ["-f", "--file"])
def test_cli_takes_a_bare_file_name_from_the_rules_folder(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    no_sleep: list[float],
    flag: str,
) -> None:
    """``okta_mfa.yaml`` is not in the current folder, so it is taken from correlations_dir."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "1")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "k" * 128)
    (tmp_path / "cortex-sync.ini").write_text(
        "[instance:prod]\nxsiam_url = https://tenant.example.invalid\n[content]\ncorrelations_dir = rules\n",
        encoding="utf-8",
    )
    (tmp_path / "rules").mkdir()
    _rule_file(tmp_path / "rules")
    tenant = FakeTenant(_rows(1))
    monkeypatch.setattr(client_module.requests, "Session", lambda: tenant)

    code = main(["correlations", "test", flag, "okta_mfa.yaml", "--relative-time", "1h"])

    out = capsys.readouterr().out
    assert code == 0, out
    assert "Rule: okta_mfa (rules/okta_mfa.yaml)" in out
    assert tenant.calls[0][1]["query"] == _QUERY
