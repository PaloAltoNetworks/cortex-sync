# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for ``correlations verify``: local checks, batching, the server's answers, the report and the exit code.

The tenant is a fake ``verify_correlations`` (the network edge); everything else is the real code on a temp folder.
"""

import json
import logging
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
import requests

from cortex_sync.__main__ import main
from cortex_sync.common.exceptions import ApiError, ContentError
from cortex_sync.content.correlations.files import to_yaml
from cortex_sync.content.correlations.verify import verify_rule_files
from cortex_sync.core.cortex_api import client as client_module
from cortex_sync.core.cortex_api import endpoints
from cortex_sync.core.cortex_api.client import VerifyResult

type Rule = dict[str, Any]
type Judge = Callable[[Mapping[str, Any]], VerifyResult]

_VALID = VerifyResult("VALID", "Rule is valid")


def _rule(global_rule_id: str, **overrides: Any) -> Rule:  # noqa: ANN401
    rule: Rule = {
        "global_rule_id": global_rule_id,
        "name": f"Rule {global_rule_id}",
        "severity": "SEV_040_HIGH",
        "xql_query": "dataset = xdr_data\n| filter event_type = 1\n",
        "is_enabled": True,
    }
    rule.update(overrides)
    return rule


def _write(directory: Path, *rules: Rule) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for rule in rules:
        path = directory / f"{rule['global_rule_id']}.yaml"
        path.write_text(to_yaml(rule), encoding="utf-8")
        paths.append(path)
    return paths


class FakeTenant:
    """Answers verify_correlations with ``judge`` per rule (valid by default) and records every call."""

    def __init__(self, judge: Judge | None = None, *, fail_call: int | None = None, status_code: int = 500) -> None:
        self.calls: list[list[Rule]] = []
        self._judge = judge or (lambda _rule: _VALID)
        self._fail_call = fail_call
        self._status_code = status_code
        self._lock = threading.Lock()

    def verify_correlations(self, rules: Sequence[Mapping[str, Any]]) -> list[VerifyResult]:
        assert 0 < len(rules) <= 10
        with self._lock:
            self.calls.append([dict(rule) for rule in rules])
            number = len(self.calls)
        if number == self._fail_call:
            raise ApiError("boom", endpoint=endpoints.CORRELATIONS_VERIFY, status_code=self._status_code)
        return [self._judge(rule) for rule in rules]

    @property
    def sent_ids(self) -> list[str]:
        return [rule["global_rule_id"] for call in self.calls for rule in call]


def _run(tenant: FakeTenant, directory: Path, files: Sequence[Path] = (), **kwargs: Any) -> int:  # noqa: ANN401
    return verify_rule_files(tenant, directory, files, **kwargs)


# --- choosing files -------------------------------------------------------------------------------------------------


def test_all_sends_every_rule_file_and_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path, _rule("b"), _rule("a"), _rule("c"))
    (tmp_path / "README.md").write_text("not a rule", encoding="utf-8")
    tenant = FakeTenant()

    code = _run(tenant, tmp_path)

    assert code == 0
    assert sorted(tenant.sent_ids) == ["a", "b", "c"]
    out = capsys.readouterr().out
    assert out.strip() == "Valid: 3 (0 with warnings), Invalid: 0"


def test_files_sends_only_the_named_files_once(tmp_path: Path) -> None:
    a, b, _c = _write(tmp_path, _rule("a"), _rule("b"), _rule("c"))
    tenant = FakeTenant()

    code = _run(tenant, tmp_path, [b, a, b, tmp_path / "." / "a.yaml"])

    assert code == 0
    assert tenant.sent_ids == ["b", "a"]


def test_files_outside_the_rules_folder_are_allowed(tmp_path: Path) -> None:
    (outside,) = _write(tmp_path / "elsewhere", _rule("x"))
    tenant = FakeTenant()

    assert _run(tenant, tmp_path / "rules", [outside]) == 0
    assert tenant.sent_ids == ["x"]


@pytest.mark.parametrize("folder", [".", "missing"])
def test_all_with_no_rule_files_succeeds_without_a_call(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, folder: str
) -> None:
    caplog.set_level(logging.INFO)
    tenant = FakeTenant()

    assert _run(tenant, tmp_path / folder) == 0
    assert tenant.calls == []
    assert "no changes to verify" in caplog.text


def test_server_fields_are_not_sent(tmp_path: Path) -> None:
    _write(tmp_path, _rule("a", rule_id=7, created_by="me", insert_time=1, modify_time=2, hits=3))
    tenant = FakeTenant()

    _run(tenant, tmp_path)

    assert tenant.calls == [[_rule("a")]]


# --- local checks ---------------------------------------------------------------------------------------------------


def test_bad_files_fail_locally_and_the_rest_are_still_sent(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path, _rule("good"))
    (tmp_path / "broken.yaml").write_text("name: [unclosed\n", encoding="utf-8")
    (tmp_path / "list.yaml").write_text("- a\n- b\n", encoding="utf-8")
    (tmp_path / "noid.yaml").write_text("name: x\n", encoding="utf-8")
    (tmp_path / "num.yaml").write_text("global_rule_id: 1234\nname: n\n", encoding="utf-8")
    tenant = FakeTenant()

    code = _run(tenant, tmp_path, [*sorted(tmp_path.glob("*.yaml")), tmp_path / "missing.yaml"])

    assert code == 1
    assert tenant.sent_ids == ["good"]
    out = capsys.readouterr().out
    for text in (
        "cannot be read as YAML",
        "does not hold a single rule",
        "has no global_rule_id",
        "quote it if it is a number",
        "file not found",
    ):
        assert text in out
    assert out.splitlines()[-1] == "Valid: 1 (0 with warnings), Invalid: 5"


def test_no_api_call_when_every_file_fails_locally(tmp_path: Path) -> None:
    (tmp_path / "broken.yaml").write_text("{", encoding="utf-8")
    tenant = FakeTenant()

    assert _run(tenant, tmp_path) == 1
    assert tenant.calls == []


def test_duplicate_global_rule_id_fails_the_second_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path, _rule("a"))
    (tmp_path / "copy.yaml").write_text(to_yaml(_rule("a", name="Other name")), encoding="utf-8")
    tenant = FakeTenant()

    code = _run(tenant, tmp_path)

    assert code == 1
    assert tenant.sent_ids == ["a"]
    out = capsys.readouterr().out
    assert "the same global_rule_id as" in out
    assert "if one is a copy" in out


def test_any_file_name_is_accepted_without_a_warning(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    (tmp_path / "renamed.yaml").write_text(to_yaml(_rule("original")), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        assert _run(FakeTenant(), tmp_path) == 0

    assert caplog.records == []


def test_ids_differing_only_in_case_fail(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "one.yaml").write_text(to_yaml(_rule("Okta", name="One")), encoding="utf-8")
    (tmp_path / "two.yaml").write_text(to_yaml(_rule("okta", name="Two")), encoding="utf-8")

    assert _run(FakeTenant(), tmp_path) == 1
    assert "differing only in case" in capsys.readouterr().out


def test_duplicate_name_across_batches_fails_locally(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rules = [_rule(f"r{i:02}") for i in range(12)]
    rules[11]["name"] = rules[0]["name"]  # would land in another batch, where the server cannot see the clash
    _write(tmp_path, *rules)
    tenant = FakeTenant()

    code = _run(tenant, tmp_path)

    assert code == 1
    assert "r11" not in tenant.sent_ids
    out = capsys.readouterr().out
    assert "name 'Rule r00' is also used by" in out


# --- batches and the server's answers -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("count", "batch_size", "expected"),
    [(1, 10, [1]), (10, 10, [10]), (11, 10, [10, 1]), (25, 10, [10, 10, 5]), (7, 3, [3, 3, 1]), (12, 100, [10, 2])],
)
def test_batches_never_exceed_the_server_limit(
    tmp_path: Path, count: int, batch_size: int, expected: list[int]
) -> None:
    _write(tmp_path, *(_rule(f"r{i:02}") for i in range(count)))
    tenant = FakeTenant()

    _run(tenant, tmp_path, batch_size=batch_size)

    assert [len(call) for call in tenant.calls] == expected


def test_parallel_calls_check_every_rule(tmp_path: Path) -> None:
    _write(tmp_path, *(_rule(f"r{i:03}") for i in range(95)))
    tenant = FakeTenant()

    assert _run(tenant, tmp_path, max_workers=5) == 0
    assert sorted(tenant.sent_ids) == [f"r{i:03}" for i in range(95)]


def test_invalid_rules_are_reported_with_the_server_reason(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path, _rule("good"), _rule("bad"))

    def judge(rule: Mapping[str, Any]) -> VerifyResult:
        if rule["global_rule_id"] == "bad":
            return VerifyResult("INVALID", "XQL error:\n  unknown dataset   foo")
        return _VALID

    code = _run(FakeTenant(judge), tmp_path)

    assert code == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["FILE", "GLOBAL_RULE_ID", "STATUS", "DETAILS"]
    assert "bad.yaml" in lines[1]
    assert lines[1].split()[1:3] == ["bad", "invalid"]
    assert lines[1].endswith("XQL error: unknown dataset foo")  # whitespace collapsed to one line
    assert not any("good" in line for line in lines)
    assert lines[-1] == "Valid: 1 (0 with warnings), Invalid: 1"


def test_warnings_are_shown_but_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path, _rule("a"))
    tenant = FakeTenant(lambda _rule: VerifyResult("VALID", "Warning: field x is deprecated; y is slow"))

    code = _run(tenant, tmp_path)

    assert code == 0
    out = capsys.readouterr().out
    assert "warning  field x is deprecated; y is slow" in out
    assert "Warning:" not in out
    assert out.splitlines()[-1] == "Valid: 1 (1 with warnings), Invalid: 0"


def test_a_failed_call_marks_its_rules_and_the_others_go_on(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path, *(_rule(f"r{i:02}") for i in range(15)))
    tenant = FakeTenant(fail_call=1)

    code = _run(tenant, tmp_path)

    assert code == 1
    assert len(tenant.calls) == 2
    out = capsys.readouterr().out
    assert out.count("  error  ") == 10
    assert out.splitlines()[-1] == "Valid: 5 (0 with warnings), Invalid: 0, Not checked (API error): 10"


@pytest.mark.parametrize("status_code", [401, 403, 404])
def test_auth_and_not_available_errors_stop_the_command(tmp_path: Path, status_code: int) -> None:
    _write(tmp_path, _rule("a"))

    with pytest.raises(ApiError) as excinfo:
        _run(FakeTenant(fail_call=1, status_code=status_code), tmp_path)

    assert excinfo.value.status_code == status_code


def test_nothing_is_written(tmp_path: Path) -> None:
    _write(tmp_path, _rule("a"), _rule("b"))
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}

    _run(FakeTenant(lambda _rule: VerifyResult("INVALID", "no")), tmp_path)

    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


# --- through the command line, with the real client and a fake HTTP session -----------------------------------------


class _FakeHttp:
    """Answers correlations/verify the way the server does: INVALID for rules named 'bad', VALID otherwise."""

    def __init__(self) -> None:
        self.urls: list[str] = []

    def post(self, url: str, **kwargs: Any) -> requests.Response:  # noqa: ANN401
        self.urls.append(url)
        results = [
            {"global_rule_id": rule["global_rule_id"], "status": "INVALID", "details": "Correlation rule bad exists"}
            if rule["name"] == "bad"
            else {"global_rule_id": rule["global_rule_id"], "status": "VALID", "details": "Rule is valid"}
            for rule in kwargs["json"]["request_data"]
        ]
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"reply": {"results": results}}).encode()
        return response


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, _FakeHttp]:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "k" * 128)
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "cortex-sync.ini")
    (tmp_path / "cortex-sync.ini").write_text(
        "[instance:prod]\nxsiam_url = https://tenant.example.invalid\n", encoding="utf-8"
    )
    http = _FakeHttp()
    monkeypatch.setattr(client_module.requests, "Session", lambda: http)
    return tmp_path / "correlations", http


def test_cli_verify_all_passes(project: tuple[Path, _FakeHttp], capsys: pytest.CaptureFixture[str]) -> None:
    rules_dir, http = project
    _write(rules_dir, _rule("a"), _rule("b"))

    code = main(["correlations", "verify", "--all"])

    assert code == 0, capsys.readouterr()
    assert http.urls == ["https://tenant.example.invalid" + endpoints.CORRELATIONS_VERIFY]


def test_cli_verify_file_fails_with_exit_1(project: tuple[Path, _FakeHttp], capsys: pytest.CaptureFixture[str]) -> None:
    rules_dir, _http = project
    _write(rules_dir, _rule("a"), _rule("x", name="bad"))

    code = main(["correlations", "verify", "-f", "correlations/x.yaml"])

    out = capsys.readouterr().out
    assert code == 1
    assert "correlations/x.yaml" in out
    assert "Correlation rule bad exists" in out


# --- -a and bare file names -------------------------------------------------------------------------------------------


def test_cli_verify_short_all(project: tuple[Path, _FakeHttp], capsys: pytest.CaptureFixture[str]) -> None:
    rules_dir, http = project
    _write(rules_dir, _rule("a"))

    assert main(["correlations", "verify", "-a"]) == 0, capsys.readouterr()
    assert len(http.urls) == 1


def test_cli_verify_bare_name_is_taken_from_the_rules_folder(
    project: tuple[Path, _FakeHttp], capsys: pytest.CaptureFixture[str]
) -> None:
    rules_dir, http = project
    _write(rules_dir, _rule("a"), _rule("x", name="bad"))

    code = main(["correlations", "verify", "-f", "x.yaml", "-f", "a.yaml"])

    out = capsys.readouterr().out
    assert code == 1
    assert "correlations/x.yaml" in out
    assert "Valid: 1 (0 with warnings), Invalid: 1" in out
    assert len(http.urls) == 1


def test_cli_verify_bare_name_in_the_current_folder_wins(
    project: tuple[Path, _FakeHttp], capsys: pytest.CaptureFixture[str]
) -> None:
    rules_dir, _http = project
    _write(rules_dir, _rule("x", name="bad"))
    _write(rules_dir.parent, _rule("x"))  # ./x.yaml, valid

    assert main(["correlations", "verify", "-f", "x.yaml"]) == 0, capsys.readouterr()


def test_cli_verify_same_file_by_bare_name_and_path_is_checked_once(
    project: tuple[Path, _FakeHttp], capsys: pytest.CaptureFixture[str]
) -> None:
    rules_dir, _http = project
    _write(rules_dir, _rule("a"))

    code = main(["correlations", "verify", "-f", "a.yaml", "-f", "correlations/a.yaml"])

    assert code == 0
    assert "Valid: 1 (0 with warnings), Invalid: 0" in capsys.readouterr().out


def test_cli_verify_missing_names_both_places_for_a_bare_name_only(
    project: tuple[Path, _FakeHttp], capsys: pytest.CaptureFixture[str]
) -> None:
    rules_dir, http = project
    rules_dir.mkdir()

    code = main(["correlations", "verify", "-f", "nope.yaml", "-f", "sub/gone.yaml"])

    out = capsys.readouterr().out
    assert code == 1
    assert "file not found (not in the current folder or in correlations)" in out
    assert "sub/gone.yaml" in out
    assert out.count("not in the current folder") == 1
    assert http.urls == []
