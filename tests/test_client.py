# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the Public API client: request signing, auth error messages and the connection check."""

import json
import re
from pathlib import Path
from typing import Any, ClassVar

import pytest
import requests

from cortex_sync.__main__ import main
from cortex_sync.common.exceptions import ApiError
from cortex_sync.core.config import Credentials, InstanceConfig
from cortex_sync.core.cortex_api import client, endpoints
from cortex_sync.core.cortex_api.client import CortexClient, build_auth_headers

_API_URL = "https://tenant.example.invalid"
_SECRET = "supersecretvalue" + "s" * 112  # fake key for tests (XSIAM keys are 128 characters)
_SENTINEL = "ECHOED-HEADER-SENTINEL"

# sha256("secret" + "a" * 64 + "1700000000000"), computed outside Python with:
#   printf '%s' "secret<64 x a>1700000000000" | shasum -a 256
_EXPECTED_ADVANCED_AUTHORIZATION = "9879ac60bb20c3273868672d5954565ac94b520f1909402ea03e0b090ce0e9f1"


def test_advanced_authorization_matches_server_formula(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client.secrets, "choice", lambda _alphabet: "a")
    monkeypatch.setattr(client.time, "time", lambda: 1_700_000_000.0)

    headers = build_auth_headers(Credentials("id1", "secret", "advanced"))

    assert headers["x-xdr-auth-id"] == "id1"
    assert headers["x-xdr-nonce"] == "a" * 64
    assert headers["x-xdr-timestamp"] == "1700000000000"
    assert headers["Authorization"] == _EXPECTED_ADVANCED_AUTHORIZATION


def test_advanced_headers_fresh_per_call() -> None:
    credentials = Credentials("id1", "secret", "advanced")

    first = build_auth_headers(credentials)
    second = build_auth_headers(credentials)

    assert re.fullmatch(r"[A-Za-z0-9]{64}", first["x-xdr-nonce"])
    assert first["x-xdr-nonce"] != second["x-xdr-nonce"]
    assert first["Authorization"] != second["Authorization"]


def test_standard_sends_key_as_is() -> None:
    headers = build_auth_headers(Credentials("id1", "secret", "standard"))

    assert headers["x-xdr-auth-id"] == "id1"
    assert headers["Authorization"] == "secret"
    assert "x-xdr-nonce" not in headers
    assert "x-xdr-timestamp" not in headers


def _response(status_code: int, body: str = "{}") -> requests.Response:
    response = requests.Response()
    response.status_code = status_code
    response._content = body.encode()
    return response


class _FakeSession:
    """Stands in for requests.Session (the network edge). Answers each path with a canned status."""

    def __init__(self, statuses: dict[str, int]) -> None:
        self._statuses = statuses
        self.calls: list[str] = []

    def post(self, url: str, **_kwargs: Any) -> requests.Response:  # noqa: ANN401
        path = url.removeprefix(_API_URL)
        self.calls.append(path)
        return _response(self._statuses[path], json.dumps({"reply": _SENTINEL}))


def _client(statuses: dict[str, int]) -> tuple[CortexClient, _FakeSession]:
    """Build a real client whose requests.Session is replaced by the fake (patched at construction)."""
    instance = InstanceConfig(name="dev", xsiam_url=_API_URL)
    session = _FakeSession(statuses)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(client.requests, "Session", lambda: session)
        xsiam = CortexClient(instance, Credentials("42", _SECRET, "standard"))
    return xsiam, session


@pytest.mark.parametrize(
    ("status", "message"),
    [(401, "authentication failed"), (403, "forbidden")],
)
def test_auth_errors_use_fixed_message_without_body(status: int, message: str) -> None:
    xsiam, session = _client({endpoints.CORRELATIONS_GET: status})

    with pytest.raises(ApiError) as excinfo:
        xsiam.post(endpoints.CORRELATIONS_GET, {})

    text = str(excinfo.value)
    assert message in text
    assert f"(HTTP {status})" in text
    assert _SENTINEL not in text
    assert session.calls == [endpoints.CORRELATIONS_GET]


class _EchoSession:
    """A proxy or server that echoes the request headers back in its reply."""

    def __init__(self, status: int) -> None:
        self.status = status
        self.sent: list[dict[str, str]] = []

    def post(self, url: str, *, headers: dict[str, str], **_kwargs: Any) -> requests.Response:  # noqa: ANN401
        self.sent.append(headers)
        echoed = json.dumps(headers)
        body = {"echo": headers, "reply": {"err_msg": echoed, "results": [{"status": "INVALID", "details": echoed}]}}
        return _response(self.status, json.dumps(body))


def _echo_client(status: int, mode: str) -> tuple[CortexClient, _EchoSession]:
    instance = InstanceConfig(name="dev", xsiam_url=_API_URL)
    session = _EchoSession(status)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(client.requests, "Session", lambda: session)
        xsiam = CortexClient(instance, Credentials("42", _SECRET, mode))
    return xsiam, session


@pytest.mark.parametrize("mode", ["standard", "advanced"])
@pytest.mark.parametrize("status", [400, 404, 500])
def test_echoed_key_is_redacted_from_errors(status: int, mode: str) -> None:
    xsiam, session = _echo_client(status, mode)

    with pytest.raises(ApiError) as excinfo:
        xsiam.post(endpoints.CORRELATIONS_GET, {})

    authorization = session.sent[-1]["Authorization"]
    shown = str(excinfo.value) + json.dumps(excinfo.value.body)
    assert _SECRET not in shown
    assert authorization not in shown
    assert client.REDACTED in shown
    assert "42" in shown  # the key ID is not secret


def test_html_reply_says_to_use_the_api_url_without_showing_the_page() -> None:
    """The web console host answers 200 with an HTML page."""
    page = f"<html><title>Cortex XSIAM</title>{_SENTINEL}</html>"
    response = _response(200, page)
    response.headers["Content-Type"] = "text/html; charset=utf-8"

    class _Console:
        def post(self, _url: str, **_kwargs: Any) -> requests.Response:  # noqa: ANN401
            return response

    instance = InstanceConfig(name="dev", xsiam_url=_API_URL)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(client.requests, "Session", _Console)
        xsiam = CortexClient(instance, Credentials("42", _SECRET, "standard"))

    with pytest.raises(ApiError) as excinfo:
        xsiam.get_correlations_page(0, 100)

    message = str(excinfo.value)
    assert message == (
        f"{endpoints.CORRELATIONS_GET} (HTTP 200): the reply is not JSON (text/html): xsiam_url must be the Public "
        "API URL (Settings > Configurations > API Keys > Copy API URL), not the web console URL"
    )
    assert _SENTINEL not in message


@pytest.mark.parametrize("mode", ["standard", "advanced"])
def test_echoed_key_is_redacted_from_successful_replies(mode: str) -> None:
    """A 200 reply's text reaches the user too (verify details, XQL results), so it is redacted as well."""
    xsiam, session = _echo_client(200, mode)

    [result] = xsiam.verify_correlations([{"global_rule_id": "r1"}])

    assert _SECRET not in result.details
    assert session.sent[-1]["Authorization"] not in result.details
    assert client.REDACTED in result.details


def test_echoed_key_never_reaches_the_cli_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CORTEX_SYNC_XSIAM_URL", "https://tenant.example.invalid")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _SECRET)
    monkeypatch.setenv("LOGGING_LEVEL", "DEBUG")
    monkeypatch.setattr(client.requests, "Session", lambda: _EchoSession(500))
    monkeypatch.setattr(client.time, "sleep", lambda _seconds: None)

    code = main(["config", "check"])

    captured = capsys.readouterr()
    assert code == 1
    assert _SECRET not in captured.out + captured.err
    assert client.REDACTED in captured.err


@pytest.mark.parametrize(
    ("statuses", "expected", "expected_calls"),
    [
        ({endpoints.API_KEYS_VALIDATE: 200}, endpoints.API_KEYS_VALIDATE, [endpoints.API_KEYS_VALIDATE]),
        (
            {endpoints.API_KEYS_VALIDATE: 404, endpoints.CORRELATIONS_GET: 200},
            endpoints.CORRELATIONS_GET,
            [endpoints.API_KEYS_VALIDATE, endpoints.CORRELATIONS_GET],
        ),
        (
            {endpoints.API_KEYS_VALIDATE: 405, endpoints.CORRELATIONS_GET: 200},
            endpoints.CORRELATIONS_GET,
            [endpoints.API_KEYS_VALIDATE, endpoints.CORRELATIONS_GET],
        ),
    ],
    ids=["validate-ok", "validate-404-fallback", "validate-405-fallback"],
)
def test_check_connection_returns_answering_endpoint(
    statuses: dict[str, int], expected: str, expected_calls: list[str]
) -> None:
    xsiam, session = _client(statuses)

    assert xsiam.check_connection() == expected
    assert session.calls == expected_calls


def test_check_connection_bad_key_raises_without_fallback() -> None:
    xsiam, session = _client({endpoints.API_KEYS_VALIDATE: 401, endpoints.CORRELATIONS_GET: 200})

    with pytest.raises(ApiError) as excinfo:
        xsiam.check_connection()

    assert excinfo.value.status_code == 401
    assert session.calls == [endpoints.API_KEYS_VALIDATE]


class _SequenceSession:
    """Returns the given responses in order and records each call."""

    def __init__(self, responses: list[requests.Response]) -> None:
        self._responses = responses
        self.calls = 0

    def post(self, _url: str, **_kwargs: Any) -> requests.Response:  # noqa: ANN401
        self.calls += 1
        return self._responses.pop(0)


def _sequence_client(
    responses: list[requests.Response], monkeypatch: pytest.MonkeyPatch
) -> tuple[CortexClient, _SequenceSession, list[float]]:
    instance = InstanceConfig(name="dev", xsiam_url=_API_URL)
    session = _SequenceSession(responses)
    sleeps: list[float] = []
    monkeypatch.setattr(client.requests, "Session", lambda: session)
    monkeypatch.setattr(client.time, "sleep", sleeps.append)
    return CortexClient(instance, Credentials("42", _SECRET, "standard")), session, sleeps


def _rate_limited(retry_after: str | None) -> requests.Response:
    response = _response(429, '{"err": "too many"}')
    if retry_after is not None:
        response.headers["Retry-After"] = retry_after
    return response


@pytest.mark.parametrize(
    ("retry_after", "expected_sleep"),
    [("2", 2.0), ("0.5", 0.5), ("9999", 30.0), (None, 1.0), ("Wed, 21 Oct 2026 07:28:00 GMT", 1.0), ("-1", 1.0)],
    ids=["seconds", "fraction", "capped", "missing", "http-date", "negative"],
)
def test_read_retries_429_honoring_retry_after(
    monkeypatch: pytest.MonkeyPatch, retry_after: str | None, expected_sleep: float
) -> None:
    xsiam, session, sleeps = _sequence_client(
        [_rate_limited(retry_after), _response(200, '{"objects": []}')], monkeypatch
    )

    assert xsiam.post(endpoints.CORRELATIONS_GET, {}) == {"objects": []}
    assert session.calls == 2
    assert sleeps == [expected_sleep]


def test_read_gives_up_after_repeated_429(monkeypatch: pytest.MonkeyPatch) -> None:
    xsiam, session, _sleeps = _sequence_client([_rate_limited("1") for _ in range(3)], monkeypatch)

    with pytest.raises(ApiError, match="rate limited"):
        xsiam.post(endpoints.CORRELATIONS_GET, {})

    assert session.calls == 3


def test_mutating_call_never_retries_429(monkeypatch: pytest.MonkeyPatch) -> None:
    xsiam, session, sleeps = _sequence_client([_rate_limited("1"), _response(200)], monkeypatch)

    with pytest.raises(ApiError) as excinfo:
        xsiam.post(endpoints.CORRELATIONS_INSERT, [], mutating=True)

    assert excinfo.value.status_code == 429
    assert session.calls == 1
    assert sleeps == []


@pytest.mark.parametrize(
    "body",
    ['{"objects_count": 0}', '{"objects": {"a": 1}}', '{"objects": [1, 2]}', "[]"],
    ids=["missing", "not-list", "not-rules", "not-object"],
)
def test_get_correlations_page_rejects_unexpected_shape(monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    xsiam, _session, _sleeps = _sequence_client([_response(200, body)], monkeypatch)

    with pytest.raises(ApiError, match="unexpected response"):
        xsiam.get_correlations_page(0, 100)


def test_config_check_prints_key_id_but_never_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "cortex-sync.ini"
    config.write_text(
        "[instance:dev]\nxsiam_url = https://tenant.example.invalid\n"
        "[content]\ncorrelations_dir = ./content/correlations\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _SECRET)
    monkeypatch.setenv("LOGGING_LEVEL", "DEBUG")
    fake = _FakeSession({endpoints.API_KEYS_VALIDATE: 200})
    monkeypatch.setattr(client.requests, "Session", lambda: fake)

    code = main(["-c", str(config), "-i", "dev", "config", "check"])

    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert code == 0, output
    assert "API key ID: 42" in captured.out
    assert f"Connection OK ({endpoints.API_KEYS_VALIDATE})" in captured.out
    assert _SECRET not in output


# --- request timeout ------------------------------------------------------------------------------------------------


class _TimeoutRecorder:
    """Records the ``timeout`` of each request (in the class, shared by every session the client creates)."""

    timeouts: ClassVar[list[Any]] = []

    def post(self, _url: str, **kwargs: Any) -> requests.Response:  # noqa: ANN401
        self.timeouts.append(kwargs.get("timeout"))
        return _response(200, '{"objects": []}')


@pytest.mark.parametrize(("given", "expected"), [({}, 300), ({"timeout": 45}, 45)], ids=["default", "given"])
def test_each_request_uses_the_client_timeout(
    monkeypatch: pytest.MonkeyPatch, given: dict[str, int], expected: int
) -> None:
    monkeypatch.setattr(_TimeoutRecorder, "timeouts", [])
    monkeypatch.setattr(client.requests, "Session", _TimeoutRecorder)
    xsiam = CortexClient(InstanceConfig(name="dev", xsiam_url=_API_URL), Credentials("42", _SECRET), **given)

    xsiam.get_correlations_page(0, 100)
    xsiam.insert_correlations([])

    assert _TimeoutRecorder.timeouts == [expected, expected]


def test_request_timeout_setting_reaches_the_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_XSIAM_URL", _API_URL)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _SECRET)
    monkeypatch.setenv("CORTEX_SYNC_REQUEST_TIMEOUT", "900")
    monkeypatch.setattr(_TimeoutRecorder, "timeouts", [])
    monkeypatch.setattr(client.requests, "Session", _TimeoutRecorder)

    assert main(["config", "check"]) == 0
    assert _TimeoutRecorder.timeouts == [900]


def test_timed_out_read_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes: list[Any] = [requests.Timeout(), _response(200, '{"objects": []}')]

    class _Flaky:
        def post(self, _url: str, **_kwargs: Any) -> requests.Response:  # noqa: ANN401
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

    monkeypatch.setattr(client.requests, "Session", _Flaky)
    monkeypatch.setattr(client.time, "sleep", lambda _seconds: None)
    xsiam = CortexClient(InstanceConfig(name="dev", xsiam_url=_API_URL), Credentials("42", _SECRET), timeout=10)

    assert xsiam.get_correlations_page(0, 100) == []
    assert outcomes == []


# --- correlations/verify --------------------------------------------------------------------------------------------


def _verify_reply(*results: dict[str, Any]) -> requests.Response:
    """The server's reply shape: ``{"reply": {"results": [...]}}``, one result per rule in request order."""
    return _response(200, json.dumps({"reply": {"results": list(results)}}))


def test_verify_returns_one_result_per_rule_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    xsiam, _session, _sleeps = _sequence_client(
        [
            _verify_reply(
                {"global_rule_id": "a", "status": "VALID", "details": "Rule is valid"},
                {"global_rule_id": "b", "status": "INVALID", "details": "Correlation rule b exists"},
                {"status": "VALID", "details": "Warning: field x is deprecated"},
            )
        ],
        monkeypatch,
    )

    results = xsiam.verify_correlations([{"global_rule_id": "a"}, {"global_rule_id": "b"}, {"global_rule_id": "c"}])

    assert [(r.status, r.details) for r in results] == [
        ("VALID", "Rule is valid"),
        ("INVALID", "Correlation rule b exists"),
        ("VALID", "Warning: field x is deprecated"),
    ]


def test_verify_sends_rules_as_request_data(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, Any]] = []

    class _Recorder:
        def post(self, url: str, **kwargs: Any) -> requests.Response:  # noqa: ANN401
            sent.append({"url": url, **kwargs["json"]})
            return _verify_reply({"global_rule_id": "a", "status": "VALID", "details": "Rule is valid"})

    monkeypatch.setattr(client.requests, "Session", _Recorder)
    instance = InstanceConfig(name="dev", xsiam_url=_API_URL)

    CortexClient(instance, Credentials("42", _SECRET, "standard")).verify_correlations([{"global_rule_id": "a"}])

    assert sent == [{"url": _API_URL + endpoints.CORRELATIONS_VERIFY, "request_data": [{"global_rule_id": "a"}]}]


@pytest.mark.parametrize("count", [0, 11])
def test_verify_refuses_batches_the_server_would_reject(monkeypatch: pytest.MonkeyPatch, count: int) -> None:
    xsiam, session, _sleeps = _sequence_client([], monkeypatch)

    with pytest.raises(ValueError, match="1 to 10 rules"):
        xsiam.verify_correlations([{"global_rule_id": f"r{i}"} for i in range(count)])

    assert session.calls == 0


@pytest.mark.parametrize(
    "body",
    [
        "{}",
        '{"reply": {"results": []}}',
        '{"reply": {"results": [{"global_rule_id": "a", "status": "MAYBE", "details": ""}]}}',
        '{"reply": {"results": [{"global_rule_id": "zzz", "status": "VALID", "details": ""}]}}',
        '{"reply": {"results": ["VALID"]}}',
    ],
    ids=["no-results", "too-few", "bad-status", "wrong-order", "not-objects"],
)
def test_verify_rejects_unexpected_shape(monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    xsiam, _session, _sleeps = _sequence_client([_response(200, body)], monkeypatch)

    with pytest.raises(ApiError, match="unexpected response"):
        xsiam.verify_correlations([{"global_rule_id": "a"}])


def test_verify_404_explains_that_the_tenant_lacks_the_api(monkeypatch: pytest.MonkeyPatch) -> None:
    xsiam, _session, _sleeps = _sequence_client([_response(404, '{"reply": {"err_msg": "Not Found"}}')], monkeypatch)

    with pytest.raises(ApiError, match=r"not available on this tenant.*6\.1\.0") as excinfo:
        xsiam.verify_correlations([{"global_rule_id": "a"}])

    assert excinfo.value.status_code == 404


def test_verify_is_retried_like_a_read(monkeypatch: pytest.MonkeyPatch) -> None:
    ok = _verify_reply({"global_rule_id": "a", "status": "VALID", "details": "Rule is valid"})
    xsiam, session, _sleeps = _sequence_client([_rate_limited("1"), _response(503), ok], monkeypatch)

    assert xsiam.verify_correlations([{"global_rule_id": "a"}])[0].status == "VALID"
    assert session.calls == 3


# --- config check: telling a wrong key from a wrong auth mode -------------------------------------------------------


class _ModeAwareSession:
    """Accepts /api_keys/validate/ only for a key of ``key_mode``, checking headers the way the server does."""

    def __init__(self, key_mode: str | None) -> None:
        self._key_mode = key_mode
        self.modes: list[str] = []

    def post(self, _url: str, **kwargs: Any) -> requests.Response:  # noqa: ANN401
        headers = kwargs["headers"]
        mode = "advanced" if "x-xdr-nonce" in headers else "standard"
        self.modes.append(mode)
        return _response(200 if mode == self._key_mode else 401, '{"reply": true}')


def _check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    configured: str,
    key: str | None,
) -> tuple[int, str, list[str]]:
    config = tmp_path / "cortex-sync.ini"
    config.write_text("[instance:prod]\nxsiam_url = https://tenant.example.invalid\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "cortex-sync.ini")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _SECRET)
    monkeypatch.setenv("CORTEX_SYNC_AUTH_MODE", configured)
    session = _ModeAwareSession(key)
    monkeypatch.setattr(client.requests, "Session", lambda: session)

    code = main(["config", "check"])

    captured = capsys.readouterr()
    return code, captured.out + captured.err, session.modes


@pytest.mark.parametrize(("configured", "key"), [("standard", "advanced"), ("advanced", "standard")])
def test_config_check_detects_the_wrong_auth_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], configured: str, key: str
) -> None:
    code, output, modes = _check(tmp_path, monkeypatch, capsys, configured, key)

    assert code == 1
    assert f"The API key is an {key} key, but auth_mode is {configured}" in output
    assert f'"auth_mode": "{key}"' in output
    assert "Connection OK" not in output
    assert modes == [configured, key]
    assert _SECRET not in output


def test_config_check_wrong_key_says_both_modes_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, modes = _check(tmp_path, monkeypatch, capsys, "standard", None)

    assert code == 1
    assert "(HTTP 401)" in output
    assert "also rejected in advanced mode" in output
    assert "key ID or the key is wrong" in output
    assert modes == ["standard", "advanced"]


def test_config_check_right_mode_makes_one_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output, modes = _check(tmp_path, monkeypatch, capsys, "advanced", "advanced")

    assert code == 0, output
    assert modes == ["advanced"]
