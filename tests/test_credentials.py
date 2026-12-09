# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the API key checks done before any call: the tenant answers a malformed key with a bare HTTP 401, so
cortex-sync catches what it can locally and says exactly what is wrong, without ever printing the key."""

import json
from pathlib import Path

import pytest

from cortex_sync.__main__ import main
from cortex_sync.common.exceptions import ConfigError
from cortex_sync.core.config import load_config

_GOOD_KEY = "Ab3" * 42 + "Cd"  # 128 letters and digits, like every XSIAM key


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name in ("CORTEX_SYNC_API_KEY_ID", "CORTEX_SYNC_API_KEY", "CORTEX_SYNC_AUTH_MODE", "CORTEX_SYNC_INSTANCE"):
        monkeypatch.delenv(name, raising=False)


def _config_with_file(tmp_path: Path, api_key_id: object, api_key: str) -> Path:
    credentials = tmp_path / "api.json"
    credentials.write_text(json.dumps({"api_key_id": api_key_id, "api_key": api_key}), encoding="utf-8")
    credentials.chmod(0o600)
    config = tmp_path / "cortex-sync.ini"
    config.write_text(
        "[credentials]\ncredentials_file = api.json\n[instance:prod]\nxsiam_url = https://t.example.invalid\n",
        encoding="utf-8",
    )
    return config


@pytest.mark.parametrize("api_key_id", ["1", 1, " 42 "], ids=["string", "number", "padded"])
def test_a_well_formed_key_loads(tmp_path: Path, api_key_id: object) -> None:
    config = load_config(_config_with_file(tmp_path, api_key_id, _GOOD_KEY), None)

    assert config.credentials.api_key == _GOOD_KEY
    assert config.credentials.api_key_id == str(api_key_id).strip()


@pytest.mark.parametrize(
    ("api_key", "message"),
    [
        (_GOOD_KEY + "x", "it has 129 characters, but XSIAM keys have exactly 128"),
        (_GOOD_KEY[:-1], "it has 127 characters, but XSIAM keys have exactly 128"),
        (_GOOD_KEY[:64], "it has 64 characters"),
        (_GOOD_KEY[:10] + "-" + _GOOD_KEY[11:], "character 11 is not one"),
        (_GOOD_KEY[:5] + "\u200b" + _GOOD_KEY[6:], "character 6 is not one"),  # zero-width space from a copy-paste
    ],
    ids=["one-extra", "one-short", "half", "dash", "zero-width-space"],
)
def test_a_malformed_key_is_rejected_before_any_call(tmp_path: Path, api_key: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message) as excinfo:
        load_config(_config_with_file(tmp_path, "1", api_key), None)

    assert "api.json" in str(excinfo.value)
    assert api_key not in str(excinfo.value)
    assert _GOOD_KEY[:20] not in str(excinfo.value)


@pytest.mark.parametrize("api_key_id", ["abc", "1a", "-1", "1.5"])
def test_a_key_id_that_is_not_a_whole_number_is_rejected(tmp_path: Path, api_key_id: str) -> None:
    with pytest.raises(ConfigError, match="must be a whole number"):
        load_config(_config_with_file(tmp_path, api_key_id, _GOOD_KEY), None)


def test_environment_keys_are_checked_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "cortex-sync.ini"
    config.write_text("[instance:prod]\nxsiam_url = https://t.example.invalid\n", encoding="utf-8")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "7")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "short")

    with pytest.raises(ConfigError, match=r"from CORTEX_SYNC_API_KEY_ID/CORTEX_SYNC_API_KEY: it has 5 characters"):
        load_config(config, None)


def test_config_check_reports_the_length_without_calling_the_tenant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _config_with_file(tmp_path, "1", _GOOD_KEY + "Z")

    code = main(["config", "check"])

    captured = capsys.readouterr()
    assert code == 1
    assert "it has 129 characters, but XSIAM keys have exactly 128" in captured.err
    assert "Instance:" not in captured.out  # stopped before printing settings or making a call
    assert _GOOD_KEY not in captured.out + captured.err
