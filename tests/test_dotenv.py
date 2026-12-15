# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the optional .env file in the current directory: what it sets, what wins over it, and safety."""

import logging
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from cortex_sync.__main__ import main
from cortex_sync.content.correlations import commands as correlations
from cortex_sync.core.config import AppConfig

_CONFIG = (
    "[instance:dev]\nxsiam_url = https://dev.example.invalid\n"
    "[instance:prod]\nxsiam_url = https://prod.example.invalid\n"
    "[content]\ncorrelations_dir = ./content/correlations\n"
)
_DOTENV_KEY = "fromdotenv" + "d" * 118
_PIPELINE_KEY = "frompipeline" + "p" * 116


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Empty working directory with a two-instance config (conftest removes every CORTEX_SYNC_* variable).

    load_dotenv writes straight into os.environ, which monkeypatch does not track, so restore it by hand.
    """
    saved = dict(os.environ)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "cortex-sync.ini").write_text(_CONFIG, encoding="utf-8")
    yield
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture
def pushed(monkeypatch: pytest.MonkeyPatch) -> list[AppConfig]:
    calls: list[AppConfig] = []
    monkeypatch.setattr(correlations, "push", lambda config, **_kwargs: calls.append(config))
    return calls


def _write_env(directory: Path, text: str, mode: int = 0o600) -> Path:
    env_file = directory / ".env"
    env_file.write_text(text, encoding="utf-8")
    env_file.chmod(mode)
    return env_file


_KEYS = "CORTEX_SYNC_API_KEY_ID=7\nCORTEX_SYNC_API_KEY=" + _DOTENV_KEY + "\n"


def test_env_file_supplies_credentials_and_config_file(tmp_path: Path, pushed: list[AppConfig]) -> None:
    _write_env(tmp_path, _KEYS + "CORTEX_SYNC_AUTH_MODE=advanced\nCORTEX_SYNC_CONFIG=cortex-sync.ini\n")

    assert main(["correlations", "push", "-i", "prod"]) == 0

    [config] = pushed
    assert config.config_path == Path("cortex-sync.ini")
    assert config.instance.name == "prod"
    assert config.credentials.api_key_id == "7"
    assert config.credentials.api_key == _DOTENV_KEY
    assert config.credentials.auth_mode == "advanced"


def test_real_environment_wins_over_env_file(
    tmp_path: Path, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_env(tmp_path, _KEYS + "CORTEX_SYNC_CONFIG=cortex-sync.ini\n")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "99")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _PIPELINE_KEY)

    assert main(["-c", "cortex-sync.ini", "correlations", "push", "-i", "dev"]) == 0

    [config] = pushed
    assert config.credentials.api_key_id == "99"
    assert config.credentials.api_key == _PIPELINE_KEY


def test_no_env_file_is_fine(pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "1")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _PIPELINE_KEY)

    assert main(["-c", "cortex-sync.ini", "correlations", "push", "-i", "dev"]) == 0

    assert len(pushed) == 1


def test_env_file_only_read_from_current_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A .env in a parent folder is ignored: python-dotenv's default upward search is not used."""
    _write_env(tmp_path, _KEYS)
    child = tmp_path / "child"
    child.mkdir()
    (child / "cortex-sync.ini").write_text(_CONFIG, encoding="utf-8")
    monkeypatch.chdir(child)

    assert main(["-c", "cortex-sync.ini", "correlations", "push", "-i", "dev"]) == 1

    assert "No API key for instance 'dev'" in capsys.readouterr().err


def test_help_does_not_read_env_file(tmp_path: Path) -> None:
    _write_env(tmp_path, "CORTEX_SYNC_CONFIG=cortex-sync.ini\n")

    assert main(["--help"]) == 0

    assert "CORTEX_SYNC_CONFIG" not in os.environ


# setup_logging() replaces the root handlers with one that writes to stderr, so log output is read from capsys.


def test_logging_level_from_env_file(
    tmp_path: Path, pushed: list[AppConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    env_file = _write_env(tmp_path, _KEYS + "LOGGING_LEVEL=DEBUG\n")

    assert main(["-c", "cortex-sync.ini", "correlations", "push", "-i", "dev"]) == 0

    assert logging.getLogger().level == logging.DEBUG
    assert f"DEBUG | Loaded environment from {env_file}" in capsys.readouterr().err


def test_env_file_values_never_logged(
    tmp_path: Path, pushed: list[AppConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    _write_env(tmp_path, _KEYS + "LOGGING_LEVEL=DEBUG\n", mode=0o644)

    main(["-c", "cortex-sync.ini", "correlations", "push", "-i", "dev"])

    captured = capsys.readouterr()
    assert "Loaded environment from" in captured.err  # proves debug output was produced and checked
    assert _DOTENV_KEY not in captured.out + captured.err


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX only")
def test_env_file_readable_by_others_warns(
    tmp_path: Path, pushed: list[AppConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    env_file = _write_env(tmp_path, _KEYS, mode=0o644)

    assert main(["-c", "cortex-sync.ini", "correlations", "push", "-i", "dev"]) == 0

    assert f"WARNING | Environment file {env_file} is readable by other users" in (capsys.readouterr().err)


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX only")
def test_private_env_file_does_not_warn(
    tmp_path: Path, pushed: list[AppConfig], capsys: pytest.CaptureFixture[str]
) -> None:
    _write_env(tmp_path, _KEYS + "LOGGING_LEVEL=DEBUG\n", mode=0o600)

    assert main(["-c", "cortex-sync.ini", "correlations", "push", "-i", "dev"]) == 0

    err = capsys.readouterr().err
    assert "Loaded environment from" in err
    assert "readable by other users" not in err
