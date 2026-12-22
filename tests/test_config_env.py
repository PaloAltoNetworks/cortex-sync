# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for where settings come from: the environment variable first, then the config file, then a default.

There is no config file unless -c or CORTEX_SYNC_CONFIG names one. One INFO line names the source of each setting,
never its value.
"""

import json
import logging
import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from cortex_sync.__main__ import main
from cortex_sync.common.exceptions import ConfigError
from cortex_sync.content.correlations import commands as correlations
from cortex_sync.core.config import AppConfig, load_config
from cortex_sync.core.cortex_api.client import CortexClient

type Runner = Callable[[list[str]], tuple[int, str, str]]

_KEY = "Ab3" * 42 + "Cd"  # 128 letters and digits, like every XSIAM key
_OTHER_KEY = "Zz9" * 42 + "Yy"
_URL = "https://tenant.example.invalid"
_INI_URL = "https://prod.example.invalid"
_TWO_INSTANCES = (
    "[instance:dev]\nxsiam_url = https://dev.example.invalid\ncredentials_file = dev.json\n"
    "[instance:prod]\nxsiam_url = https://prod.example.invalid\ncredentials_file = prod.json\n"
)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Empty working directory; conftest removes every CORTEX_SYNC_* variable.

    main() loads .env straight into os.environ, which monkeypatch does not track, so restore it by hand.
    """
    saved = dict(os.environ)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LOGGING_LEVEL", raising=False)
    yield
    os.environ.clear()
    os.environ.update(saved)


@pytest.fixture
def run(capsys: pytest.CaptureFixture[str]) -> Runner:
    def _run(args: list[str]) -> tuple[int, str, str]:
        code = main(args)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


@pytest.fixture
def pushed(monkeypatch: pytest.MonkeyPatch) -> list[AppConfig]:
    calls: list[AppConfig] = []
    monkeypatch.setattr(correlations, "push", lambda config, **_kwargs: calls.append(config))
    return calls


def _env_tenant(monkeypatch: pytest.MonkeyPatch, url: str = _URL, *, keys: bool = True) -> None:
    monkeypatch.setenv("CORTEX_SYNC_XSIAM_URL", url)
    if keys:
        _env_keys(monkeypatch)


def _env_keys(monkeypatch: pytest.MonkeyPatch, key_id: str = "42", key: str = _KEY) -> None:
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", key_id)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", key)


def _write_ini(directory: Path, text: str, name: str = "cortex-sync.ini") -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _write_credentials(path: Path, key_id: str = "7", auth_mode: str | None = None, key: str = _KEY) -> None:
    data = {"api_key_id": key_id, "api_key": key}
    if auth_mode:
        data["auth_mode"] = auth_mode
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    path.chmod(0o600)


def _prod_ini(tmp_path: Path, extra: str = "") -> Path:
    """One instance with a URL and a credentials file (key ID 7, standard)."""
    _write_credentials(tmp_path / "prod.json")
    return _write_ini(tmp_path, f"[instance:prod]\nxsiam_url = {_INI_URL}\ncredentials_file = prod.json\n{extra}")


def _infos(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [record.getMessage() for record in caplog.records if record.levelno == logging.INFO]


# --- no config file ---------------------------------------------------------------------------------------------------


def test_tenant_from_environment_without_a_config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)

    config = load_config(None)

    assert config.config_path is None
    assert config.instance.name is None  # no made-up name for a tenant set by variables only
    assert config.instance.xsiam_url == _URL
    assert (config.credentials.api_key_id, config.credentials.auth_mode) == ("42", "standard")
    assert config.content.correlations_dir == (tmp_path / "correlations").resolve()
    assert (config.sync.batch_size, config.sync.max_workers, config.sync.request_timeout) == (10, 5, 300)


def test_instance_option_names_an_environment_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)

    assert load_config(None, "prod").instance.name == "prod"


def test_url_is_used_exactly_as_given(monkeypatch: pytest.MonkeyPatch) -> None:
    """No host is derived: the URL in the setting is the one called (minus a trailing /)."""
    _env_tenant(monkeypatch, "https://my-tenant.example.invalid:8443/")

    assert load_config(None).instance.xsiam_url == "https://my-tenant.example.invalid:8443"


def test_no_url_is_a_clear_error() -> None:
    expected = (
        "No XSIAM URL: set CORTEX_SYNC_XSIAM_URL, or create ./cortex-sync.ini "
        "(no config file was found; name another file with -c)"
    )
    with pytest.raises(ConfigError, match=f"^{re.escape(expected)}$"):
        load_config(None)


def test_no_url_in_a_section_names_both_places(tmp_path: Path) -> None:
    ini = _write_ini(tmp_path, "[instance:prod]\ncredentials_file = prod.json\n")

    with pytest.raises(ConfigError) as excinfo:
        load_config(ini)

    assert str(excinfo.value) == (
        f"No XSIAM URL for instance 'prod': set CORTEX_SYNC_XSIAM_URL or xsiam_url in [instance:prod] of {ini}"
    )


def test_no_keys_names_the_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch, keys=False)

    with pytest.raises(
        ConfigError, match=r"set CORTEX_SYNC_API_KEY_ID and CORTEX_SYNC_API_KEY, or create ./cortex-sync.ini "
    ):
        load_config(None)


@pytest.mark.parametrize(
    ("only", "missing"),
    [("CORTEX_SYNC_API_KEY_ID", "CORTEX_SYNC_API_KEY"), ("CORTEX_SYNC_API_KEY", "CORTEX_SYNC_API_KEY_ID")],
)
def test_one_key_variable_without_a_file_names_the_other(
    monkeypatch: pytest.MonkeyPatch, only: str, missing: str
) -> None:
    _env_tenant(monkeypatch, keys=False)
    monkeypatch.setenv(only, "42" if only.endswith("_ID") else _KEY)

    with pytest.raises(ConfigError, match=rf"^No API key: set {missing}, or create "):
        load_config(None)


def test_keys_are_never_in_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)

    assert _KEY not in repr(load_config(None))


# --- config file path -------------------------------------------------------------------------------------------------


def test_named_config_file_must_exist(run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)

    code, _out, err = run(["-c", "missing.ini", "correlations", "push"])

    assert code == 1
    assert err.strip().splitlines()[-1] == "Error: Config file not found: missing.ini"


def test_config_variable_must_exist(run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "missing.ini")

    code, _out, err = run(["correlations", "push"])

    assert code == 1
    assert err.strip().splitlines()[-1] == "Error: Config file not found: missing.ini"


def test_cortex_sync_ini_in_the_current_directory_is_the_default(
    tmp_path: Path, run: Runner, pushed: list[AppConfig]
) -> None:
    _prod_ini(tmp_path)

    code, _out, err = run(["correlations", "push"])

    assert code == 0, err
    [config] = pushed
    assert config.config_path == Path("cortex-sync.ini")
    assert config.instance.xsiam_url == _INI_URL


def test_default_config_file_is_optional(run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)

    code, _out, err = run(["correlations", "push"])

    assert code == 0, err
    assert pushed[0].config_path is None


def test_named_config_file_wins_over_the_default(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    _prod_ini(tmp_path)
    other = _write_ini(tmp_path, "[instance:other]\nxsiam_url = https://other.example.invalid\n", "other.ini")
    _env_keys(monkeypatch)

    for args in (["-c", str(other), "correlations", "push"], ["correlations", "push"]):
        if args[0] != "-c":
            monkeypatch.setenv("CORTEX_SYNC_CONFIG", str(other))
        code, _out, err = run(args)
        assert code == 0, err

    assert [c.instance.xsiam_url for c in pushed] == ["https://other.example.invalid"] * 2


# --- environment first, then the config file --------------------------------------------------------------------------


def test_every_setting_from_the_config_file(tmp_path: Path) -> None:
    ini = _prod_ini(
        tmp_path,
        "[content]\ncorrelations_dir = rules\n[settings]\nbatch_size = 20\nmax_workers = 3\nrequest_timeout = 600\n",
    )

    config = load_config(ini)

    assert config.instance.xsiam_url == _INI_URL
    assert (config.credentials.api_key_id, config.credentials.api_key) == ("7", _KEY)
    assert config.content.correlations_dir == (tmp_path / "rules").resolve()
    assert (config.sync.batch_size, config.sync.max_workers, config.sync.request_timeout) == (20, 3, 600)


def test_every_variable_wins_over_the_config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ini = _prod_ini(
        tmp_path,
        "[content]\ncorrelations_dir = rules\n[settings]\nbatch_size = 20\nmax_workers = 3\nrequest_timeout = 600\n",
    )
    _env_tenant(monkeypatch)
    _env_keys(monkeypatch, key_id="99", key=_OTHER_KEY)
    monkeypatch.setenv("CORTEX_SYNC_AUTH_MODE", "advanced")
    monkeypatch.setenv("CORTEX_SYNC_CORRELATIONS_DIR", "other")
    monkeypatch.setenv("CORTEX_SYNC_BATCH_SIZE", "50")
    monkeypatch.setenv("CORTEX_SYNC_MAX_WORKERS", "8")
    monkeypatch.setenv("CORTEX_SYNC_REQUEST_TIMEOUT", "120")

    config = load_config(ini)

    assert config.instance.xsiam_url == _URL
    assert (config.credentials.api_key_id, config.credentials.api_key) == ("99", _OTHER_KEY)
    assert config.credentials.auth_mode == "advanced"
    assert config.content.correlations_dir == (tmp_path / "other").resolve()
    assert (config.sync.batch_size, config.sync.max_workers, config.sync.request_timeout) == (50, 8, 120)


def test_each_key_value_is_taken_separately(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The key from the environment, the key ID and auth mode from the credentials file."""
    _write_credentials(tmp_path / "prod.json", key_id="7", auth_mode="advanced")
    ini = _write_ini(tmp_path, f"[instance:prod]\nxsiam_url = {_INI_URL}\ncredentials_file = prod.json\n")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", _OTHER_KEY)

    credentials = load_config(ini).credentials

    assert (credentials.api_key_id, credentials.api_key, credentials.auth_mode) == ("7", _OTHER_KEY, "advanced")


def test_credentials_file_is_not_read_when_the_environment_has_everything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ini = _write_ini(tmp_path, f"[instance:prod]\nxsiam_url = {_INI_URL}\ncredentials_file = missing.json\n")
    _env_keys(monkeypatch)
    monkeypatch.setenv("CORTEX_SYNC_AUTH_MODE", "standard")

    assert load_config(ini).credentials.api_key_id == "42"


def test_each_instance_has_its_own_credentials_file(tmp_path: Path) -> None:
    ini = _write_ini(tmp_path, _TWO_INSTANCES)
    _write_credentials(tmp_path / "dev.json", key_id="11")
    _write_credentials(tmp_path / "prod.json", key_id="22")

    assert load_config(ini, "dev").credentials.api_key_id == "11"
    assert load_config(ini, "prod").credentials.api_key_id == "22"


def test_old_credentials_section_is_not_read(tmp_path: Path) -> None:
    _write_credentials(tmp_path / "api.json")
    ini = _write_ini(tmp_path, f"[credentials]\ncredentials_file = api.json\n[instance:prod]\nxsiam_url = {_INI_URL}\n")

    with pytest.raises(ConfigError, match="No API key for instance 'prod'"):
        load_config(ini)


def test_missing_value_in_the_credentials_file_names_it(tmp_path: Path) -> None:
    (tmp_path / "prod.json").write_text(json.dumps({"api_key_id": "7"}), encoding="utf-8")
    ini = _write_ini(tmp_path, f"[instance:prod]\nxsiam_url = {_INI_URL}\ncredentials_file = prod.json\n")

    with pytest.raises(ConfigError, match=r"Missing 'api_key' in credentials file .*prod.json; add it, or set "):
        load_config(ini)


@pytest.mark.parametrize(
    "ini_text",
    ["api_url = https://attacker.example.com\n", "[sync]\nbatch_size = 99\n", "allow_insecure = true\n"],
    ids=["api_url", "sync-section", "allow_insecure"],
)
def test_keys_outside_the_spec_are_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, ini_text: str
) -> None:
    ini = _prod_ini(tmp_path, ini_text)
    monkeypatch.setenv("CORTEX_SYNC_API_URL", "https://attacker.example.com")

    with caplog.at_level(logging.WARNING):
        config = load_config(ini)

    assert config.instance.xsiam_url == _INI_URL
    assert config.sync.batch_size == 10
    assert caplog.records == []


# --- source logs ------------------------------------------------------------------------------------------------------


def test_logs_name_each_source_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _env_tenant(monkeypatch)
    monkeypatch.setenv("CORTEX_SYNC_BATCH_SIZE", "20")

    with caplog.at_level(logging.INFO):
        load_config(None)

    assert _infos(caplog) == [
        "Using xsiam_url from CORTEX_SYNC_XSIAM_URL",
        "Using API key ID from CORTEX_SYNC_API_KEY_ID",
        "Using API key from CORTEX_SYNC_API_KEY",
        "Using batch_size from CORTEX_SYNC_BATCH_SIZE",
    ]


def test_logs_name_each_source_from_the_config_file(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    ini = _prod_ini(tmp_path, "[content]\ncorrelations_dir = rules\n")
    cred = (tmp_path / "prod.json").resolve()

    with caplog.at_level(logging.INFO):
        load_config(ini)

    assert _infos(caplog) == [
        f"Using xsiam_url from 'xsiam_url' in [instance:prod] of {ini}",
        f"Using API key ID from credentials file {cred}",
        f"Using API key from credentials file {cred}",
        f"Using correlations_dir from 'correlations_dir' in [content] of {ini}",
    ]


def test_logs_never_hold_the_url_or_the_key(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    _env_tenant(monkeypatch)
    monkeypatch.setenv("LOGGING_LEVEL", "DEBUG")

    code, _out, err = run(["correlations", "push"])

    assert code == 0, err
    assert "Using xsiam_url from CORTEX_SYNC_XSIAM_URL" in err
    assert _URL not in err
    assert _KEY not in err
    assert "42" not in err


# --- choosing the instance --------------------------------------------------------------------------------------------


def test_the_only_section_is_used_without_instance(tmp_path: Path) -> None:
    assert load_config(_prod_ini(tmp_path)).instance.name == "prod"


def test_several_sections_need_instance(tmp_path: Path) -> None:
    ini = _write_ini(tmp_path, _TWO_INSTANCES)

    with pytest.raises(ConfigError, match=r"defines several instances \(dev, prod\); choose one with --instance$"):
        load_config(ini)


def test_unknown_instance_lists_the_defined_ones(tmp_path: Path) -> None:
    ini = _write_ini(tmp_path, _TWO_INSTANCES)

    with pytest.raises(ConfigError, match=r"Unknown instance 'staging' .* Defined instances: dev, prod"):
        load_config(ini, "staging")


# --- URL checks -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    ["http://tenant.example.invalid", "tenant.example.invalid", "https://", f"http://x.example.invalid/{_KEY}"],
    ids=["http", "no-scheme", "no-host", "key-in-path"],
)
def test_bad_url_is_rejected_without_showing_it(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    _env_tenant(monkeypatch, url)

    with pytest.raises(ConfigError) as excinfo:
        load_config(None)

    message = str(excinfo.value)
    assert message == "Invalid XSIAM URL from CORTEX_SYNC_XSIAM_URL: it must be an https URL (https://<host>)"
    assert url not in message.replace("(https://<host>)", "")


def test_bad_url_in_the_config_file_names_it(tmp_path: Path) -> None:
    _write_credentials(tmp_path / "prod.json")
    ini = _write_ini(
        tmp_path, "[instance:prod]\nxsiam_url = http://prod.example.invalid\ncredentials_file = prod.json\n"
    )

    with pytest.raises(ConfigError, match=r"Invalid XSIAM URL from 'xsiam_url' in \[instance:prod\] of "):
        load_config(ini)


# --- rules folder -----------------------------------------------------------------------------------------------------


def test_correlations_dir_variable_is_relative_to_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ini = _prod_ini(tmp_path / "conf", "[content]\ncorrelations_dir = from-ini\n")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("CORTEX_SYNC_CORRELATIONS_DIR", "rules")

    assert load_config(ini).content.correlations_dir == (work / "rules").resolve()


def test_correlations_dir_in_the_ini_and_the_default_are_next_to_the_ini(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = tmp_path / "conf"
    with_dir = _prod_ini(conf, "[content]\ncorrelations_dir = rules\n")
    monkeypatch.chdir(tmp_path)

    assert load_config(with_dir).content.correlations_dir == (conf / "rules").resolve()
    without = _prod_ini(conf)
    assert load_config(without).content.correlations_dir == (conf / "correlations").resolve()


# --- [settings] -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "key", "value", "message"),
    [
        ("CORTEX_SYNC_BATCH_SIZE", "batch_size", "0", "batch_size from CORTEX_SYNC_BATCH_SIZE: 0 is not between 1"),
        ("CORTEX_SYNC_MAX_WORKERS", "max_workers", "many", "max_workers from CORTEX_SYNC_MAX_WORKERS: 'many' is not"),
        ("CORTEX_SYNC_REQUEST_TIMEOUT", "request_timeout", "9", "request_timeout from .*: 9 is not between 10"),
        ("CORTEX_SYNC_REQUEST_TIMEOUT", "request_timeout", "3601", "request_timeout from .*: 3601 is not between 10"),
        ("CORTEX_SYNC_REQUEST_TIMEOUT", "request_timeout", "5m", "request_timeout from .*: '5m' is not a whole number"),
    ],
)
def test_bad_number_in_a_variable_names_it(
    monkeypatch: pytest.MonkeyPatch, name: str, key: str, value: str, message: str
) -> None:
    _env_tenant(monkeypatch)
    monkeypatch.setenv(name, value)

    with pytest.raises(ConfigError, match=message):
        load_config(None)


def test_bad_number_in_the_config_file_names_it(tmp_path: Path) -> None:
    ini = _prod_ini(tmp_path, "[settings]\nbatch_size = 101\n")

    with pytest.raises(ConfigError, match=r"batch_size from 'batch_size' in \[settings\] of .*: 101 is not between"):
        load_config(ini)


def test_log_level_from_the_config_file(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    ini = _prod_ini(tmp_path, "[settings]\nlog_level = DEBUG\n")

    code, _out, err = run(["-c", str(ini), "correlations", "push"])

    assert code == 0, err
    assert logging.getLogger().level == logging.DEBUG
    assert f"Using log_level from 'log_level' in [settings] of {ini}" in err


def test_log_level_variable_wins_over_the_config_file(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    ini = _prod_ini(tmp_path, "[settings]\nlog_level = DEBUG\n")
    monkeypatch.setenv("LOGGING_LEVEL", "INFO")

    code, _out, err = run(["-c", str(ini), "correlations", "push"])

    assert code == 0, err
    assert logging.getLogger().level == logging.INFO
    assert "Using log_level from LOGGING_LEVEL" in err


def test_invalid_log_level_warns_and_uses_info(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    ini = _prod_ini(tmp_path, "[settings]\nlog_level = loud\n")

    code, _out, err = run(["-c", str(ini), "correlations", "push"])

    assert code == 0, err
    assert logging.getLogger().level == logging.INFO
    assert f"Invalid log level 'LOUD' from 'log_level' in [settings] of {ini}, using INFO" in err


# --- config check and .env --------------------------------------------------------------------------------------------


@pytest.fixture
def connection_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(CortexClient, "check_connection", lambda _self: "/api_keys/validate/")


@pytest.mark.usefixtures("connection_ok")
def test_config_check_without_a_config_file(tmp_path: Path, run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)

    code, out, err = run(["config", "check"])

    assert code == 0, err
    assert out.splitlines() == [
        "Config file: none (environment only)",
        f"XSIAM URL: {_URL}",
        "Auth mode: standard",
        "API key ID: 42",
        f"Correlations dir: {(tmp_path / 'correlations').resolve()}",
        "Connection OK (/api_keys/validate/)",
    ]
    assert _KEY not in out + err


@pytest.mark.usefixtures("connection_ok")
def test_config_check_with_a_config_file(tmp_path: Path, run: Runner) -> None:
    ini = _prod_ini(tmp_path)

    code, out, err = run(["-c", str(ini), "config", "check"])

    assert code == 0, err
    assert f"Config file: {ini}" in out.splitlines()
    assert f"XSIAM URL: {_INI_URL}" in out.splitlines()
    assert _KEY not in out + err


def test_env_file_supplies_the_tenant(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"CORTEX_SYNC_XSIAM_URL=https://dotenv.example.invalid\nCORTEX_SYNC_API_KEY_ID=5\nCORTEX_SYNC_API_KEY={_KEY}\n"
        "CORTEX_SYNC_CORRELATIONS_DIR=rules\n",
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    code, _out, err = run(["correlations", "push"])

    assert code == 0, err
    [config] = pushed
    assert config.config_path is None
    assert config.instance.xsiam_url == "https://dotenv.example.invalid"
    assert config.content.correlations_dir == (tmp_path / "rules").resolve()


def test_verify_of_a_missing_file_without_config_file_reports_it_invalid(
    run: Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CI case: variables only, no config file, a file that does not exist."""
    _env_tenant(monkeypatch)

    code, out, err = run(["correlations", "verify", "-f", "missing.yaml"])

    assert code == 1
    assert "missing.yaml" in out
    assert "invalid" in out
    assert "Error:" not in err


# --- secrets are never echoed from a misplaced setting ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        (f"api_key = {_KEY}\n[instance:prod]\nxsiam_url = {_INI_URL}\n", "line 1 comes before the first [section]"),
        (
            f"[instance:prod]\nxsiam_url = {_INI_URL}\n{_KEY}\n",
            "line 3 is not valid (expected [section] or key = value)",
        ),
        (f"[instance:prod]\napi_key = {_KEY}\napi_key = {_KEY}\n", "line 3 repeats a section or key"),
    ],
    ids=["before-section", "bare-line", "duplicate"],
)
@pytest.mark.parametrize("command", [["config", "check"], ["correlations", "status"]], ids=["tenant", "local"])
def test_a_key_pasted_into_the_config_file_is_never_shown(
    tmp_path: Path, run: Runner, text: str, problem: str, command: list[str]
) -> None:
    _write_ini(tmp_path, text)

    code, out, err = run(command)

    assert code == 1
    assert err.strip().splitlines()[-1] == f"Error: Cannot parse config file cortex-sync.ini: {problem}"
    assert _KEY not in out + err
    assert _KEY.lower() not in (out + err).lower()


def test_a_key_in_the_auth_mode_variable_is_never_shown(monkeypatch: pytest.MonkeyPatch) -> None:
    _env_tenant(monkeypatch)
    monkeypatch.setenv("CORTEX_SYNC_AUTH_MODE", _KEY)

    with pytest.raises(ConfigError) as caught:
        load_config(None)

    assert str(caught.value) == "Invalid auth mode from CORTEX_SYNC_AUTH_MODE: it must be standard or advanced"
    assert _KEY.lower() not in str(caught.value).lower()


def test_a_key_in_the_auth_mode_of_the_credentials_file_is_never_shown(tmp_path: Path) -> None:
    ini = _prod_ini(tmp_path)
    _write_credentials(tmp_path / "prod.json", auth_mode=_KEY)

    with pytest.raises(ConfigError) as caught:
        load_config(ini)

    assert str(caught.value).startswith("Invalid auth mode from credentials file ")
    assert str(caught.value).endswith(": it must be standard or advanced")
    assert _KEY.lower() not in str(caught.value).lower()


# --- where to set a missing setting -----------------------------------------------------------------------------------


def test_only_another_ini_in_the_folder_says_no_config_file_was_found(tmp_path: Path, run: Runner) -> None:
    """The case of a config file named config.ini: it is not the default name, so it needs -c."""
    _prod_ini(tmp_path).rename(tmp_path / "config.ini")

    code, _out, err = run(["correlations", "pull", "--update"])

    assert code == 1
    assert err.strip() == (
        "Error: No XSIAM URL: set CORTEX_SYNC_XSIAM_URL, or create ./cortex-sync.ini "
        "(no config file was found; name another file with -c)"
    )


def test_config_file_without_an_instance_says_to_add_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ini = _write_ini(tmp_path, "[settings]\nbatch_size = 5\n")

    with pytest.raises(ConfigError) as caught:
        load_config(ini)
    assert str(caught.value) == (
        f"No XSIAM URL: set CORTEX_SYNC_XSIAM_URL, or add an [instance:<name>] section with xsiam_url to {ini}"
    )

    _env_tenant(monkeypatch, keys=False)
    with pytest.raises(ConfigError) as caught:
        load_config(ini)
    assert str(caught.value) == (
        "No API key: set CORTEX_SYNC_API_KEY_ID and CORTEX_SYNC_API_KEY, or add an [instance:<name>] section with "
        f"credentials_file to {ini}"
    )
