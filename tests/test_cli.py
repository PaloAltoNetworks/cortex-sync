# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for command line parsing: picking the instance and config file, help, usage errors and exit codes."""

import uuid
from collections.abc import Callable
from pathlib import Path

import pytest
from correlation_rules import is_valid_global_rule_id, rule_hash, to_yaml, versions_path

from cortex_sync.__main__ import main
from cortex_sync.content.correlations import commands as correlations
from cortex_sync.content.engine.files import parse_item_text as parse_rule_text
from cortex_sync.content.engine.files import write_versions
from cortex_sync.core.config import AppConfig, load_config

type Runner = Callable[[list[str]], tuple[int, str]]

_INSTANCE_TEMPLATE = "[instance:{name}]\nxsiam_url = https://{name}.example.invalid\n"
_CONTENT = "[content]\ncorrelations_dir = ./content/correlations\n"


def _write_config(directory: Path, *names: str) -> Path:
    config = directory / "cortex-sync.ini"
    config.write_text("".join(_INSTANCE_TEMPLATE.format(name=n) for n in names) + _CONTENT, encoding="utf-8")
    return config


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run every test in an empty directory, with fake credentials and no instance in the environment."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CORTEX_SYNC_API_KEY_ID", "42")
    monkeypatch.setenv("CORTEX_SYNC_API_KEY", "k" * 128)


@pytest.fixture
def run(capsys: pytest.CaptureFixture[str]) -> Runner:
    """Call main(argv) and return the exit code with stdout and stderr together."""

    def _run(args: list[str]) -> tuple[int, str]:
        code = main(args)
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


@pytest.fixture
def pushed(monkeypatch: pytest.MonkeyPatch) -> list[AppConfig]:
    """Replace correlations.push with a recorder of the config it receives."""
    calls: list[AppConfig] = []
    monkeypatch.setattr(correlations, "push", lambda config, **_kwargs: calls.append(config))
    return calls


def test_push_without_instance_uses_the_only_instance(tmp_path: Path, run: Runner, pushed: list[AppConfig]) -> None:
    config = _write_config(tmp_path, "dev")

    code, output = run(["-c", str(config), "correlations", "push"])

    assert code == 0, output
    assert [c.instance.name for c in pushed] == ["dev"]


def test_config_file_from_environment(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_config(tmp_path, "dev")
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "cortex-sync.ini")

    code, output = run(["correlations", "push"])

    assert code == 0, output
    assert [c.instance.name for c in pushed] == ["dev"]
    assert pushed[0].config_path == Path("cortex-sync.ini")


def test_cortex_sync_ini_in_the_current_directory_is_read_by_default(
    tmp_path: Path, run: Runner, pushed: list[AppConfig]
) -> None:
    _write_config(tmp_path, "dev")

    code, output = run(["correlations", "push"])

    assert code == 0, output
    assert [c.instance.name for c in pushed] == ["dev"]
    assert pushed[0].config_path == Path("cortex-sync.ini")


def test_no_config_file_and_no_url_names_the_variable(run: Runner, pushed: list[AppConfig]) -> None:
    code, output = run(["correlations", "push"])

    assert code == 1
    assert output.strip() == (
        "Error: No XSIAM URL: set CORTEX_SYNC_XSIAM_URL, or create ./cortex-sync.ini "
        "(no config file was found; name another file with -c)"
    )
    assert pushed == []


def test_status_needs_no_tenant(tmp_path: Path, run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: status reads only local files, so no URL, key, instance or config file is needed."""
    monkeypatch.delenv("CORTEX_SYNC_API_KEY_ID")
    monkeypatch.delenv("CORTEX_SYNC_API_KEY")
    (tmp_path / "correlations").mkdir()
    (tmp_path / "correlations" / "a.yaml").write_text("global_rule_id: a\nname: A\n", encoding="utf-8")

    code, output = run(["correlations", "status", "--detailed"])

    assert code == 0, output
    assert "a  added" in output
    assert "Added: 1, Modified: 0, Deleted: 0" in output


def test_status_compares_with_the_chosen_instance(tmp_path: Path, run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    """status needs no key; with several instances it needs -i, as each has its own versions file."""
    monkeypatch.delenv("CORTEX_SYNC_API_KEY_ID")
    monkeypatch.delenv("CORTEX_SYNC_API_KEY")
    _write_config(tmp_path, "dev", "prod")  # [content] correlations_dir = ./content/correlations
    folder = tmp_path / "content" / "correlations"
    folder.mkdir(parents=True)
    rule = {"global_rule_id": "b", "name": "B"}
    (folder / "b.yaml").write_text(to_yaml(rule), encoding="utf-8")
    write_versions(versions_path(folder, "dev"), {"b": rule_hash(rule)})

    code, output = run(["correlations", "status", "-i", "dev"])
    assert code == 0, output
    assert "Added: 0, Modified: 0, Deleted: 0" in output

    code, output = run(["-i", "prod", "correlations", "status"])
    assert code == 0, output
    assert ".correlations-versions.prod not found; every rule counts as added" in output
    assert "Added: 1, Modified: 0, Deleted: 0" in output

    code, output = run(["correlations", "status"])
    assert code == 1
    assert "choose one with --instance" in output


def test_instances_differing_only_in_case_are_an_error(tmp_path: Path, run: Runner, pushed: list[AppConfig]) -> None:
    """They would share one versions file."""
    _write_config(tmp_path, "prod", "Prod")

    code, output = run(["-i", "prod", "correlations", "push"])

    assert code == 1
    assert "differ only in case (Prod, prod)" in output
    assert pushed == []


def test_config_option_wins_over_environment(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _write_config(tmp_path, "dev")
    monkeypatch.setenv("CORTEX_SYNC_CONFIG", "missing.ini")

    code, output = run(["-c", str(config), "correlations", "push"])

    assert code == 0, output
    assert pushed[0].config_path == config


@pytest.mark.parametrize(
    "args",
    [
        ["-i", "prod", "correlations", "push"],
        ["--instance", "prod", "correlations", "push"],
        ["correlations", "push", "-i", "prod"],
        ["correlations", "push", "--instance", "prod"],
        ["--instance=prod", "correlations", "push"],
    ],
    ids=["root-short", "root-long", "command-short", "command-long", "equals"],
)
def test_instance_option_before_or_after_the_command(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], args: list[str]
) -> None:
    config = _write_config(tmp_path, "dev", "prod")

    code, output = run(["-c", str(config), *args])

    assert code == 0, output
    assert [c.instance.name for c in pushed] == ["prod"]


def test_option_after_the_command_wins(tmp_path: Path, run: Runner, pushed: list[AppConfig]) -> None:
    config = _write_config(tmp_path, "dev", "prod")

    code, output = run(["-c", str(config), "-i", "dev", "correlations", "push", "-i", "prod"])

    assert code == 0, output
    assert [c.instance.name for c in pushed] == ["prod"]


def test_config_option_after_the_command(tmp_path: Path, run: Runner, pushed: list[AppConfig]) -> None:
    config = _write_config(tmp_path, "dev")

    code, output = run(["correlations", "push", "-c", str(config)])

    assert code == 0, output
    assert [c.instance.name for c in pushed] == ["dev"]


def test_instance_is_not_read_from_the_environment(
    tmp_path: Path, run: Runner, pushed: list[AppConfig], monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _write_config(tmp_path, "dev", "prod")
    monkeypatch.setenv("CORTEX_SYNC_INSTANCE", "prod")

    code, output = run(["-c", str(config), "correlations", "push"])

    assert code == 1
    assert "choose one with --instance" in output
    assert pushed == []


def test_several_instances_without_choice_is_a_clear_error(
    tmp_path: Path, run: Runner, pushed: list[AppConfig]
) -> None:
    config = _write_config(tmp_path, "dev", "prod")

    code, output = run(["-c", str(config), "correlations", "push"])

    assert code == 1
    assert "dev, prod" in output
    assert "--instance" in output
    assert "Traceback" not in output
    assert pushed == []


def test_unknown_instance_lists_defined_ones(tmp_path: Path, run: Runner, pushed: list[AppConfig]) -> None:
    config = _write_config(tmp_path, "dev", "prod")

    code, output = run(["-c", str(config), "-i", "staging", "correlations", "push"])

    assert code == 1
    assert "Error: Unknown instance 'staging'" in output
    assert "dev, prod" in output


def test_expected_failure_exits_1_with_one_line(tmp_path: Path, run: Runner) -> None:
    config = _write_config(tmp_path, "dev")

    times = ["--start-time", "2026-01-01T00:00:00Z", "--end-time", "2026-01-02T00:00:00Z"]
    code, output = run(["-c", str(config), "correlations", "test", "-f", "missing.yaml", *times])

    assert code == 1
    assert output.strip().splitlines()[-1] == (
        "Error: Rule file not found: missing.yaml (not in the current folder or in content/correlations)"
    )
    assert "Traceback" not in output


@pytest.mark.parametrize(
    ("value", "millis", "text"),
    [
        ("30s", 30_000, "last 30s"),
        ("10m", 600_000, "last 10m"),
        ("2H", 7_200_000, "last 2h"),
        ("7d", 604_800_000, "last 7d"),
    ],
)
def test_test_relative_time(
    run: Runner, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, value: str, millis: int, text: str
) -> None:
    config = _write_config(tmp_path, "dev")
    seen: dict[str, object] = {}
    monkeypatch.setattr(correlations, "test", lambda _cfg, **kwargs: seen.update(kwargs))

    code, output = run(["-c", str(config), "correlations", "test", "-f", "r.yaml", "--relative-time", value])

    assert code == 0, output
    assert seen["timeframe"] == {"relativeTime": millis}
    assert seen["range_text"] == text


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--relative-time", "10"], "not a duration"),
        (["--relative-time", "0m"], "not a duration"),
        (["--relative-time", "10m", "--start-time", "2026-01-01T00:00:00Z"], "not both"),
        (["--start-time", "2026-01-01T00:00:00Z"], "give --relative-time, or both"),
        ([], "give --relative-time, or both"),
    ],
)
def test_test_time_range_is_checked(run: Runner, tmp_path: Path, args: list[str], message: str) -> None:
    config = _write_config(tmp_path, "dev")

    code, output = run(["-c", str(config), "correlations", "test", "-f", "r.yaml", *args])

    assert code == 2
    assert message in output


@pytest.mark.parametrize(
    ("value", "message"),
    [("5", "between 10 and 3600"), ("3601", "between 10 and 3600"), ("soon", "not a whole number")],
)
def test_test_timeout_is_checked(run: Runner, value: str, message: str) -> None:
    times = ["--start-time", "2026-01-01T00:00:00Z", "--end-time", "2026-01-02T00:00:00Z"]

    code, output = run(["correlations", "test", "-f", "r.yaml", *times, "--timeout", value])

    assert code == 2
    assert message in output


def test_verify_exit_code_is_returned(tmp_path: Path, run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _write_config(tmp_path, "dev")
    monkeypatch.setattr(correlations, "verify", lambda _cfg, **_kwargs: 1)

    code, _output = run(["-c", str(config), "correlations", "verify", "--all"])

    assert code == 1


_ALL_COMMANDS = (
    "config check",
    "correlations pull",
    "correlations status",
    "correlations push",
    "correlations verify",
    "correlations test",
    "correlations new",
    "utils uuid",
)
_CONFIG_COMMANDS = tuple(command for command in _ALL_COMMANDS if not command.startswith("utils "))


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["--help"], "Usage: cortex-sync <group> <command> [flags]"),
        (["correlations", "--help"], "Usage: cortex-sync correlations <command> [flags]"),
        (["correlations", "push", "--help"], "Usage: cortex-sync correlations push [--fail-fast] [--allow-delete-all]"),
        (["config", "check", "-h"], "Usage: cortex-sync config check [-c PATH] [-i NAME]"),
    ],
    ids=["root", "group", "command", "short"],
)
def test_help_works_without_config_file(run: Runner, args: list[str], expected: str) -> None:
    code, output = run(args)

    assert code == 0, output
    assert expected in output


_LOCAL_COMMANDS = ("correlations new",)  # no tenant: -c only, no -i


@pytest.mark.parametrize("command", ["", *_CONFIG_COMMANDS], ids=["root", *_CONFIG_COMMANDS])
def test_help_shows_global_flags_last(run: Runner, command: str) -> None:
    code, output = run([*command.split(), "--help"])

    assert code == 0, output
    assert "-c, --config PATH" in output
    if command in _LOCAL_COMMANDS:
        assert "--instance" not in output
    else:
        assert "-i, --instance NAME" in output
        assert "needed when it defines more than one" in " ".join(output.split())
    flags = output.find("\nFlags")
    if flags != -1:
        assert flags < output.index("\nGlobal flags:")


def test_root_help_lists_every_command_with_getting_started(run: Runner) -> None:
    code, output = run(["--help"])

    assert code == 0, output
    assert "Getting started:" in output
    assert "cortex-sync correlations pull --init" in output
    assert ".env" not in output.split("Commands:")[0]
    for command in _ALL_COMMANDS:
        assert f"\n  {command} " in output, command


def test_root_help_has_no_environment_section(run: Runner) -> None:
    """Environment variables are for CI and documented in README.md; the help points to the config file."""
    code, output = run(["--help"])

    assert code == 0, output
    assert "Environment:" not in output
    assert "CORTEX_SYNC_" not in output
    assert "credentials file for the instance" in output
    assert "credentials_file = /path/to/prod_api_key.json" in output
    assert "README.md" in output


def test_group_help_lists_its_commands(run: Runner) -> None:
    code, output = run(["correlations", "--help"])

    assert code == 0, output
    for command in ("pull", "status", "push", "verify", "test", "new"):
        assert f"\n  {command} " in output, command
    assert "config check" not in output


@pytest.mark.parametrize("command", _ALL_COMMANDS)
def test_command_help_has_examples(run: Runner, command: str) -> None:
    code, output = run([*command.split(), "--help"])

    assert code == 0, output
    assert "Examples:" in output
    assert f"$ cortex-sync {command}" in output


@pytest.mark.parametrize(
    ("command", "usage"),
    [("correlations pull", "(--init | --update)"), ("correlations verify", "(-a | -f FILE ...)")],
)
def test_help_shows_the_required_choice(run: Runner, command: str, usage: str) -> None:
    code, output = run([*command.split(), "--help"])

    assert code == 0, output
    assert usage in output.splitlines()[0]
    assert "Flags (choose one):" in output


def test_push_help_lists_exit_codes(run: Runner) -> None:
    code, output = run(["correlations", "push", "--help"])

    assert code == 0, output
    assert "Exit codes:" in output
    assert "Stopped before writing anything" in output


@pytest.mark.parametrize("command", ["", "correlations", *_ALL_COMMANDS])
def test_help_fits_in_80_columns(run: Runner, monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    monkeypatch.setenv("COLUMNS", "80")

    code, output = run([*command.split(), "--help"])

    assert code == 0, output
    assert [line for line in output.splitlines() if len(line) > 79] == []


def test_version(run: Runner) -> None:
    code, output = run(["--version"])

    assert code == 0
    assert output.startswith("cortex-sync ")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "the following arguments are required: <group>"),
        (["correlations"], "the following arguments are required: <command>"),
        (["nope"], "invalid choice: 'nope'"),
        (["correlations", "nope"], "invalid choice: 'nope'"),
        (["correlations", "push", "--bogus"], "unrecognized arguments: --bogus"),
        (["correlations", "pull"], "one of the arguments --init --update is required"),
        (["correlations", "pull", "--init", "--update"], "argument --update: not allowed with argument --init"),
        (["correlations", "verify"], "one of the arguments -a/--all -f/--file is required"),
        (["correlations", "verify", "--all", "-f", "a.yaml"], "argument -f/--file: not allowed with argument -a/--all"),
        (["correlations", "test", "--start-time", "2026-01-01T00:00:00Z"], "the following arguments are required"),
    ],
    ids=[
        "no-command",
        "no-subcommand",
        "bad-group",
        "bad-command",
        "bad-option",
        "pull-none",
        "pull-both",
        "verify-none",
        "verify-both",
        "test-missing",
    ],
)
def test_usage_errors_exit_2(run: Runner, args: list[str], message: str) -> None:
    code, output = run(args)

    assert code == 2
    assert message in output
    assert "Usage: cortex-sync" in output


@pytest.mark.parametrize(
    ("start", "end", "message"),
    [
        ("yesterday", "2026-01-02T00:00:00Z", "'yesterday' is not an ISO 8601 date and time"),
        ("2026-01-01T00:00:00", "2026-01-02T00:00:00Z", "has no timezone"),
        ("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z", "--end-time must be after --start-time"),
    ],
    ids=["not-iso", "no-timezone", "end-before-start"],
)
def test_test_command_checks_times(run: Runner, start: str, end: str, message: str) -> None:
    code, output = run(["correlations", "test", "-f", "r.yaml", "--start-time", start, "--end-time", end])

    assert code == 2
    assert message in output


def test_test_command_passes_parsed_values(tmp_path: Path, run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _write_config(tmp_path, "dev")
    seen: dict[str, object] = {}
    monkeypatch.setattr(correlations, "test", lambda _cfg, **kwargs: seen.update(kwargs))

    code, output = run(
        [
            "-c",
            str(config),
            "correlations",
            "test",
            "-f",
            "r.yaml",
            "--start-time",
            "2026-09-01T07:30:00+02:00",
            "--end-time",
            "2026-09-01T06:00:00Z",
        ]
    )

    assert code == 0, output
    assert seen["file"] == Path("r.yaml")
    assert seen["timeframe"] == {"from": 1_788_240_600_000, "to": 1_788_242_400_000}
    assert seen["range_text"] == "2026-09-01T05:30:00Z .. 2026-09-01T06:00:00Z"  # the +02:00 start is shown in UTC
    assert seen["output"] is None
    assert seen["timeout"] == 300


def test_verify_collects_repeated_files(tmp_path: Path, run: Runner, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _write_config(tmp_path, "dev")
    seen: dict[str, object] = {}
    monkeypatch.setattr(correlations, "verify", lambda _cfg, **kwargs: seen.update(kwargs))

    code, output = run(["-c", str(config), "correlations", "verify", "-f", "a.yaml", "--file", "b.yaml"])

    assert code == 0, output
    assert seen == {"verify_all": False, "files": (Path("a.yaml"), Path("b.yaml"))}


@pytest.mark.parametrize("instance", [None, "prod"], ids=["implicit", "explicit"])
def test_example_config_loads(tmp_path: Path, instance: str | None) -> None:
    """The example defines one tenant (prod), so no instance needs to be chosen."""
    example = Path(__file__).resolve().parent.parent / "cortex-sync.ini.example"
    key_file = tmp_path / "prod.json"
    key_file.write_text('{"api_key_id": "1", "api_key": "' + "k" * 128 + '"}', encoding="utf-8")
    key_file.chmod(0o600)
    text = example.read_text(encoding="utf-8").replace("<XSIAM API URL>", "https://prod.example.invalid", 1)
    text = text.replace("/path/to/prod_api_key.json", str(key_file))
    copy = tmp_path / "cortex-sync.ini"
    copy.write_text(text, encoding="utf-8")

    config = load_config(copy, instance)

    assert config.instance.name == "prod"
    assert config.instance.xsiam_url == "https://prod.example.invalid"
    assert config.content.correlations_dir == tmp_path / "correlations"
    assert (config.sync.batch_size, config.sync.max_workers, config.sync.request_timeout) == (10, 5, 300)


@pytest.mark.parametrize(
    ("content_section", "expected"),
    [
        ("", "correlations"),
        ("[content]\n", "correlations"),
        ("[content]\ncorrelations_dir =\n", "correlations"),
        ("[content]\ncorrelations_dir = ./my/rules\n", "my/rules"),
    ],
    ids=["no-section", "empty-section", "empty-value", "custom"],
)
def test_correlations_dir_defaults_next_to_the_config(tmp_path: Path, content_section: str, expected: str) -> None:
    config_path = tmp_path / "cortex-sync.ini"
    config_path.write_text(_INSTANCE_TEMPLATE.format(name="dev") + content_section, encoding="utf-8")

    config = load_config(config_path, None)

    assert config.content.correlations_dir == (tmp_path / expected).resolve()


def test_uuid_prints_a_new_valid_global_rule_id(
    tmp_path: Path, run: Runner, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)  # no config file here: none is needed

    first = main(["utils", "uuid"])
    second = main(["utils", "uuid"])

    out = capsys.readouterr().out.split()
    assert (first, second) == (0, 0)
    assert len(out) == 2
    assert out[0] != out[1]
    for value in out:
        assert uuid.UUID(value).version == 4
        assert value == str(uuid.UUID(value))  # lowercase, with hyphens
        assert is_valid_global_rule_id(value)


def test_uuid_help_has_no_config_flags(run: Runner) -> None:
    code, output = run(["utils", "uuid", "--help"])

    assert code == 0, output
    assert "Usage: cortex-sync utils uuid\n" in output
    assert "--config" not in output
    assert "--instance" not in output


def test_utils_group_lists_its_tools(run: Runner) -> None:
    code, output = run(["utils", "--help"])

    assert code == 0, output
    assert "Usage: cortex-sync utils <command> [flags]" in output
    assert "\n  uuid " in output
    assert "correlations" not in output


@pytest.mark.parametrize("args", [["uuid"], ["correlations", "uuid"]])
def test_uuid_only_lives_under_utils(run: Runner, args: list[str]) -> None:
    code, output = run(args)

    assert code == 2
    assert "invalid choice: 'uuid'" in output


# --- correlations new ----------------------------------------------------------------------------------------------


def _rules_folder(tmp_path: Path, *rules: tuple[str, dict[str, object]]) -> Path:
    """A config file and a rules folder holding ``(file name, rule)`` files."""
    _write_config(tmp_path, "dev")
    folder = tmp_path / "content" / "correlations"
    folder.mkdir(parents=True)
    for file_name, rule in rules:
        (folder / file_name).write_text(to_yaml(rule), encoding="utf-8")
    return folder


_TEMPLATE = {"global_rule_id": "okta", "name": "Okta", "severity": "SEV_040_HIGH", "xql_query": "dataset = x\n"}


def test_new_creates_a_file_named_after_the_rule(tmp_path: Path, run: Runner) -> None:
    folder = _rules_folder(tmp_path, ("okta.yaml", _TEMPLATE))

    code, output = run(["correlations", "new", "-n", "  AWS Root-Login (console)  "])

    assert code == 0, output
    assert "Created new rule file content/correlations/aws_root_login_console.yaml" in output
    rule = parse_rule_text((folder / "aws_root_login_console.yaml").read_text(encoding="utf-8"))
    assert list(rule) == ["global_rule_id", "name", "severity", "xql_query"]  # the template's fields and order
    assert rule["name"] == "AWS Root-Login (console)"
    assert uuid.UUID(rule["global_rule_id"]).version == 4
    assert rule["severity"] is None
    assert rule["xql_query"] is None


def test_new_long_option_and_status_shows_it_added(tmp_path: Path, run: Runner) -> None:
    _rules_folder(tmp_path, ("okta.yaml", _TEMPLATE))

    assert run(["correlations", "new", "--name", "Second rule"])[0] == 0
    code, output = run(["correlations", "status"])

    assert code == 0, output
    assert "Added: 2, Modified: 0, Deleted: 0" in output  # no versions file: both count as added


def test_new_needs_a_name(tmp_path: Path, run: Runner) -> None:
    _rules_folder(tmp_path, ("okta.yaml", _TEMPLATE))

    code, output = run(["correlations", "new"])

    assert code == 2
    assert "the following arguments are required: -n/--name" in output


def test_new_refuses_an_empty_name(tmp_path: Path, run: Runner) -> None:
    folder = _rules_folder(tmp_path, ("okta.yaml", _TEMPLATE))

    code, output = run(["correlations", "new", "-n", "   "])

    assert code == 1
    assert "The rule name is empty" in output
    assert sorted(path.name for path in folder.iterdir()) == ["okta.yaml"]


def test_new_refuses_a_name_another_rule_has(tmp_path: Path, run: Runner) -> None:
    folder = _rules_folder(tmp_path, ("okta.yaml", _TEMPLATE))

    code, output = run(["correlations", "new", "-n", "Okta"])

    assert code == 1
    assert "content/correlations/okta.yaml already has the name 'Okta'" in output
    assert sorted(path.name for path in folder.iterdir()) == ["okta.yaml"]


def test_new_adds_a_suffix_when_the_file_name_is_taken(tmp_path: Path, run: Runner) -> None:
    folder = _rules_folder(tmp_path, ("okta.yaml", _TEMPLATE), ("okta_2.yaml", {**_TEMPLATE, "global_rule_id": "x"}))

    code, output = run(["correlations", "new", "-n", "OKTA"])  # another name, the same file name

    assert code == 0, output
    assert sorted(path.name for path in folder.iterdir()) == ["okta.yaml", "okta_2.yaml", "okta_3.yaml"]


def test_new_with_a_name_without_ascii_letters_uses_the_id(tmp_path: Path, run: Runner) -> None:
    folder = _rules_folder(tmp_path, ("okta.yaml", _TEMPLATE))

    code, output = run(["correlations", "new", "-n", "כלל חדש"])

    assert code == 0, output
    [created] = [path for path in folder.iterdir() if path.name != "okta.yaml"]
    rule = parse_rule_text(created.read_text(encoding="utf-8"))
    assert created.name == f"{rule['global_rule_id']}.yaml"
    assert rule["name"] == "כלל חדש"


def test_new_skips_unreadable_files(tmp_path: Path, run: Runner) -> None:
    folder = _rules_folder(tmp_path, ("b.yaml", _TEMPLATE))
    (folder / "a.yaml").write_text("name: [unclosed\n", encoding="utf-8")

    code, output = run(["correlations", "new", "-n", "New one"])

    assert code == 0, output
    assert "Skipping a.yaml: cannot be read as YAML" in output
    assert (folder / "new_one.yaml").is_file()


def test_new_without_rule_files_creates_nothing(tmp_path: Path, run: Runner) -> None:
    folder = _rules_folder(tmp_path)

    code, output = run(["correlations", "new", "-n", "New one"])

    assert code == 0, output
    assert "run 'cortex-sync correlations pull --init' first" in output
    assert list(folder.iterdir()) == []
