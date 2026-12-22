# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""cortex-sync command line: ``cortex-sync <group> <command> [flags]``.

Built on the standard library ``argparse``, with hand-written help in a compact gcloud-like layout: the root help
lists every full command, each command shows its own flags, then examples, and the global flags last (``_COMMANDS``
holds the text). ``--config`` and ``--instance`` are accepted before the command
group or after the command, so ``cortex-sync -i prod correlations push`` and
``cortex-sync correlations push -i prod`` are the same. A value given after the command wins.

Exit codes: 0 success, 1 expected failure (config, API, rule files, query), 2 usage error.
``correlations push``: 0 every rule pushed, 1 some rules failed (partial push), 2 stopped before writing anything.
``correlations verify``: 0 every rule valid, 1 some rules invalid or not checked.
"""

import argparse
import logging
import re
import shutil
import sys
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from cortex_sync import __version__
from cortex_sync.common.exceptions import ApiError, ConfigError, CortexSyncError, PushAbortedError
from cortex_sync.common.logging_setup import setup_logging
from cortex_sync.content.correlations import commands as correlations
from cortex_sync.content.correlations.query import DEFAULT_TIMEOUT_SECONDS
from cortex_sync.core.config import (
    ENV_AUTH_MODE,
    AppConfig,
    config_file_path,
    load_config,
    load_correlations_dir,
    load_dotenv_file,
    load_instance_name,
    log_level,
    warn_if_readable_by_others,
)
from cortex_sync.core.cortex_api.client import REDACTED, CortexClient

logger = logging.getLogger(__name__)

_PROG = "cortex-sync"
_TIMEOUT_RANGE = (10, 3600)
_GLOBAL_USAGE = "[-c PATH] [-i NAME]"


@dataclass(frozen=True)
class _CommandHelp:
    """Help text of one command. ``usage`` holds the command's own flags; the global flags are appended."""

    usage: str
    summary: str
    description: str
    examples: tuple[tuple[str, str], ...]
    exit_codes: tuple[tuple[str, str], ...] = ()


_COMMANDS: dict[tuple[str, str], _CommandHelp] = {
    ("config", "check"): _CommandHelp(
        usage="",
        summary="Show the settings in use and test the connection",
        description="Print the settings in use (tenant, URL, auth mode, API key ID; never the\n"
        "key) and make one read-only API call to test the connection.\n"
        "Changes nothing.",
        examples=(
            ("Check the setup", f"{_PROG} config check"),
            ("Check one instance of several", f"{_PROG} config check -i prod"),
            ("Use another config file", f"{_PROG} config check -c ~/dac/cortex-sync.ini"),
        ),
    ),
    ("utils", "uuid"): _CommandHelp(
        usage="",
        summary="Print a new random ID, e.g. for a rule's global_rule_id",
        description="Print a new random UUID (version 4, lowercase), for example the\n"
        "global_rule_id of a new rule. No config file or API call needed.",
        examples=(
            ("Print a new ID", f"{_PROG} utils uuid"),
            ("Give a copied rule its own ID", f"{_PROG} utils uuid  # paste it as global_rule_id"),
        ),
    ),
    ("correlations", "pull"): _CommandHelp(
        usage="(--init | --update)",
        summary="Download rules from the tenant into local files",
        description="Read the custom correlation rules from the tenant and write one YAML file\n"
        "per rule to the rules folder (default ./correlations).\n"
        "Never changes the tenant.",
        examples=(
            ("First download, or reset the folder to match the tenant", f"{_PROG} correlations pull --init"),
            ("Bring in rules added or changed in the tenant", f"{_PROG} correlations pull --update"),
        ),
    ),
    ("correlations", "status"): _CommandHelp(
        usage="[--detailed]",
        summary="Show local changes since the last pull or push",
        description="Compare the rule files with the last pull or push of the instance and count\n"
        "the rules added, modified and deleted. Needs no URL or key, makes no API call\n"
        "and changes nothing.",
        examples=(
            ("Count local changes", f"{_PROG} correlations status"),
            ("List each changed rule", f"{_PROG} correlations status --detailed"),
            ("Compare with one instance of several", f"{_PROG} correlations status -i prod"),
        ),
    ),
    ("correlations", "push"): _CommandHelp(
        usage="[--fail-fast] [--allow-delete-all]",
        summary="Upload local changes to the tenant",
        description="Create, update and delete tenant rules so the tenant matches the local\n"
        "files (local wins). Deletes only rules pulled from or pushed to this tenant\n"
        "before; other tenant rules without a file are left alone. Everything is\n"
        "checked before the first write. Then records the result in the instance's\n"
        "versions file (.cortex-sync-internals in the rules folder): commit it.",
        examples=(
            ("See what will change", f"{_PROG} correlations status --detailed"),
            ("Upload the changes", f"{_PROG} correlations push"),
        ),
        exit_codes=(
            ("0", "Every rule pushed, or nothing to do"),
            ("1", "Some rules failed, or the versions file was not written; run push again"),
            ("2", "Stopped before writing anything"),
        ),
    ),
    ("correlations", "verify"): _CommandHelp(
        usage="(-a | -f FILE ...)",
        summary="Check rule files with the tenant, without saving them",
        description="Ask the tenant whether it would accept each rule file (fields, ID, XQL, name),\n"
        "without creating or changing anything. Files that cannot be parsed, and files\n"
        "that share an ID or a name, fail locally and are not sent. Needs XSIAM 6.1.0+.\n"
        "A bare file name not in the current folder is taken from the rules folder.",
        examples=(
            ("Check every rule file", f"{_PROG} correlations verify --all"),
            ("Check the files you changed", f"{_PROG} correlations verify -f a.yaml -f b.yaml"),
        ),
        exit_codes=(
            ("0", "Every rule is valid (warnings are allowed)"),
            ("1", "Some rules are invalid or could not be checked"),
        ),
    ),
    ("correlations", "test"): _CommandHelp(
        usage="-f FILE (--relative-time DURATION | --start-time TIME --end-time TIME) [--output FILE] "
        "[--timeout SECONDS]",
        summary="Run a rule's XQL over a time range, without saving",
        description="Run the XQL query of one rule file over a time range. The tenant saves\n"
        "nothing (read-only). Prints the hit count and the first 50 rows, or writes\n"
        "every row to --output as JSON lines. A bare file name not in the current\n"
        "folder is taken from the rules folder.\n"
        "Give the range as --relative-time (the last 30s, 10m, 2h, 7d) or as\n"
        "--start-time and --end-time in ISO 8601 with a timezone, e.g.\n"
        "2026-09-01T05:30:00Z.",
        examples=(
            (
                "Run a rule over the last 10 minutes",
                f"{_PROG} correlations test -f my_rule.yaml --relative-time 10m",
            ),
            (
                "Run a rule over one day",
                f"{_PROG} correlations test -f my_rule.yaml \\\n"
                "      --start-time 2026-09-01T00:00:00Z --end-time 2026-09-02T00:00:00Z",
            ),
            (
                "Save every hit of the last day to a file",
                f"{_PROG} correlations test -f my_rule.yaml --relative-time 1d \\\n      --output hits.jsonl",
            ),
        ),
        exit_codes=(
            ("0", "The query ran (any number of hits)"),
            ("1", "The query failed or timed out, or the rule file is invalid"),
        ),
    ),
    ("correlations", "new"): _CommandHelp(
        usage="-n NAME",
        summary="Create an empty rule file with a name and a new ID",
        description="Copy the fields of the first rule file into a new file in the rules folder,\n"
        "named after the rule name in snake case (e.g. okta_mfa_bypass.yaml), with\n"
        "every value empty except the name and a new global_rule_id. Fill in the\n"
        "fields before verify or push. Needs no tenant settings and makes no API call.",
        examples=(
            ("Create a new rule file", f'{_PROG} correlations new -n "Okta MFA bypass"'),
            ("See it as an added rule", f"{_PROG} correlations status --detailed"),
        ),
    ),
}

_GROUPS = {
    "config": "Inspect the configuration.",
    "correlations": "Manage correlation rules: download them, see local changes, upload them.",
    "utils": "General tools that need no tenant or config file.",
}


def _table(rows: Iterable[tuple[str, str]]) -> str:
    """Two aligned columns, indented by two spaces."""
    rows = list(rows)
    width = max(len(left) for left, _ in rows) + 3
    return "\n".join(f"  {left:<{width}}{right}".rstrip() for left, right in rows)


def _examples(examples: Iterable[tuple[str, str]]) -> str:
    return "\n\n".join(f"  {text}:\n    $ {command}" for text, command in examples)


_ROOT_DESCRIPTION = f"""\
Keep Cortex XSIAM correlation rules in Git and sync them with your tenant.

Getting started:
  1. Create a credentials file for the instance, e.g. prod_api_key.json
     (chmod 600, keep it out of Git):
       {{"api_key_id": "<key id>", "api_key": "<key>", "auth_mode": "standard"}}
  2. Create cortex-sync.ini in this folder (or name another file with -c):
       [instance:prod]
       xsiam_url = <XSIAM API URL>
       credentials_file = /path/to/prod_api_key.json
  3. Test the connection:
       {_PROG} config check
  4. Download all rules:
       {_PROG} correlations pull --init

Commands:
{_table((f"{group} {name}", spec.summary) for (group, name), spec in _COMMANDS.items())}"""

_ROOT_EPILOG = f"""\
Run '{_PROG} <group> <command> --help' for details and examples.
More settings, and running in CI with environment variables: see README.md."""


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Keeps hand-written text as is, prints 'Usage:', and shows '-c, --config PATH' instead of
    '-c PATH, --config PATH'."""

    def __init__(self, prog: str) -> None:
        super().__init__(prog, max_help_position=26, width=min(100, shutil.get_terminal_size().columns - 2))

    def add_usage(
        self,
        usage: str | None,
        actions: Iterable[argparse.Action],
        groups: Iterable["argparse._MutuallyExclusiveGroup"],
        prefix: str | None = None,
    ) -> None:
        super().add_usage(usage, actions, groups, "Usage: " if prefix is None else prefix)

    def _format_action_invocation(self, action: argparse.Action) -> str:
        if not action.option_strings or action.nargs == 0:
            return super()._format_action_invocation(action)
        metavar = self._format_args(action, self._get_default_metavar_for_optional(action))
        return f"{', '.join(action.option_strings)} {metavar}"


# A handler returns the exit code, or None for 0.
type Handler = Callable[[argparse.ArgumentParser, argparse.Namespace], int | None]


def _iso_datetime(value: str) -> datetime:
    """Parse an ISO 8601 date and time that includes a timezone, e.g. 2026-09-01T05:30:00Z. Returns UTC."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not an ISO 8601 date and time, e.g. 2026-09-01T05:30:00Z"
        ) from None
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError(f"{value!r} has no timezone; add Z or an offset, e.g. 2026-09-01T05:30:00Z")
    return parsed.astimezone(UTC)


def _add_global_flags(
    parser: argparse.ArgumentParser, *, config: bool = True, instance: bool = True, version: bool = False
) -> None:
    """Add the "Global flags" section: --config and --instance (root and every command), --help, --version (root).

    ``instance`` False leaves out --instance, for commands that need no tenant.

    Called after the command's own flags so this section prints last. ``default=SUPPRESS`` keeps a command's
    unset option from overwriting the value given before the group.
    """
    flags = parser.add_argument_group("Global flags" if config else "Flags")
    if config:
        flags.add_argument(
            "-c",
            "--config",
            dest="config_path",
            metavar="PATH",
            type=Path,
            default=argparse.SUPPRESS,
            help="Config file (default: ./cortex-sync.ini if it exists)",
        )
        if instance:
            flags.add_argument(
                "-i",
                "--instance",
                metavar="NAME",
                default=argparse.SUPPRESS,
                help="Instance in the config file; needed when it defines more than one",
            )
    flags.add_argument("-h", "--help", action="help", help="Show this help")
    if version:
        flags.add_argument("--version", action="version", version=f"{_PROG} {__version__}", help="Show the version")


def _load(args: argparse.Namespace) -> AppConfig:
    """Load the config for the selected instance. Done per command so --help works without a config file."""
    return load_config(config_file_path(getattr(args, "config_path", None)), getattr(args, "instance", None))


def _rules_dir(args: argparse.Namespace) -> Path:
    """Only the rules folder, for commands that work on local files and need no tenant (no instance, URL or key)."""
    return load_correlations_dir(config_file_path(getattr(args, "config_path", None)))


def _instance_name(args: argparse.Namespace) -> str | None:
    """Only the instance name, for commands that make no API call (no URL or key)."""
    return load_instance_name(config_file_path(getattr(args, "config_path", None)), getattr(args, "instance", None))


def _config_check(_parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    cfg = _load(args)
    print(f"Config file: {cfg.config_path if cfg.config_path is not None else 'none (environment only)'}")
    if cfg.instance.name:
        print(f"Instance: {cfg.instance.name}")
    print(f"XSIAM URL: {cfg.instance.xsiam_url.replace(cfg.credentials.api_key, REDACTED)}")  # a key pasted in it
    print(f"Auth mode: {cfg.credentials.auth_mode}")
    print(f"API key ID: {cfg.credentials.api_key_id}")
    print(f"Correlations dir: {cfg.content.correlations_dir}")
    try:
        client = CortexClient(cfg.instance, cfg.credentials, timeout=cfg.sync.request_timeout)
        endpoint = client.check_connection()
    except ApiError as exc:
        if exc.status_code == 401:
            _diagnose_auth_mode(cfg, exc)
        raise
    print(f"Connection OK ({endpoint})")


def _diagnose_auth_mode(cfg: AppConfig, original: ApiError) -> None:
    """After a 401, try the other auth mode once (read-only). Raise a clear ConfigError when it works.

    The tenant rejects a standard request for an advanced key (and the reverse) with the same 401 as a wrong key,
    so this is the only way to tell the two apart.
    """
    other = "advanced" if cfg.credentials.auth_mode == "standard" else "standard"
    try:
        credentials = replace(cfg.credentials, auth_mode=other)
        CortexClient(cfg.instance, credentials, timeout=cfg.sync.request_timeout).check_connection()
    except ApiError:
        raise ApiError(
            f"{original.args[0]}. The key was also rejected in {other} mode, so the key ID or the key is wrong, or "
            "the key has expired or was deleted. Check them in Settings > Configurations > API Keys",
            endpoint=original.endpoint,
            status_code=401,
        ) from None
    raise ConfigError(
        f"The API key is an {other} key, but auth_mode is {cfg.credentials.auth_mode}. "
        f'Set "auth_mode": "{other}" in the credentials file, or {ENV_AUTH_MODE}={other}'
    )


def _correlations_new(_parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    correlations.new(_rules_dir(args), args.name)


def _correlations_pull(_parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    correlations.pull(_load(args), init=args.init, update=args.update)


def _correlations_status(_parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    correlations.status(_rules_dir(args), _instance_name(args), detailed=args.detailed)


def _correlations_push(_parser: argparse.ArgumentParser, args: argparse.Namespace) -> int | None:
    return correlations.push(_load(args), fail_fast=args.fail_fast, allow_delete_all=args.allow_delete_all)


def _correlations_verify(_parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    return correlations.verify(_load(args), verify_all=args.verify_all, files=tuple(args.files))


def _correlations_test(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    start, end = args.start_time, args.end_time
    if args.relative_time is not None:
        if start or end:
            parser.error("use --relative-time or --start-time/--end-time, not both")
        text, millis = args.relative_time
        timeframe, range_text = {"relativeTime": millis}, f"last {text}"
    else:
        if not (start and end):
            parser.error("give --relative-time, or both --start-time and --end-time")
        if end <= start:
            parser.error("--end-time must be after --start-time")
        timeframe = {"from": int(start.timestamp() * 1000), "to": int(end.timestamp() * 1000)}
        range_text = f"{start:%Y-%m-%dT%H:%M:%SZ} .. {end:%Y-%m-%dT%H:%M:%SZ}"  # both are UTC
    return correlations.test(
        _load(args),
        file=args.file,
        timeframe=timeframe,
        range_text=range_text,
        output=args.output,
        timeout=args.timeout,
    )


def _utils_uuid(_parser: argparse.ArgumentParser, _args: argparse.Namespace) -> None:
    print(uuid.uuid4())


def _add_group(
    groups: "argparse._SubParsersAction[argparse.ArgumentParser]", name: str
) -> "argparse._SubParsersAction[argparse.ArgumentParser]":
    """Add a command group (``config``, ``correlations``, ``utils``) whose help lists its commands."""
    rows = [(command, spec.summary) for (group, command), spec in _COMMANDS.items() if group == name]
    parser = groups.add_parser(
        name,
        usage=f"{_PROG} {name} <command> [flags]",
        description=f"{_GROUPS[name]}\n\nCommands:\n{_table(rows)}",
        epilog=f"Run '{_PROG} {name} <command> --help' for details and examples.",
        formatter_class=_HelpFormatter,
        add_help=False,
    )
    _add_global_flags(parser, config=False)
    return parser.add_subparsers(
        dest="command", metavar="<command>", required=True, help=argparse.SUPPRESS, prog=f"{_PROG} {name}"
    )


def _add_command(
    commands: "argparse._SubParsersAction[argparse.ArgumentParser]",
    group: str,
    name: str,
    handler: Handler,
    add_flags: Callable[[argparse.ArgumentParser], None] | None = None,
    *,
    uses_config: bool = True,
    uses_instance: bool = True,
) -> None:
    """Add one command. Its own flags come from ``add_flags``; the global flags are added after them
    (only ``--help`` when the command reads no config; no ``--instance`` when it needs no tenant)."""
    spec = _COMMANDS[(group, name)]
    sections = [f"Examples:\n{_examples(spec.examples)}"]
    if spec.exit_codes:
        sections.append(f"Exit codes:\n{_table(spec.exit_codes)}")
    # Hand-written usage is not wrapped by argparse: wrap it at 79 columns, keeping each [option] in one piece.
    global_usage = (_GLOBAL_USAGE if uses_instance else "[-c PATH]") if uses_config else ""
    words = " ".join(part for part in (_PROG, group, name, spec.usage, global_usage) if part)
    pieces = re.findall(r"\[[^\]]*\]|\([^)]*\)|\S+", words)
    lines = [""]
    for piece in pieces:
        if lines[-1] and len("Usage: ") + len(lines[-1]) + 1 + len(piece) > 79:
            lines.append("")
        lines[-1] = f"{lines[-1]} {piece}".strip()
    usage = ("\n" + " " * len("Usage: ")).join(lines)
    parser = commands.add_parser(
        name,
        usage=usage,
        description=spec.description,
        epilog="\n\n".join(sections),
        formatter_class=_HelpFormatter,
        add_help=False,
    )
    if add_flags is not None:
        add_flags(parser)
    _add_global_flags(parser, config=uses_config, instance=uses_instance)
    parser.set_defaults(handler=handler, command_parser=parser)


def _pull_flags(parser: argparse.ArgumentParser) -> None:
    choice = parser.add_argument_group("Flags (choose one)").add_mutually_exclusive_group(required=True)
    choice.add_argument(
        "--init", action="store_true", help="Replace the .yaml files in the rules folder with the tenant's rules"
    )
    choice.add_argument(
        "--update", action="store_true", help="Add new rules, rewrite changed ones, remove rules deleted in the tenant"
    )


def _new_flags(parser: argparse.ArgumentParser) -> None:
    flags = parser.add_argument_group("Flags")
    flags.add_argument("-n", "--name", metavar="NAME", required=True, help="Name of the new rule; also names its file")


def _status_flags(parser: argparse.ArgumentParser) -> None:
    flags = parser.add_argument_group("Flags")
    flags.add_argument("--detailed", action="store_true", help="Also list each changed rule and how it changed")


def _push_flags(parser: argparse.ArgumentParser) -> None:
    flags = parser.add_argument_group("Flags")
    flags.add_argument(
        "--fail-fast", action="store_true", help="Stop after the first failed rule (nothing is rolled back)"
    )
    flags.add_argument(
        "--allow-delete-all",
        action="store_true",
        help="Go on when no rule file is left for any managed rule (deletes them all)",
    )


def _verify_flags(parser: argparse.ArgumentParser) -> None:
    choice = parser.add_argument_group("Flags (choose one)").add_mutually_exclusive_group(required=True)
    choice.add_argument("-a", "--all", dest="verify_all", action="store_true", help="Check every rule file")
    choice.add_argument(
        "-f",
        "--file",
        dest="files",
        metavar="FILE",
        type=Path,
        action="append",
        default=[],
        help="Check this rule file (a bare name: here, else the rules folder); repeat for more",
    )


def _test_flags(parser: argparse.ArgumentParser) -> None:
    flags = parser.add_argument_group("Flags")
    flags.add_argument(
        "-f",
        "--file",
        metavar="FILE",
        type=Path,
        required=True,
        help="Rule file whose XQL to run (a bare name: here, else the rules folder)",
    )
    flags.add_argument(
        "--relative-time",
        metavar="DURATION",
        type=_duration,
        help="Run over the last DURATION: 30s, 10m, 2h or 7d",
    )
    flags.add_argument(
        "--start-time", metavar="TIME", type=_iso_datetime, help="Start of the range, e.g. 2026-09-01T00:00:00Z"
    )
    flags.add_argument(
        "--end-time", metavar="TIME", type=_iso_datetime, help="End of the range, e.g. 2026-09-02T00:00:00Z"
    )
    flags.add_argument(
        "-o", "--output", metavar="FILE", type=Path, help="Write every row to FILE as JSON lines (default: print 50)"
    )
    flags.add_argument(
        "--timeout",
        metavar="SECONDS",
        type=_timeout_seconds,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"How long to wait for the results (default: {DEFAULT_TIMEOUT_SECONDS})",
    )


_UNIT_MILLIS = {"s": 1_000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}


def _duration(value: str) -> tuple[str, int]:
    """Parse ``30s``, ``10m``, ``2h`` or ``7d`` (a whole number above 0 and a unit). Return text and milliseconds."""
    match = re.fullmatch(r"([1-9][0-9]*)([smhd])", value.strip().lower())
    if match is None:
        raise argparse.ArgumentTypeError(f"{value!r} is not a duration; use a number and s, m, h or d, e.g. 10m")
    amount, unit = match.groups()
    return match.group(0), int(amount) * _UNIT_MILLIS[unit]


def _timeout_seconds(value: str) -> int:
    try:
        seconds = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a whole number of seconds") from None
    if not _TIMEOUT_RANGE[0] <= seconds <= _TIMEOUT_RANGE[1]:
        raise argparse.ArgumentTypeError(f"must be between {_TIMEOUT_RANGE[0]} and {_TIMEOUT_RANGE[1]} seconds")
    return seconds


def build_parser() -> argparse.ArgumentParser:
    """Return the full command line parser."""
    root = argparse.ArgumentParser(
        prog=_PROG,
        usage=f"{_PROG} <group> <command> [flags]",
        description=_ROOT_DESCRIPTION,
        epilog=_ROOT_EPILOG,
        formatter_class=_HelpFormatter,
        add_help=False,
    )
    _add_global_flags(root, version=True)
    groups = root.add_subparsers(dest="group", metavar="<group>", required=True, help=argparse.SUPPRESS, prog=_PROG)

    config_commands = _add_group(groups, "config")
    _add_command(config_commands, "config", "check", _config_check)

    corr_commands = _add_group(groups, "correlations")
    _add_command(corr_commands, "correlations", "pull", _correlations_pull, _pull_flags)
    _add_command(corr_commands, "correlations", "status", _correlations_status, _status_flags)
    _add_command(corr_commands, "correlations", "push", _correlations_push, _push_flags)
    _add_command(corr_commands, "correlations", "verify", _correlations_verify, _verify_flags)
    _add_command(corr_commands, "correlations", "test", _correlations_test, _test_flags)
    _add_command(corr_commands, "correlations", "new", _correlations_new, _new_flags, uses_instance=False)

    utils_commands = _add_group(groups, "utils")
    _add_command(utils_commands, "utils", "uuid", _utils_uuid, uses_config=False)
    return root


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the exit code. Expected failures print one clean line; no traceback."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # --help, --version and usage errors
        return exc.code if isinstance(exc.code, int) else 1
    env_file = load_dotenv_file()  # before logging, so LOGGING_LEVEL can come from .env
    try:  # the level can come from the config file
        setup_logging(*log_level(config_file_path(getattr(args, "config_path", None))))
    except CortexSyncError:
        setup_logging()  # the command reports the config file error when it loads the config
    if env_file is not None:
        logger.debug("Loaded environment from %s", env_file)
        warn_if_readable_by_others(env_file, "Environment file")
    try:
        code = args.handler(args.command_parser, args)
    except SystemExit as exc:  # parser.error() from a command's own checks
        return exc.code if isinstance(exc.code, int) else 1
    except PushAbortedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except CortexSyncError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Aborted!", file=sys.stderr)
        return 130
    return code if isinstance(code, int) else 0


if __name__ == "__main__":
    sys.exit(main())
