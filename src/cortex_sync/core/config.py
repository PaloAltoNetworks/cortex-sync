# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Settings from environment variables and the optional config file (INI).

Every setting is read from its environment variable first, then from the config file, then a default. The config
file is ``-c``, then ``CORTEX_SYNC_CONFIG``, then ``./cortex-sync.ini`` if it exists; without one, a CI job runs on
variables only, each deployment setting them for its own tenant. Locally the config file can hold several
``[instance:<name>]`` sections, chosen with ``-i``, each with its own ``credentials_file``.

One INFO line names where each setting came from (never the value). Secret values are never logged or printed: the
dataclass fields are excluded from ``repr``, and errors give lengths and positions only.
"""

import configparser
import json
import logging
import os
import stat
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from dotenv import load_dotenv

from cortex_sync.common.exceptions import ConfigError

logger = logging.getLogger(__name__)

DOTENV_FILE = ".env"
DEFAULT_CONFIG_FILE = "cortex-sync.ini"  # read from the current directory when it exists and no other file is named
# The correlation rules folder, next to the config file (in the current directory when there is no config file).
DEFAULT_CORRELATIONS_DIR = "correlations"

ENV_CONFIG = "CORTEX_SYNC_CONFIG"
ENV_XSIAM_URL = "CORTEX_SYNC_XSIAM_URL"
ENV_API_KEY_ID = "CORTEX_SYNC_API_KEY_ID"
ENV_API_KEY = "CORTEX_SYNC_API_KEY"
ENV_AUTH_MODE = "CORTEX_SYNC_AUTH_MODE"
ENV_CORRELATIONS_DIR = "CORTEX_SYNC_CORRELATIONS_DIR"
ENV_BATCH_SIZE = "CORTEX_SYNC_BATCH_SIZE"
ENV_MAX_WORKERS = "CORTEX_SYNC_MAX_WORKERS"
ENV_REQUEST_TIMEOUT = "CORTEX_SYNC_REQUEST_TIMEOUT"
ENV_LOG_LEVEL = "LOGGING_LEVEL"

# [settings]: rules per write call, API calls running at the same time, seconds to wait for each API call, and the
# log level.
SETTINGS_SECTION = "settings"
DEFAULT_BATCH_SIZE = 10
DEFAULT_MAX_WORKERS = 5
DEFAULT_REQUEST_TIMEOUT = 300
DEFAULT_LOG_LEVEL = "INFO"
BATCH_SIZE_RANGE = (1, 100)
MAX_WORKERS_RANGE = (1, 32)
REQUEST_TIMEOUT_RANGE = (10, 3600)

AUTH_MODES = ("standard", "advanced")
_API_KEY_LENGTH = 128  # every XSIAM API key has exactly this many characters
_API_KEY_ALPHABET = frozenset(string.ascii_letters + string.digits)
_INSTANCE_PREFIX = "instance:"


@dataclass(frozen=True)
class InstanceConfig:
    """One XSIAM tenant. ``xsiam_url`` is the Public API URL, used as given."""

    name: str | None  # None for a tenant set by environment variables only, when -i does not name it
    xsiam_url: str


@dataclass(frozen=True)
class Credentials:
    """Public API key. The secret fields are hidden from repr."""

    api_key_id: str = field(repr=False)
    api_key: str = field(repr=False)
    auth_mode: str = "standard"


@dataclass(frozen=True)
class ContentConfig:
    """Local directories for content files, as absolute paths."""

    correlations_dir: Path


@dataclass(frozen=True)
class SyncConfig:
    """``batch_size``: rules per write call (push). ``max_workers``: API calls running at the same time
    (pull reads pages in parallel, push and verify send batches in parallel). ``request_timeout``: seconds to wait for
    the server to answer one API call before it counts as timed out (and is retried)."""

    batch_size: int
    max_workers: int
    request_timeout: int = DEFAULT_REQUEST_TIMEOUT


@dataclass(frozen=True)
class AppConfig:
    """Everything a command needs to talk to one tenant and find its local files.

    ``config_path`` is None when no config file was used (environment only).
    """

    config_path: Path | None
    instance: InstanceConfig
    credentials: Credentials
    content: ContentConfig
    sync: SyncConfig


def config_file_path(cli_path: Path | None) -> Path | None:
    """The config file: ``-c``, then ``CORTEX_SYNC_CONFIG`` (either must exist), then ``./cortex-sync.ini`` when it
    exists, else none."""
    if cli_path is not None:
        return cli_path
    env_path = os.environ.get(ENV_CONFIG, "").strip()
    if env_path:
        return Path(env_path)
    default = Path(DEFAULT_CONFIG_FILE)
    return default if default.is_file() else None


def _read_config_file(path: Path | None) -> configparser.ConfigParser:
    """Parse the config file (empty when there is none). A file that was named must exist."""
    parser = configparser.ConfigParser(interpolation=None)
    if path is None:
        return parser
    if not path.is_file():
        raise ConfigError(f"Config file not found: {path}")
    try:
        parser.read(path, encoding="utf-8")
    except configparser.Error as exc:
        raise ConfigError(f"Cannot parse config file {path}: {_parse_problem(exc)}") from None
    return parser


def _parse_problem(exc: configparser.Error) -> str:
    """Where the config file is broken, by line number only: the parser's own message quotes the line, which could
    be a pasted key."""
    if isinstance(exc, configparser.MissingSectionHeaderError):
        return f"line {exc.lineno} comes before the first [section]"
    if isinstance(exc, configparser.ParsingError):
        lines = ", ".join(str(lineno) for lineno, _line in exc.errors)
        return f"line {lines} is not valid (expected [section] or key = value)"
    if isinstance(exc, (configparser.DuplicateSectionError, configparser.DuplicateOptionError)) and exc.lineno:
        return f"line {exc.lineno} repeats a section or key"
    return type(exc).__name__


def log_level(path: Path | None) -> tuple[str, str]:
    """Return ``(level, source)``: ``LOGGING_LEVEL``, then ``log_level`` in ``[settings]``, then INFO.

    Read before logging is set up, so the caller logs the source.
    """
    value, source = _setting(ENV_LOG_LEVEL, _read_config_file(path), path, SETTINGS_SECTION, "log_level")
    return (value, source) if value else (DEFAULT_LOG_LEVEL, "default")


def load_config(path: Path | None, instance_name: str | None = None) -> AppConfig:
    """Read the settings for ``instance_name`` from the environment, then the config file at ``path`` (if any)."""
    parser = _read_config_file(path)
    name, section = _select_instance(parser, instance_name, path)
    return AppConfig(
        config_path=path,
        instance=InstanceConfig(name=name, xsiam_url=_load_url(parser, path, name, section)),
        credentials=_load_credentials(parser, path, name, section),
        content=_load_content(parser, path),
        sync=SyncConfig(
            batch_size=_load_int(parser, path, ENV_BATCH_SIZE, "batch_size", DEFAULT_BATCH_SIZE, BATCH_SIZE_RANGE),
            max_workers=_load_int(parser, path, ENV_MAX_WORKERS, "max_workers", DEFAULT_MAX_WORKERS, MAX_WORKERS_RANGE),
            request_timeout=_load_int(
                parser, path, ENV_REQUEST_TIMEOUT, "request_timeout", DEFAULT_REQUEST_TIMEOUT, REQUEST_TIMEOUT_RANGE
            ),
        ),
    )


def load_correlations_dir(path: Path | None) -> Path:
    """Only the rules folder (``CORTEX_SYNC_CORRELATIONS_DIR``, then ``[content] correlations_dir``, then the default),
    for commands that need no tenant: no instance, URL or key is read."""
    return _load_content(_read_config_file(path), path).correlations_dir


def load_instance_name(path: Path | None, instance_name: str | None) -> str | None:
    """Only the instance name (``-i``, or the only instance in the config file), for commands that make no API call: no
    URL or key is read."""
    return _select_instance(_read_config_file(path), instance_name, path)[0]


def _setting(
    env_name: str | None, parser: configparser.ConfigParser, path: Path | None, section: str | None, key: str
) -> tuple[str, str]:
    """Return ``(value, source)``: the environment variable if set, else ``key`` in ``[section]``, else ``("", "")``.

    ``source`` names where the value came from, for logs and error messages; it never holds the value.
    """
    env_value = os.environ.get(env_name, "").strip() if env_name else ""
    if env_value:
        return env_value, str(env_name)
    ini_value = parser.get(section, key, fallback="").strip() if section and parser.has_section(section) else ""
    if ini_value:
        return ini_value, f"'{key}' in [{section}] of {path}"
    return "", ""


def _log_source(name: str, source: str) -> None:
    logger.info("Using %s from %s", name, source)


def _select_instance(
    parser: configparser.ConfigParser, name: str | None, path: Path | None
) -> tuple[str | None, str | None]:
    """Return the instance name and its config file section (both may be None when the file defines no instance).

    With ``[instance:<name>]`` sections: the one ``-i`` names, or the only one. Without them, ``-i`` only names the
    tenant in the output, and without ``-i`` the tenant has no name.
    """
    known = sorted(s[len(_INSTANCE_PREFIX) :] for s in parser.sections() if s.startswith(_INSTANCE_PREFIX))
    if not known:
        return name, None
    listing = ", ".join(known)
    if len({instance.lower() for instance in known}) < len(known):
        raise ConfigError(f"{path} defines instances whose names differ only in case ({listing}); rename one")
    if name is None:
        if len(known) > 1:
            raise ConfigError(f"{path} defines several instances ({listing}); choose one with --instance")
        name = known[0]
    elif name not in known:
        raise ConfigError(f"Unknown instance '{name}' in {path}. Defined instances: {listing}")
    return name, f"{_INSTANCE_PREFIX}{name}"


def _for_instance(name: str | None) -> str:
    return f" for instance '{name}'" if name else ""


def _or_in_config(path: Path | None, section: str | None, key: str) -> str:
    """The end of a "No ..." error: where else the setting can go, given which config file (if any) was found."""
    if path is None:
        return f", or create ./{DEFAULT_CONFIG_FILE} (no config file was found; name another file with -c)"
    if section is None:
        return f", or add an [instance:<name>] section with {key} to {path}"
    return f" or {key} in [{section}] of {path}"


def _load_url(parser: configparser.ConfigParser, path: Path | None, name: str | None, section: str | None) -> str:
    """``CORTEX_SYNC_XSIAM_URL``, then ``xsiam_url`` in the instance section. Used as given (https only).

    Errors name the source but never show the URL.
    """
    url, source = _setting(ENV_XSIAM_URL, parser, path, section, "xsiam_url")
    if not url:
        raise ConfigError(
            f"No XSIAM URL{_for_instance(name)}: set {ENV_XSIAM_URL}{_or_in_config(path, section, 'xsiam_url')}"
        )
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ConfigError(f"Invalid XSIAM URL from {source}: it must be an https URL (https://<host>)")
    _log_source("xsiam_url", source)
    return url.rstrip("/")


def _load_content(parser: configparser.ConfigParser, path: Path | None) -> ContentConfig:
    """``CORTEX_SYNC_CORRELATIONS_DIR`` (relative to the current directory), then ``correlations_dir`` in
    ``[content]``, then ``correlations`` (both relative to the config file, or the current directory without one)."""
    value, source = _setting(ENV_CORRELATIONS_DIR, parser, path, "content", "correlations_dir")
    if source:
        _log_source("correlations_dir", source)
    base = Path.cwd() if path is None or source == ENV_CORRELATIONS_DIR else path.resolve().parent
    return ContentConfig(correlations_dir=(base / Path(value or DEFAULT_CORRELATIONS_DIR).expanduser()).resolve())


def _load_int(
    parser: configparser.ConfigParser, path: Path | None, env_name: str, key: str, default: int, limits: tuple[int, int]
) -> int:
    """A whole number from ``env_name``, then ``key`` in ``[settings]``, then ``default``."""
    raw, source = _setting(env_name, parser, path, SETTINGS_SECTION, key)
    if not raw:
        return default
    _log_source(key, source)
    low, high = limits
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"Invalid {key} from {source}: {raw!r} is not a whole number") from None
    if not low <= value <= high:
        raise ConfigError(f"Invalid {key} from {source}: {value} is not between {low} and {high}")
    return value


def _load_credentials(
    parser: configparser.ConfigParser, path: Path | None, name: str | None, section: str | None
) -> Credentials:
    """Each of key ID, key and auth mode: its environment variable, then the instance's ``credentials_file``.

    The credentials file is read only when a value is missing from the environment. Auth mode defaults to standard.
    """
    file_name, file_source = _setting(None, parser, path, section, "credentials_file")
    file_data: dict[str, Any] | None = None
    cred_path: Path | None = None

    def value(env_name: str, key: str, label: str) -> tuple[str, str]:
        nonlocal file_data, cred_path
        env_value = os.environ.get(env_name, "").strip()
        if env_value:
            _log_source(label, env_name)
            return env_value, env_name
        if not file_name or path is None:
            return "", ""
        if file_data is None:
            cred_path = Path(file_name).expanduser()
            if not cred_path.is_absolute():
                cred_path = path.resolve().parent / cred_path
            file_data = _read_credentials_file(cred_path)
            logger.debug("Read credentials file %s (from %s)", cred_path, file_source)
        file_value = str(file_data.get(key, "")).strip()
        if not file_value:
            return "", ""
        _log_source(label, f"credentials file {cred_path}")
        return file_value, f"credentials file {cred_path}"

    key_id, id_source = value(ENV_API_KEY_ID, "api_key_id", "API key ID")
    key, key_source = value(ENV_API_KEY, "api_key", "API key")
    mode, mode_source = value(ENV_AUTH_MODE, "auth_mode", "auth mode")
    wanted = ((ENV_API_KEY_ID, "api_key_id", key_id), (ENV_API_KEY, "api_key", key))
    missing = [(env, file_key) for env, file_key, found in wanted if not found]
    if missing:
        envs = " and ".join(env for env, _ in missing)
        if cred_path is not None:
            keys = " and ".join(f"'{k}'" for _, k in missing)
            raise ConfigError(f"Missing {keys} in credentials file {cred_path}; add it, or set {envs}")
        where = _or_in_config(path, section, "credentials_file")
        raise ConfigError(f"No API key{_for_instance(name)}: set {envs}{where}")
    return Credentials(
        api_key_id=_check_key_id(key_id, id_source),
        api_key=_check_key(key, key_source),
        auth_mode=_check_auth_mode(mode, mode_source) if mode else "standard",
    )


def _check_auth_mode(mode: str, source: str) -> str:
    mode = mode.strip().lower()
    if mode not in AUTH_MODES:
        raise ConfigError(f"Invalid auth mode from {source}: it must be {' or '.join(AUTH_MODES)}")
    return mode


def _check_key_id(api_key_id: str, source: str) -> str:
    """The key ID is a whole number (the tenant would answer a bare HTTP 401)."""
    if not api_key_id.isdigit():
        raise ConfigError(f"Invalid API key ID from {source}: it must be a whole number (the ID column in XSIAM)")
    return api_key_id


def _check_key(api_key: str, source: str) -> str:
    """Every XSIAM API key is exactly 128 letters and digits. The messages give lengths and positions, never the key."""
    if len(api_key) != _API_KEY_LENGTH:
        raise ConfigError(
            f"Invalid API key from {source}: it has {len(api_key)} characters, but XSIAM keys have exactly "
            f"{_API_KEY_LENGTH}. Copy the key again in full (it is shown only once, when the key is created)"
        )
    bad = [index + 1 for index, char in enumerate(api_key) if char not in _API_KEY_ALPHABET]
    if bad:
        raise ConfigError(
            f"Invalid API key from {source}: XSIAM keys hold only letters and digits, but character "
            f"{', '.join(map(str, bad[:5]))} is not one. Copy the key again"
        )
    return api_key


def load_dotenv_file(directory: Path | None = None) -> Path | None:
    """Load ``.env`` from ``directory`` (default: the current directory) into the environment.

    Only that one file is read; there is no search of parent folders. Variables already set in the
    environment are kept, so CI pipeline secrets always win. Returns the file loaded, or None.
    Nothing is logged here (logging is set up afterwards, so LOGGING_LEVEL can come from the file);
    the caller logs the path and calls ``warn_if_readable_by_others``. Values are never logged.
    """
    env_file = (directory or Path.cwd()) / DOTENV_FILE
    if not env_file.is_file():
        return None
    load_dotenv(env_file, override=False, interpolate=False)
    return env_file


def warn_if_readable_by_others(path: Path, label: str) -> None:
    """Log a warning when a file holding secrets can be read by group or others (POSIX only)."""
    if os.name == "posix" and path.stat().st_mode & (stat.S_IRGRP | stat.S_IROTH):
        logger.warning("%s %s is readable by other users; restrict it with chmod 600", label, path)


def _read_credentials_file(cred_path: Path) -> dict[str, Any]:
    """The JSON object in the credentials file. Errors name the file, never its content."""
    if not cred_path.is_file():
        raise ConfigError(f"Credentials file not found: {cred_path}")
    warn_if_readable_by_others(cred_path, "Credentials file")
    try:
        data: Any = json.loads(cred_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Cannot read credentials file {cred_path}: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Credentials file {cred_path} must contain a JSON object")
    return data
