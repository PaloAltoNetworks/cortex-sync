# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Config file (INI), the optional .env file, and credentials loading.

Secrets come from environment variables first (a ``.env`` file in the current directory can supply them for
local use; real variables win), then from the JSON file named by ``credentials_file``.
Secret values are never logged or printed: the dataclass fields are excluded from ``repr``.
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
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv

from cortex_sync.common.exceptions import ConfigError

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_FILE = "cortex-sync.ini"
DOTENV_FILE = ".env"
# Every content type lives in its own folder under content/ (correlations now; BIOCs, XQL queries later).
DEFAULT_CORRELATIONS_DIR = "content/correlations"

ENV_API_KEY_ID = "CORTEX_SYNC_API_KEY_ID"
ENV_API_KEY = "CORTEX_SYNC_API_KEY"
ENV_AUTH_MODE = "CORTEX_SYNC_AUTH_MODE"
ENV_INSTANCE = "CORTEX_SYNC_INSTANCE"
ENV_BATCH_SIZE = "CORTEX_SYNC_BATCH_SIZE"
ENV_MAX_WORKERS = "CORTEX_SYNC_MAX_WORKERS"

# [sync]: how many rules go in one write call, and how many API calls run at the same time (default, min, max).
_BATCH_SIZE = (10, 1, 100)
_MAX_WORKERS = (5, 1, 32)

AUTH_MODES = ("standard", "advanced")
_API_KEY_LENGTH = 128  # every XSIAM API key has exactly this many characters
_API_KEY_ALPHABET = frozenset(string.ascii_letters + string.digits)
_INSTANCE_PREFIX = "instance:"
_TRUE_VALUES = {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class InstanceConfig:
    """One XSIAM tenant, from an ``[instance:<name>]`` section."""

    name: str
    xsiam_url: str
    api_url: str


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
    """Throughput settings from ``[sync]``, shared by every command that calls the API.

    ``batch_size``: rules per write call (push; verify later). ``max_workers``: API calls running at the same time
    (pull reads pages in parallel, push sends batches in parallel).
    """

    batch_size: int
    max_workers: int


@dataclass(frozen=True)
class AppConfig:
    """Everything a command needs to talk to one tenant and find its local files."""

    config_path: Path
    instance: InstanceConfig
    credentials: Credentials
    content: ContentConfig
    sync: SyncConfig


def load_config(path: Path, instance_name: str | None) -> AppConfig:
    """Read the config file at ``path`` and return the settings for ``instance_name``.

    When ``instance_name`` is None the file must define exactly one instance, which is used.
    """
    if not path.is_file():
        raise ConfigError(f"Config file not found: {path}")
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except configparser.Error as exc:
        raise ConfigError(f"Cannot parse config file {path}: {exc}") from exc

    instance = _load_instance(parser, instance_name, path)
    credentials = _load_credentials(parser, path)
    content = _load_content(parser, path)
    sync = _load_sync(parser, path)
    return AppConfig(config_path=path, instance=instance, credentials=credentials, content=content, sync=sync)


def _require(parser: configparser.ConfigParser, section: str, key: str, path: Path) -> str:
    if not parser.has_section(section):
        raise ConfigError(f"Missing section [{section}] in {path}")
    value = parser.get(section, key, fallback="").strip()
    if not value:
        raise ConfigError(f"Missing key '{key}' in section [{section}] of {path}")
    return value


def _derive_api_url(xsiam_url: str, section: str) -> str:
    """The Public API host is the tenant host with ``api-`` in front."""
    parts = urlsplit(xsiam_url)
    if not parts.hostname:
        raise ConfigError(f"Invalid xsiam_url in section [{section}]: {xsiam_url!r}")
    host = parts.netloc if parts.hostname.startswith("api-") else f"api-{parts.netloc}"
    return urlunsplit((parts.scheme, host, "", "", ""))


def _select_instance(parser: configparser.ConfigParser, name: str | None, path: Path) -> str:
    """Return the instance to use: the one asked for, or the only one defined."""
    known = sorted(s[len(_INSTANCE_PREFIX) :] for s in parser.sections() if s.startswith(_INSTANCE_PREFIX))
    listing = ", ".join(known) if known else "none"
    if name is None:
        if len(known) == 1:
            return known[0]
        if not known:
            raise ConfigError(f"No [{_INSTANCE_PREFIX}<name>] section in {path}")
        raise ConfigError(f"{path} defines several instances ({listing}); choose one with --instance or {ENV_INSTANCE}")
    if name not in known:
        raise ConfigError(f"Unknown instance '{name}' in {path}. Defined instances: {listing}")
    return name


def _load_instance(parser: configparser.ConfigParser, name: str | None, path: Path) -> InstanceConfig:
    name = _select_instance(parser, name, path)
    section = f"{_INSTANCE_PREFIX}{name}"

    xsiam_url = _require(parser, section, "xsiam_url", path).rstrip("/")
    allow_insecure = parser.get(section, "allow_insecure", fallback="false").strip().lower() in _TRUE_VALUES

    api_url = parser.get(section, "api_url", fallback="").strip().rstrip("/") or _derive_api_url(xsiam_url, section)
    for key, url in (("xsiam_url", xsiam_url), ("api_url", api_url)):
        scheme = urlsplit(url).scheme
        if scheme != "https" and not (scheme == "http" and allow_insecure):
            raise ConfigError(
                f"Key '{key}' in section [{section}] must use https (got {url!r}). "
                "Set allow_insecure = true only for local testing."
            )
    return InstanceConfig(name=name, xsiam_url=xsiam_url, api_url=api_url)


def _load_content(parser: configparser.ConfigParser, path: Path) -> ContentConfig:
    """Content folders, relative to the config file. ``[content]`` and its keys are optional."""
    base = path.resolve().parent
    correlations = parser.get("content", "correlations_dir", fallback="").strip() or DEFAULT_CORRELATIONS_DIR
    return ContentConfig(correlations_dir=(base / correlations).resolve())


def _load_sync(parser: configparser.ConfigParser, path: Path) -> SyncConfig:
    """``[sync]`` and its keys are optional. An environment variable wins over the file."""
    return SyncConfig(
        batch_size=_sync_int(parser, path, "batch_size", ENV_BATCH_SIZE, _BATCH_SIZE),
        max_workers=_sync_int(parser, path, "max_workers", ENV_MAX_WORKERS, _MAX_WORKERS),
    )


def _sync_int(parser: configparser.ConfigParser, path: Path, key: str, env: str, limits: tuple[int, int, int]) -> int:
    default, low, high = limits
    raw, source = os.environ.get(env, "").strip(), env
    if not raw:
        raw, source = parser.get("sync", key, fallback="").strip(), f"'{key}' in section [sync] of {path}"
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"Invalid {source}: {raw!r} is not a whole number") from None
    if not low <= value <= high:
        raise ConfigError(f"Invalid {source}: {value} is not between {low} and {high}")
    return value


def _check_auth_mode(mode: str, source: str) -> str:
    mode = mode.strip().lower()
    if mode not in AUTH_MODES:
        raise ConfigError(f"Invalid auth mode {mode!r} from {source}. Allowed: {', '.join(AUTH_MODES)}")
    return mode


def _credentials(api_key_id: str, api_key: str, auth_mode: str, source: str) -> Credentials:
    """Build Credentials after the checks the tenant would fail with a bare HTTP 401.

    Every XSIAM API key is exactly 128 letters and digits, and the key ID is a whole number.
    The messages give lengths and positions only, never the key.
    """
    if not api_key_id.isdigit():
        raise ConfigError(f"Invalid API key ID from {source}: it must be a whole number (the ID column in XSIAM)")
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
    return Credentials(api_key_id=api_key_id, api_key=api_key, auth_mode=auth_mode)


def _load_credentials(parser: configparser.ConfigParser, path: Path) -> Credentials:
    env_id = os.environ.get(ENV_API_KEY_ID, "").strip()
    env_key = os.environ.get(ENV_API_KEY, "").strip()
    env_mode = os.environ.get(ENV_AUTH_MODE, "").strip()

    if env_id and env_key:
        source = f"{ENV_API_KEY_ID}/{ENV_API_KEY}"
        return _credentials(env_id, env_key, _check_auth_mode(env_mode or "standard", ENV_AUTH_MODE), source)
    if env_id or env_key:
        raise ConfigError(f"Set both {ENV_API_KEY_ID} and {ENV_API_KEY}, or neither")

    file_value = (
        parser.get("credentials", "credentials_file", fallback="").strip() if parser.has_section("credentials") else ""
    )
    if not file_value:
        raise ConfigError(
            f"No credentials: set {ENV_API_KEY_ID} and {ENV_API_KEY}, "
            f"or set credentials_file in [credentials] of {path}"
        )
    cred_path = Path(file_value).expanduser()
    if not cred_path.is_absolute():
        cred_path = path.resolve().parent / cred_path
    return _read_credentials_file(cred_path, env_mode)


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


def _read_credentials_file(cred_path: Path, env_mode: str) -> Credentials:
    if not cred_path.is_file():
        raise ConfigError(f"Credentials file not found: {cred_path}")
    warn_if_readable_by_others(cred_path, "Credentials file")
    try:
        data: Any = json.loads(cred_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        # Report only the location; never echo file content.
        raise ConfigError(f"Cannot read credentials file {cred_path}: {type(exc).__name__}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Credentials file {cred_path} must contain a JSON object")
    for key in ("api_key_id", "api_key"):
        if not str(data.get(key, "")).strip():
            raise ConfigError(f"Missing key '{key}' in credentials file {cred_path}")
    mode = env_mode or str(data.get("auth_mode", "standard"))
    return _credentials(
        str(data["api_key_id"]).strip(),
        str(data["api_key"]).strip(),
        _check_auth_mode(mode, "credentials file" if not env_mode else ENV_AUTH_MODE),
        f"credentials file {cred_path}",
    )
