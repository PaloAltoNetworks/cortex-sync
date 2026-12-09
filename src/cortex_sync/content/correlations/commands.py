# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Correlations CLI verbs: ``pull``, ``status``, ``push``, ``verify`` and ``test``."""

import logging
import secrets
import shutil
import stat
import tempfile
import textwrap
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cortex_sync.common.exceptions import ContentError
from cortex_sync.content.correlations.files import (
    GLOBAL_RULE_ID,
    RULE_SUFFIX,
    VERSIONS_FILE,
    check_case_collisions,
    compute_changes,
    current_umask,
    is_rule_file,
    is_valid_global_rule_id,
    load_local_rules,
    load_versions,
    rule_file_name,
    same_rule,
    to_yaml,
    write_text_atomic,
    write_versions,
    yaml_files,
)
from cortex_sync.content.correlations.push import update_remote_correlations
from cortex_sync.content.correlations.query import run_rule_query
from cortex_sync.content.correlations.remote import CorrelationsReader, get_remote_correlations
from cortex_sync.content.correlations.verify import verify_rule_files
from cortex_sync.core.config import AppConfig
from cortex_sync.core.cortex_api.client import CortexClient

logger = logging.getLogger(__name__)

type Rule = dict[str, Any]

_MAX_LISTING = 300  # characters of file names shown when --init deletes files that are not rules


def pull(config: AppConfig, *, init: bool, update: bool) -> None:
    """Retrieve rules from the tenant and write them to local rule files. Never changes the tenant."""
    if init == update:
        raise ValueError("exactly one of init or update must be set")
    client = CortexClient(config.instance, config.credentials)
    get_correlations(
        client,
        config.content.correlations_dir,
        init=init,
        config_path=config.config_path,
        max_workers=config.sync.max_workers,
    )


def get_correlations(
    client: CorrelationsReader, directory: Path, *, init: bool, config_path: Path | None = None, max_workers: int = 1
) -> None:
    """Pull every custom rule into ``directory``.

    ``init`` replaces everything in the folder with the tenant's rules; otherwise rules are created and updated only.
    Nothing on disk changes until the tenant has been read completely and every check has passed.
    ``config_path`` is the config file in use; ``init`` refuses to clear a folder that holds it.
    ``max_workers`` tenant pages are read at the same time.
    """
    logger.info("Attempting to pull correlations from XSIAM and update local files")
    # Local checks first, so a bad folder or file stops the command before any API call.
    if init:
        _check_safe_to_clear(directory, config_path)
    local = {} if init else load_local_rules(directory)
    remote = get_remote_correlations(client, max_workers=max_workers)
    _check_remote_ids(remote)
    if not remote:
        logger.info("The tenant has no custom correlation rules; local files were not changed")
        return
    try:
        if init:
            _init(directory, remote)
        else:
            _update(directory, remote, {rule_id: (lr.path, lr.content) for rule_id, lr in local.items()})
            _refresh_versions(directory)
    except OSError as exc:
        raise ContentError(f"Cannot write rule files in {directory}: {exc}") from exc


def _check_safe_to_clear(directory: Path, config_path: Path | None) -> None:
    """``--init`` deletes everything in the folder; refuse when that would delete more than rule files.

    Refused: a filesystem root, the home folder, a folder that holds (at any depth) the config file in use, and a
    folder with a ``.git`` entry (a repository root). This catches a ``correlations_dir`` set to ``.`` or ``..``.
    """
    target = directory.resolve()
    reason = None
    if target == Path(target.anchor):
        reason = "it is a filesystem root"
    elif target == Path.home().resolve():
        reason = "it is your home folder"
    elif config_path is not None and config_path.resolve().is_relative_to(target):
        reason = f"it holds the config file {config_path}"
    elif (target / ".git").exists():
        reason = "it holds a .git entry (a repository root)"
    if reason is not None:
        raise ContentError(
            f"Refusing to clear {target} for pull --init: {reason}. Set correlations_dir in [content] to a folder "
            "used only for correlation rules, e.g. ./content/correlations"
        )


def _check_remote_ids(remote: list[Rule]) -> None:
    """Every ID must be a safe file name, and no two IDs may differ only in case (they would share one file on
    case-insensitive file systems such as macOS and Windows)."""
    invalid = [rule for rule in remote if not is_valid_global_rule_id(rule[GLOBAL_RULE_ID])]
    if invalid:
        names = ", ".join(f"{r.get('name', '<no name>')!r} ({GLOBAL_RULE_ID} {r[GLOBAL_RULE_ID]!r})" for r in invalid)
        raise ContentError(
            f"Cannot use these {GLOBAL_RULE_ID} values as file names (allowed: 1-64 of A-Z a-z 0-9 . _ -, "
            f"not starting with '.'); local files were not changed: {names}"
        )
    check_case_collisions(str(rule[GLOBAL_RULE_ID]) for rule in remote)


def _init(directory: Path, remote: list[Rule]) -> None:
    """Replace the folder and everything in it (rule files, the versions file, other files, subfolders) with the
    tenant's rules and a new versions file.

    The new folder is built next to the old one, then swapped in with two renames; if the swap fails the old folder
    is put back. So a failure at any point leaves the folder as it was. Symlinks inside the old folder are removed,
    never followed. When ``directory`` is itself a symlink, the folder it points to is replaced.
    """
    target = directory.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=target.parent, prefix=f".{target.name}-new-"))
    try:
        dump_correlations(target, [(staging / rule_file_name(rule[GLOBAL_RULE_ID]), rule) for rule in remote])
        _refresh_versions(staging)
        if target.is_dir():
            _warn_about_other_entries(target)
            staging.chmod(stat.S_IMODE(target.stat().st_mode))  # keep the folder's permissions
            _swap(target, staging)
        else:
            staging.chmod(0o777 & ~current_umask())
            staging.rename(target)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _swap(target: Path, staging: Path) -> None:
    """Put ``staging`` in place of ``target`` and delete the old ``target``."""
    old = target.with_name(f".{target.name}-old-{secrets.token_hex(4)}")
    target.rename(old)
    try:
        staging.rename(target)
    except BaseException:
        old.rename(target)
        raise
    try:
        shutil.rmtree(old)
    except OSError as exc:
        logger.warning("Rule files were replaced, but the old folder %s could not be deleted: %s", old, exc)


def _warn_about_other_entries(directory: Path) -> None:
    others = [path for path in sorted(directory.iterdir()) if not is_rule_file(path) and path.name != VERSIONS_FILE]
    if not others:
        return
    shown = ", ".join(path.name + ("/" if path.is_dir() and not path.is_symlink() else "") for path in others)
    logger.warning(
        "Deleting %d files and folders in %s that are not %s rule files: %s",
        len(others),
        directory,
        RULE_SUFFIX,
        textwrap.shorten(shown, width=_MAX_LISTING, placeholder=" ..."),
    )


def _update(directory: Path, remote: list[Rule], local: Mapping[str, tuple[Path, Rule]]) -> None:
    """Create files for new rules and rewrite changed ones in place. Delete nothing.

    A new rule's file name must not already be taken by a file that holds another rule (or differs only in case).
    """
    existing_names = {path.name.casefold(): path for path in yaml_files(directory)}
    writes: list[tuple[Path, Rule]] = []
    created = updated = unchanged = 0
    for rule in remote:
        rule_id = rule[GLOBAL_RULE_ID]
        if rule_id in local:
            path, content = local[rule_id]
            if same_rule(content, rule):
                unchanged += 1
                continue
            logger.debug("Rule %s changed in the tenant; rewriting %s", rule_id, path.name)
            writes.append((path, rule))
            updated += 1
            continue
        target = directory / rule_file_name(rule_id)
        taken = existing_names.get(target.name.casefold())
        if taken is not None:
            raise ContentError(
                f"Cannot create {target.name} for new rule {rule_id!r}: {taken.name} already exists and holds "
                f"another rule; local files were not changed"
            )
        logger.debug("Rule %s is new; creating %s", rule_id, target.name)
        existing_names[target.name.casefold()] = target
        writes.append((target, rule))
        created += 1

    logger.info("Rules: %d new, %d changed, %d unchanged", created, updated, unchanged)
    if writes:
        directory.mkdir(parents=True, exist_ok=True)
        dump_correlations(directory, writes)
    else:
        logger.info("Local files are up to date")


def dump_correlations(directory: Path, writes: list[tuple[Path, Rule]]) -> None:
    """Write each rule to its file (atomically)."""
    logger.info("Writing %d rule files to %s", len(writes), directory)
    for path, rule in writes:
        write_text_atomic(path, to_yaml(rule))


def _refresh_versions(directory: Path) -> None:
    """Rebuild the versions file from the rule files now in the folder."""
    rules = [local.content for local in load_local_rules(directory, warn=False).values()]  # warned when loaded first
    if write_versions(directory, rules):
        logger.debug("Updated the versions file for %d rules", len(rules))


def status(config: AppConfig, *, detailed: bool = False) -> None:
    """Print how many local rules were added, modified and deleted since the last pull or push. No API call.

    Compares the rule files with the versions file. ``detailed`` also lists each changed ``global_rule_id``.
    """
    directory = config.content.correlations_dir
    local = load_local_rules(directory)
    if local and not (directory / VERSIONS_FILE).exists():
        logger.warning("%s not found in %s; every rule counts as added", VERSIONS_FILE, directory)
    changes = compute_changes(local, load_versions(directory))
    if detailed:
        for rule_id, change in changes.items():
            print(f"{rule_id}  {change}")
    counts = Counter(changes.values())
    print(f"Added: {counts['added']}, Modified: {counts['modified']}, Deleted: {counts['deleted']}")


def push(config: AppConfig, *, fail_fast: bool = False) -> int:
    """Update the tenant from the local rule files. Return the exit code: 0 all pushed, 1 some rules failed.

    Raises PushAbortedError (exit code 2) when it stops before writing anything.
    """
    logger.info("Attempting to push local correlations to XSIAM")
    client = CortexClient(config.instance, config.credentials)
    return update_remote_correlations(
        client,
        config.content.correlations_dir,
        batch_size=config.sync.batch_size,
        max_workers=config.sync.max_workers,
        fail_fast=fail_fast,
    )


def verify(config: AppConfig, *, verify_all: bool, files: tuple[Path, ...]) -> int:
    """Check rule files with the tenant, without creating or changing anything. Return 0 all valid, else 1.

    ``verify_all`` checks every rule file in the rules folder; otherwise only ``files``.
    """
    if verify_all == bool(files):
        raise ValueError("exactly one of verify_all or files must be set")
    client = CortexClient(config.instance, config.credentials)
    return verify_rule_files(
        client,
        config.content.correlations_dir,
        () if verify_all else files,
        batch_size=config.sync.batch_size,
        max_workers=config.sync.max_workers,
    )


def test(
    config: AppConfig,
    *,
    file: Path,
    timeframe: Mapping[str, int],
    range_text: str,
    output: Path | None,
    timeout: float,
) -> int:
    """Run a rule's XQL over a time range, without saving anything in the tenant. Return 0 when the query ran."""
    client = CortexClient(config.instance, config.credentials)
    return run_rule_query(client, file, timeframe, range_text, output=output, timeout=timeout)
