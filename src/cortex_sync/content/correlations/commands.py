# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Correlations CLI verbs: ``new``, ``pull``, ``status``, ``push``, ``verify`` and ``test``."""

import logging
import secrets
import shutil
import stat
import tempfile
import textwrap
import uuid
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cortex_sync.common.exceptions import ContentError
from cortex_sync.content.correlations.files import (
    GLOBAL_RULE_ID,
    RULE_SUFFIX,
    VERSIONS_FILE,
    LocalRule,
    blank_rule,
    check_case_collisions,
    compute_changes,
    current_umask,
    is_valid_global_rule_id,
    load_local_rules,
    load_versions,
    read_rule_file,
    rule_file_name,
    rule_hash,
    same_rule,
    shown_path,
    to_yaml,
    write_text_atomic,
    write_version_hashes,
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

_MAX_LISTING = 300  # characters of file names shown when --init keeps files that are not rules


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

    ``init`` replaces the ``.yaml`` files with the tenant's rules (other files are kept). Otherwise (update) files are
    created and
    rewritten from the tenant, and files of rules deleted in the tenant are removed. Either way the versions file is
    rewritten from the tenant's rules. Nothing on disk changes until the tenant has been read completely and every
    check has passed.
    ``config_path`` is the config file in use; ``init`` refuses to clear a folder that holds it.
    ``max_workers`` tenant pages are read at the same time.
    """
    logger.info("Attempting to pull correlations from XSIAM and update local files")
    # Local checks first, so a bad folder or file stops the command before any API call.
    if init:
        _check_safe_to_clear(directory, config_path)
    local = {} if init else load_local_rules(directory)
    versions = {} if init else load_versions(directory)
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
            _remove_deleted(remote, local, versions)
            _write_pulled_versions(directory, remote, versions)
    except OSError as exc:
        raise ContentError(f"Cannot write rule files in {directory}: {exc}") from exc


def _check_safe_to_clear(directory: Path, config_path: Path | None) -> None:
    """``--init`` deletes the ``.yaml`` files in the folder; refuse when those may not be rule files.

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
            "used only for correlation rules, e.g. ./correlations"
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
    """Replace the ``.yaml`` files and the versions file with the tenant's rules and a new versions file.

    Everything else in the folder (other files, subfolders, symlinks) is kept, with a warning that lists it.
    The new folder is built next to the old one, the kept entries are moved into it, then it is swapped in with two
    renames. If anything fails, the kept entries are moved back and the old folder is put back, so the folder is left
    as it was. Symlinks are moved or removed, never followed. When ``directory`` is itself a symlink, the folder it
    points to is replaced.
    """
    target = directory.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=target.parent, prefix=f".{target.name}-new-"))
    moved: list[Path] = []  # kept entries now in staging, to move back if the swap does not happen
    try:
        dump_correlations(target, [(staging / rule_file_name(rule[GLOBAL_RULE_ID]), rule) for rule in remote])
        write_versions(staging, remote)
        if target.is_dir():
            others = _other_entries(target)
            _warn_about_other_entries(target, others)
            staging.chmod(stat.S_IMODE(target.stat().st_mode))  # keep the folder's permissions
            for path in others:  # no name clash: staging holds only <id>.yaml files and the versions file
                path.rename(staging / path.name)
                moved.append(path)
            _swap(target, staging)
            moved.clear()
        else:
            staging.chmod(0o777 & ~current_umask())
            staging.rename(target)
    finally:
        if _move_back(staging, moved) and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _other_entries(directory: Path) -> list[Path]:
    """Entries ``--init`` keeps: everything except ``*.yaml`` files (and symlinks, never followed) and the versions
    file. Subfolders are kept even when their name ends with ``.yaml``."""
    return [
        path
        for path in sorted(directory.iterdir())
        if path.name != VERSIONS_FILE
        and not (path.name.endswith(RULE_SUFFIX) and (path.is_symlink() or not path.is_dir()))
    ]


def _move_back(staging: Path, moved: list[Path]) -> bool:
    """Move kept entries back from ``staging`` after a failure. False (and keep ``staging``) if one cannot be moved."""
    stuck = []
    for path in reversed(moved):
        try:
            (staging / path.name).rename(path)
        except OSError:
            stuck.append(path.name)
    if stuck:
        logger.error("Could not move %s back to %s; they are in %s", ", ".join(stuck), moved[0].parent, staging)
    return not stuck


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


def _warn_about_other_entries(directory: Path, others: list[Path]) -> None:
    """Name the kept files that are not rules. Hidden files (``.name``) and folders are kept without a mention."""
    files = [path for path in others if not path.name.startswith(".") and (path.is_symlink() or not path.is_dir())]
    if not files:
        return
    logger.warning(
        "Keeping %d files in %s that are not %s rule files: %s",
        len(files),
        directory,
        RULE_SUFFIX,
        textwrap.shorten(", ".join(path.name for path in files), width=_MAX_LISTING, placeholder=" ..."),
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


def _remove_deleted(remote: list[Rule], local: Mapping[str, LocalRule], versions: Mapping[str, str]) -> None:
    """Remove the files of rules deleted in the tenant: in the versions file (pulled before) but no longer in the
    tenant. Files of rules never pulled (new local rules, not in the versions file) are kept."""
    in_tenant = {str(rule[GLOBAL_RULE_ID]) for rule in remote}
    gone = sorted(rule_id for rule_id in versions.keys() & local.keys() if rule_id not in in_tenant)
    for rule_id in gone:
        logger.info("Rule %s was deleted in the tenant; removing %s", rule_id, local[rule_id].path.name)
        local[rule_id].path.unlink()


def _write_pulled_versions(directory: Path, remote: list[Rule], versions: Mapping[str, str]) -> None:
    """Record the tenant's rules. IDs already in the versions file but no longer in the tenant stay (with their old
    hash) until the next ``pull --init``: their files are gone, so ``status`` lists them as deleted and a push to
    another tenant (dev to prod) deletes them there too."""
    hashes = {str(rule[GLOBAL_RULE_ID]): rule_hash(rule) for rule in remote}
    kept = {rule_id: digest for rule_id, digest in versions.items() if rule_id not in hashes}
    if write_version_hashes(directory, kept | hashes):
        logger.debug("Updated the versions file: %d tenant rules, %d deleted in the tenant", len(hashes), len(kept))


def new(directory: Path) -> None:
    """Create ``<new uuid>.yaml`` in ``directory`` with the fields of the first readable rule file, every value empty
    except the new ``global_rule_id``. Does nothing (and suggests ``pull --init``) when there is no rule file to copy.
    Needs no tenant: no instance, URL, key or API call."""
    template = None
    for path in yaml_files(directory):
        try:
            template = read_rule_file(path)
            break
        except ContentError as exc:
            logger.warning("Skipping %s as a template: %s", path.name, exc)
    if template is None:
        logger.info(
            "No rule files in %s to copy the fields from; run 'cortex-sync correlations pull --init' first",
            shown_path(directory),
        )
        return
    rule_id = str(uuid.uuid4())
    target = directory / rule_file_name(rule_id)
    if target.exists():  # a UUID v4 clash: practically impossible, but never overwrite
        raise ContentError(f"{shown_path(target)} already exists; run the command again")
    try:
        write_text_atomic(target, to_yaml(blank_rule(template.content, rule_id)))
    except OSError as exc:
        raise ContentError(f"Cannot write {shown_path(target)}: {exc}") from exc
    logger.info("Created new rule template file %s", shown_path(target))


def status(directory: Path, *, detailed: bool = False) -> None:
    """Print how many local rules in ``directory`` were added, modified and deleted since the last pull.

    Compares the rule files with the versions file. ``detailed`` also lists each changed ``global_rule_id``.
    Needs no tenant: no instance, URL, key or API call.
    """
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
    return run_rule_query(
        client, file, timeframe, range_text, directory=config.content.correlations_dir, output=output, timeout=timeout
    )
