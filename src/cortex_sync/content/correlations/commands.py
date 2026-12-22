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
from collections.abc import Mapping, Set
from pathlib import Path
from typing import Any

from cortex_sync.common.exceptions import ContentError
from cortex_sync.content.correlations.files import (
    DELETED,
    GLOBAL_RULE_ID,
    INTERNALS_DIR,
    NAME,
    RULE_SUFFIX,
    LocalRule,
    blank_rule,
    check_case_collisions,
    compute_changes,
    current_umask,
    is_valid_global_rule_id,
    load_local_rules,
    load_versions,
    other_versions_paths,
    pulled_versions,
    read_rule_file,
    read_versions,
    rule_file_names,
    same_rule,
    shown_path,
    to_yaml,
    versions_path,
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

_MAX_LISTING = 300  # characters of file names or rule IDs shown in a --init warning


def pull(config: AppConfig, *, init: bool, update: bool) -> None:
    """Retrieve rules from the tenant and write them to local rule files. Never changes the tenant."""
    if init == update:
        raise ValueError("exactly one of init or update must be set")
    client = CortexClient(config.instance, config.credentials, timeout=config.sync.request_timeout)
    get_correlations(
        client,
        config.content.correlations_dir,
        instance=config.instance.name,
        init=init,
        config_path=config.config_path,
        max_workers=config.sync.max_workers,
    )


def get_correlations(
    client: CorrelationsReader,
    directory: Path,
    *,
    instance: str | None,
    init: bool,
    config_path: Path | None = None,
    max_workers: int = 1,
) -> None:
    """Pull every custom rule into ``directory``.

    ``init`` replaces the ``.yaml`` files with the tenant's rules (other files are kept). Otherwise (update) files are
    created, rewritten and renamed from the tenant, and files of rules deleted in the tenant are removed. Either way
    each file is named after its rule (see ``rule_file_names``) and the tenant's rules are recorded in the versions
    file of ``instance`` (``prod`` when None), which never loses an ID; other instances' versions files are not changed.
    Nothing on disk changes until the tenant has been read completely and every check has passed.
    ``config_path`` is the config file in use; ``init`` refuses to clear a folder that holds it.
    ``max_workers`` tenant pages are read at the same time.
    """
    logger.info("Attempting to pull correlations from XSIAM and update local files")
    # Local checks first, so a bad folder or file stops the command before any API call.
    if init:
        _check_safe_to_clear(directory, config_path)
    local = {} if init else load_local_rules(directory)
    versions = load_versions(directory, instance)
    others = {path: read_versions(path) for path in other_versions_paths(directory, instance)} if init else {}
    remote = get_remote_correlations(client, max_workers=max_workers)
    _check_remote_ids(remote)
    if not remote:
        logger.info("The tenant has no custom correlation rules; local files were not changed")
        return
    try:
        if init:
            _init(directory, remote, instance, versions)
        else:
            _update(directory, remote, local, versions)
            write_versions(versions_path(directory, instance), pulled_versions(versions, remote))
    except OSError as exc:
        raise ContentError(f"Cannot write rule files in {directory}: {exc}") from exc
    _warn_about_other_instances(others, {str(rule[GLOBAL_RULE_ID]) for rule in remote})


def _warn_about_other_instances(others: Mapping[Path, Mapping[str, str]], in_files: Set[str]) -> None:
    """After ``--init``: name the rules listed in other instances' versions files that have no rule file now. The rule
    files are shared, so the next push to such a tenant deletes them there."""
    for path, versions in others.items():
        missing = sorted(
            rule_id for rule_id, digest in versions.items() if digest != DELETED and rule_id not in in_files
        )
        if missing:
            logger.warning(
                "%d rules in %s have no rule file now, so the next push to that tenant deletes them. To keep them, run "
                "pull --update from that tenant before you commit: %s",
                len(missing),
                path.name,
                textwrap.shorten(", ".join(missing), width=_MAX_LISTING, placeholder=" ..."),
            )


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
    """Every ID must be valid (it names the file of a rule without a usable name), and no two IDs may differ only in
    case."""
    invalid = [rule for rule in remote if not is_valid_global_rule_id(rule[GLOBAL_RULE_ID])]
    if invalid:
        names = ", ".join(f"{r.get(NAME, '<no name>')!r} ({GLOBAL_RULE_ID} {r[GLOBAL_RULE_ID]!r})" for r in invalid)
        raise ContentError(
            f"Cannot use these {GLOBAL_RULE_ID} values (allowed: 1-64 of A-Z a-z 0-9 . _ -, "
            f"not starting with '.'); local files were not changed: {names}"
        )
    check_case_collisions(str(rule[GLOBAL_RULE_ID]) for rule in remote)


def _init(directory: Path, remote: list[Rule], instance: str | None, versions: Mapping[str, str]) -> None:
    """Replace the ``.yaml`` files with the tenant's rules and record them in the versions file of ``instance``.

    The internals folder is copied, so other instances' versions files stay as they are. Everything else in the folder
    (other files, subfolders, symlinks) is kept, with a warning that lists it.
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
        names = rule_file_names(remote)
        dump_correlations(target, [(staging / names[str(rule[GLOBAL_RULE_ID])], rule) for rule in remote])
        if (target / INTERNALS_DIR).is_dir():
            shutil.copytree(target / INTERNALS_DIR, staging / INTERNALS_DIR, symlinks=True)
        write_versions(versions_path(staging, instance), pulled_versions(versions, remote))
        if target.is_dir():
            others = _other_entries(target)
            _warn_about_other_entries(target, others)
            staging.chmod(stat.S_IMODE(target.stat().st_mode))  # keep the folder's permissions
            for path in others:  # no name clash: staging holds only .yaml files and the internals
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
    """Entries ``--init`` keeps: everything except ``*.yaml`` files (and symlinks, never followed) and the internals
    folder (copied instead). Subfolders are kept even when their name ends with ``.yaml``."""
    return [
        path
        for path in sorted(directory.iterdir())
        if path.name != INTERNALS_DIR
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


def _update(directory: Path, remote: list[Rule], local: Mapping[str, LocalRule], versions: Mapping[str, str]) -> None:
    """Make the files match the tenant: create files for new rules, rewrite changed ones, rename the files of renamed
    rules and remove the files of rules deleted in the tenant.

    Deleted in the tenant: with a hash in the versions file (synced before) but no longer in the tenant. Files of rules
    never synced (new local rules, not in the versions file) and restored files (marked ``deleted`` in it) are kept,
    and their names are not given to tenant rules.
    Every file is written before any is removed, so a failure part way leaves duplicate IDs (which stop the next
    command) rather than a missing rule (which push would delete from the tenant).
    """
    in_tenant = {str(rule[GLOBAL_RULE_ID]) for rule in remote}
    managed = {rule_id for rule_id, digest in versions.items() if digest != DELETED}
    deleted = sorted(rule_id for rule_id in managed & local.keys() if rule_id not in in_tenant)
    never_pulled = [rule for rule_id, rule in local.items() if rule_id not in in_tenant and rule_id not in managed]
    names = rule_file_names(
        remote,
        current={rule_id: rule.path.name for rule_id, rule in local.items() if rule_id in in_tenant},
        reserved=(rule.path.name for rule in never_pulled),
    )

    writes: list[tuple[Path, Rule]] = []
    stale: list[Path] = []  # old files of renamed rules, files of deleted rules
    created = updated = renamed = unchanged = 0
    for rule in remote:
        rule_id = str(rule[GLOBAL_RULE_ID])
        target = directory / names[rule_id]
        existing = local.get(rule_id)
        if existing is None:
            logger.debug("Rule %s is new; creating %s", rule_id, target.name)
            created += 1
        elif existing.path.name != target.name:
            logger.debug("Rule %s was renamed in the tenant; moving %s to %s", rule_id, existing.path.name, target.name)
            stale.append(existing.path)
            renamed += 1
        elif not same_rule(existing.content, rule):
            logger.debug("Rule %s changed in the tenant; rewriting %s", rule_id, target.name)
            updated += 1
        else:
            unchanged += 1
            continue
        writes.append((target, rule))
    for rule_id in deleted:
        logger.info("Rule %s was deleted in the tenant; removing %s", rule_id, local[rule_id].path.name)
        stale.append(local[rule_id].path)

    logger.info("Rules: %d new, %d changed, %d renamed, %d unchanged", created, updated, renamed, unchanged)
    if writes:
        directory.mkdir(parents=True, exist_ok=True)
        dump_correlations(directory, writes)
    elif not stale:
        logger.info("Local files are up to date")
    _remove_stale(stale, [path for path, _ in writes])


def _remove_stale(stale: list[Path], written: list[Path]) -> None:
    """Remove the files no rule uses any more, after the new files were written.

    A stale file another rule was just written to is kept. On a case-insensitive file system (macOS, Windows) a
    stale ``Okta.yaml`` and a written ``okta.yaml`` are one file that kept the old case: it is renamed to the new one.
    """
    written_names = {path.name for path in written}
    by_casefold = {path.name.casefold(): path for path in written}
    for path in stale:
        if path.name in written_names:
            continue
        target = by_casefold.get(path.name.casefold())
        if target is not None and path.exists() and path.samefile(target):
            path.rename(target)  # fix the case
        else:
            path.unlink(missing_ok=True)


def dump_correlations(directory: Path, writes: list[tuple[Path, Rule]]) -> None:
    """Write each rule to its file (atomically)."""
    logger.info("Writing %d rule files to %s", len(writes), directory)
    for path, rule in writes:
        write_text_atomic(path, to_yaml(rule))


def new(directory: Path, name: str) -> None:
    """Create a rule file named after ``name`` (see ``rule_file_names``) in ``directory``, with the fields of the first
    readable rule file, every value empty except a new ``global_rule_id`` (a UUID) and ``name``.

    Raises ContentError when ``name`` is empty or another rule file already has it. Does nothing (and suggests
    ``pull --init``) when there is no rule file to copy. Never overwrites a file. Needs no tenant: no instance, URL,
    key or API call.
    """
    name = name.strip()
    if not name:
        raise ContentError("The rule name is empty; give it with -n NAME")
    paths = yaml_files(directory)
    rules: list[LocalRule] = []
    for path in paths:
        try:
            rules.append(read_rule_file(path))
        except ContentError as exc:
            logger.warning("Skipping %s: %s", path.name, exc)
    if not rules:
        logger.info(
            "No rule files in %s to copy the fields from; run 'cortex-sync correlations pull --init' first",
            shown_path(directory),
        )
        return
    for rule in rules:
        if rule.content.get(NAME) == name:
            raise ContentError(f"{shown_path(rule.path)} already has the name {name!r}; rule names must be unique")
    rule_id = str(uuid.uuid4())
    content = blank_rule(rules[0].content, rule_id, name)
    target = directory / rule_file_names([content], reserved=(path.name for path in paths))[rule_id]
    try:
        with target.open("x", encoding="utf-8", newline="\n") as handle:  # "x": never overwrite
            handle.write(to_yaml(content))
    except OSError as exc:
        raise ContentError(f"Cannot create {shown_path(target)}: {exc}") from exc
    logger.info("Created new rule file %s", shown_path(target))


def status(directory: Path, instance: str | None, *, detailed: bool = False) -> None:
    """Print how many local rules in ``directory`` were added, modified and deleted since the last pull or
    push of ``instance`` (``prod`` when None).

    Compares the rule files with the versions file of the instance. ``detailed`` also lists each changed
    ``global_rule_id``. Needs no URL, key or API call.
    """
    local = load_local_rules(directory)
    path = versions_path(directory, instance)
    if local and not path.exists():
        logger.warning("%s not found; every rule counts as added", shown_path(path))
    changes = compute_changes(local, read_versions(path))
    if detailed:
        for rule_id, change in changes.items():
            print(f"{rule_id}  {change}")
    counts = Counter(changes.values())
    print(f"Added: {counts['added']}, Modified: {counts['modified']}, Deleted: {counts['deleted']}")


def push(config: AppConfig, *, fail_fast: bool = False, allow_delete_all: bool = False) -> int:
    """Update the tenant from the local rule files and record the result in the instance's versions file.

    Return the exit code: 0 all pushed, 1 some rules failed or the versions file could not be written.
    Raises PushAbortedError (exit code 2) when it stops before writing anything.
    """
    logger.info("Attempting to push local correlations to XSIAM")
    client = CortexClient(config.instance, config.credentials, timeout=config.sync.request_timeout)
    return update_remote_correlations(
        client,
        config.content.correlations_dir,
        instance=config.instance.name,
        batch_size=config.sync.batch_size,
        max_workers=config.sync.max_workers,
        fail_fast=fail_fast,
        allow_delete_all=allow_delete_all,
    )


def verify(config: AppConfig, *, verify_all: bool, files: tuple[Path, ...]) -> int:
    """Check rule files with the tenant, without creating or changing anything. Return 0 all valid, else 1.

    ``verify_all`` checks every rule file in the rules folder; otherwise only ``files``.
    """
    if verify_all == bool(files):
        raise ValueError("exactly one of verify_all or files must be set")
    client = CortexClient(config.instance, config.credentials, timeout=config.sync.request_timeout)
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
    client = CortexClient(config.instance, config.credentials, timeout=config.sync.request_timeout)
    return run_rule_query(
        client, file, timeframe, range_text, directory=config.content.correlations_dir, output=output, timeout=timeout
    )
