# Copyright 2026 Palo Alto Networks, Inc.
# SPDX-License-Identifier: Apache-2.0

"""``pull``, ``status`` and ``new``: the commands that write or compare local files. They never change the tenant."""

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

from cortex_sync.common.exceptions import ContentError
from cortex_sync.content.engine.content_type import ContentApi, ContentType, Item
from cortex_sync.content.engine.files import (
    DELETED,
    INTERNALS_DIR,
    ITEM_SUFFIX,
    LocalItem,
    blank_item,
    check_case_collisions,
    compute_changes,
    current_umask,
    item_file_names,
    load_local_items,
    load_versions,
    other_versions_paths,
    pulled_versions,
    read_item_file,
    read_versions,
    same_item,
    shown_path,
    to_yaml,
    versions_path,
    write_text_atomic,
    write_versions,
    yaml_files,
)

logger = logging.getLogger(__name__)

_MAX_LISTING = 300  # characters of file names or keys shown in a --init warning


def pull_items(
    ct: ContentType,
    api: ContentApi,
    directory: Path,
    *,
    instance: str | None,
    init: bool,
    config_path: Path | None = None,
    max_workers: int = 1,
) -> None:
    """Pull every item into ``directory``.

    ``init`` replaces the ``.yaml`` files with the tenant's items (other files are kept). Otherwise (update) files are
    created, rewritten and renamed from the tenant, and files of items deleted in the tenant are removed. Either way
    each file is named after its item (see ``item_file_names``) and the tenant's items are recorded in the versions
    file of ``instance`` (``prod`` when None), which never loses a key; other instances' versions files are not
    changed. Nothing on disk changes until the tenant has been read completely and every check has passed.
    ``config_path`` is the config file in use; ``init`` refuses to clear a folder that holds it.
    ``max_workers`` calls read the tenant at the same time.
    """
    logger.info("Attempting to pull %s from XSIAM and update local files", ct.labels)
    # Local checks first, so a bad folder or file stops the command before any API call.
    if init:
        _check_safe_to_clear(ct, directory, config_path)
    local = {} if init else load_local_items(ct, directory)
    versions = load_versions(ct, directory, instance)
    others = {path: read_versions(ct, path) for path in other_versions_paths(ct, directory, instance)} if init else {}
    remote = api.fetch_all(max_workers=max_workers)
    _check_remote_keys(ct, remote)
    if not remote:
        logger.info("The tenant has no custom %s; local files were not changed", ct.title)
        return
    try:
        if init:
            _init(ct, directory, remote, instance, versions)
        else:
            _update(ct, directory, remote, local, versions)
            write_versions(versions_path(ct, directory, instance), pulled_versions(ct, versions, remote))
    except OSError as exc:
        raise ContentError(f"Cannot write {ct.noun} files in {directory}: {exc}") from exc
    _warn_about_other_instances(ct, others, {str(item[ct.key_field]) for item in remote})


def _warn_about_other_instances(ct: ContentType, others: Mapping[Path, Mapping[str, str]], in_files: Set[str]) -> None:
    """After ``--init``: name the items listed in other instances' versions files that have no file now. The files are
    shared, so the next push to such a tenant deletes them there."""
    for path, versions in others.items():
        missing = sorted(key for key, digest in versions.items() if digest != DELETED and key not in in_files)
        if missing:
            logger.warning(
                "%d %s in %s have no %s file now, so the next push to that tenant deletes them. To keep them, run "
                "pull --update from that tenant before you commit: %s",
                len(missing),
                ct.nouns,
                path.name,
                ct.noun,
                textwrap.shorten(", ".join(missing), width=_MAX_LISTING, placeholder=" ..."),
            )


def _check_safe_to_clear(ct: ContentType, directory: Path, config_path: Path | None) -> None:
    """``--init`` deletes the ``.yaml`` files in the folder; refuse when those may not be content files.

    Refused: a filesystem root, the home folder, a folder that holds (at any depth) the config file in use, and a
    folder with a ``.git`` entry (a repository root). This catches a content folder set to ``.`` or ``..``.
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
            f"Refusing to clear {target} for pull --init: {reason}. Set {ct.folder_setting} in [content] to a "
            f"folder used only for {ct.title}, e.g. ./{ct.name}"
        )


def _check_remote_keys(ct: ContentType, remote: list[Item]) -> None:
    """Every key must be valid (it names the file of an item without a usable name), and no two keys may differ only
    in case."""
    invalid = [item for item in remote if not ct.is_valid_key(item[ct.key_field])]
    if invalid:
        names = ", ".join(
            f"{item.get(ct.name_field, '<no name>')!r} ({ct.key_field} {item[ct.key_field]!r})" for item in invalid
        )
        raise ContentError(
            f"Cannot use these {ct.key_field} values (allowed: {ct.key_help}); local files were not changed: {names}"
        )
    check_case_collisions(ct, (str(item[ct.key_field]) for item in remote))


def _init(
    ct: ContentType, directory: Path, remote: list[Item], instance: str | None, versions: Mapping[str, str]
) -> None:
    """Replace the ``.yaml`` files with the tenant's items and record them in the versions file of ``instance``.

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
        names = item_file_names(ct, remote)
        _dump(ct, target, [(staging / names[str(item[ct.key_field])], item) for item in remote])
        if (target / INTERNALS_DIR).is_dir():
            shutil.copytree(target / INTERNALS_DIR, staging / INTERNALS_DIR, symlinks=True)
        write_versions(versions_path(ct, staging, instance), pulled_versions(ct, versions, remote))
        if target.is_dir():
            others = _other_entries(target)
            _warn_about_other_entries(ct, target, others)
            staging.chmod(stat.S_IMODE(target.stat().st_mode))  # keep the folder's permissions
            for path in others:  # no name clash: staging holds only .yaml files and the internals
                path.rename(staging / path.name)
                moved.append(path)
            _swap(ct, target, staging)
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
        and not (path.name.endswith(ITEM_SUFFIX) and (path.is_symlink() or not path.is_dir()))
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


def _swap(ct: ContentType, target: Path, staging: Path) -> None:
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
        logger.warning(
            "%s files were replaced, but the old folder %s could not be deleted: %s", ct.noun.capitalize(), old, exc
        )


def _warn_about_other_entries(ct: ContentType, directory: Path, others: list[Path]) -> None:
    """Name the kept files that are not content files. Hidden files (``.name``) and folders are not mentioned."""
    files = [path for path in others if not path.name.startswith(".") and (path.is_symlink() or not path.is_dir())]
    if not files:
        return
    logger.warning(
        "Keeping %d files in %s that are not %s %s files: %s",
        len(files),
        directory,
        ITEM_SUFFIX,
        ct.noun,
        textwrap.shorten(", ".join(path.name for path in files), width=_MAX_LISTING, placeholder=" ..."),
    )


def _update(
    ct: ContentType,
    directory: Path,
    remote: list[Item],
    local: Mapping[str, LocalItem],
    versions: Mapping[str, str],
) -> None:
    """Make the files match the tenant: create files for new items, rewrite changed ones, rename the files of renamed
    items and remove the files of items deleted in the tenant.

    Deleted in the tenant: with a hash in the versions file (synced before) but no longer in the tenant. Files of items
    never synced (new local items, not in the versions file) and restored files (marked ``deleted`` in it) are kept,
    and their names are not given to tenant items.
    Every file is written before any is removed, so a failure part way leaves duplicate keys (which stop the next
    command) rather than a missing item (which push would delete from the tenant).
    """
    noun = ct.noun.capitalize()
    in_tenant = {str(item[ct.key_field]) for item in remote}
    managed = {key for key, digest in versions.items() if digest != DELETED}
    deleted = sorted(key for key in managed & local.keys() if key not in in_tenant)
    never_pulled = [item for key, item in local.items() if key not in in_tenant and key not in managed]
    names = item_file_names(
        ct,
        remote,
        current={key: item.path.name for key, item in local.items() if key in in_tenant},
        reserved=(item.path.name for item in never_pulled),
    )

    writes: list[tuple[Path, Item]] = []
    stale: list[Path] = []  # old files of renamed items, files of deleted items
    created = updated = renamed = unchanged = 0
    for item in remote:
        key = str(item[ct.key_field])
        target = directory / names[key]
        existing = local.get(key)
        if existing is None:
            logger.debug("%s %s is new; creating %s", noun, key, target.name)
            created += 1
        elif existing.path.name != target.name:
            logger.debug("%s %s was renamed in the tenant; moving %s to %s", noun, key, existing.path.name, target.name)
            stale.append(existing.path)
            renamed += 1
        elif not same_item(ct, existing.content, item):
            logger.debug("%s %s changed in the tenant; rewriting %s", noun, key, target.name)
            updated += 1
        else:
            unchanged += 1
            continue
        writes.append((target, item))
    for key in deleted:
        logger.info("%s %s was deleted in the tenant; removing %s", noun, key, local[key].path.name)
        stale.append(local[key].path)

    logger.info(
        "%s: %d new, %d changed, %d renamed, %d unchanged",
        ct.nouns.capitalize(),
        created,
        updated,
        renamed,
        unchanged,
    )
    if writes:
        directory.mkdir(parents=True, exist_ok=True)
        _dump(ct, directory, writes)
    elif not stale:
        logger.info("Local files are up to date")
    _remove_stale(stale, [path for path, _ in writes])


def _remove_stale(stale: list[Path], written: list[Path]) -> None:
    """Remove the files no item uses any more, after the new files were written.

    A stale file another item was just written to is kept. On a case-insensitive file system (macOS, Windows) a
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


def _dump(ct: ContentType, directory: Path, writes: list[tuple[Path, Item]]) -> None:
    """Write each item to its file (atomically)."""
    logger.info("Writing %d %s files to %s", len(writes), ct.noun, directory)
    for path, item in writes:
        write_text_atomic(path, to_yaml(ct, item))


def new_item(ct: ContentType, directory: Path, name: str) -> None:
    """Create a file named after ``name`` (see ``item_file_names``) in ``directory``, with the fields of the first
    readable file, every value empty except a new key (a UUID) and the name.

    Raises ContentError when ``name`` is empty or another file already has it. Does nothing (and suggests
    ``pull --init``) when there is no file to copy. Never overwrites a file. Needs no tenant: no instance, URL, key or
    API call.
    """
    name = name.strip()
    if not name:
        raise ContentError(f"The {ct.noun} name is empty; give it with -n NAME")
    paths = yaml_files(directory)
    items: list[LocalItem] = []
    for path in paths:
        try:
            items.append(read_item_file(ct, path))
        except ContentError as exc:
            logger.warning("Skipping %s: %s", path.name, exc)
    if not items:
        logger.info(
            "No %s files in %s to copy the fields from; run 'cortex-sync %s pull --init' first",
            ct.noun,
            shown_path(directory),
            ct.name,
        )
        return
    for item in items:
        if item.content.get(ct.name_field) == name:
            raise ContentError(f"{shown_path(item.path)} already has the name {name!r}; {ct.noun} names must be unique")
    key = str(uuid.uuid4())
    content = blank_item(ct, items[0].content, key, name)
    target = directory / item_file_names(ct, [content], reserved=(path.name for path in paths))[key]
    try:
        with target.open("x", encoding="utf-8", newline="\n") as handle:  # "x": never overwrite
            handle.write(to_yaml(ct, content))
    except OSError as exc:
        raise ContentError(f"Cannot create {shown_path(target)}: {exc}") from exc
    logger.info("Created new %s file %s", ct.noun, shown_path(target))


def print_status(ct: ContentType, directory: Path, instance: str | None, *, detailed: bool = False) -> None:
    """Print how many local items in ``directory`` were added, modified and deleted since the last pull or push of
    ``instance`` (``prod`` when None).

    Compares the files with the versions file of the instance. ``detailed`` also lists each changed key. Needs no
    URL, key or API call.
    """
    local = load_local_items(ct, directory)
    path = versions_path(ct, directory, instance)
    if local and not path.exists():
        logger.warning("%s not found; every %s counts as added", shown_path(path), ct.noun)
    changes = compute_changes(ct, local, read_versions(ct, path))
    if detailed:
        for key, change in changes.items():
            print(f"{key}  {change}")
    counts = Counter(changes.values())
    print(f"Added: {counts['added']}, Modified: {counts['modified']}, Deleted: {counts['deleted']}")
