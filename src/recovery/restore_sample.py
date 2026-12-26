"""Compare separately restored source checkouts as data. Never execute a restored file."""
import os

from recovery.backup_tree import differences, scan_tree
from recovery.fingerprint import file_identity
from subscriptions.private import open_parent


def private_container(path, children):
    """Pin the private directory's identity and exact layout for a later recheck."""
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("A canonical private directory is required")
    fd, _ = open_parent(path / "checkout")
    try:
        before = file_identity(os.fstat(fd))
        if (set(os.listdir(fd)) != children or before != file_identity(os.fstat(fd))
                or before != file_identity(path.lstat())):
            raise ValueError("Unexpected directory layout or concurrent edit")
        return before
    finally:
        os.close(fd)


def overlap(first, second):
    # Check filesystem identities as well as names on case-insensitive volumes.
    return (any(first.samefile(path) for path in (second, *second.parents))
            or any(second.samefile(path) for path in first.parents))


def checked_sample_root(sample, sources, destination, archive_device):
    stamp = private_container(sample, {"checkout", "legacy"})
    if stamp[0] == archive_device or any(overlap(sample, root) for root in (*sources.values(), destination)):
        raise ValueError("Restored checkouts must be isolated from sources and archive")
    return stamp


def compare_restored(sample, sources, destination, archive_device, legacy):
    """Scope each comparison to a repository, including ignored files and .git."""
    original = checked_sample_root(sample, sources, destination, archive_device)
    details = {}
    restored = {}
    pairs = {
        "checkout": (sources["checkout"], destination / "checkout"),
        "legacy": (sources["recovery"] / legacy, destination / "recovery" / legacy),
    }
    for label, (source, archived) in pairs.items():
        live = scan_tree(source, deep=True, device=sources["checkout"].stat().st_dev)
        copy = scan_tree(archived, deep=True, device=archive_device)
        tree = restored[label] = scan_tree(sample / label, deep=True, device=original[0])
        details[label] = {"sourceToArchive": differences(live, copy),
                          "archiveToSample": differences(copy, tree)}

    for label, tree in restored.items():
        again = scan_tree(sample / label, deep=False, device=original[0])
        if again["stamps"] != tree["stamps"] or again["errors"] != tree["errors"]:
            raise ValueError("Restored checkout changed")
    if checked_sample_root(sample, sources, destination, archive_device) != original:
        raise ValueError("Restored directory changed")
    return details
