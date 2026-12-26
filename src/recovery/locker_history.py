"""Pair saved UAF state offline. Never resolve the historical absolute link."""
import hashlib
import json
import os
import plistlib
import re
import stat
from pathlib import Path

from assets.atomic import BASE, DOMAIN, SECURE_FIELDS, extract_entries
from assets.locker_links import LOCKER_NAME
from inventory.uaf import decode_keyed
from recovery.backup_tree import O_NOFOLLOW_ANY
from recovery.fingerprint import file_identity
from subscriptions.backup import BUILD

LATEST = "atomic_instance_latest.locker"
LOCKS = BASE / "locks" / DOMAIN


def saved_state(raw, field, kind):
    outer = plistlib.loads(raw, fmt=plistlib.FMT_BINARY)
    if (outer["SUCorePersistedStatePolicyVersion"] != "1.0"
            or outer["SUCorePersistedStateCoreVersion"] != "2.1.0"
            or outer["SUCorePersistedStateContentsType"] != "SoftwareUpdateCorePersistedStateFile"
            or set(outer[SECURE_FIELDS]) != {field}):
        raise ValueError("Unreviewed state format")
    archive = plistlib.loads(outer[SECURE_FIELDS][field], fmt=plistlib.FMT_BINARY)
    items = archive["$objects"]
    if (set(archive) != {"$version", "$archiver", "$objects", "$top"}
            or archive["$version"] != 100000 or archive["$top"] != {"root": plistlib.UID(1)}
            or not isinstance(items, list) or not 2 <= len(items) <= 512 or items[0] != "$null"
            or items[items[1]["$class"].data] != {"$classname": kind, "$classes": [kind, "NSObject"]}):
        raise ValueError("Unexpected historical state class")
    return decode_keyed(archive)


def check_pair(target, config, locker):
    """Only the observed single-instance historical layout is understood."""
    name = Path(target)
    asset = name.parent.parent.name
    if (str(name) != target or name.parent != LOCKS / asset / "shared_locks"
            or not asset or asset == ".." or not LOCKER_NAME.fullmatch(name.name)):
        raise ValueError("Unexpected historical reference")
    instance = name.stem[len("atomic_instance_"):]
    if (int(instance.replace("-", ""), 16) == 0
            or any(item["clientDomainName"] != DOMAIN or item["assetSetIdentifier"] != asset
                   or item["vendingAtomicInstanceForConfiguredEntries"] is not True
                   for item in (config, locker))
            or config["latestToVendFreshnessFromBuildVersion"] != BUILD
            or locker["latestDownloadedAtomicInstanceFreshnessFromBuildVersion"] != BUILD
            or config["latestAtomicInstanceToVend"] != instance
            or locker["latestDownloadedAtomicInstance"] != instance
            or locker["newerAtomicInstanceDiscovered"] != instance
            or locker["atomicInstancesDownloaded"] != [instance]):
        raise ValueError("Inconsistent historical instance")
    catalog = config["latestToVendCachedAssetSetID"]
    expected, observed = extract_entries(config), extract_entries(locker)
    if (not isinstance(catalog, str) or not catalog or locker["downloadedCatalogCachedAssetSetID"] != catalog
            or len(expected) != 1 or len(observed) != 1
            or expected[0]["sourceField"] != "autoAssetEntries"
            or observed[0]["sourceField"] != "configuredAssetEntries"
            or json.dumps(expected[0]["entry"], sort_keys=True, allow_nan=False)
            != json.dumps(observed[0]["entry"], sort_keys=True, allow_nan=False)):
        raise ValueError("Inconsistent historical configuration")


def read_saved(root, tree, key):
    """Require the same non-linked regular file that was hashed by the deep scan."""
    entry = tree["entries"][key]
    if (not stat.S_ISREG(entry["mode"]) or entry["linkCount"] != 1
            or not 0 < entry["size"] <= 1024 * 1024):
        raise ValueError("Unexpected historical file")
    fd = os.open(root / key, os.O_RDONLY | O_NOFOLLOW_ANY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if file_identity(os.fstat(fd)) != tree["stamps"][key]:
            raise ValueError("Historical file replaced")
        raw = stream.read(entry["size"] + 1)
        if (len(raw) != entry["size"] or hashlib.sha256(raw).digest() != entry["content"]
                or file_identity(os.fstat(fd)) != tree["stamps"][key]):
            raise ValueError("Historical file changed")
    return raw


def inspect_link(root, tree, key):
    entries = tree["entries"]
    if (len(key.parts) != 5 or not re.fullmatch(r"uaf-[0-9]{8}-[0-9]{6}", key.parts[0])
            or key.parts[1] != "mobileasset" or key.parent.name != "shared_locks"
            or not stat.S_ISLNK(entries[key]["mode"])):
        raise ValueError("Unexpected historical layout")
    target = entries[key]["target"]
    sibling = key.parent / Path(target).name
    folder = key.parents[2]
    config, = [p for p in entries if p.parent == folder and p.suffix == ".state"]
    if ({p for p in entries if p.parent == key.parent} != {key, sibling}
            or any((entries[p]["uid"], entries[p]["gid"]) != (0, 0)
                   or entries[p]["mode"] & 0o022 for p in (key, config, sibling))):
        raise ValueError("Unexpected historical ownership or siblings")
    config_raw = read_saved(root, tree, config)
    locker_raw = read_saved(root, tree, sibling)
    check_pair(target, saved_state(config_raw, "setConfiguration", "MADAutoSetConfiguration"),
               saved_state(locker_raw, "sharedLockSetStatus", "MAAutoAssetSetStatus"))
    if any(file_identity((root / p).lstat()) != tree["stamps"][p]
           for p in (key, config, sibling, *key.parents)):
        raise ValueError("Historical paths changed")


def inspect_lockers(root, tree):
    """Report consistency only. Neither the link nor its writable ancestors are trusted."""
    if tree["deep"] is not True:
        raise ValueError("Historical inspection needs a deep scan")
    candidates = {p for p in tree["entries"] if p.name == LATEST}
    orphaned = {p.parent for p in tree["entries"] if p.suffix == ".locker"
                and p.parent.name == "shared_locks" and p.parent / LATEST not in candidates}
    consistent = 0
    for key in candidates:
        try:
            inspect_link(root, tree, key)
            consistent += 1
        except (OSError, ValueError, RuntimeError, TypeError, AttributeError, KeyError,
                IndexError, OverflowError, plistlib.InvalidFileException):
            continue
    return {"observedLinks": len(candidates), "consistentPairs": consistent,
            "foldersMissingLink": len(orphaned), "unresolved": len(candidates) - consistent + len(orphaned),
            "scanComplete": not tree["errors"],
            "provenanceVerified": False, "liveRestorationVerified": False}
