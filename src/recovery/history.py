"""Read-only historical UAF evidence. Never manufacture a current-build backup."""
import os
import plistlib
import re
import sqlite3
import stat
import subprocess
import time
from contextlib import closing, contextmanager

from core.policy import load_profile
from inventory.uaf import decode_keyed
from subscriptions.backup import BUILD, MAX_ARCHIVE
from subscriptions.dependencies import canonical
from subscriptions.verified import (assert_stable, compare_configuration, owned_inventory,
                                    target_row, verify_archive)


def snapshot_names(entries):
    return sorted(name / "UAFAssetSubscriptions.db" for name in entries
                  if len(name.parts) == 1 and re.fullmatch(r"uaf-[0-9]{8}-[0-9]{6}", name.name))


def snapshot_stamp(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or path.resolve(strict=True) != path
            or info.st_nlink != 1 or not 0 < info.st_size <= 64 * 1024 * 1024):
        raise ValueError("Incomplete database snapshot")
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            os.lstat(str(path) + suffix)
        except FileNotFoundError:
            continue
        raise ValueError("Unexpected database sidecar")
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns


@contextmanager
def snapshot(path, owner):
    """Only detached historical databases. Never open the live database as immutable."""
    before = snapshot_stamp(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        tables = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if (not {"DbVersion", "UserInformation", "Subscriptions"} <= tables
                or db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or db.execute("SELECT k0 FROM DbVersion LIMIT 2").fetchall() != [(2,)]
                or db.execute("SELECT k0 FROM UserInformation LIMIT 2").fetchall() != [(owner,)]
                or db.execute("SELECT DISTINCT k4 COLLATE BINARY FROM Subscriptions LIMIT 2").fetchall()
                != [(owner,)]):
            raise ValueError("Historical database check failed")
        yield db
    if snapshot_stamp(path) != before:
        raise ValueError("Historical database changed")


def check_database(path, owner):
    with snapshot(path, owner):
        pass


def configuration(blob):
    """Restrict legacy input to the observed subscription, dictionary and date classes."""
    archive = plistlib.loads(blob, fmt=plistlib.FMT_BINARY)
    objects = archive["$objects"]
    if (set(archive) != {"$version", "$archiver", "$objects", "$top"}
            or archive["$version"] != 100000 or archive["$top"] != {"root": plistlib.UID(1)}
            or not isinstance(objects, list) or not 2 <= len(objects) <= 512 or objects[0] != "$null"):
        raise ValueError("Unexpected archive structure")
    fields = {
        "UAFAssetSetSubscription": {"$class", "name", "usageAliases", "assetSets", "expiration"},
        "NSDictionary": {"$class", "NS.keys", "NS.objects"},
        "NSDate": {"$class", "NS.time"},
    }
    for index, item in enumerate(objects):
        if isinstance(item, str) and index != 1:
            continue
        if not isinstance(item, dict):
            raise ValueError("Unexpected archive item")
        if "$classname" in item and index != 1:
            name = item["$classname"]
            if name not in fields or item != {"$classname": name, "$classes": [name, "NSObject"]}:
                raise ValueError("Unexpected class definition")
            continue
        name = objects[item["$class"].data]["$classname"]
        if (fields.get(name) != set(item) or (index == 1) != (name == "UAFAssetSetSubscription")):
            raise ValueError("Unexpected class or fields")
    return decode_keyed(archive)


def observations(db, targets, binary):
    rows = {}
    for target in targets:
        matches = db.execute("""
            SELECT CASE WHEN typeof(k2)='blob' AND length(k2) BETWEEN 1 AND ? THEN k2 END, k3
            FROM Subscriptions WHERE k0 COLLATE BINARY=? AND k1 COLLATE BINARY=? LIMIT 2
        """, (MAX_ARCHIVE, *target)).fetchall()
        if not matches:
            continue
        if len(matches) != 1 or matches[0][0] is None:
            raise ValueError("Ambiguous or incomplete subscription")
        blob, expiry = matches[0]
        expected = configuration(blob)
        if expected["name"] != target[1]:
            raise ValueError("Historical identity mismatch")
        native = verify_archive(binary, target[1], blob, expiry)
        compare_configuration({"configuration": expected, "subscription": target[1],
                               "expiration": expiry}, native)
        rows[target] = (native, expiry)
    return rows


def scan(directory):
    names = snapshot_names(entry.relative_to(directory) for entry in directory.iterdir())
    if len(names) > 64:
        raise ValueError("Too many historical snapshots")
    return {directory / name: snapshot_stamp(directory / name) for name in names}


def subscription_history(root, directory):
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise PermissionError("An ordinary desktop user is required")
    policy = load_profile(root / "profiles" / f"subscriptions-{BUILD}.json", BUILD)
    targets = [(item["subscriber"], item["subscription"]) for item in policy["remove"]]
    if (not targets or len(set(targets)) != len(targets)
            or any(subscriber in policy["protectedSubscribers"] for subscriber, _ in targets)):
        raise ValueError("Invalid historical targets")
    blockers = ["historical-source-build-unverified", "live-restoration-unverified"]
    report = {"schemaVersion": 1, "dryRun": True, "executionAuthorized": False,
              "sourceBuildVerified": False, "liveRestorationVerified": False,
              "blockers": blockers, "targetsReviewed": len(targets), "historyChecked": False}
    try:
        live = owned_inventory()
        snapshots = scan(directory)
        if not snapshots:
            blockers.append("no-historical-snapshots")
            return report
        history = {target: [] for target in targets}
        counts = []
        for path in snapshots:
            with snapshot(path, live["owners"][0]) as db:
                rows = observations(db, targets, root / "bin/uaf-inventory")
            counts.append(len(rows))
            for target, row in rows.items():
                history[target].append(row)

        now = time.time()
        covered = expired = conflicting = present = 0
        for target, copies in history.items():
            current = target_row(live, target, allow_absent=True)
            present += current is not None
            if not copies:
                continue
            covered += 1
            expired += any(0 < expiry <= now for _, expiry in copies)
            conflicting += len({canonical(copy) for copy in copies}) > 1
            if current is not None:
                for config, _ in copies:
                    compare_configuration(current, config)
        assert_stable(live)
        if snapshots != scan(directory):
            raise ValueError("Historical snapshots changed")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError,
            RuntimeError, sqlite3.Error, subprocess.SubprocessError, plistlib.InvalidFileException):
        # Discard partial counts and suppress paths, identities and native diagnostics.
        blockers.append("history-verification-failed")
        return report
    report.update(historyChecked=True, reconstructedBySnapshot=counts, reconstructed=sum(counts),
                  targetsCovered=covered, targetsExpired=expired, targetsConflicting=conflicting,
                  targetsPresentInLiveDatabase=present)
    if covered != len(targets):
        blockers.append("missing-historical-targets")
    if conflicting:
        blockers.append("conflicting-historical-targets")
    if expired:
        blockers.append("expired-historical-targets")
    return report
