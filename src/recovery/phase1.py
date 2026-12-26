"""Phase 1 rehearsal. No copying, volume management, privilege escalation or restoration."""
import os
import re
import sqlite3
import stat
import subprocess
import uuid
from contextlib import closing
from pathlib import Path

from inventory.security import observe, security_status
from recovery.backup_tree import scan_tree, differences
from subscriptions.backup import MAX_RECORD
from subscriptions.private import open_parent, read_private
from subscriptions.verified import owned_inventory, verify_subscription

DATA = Path("/System/Volumes/Data")
LEGACY = Path("tools/mac-debloat")
DISKUTIL = "/usr/sbin/diskutil"


def media_evidence(info, external):
    """Require affirmative evidence of external physical APFS storage and encryption."""
    if not isinstance(info, dict) or not isinstance(external, dict):
        return False
    disks = external.get("AllDisks")
    stores = info.get("APFSPhysicalStores")
    return (info.get("Internal") is False and info.get("FilesystemType") == "apfs"
            and info.get("FileVault") is True and info.get("GlobalPermissionsEnabled") is True
            and isinstance(disks, list) and isinstance(stores, list) and len(stores) > 0
            and all(isinstance(s, dict) and isinstance(s.get("APFSPhysicalStore"), str)
                    and re.fullmatch(r"disk[0-9]+s[0-9]+", s["APFSPhysicalStore"])
                    and s["APFSPhysicalStore"] in disks for s in stores))


class DestinationError(ValueError):
    """Static diagnostic without user paths or disk identifiers."""


def destination_info(path, sources, verify):
    if (not path.is_absolute() or len(path.parts) < 4 or path.parts[1] != "Volumes"
            or path.parent.resolve(strict=True) != path.parent or path.name == ".."):
        raise DestinationError("Use a dedicated directory below a mounted external volume")
    mount = Path(*path.parts[:3])
    if not mount.is_mount() or path.is_symlink():
        raise DestinationError("Missing volume or symbolic link")
    device = mount.stat().st_dev
    internal = DATA.stat().st_dev
    if (path.parent.stat().st_dev != device or internal == device
            or any(source.stat().st_dev != internal for source in sources)):
        raise DestinationError("Expected internal Data sources and an independent volume")
    info = observe(DISKUTIL, "info", "-plist", str(mount), plist=True)
    disks = observe(DISKUTIL, "list", "-plist", "external", "physical", plist=True)
    if not media_evidence(info, disks) or info.get("MountPoint") != str(mount):
        raise DestinationError("External physical APFS storage, encryption or ownership unconfirmed")
    if verify:
        fd, _ = open_parent(path / "checkout")
        try:
            if os.fstat(fd).st_dev != device or set(os.listdir(fd)) != {"checkout", "recovery"}:
                raise DestinationError("Expected only checkout and recovery directories")
        finally:
            os.close(fd)
    elif (os.path.lexists(path) or info.get("WritableVolume") is not True
          or not os.access(path.parent, os.W_OK | os.X_OK)):
        raise DestinationError("Use a new destination on a writable volume")
    space = os.statvfs(mount)
    return device, space.f_bavail * space.f_frsize


def git_check(path):
    """Check only the known source checkouts. Never run Git from the backup."""
    if ((path / ".git").resolve(strict=True) != path / ".git"
            or not (path / ".git").is_dir() or (path / ".git/objects/info/alternates").exists()):
        raise ValueError("Standalone Git repository required")

    def git(*args):
        return subprocess.run(
            ["/usr/bin/git", "--no-optional-locks", "-C", str(path), *args],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_ALLOW_PROTOCOL": "", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
            capture_output=True, check=True, timeout=60).stdout

    git("fsck", "--full", "--no-dangling")
    git("rev-parse", "--verify", "HEAD^{commit}")
    return {"objectCheckPassed": True, "stashEntries": len(git("stash", "list", "--format=%H").splitlines())}


def check_database(path, owner):
    """Only standalone historical databases. Never open the live database as immutable."""
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or path.resolve(strict=True) != path
            or before.st_nlink != 1 or not 0 < before.st_size <= 64 * 1024 * 1024
            or any(os.path.lexists(str(path) + ext) for ext in ("-wal", "-shm", "-journal"))):
        raise ValueError("Incomplete database snapshot")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        if (db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or db.execute("SELECT k0 FROM DbVersion").fetchall() != [(2,)]
                or db.execute("SELECT k0 FROM UserInformation").fetchall() != [(owner,)]
                or db.execute("SELECT DISTINCT k4 FROM Subscriptions").fetchall() != [(owner,)]):
            raise ValueError("Historical database check failed")
    after = path.lstat()
    if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
        raise ValueError("Historical database changed")


def recovery_checks(root, directory, entries):
    databases = [name / "UAFAssetSubscriptions.db" for name in entries
                 if len(name.parts) == 1 and re.fullmatch(r"uaf-\d{8}-\d{6}", name.name)]
    archives = [name for name in entries if name.name.endswith(".uaf.json")]
    result = {"databases": len(databases), "databaseChecksPassed": 0,
              "archives": len(archives), "reconstructed": 0, "liveRestorationVerified": False}
    owner = owned_inventory()["owners"][0]
    for name in databases:
        try:
            check_database(directory / name, owner)
            result["databaseChecksPassed"] += 1
        except (ValueError, OSError, sqlite3.Error):
            continue
    for name in archives:
        try:
            path = directory / name
            record = read_private(path, MAX_RECORD)
            if uuid.UUID(record["owner"]) != uuid.UUID(owner):
                continue
            # Only run the local verifier and require a current, uniquely owned target.
            target = record["subscriber"], record["name"]
            verify_subscription(root / "bin/uaf-inventory", target, path, existing=True, dry_run=True)
            result["reconstructed"] += 1
        except (KeyError, ValueError, TypeError, AttributeError, OSError, RuntimeError,
                sqlite3.Error, subprocess.SubprocessError):
            continue
    return result


def time_machine(sources):
    config = observe("/usr/bin/tmutil", "destinationinfo", "-X", plist=True)
    destinations = config.get("Destinations") if isinstance(config, dict) else None
    configured = ("none" if config == {} or destinations == [] else
                  "configured" if isinstance(destinations, list) and destinations else "unknown")
    included = {}
    for label, source in sources.items():
        answer = observe("/usr/bin/tmutil", "isexcluded", str(source))
        included[label] = ("included" if answer and answer.startswith("[Included]") else
                           "excluded" if answer and answer.startswith("[Excluded]") else "unknown")
    return {"destination": configured, "sourceSelection": included, "restoreTested": False}


def phase1(root, recovery, *, destination=None, deep=False, verify=False):
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise PermissionError("An ordinary desktop user is required")
    if root == recovery or root in recovery.parents or recovery in root.parents:
        raise ValueError("Use a checkout outside the recovery directory")
    if verify and destination is None:
        raise ValueError("Verification needs an existing destination")
    deep = deep or verify
    sources = {"checkout": root, "recovery": recovery}
    blockers = []
    report = {"schemaVersion": 1, "dryRun": True, "executionAuthorized": False,
              "readyForSecurityChanges": False, "mode": "verify" if verify else "plan",
              "security": security_status(), "timeMachine": time_machine(sources),
              "sources": {}, "destination": {"specified": destination is not None},
              "blockers": blockers, "archiveComparisonPassed": False,
              "manualChecks": ["independent-time-machine-restore", "other-projects-and-personal-data",
                               "encrypted-backup-unlock", "isolated-sample-restore"]}
    errors = (OSError, RuntimeError, ValueError, sqlite3.Error, subprocess.SubprocessError)
    device = None
    if destination is None:
        blockers.append("external-destination-needed")
    else:
        try:
            device, available = destination_info(destination, sources.values(), verify)
            report["destination"].update(externalEncryptedAPFS=True, availableBytes=available)
        except errors as exc:
            report["destination"]["reason"] = (str(exc) if isinstance(exc, DestinationError)
                                                else "Check path, ownership, ACLs and permissions")
            blockers.append("destination-unverified")
    inventories = {}
    for label, path in sources.items():
        item = report["sources"][label] = {"hashContents": deep}
        try:
            tree = scan_tree(path, deep=deep)
            inventories[label] = tree
            item.update(tree["summary"], errors=tree["errors"])
            if tree["errors"]:
                blockers.append(label + "-incomplete")
            repo = path if label == "checkout" else path / LEGACY
            item["git"] = git_check(repo)
            if label == "recovery":
                item["uaf"] = recovery_checks(root, path, tree["entries"])
                checks = item["uaf"]
                if not (checks["databases"] == checks["databaseChecksPassed"] > 0
                        and checks["archives"] == checks["reconstructed"] > 0):
                    blockers.append("subscription-evidence-incomplete")
        except errors:
            blockers.append(label + "-inspection-failed")

    report["sourceScanComplete"] = (len(inventories) == len(sources)
                                    and not any(t["errors"] for t in inventories.values()))
    report["observedLogicalBytes"] = sum(t["summary"]["logicalBytes"] for t in inventories.values())
    if device is not None and not verify and available < report["observedLogicalBytes"]:
        blockers.append("insufficient-available-space")
    if verify and device is not None:
        copies = {}
        for label, original in inventories.items():
            try:
                copy = scan_tree(destination / label, deep=True, device=device)
                copies[label] = copy
                match = differences(original, copy)
                report["sources"][label]["comparison"] = match
                if not match["match"]:
                    blockers.append(label + "-copy-mismatch-or-incomplete")
                if label == "recovery":
                    # Only parse copied artifacts that matched readable originals,
                    # even when restricted sibling directories block the whole tree.
                    matched = {name for name, entry in copy["entries"].items()
                               if entry == original["entries"].get(name)}
                    verified = {name for name in matched if name.name.endswith(".uaf.json")}
                    verified.update(name.parent for name in matched
                                    if name.name == "UAFAssetSubscriptions.db")
                    evidence = recovery_checks(root, destination / label, verified)
                    report["sources"][label]["copyUAF"] = evidence
                    if evidence != report["sources"][label].get("uaf"):
                        blockers.append("copy-subscription-evidence-mismatch")
            except errors:
                blockers.append(label + "-verification-failed")
        # Check both trees again after the last comparison to catch edits to an
        # earlier tree while a large recovery archive was being read.
        for label, copy in copies.items():
            for role, path, tree in (("source", sources[label], inventories[label]),
                                     ("copy", destination / label, copy)):
                try:
                    again = scan_tree(path, deep=False)
                    if again["stamps"] != tree["stamps"] or again["errors"] != tree["errors"]:
                        blockers.append(f"{label}-{role}-changed-during-verification")
                except errors:
                    blockers.append(f"{label}-{role}-recheck-failed")
        try:
            if destination_info(destination, sources.values(), True)[0] != device:
                blockers.append("destination-changed")
        except errors:
            blockers.append("destination-recheck-failed")
        report["archiveComparisonPassed"] = not blockers
    if report["timeMachine"]["destination"] != "configured":
        blockers.append("time-machine-destination-unconfirmed")
    if set(report["timeMachine"]["sourceSelection"].values()) != {"included"}:
        blockers.append("time-machine-inclusion-unconfirmed")
    blockers.append("manual-recovery-checks-outstanding")
    return report
