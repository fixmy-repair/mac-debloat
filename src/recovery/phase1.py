"""Phase 1 rehearsal. No copying, volume management, privilege escalation or restoration."""
import os
import re
import sqlite3
import subprocess
import uuid
from pathlib import Path

from inventory.security import observe, security_status
from recovery.history import check_database, snapshot_names
from recovery.backup_tree import scan_tree, differences
from recovery.restore_sample import compare_restored, private_container
from subscriptions.backup import MAX_RECORD
from subscriptions.private import read_private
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


def checked_uuid(value):
    if isinstance(value, str) and re.fullmatch(
            r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value):
        parsed = uuid.UUID(value)
        if parsed.int:
            return parsed
    raise ValueError("Missing or invalid identifier")


def archive_volume(info, topology):
    """Correlate diskutil info with APFS topology before trusting a mounted archive."""
    try:
        device = info["DeviceIdentifier"]
        volume_id = checked_uuid(info["VolumeUUID"])
        containers = topology["Containers"]
        if (not re.fullmatch(r"disk[0-9]+s[0-9]+", device) or info["APFSSnapshot"] is not False
                or not isinstance(containers, list)):
            raise ValueError
        matches = []
        for container in containers:
            if not isinstance(container["Volumes"], list):
                raise ValueError
            for volume in container["Volumes"]:
                if (volume["DeviceIdentifier"] == device
                        or checked_uuid(volume["APFSVolumeUUID"]) == volume_id):
                    matches.append((container, volume))
        (container, volume), = matches
        stores = sorted(item["DeviceIdentifier"] for item in container["PhysicalStores"])
        if (container["ContainerReference"] != info["APFSContainerReference"]
                or not re.fullmatch(r"disk[0-9]+", container["ContainerReference"])
                or not stores or len(stores) != len(set(stores))
                or stores != sorted(item["APFSPhysicalStore"] for item in info["APFSPhysicalStores"])
                or volume["DeviceIdentifier"] != device
                or checked_uuid(volume["APFSVolumeUUID"]) != volume_id
                or volume["Roles"] != [] or volume["Locked"] is not False
                or volume["CryptoMigrationOn"] is not False
                or volume["Encryption"] is not True or volume["FileVault"] is not True):
            raise ValueError
        return checked_uuid(container["APFSContainerUUID"]), volume_id, tuple(stores)
    except (KeyError, TypeError, ValueError):
        raise DestinationError("Expected a unique, encrypted APFS data volume without a special role") from None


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
    identity = archive_volume(info, observe(DISKUTIL, "apfs", "list", "-plist", plist=True))
    if verify:
        container = private_container(path, {"checkout", "recovery"})
        if container[0] != device:
            raise DestinationError("Archive directory is on another volume")
        identity = (*identity, container)
    elif (os.path.lexists(path) or info.get("WritableVolume") is not True
          or not os.access(path.parent, os.W_OK | os.X_OK)):
        raise DestinationError("Use a new destination on a writable volume")
    space = os.statvfs(mount)
    return device, identity, space.f_bavail * space.f_frsize


def git_check(path):
    """Check only the known source checkouts. Never run Git from the backup."""
    gitdir = path / ".git"
    metadata = scan_tree(gitdir, deep=False, device=path.stat().st_dev)
    entries = metadata["entries"]
    dependencies = {"commondir", "gitdir", "shallow", "objects/info/alternates",
                    "objects/info/http-alternates", "info/grafts"}
    if (metadata["errors"] or metadata["summary"]["symlinks"]
            or any(str(name).lower() in dependencies or name.suffix.lower() == ".promisor"
                   or (len(name.parts) > 1 and name.parts[0].lower() == "worktrees")
                   for name in entries)):
        raise ValueError("Standalone Git repository required")

    def git(*args):
        return subprocess.run(
            ["/usr/bin/git", "--no-optional-locks", "-C", str(path),
             "--git-dir", str(gitdir), "--work-tree", str(path), "-c", "core.fsmonitor=false", *args],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_NO_REPLACE_OBJECTS": "1",
                 "GIT_ALLOW_PROTOCOL": "", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
            capture_output=True, check=True, timeout=60).stdout

    keys = git("config", "--file", str(gitdir / "config"), "--no-includes",
               "--name-only", "--list", "-z").lower().split(b"\0")
    if any(key.startswith((b"include.", b"includeif.")) or key.endswith(b".promisor")
           or key in (b"extensions.partialclone", b"extensions.worktreeconfig", b"core.worktree")
           for key in keys):
        raise ValueError("Git configuration requires independent review")
    if any(line.startswith(b"160000 ") for line in git("ls-files", "--stage", "-z").split(b"\0")):
        raise ValueError("Submodule recovery requires separate verification")
    git("fsck", "--full", "--no-dangling")
    git("rev-parse", "--verify", "HEAD^{commit}")
    return {"objectCheckPassed": True, "stashEntries": len(git("stash", "list", "--format=%H").splitlines())}


def recovery_checks(root, directory, entries):
    databases = snapshot_names(entries)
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
    configured = "none" if config == {} or destinations == [] else "unknown"
    if isinstance(destinations, list) and destinations:
        try:
            if len({checked_uuid(item["ID"]) for item in destinations}) == len(destinations):
                configured = "configured"
        except (TypeError, KeyError, ValueError):
            pass
    included = {}
    for label, source in sources.items():
        answer = observe("/usr/bin/tmutil", "isexcluded", str(source))
        match = re.fullmatch(r"\[(Included|Excluded)\][ \t]+" + re.escape(str(source)),
                             answer or "")
        included[label] = match.group(1).lower() if match else "unknown"
    return {"destination": configured, "sourceSelection": included, "restoreTested": False}


def phase1(root, recovery, *, destination=None, deep=False, verify=False, restored_checkouts=None):
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise PermissionError("An ordinary desktop user is required")
    if root == recovery or root in recovery.parents or recovery in root.parents:
        raise ValueError("Use a checkout outside the recovery directory")
    if verify and destination is None:
        raise ValueError("Verification needs an existing destination")
    if restored_checkouts is not None and not verify:
        raise ValueError("Restored checkout comparison requires archive verification")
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
            device, identity, available = destination_info(destination, sources.values(), verify)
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
            if item["git"].get("objectCheckPassed") is not True:
                blockers.append(label + "-git-unverified")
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
    sample = None
    if restored_checkouts is not None:
        sample = report["restoredCheckouts"] = {"comparisonPassed": False, "restoreProvenanceVerified": False}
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
        if sample is not None and len(copies) == len(sources) and all(
                item.get("git", {}).get("objectCheckPassed") is True for item in report["sources"].values()):
            try:
                sample["comparisons"] = compare_restored(restored_checkouts, sources, destination, device, LEGACY)
            except errors:
                sample["inspectionFailed"] = True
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
    if device is not None:
        try:
            final_device, final_identity, remaining = destination_info(destination, sources.values(), verify)
            if (final_device, final_identity) != (device, identity):
                blockers.append("destination-changed")
            elif not verify and min(available, remaining) < report["observedLogicalBytes"]:
                blockers.append("insufficient-available-space")
        except errors:
            blockers.append("destination-recheck-failed")
        report["archiveComparisonPassed"] = verify and not blockers
    if sample is not None:
        comparisons = sample.get("comparisons", {})
        sample["comparisonPassed"] = (
            report["archiveComparisonPassed"] and set(comparisons) == {"checkout", "legacy"}
            and all(pair["sourceToArchive"]["match"] and pair["archiveToSample"]["match"]
                    for pair in comparisons.values()))
        if not sample["comparisonPassed"]:
            blockers.append("restored-checkouts-unverified")
    if report["timeMachine"]["destination"] != "configured":
        blockers.append("time-machine-destination-unconfirmed")
    if set(report["timeMachine"]["sourceSelection"].values()) != {"included"}:
        blockers.append("time-machine-inclusion-unconfirmed")
    if any(tree["summary"]["symlinksRequiringReview"] for tree in inventories.values()):
        blockers.append("symlink-targets-require-review")
    blockers.append("manual-recovery-checks-outstanding")
    return report
