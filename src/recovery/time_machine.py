"""Read-only evidence from an already mounted, local Time Machine volume."""
import re
from datetime import datetime
from pathlib import Path

from inventory.security import observe
from recovery.media import DISKUTIL, apfs_identity, checked_uuid, external_apfs

TMUTIL = "/usr/bin/tmutil"


def mounted_backup(path):
    if (not path.is_absolute() or len(path.parts) != 3 or path.parts[1] != "Volumes"
            or path.resolve(strict=True) != path or not path.is_mount()):
        raise ValueError("Expected an existing local mount")
    info = observe(DISKUTIL, "info", "-plist", str(path), plist=True)
    external = observe(DISKUTIL, "list", "-plist", "external", "physical", plist=True)
    if not external_apfs(info, external) or info.get("MountPoint") != str(path):
        raise ValueError("Unconfirmed backup volume")
    topology = observe(DISKUTIL, "apfs", "list", "-plist", plist=True)
    identity = apfs_identity(info, topology, roles=["Backup"], encrypted=info["FileVault"])
    return path.stat().st_dev, identity, info["FileVault"]


def completed_age(timestamp, now):
    if not isinstance(timestamp, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}", timestamp):
        return None
    try:
        completed = datetime.strptime(timestamp, "%Y-%m-%d-%H%M%S")
    except ValueError:
        return None
    if completed > now:
        return None
    return int((now - completed).total_seconds() // 3600)


def backup_status(destination):
    """Do not infer completion from an idle job, an empty result or 100% progress."""
    unknown = {"state": "unknown", "completionObserved": False}
    if destination.get("Kind") != "Local" or not destination.get("MountPoint"):
        return unknown
    try:
        mount = Path(destination["MountPoint"])
        identifier = checked_uuid(destination["ID"])
        before = mounted_backup(mount)
        status = observe(TMUTIL, "status", "-X", plist=True)
        result = dict(unknown, encrypted=before[2])
        if status["Running"] is True:
            if (checked_uuid(status["DestinationID"]) != identifier
                    or status["DestinationMountPoint"] != str(mount)):
                return unknown
            result["state"] = "running"
            if type(status.get("FirstBackup")) is bool:
                result["firstBackup"] = status["FirstBackup"]
            progress = status.get("Progress")
            if isinstance(progress, dict):
                done, total = progress.get("bytes"), progress.get("totalBytes")
                if type(done) is int and type(total) is int and 0 <= done <= total and total > 0:
                    result.update(bytesCopied=done, estimatedTotalBytes=total)
        elif status["Running"] is False:
            result["state"] = "idle"
            # -t returns only a timestamp. Never request mounting (-m) or elevation.
            timestamp = observe(TMUTIL, "latestbackup", "-t", "-d", str(mount))
            age = completed_age(timestamp, datetime.now())
            if age is not None:
                result.update(completionObserved=True, latestBackupAgeHours=age)
            if observe(TMUTIL, "status", "-X", plist=True)["Running"] is not False:
                return unknown
        else:
            return unknown
        final = observe(TMUTIL, "destinationinfo", "-X", plist=True)
        if final["Destinations"] != [destination] or mounted_backup(mount) != before:
            return unknown
        return result
    except (KeyError, TypeError, ValueError, OSError, RuntimeError):
        return unknown
