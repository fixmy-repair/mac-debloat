import os
import re
import stat
from pathlib import Path
from datetime import datetime, timezone

BACKUP_NAME = re.compile(
    r"^(?P<category>[a-zA-Z0-9_-]+)"
    r"-(?P<timestamp>\d{8}-\d{6})$"
)

def measure_backup(directory):
    allocated = 0
    logical = 0
    files = 0
    directories = 0
    symlinks = 0
    seen = set()

    def onerror(error):
        raise error

    for current, dirs, names in os.walk(
        directory,
        followlinks=False,
        onerror=onerror
    ):
        for name in dirs + names:
            item = Path(current) / name
            info = item.lstat()

            identity = (
                info.st_dev,
                info.st_ino
            )

            if identity in seen:
                continue

            seen.add(identity)

            allocated += info.st_blocks * 512
            logical += info.st_size

            if stat.S_ISREG(info.st_mode):
                files += 1
            elif stat.S_ISDIR(info.st_mode):
                directories += 1
            elif stat.S_ISLNK(info.st_mode):
                symlinks += 1

    return {
        "allocatedBytes": allocated,
        "logicalBytes": logical,
        "files": files,
        "directories": directories,
        "symbolicLinks": symlinks
    }

def collect_recovery(root):
    root = Path(root)

    if root.is_symlink() or not root.is_dir():
        raise RuntimeError(
            "Invalid recovery root"
        )

    backups = []
    other = []
    errors = []

    for directory in sorted(root.iterdir()):
        match = BACKUP_NAME.fullmatch(
            directory.name
        )

        if not match:
            other.append(directory.name)
            continue

        try:
            info = directory.lstat()

            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(
                    "Backup is not a regular directory"
                )

            manifests = []

            for item in sorted(directory.iterdir()):
                if "manifest" not in item.name.lower():
                    continue

                metadata = item.lstat()

                if not stat.S_ISREG(metadata.st_mode):
                    raise RuntimeError(
                        "Invalid manifest file"
                    )

                manifests.append(str(item))

            backups.append({
                "name": directory.name,
                "location": str(directory),
                "category": match.group("category"),
                "timestamp": match.group("timestamp"),
                "ownerUID": info.st_uid,
                "groupGID": info.st_gid,
                "permissions": oct(
                    stat.S_IMODE(info.st_mode)
                ),
                "storage": measure_backup(directory),
                "manifests": manifests,
                "integrityVerified": False,
                "restorationVerified": False,
                "deletionAuthorized": False
            })

        except Exception as error:
            errors.append({
                "location": str(directory),
                "error": str(error)
            })

    return {
        "schemaVersion": 1,
        "capturedAt": datetime.now(
            timezone.utc
        ).isoformat(),
        "mode": "read-only",
        "executionAuthorized": False,
        "summary": {
            "backups": len(backups),
            "allocatedBytes": sum(
                item["storage"]["allocatedBytes"]
                for item in backups
            ),
            "logicalBytes": sum(
                item["storage"]["logicalBytes"]
                for item in backups
            ),
            "backupsWithManifests": sum(
                bool(item["manifests"])
                for item in backups
            ),
            "verifiedBackups": 0,
            "authorizedDeletions": 0,
            "errors": len(errors)
        },
        "backups": backups,
        "otherEntries": other,
        "errors": errors
    }
