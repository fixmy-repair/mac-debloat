import os
from collections import defaultdict
from pathlib import Path

from recovery.fingerprint import fingerprint_tree

def collect_duplicates(root):
    root = Path(root)

    fingerprints = []
    errors = []

    def onerror(error):
        errors.append({
            "location": str(error.filename),
            "error": str(error)
        })

    for backup in sorted(root.iterdir()):
        if backup.is_symlink() or not backup.is_dir():
            continue

        if backup.name in {"tools"}:
            continue

        for current, dirs, files in os.walk(
            backup,
            followlinks=False,
            onerror=onerror
        ):
            for name in list(dirs):
                item = Path(current) / name

                if item.is_symlink():
                    dirs.remove(name)
                    continue

                if not name.endswith(".asset"):
                    continue

                dirs.remove(name)

                try:
                    result = fingerprint_tree(item)

                    result["backup"] = backup.name
                    result["bundle"] = name

                    fingerprints.append(result)

                except Exception as error:
                    errors.append({
                        "location": str(item),
                        "error": str(error)
                    })

    groups = defaultdict(list)

    for item in fingerprints:
        groups[item["sha256"]].append(item)

    duplicates = []

    for digest, members in sorted(groups.items()):
        if len(members) < 2:
            continue

        sizes = [
            item["allocatedBytes"]
            for item in members
        ]

        duplicates.append({
            "sha256": digest,
            "copies": len(members),
            "potentialDuplicateBytes":
                sum(sizes) - max(sizes),
            "members": [
                {
                    "backup": item["backup"],
                    "bundle": item["bundle"],
                    "location": item["location"],
                    "allocatedBytes": item["allocatedBytes"]
                }
                for item in members
            ],
            "deletionAuthorized": False
        })

    return {
        "schemaVersion": 1,
        "mode": "read-only",
        "executionAuthorized": False,
        "summary": {
            "fingerprintedBundles": len(fingerprints),
            "duplicateGroups": len(duplicates),
            "potentialDuplicateBytes": sum(
                item["potentialDuplicateBytes"]
                for item in duplicates
            ),
            "errors": len(errors),
            "authorizedDeletions": 0
        },
        "duplicates": duplicates,
        "fingerprints": fingerprints,
        "errors": errors
    }
