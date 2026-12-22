"""Read-only reconciliation; never grants restoration authority."""
import stat
from pathlib import Path
from recovery.manifests import read_manifest, absolute_path
from recovery.inventory import collect_recovery


def backup_kind(category):
    # Naming convention only, not validation of backup contents.
    if category in {"apps"}:
        return "applications"
    if category in {"analytics"}:
        return "preferences"
    if category in {"uaf"}:
        return "subscription-database"
    if category in {"siri-assets", "siri-recognition", "siri-recognition-final",
                    "premium-voices", "unsubscribed-assets", "coresuggestions",
                    "photos-curated-music"}:
        return "asset-quarantine"
    return "unknown"


def inspect_path(value):
    p = absolute_path(str(value))
    # Inspect every existing component, including dangling symlinks.
    current = Path(p.anchor)
    for index, component in enumerate(p.parts[1:], start=1):
        current = current / component
        try:
            info = current.lstat()
        except FileNotFoundError:
            return "missing" if index == len(p.parts) - 1 else "missing-parent"
        if stat.S_ISLNK(info.st_mode):
            return "symlink"
        if not stat.S_ISDIR(info.st_mode):
            return "not-directory"
    return "directory"


def reconcile_manifests(root):
    inventory = collect_recovery(root)
    errors = list(inventory["errors"])
    records = []
    missing_manifests = []
    other_backups = []
    for backup in inventory["backups"]:
        kind = backup_kind(backup["category"])
        if kind != "asset-quarantine":
            other_backups.append({"name": backup["name"], "kind": kind,
                                  "classificationBasis": "directory-name",
                                  "executionAuthorized": False})
            continue
        if not backup["manifests"]:
            missing_manifests.append(backup["name"])
        for manifest in backup["manifests"]:
            try:
                for record in read_manifest(manifest, backup["location"]):
                    saved = inspect_path(record["backup"])
                    original = inspect_path(record["original"])
                    records.append({
                        **record,
                        "manifest": manifest,
                        "backupState": saved,
                        "originalState": original,
                        "destinationConflict": original != "missing",
                        "executionAuthorized": False,
                    })
            except (OSError, ValueError, RuntimeError) as error:
                errors.append({"location": manifest, "error": str(error)})
    counts = {}
    for record in records:
        key = record["original"]
        counts[key] = counts.get(key, 0) + 1
    for record in records:
        record["multipleRecoveryCopies"] = counts[record["original"]] > 1
    return {
        "schemaVersion": 1,
        "mode": "read-only",
        "executionAuthorized": False,
        "records": records,
        "missingManifests": missing_manifests,
        "otherBackups": other_backups,
        "errors": errors,
        "summary": {
            "mappings": len(records),
            "missingBackups": sum(r["backupState"] in {"missing", "missing-parent"} for r in records),
            "destinationConflicts": sum(r["destinationConflict"] for r in records),
            "authorizedRestorations": 0,
        },
    }
