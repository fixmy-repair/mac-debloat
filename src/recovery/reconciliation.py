"""Read-only reconciliation; never grants restoration authority."""
import stat
from pathlib import Path
from recovery.manifests import read_manifest
from recovery.inventory import collect_recovery


def inspect_path(value):
    p = Path(value)
    # Inspect every existing component, including dangling symlinks.
    current = Path(p.anchor)
    for component in p.parts[1:]:
        current = current / component
        try:
            info = current.lstat()
        except FileNotFoundError:
            return "missing"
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
    for backup in inventory["backups"]:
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
        "errors": errors,
        "summary": {
            "mappings": len(records),
            "missingBackups": sum(r["backupState"] == "missing" for r in records),
            "destinationConflicts": sum(r["destinationConflict"] for r in records),
            "authorizedRestorations": 0,
        },
    }
