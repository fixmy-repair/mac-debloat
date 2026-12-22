"""Validate imported observations, never authenticate privileged execution."""
import re
from recovery.manifests import absolute_path, normalize_manifest

ALLOWED = re.compile(r"(?:coresuggestions|photos-curated-music)-[0-9]{8}-[0-9]{6}")


def validate_evidence(data, root, build):
    root = absolute_path(str(root))
    if not isinstance(data, dict) or set(data) != {"schemaVersion", "build", "backups"}:
        raise ValueError("Invalid evidence envelope")
    if type(data["schemaVersion"]) is not int or data["schemaVersion"] != 1:
        raise ValueError("Unsupported evidence schema")
    if not isinstance(build, str) or data["build"] != build:
        raise ValueError("Evidence build mismatch")
    backups = data["backups"]
    if not isinstance(backups, list) or len(backups) > 128:
        raise ValueError("Invalid evidence backup list")
    records, seen, directories = [], set(), set()
    for backup in backups:
        if not isinstance(backup, dict) or set(backup) != {"name", "manifest"}:
            raise ValueError("Invalid evidence backup")
        name = backup["name"]
        if not isinstance(name, str) or not ALLOWED.fullmatch(name) or name in directories:
            raise ValueError("Invalid or duplicate evidence directory")
        directories.add(name)
        manifest = backup["manifest"]
        entries = manifest if isinstance(manifest, list) else [manifest]
        if len(entries) > 1024:
            raise ValueError("Too many evidence mappings")
        for entry in entries:
            if not isinstance(entry, dict) or not set(entry) <= {
                "source", "quarantine", "destination", "status", "build",
                "identifier", "version", "specifier", "allocatedKiB"
            }:
                raise ValueError("Unsupported evidence manifest fields")
        for record in normalize_manifest(manifest, root / name):
            if record["backup"] in seen:
                raise ValueError("Duplicate evidence mapping")
            seen.add(record["backup"])
            records.append({**record, "evidenceSource": "untrusted-import",
                            "privilegedInspectionVerified": False,
                            "executionAuthorized": False})
    return {"schemaVersion": 1, "build": build, "records": records,
            "privilegedInspectionVerified": False, "executionAuthorized": False}
