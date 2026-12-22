"""Validate imported observations, never authenticate privileged execution."""
import re
import json
import os
import stat
from pathlib import Path
from recovery.fingerprint import file_identity
from recovery.manifests import unique_object
from recovery.manifests import absolute_path, normalize_manifest

ALLOWED = re.compile(r"(?:coresuggestions|photos-curated-music)-[0-9]{8}-[0-9]{6}")


def validate_entry(entry, name):
    types = {
        "identifier": (str,), "specifier": (str,), "build": (str,),
        "version": (str, int), "allocatedKiB": (int,), "status": (str,),
    }
    for key, allowed in types.items():
        if key in entry and type(entry[key]) not in allowed:
            raise ValueError("Invalid evidence field: " + key)
    for key in ("version", "allocatedKiB"):
        if type(entry.get(key)) is int and entry[key] < 0:
            raise ValueError("Negative evidence field: " + key)
    source = absolute_path(entry.get("source"))
    allowed = (
        {"com_apple_MobileAsset_CoreSuggestions", "com_apple_MobileAsset_CoreSuggestionsModels"}
        if name.startswith("coresuggestions-")
        else {"com_apple_MobileAsset_PhotosCuratedMusicLibraryAsset"}
    )
    if len(source.parts) != 6 or source.parts[4] not in allowed:
        raise ValueError("Evidence asset outside backup category")
    if "identifier" in entry and entry["identifier"] != source.parts[4].replace("_", "."):
        raise ValueError("Evidence identifier mismatch")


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
            validate_entry(entry, name)
        for record in normalize_manifest(manifest, root / name):
            if len(records) >= 1024:
                raise ValueError("Too many total evidence mappings")
            if record["backup"] in seen:
                raise ValueError("Duplicate evidence mapping")
            seen.add(record["backup"])
            records.append({**record, "evidenceSource": "untrusted-import",
                            "privilegedInspectionVerified": False,
                            "executionAuthorized": False})
    return {"schemaVersion": 1, "build": build, "records": records,
            "privilegedInspectionVerified": False, "executionAuthorized": False}


MAX_EVIDENCE_BYTES = 4 * 1024 * 1024


def read_evidence(path, root, build):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_EVIDENCE_BYTES:
            raise ValueError("Invalid evidence file")
        raw = stream.read(MAX_EVIDENCE_BYTES + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) > MAX_EVIDENCE_BYTES
                or file_identity(before) != file_identity(after)
                or file_identity(after) != file_identity(path.lstat())):
            raise ValueError("Evidence changed during inspection")
    return validate_evidence(json.loads(raw, object_pairs_hook=unique_object), root, build)
