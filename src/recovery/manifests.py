"""Read-only normalization of historical quarantine evidence."""
import json
import os
import stat
from pathlib import Path

ASSET_ROOT = Path("/System/Library/AssetsV2")
MAX_BYTES = 1024 * 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def absolute_path(value):
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("Invalid path")
    p = Path(value)
    if not p.is_absolute() or ".." in p.parts or str(p) != value:
        raise ValueError("Noncanonical absolute path")
    return p


def normalize_manifest(data, backup):
    backup = absolute_path(str(backup))
    entries = data if isinstance(data, list) else [data]
    if not entries:
        raise ValueError("Empty manifest")
    records = []
    sources, destinations = set(), set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid manifest entry")
        source = absolute_path(entry.get("source"))
        keys = [k for k in ("quarantine", "destination") if k in entry]
        if len(keys) != 1:
            raise ValueError("Ambiguous quarantine path")
        saved = absolute_path(entry[keys[0]])
        relative = source.relative_to(ASSET_ROOT)
        if (len(relative.parts) not in (2, 3)
                or not relative.parts[0].startswith("com_apple_MobileAsset_")
                or (len(relative.parts) == 3 and relative.parts[1] != "purpose_auto")
                or source.suffix != ".asset"):
            raise ValueError("Unsupported original asset path")
        saved.relative_to(backup)
        if saved == backup or saved.name != source.name:
            raise ValueError("Quarantine identity mismatch")
        if source in sources or saved in destinations:
            raise ValueError("Duplicate manifest mapping")
        sources.add(source)
        destinations.add(saved)
        status = entry.get("status", "unknown")
        if status not in ("unknown", "pending", "quarantined"):
            raise ValueError("Unsupported manifest status")
        records.append({
            "original": str(source),
            "backup": str(saved),
            "recordedStatus": status,
            "recordedBuild": entry.get("build"),
            "recordedMetadata": {key: entry[key] for key in ("identifier", "version", "specifier", "allocatedKiB") if key in entry},
            "integrityVerified": False,
            "restorationVerified": False,
            "executionAuthorized": False,
        })
    return records


def read_manifest(file, backup):
    file = Path(file)
    backup = absolute_path(str(backup))
    if file.parent != backup or backup.resolve(strict=True) != backup:
        raise ValueError("Manifest outside canonical backup directory")
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            raise ValueError("Invalid manifest file")
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if len(raw) > MAX_BYTES or identity(before) != identity(after) or identity(after) != identity(file.lstat()):
            raise ValueError("Manifest changed during inspection")
    data = json.loads(raw, object_pairs_hook=unique_object)
    return normalize_manifest(data, backup)
