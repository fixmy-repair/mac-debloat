"""Offline backup format only; never authorizes a native mutation."""
import base64
import hashlib
import hmac
import json
import math
import os
import tempfile
import uuid
from pathlib import Path

MAX_ARCHIVE = 1024 * 1024
BUILD = "26B118"

def encode_backup(subscriber, name, owner, expiration, archive):
    for value in (subscriber, name):
        if not isinstance(value, str) or not value or len(value) > 512 or "\x00" in value:
            raise ValueError("Invalid subscription identity")
    owner = str(uuid.UUID(owner))
    if type(expiration) not in (int, float) or not math.isfinite(expiration):
        raise ValueError("Invalid expiration")
    if not isinstance(archive, bytes) or not 0 < len(archive) <= MAX_ARCHIVE:
        raise ValueError("Invalid archive size")
    return {"schemaVersion": 1, "build": BUILD, "subscriber": subscriber,
            "name": name, "owner": owner, "expiration": expiration,
            "archive": base64.b64encode(archive).decode("ascii"),
            "archiveSize": len(archive), "sha256": hashlib.sha256(archive).hexdigest()}

def validate_backup(record, expected_owner):
    if not isinstance(record, dict):
        raise ValueError("Invalid backup")
    encoded = record.get("archive")
    if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_ARCHIVE + 2) // 3):
        raise ValueError("Invalid archive encoding")
    archive = base64.b64decode(encoded, validate=True)
    canonical = encode_backup(record["subscriber"], record["name"], record["owner"],
                              record["expiration"], archive)
    if record.keys() != canonical.keys() or type(record["schemaVersion"]) is not int or type(record["archiveSize"]) is not int:
        raise ValueError("Invalid schema")
    if not isinstance(record["sha256"], str) or not hmac.compare_digest(record["sha256"], canonical["sha256"]):
        raise ValueError("Archive digest mismatch")
    if record != canonical or canonical["owner"] != str(uuid.UUID(expected_owner)):
        raise ValueError("Backup metadata or owner mismatch")
    return archive

def save_backup(path, record, expected_owner):
    """Publish a new file without overwriting an existing backup.

    Caller must supply a trusted private directory. Not for privileged use.
    """
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise PermissionError("Ordinary user only")
    validate_backup(record, expected_owner)
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=".uaf-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream, sort_keys=True, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temporary)
