"""Offline backup format only; never authorizes a native mutation."""
import base64
import hashlib
import hmac
import math
import uuid
from .private import _ordinary_user, publish, read_private

MAX_ARCHIVE = 1024 * 1024
MAX_RECORD = 4 * ((MAX_ARCHIVE + 2) // 3) + 16384
BUILD = "26B118"


def encode_backup(subscriber, name, owner, expiration, archive):
    for value in (subscriber, name):
        if not isinstance(value, str) or not value or len(value) > 512 or "\x00" in value:
            raise ValueError("Invalid subscription identity")
    if not isinstance(owner, str):
        raise ValueError("Invalid owner")
    owner = str(uuid.UUID(owner))
    try:
        finite = type(expiration) in (int, float) and math.isfinite(expiration)
    except OverflowError:
        finite = False
    if not finite:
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
    try:
        canonical = encode_backup(record["subscriber"], record["name"], record["owner"],
                                  record["expiration"], archive)
    except (KeyError, OverflowError) as exc:
        raise ValueError("Invalid backup metadata") from exc
    if record.keys() != canonical.keys() or type(record["schemaVersion"]) is not int or type(record["archiveSize"]) is not int:
        raise ValueError("Invalid schema")
    if (not isinstance(record["sha256"], str) or not record["sha256"].isascii()
            or not hmac.compare_digest(record["sha256"], canonical["sha256"])):
        raise ValueError("Archive digest mismatch")
    if record != canonical or canonical["owner"] != str(uuid.UUID(expected_owner)):
        raise ValueError("Backup metadata or owner mismatch")
    return archive


def load_backup(path, expected_owner, subscriber, name):
    """Read a bounded private backup and verify the expected subscription identity.

    The checksum detects archive corruption, not malicious same-user modification.
    Callers must separately verify native reconstruction and current ownership.
    """
    record = read_private(path, MAX_RECORD)
    validate_backup(record, expected_owner)
    if (record["subscriber"], record["name"]) != (subscriber, name):
        raise ValueError("Backup subscription mismatch")
    return record


def save_backup(path, record, expected_owner):
    """Publish a new mode-0600 backup without overwriting an existing backup.

    Not for privileged use. Caller must control the parent path. Darwin ACLs are rejected. A directory fsync error is
    reported even if the new file is already visible; do not assume rollback.
    """
    _ordinary_user()
    validate_backup(record, expected_owner)
    publish(path, record, MAX_RECORD)
