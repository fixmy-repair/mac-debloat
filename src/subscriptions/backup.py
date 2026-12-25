"""Offline backup format only; never authorizes a native mutation."""
import base64
import hashlib
import hmac
import json
import math
import os
import stat
import uuid
from pathlib import Path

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


def _ordinary_user():
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise PermissionError("Ordinary user only")


def _open_parent(path):
    _ordinary_user()
    path = Path(path).absolute()
    if not path.name or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("Use a canonical backup parent")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise PermissionError("Backup parent must be owned by current user with mode 0700")
    except BaseException:
        os.close(fd)
        raise
    return fd, path.name


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate backup key")
        result[key] = value
    return result


def load_backup(path, expected_owner, subscriber, name):
    """Read a bounded private backup and verify the expected subscription identity.

    The checksum detects archive corruption, not malicious same-user modification.
    Callers must separately verify native reconstruction and current ownership.
    """
    directory, leaf = _open_parent(path)
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                    or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                    or not 0 < before.st_size <= MAX_RECORD):
                raise ValueError("Not a private bounded regular backup")
            data = stream.read(MAX_RECORD + 1)
            after = os.fstat(fd)
            if (len(data) != before.st_size or len(data) > MAX_RECORD
                    or (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink)
                    != (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)):
                raise ValueError("Backup changed during read")
        record = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
        validate_backup(record, expected_owner)
        if (record["subscriber"], record["name"]) != (subscriber, name):
            raise ValueError("Backup subscription mismatch")
        return record
    finally:
        os.close(directory)


def save_backup(path, record, expected_owner):
    """Publish a new mode-0600 backup without overwriting an existing backup.

    Not for privileged use. Caller must control the parent path and ensure that
    filesystem ACLs do not grant unexpected access. A directory fsync error is
    reported even if the new file is already visible; do not assume rollback.
    """
    _ordinary_user()
    validate_backup(record, expected_owner)
    data = json.dumps(record, sort_keys=True, allow_nan=False).encode("utf-8")
    if len(data) > MAX_RECORD:
        raise ValueError("Backup record too large")
    directory, leaf = _open_parent(path)
    temporary = ".uaf-" + uuid.uuid4().hex
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(fd, 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(fd)
            os.link(temporary, leaf, src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(directory)
