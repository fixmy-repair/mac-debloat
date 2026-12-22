import hashlib
import json
import os
import stat
from pathlib import Path

class FingerprintError(RuntimeError):
    pass

def file_identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns
    )

def hash_file(file):
    digest = hashlib.sha256()

    fd = os.open(
        file,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())

        if not stat.S_ISREG(before.st_mode):
            raise FingerprintError(
                f"Not a regular file: {file}"
            )

        while True:
            chunk = stream.read(1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

        after = os.fstat(stream.fileno())

    if file_identity(before) != file_identity(after):
        raise FingerprintError(
            f"File changed during hashing: {file}"
        )

    if file_identity(after) != file_identity(file.lstat()):
        raise FingerprintError(
            f"File replaced during hashing: {file}"
        )

    return digest.hexdigest()

def fingerprint_tree(root):
    root = Path(root)

    if root.is_symlink() or not root.is_dir():
        raise FingerprintError(
            f"Invalid tree root: {root}"
        )

    records = []
    allocated = 0
    logical = 0
    seen = set()

    def visit(item):
        nonlocal allocated, logical

        info = item.lstat()

        record = {
            "relativePath": item.relative_to(root).as_posix(),
            "mode": stat.S_IMODE(info.st_mode)
        }

        identity = (info.st_dev, info.st_ino)

        if identity not in seen:
            seen.add(identity)
            allocated += info.st_blocks * 512

        if stat.S_ISLNK(info.st_mode):
            record["type"] = "symlink"
            record["target"] = os.readlink(item)

        elif stat.S_ISREG(info.st_mode):
            record["type"] = "file"
            record["size"] = info.st_size
            record["sha256"] = hash_file(item)

            logical += info.st_size

        elif stat.S_ISDIR(info.st_mode):
            record["type"] = "directory"

            for child in sorted(item.iterdir()):
                visit(child)

        else:
            raise FingerprintError(
                f"Unsupported filesystem object: {item}"
            )

        if file_identity(info) != file_identity(item.lstat()):
            raise FingerprintError(
                f"Filesystem object changed: {item}"
            )

        records.append(record)

    visit(root)

    records.sort(
        key=lambda item: item["relativePath"]
    )

    serialized = json.dumps(
        records,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True
    ).encode("utf-8")

    return {
        "location": str(root),
        "algorithm": "sha256-tree-v1",
        "sha256": hashlib.sha256(serialized).hexdigest(),
        "entries": len(records),
        "allocatedBytes": allocated,
        "logicalBytes": logical,
        "records": records,
        "restorationVerified": False,
        "deletionAuthorized": False
    }
