import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from recovery.darwin_xattr import (
    list_attributes,
    get_attribute
)

class MetadataError(RuntimeError):
    pass

def extended_attributes(item):
    names = list_attributes(item)

    attributes = {}

    for name in sorted(names):
        value = get_attribute(item, name)

        attributes[name] = {
            "size": len(value),
            "sha256": hashlib.sha256(
                value
            ).hexdigest()
        }

    return attributes

def read_acl(item):
    result = subprocess.run(
        ["/bin/ls", "-lde", str(item)],
        capture_output=True,
        text=True,
        timeout=15,
        env={**os.environ, "LC_ALL": "C"}
    )

    if result.returncode != 0:
        raise MetadataError(
            result.stderr.strip()
        )

    return [
        line.strip()
        for line in result.stdout.splitlines()[1:]
        if re.match(r"^\s*\d+:", line)
    ]

def fingerprint_metadata(root):
    root = Path(root)

    if root.is_symlink() or not root.is_dir():
        raise MetadataError("Invalid metadata root")

    records = []
    hardlinks = {}

    def visit(item):
        info = item.lstat()

        relative = item.relative_to(root).as_posix()

        record = {
            "relativePath": relative,
            "uid": info.st_uid,
            "gid": info.st_gid,
            "mode": stat.S_IMODE(info.st_mode),
            "flags": getattr(info, "st_flags", None),
            "type": stat.S_IFMT(info.st_mode),
            "extendedAttributes": extended_attributes(item),
            "acl": read_acl(item)
        }

        if stat.S_ISREG(info.st_mode):
            identity = (info.st_dev, info.st_ino)

            hardlinks.setdefault(
                identity, []
            ).append(relative)

            record["linkCount"] = info.st_nlink

        elif stat.S_ISLNK(info.st_mode):
            record["target"] = os.readlink(item)

        elif stat.S_ISDIR(info.st_mode):
            for child in sorted(item.iterdir()):
                visit(child)

        else:
            raise MetadataError(
                f"Unsupported object: {item}"
            )

        after = item.lstat()

        if (
            info.st_dev != after.st_dev
            or info.st_ino != after.st_ino
            or info.st_ctime_ns != after.st_ctime_ns
            or info.st_mtime_ns != after.st_mtime_ns
        ):
            raise MetadataError(
                f"Object changed during scan: {item}"
            )

        records.append(record)

    visit(root)

    records.sort(
        key=lambda item: item["relativePath"]
    )

    topology = sorted(
        sorted(paths)
        for paths in hardlinks.values()
        if len(paths) > 1
    )

    payload = {
        "records": records,
        "hardlinkTopology": topology
    }

    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    return {
        "location": str(root),
        "algorithm": "sha256-metadata-v1",
        "sha256": hashlib.sha256(
            serialized
        ).hexdigest(),
        "entries": len(records),
        "records": records,
        "hardlinkTopology": topology,
        "restorationVerified": False,
        "deletionAuthorized": False
    }
