"""Read-only, descriptor-relative comparison of a checkout or recovery tree on Darwin."""
import ctypes
import errno
import hashlib
import os
import re
import stat
from collections import Counter
from pathlib import Path

from recovery.compression import compression_digest
from recovery.darwin_xattr import LIBC
from recovery.fingerprint import file_identity
from recovery.metadata import extended_attributes

# Darwin fcntl.h. Open the symlink itself for its metadata, never its target.
O_SYMLINK = 0x00200000
O_NOFOLLOW_ANY = 0x20000000
# Darwin sys/stat.h. The system Python stat module may omit this constant.
SF_RESTRICTED = getattr(stat, "SF_RESTRICTED", 0x00080000)
LIBC.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
LIBC.acl_get_fd_np.restype = ctypes.c_void_p
LIBC.acl_to_text.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ssize_t)]
LIBC.acl_to_text.restype = ctypes.c_void_p
LIBC.acl_free.argtypes = [ctypes.c_void_p]


def acl_digest(fd):
    ctypes.set_errno(0)
    acl = LIBC.acl_get_fd_np(fd, 0x100)  # ACL_TYPE_EXTENDED
    if not acl:
        if ctypes.get_errno() == errno.ENOENT:
            return None
        raise OSError("Cannot read ACL")
    try:
        size = ctypes.c_ssize_t()
        text = LIBC.acl_to_text(acl, ctypes.byref(size))
        if not text:
            raise OSError("Cannot decode ACL")
        try:
            if not 0 <= size.value <= 1024 * 1024:
                raise ValueError("Invalid ACL size")
            return hashlib.sha256(ctypes.string_at(text, size.value)).digest()
        finally:
            LIBC.acl_free(text)
    finally:
        LIBC.acl_free(acl)


def file_digest(fd, size):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = os.read(fd, min(remaining, 1024 * 1024))
        if not chunk:
            raise ValueError("Short read")
        remaining -= len(chunk)
        digest.update(chunk)
    if os.read(fd, 1):
        raise ValueError("File grew during read")
    return digest.digest()


def link_needs_review(relative, target):
    """Flag absolute and escaping targets without following any component."""
    path = Path(target)
    if path.is_absolute():
        return True
    depth = len(relative.parent.parts)
    for part in path.parts:
        depth += -1 if part == ".." else 1
        if depth < 0:
            return True
    return False


def scan_tree(root, *, deep, device=None):
    """Collect counts even on partial reads. Never expose paths or hashes in reports."""
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("Noncanonical source or copy")
    if device is None:
        device = root.lstat().st_dev
    entries = {}
    stamps = {}
    links = {}
    errors = Counter()
    counts = dict(files=0, directories=0, symlinks=0, symlinksRequiringReview=0,
                  hardLinkGroups=0, logicalBytes=0, allocatedBytes=0, hashedFiles=0,
                  compressedFiles=0, hashedCompressionRecords=0)

    def visit(parent, name, relative):
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
        mode = before.st_mode
        if before.st_dev != device:
            raise ValueError("Nested volume")
        flags = os.O_RDONLY | os.O_NONBLOCK
        if parent is None:
            flags |= O_NOFOLLOW_ANY | os.O_DIRECTORY
        elif stat.S_ISLNK(mode):
            flags |= O_SYMLINK
        elif stat.S_ISDIR(mode):
            flags |= os.O_NOFOLLOW | os.O_DIRECTORY
        elif stat.S_ISREG(mode):
            flags |= os.O_NOFOLLOW
        else:
            raise ValueError("Special file")
        fd = os.open(name, flags, dir_fd=parent)
        try:
            stamp = file_identity(before)
            if stamp != file_identity(os.fstat(fd)):
                raise ValueError("Entry replaced")
            entry = {"mode": mode, "uid": before.st_uid, "gid": before.st_gid,
                     "flags": before.st_flags, "mtime": before.st_mtime_ns}
            if deep:
                entry.update(acl=acl_digest(fd), attributes=extended_attributes(fd))
            if stat.S_ISDIR(mode):
                counts["directories"] += 1
                for child in sorted(os.listdir(fd)):
                    try:
                        visit(fd, child, relative / child)
                    except PermissionError:
                        errors["permissionDenied"] += 1
                    except (ValueError, RuntimeError, OSError):
                        errors["unsafeOrUnreadable"] += 1
            elif stat.S_ISREG(mode):
                counts["files"] += 1
                if before.st_flags & stat.UF_COMPRESSED:
                    counts["compressedFiles"] += 1
                counts["logicalBytes"] += before.st_size
                key = before.st_dev, before.st_ino
                if key not in links:
                    counts["allocatedBytes"] += before.st_blocks * 512
                entry.update(size=before.st_size, linkCount=before.st_nlink,
                             firstLink=links.setdefault(key, relative))
                if deep:
                    entry["content"] = file_digest(fd, before.st_size)
                    if before.st_flags & stat.UF_COMPRESSED:
                        entry["compression"] = compression_digest(fd, before.st_size)
                        counts["hashedCompressionRecords"] += 1
                    counts["hashedFiles"] += 1
            else:
                counts["symlinks"] += 1
                if before.st_nlink != 1:
                    raise ValueError("Unsupported hard-linked symlink")
                entry["target"] = os.readlink(name, dir_fd=parent)
                counts["symlinksRequiringReview"] += link_needs_review(relative, entry["target"])
            if (stamp != file_identity(os.fstat(fd))
                    or stamp != file_identity(os.stat(name, dir_fd=parent, follow_symlinks=False))):
                raise ValueError("Entry changed")
            entries[relative] = entry
            stamps[relative] = stamp
        finally:
            os.close(fd)

    visit(None, root, Path("."))
    # Equal st_nlink values in two trees do not prove every link was captured.
    observed = Counter(entry["firstLink"] for entry in entries.values() if "firstLink" in entry)
    for first, total in observed.items():
        if first not in entries or entries[first]["linkCount"] != total:
            errors["incompleteHardLinkGroup"] += 1
        elif total > 1:
            counts["hardLinkGroups"] += 1
    return {"entries": entries, "stamps": stamps, "summary": counts, "errors": dict(errors),
            "deep": deep}


def require_deep_entry(entry):
    fields = {"mode", "uid", "gid", "flags", "mtime", "acl", "attributes"}
    if (not isinstance(entry, dict) or not fields <= entry.keys()
            or any(type(entry[key]) is not int for key in ("mode", "uid", "gid", "flags", "mtime"))
            or any(entry[key] < 0 for key in ("mode", "uid", "gid", "flags"))
            or entry["acl"] is not None and (not isinstance(entry["acl"], bytes) or len(entry["acl"]) != 32)
            or not isinstance(entry["attributes"], dict)):
        raise ValueError("Missing metadata evidence")
    for name, attribute in entry["attributes"].items():
        if (not isinstance(name, str) or not name or not isinstance(attribute, dict)
                or type(attribute.get("size")) is not int or attribute["size"] < 0
                or not isinstance(attribute.get("sha256"), str)
                or not re.fullmatch("[0-9a-f]{64}", attribute["sha256"])):
            raise ValueError("Incomplete extended attribute evidence")
    if stat.S_ISREG(entry["mode"]):
        fields.update(("content", "size", "linkCount", "firstLink"))
        if entry["flags"] & stat.UF_COMPRESSED:
            fields.add("compression")
            if not isinstance(entry.get("compression"), bytes) or len(entry["compression"]) != 32:
                raise ValueError("Missing compression evidence")
        if (not isinstance(entry.get("content"), bytes) or len(entry["content"]) != 32
                or type(entry.get("size")) is not int or entry["size"] < 0
                or type(entry.get("linkCount")) is not int or entry["linkCount"] < 1
                or not isinstance(entry.get("firstLink"), Path)):
            raise ValueError("Incomplete file evidence")
    elif stat.S_ISLNK(entry["mode"]):
        fields.add("target")
        if not isinstance(entry.get("target"), str) or not entry["target"]:
            raise ValueError("Missing link evidence")
    elif not stat.S_ISDIR(entry["mode"]):
        raise ValueError("Unexpected entry type")
    if entry.keys() != fields:
        raise ValueError("Unexpected evidence fields")


def differences(source, copy):
    if any(tree.get("deep") is not True or not isinstance(tree.get("entries"), dict)
           or not isinstance(tree.get("errors"), dict) for tree in (source, copy)):
        raise ValueError("Deep inspection required")
    for tree in (source, copy):
        entries = tree["entries"]
        if not isinstance(tree.get("stamps"), dict) or tree["stamps"].keys() != entries.keys():
            raise ValueError("Incomplete scan identities")
        for entry in entries.values():
            require_deep_entry(entry)
        if Path(".") not in entries or not stat.S_ISDIR(entries[Path(".")]["mode"]):
            raise ValueError("Missing tree root")
    left, right = source["entries"], copy["entries"]
    changed = Counter()
    # Content counts cover only readable pairs. They never override an error,
    # a metadata change or an incomplete set of paths.
    matched_files = lost_restrictions = gained_write = max_time_delta = 0
    lost_compression = matched_compression = 0
    for name in left.keys() & right.keys():
        before, after = left[name], right[name]
        for key in before.keys() | after.keys():
            if key not in before or key not in after or before[key] != after[key]:
                changed[key] += 1
        if before["flags"] & SF_RESTRICTED and not after["flags"] & SF_RESTRICTED:
            lost_restrictions += 1
        max_time_delta = max(max_time_delta, abs(before["mtime"] - after["mtime"]))
        if stat.S_ISREG(before["mode"]) and stat.S_ISREG(after["mode"]):
            if "compression" in before:
                if "compression" not in after:
                    lost_compression += 1
                elif before["compression"] == after["compression"]:
                    matched_compression += 1
            if (after["mode"] & ~before["mode"]) & 0o222:
                gained_write += 1
            if before["size"] == after["size"] and before["content"] == after["content"]:
                matched_files += 1
    return {"missing": len(left.keys() - right.keys()), "unexpected": len(right.keys() - left.keys()),
            "matchedFileContents": matched_files, "restrictedFlagsLost": lost_restrictions,
            "compressionFlagsLost": lost_compression, "matchedCompressionRecords": matched_compression,
            "filesGainingWritePermission": gained_write, "maxMtimeDeltaNs": max_time_delta,
            "differences": dict(changed), "complete": not source["errors"] and not copy["errors"],
            "match": not changed and left.keys() == right.keys() and not source["errors"] and not copy["errors"]}
