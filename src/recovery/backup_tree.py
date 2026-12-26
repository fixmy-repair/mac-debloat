"""Read-only, descriptor-relative comparison of a checkout or recovery tree on Darwin."""
import ctypes
import errno
import hashlib
import os
import stat
from collections import Counter
from pathlib import Path

from recovery.darwin_xattr import LIBC
from recovery.fingerprint import file_identity
from recovery.metadata import extended_attributes

# Darwin fcntl.h. Open the symlink itself for its metadata, never its target.
O_SYMLINK = 0x00200000
O_NOFOLLOW_ANY = 0x20000000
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
                  hardLinkGroups=0, logicalBytes=0, allocatedBytes=0, hashedFiles=0)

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
                counts["logicalBytes"] += before.st_size
                key = before.st_dev, before.st_ino
                if key not in links:
                    counts["allocatedBytes"] += before.st_blocks * 512
                entry.update(size=before.st_size, linkCount=before.st_nlink,
                             firstLink=links.setdefault(key, relative))
                if deep:
                    entry["content"] = file_digest(fd, before.st_size)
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


def differences(source, copy):
    if not source["deep"] or not copy["deep"]:
        raise ValueError("Deep inspection required")
    left, right = source["entries"], copy["entries"]
    changed = Counter()
    for name in left.keys() & right.keys():
        for key in left[name].keys() | right[name].keys():
            if left[name].get(key) != right[name].get(key):
                changed[key] += 1
    return {"missing": len(left.keys() - right.keys()), "unexpected": len(right.keys() - left.keys()),
            "differences": dict(changed), "complete": not source["errors"] and not copy["errors"],
            "match": not changed and left.keys() == right.keys() and not source["errors"] and not copy["errors"]}
