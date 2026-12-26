"""Ordinary-user storage shared by UAF backups and transaction records."""
import ctypes
import errno
import json
import os
import stat
import sys
import uuid
from pathlib import Path


def reject_acl(fd):
    if sys.platform != "darwin":
        return  # Non-Darwin fixture runs only.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd_np.argtypes = (ctypes.c_int, ctypes.c_int)
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    # Darwin ACL_TYPE_EXTENDED. Reject even empty recorded ACLs.
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, 0x100)
    if acl:
        libc.acl_free(ctypes.c_void_p(acl))
        raise PermissionError("Private storage has an ACL")
    if ctypes.get_errno() != errno.ENOENT:
        raise PermissionError("Cannot establish absence of ACL")


def _ordinary_user():
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise PermissionError("Ordinary user only")


def open_parent(path):
    _ordinary_user()
    path = Path(path).absolute()
    if path.name in ("", "..") or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("Use a canonical backup parent")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        reject_acl(fd)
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


def read_private(path, limit):
    directory, leaf = open_parent(path)
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            reject_acl(fd)
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                    or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                    or not 0 < before.st_size <= limit):
                raise ValueError("Not a private bounded regular backup")
            data = stream.read(limit + 1)
            after = os.fstat(fd)
            if (len(data) != before.st_size or len(data) > limit
                    or (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink)
                    != (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)):
                raise ValueError("Backup changed during read")
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    finally:
        os.close(directory)


def publish(path, record, limit):
    data = json.dumps(record, sort_keys=True, allow_nan=False).encode("utf-8")
    if len(data) > limit:
        raise ValueError("Backup record too large")
    directory, leaf = open_parent(path)
    temporary = ".uaf-" + uuid.uuid4().hex
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(fd, 0o600)
                reject_acl(fd)
                if stream.write(data) != len(data):
                    raise OSError("Incomplete private write")
                stream.flush()
                os.fsync(fd)
            os.link(temporary, leaf, src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(directory)
