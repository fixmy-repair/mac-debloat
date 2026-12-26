"""Read the stored Darwin compression representation through a pinned file descriptor."""
import ctypes
import errno
import hashlib
import os

from recovery.darwin_xattr import LIBC, read_buffer

XATTR_SHOWCOMPRESSION = 0x0020  # Darwin sys/xattr.h
CHUNK = 1024 * 1024
FORK = b"com.apple.ResourceFork"
# Storage layouts observed on the reviewed build with Apple Archive fixtures.
INLINE = {3, 7, 9, 11, 13}
RESOURCE = {4, 8, 10, 12, 14}


def _read(fd, name, buffer, size, offset=0):
    return LIBC.fgetxattr(fd, name, buffer, size, offset, XATTR_SHOWCOMPRESSION)


def _fork_size(fd):
    size = _read(fd, FORK, None, 0)
    if size < 0:
        code = ctypes.get_errno()
        if code == errno.ENOATTR:
            return None
        raise OSError(code, os.strerror(code))
    # fgetxattr takes a uint32_t position. Never wrap an offset.
    if size > 0xffffffff:
        raise ValueError("Resource fork exceeds addressable range")
    return size


def compression_digest(fd, logical_size):
    """Compare stored bytes independently of the ordinary logical content hash."""
    header = read_buffer(lambda buf, size: _read(fd, b"com.apple.decmpfs", buf, size))
    if (len(header) < 16 or header[:4] != b"fpmc"
            or int.from_bytes(header[8:16], "little") != logical_size):
        raise ValueError("Incomplete compression header")
    kind = int.from_bytes(header[4:8], "little")
    fork_size = _fork_size(fd)
    if kind in RESOURCE:
        if len(header) != 16 or not fork_size:
            raise ValueError("Missing or ambiguous compressed data")
    elif kind not in INLINE or len(header) == 16:
        raise ValueError("Unrecognized or empty compression representation")
    # Frame both fields, including absent versus present-but-empty forks.
    digest = hashlib.sha256(len(header).to_bytes(8, "big"))
    digest.update(header)
    if fork_size is not None:
        digest.update(fork_size.to_bytes(8, "big"))
        buf = ctypes.create_string_buffer(min(CHUNK, max(1, fork_size)))
        for offset in range(0, fork_size, CHUNK):
            size = min(CHUNK, fork_size - offset)
            if _read(fd, FORK, buf, size, offset) != size:
                raise ValueError("Short compressed resource fork read")
            digest.update(buf.raw[:size])
    if _fork_size(fd) != fork_size:
        raise ValueError("Resource fork changed during inspection")
    return digest.digest()
