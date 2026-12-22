import ctypes
import os
import platform
from pathlib import Path

if platform.system() != "Darwin":
    raise RuntimeError("Darwin required")

LIBC = ctypes.CDLL(
    "/usr/lib/libSystem.B.dylib",
    use_errno=True
)

LIBC.clonefile.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_uint32
]

LIBC.clonefile.restype = ctypes.c_int

CLONE_NOFOLLOW = 0x0001
CLONE_ACL = 0x0004

def clone_file(source, destination):
    source = Path(source)
    destination = Path(destination)

    if source.is_symlink() or not source.is_file():
        raise RuntimeError("Invalid clone source")

    if os.path.lexists(destination):
        raise FileExistsError(destination)

    if source.stat().st_dev != destination.parent.stat().st_dev:
        raise RuntimeError("Different filesystem devices")

    result = LIBC.clonefile(
        os.fsencode(source),
        os.fsencode(destination),
        CLONE_NOFOLLOW | CLONE_ACL
    )

    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))

    if source.stat().st_ino == destination.stat().st_ino:
        raise RuntimeError("Clone shares source inode")

    return destination
