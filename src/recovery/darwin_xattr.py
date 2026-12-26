import ctypes
import errno
import os
import platform

if platform.system() != "Darwin":
    raise RuntimeError("Darwin filesystem APIs required")

LIBC = ctypes.CDLL(
    "/usr/lib/libSystem.B.dylib",
    use_errno=True
)

XATTR_NOFOLLOW = 0x0001

LIBC.listxattr.argtypes = [
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_int
]

LIBC.listxattr.restype = ctypes.c_ssize_t

LIBC.getxattr.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    ctypes.c_int
]

LIBC.getxattr.restype = ctypes.c_ssize_t

LIBC.flistxattr.argtypes = [ctypes.c_int, *LIBC.listxattr.argtypes[1:]]
LIBC.flistxattr.restype = ctypes.c_ssize_t
LIBC.fgetxattr.argtypes = [ctypes.c_int, *LIBC.getxattr.argtypes[1:]]
LIBC.fgetxattr.restype = ctypes.c_ssize_t

MAX_BUFFER = 64 * 1024 * 1024

def read_buffer(operation, *arguments):
    for attempt in range(3):
        size = operation(None, 0, *arguments)

        if size < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))

        if size > MAX_BUFFER:
            raise RuntimeError(
                "Extended attribute exceeds safety limit"
            )

        buffer = ctypes.create_string_buffer(
            max(size, 1)
        )

        count = operation(
            buffer, max(size, 1), *arguments
        )

        if count >= 0:
            if count > len(buffer):
                raise RuntimeError(
                    "Unexpected native buffer length"
                )

            return buffer.raw[:count]

        code = ctypes.get_errno()

        if code != errno.ERANGE:
            raise OSError(code, os.strerror(code))

    raise RuntimeError(
        "Extended attributes changed repeatedly"
    )

def list_attributes(item):
    filename = item if isinstance(item, int) else os.fsencode(item)

    def operation(buffer, size, options):
        if isinstance(item, int):
            return LIBC.flistxattr(item, buffer, size, 0)
        return LIBC.listxattr(
            filename, buffer, size, options
        )

    raw = read_buffer(
        operation, XATTR_NOFOLLOW
    )

    if not raw:
        return []

    if not raw.endswith(b"\x00"):
        raise RuntimeError(
            "Invalid extended attribute name list"
        )

    names = [
        os.fsdecode(name)
        for name in raw[:-1].split(b"\x00")
    ]

    if any(not name for name in names):
        raise RuntimeError(
            "Empty extended attribute name"
        )

    if len(names) != len(set(names)):
        raise RuntimeError(
            "Duplicate extended attribute names"
        )

    return sorted(names)

def get_attribute(item, name):
    filename = item if isinstance(item, int) else os.fsencode(item)
    attribute = os.fsencode(name)

    def operation(buffer, size, options):
        if isinstance(item, int):
            return LIBC.fgetxattr(item, attribute, buffer, size, 0, 0)
        return LIBC.getxattr(
            filename,
            attribute,
            buffer,
            size,
            0,
            options
        )

    return read_buffer(
        operation, XATTR_NOFOLLOW
    )
