"""Experimental diagnostics; never authorizes cleanup."""
import os
import plistlib
import stat

ELIGIBILITY = "/private/var/db/os_eligibility/eligibility.plist"
STAGING = "/System/Library/AssetsV2/staging"

def classify(root):
    if not isinstance(root, dict):
        return None
    domain = root.get("OS_ELIGIBILITY_DOMAIN_SIRI_MODE")
    answer = domain.get("os_eligibility_answer_t") if isinstance(domain, dict) else None
    return {2: "unavailable", 4: "eligible"}.get(answer) if type(answer) is int else None

def eligibility():
    fd = os.open(ELIGIBILITY, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > 4 * 1024 * 1024:
            raise ValueError("invalid eligibility file")
        data = stream.read(4 * 1024 * 1024 + 1)
        after = os.fstat(stream.fileno())
        if len(data) != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("eligibility changed during read")
        return classify(plistlib.loads(data))

def staging():
    fd = os.open(STAGING, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        catalogs = other = 0
        with os.scandir(fd) as entries:
            for entry in entries:
                if entry.name.endswith(".xml") and entry.is_file(follow_symlinks=False):
                    catalogs += 1
                else:
                    other += 1
        return {"catalogEntries": catalogs, "otherEntries": other}
    finally:
        os.close(fd)

def evidence():
    result = {"schemaVersion": 1, "build": "26B118", "eligibility": None,
              "staging": None, "downloadsIdleVerified": False, "executionAuthorized": False}
    try:
        result["eligibility"] = eligibility()
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass
    try:
        result["staging"] = staging()
    except OSError:
        pass
    return result
