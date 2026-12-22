import os
import re
import stat

LOCKER_NAME = re.compile(
    r"atomic_instance_"
    r"[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}"
    r"\.locker"
)

class LockerLinkError(RuntimeError):
    pass

def validate_latest_link(link):
    if link.name != "atomic_instance_latest.locker":
        raise LockerLinkError(
            f"Unexpected reference name: {link}"
        )

    if not link.is_symlink():
        raise LockerLinkError(
            f"Expected symbolic link: {link}"
        )

    before = link.lstat()
    raw_target = os.readlink(link)

    from pathlib import Path

    raw = Path(raw_target)

    if raw.is_absolute():
        if raw.parent not in {
            link.parent,
            link.parent.resolve(strict=True)
        }:
            raise LockerLinkError(
                "Unexpected absolute locker directory"
            )
    elif raw.parent != Path("."):
        raise LockerLinkError(
            "Nested relative locker reference"
        )

    if not LOCKER_NAME.fullmatch(raw.name):
        raise LockerLinkError(
            "Invalid direct locker filename"
        )

    direct = link.parent / raw.name

    if direct.is_symlink():
        raise LockerLinkError(
            "Chained locker reference"
        )

    target = direct.resolve(strict=True)

    if target.parent != link.parent.resolve(strict=True):
        raise LockerLinkError(
            f"Reference escapes locker directory: {link}"
        )

    if not LOCKER_NAME.fullmatch(target.name):
        raise LockerLinkError(
            f"Unexpected locker target: {target.name}"
        )

    direct_target = link.parent / target.name

    if direct_target.is_symlink():
        raise LockerLinkError(
            "Chained locker reference"
        )

    if not stat.S_ISREG(direct_target.lstat().st_mode):
        raise LockerLinkError(
            "Locker target is not a regular file"
        )

    after = link.lstat()

    if (
        before.st_ino != after.st_ino
        or before.st_dev != after.st_dev
        or before.st_mtime_ns != after.st_mtime_ns
        or raw_target != os.readlink(link)
    ):
        raise LockerLinkError(
            "Locker reference changed during validation"
        )

    return {
        "assetSet": link.parent.parent.name,
        "location": str(link),
        "rawTarget": raw_target,
        "resolvedTarget": str(target),
        "lockerName": target.name,
        "atomicInstance": target.name[
            len("atomic_instance_"):-len(".locker")
        ],
        "status": "validated"
    }
