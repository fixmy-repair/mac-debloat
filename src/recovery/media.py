"""External storage observations for Phase 1."""
import re
import uuid

DISKUTIL = "/usr/sbin/diskutil"


def media_evidence(info, external):
    return external_apfs(info, external) and info.get("FileVault") is True


def external_apfs(info, external):
    """Require affirmative evidence of external physical APFS storage and ownership."""
    if not isinstance(info, dict) or not isinstance(external, dict):
        return False
    disks = external.get("AllDisks")
    stores = info.get("APFSPhysicalStores")
    return (info.get("Internal") is False and info.get("FilesystemType") == "apfs"
            and info.get("GlobalPermissionsEnabled") is True
            and isinstance(disks, list) and isinstance(stores, list) and len(stores) > 0
            and all(isinstance(s, dict) and isinstance(s.get("APFSPhysicalStore"), str)
                    and re.fullmatch(r"disk[0-9]+s[0-9]+", s["APFSPhysicalStore"])
                    and s["APFSPhysicalStore"] in disks for s in stores))


class DestinationError(ValueError):
    """Static diagnostic without user paths or disk identifiers."""


def checked_uuid(value):
    if isinstance(value, str) and re.fullmatch(
            r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value):
        parsed = uuid.UUID(value)
        if parsed.int:
            return parsed
    raise ValueError("Missing or invalid identifier")


def archive_volume(info, topology):
    return apfs_identity(info, topology, roles=[], encrypted=True)


def apfs_identity(info, topology, *, roles, encrypted):
    """Correlate diskutil info with APFS topology before trusting the selected role."""
    if type(encrypted) is not bool:
        raise DestinationError("Encryption state is unknown")
    try:
        device = info["DeviceIdentifier"]
        volume_id = checked_uuid(info["VolumeUUID"])
        containers = topology["Containers"]
        if (not re.fullmatch(r"disk[0-9]+s[0-9]+", device) or info["APFSSnapshot"] is not False
                or not isinstance(containers, list)):
            raise ValueError
        matches = []
        for container in containers:
            if not isinstance(container["Volumes"], list):
                raise ValueError
            for volume in container["Volumes"]:
                if (volume["DeviceIdentifier"] == device
                        or checked_uuid(volume["APFSVolumeUUID"]) == volume_id):
                    matches.append((container, volume))
        (container, volume), = matches
        stores = sorted(item["DeviceIdentifier"] for item in container["PhysicalStores"])
        if (container["ContainerReference"] != info["APFSContainerReference"]
                or not re.fullmatch(r"disk[0-9]+", container["ContainerReference"])
                or not stores or len(stores) != len(set(stores))
                or stores != sorted(item["APFSPhysicalStore"] for item in info["APFSPhysicalStores"])
                or volume["DeviceIdentifier"] != device
                or checked_uuid(volume["APFSVolumeUUID"]) != volume_id
                or volume["Roles"] != roles or volume["Locked"] is not False
                or volume["CryptoMigrationOn"] is not False
                or volume["Encryption"] is not encrypted or volume["FileVault"] is not encrypted
                or info["FileVault"] is not encrypted):
            raise ValueError
        return checked_uuid(container["APFSContainerUUID"]), volume_id, tuple(stores)
    except (KeyError, TypeError, ValueError):
        raise DestinationError("APFS identity, role or encryption state unconfirmed") from None
