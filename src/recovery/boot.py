"""Correlate local APFS observations. No mounting or authentication attempts."""
import os
import pwd
import re

from inventory.security import observe
from recovery.media import DISKUTIL, checked_uuid

DATA = "/System/Volumes/Data"


def _single(records, predicate):
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise ValueError
    match, = (r for r in records if predicate(r))
    return match


def _volume_ids(system, data, layout, groups):
    container = system["APFSContainerReference"]
    group_id = checked_uuid(system["APFSVolumeGroupID"])
    recovery = system["RecoveryDeviceIdentifier"]
    if not re.fullmatch(r"disk[0-9]+", container):
        raise ValueError
    for info, mount, snapshot in ((system, "/", True), (data, DATA, False)):
        if (info["Internal"] is not True or info["FilesystemType"] != "apfs"
                or info["MountPoint"] != mount or info["APFSSnapshot"] is not snapshot
                or info["APFSContainerReference"] != container
                or checked_uuid(info["APFSVolumeGroupID"]) != group_id
                or info["RecoveryDeviceIdentifier"] != recovery):
            raise ValueError
    snapshot_id = checked_uuid(system["APFSSnapshotUUID"])
    if checked_uuid(system["VolumeUUID"]) != snapshot_id:
        raise ValueError
    c = _single(layout["Containers"], lambda row: row["ContainerReference"] == container)
    cid = checked_uuid(c["APFSContainerUUID"])
    g = _single(groups["Containers"], lambda row: row["ContainerReference"] == container)
    if checked_uuid(g["APFSContainerUUID"]) != cid:
        raise ValueError
    pair = _single(g["VolumeGroups"], lambda row: checked_uuid(row["APFSVolumeGroupUUID"]) == group_id)
    members = pair["Volumes"]
    if len(members) != 2:
        raise ValueError
    ids = []
    for role in ("System", "Data", "Recovery"):
        member_id = None
        if role == "Recovery":
            device = recovery
        else:
            member = _single(members, lambda row: row["Role"] == role)
            device = member["DeviceIdentifier"]
            member_id = checked_uuid(member["DiskUUID"])
        if not re.fullmatch(container + r"s[0-9]+", device):
            raise ValueError
        volume = _single(c["Volumes"], lambda row: row["DeviceIdentifier"] == device)
        vid = checked_uuid(volume["APFSVolumeUUID"])
        _single(c["Volumes"], lambda row: checked_uuid(row["APFSVolumeUUID"]) == vid)
        if (volume["Roles"] != [role] or volume["Locked"] is not False
                or volume["CryptoMigrationOn"] is not False
                or type(volume["CapacityInUse"]) is not int or volume["CapacityInUse"] <= 0
                or (member_id is not None and member_id != vid)):
            raise ValueError
        if role == "System" and not re.fullmatch(device + r"s[0-9]+", system["DeviceIdentifier"]):
            raise ValueError
        if role == "Data" and (data["DeviceIdentifier"] != device or checked_uuid(data["VolumeUUID"]) != vid):
            raise ValueError
        ids.append((device, vid))
    if len({vid for _, vid in ids} | {snapshot_id}) != 4:
        raise ValueError
    return cid, group_id, snapshot_id, tuple(ids)


def _owner(users, account):
    record = _single(users["Users"], lambda row: checked_uuid(row["APFSCryptoUserUUID"]) == account)
    return record["APFSCryptoUserType"] == "LocalOpenDirectory" and record["VolumeOwner"] is True


def _console_account():
    uid = os.getuid()
    if not uid or os.geteuid() != uid or os.stat("/dev/console").st_uid != uid:
        raise ValueError
    name = pwd.getpwuid(uid).pw_name
    if not re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*", name):
        raise ValueError
    record = observe("/usr/bin/dscl", "-plist", ".", "-read", "/Users/" + name,
                     "GeneratedUID", plist=True)
    values = record["dsAttrTypeStandard:GeneratedUID"]
    if not isinstance(values, list) or len(values) != 1:
        raise ValueError
    return checked_uuid(values[0])


def _disk(*args):
    return observe(DISKUTIL, *args, plist=True)


def boot_evidence():
    """Return private identity for drift detection only, never for serialization."""
    try:
        account = _console_account()
        system = _disk("info", "-plist", "/")
        container = system["APFSContainerReference"]
        if not re.fullmatch(r"disk[0-9]+", container):
            return None
        volumes = _volume_ids(system, _disk("info", "-plist", DATA), _disk("apfs", "list", "-plist"),
                              _disk("apfs", "listVolumeGroups", "-plist", container))
        if all(_owner(_disk("apfs", "listUsers", mount, "-plist"), account)
               for mount in ("/", DATA)) and _console_account() == account:
            return account, volumes
    except (KeyError, OSError, TypeError, ValueError):
        pass
    return None


def boot_report(before, after):
    return {"stableVolumeOwnerAndRecoveryMapping": before is not None and before == after,
            "recoveryBootTested": False, "authenticationTested": False}
