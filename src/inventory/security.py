"""Conservative, unprivileged observations. No command changes security policy."""
import hashlib
import json
import plistlib
import re
import subprocess
import uuid


def observe(*args, plist=False):
    try:
        run = subprocess.run(args, capture_output=True, timeout=10, check=True,
                             env={"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
        return plistlib.loads(run.stdout) if plist else run.stdout.decode().strip()
    except (OSError, ValueError, subprocess.SubprocessError, plistlib.InvalidFileException):
        return None


def sip_state(text):
    prefix = "System Integrity Protection status: "
    if text and text.startswith(prefix) and ("custom configuration" in text.lower()
                                           or "Configuration:" in text):
        return "partial"
    return {prefix + "enabled.": "enabled", prefix + "disabled.": "disabled"}.get(text, "unknown")


def boot_volume(info, snapshots):
    unknown = {"bootedSnapshot": "unknown", "seal": "unknown"}
    if not (isinstance(info, dict) and info.get("MountPoint") == "/"
            and info.get("FilesystemType") == "apfs"):
        return unknown
    if info.get("APFSSnapshot") is False:
        return dict(unknown, bootedSnapshot="absent")
    identity = info.get("APFSSnapshotUUID")
    if not (info.get("APFSSnapshot") is True and isinstance(identity, str) and identity
            and isinstance(snapshots, dict) and isinstance(snapshots.get("Snapshots"), list)
            and all(isinstance(item, dict) for item in snapshots["Snapshots"])
            and sum(item.get("SnapshotUUID") == identity for item in snapshots["Snapshots"]) == 1):
        return unknown
    seal = "unknown"
    if info.get("Sealed") == "Broken" or info.get("Sealed") is False:
        seal = "broken"
    elif info.get("WritableVolume") is False and (info.get("Sealed") is True
                                                or info.get("Sealed") == "Yes"):
        seal = "sealed"
    return {"bootedSnapshot": "present", "seal": seal}


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Ambiguous profiler output")
    return fields


def boot_policy(text):
    """Expose only the reviewed policy fields from a single Apple silicon record."""
    states = {"Enabled": "enabled", "Disabled": "disabled"}
    fields = {
        "bootSecurity": ("ibridge_secure_boot", {"Full Security": "full",
                         "Reduced Security": "reduced", "Permissive Security": "permissive"}),
        "policySIP": ("ibridge_sb_sip", states),
        "policySSV": ("ibridge_sb_ssv", states),
        "kernelCTRR": ("ibridge_sb_ctrr", states),
        "bootArgumentFiltering": ("ibridge_sb_boot_args", states),
        "allowAllKernelExtensions": ("ibridge_sb_other_kext", {"Yes": "enabled", "No": "disabled"}),
    }
    unknown = dict.fromkeys(fields, "unknown")
    if not isinstance(text, str) or len(text) > 65536:
        return unknown
    try:
        report = json.loads(text, object_pairs_hook=_unique_fields)
        items = report["SPiBridgeDataType"]
        if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
            return unknown
        return {name: values.get(items[0].get(key), "unknown")
                for name, (key, values) in fields.items()}
    except (KeyError, TypeError, ValueError, RecursionError):
        return unknown


def read_boot_policy():
    return boot_policy(observe("/usr/sbin/system_profiler", "SPiBridgeDataType", "-json"))


def boot_session_digest():
    """A comparison hint only. Never publish the raw session identifier."""
    value = observe("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid")
    if isinstance(value, str):
        try:
            session = uuid.UUID(value)
            if session.int and str(session) == value.lower():
                return hashlib.sha256(session.bytes).hexdigest()
        except ValueError:
            pass
    return None


def security_status():
    volume = boot_volume(observe("/usr/sbin/diskutil", "info", "-plist", "/", plist=True),
                         observe("/usr/sbin/diskutil", "apfs", "listSnapshots", "/", "-plist", plist=True))
    root = observe("/usr/bin/csrutil", "authenticated-root", "status")
    gatekeeper = observe("/usr/sbin/spctl", "--status")
    encryption = observe("/usr/bin/fdesetup", "status")
    args = observe("/usr/sbin/sysctl", "-n", "kern.bootargs")
    # No positive attestation of AMFI from these user-level probes.
    override = args and re.search(r"(?:^|\s)-?amfi[\w-]*(?:=|\s|$)", args)
    return {
        **volume, "sip": sip_state(observe("/usr/bin/csrutil", "status")),
        "authenticatedRoot": {"Authenticated Root status: enabled": "enabled",
                              "Authenticated Root status: disabled": "disabled"}.get(root, "unknown"),
        "gatekeeper": {"assessments enabled": "enabled",
                       "assessments disabled": "disabled"}.get(gatekeeper, "unknown"),
        "fileVault": {"FileVault is On.": "enabled", "FileVault is Off.": "disabled"}.get(
            encryption, "unknown"),
        **read_boot_policy(), "amfi": "override-detected" if override else "unknown",
    }
