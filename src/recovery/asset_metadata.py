"""Read-only asset metadata classification; not proof of restore safety."""
import os
import plistlib
import stat
from pathlib import Path
from recovery.fingerprint import file_identity

MAX_BYTES = 4 * 1024 * 1024


def classify_metadata(info):
    props = info.get("MobileAssetProperties")
    identifier = info.get("CFBundleIdentifier")
    if not isinstance(props, dict) or not isinstance(identifier, str) or not identifier:
        raise ValueError("Missing asset identity")
    flags = ("__RequiredByOS", "__ContainsCryptexContents",
             "__RequiresPersonalization", "_IsMAAutoAsset")
    for key in flags:
        if key in props and type(props[key]) is not bool:
            raise ValueError("Invalid asset flag: " + key)
    if props.get("__RequiredByOS"):
        category = "os-required"
    elif props.get("__ContainsCryptexContents") or props.get("__RequiresPersonalization"):
        category = "personalized-or-cryptex"
    elif props.get("_IsMAAutoAsset"):
        category = "auto-asset"
    elif identifier.startswith("com.apple.MobileAsset.UAF."):
        category = "unknown"
    elif identifier.startswith("com.apple.MobileAsset.") and "_ContentVersion" in props:
        category = "conventional"
    else:
        category = "unknown"
    result = {
        "identifier": identifier,
        "classification": category,
        "executionAuthorized": False,
        "historicalIntegrityVerified": False,
    }
    for key in ("AssetSpecifier", "AssetVersion", "_ContentVersion",
                "_CompatibilityVersion", "Build"):
        value = props.get(key)
        if value is not None and type(value) not in (str, int):
            raise ValueError("Invalid metadata value: " + key)
        result[key] = value
    return result


def inspect_metadata(bundle):
    bundle = Path(bundle)
    if bundle.resolve(strict=True) != bundle or not bundle.is_dir():
        raise ValueError("Noncanonical asset directory")
    file = bundle / "Info.plist"
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            raise ValueError("Invalid asset plist")
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) > MAX_BYTES or file_identity(before) != file_identity(after)
                or file_identity(after) != file_identity(file.lstat())):
            raise ValueError("Asset plist changed during inspection")
    return classify_metadata(plistlib.loads(raw))
