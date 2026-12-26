import hashlib
import plistlib
import stat
from pathlib import Path
from datetime import datetime, timezone

from inventory.uaf import decode_archive
from assets.locker_links import validate_latest_link

BASE = Path("/System/Library/AssetsV2")
DOMAIN = "com.apple.UnifiedAssetFramework"

PREFIX = (
    "AutoSetConfigurations_Entry_"
    + DOMAIN + "_"
)

SECURE_FIELDS = (
    "SUCorePersistedStatePolicySecureCodedObjectsFields"
)

class AtomicInventoryError(RuntimeError):
    pass

def decode_state(file, field):
    if file.is_symlink():
        raise AtomicInventoryError(
            f"Unexpected symbolic link: {file}"
        )

    before = file.stat()

    if not stat.S_ISREG(before.st_mode):
        raise AtomicInventoryError(
            f"Not a regular file: {file}"
        )

    raw = file.read_bytes()

    after = file.stat()

    if (
        before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise AtomicInventoryError(
            f"State changed during read: {file}"
        )

    outer = plistlib.loads(raw)

    fields = outer.get(SECURE_FIELDS)

    if not isinstance(fields, dict):
        raise AtomicInventoryError(
            f"Missing secure fields: {file}"
        )

    archive = fields.get(field)

    if not isinstance(archive, bytes):
        raise AtomicInventoryError(
            f"Missing archived field: {field}"
        )

    # One system state can contain hundreds of selectors and their metadata.
    decoded = decode_archive(archive, max_nodes=262144)

    if not isinstance(decoded, dict):
        raise AtomicInventoryError(
            f"Unexpected decoded state: {file}"
        )

    return decoded, hashlib.sha256(raw).hexdigest()

def extract_entries(data):
    result = []

    for field in (
        "autoAssetEntries",
        "configuredAssetEntries"
    ):
        if field not in data:
            continue

        entries = data[field]

        if entries is None:
            continue

        if not isinstance(entries, list):
            raise AtomicInventoryError(
                f"Unexpected entry collection: {field}"
            )

        for entry in entries:
            if not isinstance(entry, dict):
                raise AtomicInventoryError(
                    "Invalid atomic asset entry"
                )

            selector = entry.get("assetSelector")

            if not isinstance(selector, dict):
                raise AtomicInventoryError(
                    "Missing asset selector"
                )

            asset_type = selector.get("assetType")
            specifier = selector.get("assetSpecifier")

            if not isinstance(asset_type, str) or not asset_type:
                raise AtomicInventoryError(
                    "Invalid selector asset type"
                )

            if not isinstance(specifier, str) or not specifier:
                raise AtomicInventoryError(
                    "Invalid selector specifier"
                )

            result.append({
                "sourceField": field,
                "assetType": asset_type,
                "assetSpecifier": specifier,
                "selector": selector,
                "entry": entry
            })

    return result

def inspect_record(file, field, asset_set):
    decoded, digest = decode_state(file, field)

    identifier = decoded.get("assetSetIdentifier")

    if identifier is not None and identifier != asset_set:
        raise AtomicInventoryError(
            f"Asset set identifier mismatch: {file}"
        )

    return {
        "assetSet": asset_set,
        "location": str(file),
        "sha256": digest,
        "latestAtomicInstanceToVend":
            decoded.get("latestAtomicInstanceToVend"),
        "latestDownloadedAtomicInstance":
            decoded.get("latestDownloadedAtomicInstance"),
        "downloadedFilesystemBytes":
            decoded.get("downloadedFilesystemBytes"),
        "downloadedNetworkBytes":
            decoded.get("downloadedNetworkBytes"),
        "inhibitImpliedScheduling":
            decoded.get("inhibitImpliedScheduling"),
        "currentLockUsage":
            decoded.get("currentLockUsage"),
        "entries": extract_entries(decoded),
        "decodedState": decoded
    }

def collect_atomic(base=BASE):
    configurations = []
    lockers = []
    latest_references = []
    errors = []
    other_domains = []

    config_root = (
        base / "persisted/AutoSetConfigurations"
    )

    lock_root = base / "locks" / DOMAIN

    if not config_root.is_dir():
        raise AtomicInventoryError(
            "Configuration directory unavailable"
        )

    if not lock_root.is_dir():
        raise AtomicInventoryError(
            "UAF lock directory unavailable"
        )

    for file in sorted(config_root.glob("*.state")):
        if not file.name.startswith(PREFIX):
            other_domains.append(str(file))
            continue

        asset_set = file.name[
            len(PREFIX):-len(".state")
        ]

        try:
            configurations.append(
                inspect_record(
                    file,
                    "setConfiguration",
                    asset_set
                )
            )
        except Exception as error:
            errors.append({
                "location": str(file),
                "error": str(error)
            })

    for directory in sorted(lock_root.iterdir()):
        if directory.is_symlink():
            errors.append({
                "location": str(directory),
                "error": "Symbolic-link lock directory"
            })
            continue

        if not directory.is_dir():
            continue

        shared = directory / "shared_locks"

        if shared.is_symlink():
            errors.append({
                "location": str(shared),
                "error": "Symbolic-link shared lock directory"
            })
            continue

        if not shared.is_dir():
            continue

        for file in sorted(shared.glob("*.locker")):
            try:
                if file.name == "atomic_instance_latest.locker":
                    latest_references.append(
                        validate_latest_link(file)
                    )
                    continue

                record = inspect_record(
                    file,
                    "sharedLockSetStatus",
                    directory.name
                )

                record["lockerName"] = file.name

                lockers.append(record)

            except Exception as error:
                errors.append({
                    "location": str(file),
                    "error": str(error)
                })

    decoded_lockers = {
        (item["assetSet"], item["lockerName"])
        for item in lockers
    }

    for reference in latest_references:
        identity = (
            reference["assetSet"],
            reference["lockerName"]
        )

        if identity not in decoded_lockers:
            errors.append({
                "location": reference["location"],
                "error": "Latest reference target not decoded"
            })

    return {
        "schemaVersion": 1,
        "capturedAt": datetime.now(
            timezone.utc
        ).isoformat(),
        "mode": "read-only",
        "executionAuthorized": False,
        "summary": {
            "configurations": len(configurations),
            "lockers": len(lockers),
            "latestReferences": len(latest_references),
            "configuredEntries": sum(
                len(item["entries"])
                for item in configurations
            ),
            "lockedEntries": sum(
                len(item["entries"])
                for item in lockers
            ),
            "otherStateFiles": len(other_domains),
            "errors": len(errors)
        },
        "configurations": configurations,
        "lockers": lockers,
        "latestReferences": latest_references,
        "otherStateFiles": other_domains,
        "errors": errors
    }
