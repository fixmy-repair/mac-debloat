import os
import stat
import plistlib
from pathlib import Path
from datetime import datetime, timezone

BASE = Path("/System/Library/AssetsV2")

class AssetInventoryError(RuntimeError):
    pass

def measure_tree(root):
    allocated = 0
    logical = 0
    files = 0
    seen = set()

    def raise_error(error):
        raise error

    for directory, dirs, names in os.walk(
        root,
        followlinks=False,
        onerror=raise_error
    ):
        current = Path(directory)

        for name in dirs + names:
            item = current / name
            info = item.lstat()

            identity = (info.st_dev, info.st_ino)

            if identity in seen:
                continue

            seen.add(identity)

            allocated += info.st_blocks * 512
            logical += info.st_size

            if stat.S_ISREG(info.st_mode):
                files += 1

    return {
        "allocatedBytes": allocated,
        "logicalBytes": logical,
        "fileCount": files
    }

def json_safe(value):
    if isinstance(value, dict):
        return {
            str(key): json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]

    if isinstance(value, bytes):
        return {"hex": value.hex()}

    if isinstance(value, datetime):
        return value.isoformat()

    return value

def inspect_bundle(bundle, asset_type, layout):
    if bundle.is_symlink():
        raise AssetInventoryError(
            f"Symbolic-link bundle: {bundle}"
        )

    metadata_file = bundle / "Info.plist"

    if metadata_file.is_symlink():
        raise AssetInventoryError(
            f"Symbolic-link metadata: {metadata_file}"
        )

    if not metadata_file.is_file():
        raise AssetInventoryError(
            f"Missing metadata: {bundle}"
        )

    metadata = plistlib.loads(
        metadata_file.read_bytes()
    )

    properties = metadata.get(
        "MobileAssetProperties", {}
    )

    if not isinstance(properties, dict):
        raise AssetInventoryError(
            f"Invalid metadata properties: {bundle}"
        )

    return {
        "assetType": asset_type,
        "bundle": bundle.name,
        "location": str(bundle),
        "layout": layout,
        "bundleIdentifier": metadata.get(
            "CFBundleIdentifier"
        ),
        "requiredByOS": properties.get(
            "__RequiredByOS",
            metadata.get("__RequiredByOS")
        ),
        "garbageCollectionBehavior": properties.get(
            "__AssetDefaultGarbageCollectionBehavior"
        ),
        "metadata": json_safe(metadata),
        "storage": measure_tree(bundle),
        "classification": "unclassified",
        "removalAuthorized": False
    }

def collect_assets(base=BASE):
    if not base.is_dir():
        raise AssetInventoryError(
            "MobileAsset directory unavailable"
        )

    bundles = []
    errors = []

    for directory in sorted(base.iterdir()):
        if not directory.name.startswith(
            "com_apple_MobileAsset_"
        ):
            continue

        if directory.is_symlink():
            errors.append({
                "location": str(directory),
                "error": "Symbolic-link asset directory"
            })
            continue

        if not directory.is_dir():
            continue

        candidates = [
            (item, "conventional")
            for item in directory.glob("*.asset")
        ]

        automatic = directory / "purpose_auto"

        if automatic.is_symlink():
            errors.append({
                "location": str(automatic),
                "error": "Symbolic-link AutoAsset directory"
            })
        elif automatic.is_dir():
            candidates.extend(
                (item, "auto")
                for item in automatic.glob("*.asset")
            )

        for bundle, layout in sorted(candidates):
            try:
                bundles.append(
                    inspect_bundle(
                        bundle,
                        directory.name,
                        layout
                    )
                )
            except Exception as error:
                errors.append({
                    "location": str(bundle),
                    "error": str(error)
                })

    return {
        "schemaVersion": 1,
        "capturedAt": datetime.now(
            timezone.utc
        ).isoformat(),
        "mode": "read-only",
        "executionAuthorized": False,
        "summary": {
            "bundles": len(bundles),
            "assetTypes": len({
                item["assetType"]
                for item in bundles
            }),
            "allocatedBytes": sum(
                item["storage"]["allocatedBytes"]
                for item in bundles
            ),
            "logicalBytes": sum(
                item["storage"]["logicalBytes"]
                for item in bundles
            ),
            "errors": len(errors)
        },
        "bundles": bundles,
        "errors": errors
    }
