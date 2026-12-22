from collections import defaultdict
from pathlib import Path, PurePosixPath

MINIMUM_SIZE = 1024 * 1024

class ClonePlanningError(RuntimeError):
    pass

def validate_relative(value):
    relative = PurePosixPath(value)

    if (
        relative.is_absolute()
        or ".." in relative.parts
        or value == "."
    ):
        raise ClonePlanningError(
            f"Invalid relative file: {value}"
        )

    return relative

def plan_clones(inventory):
    groups = defaultdict(list)
    seen = set()

    for bundle in inventory["fingerprints"]:
        root = Path(bundle["location"])

        for record in bundle["records"]:
            if record["type"] != "file":
                continue

            if record["size"] < MINIMUM_SIZE:
                continue

            relative = validate_relative(
                record["relativePath"]
            )

            filename = root / relative

            if str(filename) in seen:
                raise ClonePlanningError(
                    f"Duplicate inventory path: {filename}"
                )

            seen.add(str(filename))

            key = (
                record["sha256"],
                record["size"]
            )

            groups[key].append({
                "backup": bundle["backup"],
                "bundle": bundle["bundle"],
                "location": str(filename),
                "relativePath": str(relative),
                "size": record["size"],
                "sha256": record["sha256"],
                "mode": record["mode"]
            })

    candidates = []

    for (digest, size), members in sorted(
        groups.items()
    ):
        if len(members) < 2:
            continue

        members.sort(
            key=lambda item: item["location"]
        )

        candidates.append({
            "sha256": digest,
            "fileSize": size,
            "copies": len(members),
            "potentialLogicalSavings":
                size * (len(members) - 1),
            "members": members,
            "metadataVerificationRequired": True,
            "executionAuthorized": False
        })

    candidates.sort(
        key=lambda item:
            item["potentialLogicalSavings"],
        reverse=True
    )

    return {
        "schemaVersion": 1,
        "mode": "simulation-only",
        "executionAuthorized": False,
        "summary": {
            "minimumFileSize": MINIMUM_SIZE,
            "matchingFileGroups": len(candidates),
            "matchingFiles": sum(
                item["copies"]
                for item in candidates
            ),
            "potentialLogicalSavings": sum(
                item["potentialLogicalSavings"]
                for item in candidates
            ),
            "sourceInventoryErrors": len(
                inventory["errors"]
            ),
            "authorizedReplacements": 0
        },
        "candidates": candidates
    }
