from pathlib import Path
from datetime import datetime, timezone

from recovery.inventory import collect_recovery
from recovery.duplicates import collect_duplicates
from recovery.clone_planner import plan_clones
from recovery.allocation import analyze_allocation

def build_catalog(base, deep=False):
    base = Path(base)

    inventory = collect_recovery(base)

    blockers = [
        "Independent recovery archive not verified",
        "Restoration procedure not verified",
        "Transactional replacement not implemented",
        "Historical manifest coverage incomplete"
    ]

    if inventory["errors"]:
        blockers.append(
            "Recovery inventory incomplete"
        )

    result = {
        "schemaVersion": 1,
        "capturedAt": datetime.now(
            timezone.utc
        ).isoformat(),
        "mode": "read-only",
        "executionAuthorized": False,
        "inventory": inventory,
        "duplicates": None,
        "clonePlan": None,
        "allocation": None,
        "blockers": blockers,
        "errors": [
            {
                "stage": "inventory",
                **item
            }
            for item in inventory["errors"]
        ]
    }

    if deep:
        duplicates = collect_duplicates(base)
        clone_plan = plan_clones(duplicates)
        allocation = analyze_allocation(clone_plan)

        result["duplicates"] = duplicates
        result["clonePlan"] = clone_plan
        result["allocation"] = allocation

        result["errors"].extend(
            {"stage": "duplicates", **item}
            for item in duplicates["errors"]
        )

        result["errors"].extend(
            {"stage": "allocation", **item}
            for item in allocation["errors"]
        )

        if duplicates["errors"]:
            blockers.append(
                "Duplicate scan incomplete"
            )

        if allocation["errors"]:
            blockers.append(
                "Allocation analysis incomplete"
            )

        if allocation["summary"]["restrictedFiles"]:
            blockers.append(
                "Restricted file replacement unverified"
            )

        if allocation["summary"]["compressedFiles"]:
            blockers.append(
                "Compressed clone preservation unverified"
            )

    result["summary"] = {
        "backups": inventory["summary"]["backups"],
        "backupsWithManifests":
            inventory["summary"]["backupsWithManifests"],
        "backupAllocatedBytes":
            inventory["summary"]["allocatedBytes"],
        "deepScan": deep,
        "duplicateGroups": (
            result["duplicates"]["summary"]["duplicateGroups"]
            if deep else None
        ),
        "matchingFileGroups": (
            result["clonePlan"]["summary"]["matchingFileGroups"]
            if deep else None
        ),
        "potentialAllocatedSavings": (
            result["allocation"]["summary"][
                "potentialAllocatedSavings"
            ]
            if deep else None
        ),
        "blockers": len(blockers),
        "errors": len(result["errors"]),
        "inventoryComplete": not inventory["errors"],
        "analysisComplete": not result["errors"],
        "authorizedDeletions": 0,
        "authorizedReplacements": 0
    }

    result["status"] = "recovery-not-authorized"

    return result
