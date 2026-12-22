from assets.inventory import collect_assets
from assets.atomic import collect_atomic
from assets.reconcile import reconcile_atomic
from assets.correlation import correlate_assets

class AssetAnalysisError(RuntimeError):
    pass

def analyze_assets():
    before = collect_atomic()

    if before["errors"]:
        raise AssetAnalysisError(
            "Initial atomic inventory contains errors"
        )

    physical = collect_assets()

    if physical["errors"]:
        raise AssetAnalysisError(
            "Physical inventory contains errors"
        )

    after = collect_atomic()

    for category in (
        "configurations",
        "lockers",
        "latestReferences",
        "otherStateFiles",
        "errors"
    ):
        if before[category] != after[category]:
            raise AssetAnalysisError(
                f"Atomic state changed: {category}"
            )

    reconciliation = reconcile_atomic(after)

    if reconciliation["status"] != "matched":
        raise AssetAnalysisError(
            "Atomic inventory is unreconciled"
        )

    correlation = correlate_assets(
        physical, after
    )

    return {
        "schemaVersion": 1,
        "mode": "read-only",
        "executionAuthorized": False,
        "atomicStateMatchedAcrossCollection": True,
        "status": "passed",
        "physical": physical,
        "atomic": after,
        "reconciliation": reconciliation,
        "correlation": correlation
    }
