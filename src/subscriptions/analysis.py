from inventory.uaf import collect_uaf
from subscriptions.dependencies import build_dependency_graph
from subscriptions.reconcile import reconcile_graph
from subscriptions.simulator import simulate_removal

class AnalysisError(RuntimeError):
    pass

def analyze_dependencies(root, build, owner_uuid):
    before = collect_uaf()

    graph = build_dependency_graph(
        root, build, before
    )

    after = collect_uaf()

    for key in (
        "databaseVersion",
        "owners",
        "subscriptions",
        "aggregatedUsages"
    ):
        if before[key] != after[key]:
            raise AnalysisError(
                f"Database changed during resolution: {key}"
            )

    reconciliation = reconcile_graph(
        graph, after
    )

    simulation = None

    if reconciliation["status"] == "matched":
        simulation = simulate_removal(
            root,
            build,
            after,
            graph,
            owner_uuid
        )

    return {
        "schemaVersion": 1,
        "build": build,
        "mode": "read-only",
        "executionAuthorized": False,
        "databaseStableDuringAnalysis": True,
        "inventory": after,
        "graph": graph,
        "reconciliation": reconciliation,
        "simulation": simulation,
        "status": (
            "passed"
            if simulation is not None
            and simulation["status"] == "simulation-passed"
            else "blocked"
        )
    }
