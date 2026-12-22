import json

from subscriptions.dependencies import canonical

def reconcile_graph(graph, inventory):
    reconstructed = {}

    for asset_set, edges in graph["assetSets"].items():
        requirements = {}

        for edge in edges:
            value = edge["requirements"]
            requirements[canonical(value)] = value

        reconstructed[asset_set] = requirements

    actual = {}

    for asset_set, requirements in (
        inventory["aggregatedUsages"].items()
    ):
        if not isinstance(requirements, list):
            raise RuntimeError(
                f"Unexpected aggregated usage: {asset_set}"
            )

        values = {}

        for requirement in requirements:
            if not isinstance(requirement, dict):
                raise RuntimeError(
                    f"Invalid aggregated requirement: {asset_set}"
                )

            values[canonical(requirement)] = requirement

        actual[asset_set] = values

    differences = []

    for asset_set in sorted(
        set(reconstructed) | set(actual)
    ):
        expected = reconstructed.get(asset_set, {})
        observed = actual.get(asset_set, {})

        missing = sorted(set(expected) - set(observed))
        unexplained = sorted(set(observed) - set(expected))

        presence_mismatch = (
            (asset_set in reconstructed)
            != (asset_set in actual)
        )

        if missing or unexplained or presence_mismatch:
            differences.append({
                "assetSet": asset_set,
                "presentInGraph": asset_set in reconstructed,
                "presentInDatabase": asset_set in actual,
                "missingFromDatabase": [
                    expected[key] for key in missing
                ],
                "unexplainedByGraph": [
                    observed[key] for key in unexplained
                ]
            })

    return {
        "schemaVersion": 1,
        "graphAssetSets": len(reconstructed),
        "databaseAssetSets": len(actual),
        "differenceCount": len(differences),
        "status": (
            "matched" if not differences
            else "unreconciled"
        ),
        "differences": differences
    }
