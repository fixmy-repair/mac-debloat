from core.policy import load_profile
from subscriptions.dependencies import canonical
from subscriptions.reconcile import reconcile_graph

class SimulationError(RuntimeError):
    pass

def aggregate(graph, excluded=frozenset()):
    result = {}

    for asset_set, edges in graph["assetSets"].items():
        requirements = {}

        for edge in edges:
            identity = (
                edge["ownerUUID"].upper(),
                edge["subscriber"],
                edge["subscription"]
            )

            if identity in excluded:
                continue

            value = edge["requirements"]
            requirements[canonical(value)] = value

        if requirements:
            result[asset_set] = requirements

    return result

def simulate_removal(
    root,
    build,
    inventory,
    graph,
    owner_uuid,
    targets=None
):
    if graph.get("build") != build:
        raise SimulationError("Graph build mismatch")

    reconciliation = reconcile_graph(
        graph, inventory
    )

    if reconciliation["status"] != "matched":
        raise SimulationError(
            "Dependency graph is unreconciled"
        )

    profile = load_profile(
        root / "profiles" / f"subscriptions-{build}.json",
        build
    )

    owner_uuid = owner_uuid.upper()

    approved = {
        (item["subscriber"], item["subscription"])
        for item in profile["remove"]
    }

    if targets is None:
        targets = sorted(approved)

    targets = set(targets)

    protected_subscribers = set(
        profile["protectedSubscribers"]
    )

    protected_assets = set(
        profile["protectedAssetSets"]
    )

    excluded = set()
    operations = []
    blockers = []

    for subscriber, name in sorted(targets):
        if (subscriber, name) not in approved:
            raise SimulationError(
                f"Unapproved target: {subscriber}/{name}"
            )

        if subscriber in protected_subscribers:
            raise SimulationError(
                f"Protected subscriber: {subscriber}"
            )

        matches = [
            item for item in inventory["subscriptions"]
            if item["subscriber"] == subscriber
            and item["subscription"] == name
        ]

        owned = [
            item for item in matches
            if item["ownerUUID"].upper() == owner_uuid
        ]

        foreign = [
            item for item in matches
            if item["ownerUUID"].upper() != owner_uuid
        ]

        if foreign:
            blockers.append({
                "type": "foreign-subscription",
                "subscriber": subscriber,
                "subscription": name
            })

        if len(owned) > 1:
            raise SimulationError(
                "Duplicate subscription identity"
            )

        if owned:
            excluded.add(
                (owner_uuid, subscriber, name)
            )

        operations.append({
            "subscriber": subscriber,
            "subscription": name,
            "status": (
                "would-remove" if owned
                else "already-absent"
            )
        })

    before = aggregate(graph)
    after = aggregate(graph, excluded)

    changes = []

    for asset_set in sorted(set(before) | set(after)):
        original = before.get(asset_set, {})
        remaining = after.get(asset_set, {})

        lost = set(original) - set(remaining)

        if not lost:
            continue

        change = {
            "assetSet": asset_set,
            "removedEntirely": asset_set not in after,
            "lostRequirements": [
                original[key] for key in sorted(lost)
            ],
            "remainingRequirements": [
                remaining[key] for key in sorted(remaining)
            ]
        }

        changes.append(change)

        if asset_set in protected_assets:
            blockers.append({
                "type": "protected-asset-requirement-loss",
                "assetSet": asset_set
            })

    for asset_set, requirements in profile[
        "requiredRetainedUsages"
    ].items():
        remaining = after.get(asset_set, {})

        for requirement in requirements:
            if canonical(requirement) not in remaining:
                blockers.append({
                    "type": "required-usage-missing",
                    "assetSet": asset_set,
                    "requirement": requirement
                })

    return {
        "schemaVersion": 1,
        "build": build,
        "mode": "simulation-only",
        "executionAuthorized": False,
        "status": (
            "blocked" if blockers
            else "simulation-passed"
        ),
        "summary": {
            "targets": len(targets),
            "alreadyAbsent": sum(
                item["status"] == "already-absent"
                for item in operations
            ),
            "wouldRemove": len(excluded),
            "assetSetsBefore": len(before),
            "assetSetsAfter": len(after),
            "affectedAssetSets": len(changes),
            "blockers": len(blockers)
        },
        "operations": operations,
        "assetChanges": changes,
        "blockers": blockers
    }
