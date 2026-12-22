import json

from core.policy import load_profile

def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":")
    )

def plan_subscriptions(root, build, inventory, owner_uuid):
    profile = load_profile(
        root / "profiles" / f"subscriptions-{build}.json",
        build
    )

    owner_uuid = owner_uuid.upper()

    operations = []
    warnings = []

    subscriptions = inventory["subscriptions"]

    for target in profile["remove"]:
        subscriber = target["subscriber"]
        name = target["subscription"]

        matches = [
            item for item in subscriptions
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

        if len(owned) > 1:
            raise RuntimeError(
                f"Duplicate owned subscription: {subscriber}/{name}"
            )

        if foreign:
            warnings.append({
                "type": "foreign-subscription",
                "subscriber": subscriber,
                "subscription": name,
                "owners": [
                    item["ownerUUID"]
                    for item in foreign
                ]
            })

        operations.append({
            "type": "subscription",
            "subscriber": subscriber,
            "target": name,
            "ownerUUID": owner_uuid,
            "current": "present" if owned else "absent",
            "desired": "absent",
            "status": "pending" if owned else "satisfied"
        })

    aggregated = inventory["aggregatedUsages"]

    for asset_set, required in profile[
        "requiredRetainedUsages"
    ].items():
        actual = aggregated.get(asset_set)

        if not isinstance(actual, list):
            warnings.append({
                "type": "missing-protected-asset-set",
                "target": asset_set
            })
            continue

        actual_values = {
            canonical(item) for item in actual
        }

        for requirement in required:
            if canonical(requirement) not in actual_values:
                warnings.append({
                    "type": "missing-protected-usage",
                    "target": asset_set,
                    "requirement": requirement
                })

    return {
        "operations": operations,
        "warnings": warnings,
        "summary": {
            "totalOperations": len(operations),
            "satisfied": sum(
                op["status"] == "satisfied"
                for op in operations
            ),
            "pending": sum(
                op["status"] == "pending"
                for op in operations
            ),
            "warnings": len(warnings)
        }
    }
