import uuid

def normalize_uuid(value):
    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError("Invalid UUID representation")

    return str(uuid.UUID(value)).upper()

def reconcile_atomic(inventory):
    errors = list(inventory["errors"])

    configurations = {
        item["assetSet"]: item
        for item in inventory["configurations"]
    }

    references = {
        item["assetSet"]: item
        for item in inventory["latestReferences"]
    }

    lockers = {
        (item["assetSet"], item["lockerName"]): item
        for item in inventory["lockers"]
    }

    matched = []
    without_instance = []
    differences = []

    for name, config in sorted(configurations.items()):
        reference = references.get(name)

        expected = normalize_uuid(
            config["latestAtomicInstanceToVend"]
        )

        if expected is None and reference is None:
            without_instance.append({
                "assetSet": name,
                "configuredEntries": len(config["entries"])
            })
            continue

        actual = (
            normalize_uuid(reference["atomicInstance"])
            if reference else None
        )

        if expected != actual:
            differences.append({
                "assetSet": name,
                "type": "atomic-instance-mismatch",
                "expected": expected,
                "actual": actual
            })
            continue

        key = (name, reference["lockerName"])

        if key not in lockers:
            differences.append({
                "assetSet": name,
                "type": "missing-decoded-locker"
            })
            continue

        matched.append({
            "assetSet": name,
            "atomicInstance": actual
        })

    for name in sorted(set(references) - set(configurations)):
        differences.append({
            "assetSet": name,
            "type": "reference-without-configuration"
        })

    return {
        "schemaVersion": 1,
        "mode": "read-only",
        "executionAuthorized": False,
        "status": (
            "matched"
            if not errors and not differences
            else "unreconciled"
        ),
        "summary": {
            "configurations": len(configurations),
            "matchedInstances": len(matched),
            "withoutVendedInstance": len(without_instance),
            "differences": len(differences),
            "inventoryErrors": len(errors)
        },
        "matched": matched,
        "withoutVendedInstance": without_instance,
        "differences": differences,
        "errors": errors
    }
