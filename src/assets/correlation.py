from collections import defaultdict

from assets.reconcile import reconcile_atomic

def nonempty_string(value):
    return isinstance(value, str) and bool(value)

def physical_identity(bundle):
    metadata = bundle["metadata"]

    properties = metadata.get(
        "MobileAssetProperties", {}
    )

    asset_type = metadata.get("CFBundleIdentifier")
    specifier = properties.get("AssetSpecifier")
    version = properties.get("AssetVersion")

    if not nonempty_string(asset_type):
        asset_type = None

    if not nonempty_string(specifier):
        specifier = None

    if not nonempty_string(version):
        version = None

    return {
        "assetType": asset_type,
        "assetSpecifier": specifier,
        "assetVersion": version
    }

def correlate_assets(physical, atomic):
    if physical["errors"]:
        raise RuntimeError(
            "Physical asset inventory contains errors"
        )

    reconciliation = reconcile_atomic(atomic)

    if reconciliation["status"] != "matched":
        raise RuntimeError(
            "Atomic inventory is unreconciled"
        )

    selectors = defaultdict(list)

    for category in ("configurations", "lockers"):
        for record in atomic[category]:
            for entry in record["entries"]:
                selector = entry["selector"]

                key = (
                    entry["assetType"],
                    entry["assetSpecifier"]
                )

                selectors[key].append({
                    "source": category,
                    "assetSet": record["assetSet"],
                    "location": record["location"],
                    "assetVersion": selector.get(
                        "assetVersion"
                    ),
                    "inhibitsRemoval": entry["entry"].get(
                        "assetLockedInhibitsRemoval"
                    )
                })

    results = []
    matched_selectors = set()

    for bundle in physical["bundles"]:
        identity = physical_identity(bundle)

        key = (
            identity["assetType"],
            identity["assetSpecifier"]
        )

        references = selectors.get(key, [])

        configured = []
        locked = []

        for reference in references:
            expected = reference["assetVersion"]
            actual = identity["assetVersion"]

            # A matching type and specifier is enough
            # to retain a bundle conservatively.
            if expected is None:
                match = "version-unspecified"
            elif actual is None:
                match = "physical-version-unknown"
            elif type(expected) is not str:
                match = "selector-version-unresolved"
            elif expected == actual:
                match = "exact-version"
            else:
                match = "different-version-retained"

            evidence = dict(reference)
            evidence["versionMatch"] = match

            if reference["source"] == "lockers":
                locked.append(evidence)
            else:
                configured.append(evidence)

        if references:
            matched_selectors.add(key)

        if bundle["requiredByOS"] is True:
            classification = "os-required"

        elif locked:
            classification = "locker-referenced"

        elif configured:
            classification = "configuration-referenced"

        elif None in key:
            classification = "identity-unresolved"

        else:
            classification = "unmatched"

        results.append({
            "bundle": bundle["bundle"],
            "location": bundle["location"],
            "layout": bundle["layout"],
            "directoryAssetType": bundle["assetType"],
            "identity": identity,
            "storage": bundle["storage"],
            "requiredByOS": bundle["requiredByOS"],
            "classification": classification,
            "configurationReferences": configured,
            "lockerReferences": locked,
            "removalAuthorized": False,
            "action": "preserve"
        })

    classifications = {}

    for item in results:
        name = item["classification"]

        totals = classifications.setdefault(name, {
            "bundles": 0,
            "allocatedBytes": 0
        })

        totals["bundles"] += 1
        totals["allocatedBytes"] += (
            item["storage"]["allocatedBytes"]
        )

    unmatched_selectors = [
        {
            "assetType": key[0],
            "assetSpecifier": key[1],
            "references": references
        }
        for key, references in sorted(selectors.items())
        if key not in matched_selectors
    ]

    return {
        "schemaVersion": 1,
        "mode": "read-only",
        "executionAuthorized": False,
        "summary": {
            "physicalBundles": len(results),
            "uniqueAtomicSelectors": len(selectors),
            "matchedSelectors": len(matched_selectors),
            "unmatchedSelectors": len(unmatched_selectors),
            "classifications": classifications,
            "authorizedRemovals": 0
        },
        "atomicReconciliation": reconciliation,
        "bundles": results,
        "unmatchedSelectors": unmatched_selectors
    }
