"""Compare evidence without treating metadata matches as integrity proof."""
from pathlib import Path
from recovery.manifests import ASSET_ROOT


def compare_metadata(record, observed):
    relative = Path(record["original"]).relative_to(ASSET_ROOT)
    expected_identifier = relative.parts[0].replace("_", ".")
    differences = []
    compared = []
    if observed["identifier"] != expected_identifier:
        differences.append("Original asset type differs from bundle identifier")
    compared.append("originalAssetType")
    recorded = record.get("recordedMetadata", {})
    for key, field in (("identifier", "identifier"),
                       ("version", "_ContentVersion"),
                       ("specifier", "AssetSpecifier")):
        if key not in recorded:
            continue
        compared.append(key)
        expected, actual = recorded[key], observed.get(field)
        if type(expected) is not type(actual) or expected != actual:
            differences.append("Recorded " + key + " differs from observed metadata")
    return {
        "status": "mismatch" if differences else "matched-observed-fields",
        "comparedFields": compared,
        "differences": differences,
        "historicalIntegrityVerified": False,
        "executionAuthorized": False,
    }
