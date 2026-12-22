"""Advisory reconciliation of untrusted historical mappings."""
from collections import defaultdict


def reconcile_imports(imported, observed):
    by_backup = defaultdict(list)
    by_original = defaultdict(set)
    for record in observed:
        by_backup[record["backup"]].append(record)
        by_original[record["original"]].add(record["backup"])
    for record in imported:
        by_original[record["original"]].add(record["backup"])
    results = []
    for record in imported:
        candidates = by_backup[record["backup"]]
        conflicts = []
        if not candidates:
            status = "import-only"
        elif len(candidates) != 1 or candidates[0]["original"] != record["original"]:
            status = "mapping-conflict"
        else:
            direct = candidates[0]
            for key in ("recordedBuild", "recordedStatus"):
                a, b = record.get(key), direct.get(key)
                if a is not None and b is not None and (type(a) is not type(b) or a != b):
                    conflicts.append(key)
            a, b = record.get("recordedMetadata", {}), direct.get("recordedMetadata", {})
            for key in sorted(a.keys() & b.keys()):
                if type(a[key]) is not type(b[key]) or a[key] != b[key]:
                    conflicts.append("recordedMetadata." + key)
            status = "metadata-conflict" if conflicts else "mapping-match"
        results.append({
            "backup": record["backup"], "original": record["original"],
            "classification": status, "conflictingFields": conflicts,
            "multipleRecoveryCopies": len(by_original[record["original"]]) > 1,
            "historicalIntegrityVerified": False, "executionAuthorized": False,
        })
    return results
