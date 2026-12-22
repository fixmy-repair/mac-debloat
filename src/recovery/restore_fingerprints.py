"""Current observations only; no historical integrity or restore authorization."""
from pathlib import Path
from recovery.fingerprint import fingerprint_tree
from recovery.metadata import fingerprint_metadata


def measure_copy(location):
    root = Path(location)
    if root.resolve(strict=True) != root:
        raise ValueError("Noncanonical recovery path")
    content = fingerprint_tree(root)
    metadata = fingerprint_metadata(root)
    return {
        "content": {k: content[k] for k in ("algorithm", "sha256", "entries")},
        "metadata": {k: metadata[k] for k in ("algorithm", "sha256", "entries")},
        "historicalIntegrityVerified": False,
        "executionAuthorized": False,
    }


def compare_copies(operations):
    groups = {}
    for operation in operations:
        groups.setdefault(operation["original"], []).append(operation)
    results = []
    for original, members in sorted(groups.items()):
        if len(members) < 2:
            continue
        measured = [m["fingerprints"] for m in members if m.get("fingerprints")]
        complete = len(measured) == len(members)
        results.append({
            "original": original,
            "copies": len(members),
            "measuredCopies": len(measured),
            "contentMatches": len({m["content"]["sha256"] for m in measured}) == 1 if complete else None,
            "metadataMatches": len({m["metadata"]["sha256"] for m in measured}) == 1 if complete else None,
            "selectedCopy": None,
            "executionAuthorized": False,
        })
    return results
