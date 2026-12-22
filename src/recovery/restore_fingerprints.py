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
        content_matches = len({(m["content"]["algorithm"], m["content"]["sha256"]) for m in measured}) == 1 if complete else None
        metadata_matches = len({(m["metadata"]["algorithm"], m["metadata"]["sha256"]) for m in measured}) == 1 if complete else None
        classification = (
            "incomplete-evidence" if not complete else
            "content-variant" if not content_matches else
            "metadata-variant" if not metadata_matches else
            "exact-fingerprint-match"
        )
        results.append({
            "classification": classification,
            "original": original,
            "copies": len(members),
            "measuredCopies": len(measured),
            "contentMatches": content_matches,
            "metadataMatches": metadata_matches,
            "selectedCopy": None,
            "executionAuthorized": False,
        })
    return results
