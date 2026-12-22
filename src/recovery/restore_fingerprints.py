"""Current observations only; no historical integrity or restore authorization."""
from pathlib import Path
from itertools import combinations, islice

MAX_PAIR_COMPARISONS = 128
from recovery.fingerprint_differences import compare_records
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
        "_comparisonRecords": {"content": content["records"], "metadata": metadata["records"],
                               "hardlinkTopology": metadata["hardlinkTopology"]},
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
        comparable = complete and all(len({m[k]["algorithm"] for m in measured}) == 1 for k in ("content", "metadata"))
        content_matches = len({(m["content"]["algorithm"], m["content"]["sha256"]) for m in measured}) == 1 if comparable else None
        metadata_matches = len({(m["metadata"]["algorithm"], m["metadata"]["sha256"]) for m in measured}) == 1 if comparable else None
        classification = (
            "incomplete-evidence" if not complete else
            "incomparable-algorithms" if not comparable else
            "content-variant" if not content_matches else
            "metadata-variant" if not metadata_matches else
            "exact-fingerprint-match"
        )
        differences = []
        pair_count = len(members) * (len(members) - 1) // 2
        pairs = islice(combinations(members, 2), MAX_PAIR_COMPARISONS) if comparable else ()
        for left, right in pairs:
            a = (left.get("fingerprints") or {}).get("_comparisonRecords")
            b = (right.get("fingerprints") or {}).get("_comparisonRecords")
            if a is None or b is None:
                continue
            differences.append({
                "leftBackup": left["backup"],
                "rightBackup": right["backup"],
                "contentChanges": compare_records(a["content"], b["content"]),
                "metadataChanges": compare_records(a["metadata"], b["metadata"]),
                "hardlinkTopologyChanged": a["hardlinkTopology"] != b["hardlinkTopology"],
            })
        results.append({
            "pairDifferences": differences,
            "pairComparisonLimit": MAX_PAIR_COMPARISONS,
            "pairComparisonsTruncated": comparable and pair_count > MAX_PAIR_COMPARISONS,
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
