"""Construct an observational asset restoration plan, never an executor."""
from recovery.reconciliation import reconcile_manifests
from recovery.evidence_reconciliation import reconcile_imports
from recovery.asset_metadata import inspect_metadata
from recovery.metadata_validation import compare_metadata


def build_restore_plan(root, build, deep=False, evidence_path=None):
    imported = None
    if evidence_path is not None:
        from recovery.imported_evidence import read_evidence
        imported = read_evidence(evidence_path, root, build)
    if deep:
        from recovery.restore_fingerprints import measure_copy, compare_copies
    evidence = reconcile_manifests(root)
    imported_comparisons = reconcile_imports(imported["records"], evidence["records"]) if imported is not None else []
    operations = []
    for record in evidence["records"]:
        blockers = [
            "Independent recovery archive not verified",
            "Historical content and metadata integrity not verified",
            "Live asset dependencies not evaluated",
            "Transactional restoration not implemented",
        ]
        if record["recordedBuild"] != build:
            blockers.append("Recorded build missing or mismatched")
        if record["recordedStatus"] != "quarantined":
            blockers.append("Quarantine completion not recorded")
        if record["backupState"] != "directory":
            blockers.append("Backup directory unavailable")
        if record["destinationConflict"]:
            blockers.append("Original destination occupied or unsafe")
        if record["multipleRecoveryCopies"]:
            blockers.append("Multiple historical copies require selection")
        metadata = None
        comparison = None
        if record["backupState"] == "directory" and "backup" in record:
            try:
                metadata = inspect_metadata(record["backup"])
                comparison = compare_metadata(record, metadata)
                blockers.extend(comparison["differences"])
                category = metadata["classification"]
                if category != "conventional":
                    blockers.append("Specialized asset policy: " + category)
            except (OSError, ValueError, RuntimeError, TypeError) as error:
                blockers.append("Asset metadata inspection failed: " + str(error))
        else:
            blockers.append("Asset metadata unavailable")
        fingerprints = None
        if deep and metadata is not None and comparison is not None and comparison["status"] == "matched-observed-fields":
            try:
                fingerprints = measure_copy(record["backup"])
            except Exception as error:
                blockers.append("Fingerprint inspection failed: " + str(error))
        operations.append({
            "fingerprints": fingerprints,
            **record,
            "observedMetadata": metadata,
            "metadataComparison": comparison,
            "status": "blocked",
            "blockers": blockers,
            "executionAuthorized": False,
        })
    comparisons = compare_copies(operations) if deep else []
    for operation in operations:
        if operation["fingerprints"] is not None:
            operation["fingerprints"].pop("_comparisonRecords", None)
    return {
        "schemaVersion": 1,
        "build": build,
        "mode": "read-only",
        "status": "blocked",
        "executionAuthorized": False,
        "summary": {
            "operations": len(operations),
            "blockedOperations": len(operations),
            "fingerprintedCopies": sum(op["fingerprints"] is not None for op in operations),
            "authorizedRestorations": 0,
            "importedMappings": len(imported["records"]) if imported is not None else 0,
            "inspectionErrors": len(evidence["errors"]),
            "backupsWithoutAssetManifests": len(evidence["missingManifests"]),
            "otherBackups": len(evidence.get("otherBackups", [])),
        },
        "operations": operations,
        "deepInspection": deep,
        "importedEvidence": imported,
        "importedEvidenceComparisons": imported_comparisons,
        "copyComparisons": comparisons,
        "errors": evidence["errors"],
        "missingManifests": evidence["missingManifests"],
        "otherBackups": evidence.get("otherBackups", []),
        "blockers": [
            "Restoration execution unavailable",
            "Application, service, preference and subscription restoration not implemented",
        ],
    }
