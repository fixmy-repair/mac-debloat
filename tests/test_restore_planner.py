import unittest
from unittest.mock import patch

from recovery.restore_planner import build_restore_plan


class RestorePlannerTests(unittest.TestCase):
    def test_existing_backup_never_authorizes_execution(self):
        record = {
            "recordedBuild": "26B118",
            "recordedStatus": "quarantined",
            "backupState": "directory",
            "destinationConflict": False,
            "multipleRecoveryCopies": False,
        }
        with patch("recovery.restore_planner.reconcile_manifests",
                   return_value={"records": [record], "errors": [],
                                 "missingManifests": []}):
            plan = build_restore_plan("/fixture", "26B118")
        self.assertEqual(plan["status"], "blocked")
        self.assertFalse(plan["executionAuthorized"])
        self.assertFalse(plan["operations"][0]["executionAuthorized"])
        self.assertEqual(plan["summary"]["authorizedRestorations"], 0)

    def test_conflicts_and_missing_evidence(self):
        record = {
            "recordedBuild": None,
            "recordedStatus": "unknown",
            "backupState": "missing",
            "destinationConflict": True,
            "multipleRecoveryCopies": True,
        }
        with patch("recovery.restore_planner.reconcile_manifests",
                   return_value={"records": [record], "errors": [],
                                 "missingManifests": ["legacy"]}):
            plan = build_restore_plan("/fixture", "26B118")
        blockers = plan["operations"][0]["blockers"]
        self.assertIn("Recorded build missing or mismatched", blockers)
        self.assertIn("Backup directory unavailable", blockers)
        self.assertIn("Original destination occupied or unsafe", blockers)
        self.assertIn("Multiple historical copies require selection", blockers)
        self.assertEqual(plan["summary"]["backupsWithoutAssetManifests"], 1)

    def test_empty_inventory_stays_blocked(self):
        with patch("recovery.restore_planner.reconcile_manifests",
                   return_value={"records": [], "errors": [{"error": "denied"}],
                                 "missingManifests": []}):
            plan = build_restore_plan("/fixture", "26B118")
        self.assertEqual(plan["status"], "blocked")
        self.assertEqual(plan["summary"]["inspectionErrors"], 1)
        self.assertFalse(plan["executionAuthorized"])
