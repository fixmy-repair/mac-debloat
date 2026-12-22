import os
import tempfile
import unittest
from pathlib import Path

from recovery.inventory import collect_recovery
from recovery.fingerprint import fingerprint_tree
from recovery.duplicates import collect_duplicates
from recovery.clone_planner import plan_clones
from recovery.allocation import analyze_allocation
from recovery.catalog import build_catalog

class RecoveryTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.backup_a = (
            self.root / "fixture-20261221-120000"
        )

        self.backup_b = (
            self.root / "fixture-20261221-130000"
        )

        self.asset_a = self.backup_a / "fixture.asset"
        self.asset_b = self.backup_b / "fixture.asset"

        self.asset_a.mkdir(parents=True)
        self.asset_b.mkdir(parents=True)

        payload = os.urandom(1024 * 1024)

        (self.asset_a / "payload.bin").write_bytes(
            payload
        )

        (self.asset_b / "payload.bin").write_bytes(
            payload
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_inventory_discovery(self):
        result = collect_recovery(self.root)

        self.assertEqual(
            result["summary"]["backups"], 2
        )

        self.assertFalse(result["executionAuthorized"])

    def test_equal_content_fingerprints(self):
        first = fingerprint_tree(self.asset_a)
        second = fingerprint_tree(self.asset_b)

        self.assertEqual(
            first["sha256"], second["sha256"]
        )

    def test_changed_content_detected(self):
        (self.asset_b / "payload.bin").write_bytes(
            b"changed"
        )

        self.assertNotEqual(
            fingerprint_tree(self.asset_a)["sha256"],
            fingerprint_tree(self.asset_b)["sha256"]
        )

    def test_symbolic_link_not_traversed(self):
        link = self.asset_a / "loop"
        link.symlink_to(self.asset_a)

        result = fingerprint_tree(self.asset_a)

        record = next(
            item for item in result["records"]
            if item["relativePath"] == "loop"
        )

        self.assertEqual(record["type"], "symlink")

    def test_duplicate_group_discovery(self):
        result = collect_duplicates(self.root)

        self.assertEqual(
            result["summary"]["duplicateGroups"], 1
        )

        self.assertEqual(
            result["summary"]["authorizedDeletions"], 0
        )

    def test_clone_plan(self):
        inventory = collect_duplicates(self.root)
        result = plan_clones(inventory)

        self.assertEqual(
            result["summary"]["matchingFileGroups"], 1
        )

        self.assertEqual(
            result["summary"]["matchingFiles"], 2
        )

        self.assertEqual(
            result["summary"]["potentialLogicalSavings"],
            1024 * 1024
        )

        self.assertFalse(result["executionAuthorized"])

    def test_allocation_analysis(self):
        inventory = collect_duplicates(self.root)
        plan = plan_clones(inventory)
        result = analyze_allocation(plan)

        self.assertEqual(
            result["summary"]["candidateFiles"], 2
        )

        self.assertEqual(
            result["summary"]["errors"], 0
        )

        self.assertFalse(result["executionAuthorized"])

    def test_changed_file_size_rejected(self):
        inventory = collect_duplicates(self.root)
        plan = plan_clones(inventory)

        (self.asset_b / "payload.bin").write_bytes(
            b"changed"
        )

        result = analyze_allocation(plan)

        self.assertGreater(
            result["summary"]["errors"], 0
        )

        self.assertEqual(
            result["summary"]["authorizedReplacements"], 0
        )

    def test_shallow_catalog(self):
        result = build_catalog(
            self.root, deep=False
        )

        self.assertIsNone(result["duplicates"])
        self.assertFalse(result["executionAuthorized"])

    def test_deep_catalog(self):
        result = build_catalog(
            self.root, deep=True
        )

        self.assertEqual(
            result["summary"]["duplicateGroups"], 1
        )

        self.assertEqual(
            result["summary"]["matchingFileGroups"], 1
        )

        self.assertEqual(
            result["status"], "recovery-not-authorized"
        )

        self.assertEqual(
            result["summary"]["authorizedDeletions"], 0
        )

        self.assertEqual(
            result["summary"]["authorizedReplacements"], 0
        )

if __name__ == "__main__":
    unittest.main()
