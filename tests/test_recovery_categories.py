import unittest
from unittest.mock import patch
from recovery.reconciliation import backup_kind, reconcile_manifests


class RecoveryCategoryTests(unittest.TestCase):
    def test_known_categories(self):
        for category, kind in (
            ("apps", "applications"), ("analytics", "preferences"),
            ("uaf", "subscription-database"),
            ("siri-recognition-final", "asset-quarantine"),
            ("photos-curated-music", "asset-quarantine"),
        ):
            self.assertEqual(backup_kind(category), kind)

    def test_unknown_category(self):
        self.assertEqual(backup_kind("future-format"), "unknown")

    def test_missing_manifest_only_for_asset_backups(self):
        backups = [
            {"name": name, "category": name, "manifests": []}
            for name in ("apps", "analytics", "uaf", "premium-voices", "future-format")
        ]
        with patch("recovery.reconciliation.collect_recovery",
                   return_value={"backups": backups, "errors": []}):
            result = reconcile_manifests("/fixture")
        self.assertEqual(result["missingManifests"], ["premium-voices"])
        self.assertEqual(len(result["otherBackups"]), 4)
        self.assertFalse(result["executionAuthorized"])
        self.assertTrue(all(not b["executionAuthorized"] for b in result["otherBackups"]))
