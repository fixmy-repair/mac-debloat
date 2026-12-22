import unittest
from recovery.manifests import normalize_manifest

ROOT = "/tmp/recovery-fixture"
SOURCE = "/System/Library/AssetsV2/com_apple_MobileAsset_Test/purpose_auto/test.asset"
SAVED = ROOT + "/test.asset"


class ManifestTests(unittest.TestCase):
    def test_legacy_list(self):
        result = normalize_manifest([{"source": SOURCE, "quarantine": SAVED}], ROOT)
        self.assertEqual(result[0]["recordedStatus"], "unknown")
        self.assertFalse(result[0]["executionAuthorized"])

    def test_single_record(self):
        result = normalize_manifest({"source": SOURCE, "destination": SAVED,
                                     "status": "quarantined"}, ROOT)
        self.assertEqual(result[0]["backup"], SAVED)
        self.assertFalse(result[0]["integrityVerified"])

    def test_external_backup_rejected(self):
        with self.assertRaises(ValueError):
            normalize_manifest({"source": SOURCE, "destination": "/tmp/test.asset"}, ROOT)

    def test_external_source_rejected(self):
        with self.assertRaises(ValueError):
            normalize_manifest({"source": "/Applications/test.asset", "destination": SAVED}, ROOT)

    def test_duplicate_mapping_rejected(self):
        entry = {"source": SOURCE, "quarantine": SAVED}
        with self.assertRaises(ValueError):
            normalize_manifest([entry, entry], ROOT)

    def test_traversal_rejected(self):
        with self.assertRaises(ValueError):
            normalize_manifest({"source": SOURCE, "destination": ROOT + "/../test.asset"}, ROOT)
