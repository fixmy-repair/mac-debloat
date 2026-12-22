import unittest
from recovery.metadata_validation import compare_metadata


class MetadataValidationTests(unittest.TestCase):
    def record(self, **metadata):
        return {"original": "/System/Library/AssetsV2/com_apple_MobileAsset_Test/a.asset",
                "recordedMetadata": metadata}

    def test_matching_fields_do_not_verify_integrity(self):
        result = compare_metadata(self.record(version=1),
                                  {"identifier": "com.apple.MobileAsset.Test",
                                   "_ContentVersion": 1})
        self.assertEqual(result["status"], "matched-observed-fields")
        self.assertFalse(result["historicalIntegrityVerified"])
        self.assertFalse(result["executionAuthorized"])

    def test_version_type_mismatch(self):
        result = compare_metadata(self.record(version=1),
                                  {"identifier": "com.apple.MobileAsset.Test",
                                   "_ContentVersion": "1"})
        self.assertEqual(result["status"], "mismatch")

    def test_original_type_mismatch(self):
        result = compare_metadata(self.record(),
                                  {"identifier": "com.apple.MobileAsset.Other"})
        self.assertEqual(result["status"], "mismatch")

    def test_specifier_mismatch(self):
        result = compare_metadata(self.record(specifier="expected"),
                                  {"identifier": "com.apple.MobileAsset.Test",
                                   "AssetSpecifier": "other"})
        self.assertEqual(result["status"], "mismatch")
