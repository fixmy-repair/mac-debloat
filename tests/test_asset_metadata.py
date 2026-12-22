import unittest
from recovery.asset_metadata import classify_metadata


class AssetMetadataTests(unittest.TestCase):
    def classify(self, props, identifier="com.apple.MobileAsset.Test"):
        return classify_metadata({"CFBundleIdentifier": identifier,
                                  "MobileAssetProperties": props})

    def test_conventional_version_types(self):
        for version in (1, "1"):
            result = self.classify({"_ContentVersion": version})
            self.assertEqual(result["classification"], "conventional")
            self.assertIs(type(result["_ContentVersion"]), type(version))
            self.assertFalse(result["executionAuthorized"])

    def test_personalized_precedes_auto(self):
        result = self.classify({"__RequiresPersonalization": True,
                                "_IsMAAutoAsset": True})
        self.assertEqual(result["classification"], "personalized-or-cryptex")

    def test_required_precedes_personalized(self):
        result = self.classify({"__RequiredByOS": True,
                                "__ContainsCryptexContents": True})
        self.assertEqual(result["classification"], "os-required")

    def test_auto_asset(self):
        self.assertEqual(self.classify({"_IsMAAutoAsset": True})["classification"],
                         "auto-asset")

    def test_invalid_flag(self):
        with self.assertRaises(ValueError):
            self.classify({"__RequiredByOS": "false"})

    def test_unknown_uaf(self):
        result = self.classify({"_ContentVersion": 1}, "com.apple.MobileAsset.UAF.Test")
        self.assertEqual(result["classification"], "unknown")
