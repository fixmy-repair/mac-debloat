import unittest

from assets.correlation import correlate_assets

ASSET_TYPE = "com.apple.MobileAsset.Fixture"
SPECIFIER = "fixture.model"

def bundle(
    specifier=SPECIFIER,
    version="1.0",
    required=False
):
    return {
        "bundle": "fixture.asset",
        "location": "/fixture/fixture.asset",
        "layout": "auto",
        "assetType": "fixture",
        "requiredByOS": required,
        "storage": {
            "allocatedBytes": 4096,
            "logicalBytes": 4096,
            "fileCount": 1
        },
        "metadata": {
            "CFBundleIdentifier": ASSET_TYPE,
            "MobileAssetProperties": {
                "AssetSpecifier": specifier,
                "AssetVersion": version
            }
        }
    }

def physical(item):
    return {
        "errors": [],
        "bundles": [item]
    }

def atomic(version=None, referenced=True):
    entries = []

    if referenced:
        entries.append({
            "assetType": ASSET_TYPE,
            "assetSpecifier": SPECIFIER,
            "selector": {
                "assetVersion": version
            },
            "entry": {
                "assetLockedInhibitsRemoval": True
            }
        })

    return {
        "errors": [],
        "configurations": [{
            "assetSet": "fixture.set",
            "location": "/fixture/config.state",
            "latestAtomicInstanceToVend": None,
            "entries": entries
        }],
        "lockers": [],
        "latestReferences": []
    }

class CorrelationTests(unittest.TestCase):

    def correlate(self, item, state):
        result = correlate_assets(
            physical(item), state
        )

        self.assertEqual(
            result["summary"]["authorizedRemovals"], 0
        )

        self.assertFalse(
            result["executionAuthorized"]
        )

        record = result["bundles"][0]

        self.assertFalse(
            record["removalAuthorized"]
        )

        self.assertEqual(record["action"], "preserve")

        return record

    def test_unspecified_version_retained(self):
        result = self.correlate(
            bundle(), atomic()
        )

        self.assertEqual(
            result["classification"],
            "configuration-referenced"
        )

    def test_different_version_retained(self):
        result = self.correlate(
            bundle(version="2.0"),
            atomic(version="1.0")
        )

        self.assertEqual(
            result["configurationReferences"][0][
                "versionMatch"
            ],
            "different-version-retained"
        )

    def test_os_required_retained(self):
        result = self.correlate(
            bundle(required=True),
            atomic(referenced=False)
        )

        self.assertEqual(
            result["classification"],
            "os-required"
        )

    def test_unmatched_retained(self):
        result = self.correlate(
            bundle(),
            atomic(referenced=False)
        )

        self.assertEqual(
            result["classification"],
            "unmatched"
        )

    def test_unresolved_identity_retained(self):
        result = self.correlate(
            bundle(specifier=None),
            atomic()
        )

        self.assertEqual(
            result["classification"],
            "identity-unresolved"
        )

    def test_inventory_error_rejected(self):
        state = physical(bundle())
        state["errors"].append("fixture error")

        with self.assertRaises(RuntimeError):
            correlate_assets(state, atomic())

if __name__ == "__main__":
    unittest.main()
