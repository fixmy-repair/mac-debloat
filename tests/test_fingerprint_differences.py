import unittest
from recovery.fingerprint_differences import compare_records
from recovery.restore_fingerprints import compare_copies


class FingerprintDifferenceTests(unittest.TestCase):
    def test_equal(self):
        records = [{"relativePath": ".", "mode": 493}]
        self.assertEqual(compare_records(records, records), [])

    def test_added_removed(self):
        self.assertEqual(compare_records([{"relativePath": "a"}],
                                         [{"relativePath": "b"}]), [
            {"relativePath": "a", "change": "removed"},
            {"relativePath": "b", "change": "added"},
        ])

    def test_content_redacted(self):
        a = [{"relativePath": "ticket", "sha256": "private-a", "size": 1}]
        b = [{"relativePath": "ticket", "sha256": "private-b", "size": 2}]
        result = compare_records(a, b)
        self.assertEqual(result[0]["fields"], ["sha256", "size"])
        self.assertNotIn("private-", str(result))

    def test_attribute_names_only(self):
        a = [{"relativePath": ".", "extendedAttributes": {"ClientUsage": {"sha256": "secret-a"}}}]
        b = [{"relativePath": ".", "extendedAttributes": {"ClientUsage": {"sha256": "secret-b"}}}]
        result = compare_records(a, b)
        self.assertEqual(result[0]["changedAttributes"], ["ClientUsage"])
        self.assertNotIn("secret-", str(result))

    def test_duplicate_path_rejected(self):
        with self.assertRaises(ValueError):
            compare_records([{"relativePath": "."}, {"relativePath": "."}], [])

    def test_pairwise_topology(self):
        def operation(name, topology):
            return {"original": "/fixture/a.asset", "backup": name,
                    "fingerprints": {
                        "content": {"algorithm": "tree", "sha256": "a"},
                        "metadata": {"algorithm": "metadata", "sha256": name},
                        "_comparisonRecords": {"content": [], "metadata": [],
                                               "hardlinkTopology": topology},
                    }}
        result, = compare_copies([operation("first", []),
                                  operation("second", [["a", "b"]])])
        self.assertEqual(result["classification"], "metadata-variant")
        self.assertTrue(result["pairDifferences"][0]["hardlinkTopologyChanged"])
        self.assertFalse(result["executionAuthorized"])
