import unittest
from recovery.restore_fingerprints import compare_copies


def operation(content, metadata):
    return {"original": "/fixture/a.asset", "fingerprints": {
        "content": {"algorithm": "sha256-tree-v1", "sha256": content},
        "metadata": {"algorithm": "sha256-metadata-v1", "sha256": metadata},
    }}


class RestoreFingerprintTests(unittest.TestCase):
    def check_group(self, second, classification, content, metadata):
        result, = compare_copies([operation("a", "b"), second])
        self.assertEqual(result["classification"], classification)
        self.assertIs(result["contentMatches"], content)
        self.assertIs(result["metadataMatches"], metadata)
        self.assertIsNone(result["selectedCopy"])
        self.assertFalse(result["executionAuthorized"])

    def test_exact_match(self):
        self.check_group(operation("a", "b"), "exact-fingerprint-match", True, True)

    def test_metadata_variant(self):
        self.check_group(operation("a", "c"), "metadata-variant", True, False)

    def test_content_variant(self):
        self.check_group(operation("c", "b"), "content-variant", False, True)

    def test_incomplete(self):
        self.check_group({"original": "/fixture/a.asset", "fingerprints": None},
                         "incomplete-evidence", None, None)

    def test_single_copy(self):
        self.assertEqual(compare_copies([operation("a", "b")]), [])

    def test_incompatible_algorithms(self):
        second = operation("a", "b")
        second["fingerprints"]["content"]["algorithm"] = "future"
        self.check_group(second, "incomparable-algorithms", None, None)

    def test_pair_limit(self):
        members = []
        for i in range(20):
            member = operation("a", "b")
            member["backup"] = str(i)
            member["fingerprints"]["_comparisonRecords"] = {
                "content": [], "metadata": [], "hardlinkTopology": []}
            members.append(member)
        result, = compare_copies(members)
        self.assertTrue(result["pairComparisonsTruncated"])
        self.assertEqual(len(result["pairDifferences"]), 128)
        self.assertEqual(result["classification"], "exact-fingerprint-match")
