import copy
import unittest
from recovery.evidence_reconciliation import reconcile_imports


class EvidenceReconciliationTests(unittest.TestCase):
    def test_classifications(self):
        direct = {"backup": "/b", "original": "/a", "recordedMetadata": {"version": 1}}
        for changes, expected in [
            ({"backup": "/c"}, "import-only"),
            ({}, "mapping-match"),
            ({"original": "/other"}, "mapping-conflict"),
            ({"recordedMetadata": {"version": True}}, "metadata-conflict"),
        ]:
            with self.subTest(expected=expected):
                before = copy.deepcopy(direct)
                result, = reconcile_imports([{**direct, **changes}], [direct])
                self.assertEqual(result["classification"], expected)
                self.assertFalse(result["executionAuthorized"])
                self.assertEqual(direct, before)

    def test_multiple_copies(self):
        result, = reconcile_imports([{"backup": "/b", "original": "/a"}],
                                    [{"backup": "/c", "original": "/a"}])
        self.assertTrue(result["multipleRecoveryCopies"])
        self.assertEqual(result["classification"], "import-only")
