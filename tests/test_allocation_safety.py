import os
import tempfile
import unittest
from pathlib import Path

from recovery.allocation import analyze_allocation


class AllocationSafetyTests(unittest.TestCase):
    def test_external_hardlink_excludes_group(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            a, b = root / "a", root / "b"
            a.write_bytes(b"x" * 4096)
            b.write_bytes(a.read_bytes())
            os.link(a, root / "external-link")
            plan = {"candidates": [{
                "sha256": "fixture",
                "members": [
                    {"location": str(p), "size": 4096}
                    for p in (a, b)
                ]
            }]}
            result = analyze_allocation(plan)
            self.assertFalse(result["groups"][0]["singleLinks"])
            self.assertEqual(result["summary"]["potentialAllocatedSavings"], 0)
            self.assertFalse(result["executionAuthorized"])
