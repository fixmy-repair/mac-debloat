import unittest
from pathlib import Path
from unittest.mock import patch

from assets import cachedelete as cd

VALID = {"schemaVersion": 1, "build": "26B118", "scope": "mobileasset", "urgency": 3,
         "purgeableBytesByService": {cd.SERVICE: 1024}, "filterHonored": True,
         "abiVerified": False, "executionAuthorized": False}
IDLE = {"eligibility": "unavailable", "staging": {"otherEntries": 0}}


@patch.object(cd, "evidence", return_value=IDLE)
@patch.object(cd, "probe", return_value=VALID)
class CacheDeleteTests(unittest.TestCase):
    def test_estimate_only(self, probe, evidence):
        result = cd.estimate(Path("/fixture"), 3)
        probe.assert_called_once_with(Path("/fixture/bin/cache-query"), "mobileasset", "3")
        self.assertFalse(result["purgeRequested"])
        self.assertIsNone(result["reclaimedBytes"])
        self.assertFalse(result["executionAuthorized"])
        self.assertTrue(result["blockers"])

    def test_urgency_bounds(self, probe, evidence):
        for value in (0, 5, True, "3"):
            with self.assertRaises(ValueError):
                cd.estimate(Path("."), value)
        probe.assert_not_called()

    def test_unsafe_or_broader_response(self, probe, evidence):
        for values in (None, {}, {"other": 1}, {cd.SERVICE: 5, "other": 1},
                       *({cd.SERVICE: v} for v in (-1, 2**63, 0.5, True, None))):
            probe.return_value = dict(VALID, purgeableBytesByService=values)
            with self.assertRaises(ValueError):
                cd.estimate(Path("."), 3)
        for key, value in (("urgency", 2), ("scope", "all"), ("filterHonored", 1),
                           ("executionAuthorized", True), ("build", "new")):
            probe.return_value = dict(VALID, **{key: value})
            with self.assertRaises(ValueError):
                cd.estimate(Path("."), 3)

    def test_staging_changed(self, probe, evidence):
        evidence.side_effect = [IDLE, dict(eligibility=None, staging=None)]
        probe.return_value = dict(VALID, purgeableBytesByService={cd.SERVICE: 0})
        report = cd.estimate(Path("."), 3)
        self.assertIn("eligibility-or-staging-changed", report["blockers"])
        self.assertIn("zero-estimate", report["blockers"])
