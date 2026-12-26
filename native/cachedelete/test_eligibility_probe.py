import unittest
from eligibility_probe import classify

class EligibilityTests(unittest.TestCase):
    def test_reviewed_answers(self):
        for answer, expected in [(2, "unavailable"), (4, "eligible")]:
            self.assertEqual(classify({"OS_ELIGIBILITY_DOMAIN_SIRI_MODE": {"os_eligibility_answer_t": answer}}), expected)

    def test_unknown_answers(self):
        for answer in [None, True, False, "4", 4.0, 0, 3, 5, [], {}]:
            self.assertIsNone(classify({"OS_ELIGIBILITY_DOMAIN_SIRI_MODE": {"os_eligibility_answer_t": answer}}))

    def test_missing_domain(self):
        for root in [None, [], {}, {"OS_ELIGIBILITY_DOMAIN_SIRI_MODE": []}]:
            self.assertIsNone(classify(root))

if __name__ == "__main__":
    unittest.main()
