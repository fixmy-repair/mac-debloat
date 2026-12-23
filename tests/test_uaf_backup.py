import unittest
from src.subscriptions.backup import encode_backup, validate_backup

OWNER = "12345678-1234-1234-1234-123456789abc"

class BackupTests(unittest.TestCase):
    def setUp(self):
        self.record = encode_backup("subscriber", "name", OWNER, 0.0, b"archive")

    def test_round_trip(self):
        self.assertEqual(validate_backup(self.record, OWNER), b"archive")

    def test_corruption(self):
        self.record["archive"] = "YWJj"
        with self.assertRaises(ValueError):
            validate_backup(self.record, OWNER)

    def test_wrong_owner(self):
        with self.assertRaises(ValueError):
            validate_backup(self.record, "00000000-0000-0000-0000-000000000000")

    def test_wrong_build(self):
        self.record["build"] = "unknown"
        with self.assertRaises(ValueError):
            validate_backup(self.record, OWNER)

    def test_nonfinite_expiration(self):
        with self.assertRaises(ValueError):
            encode_backup("subscriber", "name", OWNER, float("inf"), b"archive")

    def test_empty_archive(self):
        with self.assertRaises(ValueError):
            encode_backup("subscriber", "name", OWNER, 0, b"")

if __name__ == "__main__":
    unittest.main()
