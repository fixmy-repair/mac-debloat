import unittest
import tempfile
import os
import json
from pathlib import Path
from src.subscriptions.backup import encode_backup, validate_backup, save_backup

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

    @unittest.skipIf(os.getuid() == 0, "ordinary-user persistence only")
    def test_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "backup.json"
            save_backup(path, self.record, OWNER)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(validate_backup(json.loads(path.read_text()), OWNER), b"archive")
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                save_backup(path, self.record, OWNER)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(Path(directory).iterdir()), [path])

    def test_empty_archive(self):
        with self.assertRaises(ValueError):
            encode_backup("subscriber", "name", OWNER, 0, b"")

if __name__ == "__main__":
    unittest.main()
