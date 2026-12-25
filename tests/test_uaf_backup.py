import unittest
import tempfile
import os
import json
from unittest.mock import patch
from pathlib import Path
from src.subscriptions.backup import encode_backup, validate_backup, save_backup, load_backup, MAX_RECORD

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
            path = Path(directory).resolve() / "backup.json"
            save_backup(path, self.record, OWNER)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(load_backup(path, OWNER, "subscriber", "name"), self.record)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                save_backup(path, self.record, OWNER)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(Path(directory).iterdir()), [path])

    @unittest.skipIf(os.getuid() == 0, "ordinary-user persistence only")
    def test_untrusted_files(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            path = parent / "backup.json"
            save_backup(path, self.record, OWNER)
            for subscriber, name in (("other", "name"), ("subscriber", "other")):
                with self.assertRaises(ValueError):
                    load_backup(path, OWNER, subscriber, name)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                load_backup(path, OWNER, "subscriber", "name")
            path.chmod(0o600)
            alias = parent / "alias"
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                load_backup(alias, OWNER, "subscriber", "name")
            alias.unlink()
            os.link(path, alias)
            with self.assertRaises(ValueError):
                load_backup(path, OWNER, "subscriber", "name")
            alias.unlink()
            os.mkfifo(alias, 0o600)
            with self.assertRaises(ValueError):
                load_backup(alias, OWNER, "subscriber", "name")
            alias.unlink()
            parent.chmod(0o755)
            with self.assertRaises(PermissionError):
                load_backup(path, OWNER, "subscriber", "name")
            with self.assertRaises(PermissionError):
                save_backup(alias, self.record, OWNER)
            parent.chmod(0o700)

    @unittest.skipIf(os.getuid() == 0, "ordinary-user persistence only")
    def test_duplicate_and_oversize_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "backup.json"
            save_backup(path, self.record, OWNER)
            path.write_text(json.dumps(self.record)[:-1] + ', "name": "name"}')
            with self.assertRaises(ValueError):
                load_backup(path, OWNER, "subscriber", "name")
            path.write_bytes(b"x" * (MAX_RECORD + 1))
            with self.assertRaises(ValueError):
                load_backup(path, OWNER, "subscriber", "name")

    @unittest.skipIf(os.getuid() == 0, "ordinary-user persistence only")
    def test_failed_file_sync_does_not_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            path = parent / "backup.json"
            with patch("src.subscriptions.backup.os.fsync", side_effect=OSError("sync failed")):
                with self.assertRaises(OSError):
                    save_backup(path, self.record, OWNER)
            self.assertEqual(list(parent.iterdir()), [])

    @unittest.skipIf(os.getuid() == 0, "ordinary-user persistence only")
    def test_failed_directory_sync_leaves_unconfirmed_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            path = parent / "backup.json"
            with patch("src.subscriptions.backup.os.fsync", side_effect=[None, OSError("sync failed")]):
                with self.assertRaises(OSError):
                    save_backup(path, self.record, OWNER)
            self.assertEqual(load_backup(path, OWNER, "subscriber", "name"), self.record)

    def test_missing_metadata(self):
        del self.record["name"]
        with self.assertRaises(ValueError):
            validate_backup(self.record, OWNER)

    def test_empty_archive(self):
        with self.assertRaises(ValueError):
            encode_backup("subscriber", "name", OWNER, 0, b"")

if __name__ == "__main__":
    unittest.main()
