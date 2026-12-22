import tempfile
import unittest
from pathlib import Path

from assets.locker_links import (
    validate_latest_link,
    LockerLinkError
)

LOCKER = (
    "atomic_instance_"
    "00000000-0000-4000-8000-000000000001"
    ".locker"
)

class LockerLinkTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()

        self.root = Path(self.temp.name)

        self.shared = (
            self.root
            / "fixture.assetset"
            / "shared_locks"
        )

        self.shared.mkdir(parents=True)

        self.target = self.shared / LOCKER
        self.target.write_bytes(b"fixture")

        self.link = (
            self.shared
            / "atomic_instance_latest.locker"
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_valid_absolute_reference(self):
        self.link.symlink_to(self.target)

        result = validate_latest_link(self.link)

        self.assertEqual(
            result["status"], "validated"
        )

        self.assertEqual(
            result["lockerName"], LOCKER
        )

    def test_valid_relative_reference(self):
        self.link.symlink_to(LOCKER)

        result = validate_latest_link(self.link)

        self.assertEqual(
            result["lockerName"], LOCKER
        )

    def test_external_reference_rejected(self):
        external = self.root / LOCKER
        external.write_bytes(b"external")

        self.link.symlink_to(external)

        with self.assertRaises(LockerLinkError):
            validate_latest_link(self.link)

    def test_invalid_filename_rejected(self):
        target = self.shared / "unexpected.locker"
        target.write_bytes(b"fixture")

        self.link.symlink_to(target)

        with self.assertRaises(LockerLinkError):
            validate_latest_link(self.link)

    def test_broken_reference_rejected(self):
        self.target.unlink()

        self.link.symlink_to(self.target)

        with self.assertRaises(
            (LockerLinkError, FileNotFoundError)
        ):
            validate_latest_link(self.link)

    def test_regular_file_rejected(self):
        self.link.write_bytes(b"not a reference")

        with self.assertRaises(LockerLinkError):
            validate_latest_link(self.link)

    def test_directory_target_rejected(self):
        self.target.unlink()
        self.target.mkdir()

        self.link.symlink_to(self.target)

        with self.assertRaises(LockerLinkError):
            validate_latest_link(self.link)

if __name__ == "__main__":
    unittest.main()
