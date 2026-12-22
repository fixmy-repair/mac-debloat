import os
import stat
import tempfile
import subprocess
import unittest
from pathlib import Path

from recovery.darwin_clone import clone_file
from recovery.darwin_xattr import (
    list_attributes,
    get_attribute
)
from recovery.fingerprint import hash_file

ATTRIBUTE = "com.fixmy.debloat.fixture"

class CloneMetadataTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.source = self.root / "source"
        self.destination = self.root / "destination"

        self.source.write_bytes(
            os.urandom(1024 * 1024)
        )

        self.source.chmod(0o640)

        subprocess.run(
            [
                "/usr/bin/xattr",
                "-w",
                ATTRIBUTE,
                "original-value",
                str(self.source)
            ],
            check=True
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_permissions_preserved(self):
        clone_file(self.source, self.destination)

        self.assertEqual(
            stat.S_IMODE(self.source.stat().st_mode),
            stat.S_IMODE(self.destination.stat().st_mode)
        )

    def test_extended_attributes_preserved(self):
        clone_file(self.source, self.destination)

        self.assertIn(
            ATTRIBUTE,
            list_attributes(self.destination)
        )

        self.assertEqual(
            get_attribute(self.source, ATTRIBUTE),
            get_attribute(self.destination, ATTRIBUTE)
        )

    def test_extended_attributes_independent(self):
        clone_file(self.source, self.destination)

        subprocess.run(
            [
                "/usr/bin/xattr",
                "-w",
                ATTRIBUTE,
                "destination-value",
                str(self.destination)
            ],
            check=True
        )

        self.assertEqual(
            get_attribute(self.source, ATTRIBUTE),
            b"original-value"
        )

        self.assertEqual(
            get_attribute(self.destination, ATTRIBUTE),
            b"destination-value"
        )

        self.assertEqual(
            hash_file(self.source),
            hash_file(self.destination)
        )

    def test_permission_changes_independent(self):
        clone_file(self.source, self.destination)

        self.destination.chmod(0o600)

        self.assertEqual(
            stat.S_IMODE(self.source.stat().st_mode),
            0o640
        )

        self.assertEqual(
            stat.S_IMODE(self.destination.stat().st_mode),
            0o600
        )

if __name__ == "__main__":
    unittest.main()
