import os
import tempfile
import subprocess
import unittest
from pathlib import Path

from recovery.darwin_clone import clone_file
from recovery.metadata import read_acl

class CloneExtendedMetadataTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.source = self.root / "source"
        self.destination = self.root / "destination"

        self.source.write_bytes(b"fixture")

    def tearDown(self):
        self.temp.cleanup()

    def test_acl_preservation(self):
        subprocess.run(
            [
                "/bin/chmod",
                "+a",
                "everyone allow read",
                str(self.source)
            ],
            check=True
        )

        original = read_acl(self.source)

        self.assertTrue(original)

        clone_file(self.source, self.destination)

        self.assertEqual(
            original,
            read_acl(self.destination)
        )

    def test_modification_timestamp(self):
        timestamp = 1700000000000000000

        os.utime(
            self.source,
            ns=(timestamp, timestamp)
        )

        clone_file(self.source, self.destination)

        self.assertEqual(
            self.source.stat().st_mtime_ns,
            self.destination.stat().st_mtime_ns
        )

    def test_owner_and_group(self):
        clone_file(self.source, self.destination)

        source = self.source.stat()
        destination = self.destination.stat()

        self.assertEqual(
            source.st_uid,
            destination.st_uid
        )

        self.assertEqual(
            source.st_gid,
            destination.st_gid
        )

if __name__ == "__main__":
    unittest.main()
