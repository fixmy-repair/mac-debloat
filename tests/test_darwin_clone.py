import os
import tempfile
import unittest
from pathlib import Path

from recovery.darwin_clone import clone_file
from recovery.fingerprint import hash_file

class DarwinCloneTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.source = self.root / "source.bin"
        self.destination = self.root / "clone.bin"

        self.source.write_bytes(
            os.urandom(4 * 1024 * 1024)
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_content_equal(self):
        clone_file(self.source, self.destination)

        self.assertEqual(
            hash_file(self.source),
            hash_file(self.destination)
        )

    def test_independent_inode(self):
        clone_file(self.source, self.destination)

        self.assertNotEqual(
            self.source.stat().st_ino,
            self.destination.stat().st_ino
        )

    def test_copy_on_write_isolation(self):
        original = hash_file(self.source)

        clone_file(self.source, self.destination)

        with self.destination.open("r+b") as stream:
            stream.seek(0)
            stream.write(b"MODIFIED")
            stream.flush()
            os.fsync(stream.fileno())

        self.assertEqual(
            hash_file(self.source), original
        )

        self.assertNotEqual(
            hash_file(self.destination), original
        )

    def test_existing_destination_rejected(self):
        self.destination.write_bytes(b"existing")

        with self.assertRaises(FileExistsError):
            clone_file(self.source, self.destination)

        self.assertEqual(
            self.destination.read_bytes(),
            b"existing"
        )

    def test_symlink_source_rejected(self):
        link = self.root / "link"
        link.symlink_to(self.source)

        with self.assertRaises(RuntimeError):
            clone_file(link, self.destination)

if __name__ == "__main__":
    unittest.main()
