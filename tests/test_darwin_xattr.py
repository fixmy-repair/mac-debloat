import subprocess
import tempfile
import unittest
from pathlib import Path

from recovery.darwin_xattr import (
    list_attributes,
    get_attribute
)

ATTRIBUTE = "com.fixmy.debloat.fixture"

class DarwinXattrTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.file = self.root / "fixture"
        self.file.write_bytes(b"fixture")

    def tearDown(self):
        self.temp.cleanup()

    def write_attribute(self, value):
        subprocess.run(
            [
                "/usr/bin/xattr",
                "-wx",
                ATTRIBUTE,
                value.hex(),
                str(self.file)
            ],
            check=True,
            capture_output=True
        )

    def test_binary_attribute(self):
        value = b"\x00\x01\xff\x00"

        self.write_attribute(value)

        self.assertIn(
            ATTRIBUTE,
            list_attributes(self.file)
        )

        self.assertEqual(
            get_attribute(self.file, ATTRIBUTE),
            value
        )

    def test_missing_attribute(self):
        with self.assertRaises(OSError):
            get_attribute(self.file, ATTRIBUTE)

    def test_missing_file(self):
        with self.assertRaises(OSError):
            list_attributes(
                self.root / "missing"
            )

    def test_symbolic_link_not_followed(self):
        self.write_attribute(b"target-only")

        link = self.root / "link"
        link.symlink_to(self.file)

        self.assertNotIn(
            ATTRIBUTE,
            list_attributes(link)
        )

        with self.assertRaises(OSError):
            get_attribute(link, ATTRIBUTE)

if __name__ == "__main__":
    unittest.main()
