import tempfile
import unittest
from pathlib import Path
from recovery.reconciliation import inspect_path


class ReconciliationTests(unittest.TestCase):
    def test_directory_and_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.assertEqual(inspect_path(root), "directory")
            self.assertEqual(inspect_path(root / "missing"), "missing")

    def test_symlink_parent_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "target").mkdir()
            (root / "link").symlink_to(root / "target")
            self.assertEqual(inspect_path(root / "link" / "missing"), "symlink")

    def test_regular_file_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "file").write_text("fixture")
            self.assertEqual(inspect_path(root / "file"), "not-directory")
