import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recovery import phase1 as p
from recovery.backup_tree import differences, scan_tree
from test_verified import OWNER

EXTERNAL = {"AllDisks": ["disk8", "disk8s2"]}
MEDIA = {"Internal": False, "FilesystemType": "apfs", "FileVault": True,
         "GlobalPermissionsEnabled": True, "APFSPhysicalStores": [{"APFSPhysicalStore": "disk8s2"}]}


class MediaTests(unittest.TestCase):
    def test_require_encrypted_external_apfs_and_ownership(self):
        self.assertTrue(p.media_evidence(MEDIA, EXTERNAL))
        for key in MEDIA:
            self.assertFalse(p.media_evidence(dict(MEDIA, **{key: None}), EXTERNAL))
        for changes in (dict(Internal=True), dict(FileVault=False, Encryption=True),
                        dict(FileVault=1), dict(GlobalPermissionsEnabled=False),
                        dict(APFSPhysicalStores=[]), dict(FilesystemType="exfat")):
            self.assertFalse(p.media_evidence(dict(MEDIA, **changes), EXTERNAL))
        for disks in (None, {}, {"AllDisks": ["disk0s2"]}):
            self.assertFalse(p.media_evidence(MEDIA, disks))

    def test_no_internal_volume_or_relative_paths(self):
        for path in ("archive", "/", "/Volumes", "/Volumes/SSD", "/private/tmp/backup"):
            with self.assertRaises(ValueError):
                p.destination_info(Path(path), [], False)

    def test_time_machine_unknown_is_not_verified(self):
        with patch.object(p, "observe", return_value=None):
            result = p.time_machine({"checkout": Path("/old")})
        self.assertEqual(result["destination"], "unknown")
        self.assertEqual(result["sourceSelection"]["checkout"], "unknown")
        self.assertFalse(result["restoreTested"])


class TreeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.tree = self.base / "tree"
        self.tree.mkdir()
        self.file = self.tree / "private-name"
        self.file.write_bytes(b"original")

    def scan(self):
        return scan_tree(self.tree, deep=True)

    def test_symlink_hardlink_and_special_files(self):
        (self.tree / "link").symlink_to(self.base)
        os.link(self.file, self.tree / "hard")
        before = self.scan()
        self.assertEqual(before["summary"]["symlinks"], 1)
        self.assertEqual(before["summary"]["files"], 2)
        self.assertFalse(before["errors"])
        (self.tree / "hard").unlink()
        shutil.copy2(self.file, self.tree / "hard")
        changes = differences(before, self.scan())
        self.assertIn("firstLink", changes["differences"])
        self.assertIn("linkCount", changes["differences"])
        os.mkfifo(self.tree / "fifo")
        partial = self.scan()
        self.assertTrue(partial["errors"])
        self.assertFalse(differences(partial, partial)["match"])

    def test_reject_changed_content_metadata_and_missing_files(self):
        before = self.scan()
        self.assertTrue(differences(before, self.scan())["match"])
        self.file.write_bytes(b"modified")
        self.file.chmod(0o400)
        changed = differences(before, self.scan())
        self.assertFalse(changed["match"])
        self.assertEqual(changed["differences"]["content"], 1)
        self.assertEqual(changed["differences"]["mode"], 1)
        self.file.rename(self.tree / "renamed")
        changed = differences(before, self.scan())
        self.assertEqual((changed["missing"], changed["unexpected"]), (1, 1))

    def test_acl_and_xattr(self):
        before = self.scan()
        subprocess.run(["/usr/bin/xattr", "-w", "com.fixmy.fixture", "123", self.file], check=True)
        subprocess.run(["/bin/chmod", "+a", "everyone allow read", self.file], check=True)
        changed = differences(before, self.scan())
        self.assertEqual(changed["differences"]["acl"], 1)
        self.assertEqual(changed["differences"]["attributes"], 1)

    def test_cross_device_and_replacement(self):
        with self.assertRaises(ValueError):
            scan_tree(self.tree, deep=True, device=-1)

        def replace(fd, size):
            self.file.unlink()
            self.file.write_bytes(b"original")
            return b"fake"

        with patch("recovery.backup_tree.file_digest", side_effect=replace):
            with self.assertRaisesRegex(ValueError, "Entry changed"):
                self.scan()

    def test_symlink_root(self):
        alias = self.base / "alias"
        alias.symlink_to(self.tree)
        with self.assertRaises(ValueError):
            scan_tree(alias, deep=True)

    def test_historical_sqlite_is_read_only(self):
        path = self.tree / "UAFAssetSubscriptions.db"
        db = sqlite3.connect(path)
        try:
            db.executescript("CREATE TABLE DbVersion(k0); INSERT INTO DbVersion VALUES(2);"
                             "CREATE TABLE UserInformation(k0); CREATE TABLE Subscriptions(k4);")
            db.execute("INSERT INTO UserInformation VALUES(?)", (OWNER,))
            db.execute("INSERT INTO Subscriptions VALUES(?)", (OWNER,))
            db.commit()
        finally:
            db.close()
        original = self.scan()
        p.check_database(path, OWNER)
        with self.assertRaises(ValueError):
            p.check_database(path, "foreign")
        self.assertEqual(self.scan()["stamps"], original["stamps"])
        Path(str(path) + "-wal").touch()
        with self.assertRaises(ValueError):
            p.check_database(path, OWNER)

    def test_independent_copy_comparison_never_authorizes_changes(self):
        archive = self.base / "archive"
        recovery = self.base / "recovery"
        recovery.mkdir()
        (recovery / "data").write_bytes(b"archive")
        shutil.copytree(self.tree, archive / "checkout")
        shutil.copytree(recovery, archive / "recovery")
        sources = [self.tree, recovery]
        evidence = dict(databases=1, databaseChecksPassed=1, archives=1, reconstructed=1)
        tm = dict(destination="configured", sourceSelection={"checkout": "included", "recovery": "included"})
        with patch.object(p, "time_machine", return_value=tm), patch.object(p, "git_check", return_value={}), \
                patch.object(p, "security_status", return_value={}), \
                patch.object(p, "recovery_checks", return_value=evidence), \
                patch.object(p, "destination_info", return_value=(archive.stat().st_dev, 1000000)):
            result = p.phase1(*sources, verify=True, destination=archive)
            self.assertTrue(result["archiveComparisonPassed"], result)
            self.assertFalse(result["readyForSecurityChanges"])
            self.assertFalse(result["executionAuthorized"])
            self.assertNotIn("private-name", json.dumps(result))
            (archive / "checkout/private-name").write_bytes(b"modified")
            result = p.phase1(*sources, verify=True, destination=archive)
            self.assertFalse(result["archiveComparisonPassed"])
            self.assertIn("checkout-copy-mismatch-or-incomplete", result["blockers"])

    def test_missing_destination_and_partial_sources(self):
        with patch.object(p, "time_machine", return_value=dict(destination="none", sourceSelection={})), \
                patch.object(p, "security_status", return_value={}), \
                patch.object(p, "git_check", side_effect=ValueError("private detail")):
            before = self.scan()
            result = p.phase1(self.tree, self.base / "missing")
            self.assertEqual(self.scan()["stamps"], before["stamps"])
            self.assertIn("external-destination-needed", result["blockers"])
            self.assertFalse(result["archiveComparisonPassed"])
            self.assertNotIn("private detail", json.dumps(result))
            self.assertFalse((self.base / "missing").exists())

    def test_partial_recovery_copy_and_concurrent_edit_cannot_pass(self):
        archive = self.base / "archive"
        recovery = self.base / "recovery"
        recovery.mkdir()
        (recovery / "one.uaf.json").write_bytes(b"fixture")
        shutil.copytree(self.tree, archive / "checkout")
        shutil.copytree(recovery, archive / "recovery")
        checks = dict(databases=1, databaseChecksPassed=1, archives=1, reconstructed=1)
        tm = dict(destination="none", sourceSelection={})

        def during_copy(root, directory, entries):
            if directory == archive / "recovery":
                self.assertIn(Path("one.uaf.json"), entries)
                self.file.write_bytes(b"concurrent edit")
            return checks

        def partial(directory, **options):
            tree = scan_tree(directory, **options)
            if directory == recovery:
                tree["errors"] = {"permissionDenied": 2}
            return tree

        with patch.object(p, "time_machine", return_value=tm), patch.object(p, "git_check", return_value={}), \
                patch.object(p, "security_status", return_value={}), patch.object(p, "scan_tree", side_effect=partial), \
                patch.object(p, "recovery_checks", side_effect=during_copy), \
                patch.object(p, "destination_info", return_value=(archive.stat().st_dev, 1000000)):
            result = p.phase1(self.tree, recovery, verify=True, destination=archive)
            self.assertFalse(result["archiveComparisonPassed"])
            self.assertFalse(result["sourceScanComplete"])
            self.assertIn("recovery-incomplete", result["blockers"])
            self.assertIn("checkout-source-changed-during-verification", result["blockers"])
            self.assertEqual(result["sources"]["recovery"]["copyUAF"], checks)

    def test_unsafe_destination_not_scanned(self):
        with patch.object(p, "time_machine", return_value=dict(destination="none", sourceSelection={})), \
                patch.object(p, "security_status", return_value={}), patch.object(p, "git_check", return_value={}), \
                patch.object(p, "scan_tree", wraps=scan_tree) as scan:
            result = p.phase1(self.tree, self.base / "missing", verify=True, destination=self.tree)
            self.assertEqual(scan.call_count, 2)
            self.assertIn("destination-unverified", result["blockers"])
            self.assertFalse(result["archiveComparisonPassed"])
