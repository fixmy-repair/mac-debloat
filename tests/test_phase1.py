import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recovery import phase1 as p
from recovery.backup_tree import SF_RESTRICTED, differences, scan_tree
from test_verified import OWNER

EXTERNAL = {"AllDisks": ["disk8", "disk8s2"]}
MEDIA = {"Internal": False, "FilesystemType": "apfs", "FileVault": True,
         "GlobalPermissionsEnabled": True, "APFSPhysicalStores": [{"APFSPhysicalStore": "disk8s2"}]}
INFO = dict(MEDIA, VolumeUUID=OWNER, APFSSnapshot=False, DeviceIdentifier="disk9s1",
            APFSContainerReference="disk9", MountPoint="/Volumes/Archive", WritableVolume=True)
VOLUME = dict(APFSVolumeUUID=OWNER.upper(), DeviceIdentifier="disk9s1", CryptoMigrationOn=False,
              FileVault=True, Encryption=True, Locked=False, Roles=[])
CONTAINER = dict(ContainerReference="disk9", APFSContainerUUID="01234567-89ab-cdef-0123-456789abcdef",
                 PhysicalStores=[{"DeviceIdentifier": "disk8s2"}], Volumes=[VOLUME])
TOPOLOGY = {"Containers": [CONTAINER]}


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

    def test_require_unique_stable_roleless_apfs_volume(self):
        identity = p.archive_volume(INFO, TOPOLOGY)
        self.assertEqual(identity[1], p.uuid.UUID(OWNER))
        for key in VOLUME:
            with self.assertRaises(p.DestinationError):
                p.archive_volume(INFO, {"Containers": [dict(CONTAINER, Volumes=[dict(VOLUME, **{key: None})])]})
        for change in (dict(Roles=["Backup"]), dict(Roles=["Data"]), dict(Encryption=1),
                       dict(Locked=True), dict(CryptoMigrationOn=True), dict(FileVault=False),
                       dict(APFSVolumeUUID=CONTAINER["APFSContainerUUID"]), dict(DeviceIdentifier="disk9s2")):
            with self.assertRaises(p.DestinationError):
                p.archive_volume(INFO, {"Containers": [dict(CONTAINER, Volumes=[dict(VOLUME, **change)])]})
        for other in (None, {}, {"Containers": [CONTAINER, CONTAINER]},
                      {"Containers": [dict(CONTAINER, PhysicalStores=[{"DeviceIdentifier": "disk0s1"}])]},
                      {"Containers": [dict(CONTAINER, ContainerReference="disk0")]}):
            with self.assertRaises(p.DestinationError):
                p.archive_volume(INFO, other)
        with self.assertRaises(p.DestinationError):
            p.archive_volume(dict(INFO, APFSSnapshot=True), TOPOLOGY)

    def test_destination_plan_checks_volume_and_parent_without_creating_leaf(self):
        leaf = Path(INFO["MountPoint"]) / "Phase1"
        def device(path, **kwargs):
            return SimpleNamespace(st_dev=23 if path == leaf.parent else 1)

        with patch.object(Path, "is_mount", return_value=True), patch.object(Path, "is_symlink", return_value=False), \
                patch.object(Path, "resolve", lambda path, **kwargs: path), patch.object(Path, "stat", device), \
                patch.object(os.path, "lexists", return_value=False), patch.object(os, "access", return_value=True), \
                patch.object(os, "statvfs", return_value=SimpleNamespace(f_bavail=20, f_frsize=100)), \
                patch.object(p, "observe", side_effect=[INFO, EXTERNAL, TOPOLOGY]) as observe:
            self.assertEqual(p.destination_info(leaf, [Path("/source")], False),
                             (23, p.archive_volume(INFO, TOPOLOGY), 2000))
            observe.assert_called_with(p.DISKUTIL, "apfs", "list", "-plist", plist=True)

    def test_time_machine_requires_valid_ids_and_exact_path(self):
        sources = {"checkout": Path("/example with [brackets]")}
        answer = "[Included]  /example with [brackets]"
        destination = {"ID": OWNER}
        def inspect(destinations, selection):
            with patch.object(p, "observe", side_effect=[{"Destinations": destinations}, selection]):
                return p.time_machine(sources)

        report = inspect([destination], answer)
        self.assertEqual(report["destination"], "configured")
        self.assertEqual(report["sourceSelection"]["checkout"], "included")
        self.assertNotIn(OWNER, json.dumps(report))
        for items in ([None], [{}], [{"ID": "other"}], [destination, destination]):
            self.assertEqual(inspect(items, answer)["destination"], "unknown")
        for selection in (None, "[Included]", answer + "/nested", answer + "\n[Excluded] /other"):
            self.assertEqual(inspect([], selection)["sourceSelection"]["checkout"], "unknown")
        self.assertEqual(inspect([], answer.replace("Included", "Excluded"))["sourceSelection"]["checkout"],
                         "excluded")

    def test_time_machine_unknown_is_not_verified(self):
        with patch.object(p, "observe", return_value=None):
            result = p.time_machine({"checkout": Path("/old")})
        self.assertEqual(result["destination"], "unknown")
        self.assertEqual(result["sourceSelection"]["checkout"], "unknown")
        self.assertFalse(result["restoreTested"])


class GitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name).resolve()
        self.meta = self.repo / ".git"
        self.git("init", "-q")
        (self.repo / "work").write_text("tracked")
        self.git("add", "work")
        self.git("commit", "-qm", "one")

    def git(self, *args):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(self.repo), "-c", "user.name=Fixture",
             "-c", "user.email=fixture@example.invalid", *args],
            env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_CONFIG_NOSYSTEM": "1"})

    def test_standalone_stash_checked_without_changes(self):
        (self.repo / "work").write_text("uncommitted")
        self.git("stash", "push", "-q")
        before = scan_tree(self.repo, deep=True)
        self.assertEqual(p.git_check(self.repo), {"objectCheckPassed": True, "stashEntries": 1})
        self.assertEqual(before["stamps"], scan_tree(self.repo, deep=True)["stamps"])

    def test_incomplete_stores_rejected_before_git(self):
        for name in ("objects/info/alternates", "objects/pack/sample.promisor", "commondir",
                     "worktrees/other/gitdir", "shallow"):
            path = self.meta / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            with self.subTest(name=name), patch.object(subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    p.git_check(self.repo)
                run.assert_not_called()
            path.unlink()
            if name.startswith("worktrees/"):
                path.parent.rmdir()
        (self.meta / "objects/link").symlink_to(self.repo / "work")
        with self.assertRaises(ValueError):
            p.git_check(self.repo)

    def test_external_configuration_and_submodule(self):
        config = self.meta / "config"
        original = config.read_bytes()
        for setting in (b'[include]\npath = ../other\n', b'[remote "origin"]\npromisor = true\n'):
            config.write_bytes(original + setting)
            with self.assertRaisesRegex(ValueError, "configuration"):
                p.git_check(self.repo)
        config.write_bytes(original)
        commit = self.git("rev-parse", "HEAD").decode().strip()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{commit},sub")
        with self.assertRaisesRegex(ValueError, "Submodule"):
            p.git_check(self.repo)


class TreeTests(unittest.TestCase):
    def setUp(self):
        boot = patch.object(p, "boot_evidence", return_value=None)
        self.boot = boot.start()
        self.addCleanup(boot.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.tree = self.base / "tree"
        self.tree.mkdir()
        self.file = self.tree / "private-name"
        self.file.write_bytes(b"original")

    def scan(self):
        return scan_tree(self.tree, deep=True)

    def test_matching_bytes_do_not_clear_restore_metadata_drift(self):
        before, after = self.scan(), self.scan()
        name = Path(self.file.name)
        # Model the physical restore in memory only.
        before["entries"][name]["flags"] |= SF_RESTRICTED
        after["entries"][name]["flags"] &= ~SF_RESTRICTED
        before["entries"][name]["mode"] &= ~0o222
        after["entries"][name]["mode"] |= 0o200
        after["entries"][name]["attributes"]["private-attribute"] = {"size": 2, "sha256": "a" * 64}
        result = differences(before, after)
        self.assertTrue(result["complete"])
        self.assertFalse(result["match"])
        self.assertEqual(result["matchedFileContents"], 1)
        self.assertEqual(result["restrictedFlagsLost"], 1)
        self.assertEqual(result["filesGainingWritePermission"], 1)
        self.assertEqual(result["differences"], {"flags": 1, "mode": 1, "attributes": 1})
        self.assertNotIn("private-", json.dumps(result))
        self.assertNotIn("a" * 64, json.dumps(result))
        reverse = differences(after, before)
        self.assertFalse(reverse["match"])
        self.assertEqual(reverse["restrictedFlagsLost"], 0)
        self.assertEqual(reverse["filesGainingWritePermission"], 0)

    def test_timestamp_drift_is_never_rounded_away(self):
        before, after = self.scan(), self.scan()
        after["entries"][Path(".")]["mtime"] += 1
        after["entries"][Path(self.file.name)]["mtime"] -= 59
        result = differences(before, after)
        self.assertFalse(result["match"])
        self.assertEqual(result["differences"], {"mtime": 2})
        self.assertEqual(result["maxMtimeDeltaNs"], 59)

    def test_matching_link_text_does_not_hide_lost_flags_or_times(self):
        (self.tree / "alias").symlink_to("absent")
        source, restored = self.scan(), self.scan()
        source["entries"][Path("alias")]["flags"] |= SF_RESTRICTED
        restored["entries"][Path("alias")]["mtime"] += 1
        result = differences(source, restored)
        self.assertFalse(result["match"])
        self.assertEqual(result["differences"], {"mtime": 1, "flags": 1})
        self.assertEqual(result["restrictedFlagsLost"], 1)

    def test_isolated_apple_archive_keeps_symlink_nanoseconds(self):
        # Only a generated, dangling fixture. Never extract user-provided archives.
        alias = self.tree / "alias"
        alias.symlink_to("absent")
        stamp = 1700000000123456789
        os.utime(alias, ns=(stamp, stamp), follow_symlinks=False)
        before = self.scan()
        out = self.base / "empty"
        out.mkdir(mode=0o700)
        raw = subprocess.check_output([
            "/usr/bin/aa", "archive", "-d", self.tree, "-x", "-include-type", "l",
            "-include-field", "flg,mtm,lnk,uid,gid,mod"], timeout=30)
        subprocess.run(["/usr/bin/aa", "extract", "-d", out, "-no-ignore-eperm"],
                       input=raw, check=True, timeout=30)
        restored = scan_tree(out, deep=True)
        self.assertFalse(restored["errors"])
        self.assertEqual(set(restored["entries"]), {Path("."), Path("alias")})
        self.assertEqual(restored["entries"][Path("alias")], before["entries"][Path("alias")])
        self.assertEqual(before["stamps"], self.scan()["stamps"])

    def test_single_archive_preserves_mixed_tree(self):
        # Only exercise native tools on our own private, unprivileged fixtures.
        subprocess.run(["/usr/bin/xattr", "-w", "com.fixmy.fixture", "123", self.file], check=True)
        subprocess.run(["/bin/chmod", "+a", "everyone allow read", self.file], check=True)
        self.file.chmod(0o444)
        nested = self.tree / "fixture:folder"
        nested.mkdir()
        os.link(self.file, nested / "other")
        link = nested / "alias"
        link.symlink_to("absent")
        for item in (self.file, link, nested, self.tree):
            stamp = 1700000000123456789
            os.utime(item, ns=(stamp, stamp), follow_symlinks=False)
        before = self.scan()
        self.assertEqual(before["summary"]["hardLinkGroups"], 1)
        self.assertTrue(before["entries"][Path(self.file.name)]["acl"])
        archive = self.base / "fixture.aar"
        out = self.base / "isolated"
        out.mkdir(mode=0o700)
        subprocess.run(["/usr/bin/aa", "archive", "-D", self.tree, "-x", "-a", "raw",
                        "-include-field", "sh2,flg,mtm,uid,gid,mod,acl,xat", "-o", archive],
                       check=True, timeout=30)
        subprocess.run(["/usr/bin/aa", "extract", "-i", archive, "-d", out, "-no-ignore-eperm"],
                       check=True, timeout=30)
        result = differences(before, scan_tree(out / self.tree.name, deep=True))
        self.assertTrue(result["match"], result)
        self.assertEqual(before["stamps"], self.scan()["stamps"])

    def test_identically_incomplete_evidence_cannot_match(self):
        for key in ("mode", "uid", "gid", "flags", "mtime", "acl", "attributes",
                    "size", "content", "linkCount", "firstLink"):
            tree = self.scan()
            del tree["entries"][Path(self.file.name)][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                differences(tree, tree)
        for key, value in (("content", b""), ("flags", False), ("acl", b""),
                           ("attributes", {"private": {}}), ("size", None), ("linkCount", 0)):
            tree = self.scan()
            tree["entries"][Path(self.file.name)][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                differences(tree, tree)
        for key in ("entries", "errors", "deep", "stamps"):
            tree = self.scan()
            del tree[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                differences(tree, tree)
        tree = self.scan()
        del tree["entries"][Path(self.file.name)]
        with self.assertRaises(ValueError):
            differences(tree, tree)
        tree = self.scan()
        del tree["entries"][Path(".")]
        del tree["stamps"][Path(".")]
        with self.assertRaises(ValueError):
            differences(tree, tree)

    def test_permission_denied_stays_incomplete_despite_readable_matches(self):
        before, after = self.scan(), self.scan()
        after["errors"]["permissionDenied"] = 2
        result = differences(before, after)
        self.assertEqual(result["matchedFileContents"], 1)
        self.assertFalse(result["complete"])
        self.assertFalse(result["match"])

    def test_identical_unaccounted_hard_links_are_incomplete(self):
        other = self.base / "second"
        shutil.copytree(self.tree, other)
        os.link(self.file, self.base / "outside")
        os.link(other / self.file.name, self.base / "other-outside")
        left, right = self.scan(), scan_tree(other, deep=True)
        self.assertEqual(left["entries"], right["entries"])
        self.assertEqual(left["errors"], {"incompleteHardLinkGroup": 1})
        self.assertFalse(differences(left, right)["match"])
        (self.base / "outside").rename(self.tree / "inside")
        self.assertEqual(self.scan()["summary"]["hardLinkGroups"], 1)
        self.assertFalse(self.scan()["errors"])

    def test_symlink_review_never_follows_targets(self):
        folder = self.tree / "nested"
        folder.mkdir()
        for name, target in (("absolute", self.file), ("relative", "../private-name"),
                             ("escape", "../../missing"), ("return", "../../tree/private-name")):
            (folder / name).symlink_to(target)
        tree = self.scan()
        self.assertEqual(tree["summary"]["symlinks"], 4)
        self.assertEqual(tree["summary"]["symlinksRequiringReview"], 3)
        self.assertEqual(tree["summary"]["hashedFiles"], 1)
        self.assertFalse(tree["errors"])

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
        self.assertEqual(changed["matchedFileContents"], 0)
        self.assertEqual(changed["differences"]["mode"], 1)
        self.file.rename(self.tree / "renamed")
        changed = differences(before, self.scan())
        self.assertEqual((changed["missing"], changed["unexpected"]), (1, 1))
        self.assertEqual(changed["matchedFileContents"], 0)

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
        with patch.object(p, "time_machine", return_value=tm), \
                patch.object(p, "git_check", return_value={"objectCheckPassed": True}), \
                patch.object(p, "security_status", return_value={}), \
                patch.object(p, "recovery_checks", return_value=evidence), \
                patch.object(p, "destination_info", return_value=(archive.stat().st_dev, "original", 1000000)) as info:
            self.boot.side_effect = ["private-name", "different-identity"]
            result = p.phase1(*sources, verify=True, destination=archive)
            self.boot.side_effect = None
            self.assertIn("volume-owner-or-recovery-unconfirmed", result["blockers"])
            self.assertFalse(result["bootRecovery"]["stableVolumeOwnerAndRecoveryMapping"])
            self.assertTrue(result["archiveComparisonPassed"], result)
            self.assertFalse(result["readyForSecurityChanges"])
            self.assertFalse(result["executionAuthorized"])
            self.assertNotIn("private-name", json.dumps(result))
            info.side_effect = [(archive.stat().st_dev, label, 1000000) for label in ("original", "changed")]
            result = p.phase1(*sources, verify=True, destination=archive)
            self.assertFalse(result["archiveComparisonPassed"])
            self.assertIn("destination-changed", result["blockers"])
            info.side_effect = None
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
                patch.object(p, "destination_info", return_value=(archive.stat().st_dev, "original", 1000000)):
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
