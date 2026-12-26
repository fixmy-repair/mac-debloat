import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recovery import phase1 as p, restore_sample as sample
from recovery.backup_tree import scan_tree


class RestoredCheckoutTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.archive = self.root / "external"
        self.restored = self.root / "private-sample"
        self.restored.mkdir(mode=0o700)
        self.sources = {"checkout": self.root / "active", "recovery": self.root / "recovery"}
        for name, source in self.sources.items():
            repo = source if name == "checkout" else source / p.LEGACY
            (repo / ".git/logs/refs").mkdir(parents=True)
            (repo / ".git/logs/refs/stash").write_text("original-" + name)
            (repo / "private-name").write_text("work in progress")
            shutil.copytree(source, self.archive / name)
            shutil.copytree(repo, self.restored / ("checkout" if name == "checkout" else "legacy"))
        self.device = self.archive.stat().st_dev

    def inspect(self, git_passed=True):
        checks = dict(databases=1, databaseChecksPassed=1, archives=1, reconstructed=1)
        tm = dict(destination="none", sourceSelection={})
        check_root = sample.checked_sample_root

        def separate_volume(path, sources, dest, device):
            # All temporary fixture trees reside on one filesystem.
            return check_root(path, sources, dest, -1)

        with patch.object(p, "time_machine", return_value=tm), patch.object(p, "security_status", return_value={}), \
                patch.object(p, "boot_evidence", return_value=None), \
                patch.object(p, "git_check", return_value={"objectCheckPassed": git_passed}) as git, \
                patch.object(p, "recovery_checks", return_value=checks), \
                patch.object(p, "destination_info", return_value=(self.device, "volume", 5000)), \
                patch.object(sample, "checked_sample_root", side_effect=separate_volume):
            report = p.phase1(*self.sources.values(), verify=True, destination=self.archive,
                              restored_checkouts=self.restored)
        self.assertEqual([call.args[0] for call in git.call_args_list],
                         [self.sources["checkout"], self.sources["recovery"] / p.LEGACY])
        for private in ("private-name", "private-sample", "work in progress", str(self.root)):
            self.assertNotIn(private, json.dumps(report))
        self.assertFalse(report["executionAuthorized"])
        self.assertFalse(report["readyForSecurityChanges"])
        self.assertFalse(report["restoredCheckouts"]["restoreProvenanceVerified"])
        self.assertIn("isolated-sample-restore", report["manualChecks"])
        return report

    def test_two_checkouts_read_only(self):
        before = scan_tree(self.root, deep=True)
        report = self.inspect()
        self.assertTrue(report["archiveComparisonPassed"])
        self.assertTrue(report["restoredCheckouts"]["comparisonPassed"], report)
        self.assertEqual(before["stamps"], scan_tree(self.root, deep=True)["stamps"])

    def test_stash_drift_only_in_sample(self):
        (self.restored / "legacy/.git/logs/refs/stash").write_text("wrong history")
        report = self.inspect()
        self.assertTrue(report["archiveComparisonPassed"])
        self.assertFalse(report["restoredCheckouts"]["comparisonPassed"])
        pair = report["restoredCheckouts"]["comparisons"]["legacy"]
        self.assertEqual(pair["archiveToSample"]["differences"]["content"], 1)
        self.assertIn("restored-checkouts-unverified", report["blockers"])

    def test_unrelated_missing_archive_data_cannot_pass(self):
        (self.archive / "recovery/extra").write_text("outside the restored sample")
        report = self.inspect()
        self.assertFalse(report["archiveComparisonPassed"])
        self.assertFalse(report["restoredCheckouts"]["comparisonPassed"])

    def test_missing_source_evidence_skips_comparison(self):
        report = self.inspect(git_passed=False)
        self.assertFalse(report["archiveComparisonPassed"])
        self.assertNotIn("comparisons", report["restoredCheckouts"])
        self.assertFalse(report["restoredCheckouts"]["comparisonPassed"])

    def test_no_same_volume_overlap_or_extra_entry(self):
        with self.assertRaises(ValueError):
            sample.checked_sample_root(self.restored, self.sources, self.archive, self.device)
        self.assertTrue(sample.overlap(self.root, self.restored))
        self.assertTrue(sample.overlap(self.restored, self.root))
        self.assertTrue(sample.overlap(self.restored, self.restored))
        (self.restored / "unexpected").touch()
        self.assertTrue(self.inspect()["restoredCheckouts"]["inspectionFailed"])

    def test_no_link_to_original_or_insecure_sample(self):
        self.restored.chmod(0o755)
        self.assertTrue(self.inspect()["restoredCheckouts"]["inspectionFailed"])
        self.restored.chmod(0o700)
        entry = self.restored / "checkout/private-name"
        entry.unlink()
        os.link(self.sources["checkout"] / "private-name", entry)
        self.assertFalse(self.inspect()["restoredCheckouts"]["comparisonPassed"])
        shutil.rmtree(self.restored / "checkout")
        (self.restored / "checkout").symlink_to(self.sources["checkout"])
        self.assertTrue(self.inspect()["restoredCheckouts"]["inspectionFailed"])

    def test_concurrent_change_in_first_checkout(self):
        def scan(path, **kwargs):
            if path == self.restored / "legacy" and kwargs["deep"]:
                (self.restored / "checkout/private-name").write_text("edited")
            return scan_tree(path, **kwargs)
        with patch.object(sample, "scan_tree", side_effect=scan):
            self.assertTrue(self.inspect()["restoredCheckouts"]["inspectionFailed"])
