import json
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recovery import time_machine as tm
from recovery.media import archive_volume
from test_phase1 import INFO, VOLUME, CONTAINER, EXTERNAL
from test_verified import OWNER

MOUNT = "/Volumes/private-name"
DESTINATION = {"ID": OWNER, "Kind": "Local", "MountPoint": MOUNT}
CONFIG = {"Destinations": [DESTINATION]}
RUNNING = {"Running": True, "FirstBackup": True, "DestinationID": OWNER,
           "DestinationMountPoint": MOUNT, "Progress": {"bytes": 100, "totalBytes": 100}}
IDLE = {"Running": False}
MEDIA = (123, "identity", False)


class TimeMachineTests(unittest.TestCase):
    def inspect(self, answers, *, volumes=(MEDIA, MEDIA)):
        with patch.object(tm, "mounted_backup", side_effect=volumes), \
                patch.object(tm, "observe", side_effect=answers) as observe:
            report = tm.backup_status(DESTINATION)
        for private in (OWNER, MOUNT):
            self.assertNotIn(private, json.dumps(report))
        for call in observe.call_args_list:
            self.assertEqual(call.args[0], "/usr/bin/tmutil")
            self.assertNotIn("-m", call.args)
        return report

    def test_full_progress_is_still_running(self):
        report = self.inspect([RUNNING, CONFIG])
        self.assertEqual(report, dict(state="running", encrypted=False, completionObserved=False,
                                      firstBackup=True, bytesCopied=100, estimatedTotalBytes=100))
        for progress in ({"bytes": True, "totalBytes": 1}, {"bytes": 3, "totalBytes": 2}, None):
            self.assertNotIn("bytesCopied", self.inspect([dict(RUNNING, Progress=progress), CONFIG]))

    def test_ambiguous_or_wrong_destination(self):
        for state in (None, {}, {"Running": 0}, dict(RUNNING, DestinationID=CONTAINER["APFSContainerUUID"]),
                      dict(RUNNING, DestinationMountPoint="/Volumes/other")):
            self.assertEqual(self.inspect([state])["state"], "unknown")
        self.assertEqual(self.inspect([RUNNING, {"Destinations": []}])["state"], "unknown")
        self.assertEqual(self.inspect([RUNNING, CONFIG], volumes=(MEDIA, (123, "changed", False)))["state"],
                         "unknown")
        for destination in (dict(DESTINATION, Kind="Network"), {"Kind": "Local"}):
            with patch.object(tm, "observe") as probe:
                self.assertEqual(tm.backup_status(destination)["state"], "unknown")
                probe.assert_not_called()

    def test_completion_needs_valid_timestamp_and_stable_idle_state(self):
        for missing in (None, "", "not a date", "2026-02-30-142159", "2099-01-01-000000",
                        "2025-02-01-020000\n2025-02-01-010000"):
            report = self.inspect([IDLE, missing, IDLE, CONFIG])
            self.assertEqual(report["state"], "idle")
            self.assertFalse(report["completionObserved"])
        valid = "2024-01-01-140000"
        self.assertTrue(self.inspect([IDLE, valid, IDLE, CONFIG])["completionObserved"])
        self.assertFalse(self.inspect([IDLE, valid, RUNNING])["completionObserved"])
        self.assertEqual(tm.completed_age(valid, datetime(2024, 1, 2, 15, 30)), 25)

    def test_time_machine_role_does_not_relax_archive_requirements(self):
        path = Path(MOUNT)
        for encrypted in (False, True):
            info = dict(INFO, MountPoint=MOUNT, FileVault=encrypted)
            volume = dict(VOLUME, Roles=["Backup"], FileVault=encrypted, Encryption=encrypted)
            topology = {"Containers": [dict(CONTAINER, Volumes=[volume])]}
            with self.assertRaises(ValueError):
                archive_volume(info, topology)
            with patch.object(Path, "resolve", return_value=path), patch.object(Path, "is_mount", return_value=True), \
                    patch.object(Path, "stat", return_value=SimpleNamespace(st_dev=111)), \
                    patch.object(tm, "observe", side_effect=[info, EXTERNAL, topology]):
                self.assertIs(tm.mounted_backup(path)[2], encrypted)
            volume["Encryption"] = not encrypted
            with patch.object(Path, "resolve", return_value=path), patch.object(Path, "is_mount", return_value=True), \
                    patch.object(tm, "observe", side_effect=[info, EXTERNAL, topology]):
                with self.assertRaises(ValueError):
                    tm.mounted_backup(path)
