import json
import plistlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from assets.atomic import SECURE_FIELDS, decode_state
from inventory.uaf import InventoryError, decode_archive, decode_keyed
from recovery import history as h
from subscriptions import verified
from test_verified import OWNER, TARGET, DATA, ROW, CONFIG
from test_profiles import ROOT

UID = plistlib.UID
POLICY = {"remove": [{"subscriber": TARGET[0], "subscription": TARGET[1]}],
          "protectedSubscribers": []}


def archive(name="voice", date=None, cls="UAFAssetSetSubscription"):
    items = ["$null", {"$class": UID(3), "name": UID(2), "usageAliases": UID(0),
                       "expiration": UID(4 if date is not None else 0), "assetSets": UID(0)},
             name, {"$classname": cls, "$classes": [cls, "NSObject"]}]
    if date is not None:
        items.extend([{"$class": UID(5), "NS.time": date},
                      {"$classname": "NSDate", "$classes": ["NSDate", "NSObject"]}])
    return plistlib.dumps({"$archiver": "NSKeyedArchiver", "$version": 100000,
                           "$top": {"root": UID(1)}, "$objects": items}, fmt=plistlib.FMT_BINARY)


class HistoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.config = dict(CONFIG, assetSets=None)
        self.live = dict(DATA, subscriptions=[dict(ROW, subscription="unrelated")])

        def replace(module, key, value):
            mock = patch.object(module, key, return_value=value)
            self.addCleanup(mock.stop)
            return mock.start()

        replace(h.os, "getuid", 501)
        replace(h.os, "geteuid", 501)
        replace(h, "load_profile", POLICY)
        self.inventory = replace(verified, "owned_inventory", self.live)
        replace(h, "owned_inventory", self.live)
        self.probe = replace(verified, "probe", self.config)

    def snapshot(self, number=1, blob=None, expiry=0, owner=OWNER, copies=1):
        path = self.directory / f"uaf-20260101-{number:06d}" / "UAFAssetSubscriptions.db"
        path.parent.mkdir()
        with closing(sqlite3.connect(path)) as db:
            db.executescript("CREATE TABLE DbVersion(k0); INSERT INTO DbVersion VALUES(2);"
                             "CREATE TABLE UserInformation(k0); CREATE TABLE Subscriptions(k0,k1,k2,k3,k4);")
            db.execute("INSERT INTO UserInformation VALUES(?)", (OWNER,))
            db.execute("INSERT INTO Subscriptions VALUES('other','ignore',NULL,NULL,?)", (OWNER,))
            for _ in range(copies):
                db.execute("INSERT INTO Subscriptions VALUES(?,?,?,?,?)",
                           (*TARGET, archive() if blob is None else blob, expiry, owner))
            db.commit()
        return path

    def report(self):
        result = h.subscription_history(ROOT, self.directory)
        for key in ("sourceBuildVerified", "liveRestorationVerified", "executionAuthorized"):
            self.assertFalse(result[key])
        for private in (OWNER, str(self.directory), TARGET[0], "private detail"):
            self.assertNotIn(private, json.dumps(result))
        return result

    def failed(self):
        result = self.report()
        self.assertFalse(result["historyChecked"])
        self.assertIn("history-verification-failed", result["blockers"])
        self.assertNotIn("reconstructed", result)

    def test_distinguishes_reconstruction_from_live_recovery(self):
        self.snapshot()
        self.snapshot(2, copies=0)
        self.snapshot(3)
        stamps = h.scan(self.directory)
        result = self.report()
        self.assertTrue(result["historyChecked"])
        self.assertEqual(result["reconstructedBySnapshot"], [1, 0, 1])
        self.assertEqual(result["targetsCovered"], 1)
        self.assertEqual(result["targetsPresentInLiveDatabase"], 0)
        self.assertEqual(result["targetsConflicting"], 0)
        self.assertEqual(self.probe.call_count, 2)
        self.probe.assert_called_with(ROOT / "bin/uaf-inventory", "verify", "voice", archive=archive())
        self.assertEqual(stamps, h.scan(self.directory))

    def test_missing_snapshots_and_targets(self):
        self.assertIn("no-historical-snapshots", self.report()["blockers"])
        self.snapshot(copies=0)
        self.assertIn("missing-historical-targets", self.report()["blockers"])
        self.probe.assert_not_called()

    def test_bad_snapshots_never_reach_native_probe(self):
        for args in (dict(copies=2), dict(owner="foreign"), dict(blob=archive("wrong")),
                     dict(blob=archive(cls="Other")), dict(blob=b"invalid"),
                     dict(blob=bytes(h.MAX_ARCHIVE + 1))):
            with self.subTest(args=list(args)):
                path = self.snapshot(**args)
                self.failed()
                path.unlink()
                path.parent.rmdir()
        self.probe.assert_not_called()

    def test_sidecar_or_snapshot_set_change_during_probe(self):
        path = self.snapshot()
        for change in (lambda: Path(str(path) + "-wal").touch(), lambda: self.snapshot(2)):
            self.probe.side_effect = lambda *a, **kw: (change(), self.config)[1]
            self.failed()
            Path(str(path) + "-wal").unlink(missing_ok=True)

    def test_disagreement_or_unstable_owner_discards_all_counts(self):
        self.snapshot()
        self.snapshot(2)
        for invalid in (dict(self.config, usageAliases={}), dict(self.config, expiration=1),
                        RuntimeError("private detail")):
            self.probe.side_effect = [self.config, invalid]
            self.failed()
        self.probe.side_effect = None
        self.inventory.return_value = DATA
        self.failed()

    def test_expired_and_conflicting_copies_are_blockers(self):
        self.snapshot()
        self.snapshot(2, archive(date=1.0), 978307201)
        self.probe.side_effect = [self.config, dict(self.config, expiration=1.0)]
        result = self.report()
        self.assertEqual(result["targetsExpired"], 1)
        self.assertEqual(result["targetsConflicting"], 1)
        self.assertIn("conflicting-historical-targets", result["blockers"])
        self.assertIn("expired-historical-targets", result["blockers"])

    def test_live_match_required_when_present(self):
        self.snapshot()
        self.live["subscriptions"] = [ROW]
        self.failed()
        self.live["subscriptions"] = [dict(ROW, configuration=self.config)]
        self.assertEqual(self.report()["targetsPresentInLiveDatabase"], 1)

    def test_bounded_archive_expansion(self):
        items = ["$null"] + [[UID(i+1), UID(i+1)] for i in range(1, 21)] + ["leaf"]
        with self.assertRaisesRegex(InventoryError, "expansion"):
            decode_keyed({"$archiver": "NSKeyedArchiver", "$objects": items, "$top": {"root": UID(1)}})

    def test_large_system_state_uses_separate_bounded_budget(self):
        # Approximate the largest observed locker by repeating a 120-field entry.
        entries = [UID(2)] * 320
        objects = ["$null", {"autoAssetEntries": entries}, {str(i): "value" for i in range(120)}]
        def encoded():
            return plistlib.dumps({"$archiver": "NSKeyedArchiver", "$objects": objects,
                                   "$top": {"root": UID(1)}}, fmt=plistlib.FMT_BINARY)

        path = self.directory / "sample"
        with self.assertRaisesRegex(InventoryError, "expansion"):
            decode_archive(encoded())
        path.write_bytes(plistlib.dumps({SECURE_FIELDS: {"state": encoded()}}))
        self.assertEqual(len(decode_state(path, "state")[0]["autoAssetEntries"]), 320)
        entries *= 8
        path.write_bytes(plistlib.dumps({SECURE_FIELDS: {"state": encoded()}}))
        with self.assertRaisesRegex(InventoryError, "expansion"):
            decode_state(path, "state")
