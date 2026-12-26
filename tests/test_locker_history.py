import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recovery import locker_history as h
from recovery.backup_tree import scan_tree


INSTANCE = "11223344-0000-1111-2222-334455667788"
NAME = f"atomic_instance_{INSTANCE}.locker"
TARGET = str(h.LOCKS / "private-set" / "shared_locks" / NAME)
ENTRY = {"assetSelector": {"assetType": "type", "assetSpecifier": "private-selector"}}
COMMON = dict(assetSetIdentifier="private-set", clientDomainName=h.DOMAIN,
              vendingAtomicInstanceForConfiguredEntries=True)
CONFIG = dict(COMMON, latestToVendFreshnessFromBuildVersion=h.BUILD,
              latestAtomicInstanceToVend=INSTANCE, latestToVendCachedAssetSetID="catalog",
              autoAssetEntries=[ENTRY])
LOCKER = dict(COMMON, latestDownloadedAtomicInstanceFreshnessFromBuildVersion=h.BUILD,
              latestDownloadedAtomicInstance=INSTANCE, newerAtomicInstanceDiscovered=INSTANCE,
              atomicInstancesDownloaded=[INSTANCE], downloadedCatalogCachedAssetSetID="catalog",
              configuredAssetEntries=[ENTRY])


def record(state, config=False):
    field, kind = (("setConfiguration", "MADAutoSetConfiguration") if config else
                   ("sharedLockSetStatus", "MAAutoAssetSetStatus"))
    archive = {"$archiver": "NSKeyedArchiver", "$version": 100000, "$top": {"root": plistlib.UID(1)},
               "$objects": ["$null", {**state, "$class": plistlib.UID(2)},
                            {"$classname": kind, "$classes": [kind, "NSObject"]}]}
    outer = {"SUCorePersistedStatePolicyVersion": "1.0", "SUCorePersistedStateCoreVersion": "2.1.0",
             "SUCorePersistedStateContentsType": "SoftwareUpdateCorePersistedStateFile",
             h.SECURE_FIELDS: {field: plistlib.dumps(archive, fmt=plistlib.FMT_BINARY)}}
    return plistlib.dumps(outer, fmt=plistlib.FMT_BINARY)


class LockerHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        folder = self.root / "uaf-20260101-123456/mobileasset"
        shared = folder / "saved/shared_locks"
        shared.mkdir(parents=True)
        self.link = shared / h.LATEST
        self.link.symlink_to(TARGET)
        self.config = folder / "saved.state"
        self.config.write_bytes(record(CONFIG, True))
        self.sibling = shared / NAME
        self.sibling.write_bytes(record(LOCKER))

    def scan(self):
        tree = scan_tree(self.root, deep=True)
        # Simulate the archived owners in memory. Never change filesystem ownership.
        for entry in tree["entries"].values():
            entry.update(uid=0, gid=0)
        return tree

    def test_pair_checked_without_following_link_or_claiming_recovery(self):
        tree = self.scan()
        tree["errors"]["permissionDenied"] = 2
        with patch.object(os, "open", wraps=os.open) as opened:
            report = h.inspect_lockers(self.root, tree)
        self.assertEqual([call.args[0] for call in opened.call_args_list], [self.config, self.sibling])
        self.assertEqual(report["consistentPairs"], 1)
        self.assertFalse(report["scanComplete"])
        self.assertFalse(report["provenanceVerified"])
        self.assertFalse(report["liveRestorationVerified"])
        for token in (INSTANCE, "private-", str(self.root)):
            self.assertNotIn(token, json.dumps(report))

    def test_reject_wrong_state_or_selectors(self):
        for change in (dict(clientDomainName="other"), dict(assetSetIdentifier="other"),
                       dict(latestDownloadedAtomicInstanceFreshnessFromBuildVersion="unknown"),
                       dict(latestDownloadedAtomicInstance="other"), dict(atomicInstancesDownloaded=[]),
                       dict(newerAtomicInstanceDiscovered="other"), dict(downloadedCatalogCachedAssetSetID="other"),
                       dict(vendingAtomicInstanceForConfiguredEntries=1), dict(configuredAssetEntries=[]),
                       dict(configuredAssetEntries=[dict(ENTRY, additional=True)])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                h.check_pair(TARGET, CONFIG, dict(LOCKER, **change))
        for field in ("latestAtomicInstanceToVend", "latestToVendFreshnessFromBuildVersion"):
            with self.assertRaises(ValueError):
                h.check_pair(TARGET, dict(CONFIG, **{field: "other"}), LOCKER)

    def test_reject_wrong_paths_and_ambiguous_companions(self):
        for target in (NAME, "/tmp/" + NAME, TARGET.replace("/locks/", "/locks/../locks/"),
                       TARGET.replace("shared_locks/", "shared_locks//"), TARGET + ".old"):
            with self.assertRaises(ValueError):
                h.check_pair(target, CONFIG, LOCKER)
        (self.config.parent / "extra.state").write_bytes(record(CONFIG, True))
        self.assertEqual(h.inspect_lockers(self.root, self.scan())["unresolved"], 1)

    def test_owner_replacement_and_altered_content_fail_closed(self):
        for key in (self.config, self.link, self.sibling):
            tree = self.scan()
            tree["entries"][key.relative_to(self.root)]["uid"] = 501
            self.assertEqual(h.inspect_lockers(self.root, tree)["unresolved"], 1)
        tree = self.scan()
        tree["entries"][self.config.relative_to(self.root)]["content"] = bytes(32)
        self.assertEqual(h.inspect_lockers(self.root, tree)["unresolved"], 1)
        tree = self.scan()
        self.sibling.unlink()
        self.sibling.symlink_to(self.config)
        self.assertEqual(h.inspect_lockers(self.root, tree)["unresolved"], 1)
        self.assertEqual(h.inspect_lockers(self.root, self.scan())["unresolved"], 1)

    def test_incomplete_or_unreviewed_archive(self):
        with self.assertRaises(ValueError):
            h.inspect_lockers(self.root, scan_tree(self.root, deep=False))
        for raw in (b"damaged", record(CONFIG, True), record({}), record(dict(LOCKER, clientDomainName=""))):
            self.sibling.write_bytes(raw)
            self.assertEqual(h.inspect_lockers(self.root, self.scan())["unresolved"], 1)
        self.sibling.unlink()
        self.assertEqual(h.inspect_lockers(self.root, self.scan())["unresolved"], 1)

    def test_missing_reference_is_not_an_empty_success(self):
        self.link.unlink()
        result = h.inspect_lockers(self.root, self.scan())
        self.assertEqual(result["foldersMissingLink"], 1)
        self.assertEqual(result["unresolved"], 1)
        self.assertEqual(result["consistentPairs"], 0)
