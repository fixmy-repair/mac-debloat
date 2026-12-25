import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from subscriptions import journal, observation
from subscriptions.backup import encode_backup, save_backup
from test_profiles import NORMAL
from test_verified import OWNER, RECORD, TARGET
from test_simulator import fixture, ROOT, SUBSCRIBER, SUBSCRIPTION, TRAINING


class Fixture:
    present = True
    allowed = True
    timeout = False
    receipt = True
    context = journal.digest("fixture")

    def __init__(self):
        self.calls = []

    def owner(self):
        return OWNER

    def observe(self, record):
        return {"present": self.present, "context": self.context}

    def authorize(self, transaction, operation, profile, binding):
        return dict(transaction=transaction, operation=operation, profile=profile, binding=binding,
                    security=NORMAL, authorized=self.allowed, liveRecoveryTested=True, build="26B118",
                    architecture="arm64", nativeContractVerified=True, independentBackupVerified=True)

    def submit(self, transaction, operation, target, archive):
        self.calls.append((operation, target, archive))
        self.present = operation == "restore"
        if self.timeout:
            raise TimeoutError()

    def accepted(self, transaction, operation, binding):
        return self.receipt


@unittest.skipIf(os.getuid() == 0, "ordinary user")
class JournalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve() / "backup.uaf.json"
        save_backup(self.path, RECORD, OWNER)
        self.backend = Fixture()

    def step(self, op, profile="secure", *, dry=False, prepare=False):
        return journal.inspect(self.path, TARGET, profile, self.backend, op, prepare=prepare,
                               transport=None if dry else self.backend)

    def test_prepare_and_dry_run(self):
        self.assertTrue(self.step("withdraw", dry=True)["blockers"])
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(self.step("withdraw", dry=True, prepare=True)["phase"], "prepared")
        self.assertEqual(self.step("recover", dry=True)["phase"], "prepared")
        self.assertTrue(self.step("restore")["blockers"])
        self.assertFalse(self.backend.calls)

    def test_round_trip_and_no_replay(self):
        self.assertEqual(self.step("withdraw")["phase"], "withdrawn")
        self.assertTrue(self.step("withdraw")["blockers"])
        result = self.step("restore")
        self.assertEqual(result["phase"], "restored")
        self.assertFalse(result["liveRestorationVerified"])
        self.assertTrue(self.step("restore")["blockers"])
        self.assertEqual(self.backend.calls, [("withdraw", TARGET, None), ("restore", TARGET, b"archive")])

    def test_advanced_selection_is_not_authorization(self):
        self.backend.allowed = False
        with self.assertRaises(PermissionError):
            self.step("withdraw", "advanced")
        self.assertFalse(self.backend.calls)

    def test_incomplete_execution_evidence(self):
        authorize = self.backend.authorize
        for key in ("security", "build", "liveRecoveryTested", "nativeContractVerified", "binding",
                    "independentBackupVerified", "profile", "operation", "transaction", "architecture"):
            def incomplete(*args):
                return dict(authorize(*args), **{key: None})
            with patch.object(self.backend, "authorize", side_effect=incomplete):
                with self.assertRaises(PermissionError):
                    self.step("withdraw")
        with self.assertRaises(PermissionError):
            self.step("withdraw", "advanced")
        self.assertFalse(self.backend.calls)

    def test_timeout_then_observation_is_insufficient(self):
        self.backend.timeout = True
        with self.assertRaises(TimeoutError):
            self.step("withdraw")
        self.backend.receipt = False
        self.assertTrue(self.step("withdraw")["blockers"])
        self.assertTrue(self.step("recover", dry=True)["blockers"])
        self.assertEqual(self.step("recover")["phase"], "withdrawing")
        self.backend.receipt = True
        self.assertEqual(self.step("recover")["phase"], "withdrawn")
        self.assertEqual(len(self.backend.calls), 1)
        with self.assertRaises(TimeoutError):
            self.step("restore")
        self.assertTrue(self.step("restore")["blockers"])
        self.assertEqual(self.step("recover")["phase"], "restored")
        self.assertEqual(len(self.backend.calls), 2)

    def test_postcondition_failure(self):
        with patch.object(self.backend, "submit"):
            with self.assertRaisesRegex(ValueError, "postcondition"):
                self.step("withdraw")
        self.assertTrue(self.step("recover")["blockers"])

    def test_failed_intent_sync(self):
        self.step("withdraw", dry=True, prepare=True)
        with patch("subscriptions.private.os.fsync", side_effect=[None, OSError()]):
            with self.assertRaises(OSError):
                self.step("withdraw")
        self.assertFalse(self.backend.calls)
        self.assertTrue(self.step("recover")["blockers"])

    def test_context_and_profile_binding(self):
        self.step("withdraw")
        with self.assertRaises(ValueError):
            self.step("restore", "advanced")
        self.backend.context = journal.digest("changed")
        with self.assertRaises(ValueError):
            self.step("restore")
        self.assertEqual(len(self.backend.calls), 1)

    def test_replaced_backup(self):
        self.step("withdraw")
        self.path.unlink()
        save_backup(self.path, encode_backup(*TARGET, OWNER, 0, b"replacement"), OWNER)
        with self.assertRaises(ValueError):
            self.step("restore")

    def test_exclusive_lock_and_interruption(self):
        with journal.locked(self.path):
            with self.assertRaises(BlockingIOError):
                self.step("withdraw")
        (self.path.parent / ".uaf-incomplete").touch()
        with self.assertRaises(ValueError):
            self.step("withdraw")

    def test_corrupt_and_missing_events(self):
        self.step("withdraw")
        event = self.path.parent / journal.FILES[1]
        item = json.loads(event.read_text())
        item["phase"] = "restored"
        event.write_text(json.dumps(item))
        with self.assertRaises(ValueError):
            self.step("recover")
        event.unlink()
        with self.assertRaises(ValueError):
            self.step("restore")


class ObservationTests(unittest.TestCase):
    def test_unchanged_context_with_and_without_target(self):
        inventory, _ = fixture()
        inventory["owners"] = [OWNER]
        rows = inventory["subscriptions"]
        for name, values in inventory["aggregatedUsages"].items():
            for i, value in enumerate(values):
                rows.append(dict(subscriber=name, subscription=str(i), ownerUUID=OWNER,
                                 configuration={"assetSets": {name: value}}))
        config = dict(name=SUBSCRIPTION, assetSets={TRAINING: {}}, usageAliases=None, expiration=None)
        record = encode_backup(SUBSCRIBER, SUBSCRIPTION, OWNER, 0.0, b"archive")
        observer = observation.LiveObserver(ROOT)
        with patch.object(observation, "reconstruct", return_value=config), \
                patch.object(observation, "owned_inventory", return_value=inventory), \
                patch.object(observation, "native_collections"), patch.object(observation, "assert_stable"):
            absent = observer.observe(record)
            rows.append(dict(subscriber=SUBSCRIBER, subscription=SUBSCRIPTION, ownerUUID=OWNER,
                             expiration=0.0, configuration=config))
            with self.assertRaisesRegex(ValueError, "dependency"):
                observer.observe(record)
            inventory["aggregatedUsages"][TRAINING] = [{}]
            present = observer.observe(record)
            self.assertEqual(absent, dict(present, present=False))
            self.assertTrue(present["present"])
            with self.assertRaisesRegex(ValueError, "Unapproved"):
                observer.observe(RECORD)
