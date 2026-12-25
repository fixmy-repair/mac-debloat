import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from subscriptions import verified as v
from subscriptions.backup import encode_backup, save_backup, load_backup

OWNER = "12345678-1234-1234-1234-123456789abc"
TARGET = ("subscriber", "voice")
CONFIG = {"name": "voice", "assetSets": {"set": {}}, "usageAliases": None, "expiration": None}
ROW = {"subscriber": TARGET[0], "subscription": TARGET[1], "configuration": CONFIG,
       "ownerUUID": OWNER, "expiration": 0.0}
DATA = {"owners": [OWNER], "subscriptions": [ROW]}
RECORD = encode_backup(*TARGET, OWNER, 0.0, b"archive")
EXPORT = {"configuration": CONFIG, "archive": RECORD["archive"]}


class VerificationTests(unittest.TestCase):
    def test_duplicate_or_foreign(self):
        for rows in ([ROW, ROW], [dict(ROW, ownerUUID="other")], []):
            with self.assertRaises(ValueError):
                v.target_row(dict(DATA, subscriptions=rows), TARGET)

    def test_incomplete_association(self):
        evidence = dict(distinctSubscriptionOwners=1, distinctUserInformationKeys=1,
                        ownersWithMatchingKey=1, rowsWithMatchingKey=1, rowsWithoutMatchingKey=0)
        account = dict(accountIdentityVerified=True, consoleUserVerified=True,
                       matchingOwnerCount=1, matchingSubscriptionCount=1)
        with patch.object(v, "collect_uaf", return_value=dict(DATA, ownerEvidence=evidence)), \
                patch.object(v, "account_evidence", return_value=account):
            v.owned_inventory()
            for fields in (evidence, account):
                for key, value in fields.items():
                    fields[key] = None
                    with self.assertRaises(ValueError):
                        v.owned_inventory()
                    fields[key] = value

    def test_expiration(self):
        v.check_expiration(978307201, 1)
        for value in (None, True, float("inf"), 1.002):
            with self.assertRaises(ValueError):
                v.check_expiration(978307201, value)

    @patch.object(v, "owned_inventory", return_value=DATA)
    def test_reconstruction_before_publication(self, inventory):
        with patch.object(v, "probe", side_effect=[EXPORT, dict(CONFIG, usageAliases={})]), \
                patch.object(v, "save_backup") as save:
            with self.assertRaises(ValueError):
                v.verify_subscription("probe", TARGET, Path("/never"))
            save.assert_not_called()

    @unittest.skipIf(os.getuid() == 0, "ordinary user")
    def test_changed_after_save(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(v, "owned_inventory", side_effect=[DATA, DATA, {}]), \
                patch.object(v, "probe", side_effect=[EXPORT, CONFIG, CONFIG]):
            path = Path(directory).resolve() / "backup"
            with self.assertRaisesRegex(ValueError, "changed"):
                v.verify_subscription("probe", TARGET, path)
            self.assertTrue(path.exists())

    @unittest.skipUnless(sys.platform == "darwin" and os.getuid(), "Darwin ACLs")
    def test_reject_acl_on_directory_and_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "backup"
            save_backup(path, RECORD, OWNER)
            for item in (path, path.parent):
                subprocess.run(["/bin/chmod", "+a", "everyone allow read", item], check=True)
                try:
                    with self.assertRaises(PermissionError):
                        load_backup(path, OWNER, *TARGET)
                finally:
                    subprocess.run(["/bin/chmod", "-N", item], check=True)
