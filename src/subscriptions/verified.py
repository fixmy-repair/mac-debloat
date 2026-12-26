"""Native export, independent reconstruction and live inventory comparison on 26B118."""
import base64
import json
import math
import os
import subprocess

from inventory.account_owner import account_evidence
from inventory.uaf import collect_uaf
from .backup import BUILD, encode_backup, load_backup, save_backup, validate_backup
from .dependencies import canonical
from .private import _unique_object, open_parent


def probe(binary, *args, archive=None):
    run = subprocess.run([str(binary), *args], input=archive, capture_output=True,
                         check=True, timeout=30)
    return json.loads(run.stdout, object_pairs_hook=_unique_object)


def verify_ownership(data, expected_owner=None):
    account = account_evidence(data)
    evidence = data["ownerEvidence"]
    count = len(data["subscriptions"])
    if not (count and len(data["owners"]) == 1
            and account["consoleUserVerified"] is True
            and account["accountIdentityVerified"] is True
            and account["matchingOwnerCount"] == 1
            and account["matchingSubscriptionCount"] == count
            and evidence["distinctSubscriptionOwners"] == 1
            and evidence["distinctUserInformationKeys"] == 1
            and evidence["ownersWithMatchingKey"] == 1
            and evidence["rowsWithMatchingKey"] == count
            and evidence["rowsWithoutMatchingKey"] == 0):
        raise ValueError("Incomplete database and console account association")
    if expected_owner is not None and data["owners"][0].upper() != expected_owner.upper():
        raise ValueError("Console owner changed during inventory")


def owned_inventory():
    data = collect_uaf()
    verify_ownership(data)
    return data


def target_row(data, target, *, allow_absent=False):
    rows = [row for row in data["subscriptions"]
            if (row["subscriber"], row["subscription"]) == target]
    if not rows and allow_absent:
        return None
    if len(rows) != 1 or rows[0]["ownerUUID"] != data["owners"][0]:
        raise ValueError("Subscription missing, ambiguous or foreign")
    return rows[0]


def check_expiration(expiry, date):
    if not (type(expiry) in (int, float) and math.isfinite(expiry)
            and ((expiry == 0 and date is None)
                 or (expiry > 0 and type(date) in (int, float) and math.isfinite(date)
                     and abs(expiry - date - 978307200) < 0.001))):
        raise ValueError("Expiration mismatch")


def compare_configuration(row, config):
    expected = dict(row["configuration"])
    date = expected["expiration"]
    if date is not None:
        if not isinstance(date, dict) or set(date) != {"NS.time"}:
            raise ValueError("Unknown archived expiration")
        date = date["NS.time"]
    check_expiration(row["expiration"], date)
    check_expiration(row["expiration"], config["expiration"])
    expected["expiration"] = config["expiration"]
    if expected["name"] != row["subscription"] or canonical(expected) != canonical(config):
        raise ValueError("Native configuration mismatch")


def verify_archive(binary, name, archive, expiration):
    config = probe(binary, "verify", name, archive=archive)
    if (set(config) != {"name", "assetSets", "usageAliases", "expiration"}
            or config["name"] != name
            or any(config[k] is not None and not isinstance(config[k], dict)
                   for k in ("assetSets", "usageAliases"))):
        raise ValueError("Unexpected archive configuration")
    check_expiration(expiration, config["expiration"])
    return config


def reconstruct(binary, record, owner):
    archive = validate_backup(record, owner)
    return verify_archive(binary, record["name"], archive, record["expiration"])


def assert_stable(before):
    if canonical(owned_inventory()) != canonical(before):
        raise ValueError("Database or account changed during verification")


def verify_subscription(binary, target, destination=None, *, existing=False, dry_run=False):
    """Saving is explicit. Without a destination verify in memory only."""
    if destination is not None and not destination.is_absolute():
        raise ValueError("Use an absolute backup path")
    if dry_run and not existing and destination is not None:
        fd, leaf = open_parent(destination)
        try:
            try:
                os.stat(leaf, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError("Destination already exists")
        finally:
            os.close(fd)
        destination = None
    before = owned_inventory()
    row = target_row(before, target)
    owner = row["ownerUUID"]
    exported = probe(binary, "export", *target)
    config = exported["configuration"]
    compare_configuration(row, config)
    if existing:
        record = load_backup(destination, owner, *target)
    else:
        archive = base64.b64decode(exported["archive"], validate=True)
        record = encode_backup(*target, owner, row["expiration"], archive)
    if (record["expiration"] != row["expiration"]
            or canonical(reconstruct(binary, record, owner)) != canonical(config)):
        raise ValueError("Independent reconstruction mismatch")
    assert_stable(before)
    if destination is not None and not existing:
        save_backup(destination, record, owner)
        saved = load_backup(destination, owner, *target)
        if (canonical(saved) != canonical(record)
                or canonical(reconstruct(binary, saved, owner)) != canonical(config)):
            raise ValueError("Persisted backup reconstruction mismatch")
        assert_stable(before)
    return {"build": BUILD, "nativeExportVerified": True, "databaseStable": True,
            "independentReconstruction": True, "archiveBytes": record["archiveSize"],
            "savedArchiveVerified": destination is not None, "liveRestorationVerified": False,
            "executionAuthorized": False}
