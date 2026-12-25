#!/bin/bash
set -euo pipefail
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || exit 1
if [[ $# != 0 && $# != 3 ]]; then
    echo "Usage: bash test-uaf-backup-live.sh [subscriber subscription absolute-backup-path]" >&2
    exit 1
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/md-backup.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
/usr/bin/xcrun clang -fobjc-arc -Wall -Wextra -Werror -framework Foundation "$root/native/asset-owners/inventory_probe.m" -o "$work/probe"
cd "$root"
/usr/bin/python3 - "$work" "$@" <<'PY'
import base64
import json
import math
import os
import stat
import subprocess
import sys
from pathlib import Path
from collections import Counter
from src.inventory.uaf import collect_uaf
from src.inventory.account_owner import account_evidence
from src.subscriptions.backup import encode_backup, validate_backup, save_backup, load_backup

work = Path(sys.argv[1]).resolve(strict=True)
before = collect_uaf()
evidence = account_evidence(before)
if not evidence["accountIdentityVerified"] or evidence["matchingSubscriptionCount"] != len(before["subscriptions"]):
    raise SystemExit("Account identity not verified")
counts = Counter((r["subscriber"], r["subscription"]) for r in before["subscriptions"])
rows = [r for r in before["subscriptions"] if counts[(r["subscriber"], r["subscription"])] == 1]
if not rows:
    raise SystemExit("No uniquely identified subscription")
permanent = len(sys.argv) == 5
if permanent:
    rows = [r for r in rows if (r["subscriber"], r["subscription"]) == tuple(sys.argv[2:4])]
    if len(rows) != 1:
        raise SystemExit("Selected subscription missing or ambiguous")
    destination = Path(sys.argv[4])
    if not destination.is_absolute() or destination.parent.resolve() != destination.parent:
        raise SystemExit("Use an absolute path with a canonical parent")
    st = destination.parent.stat()
    if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise SystemExit("Backup parent must be owned by current user with mode 0700")
row = sorted(rows, key=lambda r: (r["subscriber"], r["subscription"]))[0]
run = subprocess.run([str(work / "probe"), "export", row["subscriber"], row["subscription"]],
                     capture_output=True, timeout=30, check=True)
payload = json.loads(run.stdout)
config = payload["configuration"]
expected = {"name": row["subscription"], "assetSets": row["configuration"].get("assetSets"),
            "usageAliases": row["configuration"].get("usageAliases")}
def canonical(x):
    return json.dumps(x, sort_keys=True, allow_nan=False)
if canonical({k: config[k] for k in expected}) != canonical(expected):
    raise SystemExit("Native configuration mismatch")
date = config["expiration"]
expiry = row["expiration"]
if not (type(expiry) in (int, float) and math.isfinite(expiry) and
        ((expiry == 0 and date is None) or (expiry != 0 and type(date) in (int, float)
         and math.isfinite(date) and abs(expiry-date-978307200) < 0.001))):
    raise SystemExit("Expiration mismatch")
archive = base64.b64decode(payload["archive"], validate=True)
record = encode_backup(row["subscriber"], row["subscription"], row["ownerUUID"], expiry, archive)
path = work / "backup.json"
save_backup(path, record, row["ownerUUID"])
if load_backup(path, row["ownerUUID"], row["subscriber"], row["subscription"]) != record:
    raise SystemExit("Saved archive mismatch")
saved = validate_backup(load_backup(path, row["ownerUUID"], row["subscriber"], row["subscription"]), row["ownerUUID"])
restored = subprocess.run([str(work / "probe"), "verify", row["subscription"]],
                          input=saved, capture_output=True, timeout=30, check=True)
if canonical(json.loads(restored.stdout)) != canonical(config):
    raise SystemExit("Independent reconstruction mismatch")
after = collect_uaf()
if before != after or not account_evidence(after)["accountIdentityVerified"]:
    raise SystemExit("Database or account changed")
if permanent:
    save_backup(destination, record, row["ownerUUID"])
    persisted = load_backup(destination, row["ownerUUID"], row["subscriber"], row["subscription"])
    if persisted != record:
        raise SystemExit("Permanent backup verification failed")
    verified = subprocess.run([str(work / "probe"), "verify", row["subscription"]],
                              input=validate_backup(persisted, row["ownerUUID"]),
                              capture_output=True, timeout=30, check=True)
    if canonical(json.loads(verified.stdout)) != canonical(config):
        raise SystemExit("Permanent backup reconstruction mismatch")
    final = collect_uaf()
    if final != before or not account_evidence(final)["accountIdentityVerified"]:
        raise SystemExit("Database or account changed after permanent backup")
print(json.dumps({"nativeExportVerified": True, "savedArchiveVerified": True, "independentReconstruction": True,
                  "privatePermissions": (path.stat().st_mode & 0o777) == 0o600,
                  "archiveBytes": len(archive), "databaseStable": True,
                  "temporaryBackup": not permanent, "executionAuthorized": False}, indent=2))
PY
