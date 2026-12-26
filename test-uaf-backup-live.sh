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
PYTHONPATH=src /usr/bin/python3 - "$work" "$@" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path
from subscriptions.verified import owned_inventory, verify_subscription

work = Path(sys.argv[1]).resolve(strict=True)
permanent = len(sys.argv) == 5
if permanent:
    target = tuple(sys.argv[2:4])
    path = Path(sys.argv[4])
else:
    counts = Counter((r["subscriber"], r["subscription"])
                     for r in owned_inventory()["subscriptions"])
    target = min(pair for pair, count in counts.items() if count == 1)
    path = work / "backup.json"
result = verify_subscription(work / "probe", target, path)
result.update(privatePermissions=(path.stat().st_mode & 0o777) == 0o600,
              temporaryBackup=not permanent)
print(json.dumps(result, indent=2))
PY
