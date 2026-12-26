#!/bin/bash
set -euo pipefail
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 && "$(id -u)" != 0 ]] || exit 1
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/md-owner-inventory.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
/usr/bin/xcrun clang -fobjc-arc -Wall -Wextra -Werror -framework Foundation "$root/native/asset-owners/inventory_probe.m" -o "$work/probe"
cd "$root"
/usr/bin/python3 - "$work/probe" <<'PY'
import json, subprocess, sys, math
from collections import Counter
from src.inventory.uaf import collect_uaf
from src.inventory.account_owner import account_evidence
before = collect_uaf()
counts = Counter(row["subscriber"] for row in before["subscriptions"])
results = []
expirationEvidence = Counter()
noExpirationValues = Counter()
targets = {
    ("com.apple.SiriTTSTrainingAgent", "com.apple.siri.tts.training.en_US.natural"),
    ("com.apple.siri.embeddedspeech", "assistant.en_US"),
    ("com.apple.siri.embeddedspeech", "hammer.en_US"),
    ("com.apple.intelligenceplatform.IntelligencePlatformComputeService", "assistant.en_US"),
    ("com.apple.intelligenceplatform.IntelligencePlatformComputeService", "hammer.en_US"),
    ("com.apple.siri.nl", "system.language"),
    ("siritts", "com.apple.siri.tts.voice.en_US.nora.natural.premium"),
    ("com.apple.siri.tts.voice.en_US.simone.neural.premium", "com.apple.siri.tts.voice.en_US.simone.neural.premium"),
}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
def bag(values):
    return Counter(canonical(value) for value in values)
def configuration(row):
    config = row["configuration"]
    return {"name": row["subscription"], "assetSets": config.get("assetSets"),
            "usageAliases": config.get("usageAliases")}

for scope, names in (("subscriber", sorted(counts)), ("asset-set", sorted(before["aggregatedUsages"]))):
    for name in names:
        try:
            run = subprocess.run([sys.argv[1], scope, name], capture_output=True, text=True, timeout=30)
            result = json.loads(run.stdout) if run.stdout.strip() else {}
            if run.returncode != 0:
                result.update(error="query failed", exitCode=run.returncode)
            elif not isinstance(result.get("decoded"), list):
                result["error"] = "missing decoded collection"
        except (subprocess.TimeoutExpired, ValueError):
            result = {"error": "timeout or malformed response"}
        result.update(scope=scope, name=name)
        if scope == "subscriber":
            result["databaseRowsAllOwners"] = counts[name]
        decoded = result.pop("decoded", None)
        result["configurationMatch"] = None
        if isinstance(decoded, list):
            if scope == "subscriber":
                expected = [configuration(row) for row in before["subscriptions"] if row["subscriber"] == name]
                observed = [{key: item[key] for key in ("name", "assetSets", "usageAliases")} for item in decoded]
                result["configurationMatch"] = bag(expected) == bag(observed)
                result["nativeSubscriptionNames"] = sorted(item["name"] for item in observed)
                result["expirationCompared"] = True
                result["expirationMatch"] = True
                rows = [row for row in before["subscriptions"] if row["subscriber"] == name]
                for item in decoded:
                    candidates = [row for row in rows if canonical(configuration(row)) ==
                                  canonical({key: item[key] for key in ("name", "assetSets", "usageAliases")})]
                    if len(candidates) != 1:
                        result["expirationMatch"] = False
                        expirationEvidence["ambiguousConfiguration"] += 1
                        continue
                    db = candidates[0]["expiration"]
                    native = item["expiration"]
                    valid = (type(db) in (int, float) and math.isfinite(db) and
                             ((db == 0 and native is None) or
                              (db != 0 and type(native) in (int, float) and math.isfinite(native)
                               and abs(db-native-978307200) < 0.001)))
                    result["expirationMatch"] = result["expirationMatch"] and valid
                    if db is None and native is None:
                        expirationEvidence["bothNull"] += 1
                    elif type(db) in (int, float) and type(native) in (int, float):
                        if abs(db-native) < 0.001:
                            expirationEvidence["referenceDateCandidate"] += 1
                        elif abs(db-native-978307200) < 0.001:
                            expirationEvidence["unixDateCandidate"] += 1
                        else:
                            expirationEvidence["numericMismatch"] += 1
                    else:
                        if native is None and type(db) in (int, float):
                            noExpirationValues[repr(db)] += 1
                        expirationEvidence["other:" + type(db).__name__ + ":" + type(native).__name__] += 1

            else:
                expected = before["aggregatedUsages"][name]
                result["configurationMatch"] = isinstance(expected, list) and bag(expected) == bag(decoded)
        results.append(result)
after = collect_uaf()
subscriber_results = [r for r in results if r["scope"] == "subscriber"]
expiration_ok = all(r.get("expirationMatch") is True for r in subscriber_results)
archive_ok = all(r.get("archiveEvidence", {}).get("passed") == r["databaseRowsAllOwners"]
                 and r.get("archiveEvidence", {}).get("failed") == 0
                 and r.get("archiveEvidence", {}).get("unsupported") == 0 for r in subscriber_results)

present = {(row["subscriber"], row["subscription"]) for row in before["subscriptions"]}
print(json.dumps({"ownerEvidence":before["ownerEvidence"],"accountEvidence":account_evidence(before),"expirationMatch":expiration_ok,"archiveMatch":archive_ok,"expirationEvidence":dict(expirationEvidence), "noExpirationValues":dict(noExpirationValues), "historicalTargets":[{"subscriber":a,"subscription":b,"present":(a,b) in present} for a,b in sorted(targets)], "schemaVersion":1,"databaseStable":before==after,"queries":results,
                  "executionAuthorized":False,"ownershipReconciled":False}, indent=2))
sys.exit(0 if expiration_ok and archive_ok and before==after and all("error" not in r and r["configurationMatch"] is True for r in results) else 2)
PY
