"""Fixed MobileAsset query. No all-services fallback or purge entry point."""
from assets.eligibility import evidence
from subscriptions.backup import BUILD
from subscriptions.dependencies import canonical
from subscriptions.verified import probe

SERVICE = "com.apple.mobileassetd.cache-delete"


def estimate(root, urgency):
    if type(urgency) is not int or urgency not in range(1, 5):
        raise ValueError("Unsupported CacheDelete urgency")
    before = evidence()
    result = probe(root / "bin/cache-query", "mobileasset", str(urgency))
    values = result.get("purgeableBytesByService")
    if not isinstance(values, dict) or set(values) != {SERVICE}:
        raise ValueError("Missing or out-of-scope CacheDelete service")
    count = values[SERVICE]
    expected = {"schemaVersion": 1, "build": BUILD, "scope": "mobileasset",
                "urgency": urgency, "purgeableBytesByService": {SERVICE: count},
                "filterHonored": True, "abiVerified": False, "executionAuthorized": False}
    if type(count) is not int or not 0 <= count < 2**63 or canonical(result) != canonical(expected):
        raise ValueError("Unreviewed CacheDelete response")
    after = evidence()
    blockers = ["purge-abi-unverified", "purge-scope-unverified", "regeneration-unverified",
                "download-idleness-unverified"]
    if canonical(before) != canonical(after):
        blockers.append("eligibility-or-staging-changed")
    if after["eligibility"] != "unavailable":
        blockers.append("eligible-or-unknown")
    if not after["staging"] or after["staging"]["otherEntries"] != 0:
        blockers.append("active-or-unknown-staging")
    if count == 0:
        blockers.append("zero-estimate")
    return {**result, "dryRun": True, "eligibility": after["eligibility"],
            "staging": after["staging"], "downloadsIdleVerified": False,
            "purgeRequested": False, "reclaimedBytes": None, "blockers": blockers}
