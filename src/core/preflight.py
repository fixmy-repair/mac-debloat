"""Build-specific read-only acceptance checks. Never generate execution grants."""
from assets.analysis import analyze_assets
from assets.cachedelete import estimate
from core.policy import load_profile
from core.profiles import compatibility
from inventory.security import security_status
from subscriptions.backup import BUILD
from subscriptions.dependencies import build_dependency_graph
from subscriptions.observation import native_collections
from subscriptions.simulator import simulate_removal
from subscriptions.verified import assert_stable, owned_inventory, probe


def check_contracts(root):
    result = probe(root / "bin/owner-contracts")
    methods = result["contracts"]
    frameworks = result["frameworks"]
    if (result["build"] != BUILD or result["inspectionComplete"] is not True
            or result["executionAuthorized"] is not False or len(frameworks) != 4
            or not all(value is True for value in frameworks.values())
            or len(methods) != 16 or len({(m["class"], m["selector"]) for m in methods}) != 16
            or not all(m["matchesExpected"] is True and m["encoding"] == m["expected"]
                       and m["encoding"] for m in methods)):
        raise ValueError("Incomplete native contract evidence")
    return len(methods)


def preflight(root, build, architecture, profile):
    report = compatibility(build, architecture, profile, security_status())
    if not report["reviewedPlatform"]:
        return report
    methods = check_contracts(root)
    data = owned_inventory()
    binary = root / "bin/uaf-inventory"
    policy = load_profile(root / "profiles" / f"subscriptions-{build}.json", build)
    targets = {(item["subscriber"], item["subscription"]) for item in policy["remove"]}
    native_collections(binary, data, None, data["aggregatedUsages"])
    graph = build_dependency_graph(root, build, data)
    simulation = simulate_removal(root, build, data, graph, data["owners"][0], targets=targets)
    assets = analyze_assets()["correlation"]["summary"]
    cache = estimate(root, 1)
    assert_stable(data)
    if report["security"] != security_status():
        raise ValueError("Security state changed during preflight")
    report.update(nativeContracts=methods, verifiedSubscriptions=data["subscriptionCount"],
                  verifiedAssetSets=data["assetSetCount"], simulation=simulation["summary"],
                  assetCorrelation=assets, cacheDelete=cache, liveRestorationVerified=False)
    if simulation["status"] != "simulation-passed":
        report["blockers"].append("protected-dependency")
    if not simulation["summary"]["wouldRemove"]:
        report["blockers"].append("no-live-withdrawal-target")
    if assets["unmatchedSelectors"] or any(assets["classifications"].get(k, {}).get("bundles")
                                           for k in ("unmatched", "identity-unresolved")):
        report["blockers"].append("unresolved-assets")
    report["blockers"].extend(["daemon-recovery-untested", "update-and-reboot-untested",
                               "cache-purge-unverified"])
    return report
