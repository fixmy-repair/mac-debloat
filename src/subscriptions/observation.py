"""Reconcile one backup against the live owner, native collections and dependency graph."""
import time
from collections import Counter

from core.policy import load_profile
from .backup import BUILD
from .dependencies import build_dependency_graph, canonical
from .journal import digest
from .reconcile import reconcile_graph
from .simulator import aggregate, simulate_removal
from .verified import (assert_stable, compare_configuration, owned_inventory,
                       probe, reconstruct, target_row)


def native_collections(binary, data, target, asset_sets):
    """Include explicitly absent subscriber and usage keys to detect stale native state."""
    groups = {target[0]: {}} if target else {}
    for row in data["subscriptions"]:
        rows = groups.setdefault(row["subscriber"], {})
        if row["subscription"] in rows:
            raise ValueError("Duplicate subscription")
        rows[row["subscription"]] = row

    def query(scope, name):
        answer = probe(binary, scope, name)
        if (answer["build"] != BUILD or type(answer["schemaVersion"]) is not int
                or answer["schemaVersion"] != 1 or answer["scope"] != scope
                or answer["name"] != name or answer["decodeFailure"] is not None
                or not isinstance(answer["decoded"], list) or answer["executionAuthorized"] is not False):
            raise ValueError("Native inventory contract mismatch")
        return answer

    for name, rows in groups.items():
        answer = query("subscriber", name)
        expected = {"passed": len(rows), "failed": 0, "unsupported": 0}
        if canonical(answer["archiveEvidence"]) != canonical(expected):
            raise ValueError("Native archive round trip incomplete")
        for item in answer["decoded"]:
            row = rows.pop(item["name"], None)
            if row is None:
                raise ValueError("Unexpected native subscription")
            compare_configuration(row, item)
        if rows:
            raise ValueError("Missing native subscription")
    for name in asset_sets:
        usages = query("asset-set", name)["decoded"]
        expected = data["aggregatedUsages"].get(name, [])
        if Counter(map(canonical, usages)) != Counter(map(canonical, expected)):
            raise ValueError("Native usage disagreement")


class LiveObserver:
    def __init__(self, root):
        self.root = root
        self.binary = root / "bin/uaf-inventory"

    def owner(self):
        return owned_inventory()["owners"][0]

    def observe(self, record):
        target = record["subscriber"], record["name"]
        data = owned_inventory()
        owner = data["owners"][0]
        policy = load_profile(self.root / "profiles" / f"subscriptions-{BUILD}.json", BUILD)
        if (target not in {(r["subscriber"], r["subscription"]) for r in policy["remove"]}
                or target[0] in policy["protectedSubscribers"]):
            raise ValueError("Unapproved transaction target")
        config = reconstruct(self.binary, record, owner)
        if record["expiration"] and record["expiration"] <= time.time():
            raise ValueError("Expired backup")
        row = target_row(data, target, allow_absent=True)
        if row:
            compare_configuration(row, config)
            if row["expiration"] != record["expiration"]:
                raise ValueError("Backup expiration changed")

        # Reconstruct the expected graph with the target, even after withdrawal.
        # No synthetic row is ever used as a live observation.
        others = [r for r in data["subscriptions"] if r is not row]
        extra = {"subscriber": target[0], "subscription": target[1], "ownerUUID": owner,
                 "configuration": config, "expiration": record["expiration"]}
        full = dict(data, subscriptions=others + [extra])
        graph = build_dependency_graph(self.root, BUILD, full)
        full["aggregatedUsages"] = {k: list(v.values()) for k, v in aggregate(graph).items()}
        simulation = simulate_removal(self.root, BUILD, full, graph, owner, targets=[target])
        if simulation["status"] != "simulation-passed" or simulation["summary"]["wouldRemove"] != 1:
            raise ValueError("Protected dependency or incomplete simulation")
        expected = graph if row else build_dependency_graph(self.root, BUILD, data)
        if reconcile_graph(expected, data)["status"] != "matched":
            raise ValueError("Live dependency mismatch")
        native_collections(self.binary, data, target, graph["assetSets"])
        assert_stable(data)
        # Bind unchanged unrelated subscriptions, expiration, alias resolution,
        # complete expected requirements, and the reviewed policy across restarts.
        return {"present": row is not None,
                "context": digest([policy, others, graph, config])}
