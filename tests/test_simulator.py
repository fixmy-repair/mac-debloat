import copy
import unittest
from pathlib import Path

from subscriptions.simulator import (
    simulate_removal,
    SimulationError
)

ROOT = Path(__file__).resolve().parent.parent

OWNER = "00000000-0000-4000-8000-000000000001"
SUBSCRIBER = "com.apple.SiriTTSTrainingAgent"
SUBSCRIPTION = "com.apple.siri.tts.training.en_US.natural"

TRAINING = "com.apple.siri.ttstraining"
FINDMY = "com.apple.siri.findmy"

def fixture():
    from core.policy import load_profile

    profile = load_profile(
        ROOT / "profiles/subscriptions-26B118.json",
        "26B118"
    )

    usages = copy.deepcopy(
        profile["requiredRetainedUsages"]
    )

    graph = {
        "build": "26B118",
        "assetSets": {}
    }

    for asset_set, requirements in usages.items():
        graph["assetSets"][asset_set] = [
            {
                "ownerUUID": OWNER,
                "subscriber": "fixture.protected",
                "subscription": "retained",
                "requirements": requirement
            }
            for requirement in requirements
        ]

    inventory = {
        "subscriptions": [],
        "aggregatedUsages": usages
    }

    return inventory, graph

def add_target(inventory, graph, asset, requirement):
    inventory["subscriptions"].append({
        "ownerUUID": OWNER,
        "subscriber": SUBSCRIBER,
        "subscription": SUBSCRIPTION
    })

    inventory["aggregatedUsages"].setdefault(
        asset, []
    ).append(requirement)

    graph["assetSets"].setdefault(
        asset, []
    ).append({
        "ownerUUID": OWNER,
        "subscriber": SUBSCRIBER,
        "subscription": SUBSCRIPTION,
        "requirements": requirement
    })

class SimulatorTests(unittest.TestCase):

    def run_simulation(self, inventory, graph):
        return simulate_removal(
            ROOT,
            "26B118",
            inventory,
            graph,
            OWNER
        )

    def test_already_absent(self):
        inventory, graph = fixture()

        result = self.run_simulation(
            inventory, graph
        )

        self.assertEqual(
            result["summary"]["alreadyAbsent"], 8
        )

        self.assertEqual(
            result["summary"]["affectedAssetSets"], 0
        )

        self.assertFalse(result["executionAuthorized"])

    def test_optional_asset_removed(self):
        inventory, graph = fixture()

        add_target(
            inventory, graph, TRAINING,
            {"training.language": "en_US"}
        )

        result = self.run_simulation(
            inventory, graph
        )

        self.assertEqual(
            result["status"], "simulation-passed"
        )

        self.assertEqual(
            result["summary"]["wouldRemove"], 1
        )

        self.assertTrue(
            result["assetChanges"][0]["removedEntirely"]
        )

    def test_shared_requirement_retained(self):
        inventory, graph = fixture()

        add_target(inventory, graph, FINDMY, {})

        result = self.run_simulation(
            inventory, graph
        )

        self.assertEqual(
            result["summary"]["affectedAssetSets"], 0
        )

        self.assertEqual(
            result["summary"]["blockers"], 0
        )

    def test_protected_requirement_loss(self):
        inventory, graph = fixture()

        add_target(
            inventory, graph, FINDMY,
            {"fixture.required": "yes"}
        )

        result = self.run_simulation(
            inventory, graph
        )

        self.assertEqual(result["status"], "blocked")

    def test_unapproved_target_rejected(self):
        inventory, graph = fixture()

        with self.assertRaises(SimulationError):
            simulate_removal(
                ROOT, "26B118", inventory, graph,
                OWNER,
                targets=[("model-catalog", "example")]
            )

    def test_unreconciled_graph_rejected(self):
        inventory, graph = fixture()

        graph["assetSets"].pop(FINDMY)

        with self.assertRaises(SimulationError):
            self.run_simulation(inventory, graph)

    def test_foreign_subscription_blocked(self):
        inventory, graph = fixture()

        inventory["subscriptions"].append({
            "ownerUUID": "OTHER-USER",
            "subscriber": SUBSCRIBER,
            "subscription": SUBSCRIPTION
        })

        result = self.run_simulation(
            inventory, graph
        )

        self.assertEqual(result["status"], "blocked")

if __name__ == "__main__":
    unittest.main()
