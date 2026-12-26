import unittest
from pathlib import Path
from unittest.mock import patch

from core.profiles import SECURE, compatibility, security_blockers
from core.planner import create_plan
from inventory.security import boot_volume, security_status, sip_state

ROOT = Path(__file__).resolve().parents[1]
NORMAL = dict(SECURE, fileVault="enabled")


class SecurityTests(unittest.TestCase):
    def test_secure_default_preserves_advanced_catalog(self):
        inventory = {"system": {"build": "26B118"}, "featureFlags": {},
                     "overrides": {"system": {}, "gui": {}, "user": {}},
                     "applications": {"system": []}}
        secure = create_plan(ROOT, inventory)
        advanced = create_plan(ROOT, inventory, "advanced")
        self.assertEqual(secure["profile"], "secure")
        self.assertFalse(any(op["type"] == "application" for op in secure["operations"]))
        self.assertTrue(any(op["type"] == "application" for op in advanced["operations"]))
        self.assertFalse(advanced["executionAuthorized"])
        with self.assertRaises(ValueError):
            create_plan(ROOT, inventory, "auto")

    def test_partial_sip(self):
        self.assertEqual(sip_state("System Integrity Protection status: unknown (Custom Configuration)."), "partial")
        self.assertEqual(sip_state("System Integrity Protection status: enabled.\nextra"), "unknown")
        self.assertEqual(sip_state(None), "unknown")

    def test_boot_snapshot_independent_of_root_policy(self):
        info = dict(APFSSnapshot=True, APFSSnapshotUUID="id", Sealed="Broken", MountPoint="/",
                    WritableVolume=False, FilesystemType="apfs")
        snapshots = {"Snapshots": [{"SnapshotUUID": "id"}]}
        self.assertEqual(boot_volume(info, snapshots)["seal"], "broken")
        self.assertEqual(boot_volume(dict(info, Sealed="Yes"), snapshots)["seal"], "sealed")
        for bad in (None, {}, {"Snapshots": [{"SnapshotUUID": "different"}]},
                    {"Snapshots": snapshots["Snapshots"] * 2}):
            self.assertEqual(boot_volume(info, bad)["seal"], "unknown")

    @patch("inventory.security.observe", return_value=None)
    def test_missing_evidence(self, observe):
        self.assertEqual(set(security_status().values()), {"unknown"})
        for profile in ("secure", "advanced"):
            for key in NORMAL:
                self.assertIn(key, security_blockers(dict(NORMAL, **{key: None}), profile))

    def test_restoration_and_update_matrix(self):
        reduced = dict(NORMAL, authenticatedRoot="disabled", sip="disabled", seal="broken")
        for key in ("sip", "authenticatedRoot", "seal"):
            self.assertIn(key, security_blockers(reduced, "secure"))
        self.assertFalse(security_blockers(NORMAL, "secure"))
        for profile in ("secure", "advanced"):
            for build, arch in (("26B119", "arm64"), ("26B118", "x86_64")):
                report = compatibility(build, arch, profile, NORMAL)
                self.assertTrue(report["blockers"])
                self.assertTrue(all(item["available"] == "unavailable"
                                    for item in report["operations"].values()))
            report = compatibility("26B118", "arm64", profile, NORMAL)
            self.assertFalse(report["releaseValidated"])
            self.assertFalse(report["executionAuthorized"])


class BootPolicyTests(unittest.TestCase):
    def test_structured_policy_redacts_private_fields(self):
        import json
        from inventory.security import boot_policy
        for label, expected in (("Full Security", "full"), ("Reduced Security", "reduced"),
                                ("Permissive Security", "permissive"), ("Other", "unknown")):
            item = dict(ibridge_secure_boot=label, ibridge_sb_ctrr="Disabled",
                        ibridge_sb_boot_args="Disabled", ibridge_sb_other_kext="Yes",
                        ibridge_sb_sip="Disabled", ibridge_sb_ssv="Disabled", serial="secret")
            result = boot_policy(json.dumps({"SPiBridgeDataType": [item]}))
            self.assertEqual(result["bootSecurity"], expected)
            self.assertEqual(result["kernelCTRR"], "disabled")
            self.assertEqual(result["bootArgumentFiltering"], "disabled")
            self.assertEqual(result["allowAllKernelExtensions"], "enabled")
            self.assertNotIn("secret", str(result))
            self.assertTrue(security_blockers(dict(NORMAL, **result), "secure"))
            self.assertIn("conflicting-boot-policy", security_blockers(dict(NORMAL, **result), "advanced"))

    def test_ambiguous_profiler(self):
        from inventory.security import boot_policy
        for raw in (None, "", "{", "[]", "{}", '{"SPiBridgeDataType":[{},{}]}',
                    '{"SPiBridgeDataType":[{"ibridge_secure_boot":[] }]}',
                    '{"SPiBridgeDataType":[{"ibridge_secure_boot":"Full Security","ibridge_secure_boot":"Reduced Security"}]}'):
            self.assertEqual(set(boot_policy(raw).values()), {"unknown"})
