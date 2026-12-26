import json
import unittest
from unittest.mock import patch
from uuid import UUID

from recovery import boot


class BootRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.account = UUID(int=1)
        group, container, system, data, recovery, snapshot = (str(UUID(int=i)) for i in range(2, 8))
        info = dict(Internal=True, FilesystemType="apfs", APFSContainerReference="disk3",
                    APFSVolumeGroupID=group, RecoveryDeviceIdentifier="disk3s3")
        self.root = dict(info, MountPoint="/", DeviceIdentifier="disk3s1s1", APFSSnapshot=True,
                         APFSSnapshotUUID=snapshot, VolumeUUID=snapshot)
        self.data = dict(info, MountPoint=boot.DATA, DeviceIdentifier="disk3s2",
                         APFSSnapshot=False, VolumeUUID=data)
        self.volumes = [
            dict(DeviceIdentifier=f"disk3s{n}", Roles=[role], APFSVolumeUUID=vid, Locked=False,
                 CapacityInUse=100, CryptoMigrationOn=False)
            for n, (role, vid) in enumerate(zip(("System", "Data", "Recovery"), (system, data, recovery)), 1)]
        self.members = [dict(DeviceIdentifier=v["DeviceIdentifier"], DiskUUID=v["APFSVolumeUUID"],
                             Role=v["Roles"][0]) for v in self.volumes[:2]]
        common = dict(ContainerReference="disk3", APFSContainerUUID=container)
        self.layout = dict(Containers=[dict(common, Volumes=self.volumes)])
        self.group = dict(APFSVolumeGroupUUID=group, Volumes=self.members)
        self.groups = dict(Containers=[dict(common, VolumeGroups=[self.group])])
        self.user = dict(APFSCryptoUserUUID=str(self.account), APFSCryptoUserType="LocalOpenDirectory",
                         VolumeOwner=True)

    def read(self, root_users=None, data_users=None, final=None):
        users = dict(Users=[self.user])
        records = [self.root, self.data, self.layout, self.groups,
                   users if root_users is None else root_users, users if data_users is None else data_users]
        with patch.object(boot, "_console_account", side_effect=[self.account, final or self.account]), \
                patch.object(boot, "_disk", side_effect=records):
            return boot.boot_evidence()

    def test_stable_mapping_is_private_and_does_not_establish_boot(self):
        first = self.read()
        self.assertIsNotNone(first)
        report = boot.boot_report(first, self.read())
        self.assertTrue(report["stableVolumeOwnerAndRecoveryMapping"])
        self.assertFalse(report["recoveryBootTested"])
        self.assertFalse(report["authenticationTested"])
        self.assertNotIn(str(self.account), json.dumps(report))
        self.assertNotIn("disk3", json.dumps(report))
        self.volumes[2]["APFSVolumeUUID"] = str(UUID(int=200))
        self.assertFalse(boot.boot_report(first, self.read())["stableVolumeOwnerAndRecoveryMapping"])
        self.assertFalse(boot.boot_report(None, None)["stableVolumeOwnerAndRecoveryMapping"])

    def test_owner_must_be_unique_local_and_present_on_both(self):
        for row in ({"Users": None}, {}, {"Users": []}, {"Users": [self.user, self.user]},
                    {"Users": [dict(self.user, VolumeOwner=1)]},
                    {"Users": [dict(self.user, VolumeOwner=False)]},
                    {"Users": [dict(self.user, APFSCryptoUserType="other")]},
                    {"Users": [dict(self.user, APFSCryptoUserUUID=str(UUID(int=20)))]}):
            self.assertIsNone(self.read(root_users=row))
            self.assertIsNone(self.read(data_users=row))
        self.assertIsNone(self.read(final=UUID(int=23)))

    def test_wrong_or_incomplete_volume_group(self):
        for row, changes in (
                (self.data, dict(Internal=1)), (self.root, dict(APFSSnapshot=1)),
                (self.root, dict(DeviceIdentifier="disk3s11s1")),
                (self.data, dict(VolumeUUID=self.root["VolumeUUID"])),
                (self.data, dict(APFSVolumeGroupID=str(UUID(int=100)))),
                (self.groups["Containers"][0], dict(APFSContainerUUID=str(UUID(int=101)))),
                (self.members[0], dict(Role="Data")), (self.members[1], dict(DiskUUID="invalid")),
                (self.group, dict(Volumes=self.members * 2)), (self.layout, dict(Containers=None))):
            with patch.dict(row, changes):
                self.assertIsNone(self.read(), changes)

    def test_recovery_must_be_correlated_populated_and_stable(self):
        for changes in (dict(Roles=["Preboot"]), dict(CapacityInUse=0), dict(CapacityInUse=True),
                        dict(DeviceIdentifier="disk4s3"), dict(Locked=True), dict(CryptoMigrationOn=True),
                        dict(APFSVolumeUUID=self.volumes[1]["APFSVolumeUUID"])):
            with patch.dict(self.volumes[2], changes):
                self.assertIsNone(self.read(), changes)
        self.volumes.append(self.volumes[2])
        self.assertIsNone(self.read())
        del self.volumes[2:]
        self.assertIsNone(self.read())

    def test_account_needs_unambiguous_local_directory_identity(self):
        with patch.object(boot.os, "getuid", return_value=501), patch.object(boot.os, "geteuid", return_value=501), \
                patch.object(boot.os, "stat") as status, patch.object(boot.pwd, "getpwuid") as user, \
                patch.object(boot, "observe") as observe:
            user.return_value.pw_name = "test"
            status.return_value.st_uid = 501
            key = "dsAttrTypeStandard:GeneratedUID"
            observe.return_value = {key: [str(self.account)]}
            self.assertEqual(boot._console_account(), self.account)
            for values in ([], [str(self.account)] * 2, ["bad"], [str(UUID(int=0))]):
                observe.return_value = {key: values}
                self.assertIsNone(boot.boot_evidence())
            status.return_value.st_uid = 502
            observe.reset_mock()
            self.assertIsNone(boot.boot_evidence())
            observe.assert_not_called()
