import json
import tempfile
import unittest
from pathlib import Path
from recovery.imported_evidence import validate_evidence, read_evidence


class ImportedEvidenceTests(unittest.TestCase):
    def fixture(self):
        name = "coresuggestions-20261221-221548"
        return {"schemaVersion": 1, "build": "26B118", "backups": [{
            "name": name, "manifest": {
                "source": "/System/Library/AssetsV2/com_apple_MobileAsset_CoreSuggestions/a.asset",
                "quarantine": "/fixture/" + name + "/a.asset",
                "status": "quarantined",
            },
        }]}

    def test_valid_is_untrusted(self):
        result = validate_evidence(self.fixture(), "/fixture", "26B118")
        self.assertFalse(result["executionAuthorized"])
        self.assertFalse(result["records"][0]["privilegedInspectionVerified"])

    def test_build_mismatch(self):
        with self.assertRaises(ValueError):
            validate_evidence(self.fixture(), "/fixture", "other")

    def test_duplicate_directory(self):
        data = self.fixture()
        data["backups"].append(data["backups"][0])
        with self.assertRaises(ValueError):
            validate_evidence(data, "/fixture", "26B118")

    def test_external_path(self):
        data = self.fixture()
        data["backups"][0]["manifest"]["quarantine"] = "/elsewhere/a.asset"
        with self.assertRaises(ValueError):
            validate_evidence(data, "/fixture", "26B118")

    def test_authorization_claim_rejected(self):
        data = self.fixture()
        data["backups"][0]["manifest"]["executionAuthorized"] = True
        with self.assertRaises(ValueError):
            validate_evidence(data, "/fixture", "26B118")

    def test_file_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.json"
            path.write_text(json.dumps(self.fixture()))
            self.assertFalse(read_evidence(path, "/fixture", "26B118")["executionAuthorized"])
            link = Path(tmp) / "link.json"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                read_evidence(link, "/fixture", "26B118")

    def test_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.json"
            path.write_text('{"schemaVersion":1,"schemaVersion":1}')
            with self.assertRaises(ValueError):
                read_evidence(path, "/fixture", "26B118")

    def test_wrong_category(self):
        data = self.fixture()
        data["backups"][0]["manifest"]["source"] = "/System/Library/AssetsV2/com_apple_MobileAsset_Test/a.asset"
        with self.assertRaises(ValueError):
            validate_evidence(data, "/fixture", "26B118")

    def test_invalid_metadata(self):
        for key, value in (("version", True), ("allocatedKiB", -1), ("identifier", "wrong"), ("specifier", [])):
            with self.subTest(key=key):
                data = self.fixture()
                data["backups"][0]["manifest"][key] = value
                with self.assertRaises(ValueError):
                    validate_evidence(data, "/fixture", "26B118")
