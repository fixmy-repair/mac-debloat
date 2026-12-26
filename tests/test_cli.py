import contextlib
import io
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from inventory.baseline import compare_samples
from core.profiles import compare_compatibility
from inventory.security import boot_session_digest
from subscriptions import verified
from test_verified import DATA, CONFIG, EXPORT
from test_profiles import NORMAL, ROOT


def prior_report(**changes):
    sample = dict(reportType="compatibility", schemaVersion=1, executionAuthorized=False,
                  releaseValidated=False, security=NORMAL, profile="secure", build="26B118",
                  architecture="arm64", bootSessionSHA256="a" * 64)
    return dict(sample, **changes)


class CommandTests(unittest.TestCase):
    def setUp(self):
        with patch.object(sys, "path", list(sys.path)), patch.object(sys, "dont_write_bytecode", True):
            self.main = runpy.run_path(str(ROOT / "bin/mac-debloat"))["main"]

    def invoke(self, *args, build="26B118", **replacements):
        stdout = io.StringIO()
        with patch.dict(self.main.__globals__, current_build=lambda: build, security_status=lambda: NORMAL,
                        **replacements), patch("platform.machine", return_value="arm64"), \
                patch("platform.system", return_value="Darwin"), patch("os.getuid", return_value=502), \
                patch("os.geteuid", return_value=502), patch.object(sys, "argv", ["cli", *args]), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            code = self.main()
        return code, json.loads(stdout.getvalue())

    def test_secure_default_and_advanced_opt_in(self):
        for arguments, profile in (([], "secure"), (["--profile", "advanced"], "advanced")):
            _, status = self.invoke("compatibility", *arguments)
            self.assertEqual(status["profile"], profile)
            self.assertEqual("application" in status["operations"], profile == "advanced")
            self.assertFalse(status["executionAuthorized"])

    def test_unknown_build_never_probes_private_api(self):
        code, status = self.invoke("compatibility", build="26B119")
        self.assertEqual(code, 2)
        self.assertFalse(status["reviewedPlatform"])
        probe = Mock()
        with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
            self.invoke("preflight", build="26B119", preflight=probe)
        probe.assert_not_called()

    def test_compatibility_comparison_after_unreviewed_update(self):
        preflight, baseline, validate = Mock(), Mock(), Mock()
        code, report = self.invoke("compatibility", "--before", "/private/earlier", "--dry-run",
                                   build="26B119", preflight=preflight, baseline=baseline,
                                   validate_profiles=validate, boot_session_digest=lambda: "b" * 64,
                                   read_private=Mock(return_value=prior_report()))
        self.assertEqual(code, 2)
        self.assertIn("unreviewed-build-or-architecture", report["blockers"])
        self.assertTrue(report["comparison"]["bootSessionChanged"])
        self.assertTrue(report["comparison"]["buildChanged"])
        self.assertNotIn("bootSessionSHA256", report)
        self.assertFalse(report["executionAuthorized"])
        for probe in (preflight, baseline, validate):
            probe.assert_not_called()

    def test_same_or_unknown_session_cannot_confirm_reboot(self):
        for digest, expected in (("a" * 64, False), (None, None)):
            code, report = self.invoke("compatibility", "--before", "/private/earlier",
                                       boot_session_digest=lambda: digest,
                                       read_private=Mock(return_value=prior_report()))
            self.assertEqual(code, 2)
            self.assertIn("new-boot-session-unconfirmed", report["blockers"])
            self.assertIs(report["comparison"]["bootSessionChanged"], expected)
            self.assertNotIn("bootSessionSHA256", report)

    def test_only_explicit_output_includes_session_digest(self):
        emit = Mock(side_effect=lambda report, path: print(json.dumps(report)))
        digest = Mock(return_value="a" * 64)
        _, report = self.invoke("compatibility", boot_session_digest=digest)
        digest.assert_not_called()
        self.assertNotIn("bootSessionSHA256", report)
        _, report = self.invoke("compatibility", "--output", "report", boot_session_digest=digest, emit=emit)
        self.assertEqual(report["bootSessionSHA256"], "a" * 64)
        with self.assertRaises(SystemExit):
            self.invoke("compatibility", "--dry-run", "--output", "report", emit=emit)
        emit.assert_called_once()

    def test_no_implicit_execution_switches(self):
        for args in (("plan", "--profile", "auto"), ("cachedelete", "--apply"),
                     ("backup", "a", "b", "--sa", "/tmp/file"),
                     ("preflight", "--dry-run", "--output", "/tmp/file")):
            with self.assertRaises(SystemExit) as raised:
                self.invoke(*args)
            self.assertEqual(raised.exception.code, 2)

    def test_phase1_is_always_observational(self):
        phase = Mock(return_value={"dryRun": True, "blockers": ["incomplete"]})
        code, result = self.invoke("phase1", "--verify", "--destination", "/Volumes/SSD/phase1",
                                   "--restored-checkouts", "/private/sample", phase1=phase)
        self.assertEqual(code, 2)
        self.assertTrue(result["dryRun"])
        self.assertTrue(phase.call_args.kwargs["verify"])
        self.assertEqual(phase.call_args.kwargs["restored_checkouts"], Path("/private/sample"))
        for args in (("--verify",), ("--output", "report"), ("--apply",), ("--save", "backup"),
                     ("--restored-checkouts", "/private/sample")):
            with self.assertRaises(SystemExit):
                self.invoke("phase1", *args, phase1=phase)
        phase.assert_called_once()

    def test_subscription_history_has_no_write_options(self):
        history = Mock(return_value={"dryRun": True, "blockers": ["unverified"]})
        code, result = self.invoke("subscription-history", subscription_history=history)
        self.assertEqual(code, 2)
        self.assertTrue(result["dryRun"])
        for option in ("--save", "--output", "--prepare", "--apply"):
            with self.assertRaises(SystemExit):
                self.invoke("subscription-history", option, subscription_history=history)
        with self.assertRaisesRegex(RuntimeError, "Unreviewed"):
            self.invoke("subscription-history", build="new", subscription_history=history)
        history.assert_called_once()

    def test_dry_run_overrides_prepare(self):
        inspect = Mock(return_value={"blockers": ["live-execution-unavailable"]})
        code, _ = self.invoke("--dry-run", "withdraw", "a", "b", "/fixture", "--prepare",
                              inspect=inspect)
        self.assertEqual(code, 2)
        self.assertFalse(inspect.call_args.kwargs["prepare"])
        self.assertNotIn("transport", inspect.call_args.kwargs)

    @unittest.skipIf(os.getuid() == 0, "ordinary user")
    def test_dry_backup_no_side_effects(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(verified, "owned_inventory", return_value=DATA), \
                patch.object(verified, "probe", side_effect=[EXPORT, CONFIG]):
            path = Path(directory).resolve() / "new.uaf.json"
            result = verified.verify_subscription("fixture", ("subscriber", "voice"), path, dry_run=True)
            self.assertFalse(result["savedArchiveVerified"])
            self.assertEqual(list(path.parent.iterdir()), [])


class UpdateTests(unittest.TestCase):
    def test_session_digest_redacts_uuid_and_rejects_invalid_observations(self):
        raw = "12345678-1234-1234-1234-123456789ABC"
        with patch("inventory.security.observe", return_value=raw):
            digest = boot_session_digest()
            self.assertRegex(digest, "^[0-9a-f]{64}$")
        with patch("inventory.security.observe", return_value=raw.lower()):
            self.assertEqual(boot_session_digest(), digest)
        for value in (None, raw + "\nextra", "invalid", "00000000-0000-0000-0000-000000000000"):
            with patch("inventory.security.observe", return_value=value):
                self.assertIsNone(boot_session_digest())

    def test_security_comparison_always_recomputes_secure_requirements(self):
        before = prior_report(security=dict(NORMAL, sip="disabled", seal="broken"),
                              profile="advanced", blockers=[])
        after = prior_report(security=dict(NORMAL, seal="broken", amfi="unknown"), bootSessionSHA256="b" * 64)
        result = compare_compatibility(before, after)
        self.assertEqual(result["newSecureBlockers"], ["amfi"])
        self.assertEqual(result["clearedSecureBlockers"], ["sip"])
        self.assertEqual(result["currentSecureBlockers"], ["amfi", "seal"])
        self.assertTrue(result["profileChanged"])
        self.assertFalse(result["restorationVerified"])
        self.assertFalse(compare_compatibility(before, prior_report())["restorationVerified"])
        for invalid in (dict(security={}), dict(security=dict(NORMAL, sip=None)), dict(schemaVersion=True),
                        dict(reportType="baseline"), dict(bootSessionSHA256="invalid"),
                        dict(executionAuthorized=True), dict(releaseValidated=True)):
            with self.assertRaises(ValueError):
                compare_compatibility(prior_report(**invalid), after)

    def test_update_drift_advisory_only(self):
        sample = dict(schemaVersion=1, executionAuthorized=False, build="26B118", profile="secure",
                      security=NORMAL, assetSummary=dict(errors=0, bundles=3, allocatedBytes=100),
                      subscriptionSetSHA256="a"*64, bundleSetSHA256="b"*64, availableBytes=100,
                      subscriptionCount=1, userServiceCount=4)
        after = dict(sample, build="next", availableBytes=90, bundleSetSHA256="c"*64,
                     security=dict(NORMAL, seal="unknown"))
        report = compare_samples(sample, after)
        self.assertTrue(report["buildChanged"] and report["revalidationRequired"])
        self.assertTrue(report["bundleSetChanged"])
        self.assertEqual(report["availableBytesDelta"], -10)
        self.assertEqual(report["securityChanged"], ["seal"])
        with self.assertRaises(ValueError):
            compare_samples(dict(sample, availableBytes=True), after)
