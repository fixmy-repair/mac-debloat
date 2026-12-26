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
from subscriptions import verified
from test_verified import DATA, CONFIG, EXPORT
from test_profiles import NORMAL, ROOT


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
                                   phase1=phase)
        self.assertEqual(code, 2)
        self.assertTrue(result["dryRun"])
        self.assertTrue(phase.call_args.kwargs["verify"])
        for args in (("--verify",), ("--output", "report"), ("--apply",), ("--save", "backup")):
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
