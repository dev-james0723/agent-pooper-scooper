"""Recovery diagnostics exercise only fresh synthetic policy directories."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_pooper_scooper import autopilot as ap, cli


class RecoveryDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.old = self.root / "old-policy"
        self.new = self.root / "new-policy"
        ap.initialize(str(self.old), retention_seconds=86400)

    def fake_device_change(self):
        marker = self.old / "marker.json"
        x = json.loads(marker.read_text())
        for name in ("root", "runs", "lock"):
            x[name][0] += 123456
        marker.write_text(json.dumps(x))

    def test_healthy_registry_diagnostic(self):
        before = (self.old / "state.json").read_bytes()
        info = ap.diagnose(str(self.old))
        self.assertEqual(info["status"], "healthy")
        self.assertEqual(info["reason"], "identity_matches")
        self.assertFalse(info["fresh_replacement_possible"])
        self.assertEqual(before, (self.old / "state.json").read_bytes())
        self.assertFalse(ap.status(str(self.old))["enabled"])

    def test_device_only_empty_registry_safe_preparation(self):
        self.fake_device_change()
        before = {n: (self.old/n).read_bytes() for n in ("state.json", "marker.json", "lock")}
        info = ap.diagnose(str(self.old))
        self.assertEqual(info["reason"], "device_identity_changed_empty")
        self.assertTrue(info["fresh_replacement_possible"])
        self.assertFalse(info["cleanup_authorized"])
        with self.assertRaises(ap.AutopilotError):
            ap.status(str(self.old))
        result = ap.prepare_empty_recovery(str(self.old), str(self.new))
        self.assertEqual(result["status"], "replacement_prepared_disabled")
        self.assertFalse(result["enabled"])
        self.assertFalse(ap.status(str(self.new))["enabled"])
        self.assertEqual(ap.status(str(self.new))["retention_seconds"], 86400)
        for n, data in before.items():
            self.assertEqual((self.old/n).read_bytes(), data)
        with self.assertRaises(Exception):
            ap.prepare_empty_recovery(str(self.old), str(self.new))

    def test_enabled_old_policy_never_transfers_authority(self):
        ap.set_enabled(str(self.old), True)
        self.fake_device_change()
        old_bytes = (self.old / "state.json").read_bytes()
        result = ap.prepare_empty_recovery(str(self.old), str(self.new))
        self.assertFalse(result["enabled"])
        self.assertFalse(result["cleanup_authorized"])
        self.assertFalse(result["scheduler_changed"])
        self.assertEqual((self.old / "state.json").read_bytes(), old_bytes)
        self.assertTrue(json.loads(old_bytes)["enabled"])

    def test_nested_replacement_refused_without_modifying_source(self):
        self.fake_device_change()
        nested = self.old / "new"
        with self.assertRaises(ap.AutopilotError):
            ap.prepare_empty_recovery(str(self.old), str(nested))
        self.assertFalse(nested.exists())
        self.assertTrue(ap.diagnose(str(self.old))["fresh_replacement_possible"])

    def test_nonempty_runs_directory_never_suggests_replacement(self):
        self.fake_device_change()
        kept = self.old / "runs" / "keep"
        kept.write_bytes(b"original evidence")
        info = ap.diagnose(str(self.old))
        self.assertEqual(info["status"], "blocked")
        self.assertFalse(info["fresh_replacement_possible"])
        with self.assertRaises(ap.AutopilotError):
            ap.prepare_empty_recovery(str(self.old), str(self.new))
        self.assertEqual(kept.read_bytes(), b"original evidence")
        self.assertFalse(self.new.exists())

    def test_changed_inode_and_unknown_entries_block(self):
        self.fake_device_change()
        p = self.old / "marker.json"
        m = json.loads(p.read_text())
        m["runs"][1] += 1
        p.write_text(json.dumps(m))
        self.assertFalse(ap.diagnose(str(self.old))["fresh_replacement_possible"])
        extra = self.old / "stage-unknown"
        extra.write_bytes(b"pending evidence")
        self.assertEqual(ap.diagnose(str(self.old))["status"], "blocked")
        self.assertEqual(extra.read_bytes(), b"pending evidence")

    def test_busy_and_symlink_never_authorize_recovery(self):
        with (self.old / "lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(ap.diagnose(str(self.old))["status"], "busy")
        alias = self.root / "alias"
        alias.symlink_to(self.old)
        self.assertEqual(ap.diagnose(str(alias))["status"], "blocked")
        self.assertFalse(ap.diagnose(str(alias))["cleanup_authorized"])

    def test_cli_reports_structured_reason_without_private_path(self):
        self.fake_device_change()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["autopilot","diagnose","--state-dir",str(self.old)])
        self.assertEqual(code, 1)
        info = json.loads(out.getvalue())
        self.assertEqual(info["reason"], "device_identity_changed_empty")
        self.assertNotIn(str(self.old), out.getvalue())


if __name__ == "__main__":
    unittest.main()
