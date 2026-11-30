"""Tests for T4 continuous autopilot maintenance intervals, 500GB+25GB pressure hysteresis, and reboot cutover."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import shutil
import tempfile
import time
import unittest
from unittest import mock
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_pooper_scooper import __version__, autopilot, disk, jualm
from tools import install_autopilot


class JualmServiceAndPressureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aps-t4-svc-")).resolve()
        self.ap_dir = self.tmp / "autopilot"
        self.jualm_dir = self.tmp / "jualm"
        self.local_root = self.tmp / "local-scratch"
        self.local_root.mkdir(mode=0o700)
        self.ext_root = self.tmp / "ext-scratch"
        self.ext_root.mkdir(mode=0o700)

        autopilot.initialize(str(self.ap_dir), retention_seconds=86400, enabled=True)
        self.broker = jualm.JualmBroker.initialize(str(self.jualm_dir))
        r1 = self.broker.grant_root(str(self.local_root), label="local", is_external=False, max_task_bytes=512 * 1024 * 1024)
        self.broker.run_root_canary(r1["root_id"])

    def tearDown(self):
        self.broker.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_autopilot_tick_drives_event_drain_5m_sweep_30m_orphan_and_24h_audit(self):
        alloc = self.broker.allocate_task_scratch(
            task_id="t-svc", session_id="s-svc", producer_id="p-svc", provider="claude"
        )
        f1 = Path(alloc["scratch_dir"]) / "sweep-me.tmp"
        f1.write_bytes(b"disposable-bytes-" * 64)
        aid = self.broker.publish_event(
            event_type="register",
            event_id="svc-reg-1",
            producer_id="p-svc",
            task_id="t-svc",
            session_id="s-svc",
            provider="claude",
            path=str(f1),
            role="scratch",
            regeneration_ref="regen:svc",
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal",
            event_id="svc-seal-1",
            producer_id="p-svc",
            task_id="t-svc",
            session_id="s-svc",
            provider="claude",
            artifact_id=aid,
        )
        # Enqueue checkpoint event into async queue
        self.broker.enqueue_hook_event(
            {
                "kind": "checkpoint",
                "session_id": "s-svc",
                "task_id": "t-svc",
                "producer_id": "p-svc",
                "provider": "claude",
                "event_id": "svc-q-chk",
            }
        )

        # Disabled autopilot does not run JUALM sweep
        autopilot.set_enabled(str(self.ap_dir), False)
        res_disabled = autopilot.tick(str(self.ap_dir))
        self.assertTrue(f1.exists())
        self.assertNotIn(str(self.tmp), json.dumps(res_disabled))

        # Enabled autopilot drains queue + executes due 5m/30m/24h maintenance without leaking private paths
        autopilot.set_enabled(str(self.ap_dir), True)
        res_enabled = autopilot.tick(str(self.ap_dir))
        self.assertFalse(f1.exists())
        self.assertIn("jualm", res_enabled)
        self.assertTrue(res_enabled["jualm"]["sweep_ran"] or res_enabled["jualm"]["queue_sweeps"] >= 1)
        self.assertTrue(res_enabled["jualm"]["orphan_reconcile_ran"])
        self.assertTrue(res_enabled["jualm"]["daily_audit_ran"])
        self.assertNotIn(str(self.tmp), json.dumps(res_enabled))

        # Immediate subsequent tick (< 5m) skips periodic 5m/30m/24h passes while still draining queue
        res_soon = self.broker.run_background_maintenance(now=time.time() + 30)
        self.assertFalse(res_soon["sweep_ran"])
        self.assertFalse(res_soon["orphan_reconcile_ran"])
        self.assertFalse(res_soon["daily_audit_ran"])

        # After 301s -> 5m sweep runs, 30m orphan does not
        res_5m = self.broker.run_background_maintenance(now=time.time() + 305)
        self.assertTrue(res_5m["sweep_ran"])
        self.assertFalse(res_5m["orphan_reconcile_ran"])

    def test_500gb_pressure_policy_with_25gb_hysteresis_never_weakens_safety(self):
        gib = 1024 ** 3
        self.broker.configure_pressure_policy(target_free_bytes=500 * gib, hysteresis_bytes=25 * gib)

        # Create an unsealed file to prove emergency disk pressure NEVER deletes unsealed/protected data
        alloc = self.broker.allocate_task_scratch(
            task_id="t-pres", session_id="s-pres", producer_id="p-pres", provider="codex"
        )
        protected_unsealed = Path(alloc["scratch_dir"]) / "unsealed-active.dat"
        protected_unsealed.write_bytes(b"active-work")
        self.broker.publish_event(
            event_type="register",
            event_id="pres-reg",
            producer_id="p-pres",
            task_id="t-pres",
            session_id="s-pres",
            provider="codex",
            path=str(protected_unsealed),
            role="scratch",
        )

        # 1. Free = 450 GiB (< 475 GiB) -> enters pressure_elevated
        with mock.patch.object(disk, "volume_usage", return_value={"device": 1, "free_bytes": 450 * gib, "total_bytes": 2000 * gib}):
            p1 = self.broker.evaluate_pressure()
            self.assertEqual(p1["mode"], "pressure_elevated")
            self.assertTrue(p1["optional_captures_throttled"])
            self.assertFalse(p1["safety_gates_weakened"])
            # Local scratch allocation tightens budget by 50% when external SSD not yet enrolled
            alloc_tight = self.broker.allocate_task_scratch(
                task_id="t-tight", session_id="s-tight", producer_id="p-pres", provider="codex"
            )
            self.assertEqual(alloc_tight["budget_bytes"], 256 * 1024 * 1024)
            # Sweep under severe pressure still keeps unsealed active file!
            self.broker.sweep(trigger="emergency_pressure")
            self.assertTrue(protected_unsealed.exists())

        # 2. Free = 510 GiB (inside hysteresis < 525 GiB) -> remains pressure_elevated
        with mock.patch.object(disk, "volume_usage", return_value={"device": 1, "free_bytes": 510 * gib, "total_bytes": 2000 * gib}):
            p2 = self.broker.evaluate_pressure()
            self.assertEqual(p2["mode"], "pressure_elevated")

        # 3. Free = 530 GiB (>= 525 GiB) -> recovers to normal
        with mock.patch.object(disk, "volume_usage", return_value={"device": 1, "free_bytes": 530 * gib, "total_bytes": 2000 * gib}):
            p3 = self.broker.evaluate_pressure()
            self.assertEqual(p3["mode"], "normal")
            self.assertFalse(p3["optional_captures_throttled"])

    def test_reboot_st_dev_empty_registry_cutover_and_plist_replace(self):
        reboot_dir = self.tmp / "reboot-autopilot"
        archive_dir = self.tmp / "reboot-autopilot-archived"
        autopilot.initialize(str(reboot_dir), retention_seconds=86400, enabled=True)

        # Simulate APFS reboot st_dev change on empty registry
        marker_path = reboot_dir / "marker.json"
        m = json.loads(marker_path.read_text())
        for k in ("root", "runs", "lock"):
            m[k][0] += 2
        marker_path.write_text(json.dumps(m))

        diag = autopilot.diagnose(str(reboot_dir))
        self.assertEqual(diag["reason"], "device_identity_changed_empty")

        cut = autopilot.cutover_empty_recovery(str(reboot_dir), str(archive_dir), enable=True)
        self.assertEqual(cut["status"], "cutover_completed")
        self.assertTrue(archive_dir.is_dir())
        self.assertEqual(autopilot.diagnose(str(reboot_dir))["status"], "healthy")
        self.assertTrue(autopilot.status(str(reboot_dir))["enabled"])
        tick_res = autopilot.tick(str(reboot_dir))
        self.assertIsNotNone(tick_res["last_tick"])

        # Verify install_autopilot replace_existing upgrades old plist cleanly with backup
        agents = self.tmp / "LaunchAgents"
        agents.mkdir(mode=0o700)
        old_plist = agents / (install_autopilot.LABEL + ".plist")
        old_plist.write_bytes(plistlib.dumps({"Label": install_autopilot.LABEL, "APSVersion": "0.1.0"}))
        old_plist.chmod(0o600)
        exe = self.tmp / "aps"
        exe.write_text(f'#!/bin/sh\nprintf "aps {__version__}\\n"\n')
        exe.chmod(0o700)
        up = install_autopilot.install(
            str(exe), str(reboot_dir), str(agents), no_start=True, replace_existing=True
        )
        self.assertEqual(up["status"], "replaced")


if __name__ == "__main__":
    unittest.main()
