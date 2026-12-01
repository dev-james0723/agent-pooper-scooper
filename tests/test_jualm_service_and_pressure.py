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

    def test_multivolume_external_ssd_never_masks_internal_boot_volume_pressure_and_zero_restart_enroll(self):
        gib = 1024 ** 3
        r_ext = self.broker.grant_root(str(self.ext_root), label="ext4tb", is_external=True, max_task_bytes=2 * gib)
        self.broker.run_root_canary(r_ext["root_id"])
        self.broker.configure_pressure_policy(target_free_bytes=500 * gib, hysteresis_bytes=25 * gib)

        def fake_usage(path):
            if str(path).startswith(str(self.ext_root)):
                return {"device": 2, "free_bytes": 1065 * gib, "total_bytes": 4000 * gib}
            return {"device": 1, "free_bytes": 87 * gib, "total_bytes": 2000 * gib}

        with mock.patch.object(disk, "volume_usage", side_effect=fake_usage):
            pres = self.broker.evaluate_pressure()
            self.assertEqual(pres["mode"], "pressure_elevated")
            self.assertEqual(pres["free_bytes"], 87 * gib)
            self.assertTrue(pres["external_ssd_available"])
            self.assertTrue(pres["optional_captures_throttled"])
            self.assertFalse(pres["safety_gates_weakened"])

            # Existing already-running session auto-enrolls on first post_tool without forced restart,
            # routing scratch onto the verified external SSD root under elevated internal pressure.
            self.broker.enqueue_hook_event(
                {
                    "kind": "post_tool",
                    "session_id": "live-existing-session-01",
                    "task_id": "task-live-existing-session-01",
                    "producer_id": "antigravity-agent",
                    "provider": "antigravity",
                    "event_id": "ev-live-existing-01",
                }
            )
            drain_res = self.broker.drain_event_queue()
            self.assertEqual(drain_res["processed_events"], 1)
            sess = self.broker.get_session("live-existing-session-01")
            self.assertEqual(sess["root_id"], r_ext["root_id"])
            self.assertTrue(Path(sess["scratch_dir"]).is_dir())
            self.assertTrue((Path(sess["scratch_dir"]) / "browser" / "downloads").is_dir())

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

    def test_security_hardening_invariants_p1_to_p3(self):
        from agent_pooper_scooper import agent_hook
        from tools import install_agent_hooks

        gib = 1024 ** 3
        r_ext = self.broker.grant_root(str(self.ext_root), label="ext4tb", is_external=True, max_task_bytes=2 * gib)
        self.broker.run_root_canary(r_ext["root_id"])
        self.broker.configure_pressure_policy(target_free_bytes=500 * gib, hysteresis_bytes=25 * gib)

        # P2-1: Partial statvfs failure on state_dir fails closed to unknown_volume_conservative (never masked by 4TB SSD)
        def fail_boot_usage(path):
            if str(path).startswith(str(self.ext_root)):
                return {"device": 2, "free_bytes": 1065 * gib, "total_bytes": 4000 * gib}
            raise OSError("boot_statvfs_failed")

        with mock.patch.object(disk, "volume_usage", side_effect=fail_boot_usage):
            p_fail = self.broker.evaluate_pressure()
            self.assertEqual(p_fail["mode"], "unknown_volume_conservative")
            self.assertIsNone(p_fail["free_bytes"])
            self.assertTrue(p_fail["optional_captures_throttled"])

        # P2-1: probe_path does not mutate persisted global hysteresis state
        with mock.patch.object(disk, "volume_usage", return_value={"device": 1, "free_bytes": 450 * gib, "total_bytes": 2000 * gib}):
            self.assertEqual(self.broker.evaluate_pressure()["mode"], "pressure_elevated")
        with mock.patch.object(disk, "volume_usage", return_value={"device": 2, "free_bytes": 900 * gib, "total_bytes": 4000 * gib}):
            p_probe = self.broker.evaluate_pressure(probe_path=str(self.ext_root))
            self.assertEqual(p_probe["mode"], "normal")
        with mock.patch.object(disk, "volume_usage", return_value={"device": 1, "free_bytes": 510 * gib, "total_bytes": 2000 * gib}):
            # Still inside 500+25 GiB hysteresis band because probe_path did not overwrite mode!
            self.assertEqual(self.broker.evaluate_pressure()["mode"], "pressure_elevated")

        # P1-2: -anon fallback never allocates shared session, enqueues events, or leaks receipts across threads
        with self.assertRaises(jualm.JualmError):
            self.broker.allocate_task_scratch(
                task_id="task-codex-anon", session_id="codex-anon", producer_id="codex-agent", provider="codex"
            )
        r_anon = agent_hook.handle_hook_event(
            {"hook_event_name": "SessionStart", "source": "startup"},
            provider="codex",
            state_dir=str(self.broker.state_dir),
            spawn_background=False,
        )
        self.assertIn("hookSpecificOutput", r_anon)
        with self.assertRaises(jualm.JualmError):
            self.broker.get_session("codex-anon")
        # CamelCase sessionId works cleanly
        agent_hook.handle_hook_event(
            {"hookEventName": "SessionStart", "source": "startup", "sessionId": "camel-sess-1"},
            provider="antigravity",
            state_dir=str(self.broker.state_dir),
            spawn_background=False,
        )
        self.assertEqual(self.broker.get_session("camel-sess-1")["session_id"], "camel-sess-1")

        # P2-2: Reject .jualm-root.json, .quarantine, foreign-session scratch, cross-producer ref release, & mismatched checkpoint
        s_a = self.broker.allocate_task_scratch(task_id="t-a", session_id="s-a", producer_id="prod-a", provider="claude")
        s_b = self.broker.allocate_task_scratch(task_id="t-b", session_id="s-b", producer_id="prod-b", provider="claude")
        f_b = Path(s_b["scratch_dir"]) / "secret.bin"
        f_b.write_bytes(b"b-only")
        for forbidden_path in (
            Path(self.ext_root) / ".jualm-root.json",
            Path(self.ext_root) / ".quarantine" / "fake.bin",
            f_b,
        ):
            with self.assertRaises(jualm.JualmError):
                self.broker.publish_event(
                    event_type="register",
                    event_id="bad-" + forbidden_path.name,
                    producer_id="prod-a",
                    task_id="t-a",
                    session_id="s-a",
                    provider="claude",
                    path=str(forbidden_path),
                    role="scratch",
                )

        f_a = Path(s_a["scratch_dir"]) / "work.bin"
        f_a.write_bytes(b"a-data")
        aid_a = self.broker.publish_event(
            event_type="register",
            event_id="reg-a",
            producer_id="prod-a",
            task_id="t-a",
            session_id="s-a",
            provider="claude",
            path=str(f_a),
            role="scratch",
            regeneration_ref="regen:a",
        )["artifact_id"]
        ref_id = self.broker.publish_event(
            event_type="future_ref_add",
            event_id="ref-add-b",
            producer_id="prod-b",
            task_id="t-b",
            session_id="s-b",
            provider="claude",
            artifact_id=aid_a,
        )["ref_id"]
        with self.assertRaises(jualm.JualmError):
            self.broker.publish_event(
                event_type="release",
                event_id="rel-wrong-maker",
                producer_id="prod-a",
                task_id="t-a",
                session_id="s-a",
                provider="claude",
                ref_id=ref_id,
            )
        with self.assertRaises(jualm.JualmError):
            self.broker.publish_event(
                event_type="checkpoint_verified",
                event_id="chk-wrong-sess",
                producer_id="prod-b",
                task_id="t-b",
                session_id="s-b",
                provider="claude",
                artifact_id=aid_a,
            )

        # P2-3: Transient lock timeout retains queued event instead of dropping it
        self.broker.enqueue_hook_event(
            {
                "kind": "checkpoint",
                "session_id": "s-a",
                "task_id": "t-a",
                "producer_id": "prod-a",
                "provider": "claude",
                "event_id": "ev-timeout-retain",
            }
        )
        qdir = Path(self.broker.state_dir) / "queue"
        self.assertEqual(len(list(qdir.glob("*.json"))), 1)
        with mock.patch.object(self.broker, "scan_session_scratch", side_effect=jualm.JualmError("broker_flock_timeout")):
            self.broker.drain_event_queue()
        self.assertEqual(len(list(qdir.glob("*.json"))), 1)
        self.broker.drain_event_queue()
        self.assertEqual(len(list(qdir.glob("*.json"))), 0)

        # P3-1: Outbox hint keys do not collide across distinct session IDs & receipt basenames are sanitized
        self.assertNotEqual(jualm._outbox_hint_name("sess:1"), jualm._outbox_hint_name("sess@1"))
        fmt = jualm.format_gc_receipt(
            {
                "status": "ACTIVE_REMOVED",
                "producer_id": "ag-agent",
                "generated": {"count": 1, "logical_bytes": 1024, "allocated_bytes": 4096},
                "verified_removed": {"count": 1, "logical_bytes": 1024},
                "retained": {"count": 0, "logical_bytes": 0, "by_reason": {}},
                "unknown": {"count": 0, "bytes": 0},
                "capacity": {"free_delta_bytes": 4096},
                "receipt_id": "rcpt_test",
                "sample_basenames": ["evil```break\ninject.tmp (scratch)"],
            }
        )
        self.assertNotIn("```", fmt)
        self.assertNotIn("\n", fmt)

        # P2-3: Antigravity plugin installer uses lock + CAS and produces backup
        fake_home = self.tmp / "fake-home"
        fake_home.mkdir(mode=0o700)
        (fake_home / ".gemini").mkdir(mode=0o700)
        res1 = install_agent_hooks.install(fake_home, "antigravity", sys.executable, state_dir=str(self.broker.state_dir))
        self.assertEqual(res1["status"], "configured")
        res2 = install_agent_hooks.install(fake_home, "antigravity", sys.executable, state_dir=str(self.broker.state_dir))
        self.assertEqual(res2["status"], "unchanged")

    def test_apfs_external_ssd_reboot_st_dev_reconcile_preserves_pressure_and_gc_and_rejects_tamper(self):
        gib = 1024 ** 3
        r_ext = self.broker.grant_root(str(self.ext_root), label="ext4tb", is_external=True, max_task_bytes=2 * gib)
        self.broker.run_root_canary(r_ext["root_id"])
        self.broker.configure_pressure_policy(target_free_bytes=500 * gib, hysteresis_bytes=25 * gib)

        alloc = self.broker.allocate_task_scratch(
            task_id="t-reb", session_id="s-reb", producer_id="prod-reb", provider="antigravity"
        )
        disp = Path(alloc["scratch_dir"]) / "pre-reboot-scratch.bin"
        disp.write_bytes(b"pre-reboot-disposable-payload" * 16)
        aid = self.broker.publish_event(
            event_type="register",
            event_id="reb-reg",
            producer_id="prod-reb",
            task_id="t-reb",
            session_id="s-reb",
            provider="antigravity",
            path=str(disp),
            role="scratch",
            regeneration_ref="regen:reboot",
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal",
            event_id="reb-seal",
            producer_id="prod-reb",
            task_id="t-reb",
            session_id="s-reb",
            provider="antigravity",
            artifact_id=aid,
        )
        self.broker.publish_event(
            event_type="checkpoint_verified",
            event_id="reb-chk",
            producer_id="prod-reb",
            task_id="t-reb",
            session_id="s-reb",
            provider="antigravity",
            artifact_id=aid,
        )

        # Simulate pre-reboot st_dev=16777242 vs current post-reboot st_dev on external SSD while ino + .jualm-root.json match
        with self.broker._tx() as conn:
            conn.execute(
                "UPDATE roots SET dev=dev-1, volume_id='apfs:[16777242, 26]' WHERE root_id=?",
                (r_ext["root_id"],),
            )
            conn.execute(
                "UPDATE artifacts SET dev=dev-1, volume_id='apfs:[16777242, 26]' WHERE artifact_id=?",
                (aid,),
            )

        def fake_usage(path):
            if str(path).startswith(str(self.ext_root)):
                return {"device": 2, "free_bytes": 1065 * gib, "total_bytes": 4000 * gib}
            return {"device": 1, "free_bytes": 120 * gib, "total_bytes": 2000 * gib}

        with mock.patch.object(disk, "volume_usage", side_effect=fake_usage):
            pres = self.broker.evaluate_pressure()
            self.assertEqual(pres["mode"], "pressure_elevated")
            self.assertTrue(pres["external_ssd_available"])
            sw = self.broker.sweep(trigger="post_reboot_sweep", session_id="s-reb")
            self.assertEqual(sw["removed_count"], 1)
            self.assertFalse(disp.exists())

        # Tampered root (wrong ino) MUST NOT reconcile and MUST fail closed!
        with self.broker._tx() as conn:
            conn.execute(
                "UPDATE roots SET dev=dev-1, ino=ino+999 WHERE root_id=?",
                (r_ext["root_id"],),
            )
        with mock.patch.object(disk, "volume_usage", side_effect=fake_usage):
            pres_tamper = self.broker.evaluate_pressure()
            self.assertEqual(pres_tamper["mode"], "unknown_volume_conservative")
            self.assertFalse(pres_tamper["external_ssd_available"])

    def test_large_unknown_keep_backlog_never_starves_sealed_disposable_sweep_and_receipt_totals(self):
        alloc = self.broker.allocate_task_scratch(
            task_id="t-starve", session_id="s-starve", producer_id="prod-starve", provider="codex"
        )
        sdir = Path(alloc["scratch_dir"])
        root_id = alloc["root_id"]
        # Seed 2500 older unknown KEEP rows and 300 older unsealed REGISTERED disposable rows
        # BEFORE inserting a fresh SEALED+checkpoint_verified scratch file, plus verify SQL indexes exist.
        with self.broker._tx() as conn:
            rrow = conn.execute("SELECT volume_id, owner_uid FROM roots WHERE root_id=?", (root_id,)).fetchone()
            vol_id = rrow["volume_id"]
            owner_uid = rrow["owner_uid"]
            unknown_rows = [
                (
                    f"art_unk_{i:04d}",
                    1,
                    owner_uid,
                    root_id,
                    vol_id,
                    "t-starve",
                    "s-starve",
                    "s-starve",
                    "auto:codex",
                    "codex",
                    "unknown",
                    f"tasks/s-starve/unk_{i:04d}.dat",
                    f"unk_{i:04d}.dat",
                    1,
                    100000 + i,
                    "regular",
                    128,
                    1000,
                    1000,
                    "0" * 64,
                    1,
                    1,
                    128,
                    4096,
                    "private",
                    "",
                    "",
                    0,
                    0,
                    1,
                    "KEEP",
                    "unobserved_unregistered",
                    None,
                    "2026-01-01T00:00:00.000000Z",
                    "2026-01-01T00:00:00.000000Z",
                )
                for i in range(2500)
            ]
            conn.executemany(
                "INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                unknown_rows,
            )
            reg_rows = [
                (
                    f"art_reg_{i:04d}",
                    1,
                    owner_uid,
                    root_id,
                    vol_id,
                    "t-starve",
                    "s-starve",
                    "s-starve",
                    "prod-starve",
                    "codex",
                    "scratch",
                    f"tasks/s-starve/reg_{i:04d}.tmp",
                    f"reg_{i:04d}.tmp",
                    1,
                    200000 + i,
                    "regular",
                    256,
                    1000,
                    1000,
                    "1" * 64,
                    1,
                    1,
                    256,
                    4096,
                    "private",
                    "regen:unsealed",
                    "",
                    0,
                    0,
                    1,
                    "REGISTERED",
                    "",
                    None,
                    "2026-01-01T00:01:00.000000Z",
                    "2026-01-01T00:01:00.000000Z",
                )
                for i in range(300)
            ]
            conn.executemany(
                "INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                reg_rows,
            )
            idx_names = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
            }
            self.assertIn("idx_artifacts_sweep", idx_names)
            self.assertIn("idx_receipts_created_at", idx_names)
            # Simulate upgrading a pre-index DB by dropping sentinel index
            conn.execute("DROP INDEX idx_receipts_created_at")

        # Now create a newer SEALED + checkpoint_verified scratch artifact (latest updated_at)
        target = sdir / "fresh-sealed-target.tmp"
        target.write_bytes(b"fresh-disposable-bytes-" * 32)
        aid = self.broker.publish_event(
            event_type="register",
            event_id="starve-reg-target",
            producer_id="prod-starve",
            task_id="t-starve",
            session_id="s-starve",
            provider="codex",
            path=str(target),
            role="scratch",
            regeneration_ref="regen:fresh-target",
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal",
            event_id="starve-seal-target",
            producer_id="prod-starve",
            task_id="t-starve",
            session_id="s-starve",
            provider="codex",
            artifact_id=aid,
        )
        self.broker.publish_event(
            event_type="checkpoint_verified",
            event_id="starve-chk-target",
            producer_id="prod-starve",
            task_id="t-starve",
            session_id="s-starve",
            provider="codex",
            artifact_id=aid,
        )

        fresh_broker = jualm.JualmBroker(str(self.jualm_dir))
        sw = fresh_broker.sweep(trigger="starvation_regression", max_seconds=0.5)
        self.assertEqual(sw["removed_count"], 1)
        self.assertFalse(target.exists())
        self.assertEqual(sw["unknown"]["count"], 2500)
        self.assertEqual(sw["retained"]["by_reason"].get("role_unknown"), 2500)
        self.assertEqual(sw["retained"]["by_reason"].get("unsealed"), 300)
        self.assertEqual(sw["retained"]["count"], 300)
        self.assertLess(sw["elapsed_ms"], 500.0)
        with fresh_broker._tx() as conn:
            rebuilt = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_receipts_created_at'"
            ).fetchone()
            self.assertIsNotNone(rebuilt)

    def test_sweep_never_deletes_keep_reregistered_rewritten_or_interrupted_reserved(self):
        alloc = self.broker.allocate_task_scratch(
            task_id="t-guard", session_id="s-guard", producer_id="prod-guard", provider="codex"
        )
        sdir = Path(alloc["scratch_dir"])

        # 1. Restored-from-quarantine KEEP artifact must survive subsequent sweeps
        qf = sdir / "restored-keep.tmp"
        qf.write_bytes(b"restored-payload")
        aid_q = self.broker.publish_event(
            event_type="register",
            event_id="g-reg-q",
            producer_id="prod-guard",
            task_id="t-guard",
            session_id="s-guard",
            provider="codex",
            path=str(qf),
            role="scratch",
            regeneration_ref="regen:guard-q",
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal", event_id="g-seal-q", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_q
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="g-chk-q", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_q
        )
        self.broker.sweep(trigger="g_quar", mode="quarantine", session_id="s-guard")
        self.broker.restore_quarantined(aid_q)
        sw_restored = self.broker.sweep(trigger="g_after_restore", session_id="s-guard")
        self.assertEqual(sw_restored["removed_count"], 0)
        self.assertTrue(qf.exists())
        self.assertEqual(sw_restored["retained"]["by_reason"].get("restored_from_quarantine"), 1)

        # 2. Re-registering or write_open on a previously sealed+checkpointed file resets sealed_at & checkpoint_verified
        rr = sdir / "reregister.tmp"
        rr.write_bytes(b"v1-bytes")
        aid_rr = self.broker.publish_event(
            event_type="register", event_id="g-reg-rr1", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex",
            path=str(rr), role="scratch", regeneration_ref="regen:rr"
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal", event_id="g-seal-rr1", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_rr
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="g-chk-rr1", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_rr
        )
        rr.write_bytes(b"v2-unsealed-rewrite")
        self.broker.publish_event(
            event_type="register", event_id="g-reg-rr2", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex",
            path=str(rr), role="scratch", regeneration_ref="regen:rr2"
        )
        art_rr = self.broker.get_artifact(aid_rr)
        self.assertEqual(art_rr["state"], "REGISTERED")
        self.assertIsNone(art_rr["sealed_at"])
        self.assertEqual(art_rr["checkpoint_verified"], 0)

        wfile = sdir / "reopened.tmp"
        wfile.write_bytes(b"w1")
        aid_w = self.broker.publish_event(
            event_type="register", event_id="g-reg-w1", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex",
            path=str(wfile), role="scratch", regeneration_ref="regen:w"
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal", event_id="g-seal-w1", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_w
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="g-chk-w1", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_w
        )
        wlease = self.broker.publish_event(
            event_type="write_open", event_id="g-wopen-w2", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_w
        )["lease_id"]
        wfile.write_bytes(b"w2-edited")
        self.broker.publish_event(
            event_type="release", event_id="g-wrel-w2", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", lease_id=wlease
        )
        self.broker.publish_event(
            event_type="seal", event_id="g-seal-w2", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_w
        )
        sw_rw = self.broker.sweep(trigger="g_after_rewrite", session_id="s-guard")
        self.assertEqual(sw_rw["removed_count"], 0)
        self.assertTrue(rr.exists())
        self.assertTrue(wfile.exists())
        self.assertEqual(sw_rw["retained"]["by_reason"].get("checkpoint_unverified"), 1)
        self.assertEqual(sw_rw["retained"]["by_reason"].get("unsealed"), 1)

        # 3. Interrupted RESERVED / open ops intent must NOT be blindly retried by sweep before reconcile_incomplete_ops()
        cf = sdir / "interrupted-reserved.tmp"
        cf.write_bytes(b"interrupted-bytes")
        aid_c = self.broker.publish_event(
            event_type="register", event_id="g-reg-c", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex",
            path=str(cf), role="scratch", regeneration_ref="regen:c"
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal", event_id="g-seal-c", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_c
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="g-chk-c", producer_id="prod-guard",
            task_id="t-guard", session_id="s-guard", provider="codex", artifact_id=aid_c
        )
        with self.broker._tx() as conn:
            conn.execute("UPDATE artifacts SET state='RESERVED', version=version+1 WHERE artifact_id=?", (aid_c,))
            conn.execute(
                "INSERT INTO ops VALUES('op_interrupt_1',?,'unlink',2,1,'{}','','intent','2026-01-01T00:00:00Z',NULL)",
                (aid_c,),
            )
        sw_res = self.broker.sweep(trigger="g_reserved_hold", session_id="s-guard")
        self.assertEqual(sw_res["removed_count"], 0)
        self.assertTrue(cf.exists())
        self.assertEqual(sw_res["retained"]["by_reason"].get("pending_op_reconcile_required"), 1)
        rec = self.broker.reconcile_incomplete_ops()
        self.assertGreaterEqual(rec["reconciled_ops"], 1)
        self.assertEqual(self.broker.get_artifact(aid_c)["state"], "KEEP")
        self.assertEqual(self.broker.get_artifact(aid_c)["keep_reason"], "reconciled_present_retained")
        sw_post_rec = self.broker.sweep(trigger="g_post_reconcile", session_id="s-guard")
        self.assertEqual(sw_post_rec["removed_count"], 0)
        self.assertTrue(cf.exists())
        self.assertEqual(sw_post_rec["retained"]["by_reason"].get("reconciled_present_retained"), 1)


if __name__ == "__main__":
    unittest.main()
