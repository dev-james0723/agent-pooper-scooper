"""Paused background entry points must not touch managed-root filesystems."""
from __future__ import annotations

from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from agent_pooper_scooper import agent_hook, jualm


class JualmPausedMaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="jualm-paused-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.broker = jualm.JualmBroker.initialize(str(self.root / "state"))
        self.addCleanup(self.broker.close)
        root = self.broker.grant_root(str(self.root / "scratch"), label="fixture")
        self.broker.run_root_canary(root["root_id"])

    def metadata(self):
        with self.broker._tx() as conn:
            return {
                table: [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY rowid")]
                for table in ("policies", "roots", "sessions", "artifacts", "leases", "ops")
            }

    def queue_snapshot(self):
        return {
            path.name: (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
            for path in (self.root / "state" / "queue").glob("*.json")
        }

    def sealed_artifact(self, session_id, *, expired_reader=False):
        common = dict(task_id="task-" + session_id, session_id=session_id,
                      producer_id="producer-" + session_id, provider="claude")
        allocation = self.broker.allocate_task_scratch(**common)
        target = Path(allocation["scratch_dir"]) / "disposable.tmp"
        target.write_bytes(session_id.encode())
        aid = self.broker.publish_event(
            event_type="register", event_id="register-" + session_id,
            path=str(target), role="scratch", regeneration_ref="regen:fixture", **common,
        )["artifact_id"]
        if expired_reader:
            self.broker.publish_event(
                event_type="reader_acquire", event_id="reader-" + session_id,
                artifact_id=aid, ttl_seconds=1, **common,
            )
            with self.broker._tx() as conn:
                conn.execute("UPDATE leases SET expires_at=0 WHERE artifact_id=?", (aid,))
        self.broker.publish_event(
            event_type="seal", event_id="seal-" + session_id, artifact_id=aid, **common,
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="checkpoint-" + session_id, **common,
        )
        return target, aid

    def reject_root_probes(self, stack):
        probes = [
            stack.enter_context(mock.patch.object(
                self.broker, "_reconcile_reboot_mount_identities",
                side_effect=AssertionError("paused root reconciliation"),
            )),
            stack.enter_context(mock.patch.object(
                jualm, "_open_root_nofollow",
                side_effect=AssertionError("paused root open could block"),
            )),
            stack.enter_context(mock.patch.object(
                jualm, "_volume_usage_nofollow",
                side_effect=AssertionError("paused capacity probe could block"),
            )),
        ]
        return probes

    def test_paused_background_and_detached_drain_preserve_envelopes_and_epochs(self):
        for kind in ("post_tool", "session_end"):
            self.broker.enqueue_hook_event({
                "kind": kind, "session_id": "queued-" + kind, "provider": "claude",
                "event_id": "event-" + kind, "written_paths": [],
            })
        self.broker.set_pause(True)
        with self.broker._tx() as conn:
            policy = self.broker._get_policy(conn, "pressure_policy")
            policy.update(mode="emergency", last_sweep_epoch=11.0,
                          last_orphan_epoch=12.0, last_audit_epoch=13.0)
            self.broker._set_policy(conn, "pressure_policy", policy)
        before = self.metadata()
        envelopes = self.queue_snapshot()
        self.assertEqual(len(envelopes), 2)
        with ExitStack() as stack:
            probes = self.reject_root_probes(stack)
            work = [
                stack.enter_context(mock.patch.object(
                    self.broker, name, side_effect=AssertionError("paused work: " + name),
                ))
                for name in ("_external_writer_lock_held", "evaluate_pressure", "sweep",
                             "reconcile_incomplete_ops", "_run_due_storage_controller",
                             "allocate_task_scratch", "scan_session_scratch")
            ]
            for _ in range(2):
                result = self.broker.run_background_maintenance(now=time.time() + 86400)
                self.assertEqual(result["status"], "global_paused")
                self.assertEqual(result["pressure_mode"], "emergency")
                self.assertEqual(result["pressure_mode_source"], "stored_policy")
                for key in ("processed_events", "queue_sweeps", "sweep_removed_count",
                            "sweep_removed_bytes", "reconciled_ops"):
                    self.assertEqual(result[key], 0)
                for key in ("sweep_ran", "orphan_reconcile_ran", "daily_audit_ran"):
                    self.assertIs(result[key], False)
                self.assertEqual(result["controller_step"],
                                 {"status": "global_paused", "ran": False})
                self.assertEqual(result["discovery_step"], {"status": "global_paused"})
                self.assertEqual(self.broker.drain_event_queue(),
                                 {"processed_events": 0, "sweeps": 0, "skipped": "global_paused"})
            for probe in probes + work:
                probe.assert_not_called()
        self.assertEqual(self.metadata(), before)
        self.assertEqual(self.queue_snapshot(), envelopes)
        with self.broker._tx() as conn:
            for table in ("receipts", "outbox"):
                self.assertEqual(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    def test_paused_sweep_records_scoped_no_probe_receipts_without_expiring_leases(self):
        first, _ = self.sealed_artifact("first-session")
        second, _ = self.sealed_artifact("second-session", expired_reader=True)
        self.broker.set_pause(True)
        before = self.metadata()
        with ExitStack() as stack:
            probes = self.reject_root_probes(stack)
            for session_id, count in (("first-session", 1), (None, 2)):
                with self.subTest(session_id=session_id):
                    result = self.broker.sweep(session_id=session_id)
                    self.assertEqual(result["status"], "ACTIVE_NOOP_OR_RETAINED")
                    self.assertEqual(result["action_mode"], "NONE")
                    self.assertEqual(result["actual_outcome"], "RETAINED")
                    self.assertIs(result["trash_moved"], False)
                    for key in ("removed_count", "removed_logical_bytes",
                                "removed_allocated_bytes", "quarantined_count"):
                        self.assertEqual(result[key], 0)
                    self.assertEqual(result["retained"]["count"], count)
                    self.assertEqual(result["retained"]["by_reason"], {"global_paused": count})
                    for key in ("free_before_bytes", "free_after_bytes", "free_delta_bytes",
                                "causal_reclaim_bytes"):
                        self.assertIsNone(result["capacity"][key])
                    self.assertEqual(result["unknown"]["count"], 0)
                    self.assertNotIn(str(self.root), json.dumps(result))
                    with self.broker._tx() as conn:
                        stored = json.loads(conn.execute(
                            "SELECT body_json FROM receipts WHERE receipt_id=?",
                            (result["receipt_id"],),
                        ).fetchone()[0])
                        delivery = conn.execute(
                            "SELECT state FROM outbox WHERE receipt_id=?", (result["receipt_id"],),
                        ).fetchone()[0]
                    self.assertEqual(stored["generated"]["count"], count)
                    self.assertEqual(stored["retained"], result["retained"])
                    self.assertEqual(delivery, "pending" if session_id else "not_applicable")
            for probe in probes:
                probe.assert_not_called()
        self.assertEqual(self.metadata(), before)
        self.assertTrue(first.is_file())
        self.assertTrue(second.is_file())

    def test_unpaused_sweep_still_reconciles_and_checks_capacity_before_collection(self):
        target, aid = self.sealed_artifact("resume-session")
        self.broker.set_pause(True)
        paused = self.broker.sweep(session_id="resume-session")
        self.broker.set_pause(False)
        with mock.patch.object(
            self.broker, "_reconcile_reboot_mount_identities",
            wraps=self.broker._reconcile_reboot_mount_identities,
        ) as reconcile, mock.patch.object(
            jualm, "_volume_usage_nofollow", wraps=jualm._volume_usage_nofollow,
        ) as capacity:
            active = self.broker.sweep()
        reconcile.assert_called_once()
        self.assertTrue(capacity.called)
        self.assertEqual(set(active), set(paused))
        self.assertEqual(active["removed_count"], 1)
        self.assertFalse(target.exists())
        self.assertEqual(self.broker.get_artifact(aid)["state"], "VERIFIED_REMOVED")
        with self.broker._tx() as conn:
            self.assertGreater(self.broker._get_policy(conn, "pressure_policy")["last_sweep_epoch"], 0)

    def test_global_cleanup_pause_keeps_explicit_pressure_status_and_admission_available(self):
        self.broker.set_pause(True)
        with mock.patch.object(
            jualm, "_volume_usage_nofollow", wraps=jualm._volume_usage_nofollow,
        ) as capacity:
            self.assertIn("mode", self.broker.evaluate_pressure())
            self.assertTrue(self.broker.status()["paused"])
            allocation = self.broker.allocate_task_scratch(
                task_id="explicit-task", session_id="explicit-session",
                producer_id="explicit-producer", provider="claude",
            )
        self.assertTrue(capacity.called)
        self.assertTrue(Path(allocation["scratch_dir"]).is_dir())

    def test_session_start_guide_does_not_claim_failed_allocation_succeeded(self):
        with mock.patch.object(
            jualm.JualmBroker, "allocate_task_scratch",
            side_effect=jualm.JualmError("no_verified_managed_root_available"),
        ), mock.patch.object(jualm.JualmBroker, "prepare_browser_context") as browser:
            result = agent_hook.handle_hook_event(
                {"hook_event_name": "SessionStart", "session_id": "hook-session"},
                provider="claude", state_dir=self.broker.state_dir, spawn_background=False,
            )
        text = result["hookSpecificOutput"]["additionalContext"]
        self.assertIn("JUALM 2.0", text)
        self.assertNotIn("Allocated bounded scratch ready", text)
        self.assertIn("confirmed allocated", text)
        self.assertIn("not proof", text)
        browser.assert_not_called()


if __name__ == "__main__":
    unittest.main()
