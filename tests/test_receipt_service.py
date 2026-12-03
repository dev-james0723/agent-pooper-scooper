from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import sys
import unittest
from unittest import mock

# Bind imports to this source snapshot, including isolated publication checks.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper import jualm, receipt_service as service


class ReceiptServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="visual-receipt-test-")
        self.base = Path(self.tmp.name).resolve()
        self.state = self.base / "state"
        self.broker = jualm.JualmBroker.initialize(str(self.state))

    def tearDown(self):
        self.broker.close()
        self.tmp.cleanup()

    def session(self):
        root = self.base / "scratch"
        root.mkdir(mode=0o700)
        reg = self.broker.grant_root(str(root), label="receipt-test")
        self.broker.run_root_canary(reg["root_id"])
        return self.broker.allocate_task_scratch(task_id="visual-task",session_id="visual-session",
                                                producer_id="visual-agent",provider="claude")

    def test_unknown_session_is_not_empty_and_does_not_change_database(self):
        with sqlite3.connect(self.state / "jualm.sqlite3") as conn:
            before = conn.total_changes
            rows = conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
        one = service.session_inventory(str(self.state), "missing")
        two = service.session_inventory(str(self.state), "missing")
        self.assertIsNone(one["generated"]["count"])
        self.assertEqual(one["receipt_id"], two["receipt_id"])
        with sqlite3.connect(self.state / "jualm.sqlite3") as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], rows)
            self.assertEqual(conn.total_changes, before)

    def test_paused_snapshot_is_metadata_only_and_keeps_source_files(self):
        alloc = self.session()
        source = Path(alloc["scratch_dir"]) / "unknown.txt"
        source.write_text("active session content")
        self.broker.publish_event(event_type="register", event_id="reg-one",producer_id="visual-agent",
                                  task_id="visual-task",session_id="visual-session",provider="claude",
                                  path=str(source),role="unknown")
        self.broker.set_pause(True)
        with mock.patch.object(jualm, "_volume_usage_nofollow", side_effect=AssertionError("probe")):
            result = self.broker.sweep(session_id="visual-session")
            stored = service.load_receipt(str(self.state),result["receipt_id"])
            body = service.session_inventory(str(self.state),"visual-session")
        self.assertTrue(stored["collection_state"]["global_paused"])
        self.assertIn("GC Receipt · PAUSED", result["formatted_receipt"])
        self.assertIn("registered: 1", result["formatted_receipt"])
        self.assertNotIn("created:", result["formatted_receipt"])
        self.assertIn("creation unrecorded", result["formatted_receipt"])
        self.assertEqual(stored["artifact_snapshot"]["total_count"],1)
        self.assertEqual(body["artifact_snapshot"]["creation_attribution"],"not_recorded")
        self.assertTrue(body["collection_state"]["global_paused"])
        self.assertIsNone(body["verified_removed"]["count"])
        self.assertEqual(source.read_text(),"active session content")

    def test_empty_paused_receipt_is_explicit_and_raw_outbox_still_delivers(self):
        self.session()
        self.broker.set_pause(True)
        result=self.broker.sweep(session_id="visual-session")
        body=service.load_receipt(str(self.state),result["receipt_id"])
        self.assertIn("GC Receipt · PAUSED", result["formatted_receipt"])
        self.assertIn("registered: 0", result["formatted_receipt"])
        self.assertTrue(body["collection_state"]["global_paused"])
        pending=self.broker.drain_outbox(session_id="visual-session",mark_delivered=False)
        self.assertEqual(len(pending),1)
        self.assertIsNone(service.prepared_reference(str(self.state),result["receipt_id"]))
        self.assertEqual(len(self.broker.drain_outbox(session_id="visual-session")),1)
        self.assertEqual(self.broker.drain_outbox(session_id="visual-session"),[])

    def test_read_report_does_not_reinitialize_missing_database(self):
        missing=self.base/"missing"
        with self.assertRaises(FileNotFoundError):
            service.session_inventory(str(missing),"s")
        self.assertFalse(missing.exists())

    def test_external_parent_missing_never_falls_back(self):
        cfg=self.state/"visual-receipts.json"
        cfg.write_text(json.dumps({"enabled":True,"output_dir":str(self.base/"not-mounted"/"reports")}))
        self.assertIsNone(service.configured_output(str(self.state)))
        self.assertFalse((self.base/"not-mounted").exists())

    def test_no_config_means_no_render_no_policy_change(self):
        self.broker.set_pause(True)
        with mock.patch("agent_pooper_scooper.receipt_export.export_visual_receipt") as export:
            self.assertEqual(service.prepare_reports(str(self.state),[],"s"),[])
            export.assert_not_called()
        self.assertTrue(self.broker.status()["paused"])

    def test_symlink_database_rejected_without_reading_target(self):
        other=self.base/"other"
        other.mkdir()
        (other/"jualm.sqlite3").symlink_to(self.state/"jualm.sqlite3")
        with self.assertRaisesRegex(ValueError,"symlink"):
            service.session_inventory(str(other),"s")

    def test_current_snapshot_does_not_rewrite_historical_receipt(self):
        self.session()
        result=self.broker.sweep(session_id="visual-session")
        before=service.load_receipt(str(self.state),result["receipt_id"])
        service.session_inventory(str(self.state),"visual-session")
        self.assertEqual(before,service.load_receipt(str(self.state),result["receipt_id"]))

    def test_fifo_config_returns_without_blocking(self):
        import os, subprocess, sys
        os.mkfifo(self.state / "visual-receipts.json")
        code = "import sys; sys.path.insert(0, sys.argv[2]); from agent_pooper_scooper.receipt_service import configured_output; assert configured_output(sys.argv[1]) is None"
        source = str(Path(__file__).resolve().parents[1] / "src")
        result = subprocess.run([sys.executable, "-B", "-c", code, str(self.state), source], timeout=3, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_configured_output_rejects_root_symlink(self):
        target = self.base / "actual"
        target.mkdir()
        link = self.base / "reports"
        link.symlink_to(target, target_is_directory=True)
        (self.state / "visual-receipts.json").write_text(json.dumps({"enabled": True, "output_dir": str(link)}))
        self.assertIsNone(service.configured_output(str(self.state)))

    def test_reserved_and_review_are_disjoint_unresolved(self):
        alloc = self.session()
        for n, state in enumerate(("RESERVED", "REVIEW")):
            source = Path(alloc["scratch_dir"]) / ("held-" + str(n))
            source.write_text("held")
            reg = self.broker.publish_event(event_type="register", event_id="reg-held-" + str(n),
                producer_id="visual-agent", task_id="visual-task", session_id="visual-session",
                provider="claude", path=str(source), role="derived", regeneration_ref="regenerate")
            with self.broker._tx() as conn:
                conn.execute("UPDATE artifacts SET state=? WHERE artifact_id=?", (state, reg["artifact_id"]))
        body = service.session_inventory(str(self.state), "visual-session")
        self.assertEqual(body["artifact_snapshot"]["outcome_counts"]["unresolved"], 2)
        self.assertEqual(body["artifact_snapshot"]["outcome_counts"]["retained"], 0)
        self.assertEqual(sum(body["artifact_snapshot"]["outcome_counts"].values()), 2)

    def test_paused_cli_report_stage_preserves_queue_and_runs_after_drain(self):
        from argparse import Namespace
        from agent_pooper_scooper import jualm_cli
        self.session()
        self.broker.set_pause(True)
        self.broker.enqueue_hook_event({"kind":"session_end", "session_id":"visual-session",
            "task_id":"visual-task", "producer_id":"visual-agent", "provider":"claude", "event_id":"held-end"})
        queue = self.state / "queue"
        before = {path.name: path.read_bytes() for path in queue.glob("*.json")}
        self.assertEqual(len(before), 1)
        with mock.patch.object(service, "prepare_reports", return_value=[]) as prepare, mock.patch.object(jualm_cli, "_emit", return_value=0):
            result = jualm_cli._run(Namespace(jualm_action="drain-queue", state_dir=str(self.state), visual_session_id="visual-session"))
        self.assertEqual(result, 0)
        prepare.assert_called_once_with(str(self.state), [], "visual-session")
        self.assertEqual({path.name: path.read_bytes() for path in queue.glob("*.json")}, before)
        self.assertTrue(self.broker.status()["paused"])

    def test_legacy_enabled_config_never_prepares_or_advertises_archives(self):
        output = self.base / "legacy-reports"
        (self.state / "visual-receipts.json").write_text(
            json.dumps({"enabled": True, "output_dir": str(output)}))
        with mock.patch("agent_pooper_scooper.receipt_export.export_visual_receipt") as export, \
             mock.patch("agent_pooper_scooper.receipt_export.verify_visual_receipt") as verify:
            self.assertEqual(service.prepare_reports(str(self.state), ["r1"], "visual-session"), [])
            self.assertIsNone(service.prepared_reference(str(self.state), "r1", {"receipt_id": "r1"}))
            export.assert_not_called()
            verify.assert_not_called()
        self.assertFalse(output.exists())

    def test_output_directory_requires_explicit_keep_before_source_or_output_access(self):
        output = self.base / "must-not-be-created"
        with mock.patch.object(service, "_report_source", side_effect=AssertionError("source accessed")), \
             mock.patch.object(service, "configured_output", side_effect=AssertionError("config accessed")):
            result = service.generate_report(str(self.base / "missing-state"),
                input_json=str(self.base / "missing-input"), output_dir=str(output))
        self.assertEqual(result["reason"], "explicit_keep_required")
        self.assertFalse(output.exists())

    def test_preview_and_legacy_report_default_are_memory_only_readonly(self):
        self.session()
        self.broker.set_pause(True)
        source = self.base / "resumable-worktree"
        source.mkdir()
        (source / "unknown.txt").write_text("keep this user file")
        (self.state / "visual-receipts.json").write_text(json.dumps(
            {"enabled": True, "output_dir": str(source)}))
        def tree():
            # SQLite read-only WAL connections can create/update coordination
            # sidecars; they are not images or new per-session report archives.
            return {str(p.relative_to(self.base)): p.read_bytes()
                    for p in self.base.rglob("*") if p.is_file()
                    and p.name not in ("jualm.sqlite3-wal", "jualm.sqlite3-shm")}
        before = tree()
        with mock.patch.object(jualm.JualmBroker, "initialize", side_effect=AssertionError("initialize")), \
             mock.patch("agent_pooper_scooper.receipt_export.export_visual_receipt",
                        side_effect=AssertionError("archive")):
            result = service.generate_preview(str(self.state), session_id="visual-session")
            legacy = service.generate_report(str(self.state), session_id="visual-session")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["image"], legacy["image"])
        self.assertEqual(result["retention"]["local_files_written"], 0)
        self.assertNotIn("paths", result)
        self.assertEqual(tree(), before)
        self.assertTrue(self.broker.status()["paused"])

    def test_explicit_keep_preserves_archive_feature(self):
        self.session()
        output = self.base / "requested-export"
        result = service.generate_report(str(self.state), session_id="visual-session",
                                         output_dir=str(output), keep=True, png=False)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["retention_mode"], "explicit_archive")
        self.assertTrue(Path(result["paths"]["svg"]).is_file())

    def test_cli_preview_does_not_initialize_missing_state(self):
        from argparse import Namespace
        from agent_pooper_scooper import jualm_cli
        missing = self.base / "absent-state"
        args = Namespace(jualm_action="visual-preview", state_dir=str(missing),
            session_id="s", receipt_id=None, input_json=None, format="svg", theme="light")
        with mock.patch.object(jualm.JualmBroker, "initialize", side_effect=AssertionError("initialize")), \
             mock.patch.object(jualm_cli, "_emit", return_value=0) as emit:
            self.assertEqual(jualm_cli._run(args), 1)
        self.assertEqual(emit.call_args.args[0]["reason"], "visual_preview_unavailable")
        self.assertFalse(missing.exists())

    def test_cli_corrupt_database_returns_error_without_initialization(self):
        from argparse import Namespace
        from agent_pooper_scooper import jualm_cli
        state = self.base / "corrupt-state"
        state.mkdir()
        database = state / "jualm.sqlite3"
        database.write_bytes(b"not a sqlite database")
        for action in ("visual-preview", "visual-report"):
            args = Namespace(jualm_action=action, state_dir=str(state),
                session_id="s", receipt_id=None, input_json=None, format="svg",
                theme="light", output_dir=None, no_png=True, keep=False)
            with mock.patch.object(jualm.JualmBroker, "initialize", side_effect=AssertionError("initialize")), \
                 mock.patch.object(jualm_cli, "_emit", return_value=0) as emit:
                self.assertEqual(jualm_cli._run(args), 1)
            result = emit.call_args.args[0]
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["error"], "DatabaseError")
            self.assertNotIn("image", result)
            self.assertEqual(database.read_bytes(), b"not a sqlite database")
            self.assertEqual({p.name for p in state.iterdir()}, {"jualm.sqlite3"})

    def test_cli_locked_database_returns_fixed_preview_error(self):
        from argparse import Namespace
        from agent_pooper_scooper import jualm_cli
        args = Namespace(jualm_action="visual-preview", state_dir=str(self.state),
            session_id="s", receipt_id=None, input_json=None, format="svg", theme="light")
        with mock.patch.object(service, "generate_preview", side_effect=sqlite3.OperationalError("database is locked")), \
             mock.patch.object(jualm_cli, "_emit", return_value=0) as emit:
            self.assertEqual(jualm_cli._run(args), 1)
        self.assertEqual(emit.call_args.args[0]["reason"], "visual_preview_unavailable")

    def test_cli_preview_and_legacy_default_return_bytes_without_archive(self):
        from argparse import Namespace
        from agent_pooper_scooper import jualm_cli
        self.session()
        for action in ("visual-preview", "visual-report"):
            args = Namespace(jualm_action=action, state_dir=str(self.state),
                session_id="visual-session", receipt_id=None, input_json=None,
                format="svg", theme="light", output_dir=None, no_png=True, keep=False)
            with mock.patch.object(jualm.JualmBroker, "initialize", side_effect=AssertionError("initialize")), \
                 mock.patch.object(jualm_cli, "_emit", return_value=0) as emit:
                self.assertEqual(jualm_cli._run(args), 0)
            result = emit.call_args.args[0]
            self.assertEqual(result["schema"], "jualm.visual-preview.v1")
            self.assertEqual(result["image"]["mime_type"], "image/svg+xml")
            self.assertNotIn("paths", result)


if __name__ == "__main__":
    unittest.main()
