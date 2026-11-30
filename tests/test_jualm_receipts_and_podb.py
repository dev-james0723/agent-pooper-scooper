"""Tests for T5-T6 same-thread receipt contract, bounded audit compaction, POD B validation, benchmark, and 2-process canary."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_pooper_scooper import jualm
from tools import jualm_benchmark, jualm_e2e_canary


class JualmReceiptsAndPodBTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aps-t5-rcpt-")).resolve()
        self.state_dir = self.tmp / "state"
        self.root_dir = self.tmp / "scratch"
        self.root_dir.mkdir(mode=0o700)
        self.broker = jualm.JualmBroker.initialize(str(self.state_dir))
        rinfo = self.broker.grant_root(str(self.root_dir), label="rcpt-root")
        self.broker.run_root_canary(rinfo["root_id"])

    def tearDown(self):
        self.broker.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_receipt_accounting_noop_and_redaction_and_bounded_compaction(self):
        alloc = self.broker.allocate_task_scratch(
            task_id="t-rcpt", session_id="s-rcpt", producer_id="agent-rcpt", provider="claude"
        )
        sdir = Path(alloc["scratch_dir"])
        # No-op checkpoint still emits honest receipt without claiming deletion
        noop_sweep = self.broker.sweep(trigger="noop_checkpoint", session_id="s-rcpt")
        self.assertEqual(noop_sweep["status"], "ACTIVE_NOOP_OR_RETAINED")
        self.assertEqual(noop_sweep["removed_count"], 0)
        self.assertNotIn(str(self.tmp), noop_sweep["formatted_receipt"])

        # Unknown artifact emits RETAINED_WITH_REVIEW and never deletes
        unk_file = sdir / "mystery.dat"
        unk_file.write_bytes(b"unknown-origin-bytes")
        self.broker.publish_event(
            event_type="register",
            event_id="unk-1",
            producer_id="agent-rcpt",
            task_id="t-rcpt",
            session_id="s-rcpt",
            provider="claude",
            path=str(unk_file),
            role="unknown",
        )
        rev_sweep = self.broker.sweep(trigger="review_checkpoint", session_id="s-rcpt")
        self.assertEqual(rev_sweep["status"], "RETAINED_WITH_REVIEW")
        self.assertEqual(rev_sweep["unknown"]["count"], 1)
        self.assertIn("unknown: 1", rev_sweep["formatted_receipt"])

        # Drain only the first receipt; keep one pending, add delivered ones, test compact_audit preserves pending!
        pending_all = self.broker.drain_outbox(session_id="s-rcpt", mark_delivered=False)
        self.assertEqual(len(pending_all), 2)
        # Mark first delivered, leave second pending
        with self.broker._tx() as conn:
            conn.execute("UPDATE outbox SET state='delivered' WHERE receipt_id=?", (pending_all[0]["receipt_id"],))
        comp = self.broker.compact_audit(max_receipts=1)
        self.assertEqual(comp["trimmed_receipts"], 1)
        remaining = self.broker.drain_outbox(session_id="s-rcpt", mark_delivered=True)
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["receipt_id"], pending_all[1]["receipt_id"])

    def test_pod_b_shared_protocol_validator_and_uid_isolation(self):
        alloc = self.broker.allocate_task_scratch(
            task_id="t-podb", session_id="s-podb", producer_id="agent-podb", provider="codex"
        )
        f = Path(alloc["scratch_dir"]) / "item.bin"
        f.write_bytes(b"pod-b-test")
        reg = self.broker.publish_event(
            event_type="register",
            event_id="podb-reg-1",
            producer_id="agent-podb",
            task_id="t-podb",
            session_id="s-podb",
            provider="codex",
            path=str(f),
            role="derived",
            regeneration_ref="regen:podb",
        )
        rec = jualm.export_pod_b_record(self.broker.get_artifact(reg["artifact_id"]))
        validated = jualm.validate_pod_b_record(rec, expected_uid=os.getuid())
        self.assertEqual(validated["artifactId"], reg["artifact_id"])

        # Cross-UID POD B record rejected
        with self.assertRaises(jualm.JualmError):
            jualm.validate_pod_b_record(rec, expected_uid=os.getuid() + 1)

        # Private absolute path smuggled into relativePath or regenerationRef rejected
        tampered = dict(rec, relativePath="/private/tmp/leak.bin")
        with self.assertRaises(jualm.JualmError):
            jualm.validate_pod_b_record(tampered, expected_uid=os.getuid())
        tampered_ref = dict(rec, regenerationRef="/Volumes/SecretDrive/build.sh")
        with self.assertRaises(jualm.JualmError):
            jualm.validate_pod_b_record(tampered_ref, expected_uid=os.getuid())

    def test_benchmark_and_two_process_e2e_canary_tools(self):
        bench = jualm_benchmark.run_benchmark(str(self.tmp / "bench"), hook_iterations=30, sweep_objects=65)
        self.assertLess(bench["hook_enqueue"]["p95_ms"], 50.0)
        self.assertLessEqual(bench["sweep_batch"]["first_cycle_removed_objects"], jualm.PILOT_MAX_OBJECTS)
        self.assertEqual(bench["sweep_batch"]["total_removed_objects"], 65)

        canary = jualm_e2e_canary.run_two_process_canary(str(self.tmp / "e2e"))
        self.assertEqual(canary["status"], "PASSED")
        self.assertEqual(canary["sweep1_removed_download_only"], 1)
        self.assertEqual(canary["sweep2_removed_shared_after_release"], 1)
        self.assertTrue(canary["producer_b_active_during_both_unlinks"])
        self.assertTrue(canary["canonical_and_active_b_preserved"])
        self.assertEqual(canary["duplicate_receipt_deliveries"], 0)


if __name__ == "__main__":
    unittest.main()
