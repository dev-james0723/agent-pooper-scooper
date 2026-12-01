"""Tests for JUALM v1.0 universal broker, fenced active in-flight GC, safety gates, recovery, and POD B export."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper import jualm


class JualmBrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aps-jualm-test-")).resolve()
        self.state_dir = self.tmp / "broker-state"
        self.managed_root = self.tmp / "managed-scratch"
        self.managed_root.mkdir(mode=0o700)
        self.ext_root = self.tmp / "external-scratch"
        self.ext_root.mkdir(mode=0o700)
        self.deliverables = self.tmp / "deliverables"
        self.deliverables.mkdir(mode=0o700)
        self.broker = jualm.JualmBroker.initialize(str(self.state_dir))
        self.root_info = self.broker.grant_root(
            str(self.managed_root), label="local-scratch", is_external=False, max_task_bytes=64 * 1024 * 1024
        )
        self.root_id = self.root_info["root_id"]
        canary = self.broker.run_root_canary(self.root_id)
        self.assertEqual(canary["status"], "PASSED")

    def tearDown(self):
        self.broker.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_source_prevention_prefers_external_root_and_isolates_browser_downloads(self):
        ext = self.broker.grant_root(
            str(self.ext_root), label="ssd-scratch", is_external=True, max_task_bytes=128 * 1024 * 1024
        )
        self.broker.run_root_canary(ext["root_id"])
        alloc = self.broker.allocate_task_scratch(
            task_id="task-src-01",
            session_id="sess-src-01",
            producer_id="agent-alpha",
            provider="codex",
            budget_bytes=32 * 1024 * 1024,
        )
        self.assertEqual(alloc["root_id"], ext["root_id"])
        self.assertTrue(alloc["scratch_dir"].startswith(str(self.ext_root)))
        browser = self.broker.prepare_browser_context("sess-src-01")
        self.assertTrue(browser["downloads_dir"].startswith(alloc["scratch_dir"]))
        self.assertNotIn("Downloads", browser["downloads_dir"])
        self.assertTrue(Path(browser["downloads_dir"]).is_dir())
        self.assertTrue(Path(browser["profile_dir"]).is_dir())

    def test_two_producer_active_inflight_delete_and_foreign_reader_block(self):
        alloc_a = self.broker.allocate_task_scratch(
            task_id="task-a", session_id="sess-a", producer_id="producer-a", provider="claude"
        )
        alloc_b = self.broker.allocate_task_scratch(
            task_id="task-b", session_id="sess-b", producer_id="producer-b", provider="codex"
        )
        scratch_a = Path(alloc_a["scratch_dir"])
        scratch_b = Path(alloc_b["scratch_dir"])

        # Producer A creates intermediate A and canonical output C; Producer B creates active intermediate B
        file_a = scratch_a / "capture-raw.zip"
        file_a.write_bytes(b"disposable-capture-payload-" * 1024)
        file_c = scratch_a / "final-summary.json"
        payload_c = b'{"summary":"canonical"}'
        file_c.write_bytes(payload_c)
        digest_c = hashlib.sha256(payload_c).hexdigest()

        file_b = scratch_b / "active-build.bin"
        file_b.write_bytes(b"still-building-" * 512)

        reg_a = self.broker.publish_event(
            event_type="register",
            event_id="evt-a-reg",
            producer_id="producer-a",
            sequence=1,
            task_id="task-a",
            session_id="sess-a",
            provider="claude",
            path=str(file_a),
            role="scratch",
            regeneration_ref="regen:capture-pipeline-v1",
            verified_copy_digest=digest_c,
        )
        aid_a = reg_a["artifact_id"]

        reg_c = self.broker.publish_event(
            event_type="register",
            event_id="evt-c-reg",
            producer_id="producer-a",
            sequence=2,
            task_id="task-a",
            session_id="sess-a",
            provider="claude",
            path=str(file_c),
            role="canonical",
        )
        aid_c = reg_c["artifact_id"]

        reg_b = self.broker.publish_event(
            event_type="register",
            event_id="evt-b-reg",
            producer_id="producer-b",
            sequence=1,
            task_id="task-b",
            session_id="sess-b",
            provider="codex",
            path=str(file_b),
            role="scratch",
            regeneration_ref="regen:build-step",
        )
        aid_b = reg_b["artifact_id"]

        # Idempotent duplicate event delivery produces exact same result without double counting
        dup_a = self.broker.publish_event(
            event_type="register",
            event_id="evt-a-reg",
            producer_id="producer-a",
            sequence=1,
            task_id="task-a",
            session_id="sess-a",
            provider="claude",
            path=str(file_a),
            role="scratch",
            regeneration_ref="regen:capture-pipeline-v1",
            verified_copy_digest=digest_c,
        )
        self.assertEqual(dup_a["artifact_id"], aid_a)
        self.assertTrue(dup_a["deduplicated"])

        # Foreign reader Producer B acquires a read lease on A BEFORE A is sealed
        lease_b = self.broker.publish_event(
            event_type="reader_acquire",
            event_id="evt-b-read-a",
            producer_id="producer-b",
            sequence=2,
            task_id="task-b",
            session_id="sess-b",
            provider="codex",
            artifact_id=aid_a,
            ttl_seconds=300,
        )
        lease_id = lease_b["lease_id"]

        # Producer A seals A and verifies downstream checkpoint while BOTH sessions remain active
        self.broker.publish_event(
            event_type="seal",
            event_id="evt-a-seal",
            producer_id="producer-a",
            sequence=3,
            task_id="task-a",
            session_id="sess-a",
            provider="claude",
            artifact_id=aid_a,
        )
        self.broker.publish_event(
            event_type="checkpoint_verified",
            event_id="evt-a-chk",
            producer_id="producer-a",
            sequence=4,
            task_id="task-a",
            session_id="sess-a",
            provider="claude",
            artifact_id=aid_a,
        )

        # Sweep 1: A MUST be retained because foreign reader B still holds lease_id!
        sweep1 = self.broker.sweep(trigger="checkpoint")
        self.assertEqual(sweep1["removed_count"], 0)
        self.assertTrue(file_a.exists())
        state_a = self.broker.get_artifact(aid_a)
        self.assertEqual(state_a["state"], "WAITING_REFS")
        self.assertIn("active_reader_lease", state_a["keep_reason"])

        # Foreign reader B releases A while B is STILL ACTIVE working on file_b!
        self.broker.publish_event(
            event_type="release",
            event_id="evt-b-rel-a",
            producer_id="producer-b",
            sequence=3,
            task_id="task-b",
            session_id="sess-b",
            provider="codex",
            lease_id=lease_id,
        )

        # Sweep 2: A is automatically unlinked in-flight while both sess-a and sess-b are STILL ACTIVE!
        sweep2 = self.broker.sweep(trigger="in_flight_release")
        self.assertEqual(sweep2["removed_count"], 1)
        self.assertEqual(sweep2["removed_logical_bytes"], len(b"disposable-capture-payload-" * 1024))
        self.assertFalse(file_a.exists())
        # Canonical deliverable C and B's unsealed active scratch survive untouched!
        self.assertTrue(file_c.exists())
        self.assertTrue(file_b.exists())
        self.assertEqual(self.broker.get_artifact(aid_a)["state"], "VERIFIED_REMOVED")
        self.assertEqual(self.broker.get_artifact(aid_c)["state"], "KEEP")
        self.assertEqual(self.broker.get_artifact(aid_b)["state"], "REGISTERED")

    def test_safety_gates_fail_closed_for_pin_future_ref_expired_lease_symlink_hardlink_dirty_git_and_pause(self):
        # Broad/protected/git/AC roots refused
        git_dir = self.tmp / "git-repo"
        git_dir.mkdir()
        subprocess.run(["git", "-C", str(git_dir), "init", "-q"], check=True)
        with self.assertRaises(jualm.JualmError):
            self.broker.grant_root(str(git_dir), label="bad-git")
        with self.assertRaises(jualm.JualmError):
            self.broker.grant_root("/", label="bad-slash")
        self.broker.register_ac_owned_root(str(self.tmp / "ac-owned-root"))
        ac_sub = self.tmp / "ac-owned-root" / "sub"
        ac_sub.mkdir(parents=True)
        with self.assertRaises(jualm.JualmError):
            self.broker.grant_root(str(ac_sub), label="ac-overlap")
        # Non-empty unmanaged directory adoption must be refused BEFORE modifying files
        non_empty = self.tmp / "existing-user-folder"
        non_empty.mkdir(mode=0o700)
        (non_empty / "user-doc.txt").write_text("do not adopt\n")
        with self.assertRaises(jualm.JualmError) as ne_ctx:
            self.broker.grant_root(str(non_empty), label="bad-nonempty")
        self.assertEqual(ne_ctx.exception.code, "non_empty_unmanaged_directory_refused")
        self.assertFalse((non_empty / ".jualm-root.json").exists())
        # Symlink ancestor must be refused without creating target
        sym_parent = self.tmp / "sym-parent"
        sym_parent.symlink_to(self.deliverables)
        with self.assertRaises(jualm.JualmError):
            self.broker.grant_root(str(sym_parent / "sneaky-root"), label="bad-sym")
        self.assertFalse((self.deliverables / "sneaky-root").exists())

        alloc = self.broker.allocate_task_scratch(
            task_id="task-safe", session_id="sess-safe", producer_id="prod-safe", provider="claude"
        )
        sdir = Path(alloc["scratch_dir"])

        def make_sealed(name: str, role: str = "scratch") -> tuple[Path, str]:
            p = sdir / name
            p.write_bytes(b"payload-" + name.encode())
            r = self.broker.publish_event(
                event_type="register",
                event_id=f"reg-{name}",
                producer_id="prod-safe",
                sequence=int(time.time() * 1000000) % 1000000000 + hash(name) % 10000,
                task_id="task-safe",
                session_id="sess-safe",
                provider="claude",
                path=str(p),
                role=role,
                regeneration_ref="regen:test",
            )
            aid = r["artifact_id"]
            if role in ("scratch", "derived"):
                self.broker.publish_event(
                    event_type="seal",
                    event_id=f"seal-{name}",
                    producer_id="prod-safe",
                    task_id="task-safe",
                    session_id="sess-safe",
                    provider="claude",
                    artifact_id=aid,
                )
                self.broker.publish_event(
                    event_type="checkpoint_verified",
                    event_id=f"chk-{name}",
                    producer_id="prod-safe",
                    task_id="task-safe",
                    session_id="sess-safe",
                    provider="claude",
                    artifact_id=aid,
                )
            return p, aid

        # 1. Pin blocks deletion
        p_pin, aid_pin = make_sealed("pinned.tmp")
        self.broker.publish_event(
            event_type="pin", event_id="pin-1", producer_id="prod-safe",
            task_id="task-safe", session_id="sess-safe", provider="claude", artifact_id=aid_pin
        )
        # 2. Future dependency ref blocks deletion even after producer ends
        p_fut, aid_fut = make_sealed("future.tmp")
        self.broker.publish_event(
            event_type="future_ref_add", event_id="fut-1", producer_id="prod-safe",
            task_id="task-safe", session_id="sess-safe", provider="claude", artifact_id=aid_fut, stage="package-step"
        )
        # 3. Expired lease transitions to REVIEW (KEEP), never ELIGIBLE
        p_exp, aid_exp = make_sealed("expired-lease.tmp")
        # Acquire lease prior to seal on another file
        p_exp2 = sdir / "expired2.tmp"
        p_exp2.write_bytes(b"exp2")
        aid_exp2 = self.broker.publish_event(
            event_type="register", event_id="reg-exp2", producer_id="prod-safe",
            task_id="task-safe", session_id="sess-safe", provider="claude",
            path=str(p_exp2), role="scratch", regeneration_ref="regen:exp2"
        )["artifact_id"]
        self.broker.publish_event(
            event_type="reader_acquire", event_id="acq-exp2", producer_id="prod-safe",
            task_id="task-safe", session_id="sess-safe", provider="claude",
            artifact_id=aid_exp2, ttl_seconds=1
        )
        self.broker.publish_event(
            event_type="seal", event_id="seal-exp2", producer_id="prod-safe",
            task_id="task-safe", session_id="sess-safe", provider="claude", artifact_id=aid_exp2
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="chk-exp2", producer_id="prod-safe",
            task_id="task-safe", session_id="sess-safe", provider="claude", artifact_id=aid_exp2
        )
        time.sleep(1.1)

        # 4. Symlink swap fails closed
        p_sym, aid_sym = make_sealed("symlink-swap.tmp")
        victim = self.deliverables / "precious.txt"
        victim.write_text("precious user file\n")
        p_sym.unlink()
        p_sym.symlink_to(victim)

        # 5. Hardlink ambiguity (nlink > 1) fails closed
        p_hl, aid_hl = make_sealed("hardlink.tmp")
        hl_alias = sdir / "hardlink-alias.tmp"
        os.link(p_hl, hl_alias)

        # 6. Unknown role fails closed
        p_unk, aid_unk = make_sealed("unknown.tmp", role="unknown")

        # 7. Root pause blocks eligible deletion until unpaused
        p_ok, aid_ok = make_sealed("eligible-when-unpaused.tmp")
        self.broker.set_pause(True)
        paused_sweep = self.broker.sweep(trigger="paused_check")
        self.assertEqual(paused_sweep["removed_count"], 0)
        self.assertTrue(p_ok.exists())
        self.broker.set_pause(False)

        sweep = self.broker.sweep(trigger="safety_matrix")
        # p_exp (which had no lease) and p_ok should be removed; ALL unsafe ones must be retained!
        self.assertFalse(p_ok.exists())
        self.assertFalse(p_exp.exists())
        self.assertEqual(sweep["removed_count"], 2)

        self.assertTrue(p_pin.exists())
        self.assertTrue(p_fut.exists())
        self.assertTrue(p_exp2.exists())
        self.assertEqual(self.broker.get_artifact(aid_exp2)["state"], "REVIEW")
        self.assertTrue(victim.exists())
        self.assertEqual(self.broker.get_artifact(aid_sym)["state"], "KEEP")
        self.assertTrue(p_hl.exists())
        self.assertEqual(self.broker.get_artifact(aid_hl)["state"], "KEEP")
        self.assertTrue(p_unk.exists())
        self.assertEqual(self.broker.get_artifact(aid_unk)["state"], "KEEP")

    def test_resume_bumps_generation_and_quarantine_restore_handles_collisions_and_crash_reconcile(self):
        alloc = self.broker.allocate_task_scratch(
            task_id="task-rec", session_id="sess-rec", producer_id="prod-rec", provider="gemini", budget_bytes=2048
        )
        sdir = Path(alloc["scratch_dir"])
        s1 = self.broker.get_session("sess-rec")
        self.assertEqual(s1["generation"], 1)

        # Per-session scratch byte budget enforced on register
        oversized = sdir / "oversized.bin"
        oversized.write_bytes(b"x" * 4096)
        with self.assertRaises(jualm.JualmError) as bud_ctx:
            self.broker.publish_event(
                event_type="register", event_id="reg-over", producer_id="prod-rec",
                task_id="task-rec", session_id="sess-rec", provider="gemini",
                path=str(oversized), role="scratch", regeneration_ref="regen:over"
            )
        self.assertEqual(bud_ctx.exception.code, "session_scratch_budget_exceeded")
        oversized.unlink()

        # Register + seal + checkpoint a generation-1 artifact BEFORE resume, then prove sweep fences it!
        stale_gen1 = sdir / "stale-gen1.bin"
        stale_gen1.write_bytes(b"gen1-bytes")
        aid_gen1 = self.broker.publish_event(
            event_type="register", event_id="reg-gen1", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini",
            path=str(stale_gen1), role="scratch", regeneration_ref="regen:gen1"
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal", event_id="seal-gen1", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini", artifact_id=aid_gen1
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="chk-gen1", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini", artifact_id=aid_gen1
        )

        resumed = self.broker.publish_event(
            event_type="resume", event_id="evt-resume-1", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini"
        )
        self.assertEqual(resumed["generation"], 2)

        fence_sweep = self.broker.sweep(trigger="post_resume_fence", session_id="sess-rec")
        self.assertEqual(fence_sweep["removed_count"], 0)
        self.assertTrue(stale_gen1.exists())
        self.assertEqual(self.broker.get_artifact(aid_gen1)["state"], "REVIEW")
        self.assertEqual(self.broker.get_artifact(aid_gen1)["keep_reason"], "stale_session_generation")

        # Quarantine mode + verified collision-safe restore
        qf = sdir / "quarantine-me.bin"
        raw = b"recoverable-scratch-bytes-12345"
        qf.write_bytes(raw)
        aid_q = self.broker.publish_event(
            event_type="register", event_id="reg-q", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini",
            path=str(qf), role="derived", regeneration_ref="regen:derived-step"
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal", event_id="seal-q", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini", artifact_id=aid_q
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="chk-q", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini", artifact_id=aid_q
        )
        qsweep = self.broker.sweep(trigger="quarantine_test", mode="quarantine")
        self.assertEqual(qsweep["quarantined_count"], 1)
        self.assertEqual(qsweep["removed_count"], 0)
        self.assertFalse(qf.exists())
        self.assertEqual(self.broker.get_artifact(aid_q)["state"], "QUARANTINED")

        # Collision at restore path must fail closed without overwriting
        qf.write_bytes(b"colliding-file")
        with self.assertRaises(jualm.JualmError):
            self.broker.restore_quarantined(aid_q)
        self.assertEqual(qf.read_bytes(), b"colliding-file")
        qf.unlink()

        restored = self.broker.restore_quarantined(aid_q)
        self.assertEqual(restored["status"], "RESTORED_VERIFIED")
        self.assertEqual(qf.read_bytes(), raw)
        self.assertEqual(self.broker.get_artifact(aid_q)["state"], "KEEP")

        # Simulated crash after durable intent before unlink -> reconcile marks KEEP/reconciled without blind retry
        cf_path = sdir / "crash-before-unlink.bin"
        cf_path.write_bytes(b"crash-test-bytes")
        aid_c = self.broker.publish_event(
            event_type="register", event_id="reg-crash", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini",
            path=str(cf_path), role="scratch", regeneration_ref="regen:crash"
        )["artifact_id"]
        self.broker.publish_event(
            event_type="seal", event_id="seal-crash", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini", artifact_id=aid_c
        )
        self.broker.publish_event(
            event_type="checkpoint_verified", event_id="chk-crash", producer_id="prod-rec",
            task_id="task-rec", session_id="sess-rec", provider="gemini", artifact_id=aid_c
        )
        with mock.patch.object(jualm, "_perform_unlink", side_effect=RuntimeError("simulated crash")):
            self.broker.sweep(trigger="crash_sim")
        self.assertTrue(cf_path.exists())
        self.assertEqual(self.broker.get_artifact(aid_c)["state"], "REVIEW")
        rec = self.broker.reconcile_incomplete_ops()
        self.assertGreaterEqual(rec["reconciled_ops"], 1)
        self.assertTrue(cf_path.exists())

    def test_uid_authenticated_unix_socket_and_pod_b_public_export(self):
        sock_path = self.tmp / "jualm.sock"
        with jualm.JualmServer(self.broker, str(sock_path)) as server:
            client = jualm.JualmClient(server.socket_path)
            alloc = client.call(
                "allocate_task_scratch",
                {"task_id": "sock-task", "session_id": "sock-sess", "producer_id": "sock-prod", "provider": "codex"},
            )
            p = Path(alloc["scratch_dir"]) / "sock-temp.dat"
            p.write_bytes(b"socket-bytes")
            reg = client.call(
                "publish_event",
                {
                    "event_type": "register",
                    "event_id": "sock-reg-1",
                    "producer_id": "sock-prod",
                    "sequence": 1,
                    "task_id": "sock-task",
                    "session_id": "sock-sess",
                    "provider": "codex",
                    "path": str(p),
                    "role": "scratch",
                    "regeneration_ref": "regen:sock",
                },
            )
            art = self.broker.get_artifact(reg["artifact_id"])
            pod_b = jualm.export_pod_b_record(art)
            self.assertEqual(pod_b["schemaVersion"], 1)
            self.assertNotIn(str(self.tmp), json.dumps(pod_b) if "json" in globals() else str(pod_b))
            self.assertEqual(pod_b["role"], "scratch")
            self.assertIn("relativePath", pod_b)
            self.assertNotIn("path", pod_b)

            # Simulate foreign UID peer on socket -> must be rejected!
            with mock.patch.object(jualm, "_peer_uid", return_value=os.getuid() + 1):
                with self.assertRaises(jualm.JualmError):
                    client.call("status", {})

            # RPC socket clients cannot escalate owner_authorized=True to unpin
            with self.assertRaises(jualm.JualmError) as own_ctx:
                client.call(
                    "publish_event",
                    {
                        "event_type": "unpin",
                        "event_id": "sock-unpin-1",
                        "producer_id": "sock-prod",
                        "task_id": "sock-task",
                        "session_id": "sock-sess",
                        "provider": "codex",
                        "artifact_id": reg["artifact_id"],
                        "owner_authorized": True,
                    },
                )
            self.assertEqual(own_ctx.exception.code, "rpc_owner_override_refused")


if __name__ == "__main__":
    unittest.main()
