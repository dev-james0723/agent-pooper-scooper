"""Adversarial proof and collection-fence checks for historical enrollment."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import zipfile

from agent_pooper_scooper import executor_platform, jualm, jualm_controller, jualm_discovery, jualm_intelligence

A = jualm_intelligence.CLASS_A
B = jualm_intelligence.CLASS_B


class LegacyProofSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="legacy-proof-")
        self.root = Path(os.path.realpath(self.tmp.name))
        self.broker = jualm.JualmBroker.initialize(str(self.root / "state"))
        self.ctrl = jualm_controller.StorageTargetController(self.broker)
        self.enroller = jualm_intelligence.LegacyEnrollmentBroker(self.broker)
        self.policy("verified_duplicates")
        self.policy("verified_archives")
        self.policy("build_caches")

    def tearDown(self):
        self.tmp.cleanup()

    def policy(self, category, **changes):
        args = dict(
            mode="auto_eligible", allowed_roots=[str(self.root)],
            min_stale_hours=0.0, require_recovery_copy=False,
            collection_mode="permanent_delete",
        )
        args.update(changes)
        return self.ctrl.set_category_policy(category, **args)

    def file(self, name, data=b"identical fixture data\n"):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        old = time.time() - 200 * 3600
        os.utime(p, (old, old))
        return p

    def duplicate(self, suffix=""):
        kept = self.file("kept" + suffix + ".txt")
        target = self.file("duplicate" + suffix + ".txt")
        rec = self.enroller.enroll_file(
            source_kind="discovery_file", target_path=str(target),
            category="verified_duplicates", decision_class=B, retained_copy_path=str(kept),
        )
        self.assertEqual(rec["state"], "VERIFIED_ELIGIBLE", rec)
        return target, kept, rec

    def managed(self, *, proof=True, checkpoint=True):
        managed_root = self.root / "managed"
        info = self.broker.grant_root(str(managed_root), label="fixture", is_external=False)
        self.broker.run_root_canary(info["root_id"])
        allocation = self.broker.allocate_task_scratch(
            task_id="fixture-task", session_id="fixture-session",
            producer_id="fixture-producer", provider="aps",
        )
        target = Path(allocation["scratch_dir"]) / "disposable" / "intermediate.log"
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(b"reproducible fixture output\n")
        common = dict(
            producer_id="fixture-producer", task_id="fixture-task",
            session_id="fixture-session", provider="aps",
        )
        art = self.broker.publish_event(
            event_type="register", event_id="fixture-register", sequence=1,
            path=str(target), role="scratch", regeneration_ref="regen:fixture" if proof else "", **common,
        )
        self.broker.publish_event(
            event_type="seal", event_id="fixture-seal", sequence=2,
            artifact_id=art["artifact_id"], **common,
        )
        if checkpoint:
            self.broker.publish_event(
                event_type="checkpoint_verified", event_id="fixture-checkpoint", sequence=3, **common,
            )
        self.policy("managed_scratch")
        return target, art["artifact_id"], common

    def managed_enrollment(self, target):
        return self.enroller.enroll_file(
            source_kind="managed_scratch", target_path=str(target),
            category="managed_scratch", decision_class=A,
        )

    def archive(self, *, preserved_name="bundle"):
        path = self.root / "bundle.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("payload.txt", b"preserved payload")
        kept = self.root / preserved_name
        kept.mkdir()
        (kept / "payload.txt").write_bytes(b"preserved payload")
        rec = self.enroller.enroll_file(
            source_kind="archive", target_path=str(path), category="verified_archives",
            decision_class=B,
            evidence={"decision_class": B, "verified_preserved_path": str(kept)},
        )
        return path, kept, rec

    def test_caller_source_kind_cannot_make_unique_source_documents_or_data_disposable(self):
        for kind in ("build_cache", "abandoned_agent_scratch", "managed_scratch"):
            for name in ("source.py", "notes.txt", "measurements.csv"):
                with self.subTest(kind=kind, name=name):
                    p = self.file(kind + "/" + name, b"unique required data")
                    r = self.enroller.enroll_file(
                        source_kind=kind, target_path=str(p), category="build_caches",
                        decision_class=A, regeneration_ref="caller says regenerable",
                        evidence={"verified": True},
                    )
                    self.assertEqual(r["state"], "PROTECTED")
                    self.assertIn("provenance", r["keep_reason"])
                    self.assertTrue(p.exists())

    def test_managed_directory_membership_is_not_artifact_provenance(self):
        target, _, _ = self.managed()
        unknown = target.with_name("unique-note.txt")
        unknown.write_bytes(b"unique user note")
        r = self.managed_enrollment(unknown)
        self.assertEqual(r["state"], "PROTECTED")
        self.assertEqual(r["keep_reason"], "managed_artifact_provenance_missing")
        self.assertTrue(unknown.exists())

    def test_verified_managed_producer_checkpoint_remains_collectible(self):
        target, aid, _ = self.managed()
        with self.broker._tx() as conn:
            art, reason = jualm_intelligence.verified_managed_disposable_proof(self.broker, conn, str(target))
        self.assertEqual(reason, "")
        self.assertEqual(art["artifact_id"], aid)
        rec = self.managed_enrollment(target)
        self.assertEqual(rec["state"], "VERIFIED_ELIGIBLE", rec)
        result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["status"], "COLLECTED", result)
        self.assertFalse(target.exists())
        self.assertEqual(self.broker.get_artifact(aid)["state"], "VERIFIED_REMOVED")
        self.assertIsNone(result["causal_reclaim_bytes"])

    def test_missing_regeneration_checkpoint_and_resumable_session_are_retained(self):
        target, aid, _ = self.managed(proof=False)
        r = self.managed_enrollment(target)
        self.assertEqual(r["keep_reason"], "managed_regeneration_or_retained_copy_unverified")
        with self.broker._tx() as conn:
            conn.execute("UPDATE artifacts SET regeneration_ref='regen:fixture', checkpoint_verified=0 WHERE artifact_id=?", (aid,))
        self.assertEqual(self.managed_enrollment(target)["keep_reason"], "managed_checkpoint_unverified")
        with self.broker._tx() as conn:
            conn.execute("UPDATE artifacts SET checkpoint_verified=1 WHERE artifact_id=?", (aid,))
            conn.execute("UPDATE sessions SET status='stopped_checkpoint' WHERE session_id='fixture-session'")
        self.assertEqual(self.managed_enrollment(target)["keep_reason"], "managed_session_resumable_or_generation_changed")
        self.assertTrue(target.exists())

    def test_unknown_files_in_an_uncommitted_worktree_are_not_disposable(self):
        project = self.root / "project"
        project.mkdir()
        subprocess.run(["git", "init", "-q", str(project)], check=True, capture_output=True)
        target = project / "draft.txt"
        target.write_bytes(b"uncommitted user work")
        r = self.enroller.enroll_file(
            source_kind="build_cache", target_path=str(target), category="build_caches", decision_class=A,
        )
        self.assertEqual(r["state"], "PROTECTED")
        self.assertEqual(target.read_bytes(), b"uncommitted user work")

    def test_forged_archive_evidence_and_missing_or_changed_members_retain(self):
        archive, kept, _ = self.archive()
        (kept / "payload.txt").unlink()
        for content in (None, b"DIFFERENT payload"):
            if content is not None:
                (kept / "payload.txt").write_bytes(content)
            with self.subTest(content=content):
                r = self.enroller.enroll_file(
                    source_kind="archive", target_path=str(archive), category="verified_archives",
                    decision_class=B, evidence={"decision_class": B, "verified_preserved_path": str(kept)},
                )
                self.assertEqual(r["state"], "PROTECTED")
                self.assertTrue(archive.exists())

    def test_archive_member_verification_preserves_custom_extraction_location(self):
        archive, kept, rec = self.archive(preserved_name="retained-payload")
        self.assertEqual(rec["state"], "VERIFIED_ELIGIBLE", rec)
        result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["status"], "COLLECTED", result)
        self.assertFalse(archive.exists())
        self.assertEqual((kept / "payload.txt").read_bytes(), b"preserved payload")

    def test_archive_members_reverified_at_collection(self):
        archive, kept, rec = self.archive()
        self.assertEqual(rec["state"], "VERIFIED_ELIGIBLE", rec)
        (kept / "payload.txt").write_bytes(b"unique replacement")
        result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertTrue(archive.exists())

    def test_ordinary_child_open_descriptor_blocks_enrollment_without_flock(self):
        target, kept, _ = self.duplicate()
        child = subprocess.Popen(
            [sys.executable, "-u", "-c",
             "import sys; f=open(sys.argv[1], 'rb'); print('READY', flush=True); sys.stdin.readline()", str(target)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertEqual(child.stdout.readline().strip(), "READY")
            rec = self.enroller.enroll_file(
                source_kind="discovery_file", target_path=str(target),
                category="verified_duplicates", decision_class=B, retained_copy_path=str(kept),
            )
            self.assertEqual(rec["state"], "PROTECTED", rec)
            self.assertTrue(target.exists())
        finally:
            child.communicate("\n", timeout=5)

    def test_same_process_ordinary_reader_after_enrollment_blocks_collection(self):
        target, _, rec = self.duplicate()
        with target.open("rb"):
            result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["status"], "KEEP_CONCURRENT_WRITER_OR_LOCK", result)
        self.assertTrue(target.exists())

    def test_missing_or_failed_descriptor_inspection_fails_closed(self):
        target, kept, _ = self.duplicate()
        for patcher in (
            mock.patch.object(jualm_intelligence.shutil, "which", return_value=None),
            mock.patch.object(jualm_intelligence.subprocess, "run", side_effect=subprocess.TimeoutExpired("lsof", 8)),
            mock.patch.object(jualm_intelligence.subprocess, "run",
                              return_value=subprocess.CompletedProcess([], 1, "", "inspection warning")),
        ):
            with patcher:
                rec = self.enroller.enroll_file(
                    source_kind="discovery_file", target_path=str(target),
                    category="verified_duplicates", decision_class=B, retained_copy_path=str(kept),
                )
                self.assertEqual(rec["state"], "PROTECTED", rec)
        self.assertTrue(target.exists())

    def test_discovery_root_is_not_a_cleanup_grant(self):
        target, kept, _ = self.duplicate()
        jualm_discovery.DiscoveryEngine(self.broker).register_root(str(self.root), label="fixture")
        self.policy("verified_duplicates", allowed_roots=[])
        r = self.enroller.enroll_file(
            source_kind="discovery_file", target_path=str(target),
            category="verified_duplicates", decision_class=B, retained_copy_path=str(kept),
        )
        self.assertEqual(r["state"], "REVIEW_QUEUE", r)
        self.assertTrue(target.exists())

    def test_old_unproven_class_a_enrollment_is_reverified_before_unlink(self):
        target = self.file("unique.txt", b"only copy")
        r = self.enroller.enroll_file(
            source_kind="build_cache", target_path=str(target), category="build_caches", decision_class=A,
        )
        with self.broker._tx() as conn:
            conn.execute("UPDATE enrollment_records SET state='VERIFIED_ELIGIBLE', decision_class=? WHERE enrollment_id=?", (A, r["enrollment_id"]))
        result = self.enroller.collect_enrolled_file(r["enrollment_id"])
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertTrue(target.exists())

    def test_policy_changes_without_expected_revision_are_rechecked(self):
        changes = (
            {"collection_mode": "disabled"},
            {"require_recovery_copy": True},
            {"allowed_roots": []},
            {"policy_rev": 999},
        )
        for idx, changed in enumerate(changes):
            with self.subTest(changed=changed):
                self.policy("verified_duplicates")
                target, _, rec = self.duplicate(str(idx))
                original = self.enroller._is_path_open_by_process
                changed_once = False

                def inspect(path, *, own_fd=None):
                    nonlocal changed_once
                    result = original(path, own_fd=own_fd)
                    if own_fd is not None and not changed_once:
                        changed_once = True
                        self.policy("verified_duplicates", **changed)
                    return result

                with mock.patch.object(self.enroller, "_is_path_open_by_process", side_effect=inspect):
                    result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
                self.assertEqual(result["actual_outcome"], "RETAINED", result)
                self.assertEqual(result["reason"], "policy_revoked_pre_unlink")
                self.assertTrue(target.exists())

    def test_new_reader_lease_before_final_fence_retains_managed_file(self):
        target, aid, common = self.managed()
        rec = self.managed_enrollment(target)
        self.assertEqual(rec["state"], "VERIFIED_ELIGIBLE", rec)
        original = self.enroller._is_path_open_by_process
        claimed = False

        def inspect(path, *, own_fd=None):
            nonlocal claimed
            result = original(path, own_fd=own_fd)
            if own_fd is not None and not claimed:
                claimed = True
                self.broker.publish_event(
                    event_type="reader_acquire", event_id="late-reader", sequence=4,
                    artifact_id=aid, lease_id="late-reader", **common,
                )
            return result

        with mock.patch.object(self.enroller, "_is_path_open_by_process", side_effect=inspect):
            result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertEqual(result["reason"], "active_l1_claim_pre_unlink")
        self.assertTrue(target.exists())

    def test_pre_unlink_process_denial_reports_retention_without_pause(self):
        with mock.patch.object(self.enroller, "_is_path_open_by_process", return_value=False):
            target, kept, rec = self.duplicate("-mid-fence-process")
        with mock.patch.object(self.enroller, "_is_path_open_by_process", side_effect=(False, True)) as inspect:
            result = self.enroller.collect_enrolled_file(rec["enrollment_id"])

        self.assertEqual(inspect.call_count, 2)
        self.assertEqual(result["status"], "KEEP_PRE_UNLINK_FENCE_CHANGED", result)
        self.assertEqual(result["reason"], "active_process_pre_unlink")
        self.assertEqual(result["actual_outcome"], "RETAINED")
        self.assertEqual(result["removed_bytes"], 0)
        self.assertEqual(target.read_bytes(), kept.read_bytes())
        with self.broker._tx() as conn:
            row = conn.execute(
                "SELECT state, keep_reason FROM enrollment_records WHERE enrollment_id=?",
                (rec["enrollment_id"],),
            ).fetchone()
            self.assertEqual(tuple(row), ("FAILED_KEEP", "active_process_pre_unlink"))
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ops").fetchone()[0], 0)

    def test_final_fence_global_pause_preserves_eligibility_and_collects_after_unpause(self):
        # Keep host-process inspection separate from the pause and retry contract.
        with mock.patch.object(self.enroller, "_is_path_open_by_process", return_value=False):
            target, kept, rec = self.duplicate("-final-pause")
        expected_bytes = target.read_bytes()
        get_policy = self.broker._get_policy
        paused_states = []

        def pause_when_collecting(conn, key):
            if key == "global_pause" and not paused_states:
                row = conn.execute(
                    "SELECT state FROM enrollment_records WHERE enrollment_id=?",
                    (rec["enrollment_id"],),
                ).fetchone()
                if row is not None and row["state"] == "COLLECTING":
                    paused_states.append(row["state"])
                    self.broker._set_policy(conn, "global_pause", {"paused": True})
            return get_policy(conn, key)

        with (
            mock.patch.object(self.broker, "_get_policy", side_effect=pause_when_collecting),
            mock.patch.object(self.enroller, "_is_path_open_by_process", return_value=False),
        ):
            paused = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(paused_states, ["COLLECTING"], paused)
        self.assertEqual(paused["status"], "SKIPPED_PAUSED_PRE_UNLINK", paused)
        self.assertEqual(paused["reason"], "paused_global_pre_unlink")
        self.assertEqual(paused["action_mode"], "NONE")
        self.assertEqual(paused["actual_outcome"], "RETAINED")
        self.assertEqual(paused["removed_bytes"], 0)
        self.assertEqual(target.read_bytes(), expected_bytes)
        self.assertEqual(kept.read_bytes(), expected_bytes)
        with self.broker._tx() as conn:
            self.assertTrue(self.broker._get_policy(conn, "global_pause")["paused"])
            row = conn.execute(
                "SELECT state, keep_reason FROM enrollment_records WHERE enrollment_id=?",
                (rec["enrollment_id"],),
            ).fetchone()
            self.assertEqual(tuple(row), ("VERIFIED_ELIGIBLE", ""))
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM ops WHERE artifact_id=?", (rec["enrollment_id"],),
            ).fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM receipts WHERE task_id=?", (rec["enrollment_id"],),
            ).fetchone()[0], 0)

        self.broker.set_pause(False)
        with mock.patch.object(self.enroller, "_is_path_open_by_process", return_value=False):
            collected = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(collected["status"], "COLLECTED", collected)
        self.assertEqual(collected["actual_outcome"], "PERMANENTLY_DELETED")
        self.assertFalse(target.exists())
        self.assertEqual(kept.read_bytes(), expected_bytes)
        with self.broker._tx() as conn:
            self.assertEqual(conn.execute(
                "SELECT state FROM ops WHERE op_id=?", (collected["operation_id"],),
            ).fetchone()[0], "completed")
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM receipts WHERE op_id=?", (collected["operation_id"],),
            ).fetchone()[0], 1)

    def test_broker_fence_excludes_pause_writer_until_unlink_sync_and_receipt(self):
        target, _, rec = self.duplicate()
        writer_started = threading.Event()
        writer_done = threading.Event()
        errors = []
        writer = None
        unlink = os.unlink
        sync = executor_platform.sync_directory

        def pause_writer():
            writer_started.set()
            try:
                other = jualm.JualmBroker(str(self.root / "state"))
                other.set_pause(True)
            except BaseException as error:
                errors.append(error)
            finally:
                writer_done.set()

        def fenced_unlink(path, *, dir_fd=None):
            nonlocal writer
            if path == target.name:
                writer = threading.Thread(target=pause_writer)
                writer.start()
                self.assertTrue(writer_started.wait(2))
                self.assertFalse(writer_done.wait(0.1))
            return unlink(path, dir_fd=dir_fd)

        def fenced_sync(fd):
            self.assertFalse(writer_done.is_set())
            return sync(fd)

        with mock.patch.object(jualm_intelligence.os, "unlink", side_effect=fenced_unlink), \
                mock.patch.object(executor_platform, "sync_directory", side_effect=fenced_sync):
            result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        if writer is not None:
            writer.join(5)
        self.assertFalse(errors)
        self.assertTrue(writer_done.is_set())
        self.assertEqual(result["status"], "COLLECTED", result)
        with self.broker._tx() as conn:
            self.assertIsNotNone(conn.execute("SELECT 1 FROM receipts WHERE receipt_id=?", (result["receipt_id"],)).fetchone())

    def test_namespace_sync_failure_retains_durable_unknown_intent(self):
        target, _, rec = self.duplicate()
        with mock.patch.object(executor_platform, "sync_directory", side_effect=OSError("fixture sync failure")):
            with self.assertRaises(OSError):
                self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertFalse(target.exists())
        with self.broker._tx() as conn:
            row = conn.execute("SELECT state FROM enrollment_records WHERE enrollment_id=?", (rec["enrollment_id"],)).fetchone()
            self.assertEqual(row["state"], "REVIEW_QUEUE")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM receipts WHERE task_id=?", (rec["enrollment_id"],)).fetchone()[0], 0)
        again = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(again["status"], "KEEP_NOT_ELIGIBLE")

    def test_managed_legacy_intent_is_durable_before_unlink_and_completes_once(self):
        target, aid, _ = self.managed()
        rec = self.managed_enrollment(target)
        unlink = os.unlink
        observed = []

        def checked_unlink(path, *, dir_fd=None):
            if path == target.name:
                snapshot = sqlite3.connect(self.broker.db_path)
                try:
                    observed.append(snapshot.execute("SELECT state FROM artifacts WHERE artifact_id=?", (aid,)).fetchone()[0])
                    operation = snapshot.execute("SELECT state FROM ops WHERE artifact_id=? AND action='enrollment_unlink'", (aid,)).fetchone()
                    self.assertEqual(operation[0], "intent")
                finally:
                    snapshot.close()
            return unlink(path, dir_fd=dir_fd)

        with mock.patch.object(jualm_intelligence.os, "unlink", side_effect=checked_unlink):
            result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(observed, ["RESERVED"])
        self.assertEqual(result["status"], "COLLECTED", result)
        with self.broker._tx() as conn:
            self.assertEqual(conn.execute("SELECT state FROM ops WHERE op_id=?", (result["operation_id"],)).fetchone()[0], "completed")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM receipts WHERE op_id=?", (result["operation_id"],)).fetchone()[0], 1)
        self.assertEqual(self.broker.get_artifact(aid)["state"], "VERIFIED_REMOVED")

    def test_class_b_label_cannot_bypass_registered_canonical_protection(self):
        target, aid, _ = self.managed()
        kept = self.file("kept-managed.txt", target.read_bytes())
        with self.broker._tx() as conn:
            conn.execute("UPDATE artifacts SET role='canonical', state='KEEP' WHERE artifact_id=?", (aid,))
        rec = self.enroller.enroll_file(
            source_kind="discovery_file", target_path=str(target), category="verified_duplicates",
            decision_class=B, retained_copy_path=str(kept))
        with self.broker._tx() as conn:
            conn.execute("UPDATE enrollment_records SET state='VERIFIED_ELIGIBLE', decision_class=? WHERE enrollment_id=?", (B, rec["enrollment_id"]))
        result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertTrue(target.exists())
        self.assertEqual(self.broker.get_artifact(aid)["role"], "canonical")

    def test_native_case_alias_cannot_bypass_canonical_or_paused_registered_root(self):
        target, aid, _ = self.managed()
        alias = target.with_name(target.name.upper())
        if not alias.exists() or not os.path.samefile(target, alias):
            self.skipTest("requires a case-insensitive filesystem")
        kept = self.file("kept-case-alias.txt", target.read_bytes())
        with self.broker._tx() as conn:
            conn.execute("UPDATE artifacts SET role='canonical', state='KEEP' WHERE artifact_id=?", (aid,))
        for paused in (0, 1):
            with self.subTest(root_paused=paused):
                with self.broker._tx() as conn:
                    conn.execute("UPDATE roots SET paused=?", (paused,))
                rec = self.enroller.enroll_file(
                    source_kind="discovery_file", target_path=str(alias), category="verified_duplicates",
                    decision_class=B, retained_copy_path=str(kept))
                with self.broker._tx() as conn:
                    conn.execute("UPDATE enrollment_records SET state='VERIFIED_ELIGIBLE', decision_class=? WHERE enrollment_id=?", (B, rec["enrollment_id"]))
                result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
                self.assertEqual(result["actual_outcome"], "RETAINED", result)
                self.assertEqual(target.read_bytes(), kept.read_bytes())
                self.assertTrue(os.path.samefile(target, alias))
                self.assertEqual(self.broker.get_artifact(aid)["state"], "KEEP")
                with self.broker._tx() as conn:
                    self.assertEqual(conn.execute("SELECT COUNT(*) FROM ops WHERE artifact_id=?", (aid,)).fetchone()[0], 0)

    def test_native_unicode_alias_cannot_bypass_registered_evidence(self):
        existing, _, common = self.managed()
        target = existing.with_name("caf\u00e9.log")
        target.write_bytes(b"unique registered evidence content")
        alias = target.with_name("cafe\u0301.log")
        if not alias.exists() or not os.path.samefile(target, alias):
            self.skipTest("requires a normalization-insensitive filesystem")
        aid = self.broker.publish_event(
            event_type="register", event_id="unicode-register", sequence=4,
            path=str(target), role="evidence", **common)["artifact_id"]
        kept = self.file("kept-unicode-alias.txt", target.read_bytes())
        rec = self.enroller.enroll_file(
            source_kind="discovery_file", target_path=str(alias), category="verified_duplicates",
            decision_class=B, retained_copy_path=str(kept))
        with self.broker._tx() as conn:
            conn.execute("UPDATE enrollment_records SET state='VERIFIED_ELIGIBLE', decision_class=? WHERE enrollment_id=?", (B, rec["enrollment_id"]))
        result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertEqual(target.read_bytes(), kept.read_bytes())
        self.assertEqual(self.broker.get_artifact(aid)["role"], "evidence")

    def test_managed_class_b_collects_through_same_artifact_reservation(self):
        target, aid, _ = self.managed()
        kept = self.file("kept-managed.txt", target.read_bytes())
        rec = self.enroller.enroll_file(
            source_kind="discovery_file", target_path=str(target), category="verified_duplicates",
            decision_class=B, retained_copy_path=str(kept))
        self.assertEqual(rec["state"], "VERIFIED_ELIGIBLE", rec)
        result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["status"], "COLLECTED", result)
        self.assertEqual(self.broker.get_artifact(aid)["state"], "VERIFIED_REMOVED")
        with self.broker._tx() as conn:
            row = conn.execute("SELECT artifact_id, state FROM ops WHERE op_id=?", (result["operation_id"],)).fetchone()
            self.assertEqual(tuple(row), (aid, "completed"))

    def test_managed_unknown_namespace_effect_cannot_be_replayed_by_l1(self):
        target, aid, _ = self.managed()
        rec = self.managed_enrollment(target)
        with mock.patch.object(executor_platform, "sync_directory", side_effect=OSError("fixture sync failure")):
            with self.assertRaises(OSError):
                self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(self.broker.get_artifact(aid)["state"], "REVIEW")
        with self.broker._tx() as conn:
            self.assertEqual(conn.execute("SELECT state FROM ops WHERE artifact_id=?", (aid,)).fetchone()[0], "unknown")
        target.write_bytes(b"new unique data after interrupted effect")
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.assertEqual(target.read_bytes(), b"new unique data after interrupted effect")

    def test_refused_final_managed_proof_restores_only_no_effect_reservation(self):
        target, aid, _ = self.managed()
        inspect = self.enroller._is_path_open_by_process
        proof = jualm_intelligence.verified_managed_disposable_proof
        refused_ops = []

        def inspect_fixture(path, *, own_fd=None):
            if path == str(target):
                return False
            return inspect(path, own_fd=own_fd)

        def refuse_reserved(broker, conn, path, **kwargs):
            artifact, reason = proof(broker, conn, path, **kwargs)
            op_id = kwargs.get("reservation_op_id")
            if op_id:
                self.assertIsNotNone(artifact)
                refused_ops.append(op_id)
                return None, "fixture_final_proof_refused"
            return artifact, reason

        with (
            mock.patch.object(self.enroller, "_is_path_open_by_process", side_effect=inspect_fixture),
            mock.patch.object(jualm_intelligence, "verified_managed_disposable_proof", side_effect=refuse_reserved),
        ):
            rec = self.managed_enrollment(target)
            self.assertEqual(rec["state"], "VERIFIED_ELIGIBLE", rec)
            result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["status"], "KEEP_FINAL_FENCE_CHANGED", result)
        self.assertEqual(result["reason"], "fixture_final_proof_refused", result)
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertEqual(result["removed_bytes"], 0, result)
        self.assertTrue(target.exists())
        self.assertIn(self.broker.get_artifact(aid)["state"], ("SEALED", "ELIGIBLE", "WAITING_REFS"))
        self.assertEqual(len(refused_ops), 1, result)
        with self.broker._tx() as conn:
            reserved = conn.execute("SELECT op_id, state FROM ops WHERE artifact_id=?", (aid,)).fetchall()
        self.assertEqual([tuple(row) for row in reserved], [(refused_ops[0], "reconciled")], result)

    def test_category_byte_budget_blocks_legacy_before_effect(self):
        target, aid, _ = self.managed()
        rec = self.managed_enrollment(target)
        self.policy("managed_scratch", max_batch_bytes=1)
        result = self.enroller.collect_enrolled_file(rec["enrollment_id"])
        self.assertEqual(result["reason"], "category_byte_budget_exceeded", result)
        self.assertEqual(result["actual_outcome"], "RETAINED")
        self.assertTrue(target.exists())
        self.assertIn(self.broker.get_artifact(aid)["state"], ("SEALED", "ELIGIBLE", "WAITING_REFS"))

    def test_registered_size_change_is_rejected_without_hashing(self):
        target, _, _ = self.managed()
        target.write_bytes(b"replacement larger than the registered content" * 10)
        with self.broker._tx() as conn:
            with mock.patch.object(jualm_intelligence, "compute_full_sha256") as hashing:
                artifact, reason = jualm_intelligence.verified_managed_disposable_proof(self.broker, conn, str(target))
            hashing.assert_not_called()
        self.assertIsNone(artifact)
        self.assertEqual(reason, "managed_artifact_identity_changed")


if __name__ == "__main__":
    unittest.main()
