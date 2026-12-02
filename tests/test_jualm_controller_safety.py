"""Adversarial controller, broker policy, media and migration safety checks."""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_pooper_scooper import executor_platform, jualm, jualm_controller, jualm_discovery


class ControllerSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aps-controller-safety-")
        self.root = Path(self.tmp.name).resolve()
        self.broker = jualm.JualmBroker.initialize(str(self.root / "state"))
        self.ctrl = jualm_controller.StorageTargetController(self.broker)
        self.managed = self.root / "managed"
        info = self.broker.grant_root(str(self.managed), label="test", is_external=False)
        self.root_id = info["root_id"]
        self.broker.run_root_canary(self.root_id)
        self.serial = 0

    def tearDown(self):
        self.tmp.cleanup()

    def artifact(self, *, role="scratch", payload=b"disposable\n" * 1024):
        self.serial += 1
        tag = str(self.serial)
        common = dict(task_id="task_" + tag, session_id="session_" + tag,
                      producer_id="producer_" + tag, provider="aps")
        allocation = self.broker.allocate_task_scratch(**common)
        path = Path(allocation["scratch_dir"]) / "capture.mp4"
        path.write_bytes(payload)
        registered = self.broker.publish_event(
            **common, event_type="register", event_id="register_" + tag, sequence=1,
            path=str(path), role=role, regeneration_ref="test:regenerate")
        aid = registered["artifact_id"]
        if role in jualm.DISPOSABLE_ROLES:
            self.broker.publish_event(**common, event_type="seal", event_id="seal_" + tag,
                                      sequence=2, artifact_id=aid)
            self.broker.publish_event(**common, event_type="checkpoint_verified",
                                      event_id="checkpoint_" + tag, sequence=3, artifact_id=aid)
        return path, aid, common

    def media_args(self):
        manifest = self.root / "manifest.json"
        manifest.write_text('{"capture":"complete"}')
        output = self.root / "compressed"
        output.mkdir(mode=0o700, exist_ok=True)
        return dict(manifest_path=str(manifest), coverage_map={"frames": [1, 2]},
                    output_dir=str(output), min_headroom_bytes=0)

    def category(self, **changes):
        return self.ctrl.set_category_policy("managed_scratch", mode="auto_eligible", **changes)

    def test_sweep_obeys_disabled_category_for_every_trigger(self):
        path, _, _ = self.artifact()
        self.ctrl.set_category_policy("managed_scratch", mode="disabled")
        for trigger in ("periodic", "event_checkpoint", "autopilot_5m_sweep", "controller:test"):
            result = self.broker.sweep(trigger=trigger)
            self.assertEqual(result["removed_count"], 0)
            self.assertTrue(path.exists())
        self.ctrl.set_category_policy("managed_scratch", mode="auto_eligible")
        self.assertEqual(self.broker.sweep()["removed_count"], 1)

    def test_sweep_obeys_exact_scope_collection_mode_and_volume_device_pause(self):
        path, _, _ = self.artifact()
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        self.category(allowed_roots=[str(elsewhere)])
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.category(allowed_roots=[str(self.managed)], collection_mode="disabled")
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.category(collection_mode="recovery_copy_then_delete")
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.category(collection_mode="permanent_delete")
        # The mount path is a sibling, so lexical prefix matching would miss it.
        self.ctrl.set_volume_target("test-volume", str(elsewhere), paused=True)
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.assertTrue(path.exists())
        self.ctrl.set_volume_pause("test-volume", False)
        self.assertEqual(self.broker.sweep()["removed_count"], 1)

    def test_sweep_rejects_symlink_scope_and_protected_exclusion(self):
        path, _, _ = self.artifact()
        alias = self.root / "alias"
        alias.symlink_to(self.managed, target_is_directory=True)
        self.category(allowed_roots=[str(alias)])
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.category(allowed_roots=[str(self.managed)])
        with self.broker._tx() as conn:
            conn.execute("INSERT INTO protected_exclusions VALUES(?,?,?,?)",
                         ("exclude", str(path), "owner retained", jualm._utc_now()))
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.assertTrue(path.exists())

    def test_cache_lease_protects_managed_members_from_direct_l1_sweep(self):
        path, _, _ = self.artifact()
        now = jualm._utc_now()
        with self.broker._tx() as conn:
            conn.execute("INSERT INTO cache_lease VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                ("cache-reader", "fixture-cache", str(path.parent), "fixture-volume", "fixture-task",
                 1, "", "", "ACTIVE", time.time() + 60, now, now))
        for state in ("ACTIVE", "EXPIRED"):
            with self.broker._tx() as conn:
                conn.execute("UPDATE cache_lease SET state=? WHERE lease_id='cache-reader'", (state,))
            self.assertEqual(self.broker.sweep()["removed_count"], 0)
            self.assertTrue(path.exists())
        with self.broker._tx() as conn:
            conn.execute("UPDATE cache_lease SET cache_path='relative/path' WHERE lease_id='cache-reader'")
        self.assertEqual(self.broker.sweep()["removed_count"], 0)
        self.assertTrue(path.exists())
        with self.broker._tx() as conn:
            conn.execute("UPDATE cache_lease SET state='RELEASED' WHERE lease_id='cache-reader'")
        self.assertEqual(self.broker.sweep()["removed_count"], 1)

    def test_sweep_rechecks_changed_policy_after_durable_intent(self):
        path, aid, _ = self.artifact()
        original = self.broker._v2_collection_denial
        calls = 0

        def change_policy(conn, target, **kwargs):
            nonlocal calls
            result = original(conn, target, **kwargs)
            calls += 1
            if calls == 1:
                conn.execute("UPDATE category_policies SET collection_mode='disabled' WHERE category='managed_scratch'")
            return result

        with mock.patch.object(self.broker, "_v2_collection_denial", side_effect=change_policy):
            result = self.broker.sweep()
        self.assertGreaterEqual(calls, 2)
        self.assertEqual(result["removed_count"], 0)
        self.assertTrue(path.exists())
        with self.broker._tx() as conn:
            self.assertEqual(conn.execute("SELECT state FROM artifacts WHERE artifact_id=?", (aid,)).fetchone()[0], "SEALED")
            self.assertEqual(conn.execute("SELECT state FROM ops WHERE artifact_id=?", (aid,)).fetchone()[0], "reconciled")

    def test_controller_l1_honors_scope_and_budget(self):
        path, _, _ = self.artifact()
        elsewhere = self.root / "outside"
        elsewhere.mkdir()
        self.category(allowed_roots=[str(elsewhere)])
        result = self.ctrl.run_cycle(execute=True, search_roots=[], max_actions=1,
            include_worktrees=False, include_caches=False, include_archives=False,
            include_duplicates=False, include_docker_cache=False, include_enrolled=False)
        self.assertEqual(result["accounting"]["verified_logical_bytes_removed"], 0)
        self.assertTrue(path.exists())

    def test_accounting_counts_persisted_effect_once_and_deduplicates_native_receipts(self):
        path, _, _ = self.artifact()
        size = path.stat().st_size
        removed = self.broker.sweep()
        with self.broker._tx() as conn:
            for rid, op, body in (
                ("native1", "op_native", {"actual_outcome": "PERMANENTLY_DELETED",
                    "verified_removed": {"logical_bytes": 123, "allocated_bytes": 4096}}),
                ("native2", "op_native", {"actual_outcome": "PERMANENTLY_DELETED",
                    "verified_removed": {"logical_bytes": 123, "allocated_bytes": 4096}}),
                ("cache1", "op_cache", {"actual_outcome": "PERMANENTLY_DELETED",
                    "accounting_in_artifacts": True, "logical_bytes_removed": size,
                    "allocated_bytes_removed": removed["removed_allocated_bytes"]}),
                ("unknown1", "op_unknown", {"actual_outcome": "UNKNOWN_EFFECT",
                    "logical_bytes_removed": 9000, "allocated_bytes_removed": 9000}),
            ):
                trigger = "build_cache_cleanup" if rid == "cache1" else "worktree_retirement"
                conn.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",
                    (rid, op, "native-task", "native-session", "adapter", "aps", trigger,
                     json.dumps(body), jualm._utc_now()))
        with mock.patch.object(jualm_controller, "_query_apfs_local_snapshots", return_value=[]):
            report = self.ctrl.compute_accounting(
                verified_logical_removed=size,
                verified_allocated_removed=removed["removed_allocated_bytes"],
                free_before_bytes=100, free_after_bytes=500)
        self.assertEqual(report["verified_logical_bytes_removed"], size)
        self.assertEqual(report["cumulative_verified_logical_bytes_removed"], size + 123)
        self.assertEqual(report["cumulative_verified_allocated_bytes_removed"],
                         removed["removed_allocated_bytes"] + 4096)
        self.assertEqual(report["actual_volume_free_space_delta_bytes"], 400)
        self.assertIsNone(report["causal_reclaim_bytes"])

    def test_positive_volume_delta_is_never_reported_as_causal_reclaim(self):
        self.artifact()
        dev = self.managed.stat().st_dev
        calls = 0

        def capacity(*args, **kwargs):
            nonlocal calls
            calls += 1
            return {"device": dev, "free_bytes": 1000 * calls}

        with mock.patch.object(jualm, "_volume_usage_nofollow", side_effect=capacity):
            result = self.broker.sweep()
        self.assertEqual(result["removed_count"], 1)
        self.assertIsNone(result["capacity"]["causal_reclaim_bytes"])

    def test_media_retains_unregistered_and_evidence_sources(self):
        args = self.media_args()
        original = self.root / "original.mp4"
        original.write_bytes(b"unique original")
        result = self.ctrl.optimize_media_evidence(str(original), **args)
        self.assertEqual(result["status"], "KEEP_MANAGED_DISPOSABLE_PROOF_REQUIRED")
        self.assertEqual(original.read_bytes(), b"unique original")
        evidence, _, _ = self.artifact(role="evidence")
        result = self.ctrl.optimize_media_evidence(str(evidence), **args)
        self.assertEqual(result["status"], "KEEP_MANAGED_DISPOSABLE_PROOF_REQUIRED")
        self.assertTrue(evidence.exists())

    def test_media_collision_preserves_existing_output_and_source(self):
        path, _, _ = self.artifact()
        args = self.media_args()
        output = Path(args["output_dir"]) / (path.name + ".gz")
        output.write_bytes(b"existing owner's output")
        result = self.ctrl.optimize_media_evidence(str(path), **args)
        self.assertEqual(result["status"], "KEEP_OUTPUT_EXISTS")
        self.assertTrue(path.exists())
        self.assertEqual(output.read_bytes(), b"existing owner's output")

    def test_media_registered_roundtrip_has_one_durable_receipt_and_replay(self):
        payload = b"lossless frame data\n" * 32768
        path, aid, _ = self.artifact(payload=payload)
        args = self.media_args()
        result = self.ctrl.optimize_media_evidence(str(path), **args)
        self.assertEqual(result["status"], "COLLECTED_MEDIA_LOSSLESS", result)
        self.assertFalse(path.exists())
        self.assertEqual(gzip.decompress(Path(result["compressed_path"]).read_bytes()), payload)
        self.assertEqual(result["roundtrip_sha256"], hashlib.sha256(payload).hexdigest())
        replay = self.ctrl.optimize_media_evidence(str(path), **args)
        self.assertEqual(replay["receipt_id"], result["receipt_id"])
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(replay["actual_outcome"], "NO_NEW_EFFECT")
        self.assertEqual(replay["logical_bytes_removed"], 0)
        self.assertEqual(replay["allocated_bytes_removed"], 0)
        path.write_bytes(b"a new unique original at a reused path")
        retained = self.ctrl.optimize_media_evidence(str(path), **args)
        self.assertEqual(retained["actual_outcome"], "RETAINED")
        self.assertEqual(path.read_bytes(), b"a new unique original at a reused path")
        path.unlink()
        Path(result["compressed_path"]).unlink()
        missing = self.ctrl.optimize_media_evidence(str(path), **args)
        self.assertEqual(missing["status"], "KEEP_PRIOR_OUTPUT_UNVERIFIABLE")
        self.assertEqual(missing["logical_bytes_removed"], 0)
        with self.broker._tx() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM receipts WHERE trigger_name='media_lossless'").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT state FROM artifacts WHERE artifact_id=?", (aid,)).fetchone()[0], "VERIFIED_REMOVED")
            self.assertEqual(conn.execute("SELECT state FROM ops WHERE op_id=?", (result["operation_id"],)).fetchone()[0], "completed")

    def test_media_final_pause_retains_source_and_removes_only_own_output(self):
        path, _, _ = self.artifact()
        args = self.media_args()
        original = self.broker._v2_collection_denial
        calls = 0

        def pause(conn, target, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.broker._set_policy(conn, "global_pause", {"paused": True})
            return original(conn, target, **kwargs)

        with mock.patch.object(self.broker, "_v2_collection_denial", side_effect=pause):
            result = self.ctrl.optimize_media_evidence(str(path), **args)
        self.assertEqual(result["actual_outcome"], "RETAINED")
        self.assertTrue(path.exists())
        self.assertFalse((Path(args["output_dir"]) / (path.name + ".gz")).exists())

    def test_media_ordinary_reader_without_flock_is_retained(self):
        path, _, _ = self.artifact()
        args = self.media_args()
        with path.open("rb"):
            result = self.ctrl.optimize_media_evidence(str(path), **args)
        self.assertEqual(result["actual_outcome"], "RETAINED")
        self.assertEqual(result["reason"], "native_reader_or_inspection_unverifiable")
        self.assertTrue(path.exists())
        self.assertFalse((Path(args["output_dir"]) / (path.name + ".gz")).exists())

    def test_media_namespace_failure_is_unknown_and_preserves_verified_output(self):
        path, aid, _ = self.artifact()
        args = self.media_args()
        with mock.patch.object(self.ctrl.enrollment, "_is_path_open_by_process", return_value=False) as readers, \
             mock.patch.object(executor_platform, "sync_directory", side_effect=[None, OSError("sync failed")]):
            result = self.ctrl.optimize_media_evidence(str(path), **args)
        readers.assert_called_once_with(str(path), own_fd=mock.ANY)
        self.assertEqual(result["actual_outcome"], "UNKNOWN_EFFECT", result)
        self.assertEqual(result["logical_bytes_removed"], 0)
        self.assertTrue((Path(args["output_dir"]) / (path.name + ".gz")).exists())
        with self.broker._tx() as conn:
            self.assertEqual(conn.execute("SELECT state FROM artifacts WHERE artifact_id=?", (aid,)).fetchone()[0], "REVIEW")
            self.assertEqual(conn.execute("SELECT state FROM ops WHERE op_id=?", (result["operation_id"],)).fetchone()[0], "unknown")

    def test_scheduler_is_opt_in_scoped_bounded_and_nonrecursive(self):
        with mock.patch.object(jualm_controller.StorageTargetController, "run_cycle") as run:
            self.assertEqual(self.broker._run_due_storage_controller(10000)["status"], "disabled")
            run.assert_not_called()
            self.broker.configure_controller_maintenance(enabled=True, include_build_caches=True,
                max_actions=500, max_bytes=10**12, max_seconds=60)
            self.assertEqual(self.broker._run_due_storage_controller(10000)["status"], "no_authorized_categories")
            run.assert_not_called()
        self.ctrl.set_category_policy("build_caches", mode="auto_eligible",
            allowed_roots=[str(self.managed)], collection_mode="permanent_delete")
        with mock.patch.object(jualm_controller.StorageTargetController, "evaluate_volumes",
                return_value=[{"mounted": True, "paused": False, "target_met": False}]), \
             mock.patch.object(jualm_controller.StorageTargetController, "run_cycle",
                return_value={"run_id": "test", "accounting": {}}) as run:
            self.assertTrue(self.broker._run_due_storage_controller(10000)["ran"])
            kwargs = run.call_args.kwargs
            self.assertEqual(kwargs["search_roots"], [str(self.managed)])
            self.assertEqual(kwargs["max_actions"], 5)
            self.assertEqual(kwargs["max_bytes"], jualm.PILOT_MAX_BYTES)
            self.assertEqual(kwargs["max_seconds"], 5.0)
            self.assertFalse(kwargs["include_managed_scratch"])
            self.assertFalse(kwargs["include_worktrees"])
            self.assertFalse(kwargs["include_docker_cache"])
            self.assertFalse(kwargs["include_archives"])
            self.assertEqual(self.broker._run_due_storage_controller(10001)["status"], "not_due")
            self.assertEqual(run.call_count, 1)

    def test_existing_background_maintenance_invokes_optional_controller(self):
        now = time.time()
        with self.broker._tx() as conn:
            policy = self.broker._get_policy(conn, "pressure_policy")
            policy.update(last_sweep_epoch=now, last_orphan_epoch=now, last_audit_epoch=now)
            self.broker._set_policy(conn, "pressure_policy", policy)
        with mock.patch.object(self.broker, "_external_writer_lock_held", return_value=None), \
             mock.patch.object(self.broker, "_run_due_storage_controller",
                               return_value={"ran": False, "status": "disabled"}) as optional:
            result = self.broker.run_background_maintenance(now=now)
        optional.assert_called_once_with(now)
        self.assertEqual(result["controller_step"]["status"], "disabled")


class MigrationBackupSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aps-migration-safety-")
        self.path = str(Path(self.tmp.name).resolve() / "old.sqlite3")
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("CREATE TABLE artifacts (artifact_id TEXT PRIMARY KEY)")
        self.conn.execute("INSERT INTO artifacts VALUES ('preserved')")
        self.conn.commit()
        os.chmod(self.path, 0o600)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def assert_not_migrated(self):
        self.assertIsNone(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='task_lifecycle'").fetchone())
        self.assertEqual(self.conn.execute("SELECT artifact_id FROM artifacts").fetchone()[0], "preserved")

    def test_backup_chmod_failure_blocks_all_schema_mutation(self):
        with mock.patch.object(jualm_discovery.os, "fchmod", side_effect=PermissionError("blocked")):
            with self.assertRaisesRegex(jualm.JualmError, "sqlite_pre_migration_backup_failed"):
                jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path)
        self.assert_not_migrated()
        self.assertFalse(os.path.lexists(self.path + ".pre-v21.bak"))

    def test_omitted_database_path_cannot_bypass_backup_failure(self):
        with mock.patch.object(jualm_discovery.os, "fchmod", side_effect=PermissionError("blocked")):
            with self.assertRaisesRegex(jualm.JualmError, "sqlite_pre_migration_backup_failed"):
                jualm_discovery.ensure_v2_schema(self.conn)
        self.assert_not_migrated()

    def test_existing_symlink_or_corrupt_backup_blocks_migration(self):
        backup = Path(self.path + ".pre-v21.bak")
        for kind in ("symlink", "corrupt"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    backup.symlink_to(self.path)
                else:
                    backup.write_bytes(b"not a database")
                    backup.chmod(0o600)
                with self.assertRaises(jualm.JualmError):
                    jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path)
                self.assert_not_migrated()
                backup.unlink()

    def test_verified_backup_precedes_additive_migration(self):
        jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path)
        backup = self.path + ".pre-v21.bak"
        self.assertEqual(os.stat(backup).st_mode & 0o777, 0o600)
        with sqlite3.connect(backup) as copied:
            self.assertEqual(copied.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(copied.execute("SELECT artifact_id FROM artifacts").fetchone()[0], "preserved")
            self.assertIsNone(copied.execute("SELECT 1 FROM sqlite_master WHERE name='task_lifecycle'").fetchone())
        self.assertIsNotNone(self.conn.execute("SELECT 1 FROM sqlite_master WHERE name='task_lifecycle'").fetchone())

    def test_broker_initialization_writes_backup_only_to_selected_directory(self):
        root = Path(self.path).parent
        state = root / "broker"
        state.mkdir(mode=0o700)
        db = state / "jualm.sqlite3"
        conn = sqlite3.connect(db)
        try:
            conn.executescript(jualm.SCHEMA_SQL + jualm_discovery.SCHEMA_V2_SQL)
            conn.execute("INSERT INTO policies VALUES ('fixture', '{}', 'fixture')")
            conn.commit()
        finally:
            conn.close()
        recovery = root / "recovery"
        recovery.mkdir(mode=0o700)
        backup = recovery / "legacy.sqlite3"
        protected = recovery / "protected"
        protected.write_bytes(b"keep this unrelated file")

        broker = jualm.JualmBroker.initialize(str(state), migration_backup_path=backup)

        self.assertFalse(Path(str(db) + ".pre-v21.bak").exists())
        self.assertEqual({p.name for p in recovery.iterdir()}, {backup.name, protected.name})
        self.assertEqual(protected.read_bytes(), b"keep this unrelated file")
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        saved = sqlite3.connect(backup)
        try:
            self.assertEqual(saved.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(saved.execute("SELECT body_json FROM policies WHERE policy_key='fixture'").fetchone()[0], "{}")
            self.assertIsNone(saved.execute("SELECT 1 FROM sqlite_master WHERE name='task_lifecycle'").fetchone())
        finally:
            saved.close()
        with broker._tx() as migrated:
            self.assertIsNotNone(migrated.execute("SELECT 1 FROM sqlite_master WHERE name='task_lifecycle'").fetchone())

    def test_explicit_backup_refuses_untrusted_paths_and_preserves_files(self):
        root = Path(self.path).parent
        recovery = root / "recovery"
        recovery.mkdir(mode=0o700)
        leaf = recovery / "linked.sqlite3"
        leaf.symlink_to(self.path)
        alias = root / "alias"
        alias.symlink_to(recovery, target_is_directory=True)
        public = root / "public"
        public.mkdir()
        public.chmod(0o777)
        unrelated = recovery / "conflict.sqlite3"
        unrelated.write_bytes(b"unrelated file")
        unrelated.chmod(0o600)
        sidecar = recovery / "orphan.sqlite3-wal"
        sidecar.symlink_to(self.path)
        missing = root / "missing"
        for path in (
            "relative.sqlite3", f"{recovery}/../backup.sqlite3", leaf,
            alias / "backup.sqlite3", public / "backup.sqlite3",
            missing / "backup.sqlite3", unrelated, self.path, self.path + "-wal",
            recovery / "orphan.sqlite3",
        ):
            with self.subTest(path=path), self.assertRaises(jualm.JualmError):
                jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path, migration_backup_path=path)
            self.assert_not_migrated()
        self.assertTrue(leaf.is_symlink())
        self.assertEqual(unrelated.read_bytes(), b"unrelated file")
        self.assertEqual({p.name for p in recovery.iterdir()}, {leaf.name, unrelated.name, sidecar.name})
        self.assertEqual(list(public.iterdir()), [])
        self.assertFalse(missing.exists())
        self.assertFalse(Path(self.path + ".pre-v21.bak").exists())

    def test_explicit_backup_refuses_to_replace_concurrent_destination(self):
        backup = Path(self.path).parent / "backup.sqlite3"
        native_link = os.link

        def create_collision(*args, **kwargs):
            backup.write_bytes(b"another writer")
            return native_link(*args, **kwargs)

        with mock.patch.object(jualm_discovery.os, "link", side_effect=create_collision):
            with self.assertRaisesRegex(jualm.JualmError, "sqlite_pre_migration_backup_failed"):
                jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path, migration_backup_path=backup)
        self.assert_not_migrated()
        self.assertEqual(backup.read_bytes(), b"another writer")
        self.assertEqual(list(backup.parent.glob("backup.sqlite3.tmp-*")), [])

    def test_compatible_explicit_backup_is_verified_without_replacement(self):
        backup = Path(self.path).parent / "reusable.sqlite3"
        copied = sqlite3.connect(backup)
        try:
            self.conn.backup(copied)
            self.assertEqual(copied.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        finally:
            copied.close()
        backup.chmod(0o600)
        expected_inode = backup.stat().st_ino
        expected_bytes = backup.read_bytes()

        jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path, migration_backup_path=backup)

        self.assertEqual(backup.stat().st_ino, expected_inode)
        self.assertEqual(backup.read_bytes(), expected_bytes)
        self.assertFalse(Path(str(backup) + "-wal").exists())
        self.assertFalse(Path(str(backup) + "-shm").exists())
        self.assertFalse(Path(self.path + ".pre-v21.bak").exists())
        self.assertIsNotNone(self.conn.execute("SELECT 1 FROM sqlite_master WHERE name='task_lifecycle'").fetchone())

    def test_explicit_retry_resyncs_backup_retained_after_directory_sync_failure(self):
        backup = Path(self.path).parent / "retry.sqlite3"
        with mock.patch.object(executor_platform, "sync_directory", side_effect=OSError("blocked")):
            with self.assertRaisesRegex(jualm.JualmError, "sqlite_pre_migration_backup_failed"):
                jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path, migration_backup_path=backup)
        self.assert_not_migrated()
        expected_inode = backup.stat().st_ino
        expected_bytes = backup.read_bytes()
        synced_inodes = []
        native_fsync = os.fsync

        def record_sync(fd):
            synced_inodes.append(os.fstat(fd).st_ino)
            native_fsync(fd)

        with mock.patch.object(jualm_discovery.os, "fsync", side_effect=record_sync), \
             mock.patch.object(executor_platform, "sync_directory", wraps=executor_platform.sync_directory) as sync_dir:
            jualm_discovery.ensure_v2_schema(self.conn, db_path=self.path, migration_backup_path=backup)

        sync_dir.assert_called_once()
        self.assertEqual(synced_inodes[0], expected_inode)
        self.assertEqual(backup.stat().st_ino, expected_inode)
        self.assertEqual(backup.read_bytes(), expected_bytes)
        self.assertIsNotNone(self.conn.execute("SELECT 1 FROM sqlite_master WHERE name='task_lifecycle'").fetchone())


if __name__ == "__main__":
    unittest.main()
