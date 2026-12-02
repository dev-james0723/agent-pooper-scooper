"""Regression checks for cache provenance, independent of directory names."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from agent_pooper_scooper import jualm, jualm_adapters, jualm_controller, jualm_intelligence
from test_jualm_psi_acceptance import _age_path
import test_jualm_psi_acceptance as psi_acceptance


class CacheProvenanceSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aps_cache_proof_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.broker = jualm.JualmBroker.initialize(str(self.root / "state"))
        self.ctrl = jualm_controller.StorageTargetController(self.broker)

    def make_cache(self, name="target", marker="Cargo.toml"):
        project = self.root / "project"
        cache = project / name
        cache.mkdir(parents=True)
        (project / marker).write_text("fixture")
        content = cache / "unique.txt"
        content.write_text("unique user content")
        _age_path(str(content), 120)
        _age_path(str(cache), 120)
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete",
            allowed_roots=[str(project)], min_stale_hours=24,
        )
        return project, cache, content

    def collect(self, cache):
        with mock.patch.object(
            jualm_adapters, "_live_process_snapshot_with_status",
            return_value=(set(), "fixture idle", True),
        ), mock.patch.object(jualm_adapters, "_cache_open_file_blocker", return_value=None):
            return jualm_adapters.BuildCacheAdapter.collect_cache(
                str(cache), stale_hours=24, broker=self.broker,
            )

    def test_stale_unique_content_is_not_proof_of_disposability(self):
        _project, cache, content = self.make_cache()
        result = self.collect(cache)
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertEqual(content.read_text(), "unique user content")

    def test_tracked_cache_named_directory_is_preserved(self):
        project, cache, content = self.make_cache()
        subprocess.run(["git", "-C", str(project), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(project), "add", "target/unique.txt"], check=True)
        result = self.collect(cache)
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertTrue(content.exists())

    def test_report_directory_is_not_disposable_evidence(self):
        _project, cache, content = self.make_cache("test-results", "package.json")
        result = self.collect(cache)
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertTrue(content.exists())

    def test_node_modules_lockfile_does_not_prove_local_edits_disposable(self):
        project, cache, content = self.make_cache("node_modules", "package-lock.json")
        (project / "package.json").write_text("{}")
        _age_path(str(content), 240)
        _age_path(str(cache), 240)
        result = self.collect(cache)
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertTrue(content.exists())

    def test_discovery_does_not_offer_unknown_project_tree_for_automatic_deletion(self):
        project, cache, _content = self.make_cache()
        with mock.patch.object(jualm_adapters, "_live_process_snapshot", return_value=(set(), "fixture idle")):
            report = jualm_adapters.BuildCacheAdapter.discover_caches(
                [str(project)], stale_hours=24, include_shared_global=False,
            )
        matches = [item for item in report["caches"] if item["path"] == str(cache)]
        self.assertEqual(len(matches), 1)
        self.assertNotEqual(matches[0]["decision_class"], jualm_intelligence.CLASS_A)
        self.assertEqual(report["eligible_count"], 0)

    def managed_cache(self):
        project, cache, content = psi_acceptance.JualmPsiAcceptanceTests._make_cold_project_cache(self)
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete",
            allowed_roots=[project], min_stale_hours=24,
        )
        return Path(project), Path(cache), Path(content)

    def test_category_byte_budget_blocks_direct_collector(self):
        project, cache, content = self.managed_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete",
            allowed_roots=[str(project)], min_stale_hours=24, max_batch_bytes=8192,
        )
        result = self.collect(cache)
        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertEqual(result["reason"], "category_byte_budget_exceeded")
        self.assertTrue(content.exists())

    def test_missing_expected_member_refuses_before_any_deletion(self):
        _project, cache, content = self.make_cache()
        st = content.stat()
        identity = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        expected = {str(content): identity, str(cache / "already-gone.txt"): identity}
        with self.assertRaises(jualm_adapters._DirectoryPreflightError):
            jualm_adapters._safe_remove_directory_tree(str(cache), verified_files=expected)
        self.assertTrue(content.exists())

    def test_uncertain_cache_effect_blocks_l1_and_legacy_routes(self):
        _project, cache, content = self.managed_cache()
        with mock.patch.object(jualm_adapters, "_safe_remove_directory_tree", side_effect=RuntimeError("simulated crash after durable intent")):
            with self.assertRaises(RuntimeError):
                self.collect(cache)
        with self.broker._tx() as conn:
            art = conn.execute("SELECT * FROM artifacts WHERE basename='c1.bin'").fetchone()
            self.assertEqual(art["state"], "RESERVED")
            pending = conn.execute("SELECT count(*) FROM ops WHERE artifact_id=? AND state='intent'", (art["artifact_id"],)).fetchone()[0]
            self.assertEqual(pending, 1)
            proof, _reason = jualm_intelligence.verified_managed_disposable_proof(self.broker, conn, str(content))
            self.assertIsNone(proof)
        self.broker.sweep(trigger="test-uncertain-cache")
        self.assertTrue(content.exists())
        legacy = jualm_intelligence.LegacyEnrollmentBroker(self.broker).enroll_file(
            source_kind="build_cache", target_path=str(content), category="build_caches",
            decision_class=jualm_intelligence.CLASS_A,
        )
        self.assertNotEqual(legacy["state"], "VERIFIED_ELIGIBLE", legacy)
        self.assertTrue(content.exists())

    def test_member_disappearance_during_remove_is_unknown_not_success(self):
        _project, cache, content = self.managed_cache()
        original_remove = jualm_adapters._safe_remove_directory_tree
        original_scandir = os.scandir
        original_unlink = os.unlink
        calls = 0

        def interrupted_remove(*args, **kwargs):
            def directory_scan(path):
                nonlocal calls
                if isinstance(path, int):
                    calls += 1
                    if calls == 2:
                        original_unlink(content)
                return original_scandir(path)
            with mock.patch.object(os, "scandir", side_effect=directory_scan):
                return original_remove(*args, **kwargs)

        with mock.patch.object(jualm_adapters, "_safe_remove_directory_tree", side_effect=interrupted_remove):
            result = self.collect(cache)
        self.assertEqual(result["actual_outcome"], "UNKNOWN_EFFECT", result)
        with self.broker._tx() as conn:
            row = conn.execute("SELECT state FROM artifacts WHERE basename='c1.bin'").fetchone()
            self.assertEqual(row["state"], "REVIEW")
            self.assertEqual(conn.execute("SELECT count(*) FROM receipts WHERE trigger_name='build_cache_cleanup'").fetchone()[0], 0)

    def test_proof_byte_budget_fails_closed(self):
        _project, cache, content = self.managed_cache()
        with self.broker._tx() as conn:
            proof, reason = jualm_adapters.BuildCacheAdapter._verified_cache_contents(
                self.broker, conn, str(cache), max_proof_bytes=1,
            )
        self.assertFalse(proof)
        self.assertEqual(reason, "cache_provenance_byte_budget_exceeded")
        self.assertTrue(content.exists())

    def test_hash_expired_deadline_fails_closed(self):
        _project, _cache, content = self.make_cache()
        with self.assertRaises(jualm.JualmError) as raised:
            jualm_intelligence.compute_full_sha256(str(content), deadline_monotonic=0)
        self.assertEqual(raised.exception.code, "hash_deadline_exceeded")
        self.assertTrue(content.exists())

    def test_discovery_expired_deadline_does_not_scan(self):
        project, _cache, content = self.make_cache()
        with mock.patch.object(jualm_adapters, "_live_process_snapshot", return_value=(set(), "fixture idle")):
            report = jualm_adapters.BuildCacheAdapter.discover_caches(
                [str(project)], include_shared_global=False, broker=self.broker,
                deadline_monotonic=0,
            )
        self.assertEqual(report["caches"], [])
        self.assertTrue(report["scan_truncated"])
        self.assertTrue(content.exists())

    def test_collection_expired_deadline_retains_everything(self):
        _project, cache, content = self.managed_cache()
        result = jualm_adapters.BuildCacheAdapter.collect_cache(
            str(cache), broker=self.broker, deadline_monotonic=0,
        )
        self.assertEqual(result["status"], "KEEP_CACHE_DEADLINE_EXCEEDED")
        self.assertEqual(result["actual_outcome"], "RETAINED")
        self.assertTrue(content.exists())
