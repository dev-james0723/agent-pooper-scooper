"""Acceptance & Adversarial Test Suite for JUALM v2.0 Proactive Storage Intelligence (PSI-T01 to PSI-T25)."""
from __future__ import annotations

from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from agent_pooper_scooper import (  # noqa: E402
    cli,
    executor_platform,
    jualm,
    jualm_adapters,
    jualm_controller,
    jualm_discovery,
    jualm_intelligence,
)


def _git(repo: str, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GIT_" + "AUTHOR_NAME"] = "APS PSI Test"
    env["GIT_" + "AUTHOR_EMAIL"] = "ci@example.invalid"
    env["GIT_" + "COMMITTER_NAME"] = "APS PSI Test"
    env["GIT_" + "COMMITTER_EMAIL"] = "ci@example.invalid"
    return subprocess.run(
        ["git", "-C", repo, *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )


def _age_path(path: str, hours: float) -> None:
    import time

    ts = time.time() - hours * 3600.0
    os.utime(path, (ts, ts))


class JualmPsiAcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aps_psi_")
        self.root = os.path.realpath(self._tmp.name)
        self.state_dir = os.path.join(self.root, "state")
        self.broker = jualm.JualmBroker.initialize(self.state_dir)
        self.discovery = jualm_discovery.DiscoveryEngine(self.broker)
        self.intel = jualm_intelligence.RedundancyAndIntelligenceEngine(self.broker)
        self.enroll = jualm_intelligence.LegacyEnrollmentBroker(self.broker)
        self.ctrl = jualm_controller.StorageTargetController(self.broker)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_repo_with_origin(self, name: str = "app") -> tuple[str, str]:
        bare = os.path.join(self.root, f"{name}-origin.git")
        repo = os.path.join(self.root, name)
        os.makedirs(repo, exist_ok=True)
        self.assertEqual(_git(self.root, "init", "--bare", bare).returncode, 0)
        self.assertEqual(_git(repo, "init", "-b", "main").returncode, 0)
        Path(os.path.join(repo, "README.md")).write_text("# App\n", encoding="utf-8")
        self.assertEqual(_git(repo, "add", "README.md").returncode, 0)
        self.assertEqual(_git(repo, "commit", "-m", "initial commit").returncode, 0)
        self.assertEqual(_git(repo, "remote", "add", "origin", bare).returncode, 0)
        self.assertEqual(_git(repo, "push", "-u", "origin", "main").returncode, 0)
        return bare, repo

    def _run_cli_json(self, argv: list[str]) -> dict:
        buf = io.StringIO()
        orig = sys.stdout
        try:
            sys.stdout = buf
            rc = cli.main(argv)
        finally:
            sys.stdout = orig
        self.assertEqual(rc, 0, msg=f"CLI failed for {argv}: {buf.getvalue()}")
        return json.loads(buf.getvalue())

    # ------------------------------------------------------------------
    # PSI-T01: Immediate cooperative worktree permanent retirement & restore
    # ------------------------------------------------------------------
    def test_psi_t01_cooperative_worktree_immediate_retirement(self) -> None:
        bare, repo = self._init_repo_with_origin("psi01")
        wt_path = os.path.join(self.root, "wt-coop-1")
        self.assertEqual(_git(repo, "worktree", "add", "-b", "feat/coop-1", wt_path).returncode, 0)
        Path(os.path.join(wt_path, "feature.txt")).write_text("feature code\n", encoding="utf-8")
        self.assertEqual(_git(wt_path, "add", "feature.txt").returncode, 0)
        self.assertEqual(_git(wt_path, "commit", "-m", "feat: coop 1").returncode, 0)
        self.assertEqual(_git(wt_path, "push", "-u", "origin", "feat/coop-1").returncode, 0)
        self.assertEqual(_git(repo, "merge", "--ff-only", "feat/coop-1").returncode, 0)
        self.assertEqual(_git(repo, "push", "origin", "main").returncode, 0)

        self.ctrl.set_category_policy(
            "merged_clean_worktrees",
            mode="auto_eligible",
            allowed_roots=[self.root],
            min_stale_hours=0.0,
            require_recovery_copy=False,
            collection_mode="permanent_delete",
            policy_rev=2,
        )
        bound = jualm_adapters.GitWorktreeAdapter.bind_worktree(
            self.broker,
            worktree_path=wt_path,
            task_id="task_psi01",
            session_id="sess_psi01",
            generation=1,
            retirement_intent=True,
            policy_rev=2,
        )
        self.assertEqual(bound["state"], "BOUND_ACTIVE")

        self.broker.publish_task_lifecycle_event(
            task_id="task_psi01",
            provider="codex",
            event_kind="task_complete",
            generation=1,
            event_seq=1,
            policy_rev=2,
        )
        # Immediate retirement (0s stale threshold for cooperative terminal worktree)
        t0 = os.times()
        res = jualm_adapters.GitWorktreeAdapter.execute_retirement(
            self.broker,
            worktree_id=bound["worktree_id"],
            expected_generation=1,
            expected_policy_rev=2,
            open_pr_branches=set(),
            stale_hours=0.0,
        )
        elapsed_wall = os.times().elapsed - t0.elapsed
        self.assertEqual(res["status"], "COLLECTED_GIT_WORKTREE")
        self.assertEqual(res["action_mode"], "PERMANENT_DELETE")
        self.assertEqual(res["actual_outcome"], "PERMANENTLY_DELETED")
        self.assertFalse(res["trash_moved"])
        self.assertLessEqual(elapsed_wall, 60.0)
        self.assertFalse(os.path.exists(wt_path))
        self.assertEqual(res["branch_preserved"], "feat/coop-1")
        # Branch preserved locally
        br = _git(repo, "branch", "--list", "feat/coop-1")
        self.assertIn("feat/coop-1", br.stdout)
        # Reconstructible manifest outside candidate restores worktree cleanly
        manifest_path = res["manifest_path"]
        self.assertTrue(os.path.isfile(manifest_path))
        rest_dest = os.path.join(self.root, "wt-coop-1-restored")
        rest = jualm_adapters.GitWorktreeAdapter.restore_retired_worktree(manifest_path=manifest_path, dest_path=rest_dest)
        self.assertEqual(rest["status"], "RESTORED_WORKTREE")
        self.assertTrue(os.path.isfile(os.path.join(rest_dest, "feature.txt")))
        _git(repo, "worktree", "remove", "--", rest_dest)

        with self.broker._tx() as conn:
            rcpt_cnt = conn.execute("SELECT COUNT(*) AS c FROM receipts WHERE task_id='task_psi01'").fetchone()["c"]
            self.assertEqual(rcpt_cnt, 1)

    # ------------------------------------------------------------------
    # PSI-T02: Fail-closed blockers for worktrees
    # ------------------------------------------------------------------
    def test_psi_t02_worktree_blockers_fail_closed(self) -> None:
        bare, repo = self._init_repo_with_origin("psi02")

        # 1. Tree-equivalent squash/rebase WITHOUT archival proof or ancestry -> PROTECTED
        wt_sq = os.path.join(self.root, "wt-squash")
        _git(repo, "worktree", "add", "-b", "feat/squash", wt_sq)
        Path(os.path.join(wt_sq, "sq.txt")).write_text("squashed content\n", encoding="utf-8")
        _git(wt_sq, "add", "sq.txt")
        _git(wt_sq, "commit", "-m", "squash source")
        _git(repo, "merge", "--squash", "feat/squash")
        _git(repo, "commit", "-m", "squashed commit on main")
        _git(repo, "push", "origin", "main")
        ev_sq = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(
            wt_sq, stale_hours=0.0, open_pr_branches=set(), require_known_pr_state=True, require_remote_ref=True
        )
        self.assertEqual(ev_sq["decision_class"], jualm_intelligence.CLASS_D)
        self.assertIn("tree_equivalent_without_ancestry_or_archival_proof", ev_sq["reasons"])

        # Adding durable_archival_proof unblocks clean merged-by-proof worktree
        ev_sq_proof = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(
            wt_sq,
            stale_hours=0.0,
            open_pr_branches=set(),
            require_known_pr_state=True,
            require_remote_ref=False,
            durable_archival_proof="sha256:archival-proof-ok",
        )
        self.assertEqual(ev_sq_proof["decision_class"], jualm_intelligence.CLASS_B)

        # 2. Nested .env.local inside ignored node_modules -> BLOCKED!
        wt_ign = os.path.join(self.root, "wt-nested-ign")
        _git(repo, "worktree", "add", "-b", "feat/ign", wt_ign)
        Path(os.path.join(wt_ign, ".gitignore")).write_text("node_modules/\n", encoding="utf-8")
        _git(wt_ign, "add", ".gitignore")
        _git(wt_ign, "commit", "-m", "ignore nm")
        _git(repo, "merge", "--ff-only", "feat/ign")
        _git(repo, "push", "origin", "main")
        nm_secret_dir = os.path.join(wt_ign, "node_modules", ".secrets")
        os.makedirs(nm_secret_dir, exist_ok=True)
        Path(os.path.join(nm_secret_dir, ".env.local")).write_text("LOCAL_DEV_SETTING=placeholder\n", encoding="utf-8")
        ev_ign = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(
            wt_ign, stale_hours=0.0, open_pr_branches=set(), require_known_pr_state=True, require_remote_ref=False
        )
        self.assertEqual(ev_ign["decision_class"], jualm_intelligence.CLASS_D)
        self.assertTrue(any("protected_ignored_files" in r for r in ev_ign["reasons"]))
        self.assertTrue(any(".env.local" in p for p in ev_ign["checks"].get("protected_ignored_files", [])))

        # 3. Unknown PR state -> BLOCKED; Open PR -> BLOCKED; Locked -> BLOCKED; Main checkout -> BLOCKED
        wt_ok = os.path.join(self.root, "wt-ok-gates")
        _git(repo, "worktree", "add", "-b", "feat/ok-gates", wt_ok)
        _git(repo, "merge", "--ff-only", "feat/ok-gates")
        _git(repo, "push", "origin", "main")
        _git(wt_ok, "push", "-u", "origin", "feat/ok-gates")
        ev_unknown_pr = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(wt_ok, stale_hours=0.0, open_pr_branches=None, require_known_pr_state=True)
        self.assertEqual(ev_unknown_pr["decision_class"], jualm_intelligence.CLASS_D)
        ev_open_pr = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(wt_ok, stale_hours=0.0, open_pr_branches={"feat/ok-gates"}, require_known_pr_state=True)
        self.assertEqual(ev_open_pr["decision_class"], jualm_intelligence.CLASS_D)
        _git(repo, "worktree", "lock", wt_ok)
        ev_locked = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(wt_ok, stale_hours=0.0, open_pr_branches=set(), require_known_pr_state=True)
        self.assertEqual(ev_locked["decision_class"], jualm_intelligence.CLASS_D)
        ev_main = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(repo, stale_hours=0.0, open_pr_branches=set())
        self.assertEqual(ev_main["decision_class"], jualm_intelligence.CLASS_D)

        # 4. Missing lifecycle or active/paused/quota task binding keeps worktree blocked
        bound = jualm_adapters.GitWorktreeAdapter.bind_worktree(self.broker, worktree_path=wt_ign, task_id="task_active", policy_rev=1)
        ev_missing_tl = jualm_adapters.GitWorktreeAdapter.evaluate_retirement(self.broker, bound["worktree_id"], open_pr_branches=set())
        self.assertFalse(ev_missing_tl["eligible"])
        self.assertIn("task_lifecycle_missing", ev_missing_tl["blockers"])
        self.broker.publish_task_lifecycle_event(task_id="task_active", provider="codex", event_kind="heartbeat", generation=1, event_seq=1)
        ev_bind = jualm_adapters.GitWorktreeAdapter.evaluate_retirement(self.broker, bound["worktree_id"], open_pr_branches=set())
        self.assertFalse(ev_bind["eligible"])
        self.assertIn("task_not_terminal:ACTIVE", ev_bind["blockers"])

    # ------------------------------------------------------------------
    # PSI-T03 & PSI-T04: Worktree races, incomplete lsof, crash recovery
    # ------------------------------------------------------------------
    def test_native_worktree_retirement_requires_current_scoped_delete_grant(self) -> None:
        _bare, repo = self._init_repo_with_origin("policy")
        worktree = os.path.join(self.root, "wt-policy")
        self.assertEqual(_git(repo, "worktree", "add", "-b", "policy", worktree).returncode, 0)
        bound = jualm_adapters.GitWorktreeAdapter.bind_worktree(
            self.broker, worktree_path=worktree, task_id="task_policy", policy_rev=2,
        )
        self.broker.publish_task_lifecycle_event(
            task_id="task_policy", provider="codex", event_kind="task_complete",
            generation=1, event_seq=1, policy_rev=2,
        )

        adapter = jualm_adapters.GitWorktreeAdapter
        denied_policies = (
            ("disabled", [self.root]),
            ("quarantine_only", [self.root]),
            ("recovery_copy_then_delete", [self.root]),
            ("permanent_delete", []),
            ("permanent_delete", [repo]),
        )
        for action, roots in denied_policies:
            with self.subTest(action=action, roots=roots):
                policy = self.ctrl.set_category_policy(
                    "merged_clean_worktrees", mode="auto_eligible",
                    collection_mode=action, allowed_roots=roots,
                )
                with mock.patch.object(adapter, "evaluate_worktree", return_value={
                    "decision_class": jualm_intelligence.CLASS_B, "reasons": [],
                }), mock.patch.object(adapter, "collect_worktree", side_effect=AssertionError("unexpected native collector")) as collect:
                    result = adapter.execute_retirement(
                        self.broker, worktree_id=bound["worktree_id"],
                        expected_policy_rev=policy["policy_rev"], open_pr_branches=set(),
                    )
                    collect.assert_not_called()
                self.assertEqual(result["status"], "KEEP_BLOCKED")
                self.assertTrue(os.path.isdir(worktree))

    def test_native_worktree_retirement_rechecks_authority_after_git_inspection(self) -> None:
        _bare, repo = self._init_repo_with_origin("revocation")
        worktree = os.path.join(self.root, "wt-revoked")
        self.assertEqual(_git(repo, "worktree", "add", "-b", "revoked", worktree).returncode, 0)
        self.assertEqual(_git(worktree, "push", "-u", "origin", "revoked").returncode, 0)
        adapter = jualm_adapters.GitWorktreeAdapter
        evaluate = adapter.evaluate_worktree

        for change in ("policy_revision_changed", "worktree_binding_changed"):
            with self.subTest(change=change):
                self.ctrl.set_category_policy(
                    "merged_clean_worktrees", mode="auto_eligible", allowed_roots=[self.root],
                    collection_mode="permanent_delete", policy_rev=2,
                )
                bound = adapter.bind_worktree(self.broker, worktree_path=worktree, task_id=change, policy_rev=2)
                self.broker.publish_task_lifecycle_event(
                    task_id=change, provider="codex", event_kind="task_complete",
                    generation=1, event_seq=1, policy_rev=2,
                )
                calls = 0

                def change_after_inspection(*args, **kwargs):
                    nonlocal calls
                    result = evaluate(*args, **kwargs)
                    calls += 1
                    if calls == 2:
                        if change == "policy_revision_changed":
                            self.ctrl.set_category_policy(
                                "merged_clean_worktrees", mode="auto_eligible", collection_mode="disabled",
                            )
                        else:
                            adapter.bind_worktree(
                                self.broker, worktree_path=worktree, task_id="replacement",
                                generation=2, policy_rev=2,
                            )
                    return result

                with mock.patch.object(adapter, "evaluate_worktree", side_effect=change_after_inspection):
                    result = adapter.execute_retirement(
                        self.broker, worktree_id=bound["worktree_id"],
                        expected_policy_rev=2, open_pr_branches=set(),
                    )
                self.assertEqual(result["status"], "KEEP_PRE_REMOVE_AUTHORITY_CHANGED", result)
                self.assertEqual(result["reasons"], [change])
                self.assertTrue(os.path.isdir(worktree))
                self.assertFalse(list(Path(self.state_dir, "manifests").glob("*.json")))
                with self.broker._tx() as conn:
                    receipt = conn.execute("SELECT body_json FROM receipts WHERE receipt_id=?", (result["receipt_id"],)).fetchone()
                    self.assertEqual(json.loads(receipt[0])["reasons"], [change])
                    if change == "worktree_binding_changed":
                        replacement = conn.execute(
                            "SELECT task_id, generation, state FROM worktree_binding WHERE worktree_id=?",
                            (bound["worktree_id"],),
                        ).fetchone()
                        self.assertEqual(tuple(replacement), ("replacement", 2, "BOUND_ACTIVE"))

    def test_scheduled_worktree_discovery_never_collects_unbound_candidates(self) -> None:
        worktree = os.path.join(self.root, "unbound")
        os.mkdir(worktree)
        self.ctrl.set_category_policy(
            "merged_clean_worktrees", mode="auto_eligible",
            collection_mode="permanent_delete", allowed_roots=[self.root],
        )
        adapter = jualm_adapters.GitWorktreeAdapter
        discovered = {
            "worktrees": [{
                "path": worktree, "decision_class": jualm_intelligence.CLASS_B,
                "logical_bytes": 32, "allocated_bytes": 4096,
            }],
            "protected_count": 0,
        }
        with mock.patch.object(adapter, "discover_worktrees", return_value=discovered), mock.patch.object(
            adapter, "collect_worktree",
        ) as collect:
            result = self.ctrl.run_cycle(
                execute=True, search_roots=[self.root], include_caches=False,
                include_archives=False, include_duplicates=False,
                include_docker_cache=False, include_enrolled=False,
            )
            collect.assert_not_called()
        self.assertEqual(result["actions"][0]["status"], "KEEP_COOPERATIVE_RETIREMENT_REQUIRED")
        self.assertEqual(result["actions"][0]["actual_outcome"], "RETAINED")
        self.assertTrue(os.path.isdir(worktree))

    def test_psi_t03_t04_worktree_concurrency_races_and_crash_reconcile(self) -> None:
        _bare, repo = self._init_repo_with_origin("psi03")
        wt_path = os.path.join(self.root, "wt-race")
        _git(repo, "worktree", "add", "-b", "feat/race", wt_path)
        _git(repo, "push", "-u", "origin", "feat/race")
        _git(wt_path, "push", "-u", "origin", "feat/race")
        self.ctrl.set_category_policy("merged_clean_worktrees", mode="auto_eligible", allowed_roots=[self.root], min_stale_hours=0.0, collection_mode="permanent_delete", policy_rev=1)
        bound = jualm_adapters.GitWorktreeAdapter.bind_worktree(self.broker, worktree_path=wt_path, task_id="task_race", generation=1, policy_rev=1)
        self.broker.publish_task_lifecycle_event(task_id="task_race", provider="claude", event_kind="task_complete", generation=1, event_seq=1, policy_rev=1)

        # Generation mismatch & policy_rev mismatch fail closed
        g_mis = jualm_adapters.GitWorktreeAdapter.execute_retirement(self.broker, worktree_id=bound["worktree_id"], expected_generation=99, open_pr_branches=set())
        self.assertEqual(g_mis["status"], "KEEP_GENERATION_MISMATCH")
        p_mis = jualm_adapters.GitWorktreeAdapter.execute_retirement(self.broker, worktree_id=bound["worktree_id"], expected_policy_rev=99, open_pr_branches=set())
        self.assertEqual(p_mis["status"], "KEEP_POLICY_REV_MISMATCH")

        # Incomplete process/FD check fails closed
        with mock.patch.object(jualm_adapters, "_live_process_snapshot_with_status", return_value=(set(), "", False)):
            ev_inc = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(
                wt_path, stale_hours=0.0, open_pr_branches=set(), require_known_pr_state=True, block_on_incomplete_lsof=True
            )
            self.assertEqual(ev_inc["decision_class"], jualm_intelligence.CLASS_D)
            self.assertIn("incomplete_process_or_fd_inspection", ev_inc["reasons"])

        # Simulate crash while RETIRING when dir disappeared externally -> reconcile_incomplete_ops -> UNKNOWN_EFFECT
        with self.broker._tx() as conn:
            conn.execute("UPDATE worktree_binding SET state='RETIRING' WHERE worktree_id=?", (bound["worktree_id"],))
        _git(repo, "worktree", "remove", "--", wt_path)
        rec = self.broker.reconcile_incomplete_ops()
        self.assertEqual(rec["reconciled_worktrees"], 1)
        self.assertEqual(rec["actual_outcomes"]["UNKNOWN_EFFECT"], 1)
        with self.broker._tx() as conn:
            wb = conn.execute("SELECT state FROM worktree_binding WHERE worktree_id=?", (bound["worktree_id"],)).fetchone()
            self.assertEqual(wb["state"], "UNKNOWN_EFFECT")

    # ------------------------------------------------------------------
    # PSI-T05 & PSI-T08: Additive V21 backup+migration & historical dedup safety
    # ------------------------------------------------------------------
    def test_psi_t05_t08_schema_migration_backup_and_dedup_safety(self) -> None:
        v20_db = os.path.join(self.root, "legacy_v20.sqlite3")
        conn = sqlite3.connect(v20_db)
        conn.row_factory = sqlite3.Row
        conn.executescript(jualm.SCHEMA_SQL + "\n" + jualm_discovery.SCHEMA_V2_SQL)
        conn.execute(
            "INSERT INTO category_policies VALUES('verified_duplicates','review_only','[]',72.0,1,1024,'2026-11-30T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO category_policies VALUES('build_caches','auto_eligible',?,24.0,0,1024,'2026-11-30T00:00:00Z')",
            (json.dumps([self.root]),),
        )
        conn.commit()
        jualm_discovery.ensure_v2_schema(conn, db_path=v20_db)
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for t in ("task_lifecycle", "worktree_binding", "storage_reservation", "cache_lease", "pressure_sample"):
            self.assertIn(t, tables)
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(category_policies)").fetchall()}
        self.assertIn("collection_mode", cols)
        self.assertIn("policy_rev", cols)
        native_policy = conn.execute(
            "SELECT mode, collection_mode FROM category_policies WHERE category='build_caches'"
        ).fetchone()
        self.assertEqual(tuple(native_policy), ("auto_eligible", "disabled"))
        ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
        self.assertEqual(str(ic).lower(), "ok")
        conn.close()
        self.assertTrue(os.path.isfile(v20_db + ".pre-v21.bak"))

        # Hardlink nlink>1 never auto-collected (fails closed as PROTECTED)
        h1 = os.path.join(self.root, "orig.bin")
        h2 = os.path.join(self.root, "hardlink.bin")
        Path(h1).write_bytes(b"shared inode data" * 100)
        os.link(h1, h2)
        _age_path(h2, 100.0)
        self.ctrl.set_category_policy("verified_duplicates", mode="auto_eligible", allowed_roots=[self.root], min_stale_hours=1.0, collection_mode="permanent_delete")
        res_hl = self.enroll.enroll_file(
            source_kind="discovery_file",
            target_path=h2,
            category="verified_duplicates",
            decision_class=jualm_intelligence.CLASS_B,
            retained_copy_path=h1,
        )
        self.assertEqual(res_hl["state"], "PROTECTED")
        self.assertEqual(res_hl["keep_reason"], "hardlink_nlink_gt_1")

    # ------------------------------------------------------------------
    # PSI-T06 & PSI-T07: Native pnpm/uv same-FS reuse & incompatible refusals
    # ------------------------------------------------------------------
    def test_psi_t06_t07_native_dependency_reuse_and_refusals(self) -> None:
        pnpm_proj = os.path.join(self.root, "pnpm-app")
        pnpm_store = os.path.join(self.root, "shared-pnpm-store")
        uv_proj = os.path.join(self.root, "uv-app")
        uv_cache = os.path.join(self.root, "shared-uv-cache")
        npm_proj = os.path.join(self.root, "npm-app")
        for d in (pnpm_proj, pnpm_store, uv_proj, uv_cache, npm_proj):
            os.makedirs(d, exist_ok=True)
        Path(os.path.join(pnpm_proj, "pnpm-lock.yaml")).write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
        Path(os.path.join(uv_proj, "uv.lock")).write_text("version = 1\n", encoding="utf-8")
        Path(os.path.join(npm_proj, "package-lock.json")).write_text("{\"lockfileVersion\":3}\n", encoding="utf-8")

        p_plan = jualm_adapters.BuildCacheAdapter.plan_same_fs_dependency_reuse(project_root=pnpm_proj, store_path=pnpm_store)
        self.assertTrue(p_plan["eligible"])
        self.assertTrue(p_plan["same_filesystem"])
        self.assertEqual(p_plan["package_manager"], "pnpm")
        self.assertIn("PNPM_STORE_DIR", p_plan["recommended_env"])

        u_plan = jualm_adapters.BuildCacheAdapter.plan_same_fs_dependency_reuse(project_root=uv_proj, store_path=uv_cache)
        self.assertTrue(u_plan["eligible"])
        self.assertEqual(u_plan["package_manager"], "uv")
        self.assertEqual(u_plan["recommended_env"]["UV_LINK_MODE"], "hardlink")

        # No implicit npm -> pnpm migration
        n_plan = jualm_adapters.BuildCacheAdapter.plan_same_fs_dependency_reuse(project_root=npm_proj, store_path=pnpm_store)
        self.assertFalse(n_plan["eligible"])
        self.assertEqual(n_plan["reason"], "no_implicit_manager_migration")

        # Incompatible lockfile / ABI refused
        bad_lock = jualm_adapters.BuildCacheAdapter.plan_same_fs_dependency_reuse(project_root=pnpm_proj, store_path=pnpm_store, expected_lockfile_sha="0" * 64)
        self.assertFalse(bad_lock["eligible"])
        self.assertEqual(bad_lock["reason"], "lockfile_sha_mismatch")
        bad_abi = jualm_adapters.BuildCacheAdapter.plan_same_fs_dependency_reuse(project_root=uv_proj, store_path=uv_cache, expected_abi_key="linux:x86_64")
        self.assertFalse(bad_abi["eligible"])
        self.assertEqual(bad_abi["reason"], "abi_key_mismatch")

        # Cross-filesystem (st_dev mismatch) refused while preserving real stat_mode/other paths!
        orig_lstat = os.lstat
        fake_st_proj = os.stat_result((0o40755, 101, 10, 2, os.getuid(), os.getgid(), 0, 0, 0, 0))
        fake_st_store = os.stat_result((0o40755, 102, 99, 2, os.getuid(), os.getgid(), 0, 0, 0, 0))
        norm_p = os.path.normpath(pnpm_proj)
        norm_s = os.path.normpath(pnpm_store)

        def _selective_lstat(path, *args, **kwargs):
            np = os.path.normpath(os.fspath(path))
            if np == norm_p:
                return fake_st_proj
            if np == norm_s:
                return fake_st_store
            return orig_lstat(path, *args, **kwargs)

        with mock.patch("os.lstat", side_effect=_selective_lstat):
            cross = jualm_adapters.BuildCacheAdapter.plan_same_fs_dependency_reuse(project_root=pnpm_proj, store_path=pnpm_store)
            self.assertFalse(cross["eligible"])
            self.assertEqual(cross["reason"], "cross_filesystem_link_refused")

    # ------------------------------------------------------------------
    # PSI-T09 & PSI-T10: Colima active builder guard, invalid filter & 4 metrics
    # ------------------------------------------------------------------
    def test_psi_t09_t10_colima_active_builder_filters_and_metrics(self) -> None:
        fake_home = os.path.join(self.root, "colima_home")
        disk_dir = os.path.join(fake_home, ".colima", "_lima", "_disks", "colima")
        os.makedirs(disk_dir, exist_ok=True)
        sdisk = os.path.join(disk_dir, "datadisk")
        with open(sdisk, "wb") as f:
            f.write(b"x")
            f.truncate(32 * 1024 * 1024)

        def active_runner(argv, *, cwd=None, env=None, timeout=10.0):
            if argv[:3] == ["colima", "list", "--json"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps({"name": "default", "status": "Running", "disk": 32 * 1024**3}), "")
            if argv[:3] == ["docker", "system", "df"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps({"Type": "Build Cache", "Size": "2GB", "Reclaimable": "1.5GB"}), "")
            if argv[:2] == ["docker", "ps"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps({"Names": "buildx_buildkit_builder0", "Image": "moby/buildkit"}), "")
            if argv[:3] == ["docker", "volume", "ls"]:
                return subprocess.CompletedProcess(argv, 0, json.dumps({"Name": "db_data", "Driver": "local"}), "")
            return subprocess.CompletedProcess(argv, 1, "", "")

        insp = jualm_adapters.ColimaDockerAdapter.inspect(home=fake_home, runner=active_runner)
        prof = insp["profiles"][0]
        self.assertTrue(prof["docker"]["active_builder_running"])
        self.assertEqual(prof["build_cache_decision_class"], jualm_intelligence.CLASS_D)
        # Distinct 4 accounting metrics present
        self.assertIn("guest_logical_bytes", prof)
        self.assertIn("guest_reclaimable_bytes", prof)
        self.assertIn("host_sparse_allocated_bytes", prof)
        self.assertIn("host_statvfs_available_bytes", prof)

        blocked = jualm_adapters.ColimaDockerAdapter.reclaim_docker_build_cache("default", home=fake_home, until_hours=24, runner=active_runner)
        self.assertEqual(blocked["status"], "KEEP_ACTIVE_BUILDER_RUNNING")

        bad_filter = jualm_adapters.ColimaDockerAdapter.reclaim_docker_build_cache("default", home=fake_home, until_hours=0, runner=active_runner)
        self.assertEqual(bad_filter["status"], "KEEP_UNSUPPORTED_PRUNE_FILTER")

    def test_docker_failed_builder_inspection_retains_cache(self) -> None:
        adapter = jualm_adapters.ColimaDockerAdapter

        def inspect_failed(argv, *, env=None, timeout=10.0):
            self.assertEqual(argv[:2], ["docker", "ps"])
            return subprocess.CompletedProcess(argv, 1, "", "fixture daemon unavailable")

        result = adapter.reclaim_docker_build_cache("default", home=self.root, runner=inspect_failed)
        self.assertEqual(result["actual_outcome"], "RETAINED")
        self.assertEqual(result["reclaimed_bytes"], 0)

    def test_docker_controller_execute_only_reports_cache_candidates(self) -> None:
        self.ctrl.set_category_policy(
            "docker_build_cache", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[self.root],
        )
        adapter = jualm_adapters.ColimaDockerAdapter
        discovery = {
            "profiles": [{
                "profile": "default", "status": "Running", "physical_allocated_bytes": 8192,
                "build_cache_decision_class": jualm_intelligence.CLASS_A,
                "docker": {"build_cache_reclaimable_bytes": 4096, "active_builder_running": False},
            }],
        }
        Path(self.root, ".colima").mkdir()
        cycle_args = dict(
            execute=True, search_roots=[self.root], include_managed_scratch=False,
            include_worktrees=False, include_caches=False, include_archives=False,
            include_duplicates=False, include_enrolled=False, include_docker_cache=True,
        )
        with (
            mock.patch.dict(os.environ, {"HOME": self.root}),
            mock.patch.object(adapter, "inspect", return_value=discovery) as inspect,
            mock.patch.object(
                adapter, "reclaim_docker_build_cache",
                side_effect=AssertionError("unexpected Docker mutation path"),
            ) as prune,
        ):
            result = self.ctrl.run_cycle(**cycle_args)
            inspect.assert_called_once_with(home=self.root)
            prune.assert_not_called()

            outside_docker = Path(self.root, "unrelated-docker-scope")
            outside_docker.mkdir()
            self.ctrl.set_category_policy(
                "docker_build_cache", mode="auto_eligible",
                collection_mode="permanent_delete", allowed_roots=[str(outside_docker)],
            )
            inspect.reset_mock()
            out_of_scope = self.ctrl.run_cycle(**cycle_args)
            inspect.assert_not_called()
            prune.assert_not_called()
        self.assertEqual(result["accounting"]["verified_allocated_bytes_removed"], 0)
        actions = [action for action in result["actions"] if action["adapter"] == "docker_build_cache"]
        self.assertEqual(len(actions), 1)
        self.assertIn(actions[0]["actual_outcome"], ("CANDIDATE_ONLY", "RETAINED"))
        self.assertEqual(actions[0]["priority_score"], 0)
        self.assertEqual(actions[0]["guest_reclaimable_bytes"], 4096)
        self.assertEqual(out_of_scope["accounting"]["verified_allocated_bytes_removed"], 0)
        self.assertFalse(any(action["adapter"] == "docker_build_cache" for action in out_of_scope["actions"]))

    # ------------------------------------------------------------------
    # PSI-T11: Build cache lease protection, warm floor & permanent delete
    # ------------------------------------------------------------------
    def _make_cold_project_cache(self) -> tuple[str, str, str]:
        managed_root = os.path.join(self.root, "cache-managed")
        root = self.broker.grant_root(managed_root, label="cache-fixture")
        self.broker.run_root_canary(root["root_id"])
        allocated = self.broker.allocate_task_scratch(
            task_id="cache-task", session_id="cache-session", producer_id="cache-producer", provider="aps",
        )
        proj = allocated["scratch_dir"]
        cache = os.path.join(proj, ".next", "cache")
        os.makedirs(cache, exist_ok=True)
        Path(os.path.join(proj, "package.json")).write_text("{}", encoding="utf-8")
        cfile = os.path.join(cache, "c1.bin")
        Path(cfile).write_bytes(b"b" * 16384)
        _age_path(cfile, 120.0)
        _age_path(cache, 120.0)
        registered = self.broker.publish_event(
            event_type="register", event_id="cache-register", producer_id="cache-producer",
            task_id="cache-task", session_id="cache-session", provider="aps",
            path=cfile, role="derived", regeneration_ref="fixture-build:deterministic-cache",
        )
        for event_type in ("seal", "checkpoint_verified"):
            self.broker.publish_event(
                event_type=event_type, event_id="cache-" + event_type, producer_id="cache-producer",
                task_id="cache-task", session_id="cache-session", provider="aps",
                artifact_id=registered["artifact_id"], stage="cache-fixture",
            )
        return proj, cache, cfile

    def test_psi_t11_cache_lease_protection_and_permanent_delete(self) -> None:
        proj, cache, _cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )

        lease = jualm_adapters.BuildCacheAdapter.acquire_cache_lease(self.broker, cache_path=cache, task_id="task_build")
        blocked = jualm_adapters.BuildCacheAdapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
        self.assertEqual(blocked["status"], "KEEP_ACTIVE_CACHE_LEASE")
        self.assertTrue(os.path.exists(cache))

        jualm_adapters.BuildCacheAdapter.release_cache_lease(self.broker, lease["lease_id"])
        below_floor = jualm_adapters.BuildCacheAdapter.collect_cache(cache, stale_hours=24.0, broker=self.broker, keep_warm_floor_bytes=100 * 1024 * 1024)
        self.assertEqual(below_floor["status"], "KEEP_BELOW_WARM_FLOOR")

        removed = jualm_adapters.BuildCacheAdapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
        self.assertEqual(removed["status"], "COLLECTED_BUILD_CACHE")
        self.assertEqual(removed["action_mode"], "PERMANENT_DELETE")
        self.assertEqual(removed["actual_outcome"], "PERMANENTLY_DELETED")
        self.assertFalse(removed["trash_moved"])
        self.assertFalse(os.path.exists(cache))
        with self.broker._tx() as conn:
            operation = conn.execute("SELECT state FROM ops WHERE op_id=?", (removed["operation_id"],)).fetchone()
            receipt = conn.execute("SELECT body_json FROM receipts WHERE receipt_id=?", (removed["receipt_id"],)).fetchone()
            self.assertEqual(operation["state"], "completed")
            self.assertEqual(json.loads(receipt["body_json"])["actual_outcome"], "PERMANENTLY_DELETED")

    def test_cache_cleanup_requires_broker_and_scoped_permanent_delete_policy(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        other_root = os.path.join(self.root, "unrelated")
        os.mkdir(other_root)
        adapter = jualm_adapters.BuildCacheAdapter
        with mock.patch.object(
            jualm_adapters, "_safe_remove_directory_tree", side_effect=AssertionError("unexpected cache removal"),
        ) as remove:
            no_broker = adapter.collect_cache(cache, stale_hours=24.0)
            self.assertEqual(no_broker["actual_outcome"], "RETAINED")
            no_policy = adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            self.assertEqual(no_policy["actual_outcome"], "RETAINED")
            mode_only = self.ctrl.set_category_policy("build_caches", mode="auto_eligible", allowed_roots=[proj])
            self.assertEqual(mode_only["collection_mode"], "disabled")
            self.assertEqual(adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)["actual_outcome"], "RETAINED")
            for mode, roots in (("disabled", [proj]), ("permanent_delete", [other_root])):
                with self.subTest(mode=mode, roots=roots):
                    self.ctrl.set_category_policy(
                        "build_caches", mode="auto_eligible", collection_mode=mode, allowed_roots=roots,
                    )
                    result = adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
                    self.assertEqual(result["actual_outcome"], "RETAINED")
            remove.assert_not_called()
        self.assertTrue(os.path.isfile(cfile))

    def test_cache_cleanup_rechecks_unreleased_overlapping_leases(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )
        adapter = jualm_adapters.BuildCacheAdapter
        child = os.path.join(cache, "leased-subdirectory")
        os.mkdir(child)
        _age_path(child, 120.0)
        _age_path(cache, 120.0)
        expired = adapter.acquire_cache_lease(self.broker, cache_path=child, task_id="expired-reader")
        with self.broker._tx() as conn:
            conn.execute("UPDATE cache_lease SET expires_at=0 WHERE lease_id=?", (expired["lease_id"],))

        with mock.patch.object(
            jualm_adapters, "_safe_remove_directory_tree", side_effect=AssertionError("unexpected cache removal"),
        ) as remove:
            result = adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            self.assertEqual(result["status"], "KEEP_ACTIVE_CACHE_LEASE")
            adapter.release_cache_lease(self.broker, expired["lease_id"])

            scan = adapter._scan_cache_recency

            def acquire_while_scanning(path):
                result = scan(path)
                adapter.acquire_cache_lease(self.broker, cache_path=path, task_id="new-reader")
                return result

            with (
                mock.patch.object(adapter, "_scan_cache_recency", side_effect=acquire_while_scanning),
                mock.patch.object(jualm_adapters, "_live_process_snapshot_with_status", return_value=(set(), "fixture idle\n", True)),
            ):
                result = adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            self.assertEqual(result["status"], "KEEP_ACTIVE_CACHE_LEASE")
            remove.assert_not_called()
        self.assertTrue(os.path.isfile(cfile))

    def test_cache_cleanup_preserves_positive_warm_floor_and_protected_descendants(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )
        collect = jualm_adapters.BuildCacheAdapter.collect_cache
        floor = collect(cache, stale_hours=24.0, broker=self.broker, keep_warm_floor_bytes=1)
        self.assertEqual(floor["actual_outcome"], "RETAINED")
        self.assertTrue(os.path.isfile(cfile))

        descendant = Path(cache, ".env.fixture")
        descendant.write_text("fixture marker\n", encoding="utf-8")
        _age_path(str(descendant), 120.0)
        _age_path(cache, 120.0)
        protected = collect(cache, stale_hours=24.0, broker=self.broker)
        self.assertEqual(protected["actual_outcome"], "RETAINED")
        self.assertTrue(descendant.is_file())
        self.assertTrue(os.path.isfile(cfile))

    def test_cache_unknown_effect_is_durable_and_blocks_retry(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )

        def interrupted_remove(*args, **kwargs):
            with sqlite3.connect(self.broker.db_path) as reader:
                intent = reader.execute(
                    "SELECT state FROM ops WHERE action='build_cache_unlink'"
                ).fetchone()
                self.assertEqual(intent, ("native_intent",))
            raise OSError("fixture stop after durable intent")

        adapter = jualm_adapters.BuildCacheAdapter
        with (
            mock.patch.object(jualm_adapters, "_safe_remove_directory_tree", side_effect=interrupted_remove) as remove,
            mock.patch.object(jualm_adapters, "_live_process_snapshot_with_status", return_value=(set(), "fixture idle\n", True)),
            mock.patch.object(jualm_adapters, "_cache_open_file_blocker", return_value=None),
        ):
            first = adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            self.assertEqual(first["actual_outcome"], "UNKNOWN_EFFECT")
            second = adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            self.assertEqual(second["status"], "KEEP_CACHE_UNKNOWN_PRIOR_EFFECT")
            self.assertEqual(second["operation_id"], first["operation_id"])
            remove.assert_called_once()
        self.assertTrue(os.path.isfile(cfile))

    def test_cache_cleanup_preserves_open_files_when_cwd_is_elsewhere(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )
        # The fixture was aged before registration. Changing timestamps here
        # would invalidate its identity proof before native open-FD inspection.
        self.assertFalse(Path(os.getcwd()).is_relative_to(proj))
        with (
            open(cfile, "rb"),
            # Isolate the CWD scan; the native open-file inspection stays real.
            mock.patch.object(
                jualm_adapters, "_live_process_snapshot_with_status",
                return_value=(set(), "fixture idle\n", True),
            ),
            mock.patch.object(
                jualm_adapters, "_cache_open_file_blocker",
                wraps=jualm_adapters._cache_open_file_blocker,
            ) as open_files,
            mock.patch.object(
                jualm_adapters, "_safe_remove_directory_tree",
                side_effect=AssertionError("an open cache file must not be removed"),
            ) as remove,
        ):
            result = jualm_adapters.BuildCacheAdapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            open_files.assert_called_once_with(cache)
            remove.assert_not_called()
        self.assertEqual(result["status"], "KEEP_CACHE_IN_USE_OR_UNVERIFIED", result)
        self.assertEqual(result["reason"], "cache_has_open_files")
        self.assertEqual(result["actual_outcome"], "RETAINED")
        self.assertEqual(result["allocated_bytes_removed"], 0)
        self.assertEqual(Path(cfile).read_bytes(), b"b" * 16384)

    def test_cache_cleanup_retains_file_modified_after_recency_scan(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )
        adapter = jualm_adapters.BuildCacheAdapter
        scan = adapter._scan_cache_recency

        def rewrite_after_scan(path):
            recency = scan(path)
            Path(cfile).write_bytes(b"new output")
            return recency

        with mock.patch.object(adapter, "_scan_cache_recency", side_effect=rewrite_after_scan):
            result = adapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)

        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertEqual(Path(cfile).read_bytes(), b"new output")

    def test_cache_cleanup_retains_when_process_snapshot_is_incomplete_at_the_fence(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )
        clean_ps = subprocess.CompletedProcess(["ps"], 0, "fixture idle\n", "")
        clean_lsof = subprocess.CompletedProcess(["lsof"], 0, "p1\nn/fixture\n", "")
        warned_ps = subprocess.CompletedProcess(["ps"], 0, clean_ps.stdout, "ps: incomplete process list\n")
        warned_lsof = subprocess.CompletedProcess(["lsof"], 0, clean_lsof.stdout, "lsof: incomplete process list\n")
        no_absolute_cwd = subprocess.CompletedProcess(["lsof"], 0, "p1\nnrelative\n", "")
        no_cwd_result = subprocess.CompletedProcess(["lsof"], 1, "", "")
        failed_lsof = subprocess.CompletedProcess(["lsof"], 1, clean_lsof.stdout, "")
        snapshots = (
            ("ps warning", warned_ps, clean_lsof),
            ("lsof warning", clean_ps, warned_lsof),
            ("no absolute CWD", clean_ps, no_absolute_cwd),
            ("no CWD result", clean_ps, no_cwd_result),
            ("nonzero lsof with results", clean_ps, failed_lsof),
        )
        for case, final_ps, final_lsof in snapshots:
            with self.subTest(case=case):
                with (
                    mock.patch.object(jualm_adapters.shutil, "which", return_value="/usr/sbin/lsof"),
                    mock.patch.object(jualm_adapters, "_run", side_effect=[clean_ps, clean_lsof, final_ps, final_lsof]) as run,
                    mock.patch.object(
                        jualm_adapters, "_cache_open_file_blocker",
                        side_effect=AssertionError("incomplete process inspection must stop before removal"),
                    ) as open_files,
                ):
                    result = jualm_adapters.BuildCacheAdapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)

                self.assertEqual(run.call_count, 4)
                open_files.assert_not_called()
                self.assertEqual(result["status"], "KEEP_CACHE_PROCESS_INSPECTION_UNVERIFIED", result)
                self.assertEqual(result["actual_outcome"], "RETAINED")
                self.assertEqual(result["allocated_bytes_removed"], 0)
                self.assertEqual(Path(cfile).read_bytes(), b"b" * 16384)

    def test_cache_cleanup_rechecks_new_project_process_after_scan(self) -> None:
        proj, cache, cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )
        snapshots = [(set(), "fixture idle\n", True), ({proj}, "fixture build\n", True)]
        with (
            mock.patch.object(jualm_adapters, "_live_process_snapshot_with_status", side_effect=snapshots) as scan,
            mock.patch.object(jualm_adapters, "_cache_open_file_blocker") as open_files,
            mock.patch.object(
                jualm_adapters, "_safe_remove_directory_tree", side_effect=AssertionError("active project was not retained"),
            ) as remove,
        ):
            result = jualm_adapters.BuildCacheAdapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            self.assertEqual(scan.call_count, 2)
            open_files.assert_not_called()
            remove.assert_not_called()

        self.assertEqual(result["actual_outcome"], "RETAINED", result)
        self.assertEqual(result["reason"], "active_cache_or_project_in_use")
        self.assertTrue(os.path.isfile(cfile))

    def test_cache_cleanup_retains_parent_of_unknown_child_operation(self) -> None:
        project, parent_path, parent_file = self._make_cold_project_cache()
        parent = Path(parent_path)
        child = parent / ".vite"
        child.mkdir()
        marker = parent / "package.json"
        marker.write_text("{}", encoding="utf-8")
        content = child / "cache.bin"
        content.write_bytes(b"fixture")
        # Both cache levels are dedicated managed scratch. Every member,
        # including the nested project's reproducible marker, has a real proof.
        for name, path in (("marker", marker), ("child", content)):
            _age_path(str(path), 240.0)
            registered = self.broker.publish_event(
                event_type="register", event_id=f"overlap-register-{name}",
                producer_id="cache-producer", task_id="cache-task",
                session_id="cache-session", provider="aps", path=str(path),
                role="derived", regeneration_ref="fixture-build:nested-cache",
            )
            for event_type in ("seal", "checkpoint_verified"):
                self.broker.publish_event(
                    event_type=event_type, event_id=f"overlap-{event_type}-{name}",
                    producer_id="cache-producer", task_id="cache-task",
                    session_id="cache-session", provider="aps",
                    artifact_id=registered["artifact_id"], stage="cache-overlap-fixture",
                )
        for path in (child, parent):
            _age_path(str(path), 240.0)
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[project],
        )
        adapter = jualm_adapters.BuildCacheAdapter

        with (
            mock.patch.object(
                jualm_adapters, "_safe_remove_directory_tree",
                side_effect=OSError("fixture interrupted removal"),
            ) as remove,
            mock.patch.object(
                jualm_adapters, "_live_process_snapshot_with_status",
                return_value=(set(), "fixture idle\n", True),
            ),
            mock.patch.object(jualm_adapters, "_cache_open_file_blocker", return_value=None),
        ):
            candidate = adapter.collect_cache(str(parent), stale_hours=24.0, broker=self.broker, dry_run=True)
            self.assertEqual(candidate["status"], "DRY_RUN_ELIGIBLE", candidate)
            unknown = adapter.collect_cache(str(child), stale_hours=24.0, broker=self.broker)
            self.assertEqual(unknown["actual_outcome"], "UNKNOWN_EFFECT", unknown)
            held = adapter.collect_cache(str(parent), stale_hours=24.0, broker=self.broker)
            self.assertEqual(held["status"], "KEEP_CACHE_UNKNOWN_PRIOR_EFFECT", held)
            self.assertEqual(held["operation_id"], unknown["operation_id"])
            self.assertEqual(held["actual_outcome"], "RETAINED")
            self.assertEqual(held["allocated_bytes_removed"], 0)
            remove.assert_called_once()

        with self.broker._tx() as conn:
            operation = conn.execute(
                "SELECT state FROM ops WHERE op_id=?", (unknown["operation_id"],),
            ).fetchone()
            receipt = conn.execute(
                "SELECT 1 FROM receipts WHERE op_id=?", (unknown["operation_id"],),
            ).fetchone()
        self.assertEqual(operation["state"], "native_unknown")
        self.assertIsNone(receipt)
        self.assertEqual(content.read_bytes(), b"fixture")
        self.assertEqual(Path(parent_file).read_bytes(), b"b" * 16384)

    def test_cache_cleanup_does_not_record_success_when_namespace_sync_fails(self) -> None:
        proj, cache, _cfile = self._make_cold_project_cache()
        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete", allowed_roots=[proj],
        )
        with (
            mock.patch.object(
                jualm_adapters, "_live_process_snapshot_with_status",
                return_value=(set(), "fixture idle\n", True),
            ),
            mock.patch.object(
                executor_platform, "sync_directory",
                side_effect=OSError("fixture namespace sync failed"),
            ) as sync,
        ):
            result = jualm_adapters.BuildCacheAdapter.collect_cache(cache, stale_hours=24.0, broker=self.broker)
            sync.assert_called()

        self.assertEqual(result["actual_outcome"], "UNKNOWN_EFFECT", result)
        self.assertEqual(result["allocated_bytes_removed"], 0)
        with self.broker._tx() as conn:
            operation = conn.execute("SELECT state FROM ops WHERE op_id=?", (result["operation_id"],)).fetchone()
            receipt = conn.execute("SELECT 1 FROM receipts WHERE op_id=?", (result["operation_id"],)).fetchone()
        self.assertEqual(operation["state"], "native_unknown")
        self.assertIsNone(receipt)

    # ------------------------------------------------------------------
    # PSI-T12 & PSI-T15: External destination checks & concurrent reservations
    # ------------------------------------------------------------------
    def test_psi_t12_t15_external_verification_and_atomic_reservations(self) -> None:
        bare_dir = os.path.join(self.root, "not_external_mount")
        os.makedirs(bare_dir, exist_ok=True)
        ver_bare = self.ctrl.verify_external_destination(bare_dir, require_separate_from_internal=True)
        if not ver_bare["eligible"]:
            self.assertTrue(ver_bare["never_spill_to_internal"])

        ver_uuid = self.ctrl.verify_external_destination(self.root, expected_uuid="00000000-0000-0000-0000-000000000000")
        self.assertFalse(ver_uuid["eligible"])
        self.assertIn("volume_uuid_mismatch", ver_uuid["reason"])

        avail_cap = int(os.statvfs(self.root).f_bavail * os.statvfs(self.root).f_frsize)
        half_plus = int(avail_cap * 0.6)
        results = []
        lock = threading.Lock()

        def _worker(tid: str) -> None:
            r = self.ctrl.reserve_storage(task_id=tid, volume_path=self.root, requested_bytes=half_plus, margin_bytes=1024)
            with lock:
                results.append(r)

        t1 = threading.Thread(target=_worker, args=("task_r1",))
        t2 = threading.Thread(target=_worker, args=("task_r2",))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        admitted = [r for r in results if r.get("admitted")]
        rejected = [r for r in results if not r.get("admitted")]
        self.assertEqual(len(admitted), 1)
        self.assertEqual(len(rejected), 1)

        rid = admitted[0]["reservation_id"]
        adj = self.ctrl.adjust_reservation(rid, committed_bytes=int(half_plus * 0.5))
        self.assertEqual(adj["state"], "ADJUSTED")
        self.broker.publish_task_lifecycle_event(task_id=admitted[0]["task_id"], provider="codex", event_kind="heartbeat", generation=1, event_seq=1)
        with self.assertRaises(jualm.JualmError):
            self.ctrl.release_reservation(rid)
        self.broker.publish_task_lifecycle_event(task_id=admitted[0]["task_id"], provider="codex", event_kind="task_complete", generation=1, event_seq=2)
        rel = self.ctrl.release_reservation(rid)
        self.assertEqual(rel["state"], "RELEASED")

    def test_external_verification_rejects_internal_mount_root(self) -> None:
        destination = self.ctrl.verify_external_destination("/", require_separate_from_internal=True)
        self.assertFalse(destination["eligible"])
        self.assertEqual(destination["reason"], "destination_on_internal_volume")

    def test_reservation_measures_headroom_after_waiting_for_broker(self) -> None:
        competing = jualm_controller.StorageTargetController(jualm.JualmBroker(self.state_dir))
        original_tx = self.broker._tx
        free_bytes = 1_000

        def destination(*args, **kwargs):
            return {
                "eligible": True, "volume_uuid": "test-volume",
                "mount_path": self.root, "volume_mount_path": self.root,
                "dev": 20, "available_bytes": free_bytes,
            }

        with mock.patch.object(self.ctrl, "verify_external_destination", side_effect=destination):
            first = self.ctrl.reserve_storage(task_id="first", volume_path=self.root, requested_bytes=600)
            self.assertTrue(first["admitted"])

            @contextmanager
            def wait_for_competing_adjustment():
                nonlocal free_bytes
                free_bytes -= 500
                competing.adjust_reservation(first["reservation_id"], committed_bytes=500)
                with original_tx() as conn:
                    yield conn

            with mock.patch.object(self.broker, "_tx", side_effect=wait_for_competing_adjustment):
                second = self.ctrl.reserve_storage(task_id="second", volume_path=self.root, requested_bytes=500)

        self.assertFalse(second["admitted"])
        self.assertEqual(second["effective_available_bytes"], 400)
        self.assertEqual(self.ctrl.get_reservation_summary()["active_count"], 1)

    def test_storage_reservation_counts_preexisting_device_alias(self) -> None:
        volume = {
            "eligible": True, "volume_uuid": "test-volume", "mount_path": self.root,
            "volume_mount_path": self.root, "dev": 20, "available_bytes": 1_000,
        }
        with mock.patch.object(self.ctrl, "verify_external_destination", return_value=volume):
            first = self.ctrl.reserve_storage(task_id="first", volume_path=self.root, requested_bytes=600)
            self.assertTrue(first["admitted"])
            with self.broker._tx() as conn:
                conn.execute(
                    "UPDATE storage_reservation SET volume_uuid='dev:10', mount_path=? WHERE reservation_id=?",
                    (os.path.join(self.root, "retired-child-path"), first["reservation_id"]),
                )
            second = self.ctrl.reserve_storage(task_id="second", volume_path=self.root, requested_bytes=500)
        self.assertFalse(second["admitted"])
        self.assertEqual(second["outstanding_reserved_bytes"], 600)

    def test_reservation_release_is_generation_fenced_and_idempotent(self) -> None:
        task = "resumed_task"
        old = self.ctrl.reserve_storage(task_id=task, volume_path=self.root, requested_bytes=4096)
        new = self.ctrl.reserve_storage(task_id=task, volume_path=self.root, requested_bytes=4096, generation=2)
        new_id = new["reservation_id"]
        self.broker.publish_task_lifecycle_event(
            task_id=task, provider="codex", event_kind="task_complete", generation=1, event_seq=1,
        )
        released = self.ctrl.release_reservation(old["reservation_id"])

        with self.assertRaisesRegex(jualm.JualmError, "reservation_generation_mismatch"):
            self.ctrl.reserve_storage(task_id=task, volume_path=self.root, requested_bytes=4096, generation=2)
        with self.assertRaisesRegex(jualm.JualmError, "reservation_generation_mismatch"):
            self.ctrl.release_reservation(new_id)
        with self.assertRaisesRegex(jualm.JualmError, "reservation_generation_mismatch"):
            self.ctrl.adjust_reservation(new_id, committed_bytes=512)

        self.broker.publish_task_lifecycle_event(
            task_id=task, provider="codex", event_kind="resume", generation=2, event_seq=1,
        )
        with self.assertRaisesRegex(jualm.JualmError, "reservation_generation_mismatch"):
            self.ctrl.reserve_storage(task_id=task, volume_path=self.root, requested_bytes=4096, generation=1)
        self.assertEqual(self.ctrl.get_reservation_summary()["active_count"], 1)
        self.assertEqual(self.ctrl.release_reservation(old["reservation_id"]), released)
        with self.assertRaisesRegex(jualm.JualmError, "cannot_release_non_terminal_task_reservation"):
            self.ctrl.release_reservation(new_id)
        with self.assertRaisesRegex(jualm.JualmError, "reservation_generation_mismatch"):
            self.ctrl.adjust_reservation(new_id, committed_bytes=512, generation=1)
        self.assertEqual(self.ctrl.adjust_reservation(new_id, committed_bytes=512, generation=2)["committed_bytes"], 512)
        self.broker.publish_task_lifecycle_event(
            task_id=task, provider="codex", event_kind="task_complete", generation=2, event_seq=2,
        )
        self.assertEqual(self.ctrl.release_reservation(new_id)["state"], "RELEASED")

    # ------------------------------------------------------------------
    # PSI-T13 & PSI-T14: Pressure forecast, UNKNOWN sparse/noisy & units
    # ------------------------------------------------------------------
    def test_psi_t13_t14_pressure_forecast_unknown_and_units(self) -> None:
        self.ctrl.record_pressure_sample(volume_path=self.root, volume_key="internal", available_bytes=600 * 1024**3, total_bytes=2000 * 1024**3, ts=1000.0)
        fc_sparse = self.ctrl.forecast_pressure(volume_path=self.root, volume_key="internal", now=1060.0)
        self.assertEqual(fc_sparse["status"], "UNKNOWN")
        self.assertIn("available_gb_decimal", fc_sparse["units"])
        self.assertIn("available_gib", fc_sparse["units"])

        base_avail = 510 * 1024**3
        pts = [(1100.0, base_avail), (1400.0, base_avail - 5 * 1024**3), (1700.0, base_avail - 10 * 1024**3), (2000.0, base_avail - 15 * 1024**3)]
        for ts_v, av_v in pts:
            self.ctrl.record_pressure_sample(volume_path=self.root, volume_key="internal", available_bytes=av_v, total_bytes=2000 * 1024**3, ts=ts_v)
        fc_ok = self.ctrl.forecast_pressure(volume_path=self.root, volume_key="internal", now=2000.0, horizon_seconds=1800)
        self.assertEqual(fc_ok["status"], "PREEMPTIVE_PRESSURE")
        self.assertTrue(fc_ok["preemptive_trigger"])
        self.assertGreater(fc_ok["projected_growth_bytes"], 0)
        self.assertIsNotNone(fc_ok["estimated_seconds_to_breach"])

    # ------------------------------------------------------------------
    # PSI-T16: Lossless media optimization with manifest & coverage map
    # ------------------------------------------------------------------
    def test_psi_t16_media_evidence_lossless_and_guards(self) -> None:
        media = os.path.join(self.root, "trace_frame.raw")
        manifest = os.path.join(self.root, "manifest.json")
        out_dir = os.path.join(self.root, "media_compressed")
        raw_payload = (b"RGBA" * 4096) + b"\x00\x01\x02\x03"
        Path(media).write_bytes(raw_payload)
        src_sha = hashlib.sha256(raw_payload).hexdigest()

        r_m = self.ctrl.optimize_media_evidence(media, manifest_path=manifest, coverage_map={"frames": [1]}, output_dir=out_dir)
        self.assertEqual(r_m["status"], "KEEP_MISSING_MANIFEST")
        self.assertTrue(os.path.exists(media))

        Path(manifest).write_text("{\"run\":\"ok\"}", encoding="utf-8")
        r_c = self.ctrl.optimize_media_evidence(media, manifest_path=manifest, coverage_map={}, output_dir=out_dir)
        self.assertEqual(r_c["status"], "KEEP_MISSING_COVERAGE_MAP")

        os.makedirs(out_dir)
        r_unregistered = self.ctrl.optimize_media_evidence(media, manifest_path=manifest, coverage_map={"frames": [1, 2]}, output_dir=out_dir)
        self.assertEqual(r_unregistered["status"], "KEEP_MANAGED_DISPOSABLE_PROOF_REQUIRED")
        self.assertEqual(r_unregistered["actual_outcome"], "RETAINED")
        self.assertEqual(hashlib.sha256(Path(media).read_bytes()).hexdigest(), src_sha)
        self.assertEqual(os.listdir(out_dir), [])

    # ------------------------------------------------------------------
    # PSI-T17: Quota/crash vs expired heartbeat vs abandon_authorized
    # ------------------------------------------------------------------
    def test_psi_t17_task_liveness_quota_crash_vs_abandoned(self) -> None:
        self.broker.publish_task_lifecycle_event(task_id="task_q", provider="codex", event_kind="quota_pause", generation=1, event_seq=1)
        lv_q = self.broker.evaluate_task_liveness("task_q", stale_heartbeat_seconds=0.0)
        self.assertFalse(lv_q["eligible_for_deletion"])
        self.assertTrue(lv_q["resumable_or_protected"])
        self.assertEqual(lv_q["effective_state"], "PAUSED_QUOTA")

        self.broker.publish_task_lifecycle_event(task_id="task_hb", provider="claude", event_kind="heartbeat", generation=1, event_seq=1)
        with self.broker._tx() as conn:
            conn.execute("UPDATE task_lifecycle SET heartbeat_at=100.0 WHERE task_id='task_hb'")
        lv_stale = self.broker.evaluate_task_liveness("task_hb", stale_heartbeat_seconds=60.0)
        self.assertEqual(lv_stale["effective_state"], "STALE_UNKNOWN")
        self.assertTrue(lv_stale["resumable_or_protected"])
        self.assertFalse(lv_stale["eligible_for_deletion"])

        self.broker.publish_task_lifecycle_event(task_id="task_ab", provider="gemini", event_kind="abandon_authorized", generation=1, event_seq=1, resume_checkpoint_ref="none", policy_rev=2)
        lv_ab = self.broker.evaluate_task_liveness("task_ab")
        self.assertEqual(lv_ab["effective_state"], "ABANDONED_AUTHORIZED")
        self.assertTrue(lv_ab["eligible_for_deletion"])

    # ------------------------------------------------------------------
    # PSI-T18 & PSI-T19 & PSI-T20: Bridge v2.1, defaults OFF, CLI & compaction
    # ------------------------------------------------------------------
    def test_psi_t18_t19_t20_bridge_v21_defaults_cli_compaction(self) -> None:
        policies = self.ctrl.list_policies()
        by_cat = {c["category"]: c for c in policies["category_policies"]}
        self.assertEqual(by_cat["verified_duplicates"]["mode"], "review_only")
        self.assertEqual(by_cat["merged_clean_worktrees"]["mode"], "review_only")

        # Exercise Rev 1.1 CLI subcommands end-to-end
        te_res = self._run_cli_json(["jualm", "task-event", "--state-dir", self.state_dir, "--task-id", "task_cli1", "--provider", "codex", "--event-kind", "heartbeat", "--sequence", "1"])
        self.assertEqual(te_res["terminal_state"], "ACTIVE")
        lv_res = self._run_cli_json(["jualm", "task-event", "--state-dir", self.state_dir, "--task-id", "task_cli1", "--evaluate-liveness"])
        self.assertFalse(lv_res["eligible_for_deletion"])

        r_acq = self._run_cli_json(["jualm", "reserve", "acquire", "--state-dir", self.state_dir, "--task-id", "task_cli1", "--volume-path", self.root, "--requested-bytes", "4096"])
        self.assertTrue(r_acq["admitted"])
        adjusted = self._run_cli_json([
            "jualm", "reserve", "adjust", "--state-dir", self.state_dir,
            "--reservation-id", r_acq["reservation_id"], "--committed-bytes", "512", "--generation", "1",
        ])
        self.assertEqual(adjusted["committed_bytes"], 512)
        r_sum = self._run_cli_json(["jualm", "reserve", "summary", "--state-dir", self.state_dir])
        self.assertEqual(r_sum["active_count"], 1)
        self._run_cli_json(["jualm", "task-event", "--state-dir", self.state_dir, "--task-id", "task_cli1", "--provider", "codex", "--event-kind", "task_complete", "--sequence", "2"])
        r_rel = self._run_cli_json(["jualm", "reserve", "release", "--state-dir", self.state_dir, "--reservation-id", r_acq["reservation_id"]])
        self.assertEqual(r_rel["state"], "RELEASED")

        fc_cli = self._run_cli_json(["jualm", "forecast", "--state-dir", self.state_dir, "--volume-path", self.root, "--record"])
        self.assertEqual(fc_cli["status"], "UNKNOWN")

        bridge = self._run_cli_json(["jualm", "bridge-export", "--state-dir", self.state_dir, "--redact-paths"])
        self.assertEqual(bridge["schema"], "jualm.fileroom-bridge.v2")
        self.assertEqual(bridge["schema_version"], 2)
        self.assertEqual(bridge["bridge_revision"], "2.1")
        for key in ("reservations", "forecasts", "worktree_bindings", "cache_leases", "task_lifecycles", "permanent_deletion_summary"):
            self.assertIn(key, bridge)
        self.assertEqual(bridge["permanent_deletion_summary"]["trash_moved_count"], 0)
        self.assertNotIn(self.root, json.dumps(bridge))

        comp = self.ctrl.compact_self()
        self.assertEqual(comp["schema"], "jualm.self-compaction.v2")

    # ------------------------------------------------------------------
    # PSI-T21 to PSI-T25: Permanent Delete First mandatory semantics
    # ------------------------------------------------------------------
    def test_psi_t21_to_t25_permanent_delete_first_semantics(self) -> None:
        mroot = os.path.join(self.root, "managed_scratch")
        rinfo = self.broker.grant_root(mroot, label="psi_scratch", is_external=False)
        self.broker.run_root_canary(rinfo["root_id"])
        alloc = self.broker.allocate_task_scratch(task_id="task_p21", session_id="sess_p21", producer_id="prod_p21", provider="codex")
        art_path = os.path.join(alloc["scratch_dir"], "intermediate.log")
        Path(art_path).write_bytes(b"temporary log output " * 200)

        ev_reg = self.broker.publish_event(
            event_type="register",
            event_id="reg-p21",
            producer_id="prod_p21",
            sequence=1,
            task_id="task_p21",
            session_id="sess_p21",
            provider="codex",
            path=art_path,
            role="scratch",
            regeneration_ref="regen:psi21",
        )
        art_id = ev_reg["artifact_id"]
        self.broker.publish_event(
            event_type="reader_acquire",
            event_id="acq-p21",
            producer_id="prod_p21",
            sequence=2,
            task_id="task_p21",
            session_id="sess_p21",
            provider="codex",
            artifact_id=art_id,
            lease_id="reader_1",
        )
        self.broker.publish_event(
            event_type="seal",
            event_id="seal-p21",
            producer_id="prod_p21",
            sequence=3,
            task_id="task_p21",
            session_id="sess_p21",
            provider="codex",
            artifact_id=art_id,
        )
        self.broker.publish_event(
            event_type="checkpoint_verified",
            event_id="chk-p21",
            producer_id="prod_p21",
            sequence=4,
            task_id="task_p21",
            session_id="sess_p21",
            provider="codex",
        )

        # While reader lease active, sweep retains!
        s1 = self.broker.sweep(trigger="during_reader")
        self.assertEqual(s1["removed_count"], 0)
        self.assertTrue(os.path.exists(art_path))

        # Reader releases via queued hook -> drain_event_queue IMMEDIATELY permanently unlinks while producer active!
        self.broker.enqueue_hook_event(
            {
                "kind": "release",
                "event_id": "rel-p21",
                "producer_id": "prod_p21",
                "task_id": "task_p21",
                "session_id": "sess_p21",
                "provider": "codex",
                "artifact_id": art_id,
                "lease_id": "reader_1",
            }
        )
        drained = self.broker.drain_event_queue()
        self.assertEqual(drained["sweeps"], 1)
        self.assertFalse(os.path.exists(art_path))
        self.assertFalse(os.path.exists(os.path.join(mroot, ".quarantine", art_id)))
        with self.broker._tx() as conn:
            rrows = conn.execute("SELECT body_json FROM receipts WHERE session_id='sess_p21'").fetchall()
            self.assertGreaterEqual(len(rrows), 1)
            rcpt = json.loads(rrows[-1]["body_json"])
            self.assertEqual(rcpt["action_mode"], "PERMANENT_DELETE")
            self.assertEqual(rcpt["actual_outcome"], "PERMANENTLY_DELETED")
            self.assertFalse(rcpt["trash_moved"])

        # PSI-T23 & PSI-T24: Mandatory recovery copy fails when headroom insufficient, succeeds when verified
        hist_dir = os.path.join(self.root, "hist_p24")
        os.makedirs(hist_dir, exist_ok=True)
        canon = os.path.join(hist_dir, "canon.txt")
        dup = os.path.join(hist_dir, "dup.txt")
        data = b"verified historical bytes " * 100
        Path(canon).write_bytes(data)
        Path(dup).write_bytes(data)
        _age_path(dup, 100.0)
        inspect = self.enroll._is_path_open_by_process

        def inspect_fixture(path, *, own_fd=None):
            if path == dup:
                return False
            return inspect(path, own_fd=own_fd)

        # The recovery fixture has no foreign readers. Native reader tests
        # exercise descriptor visibility independently of this headroom check.
        inspection = mock.patch.object(self.enroll, "_is_path_open_by_process", side_effect=inspect_fixture)
        self.addCleanup(inspection.stop)
        inspection.start()
        self.ctrl.set_category_policy(
            "verified_duplicates",
            mode="auto_eligible",
            allowed_roots=[hist_dir],
            min_stale_hours=24.0,
            require_recovery_copy=True,
            collection_mode="recovery_copy_then_delete",
            policy_rev=3,
        )
        enr = self.enroll.enroll_file(
            source_kind="discovery_file",
            target_path=dup,
            category="verified_duplicates",
            decision_class=jualm_intelligence.CLASS_B,
            retained_copy_path=canon,
        )
        self.assertEqual(enr["state"], "VERIFIED_ELIGIBLE", enr)

        # Insufficient headroom retains source safely
        insuff = self.enroll.collect_enrolled_file(
            enr["enrollment_id"],
            recovery_dir=os.path.join(self.root, "rec_p24"),
            dry_run=False,
            min_recovery_headroom_bytes=10**18,
            expected_policy_rev=3,
        )
        self.assertEqual(insuff["status"], "KEEP_RECOVERY_COPY_INSUFFICIENT_SPACE", insuff)
        self.assertEqual(insuff["actual_outcome"], "RETAINED")
        self.assertEqual(insuff["removed_bytes"], 0, insuff)
        self.assertEqual(Path(dup).read_bytes(), data)

        # Expected policy_rev mismatch fails closed (PSI-T23)
        rev_bad = self.enroll.collect_enrolled_file(enr["enrollment_id"], expected_policy_rev=999)
        self.assertEqual(rev_bad["status"], "KEEP_POLICY_REVISION_MISMATCH")

        # Global pause check blocks collection cleanly
        self.broker.set_pause(True)
        paused_res = self.enroll.collect_enrolled_file(enr["enrollment_id"], expected_policy_rev=3)
        self.assertEqual(paused_res["status"], "SKIPPED_GLOBAL_PAUSED")

        # A pause after the initial check is caught by the earlier category
        # fence, before recovery creation or the COLLECTING transition.
        self.broker.set_pause(False)
        with self.broker._tx() as conn:
            before_enrollment = dict(conn.execute(
                "SELECT * FROM enrollment_records WHERE enrollment_id=?", (enr["enrollment_id"],),
            ).fetchone())
            before_counts = tuple(
                conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("ops", "receipts", "recovery_records")
            )
        category_gate = self.broker._v2_collection_denial

        def pause_at_category_fence(conn, target_path, **kwargs):
            self.broker._set_policy(conn, "global_pause", {"paused": True})
            return category_gate(conn, target_path, **kwargs)

        with mock.patch.object(self.broker, "_v2_collection_denial", side_effect=pause_at_category_fence) as gate:
            mid_paused = self.enroll.collect_enrolled_file(
                enr["enrollment_id"],
                recovery_dir=os.path.join(self.root, "rec_p24"),
                dry_run=False,
                min_recovery_headroom_bytes=0,
                expected_policy_rev=3,
            )
            gate.assert_called_once()
        self.assertEqual(mid_paused["status"], "KEEP_CATEGORY_POLICY")
        self.assertEqual(mid_paused["reason"], "global_paused")
        self.assertEqual(mid_paused["action_mode"], "NONE")
        self.assertEqual(mid_paused["actual_outcome"], "RETAINED")
        self.assertEqual(mid_paused["removed_bytes"], 0)
        self.assertEqual(Path(dup).read_bytes(), data)
        with self.broker._tx() as conn:
            after_enrollment = dict(conn.execute(
                "SELECT * FROM enrollment_records WHERE enrollment_id=?", (enr["enrollment_id"],),
            ).fetchone())
            after_counts = tuple(
                conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("ops", "receipts", "recovery_records")
            )
        self.assertEqual(after_enrollment["state"], "VERIFIED_ELIGIBLE")
        self.assertEqual(after_enrollment, before_enrollment)
        self.assertEqual(after_counts, before_counts)
        self.broker.set_pause(False)

        # Commit a real pause after the controller snapshot. Its per-action
        # live fence must retain the enrollment before invoking collection.
        list_policies = self.ctrl.list_policies

        def snapshot_then_pause():
            snapshot = list_policies()
            self.broker.set_pause(True)
            return snapshot

        with mock.patch.object(self.ctrl, "list_policies", side_effect=snapshot_then_pause):
            cyc_paused = self.ctrl.run_cycle(
                execute=True, search_roots=[hist_dir], include_managed_scratch=False,
                include_worktrees=False, include_caches=False, include_archives=False,
                include_docker_cache=False, include_duplicates=False, include_enrolled=True,
            )
        paused_actions = [
            action for action in cyc_paused["actions"]
            if action["adapter"] == "legacy_enrolled" and action["path"] == dup
        ]
        self.assertEqual(len(paused_actions), 1, cyc_paused)
        self.assertEqual(paused_actions[0]["status"], "SKIPPED_PAUSED_PRE_UNLINK")
        self.assertEqual(paused_actions[0]["actual_outcome"], "RETAINED")
        self.assertEqual(paused_actions[0]["allocated_bytes_removed"], 0)
        self.assertEqual(Path(dup).read_bytes(), data)
        self.broker.set_pause(False)

        # Real collection with recovery copy verifies copy BEFORE permanent source unlink
        ok_col = self.enroll.collect_enrolled_file(
            enr["enrollment_id"],
            recovery_dir=os.path.join(self.root, "rec_p24"),
            dry_run=False,
            min_recovery_headroom_bytes=0,
            expected_policy_rev=3,
        )
        self.assertEqual(ok_col["status"], "COLLECTED")
        self.assertEqual(ok_col["action_mode"], "RECOVERY_COPY_THEN_DELETE")
        self.assertEqual(ok_col["actual_outcome"], "RECOVERY_COPY_THEN_DELETED")
        self.assertFalse(ok_col["trash_moved"])
        self.assertFalse(os.path.exists(dup))

        # Dry run never reports permanent deletion (PSI-T22/T25)
        dry_run = self.ctrl.run_cycle(execute=False, search_roots=[self.root])
        self.assertEqual(dry_run["actual_outcome"], "CANDIDATE_ONLY")
        acct = dry_run["accounting"]
        self.assertEqual(acct["same_volume_quarantine_physical_reclaimed_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
