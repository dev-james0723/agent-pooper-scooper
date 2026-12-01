"""In-flight GC: task remains active, only released managed intermediates retire.

All effects occur in a brand-new isolated synthetic APS broker store. No
legacy/native files or real workspace roots can enter this test suite.
"""
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_pooper_scooper import executor
from agent_pooper_scooper.inflight_gc import InflightCollector, InflightGCError
from agent_pooper_scooper.authority import AuthorityError, AuthorityServer, ManagedAuthority, ProducerClient


class InflightArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aps-inflight-", dir="/private/tmp" if sys.platform == "darwin" else None)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.owner = ManagedAuthority.create(str(self.base / "store"))
        self.server = AuthorityServer(self.owner, str(self.base / "broker.sock")).start()
        self.addCleanup(self.server.close)
        self.a = ProducerClient.register(self.server.socket_path, self.owner.owner_key, "task-a", "agent-a", grace_seconds=1)
        self.b = ProducerClient.register(self.server.socket_path, self.owner.owner_key, "task-b", "agent-b", grace_seconds=1)
        self.a.start()
        self.b.start()
        self.original = self.base / "user-original"
        self.original.write_bytes(b"untouchable user original")

    def scope(self, task_id="task-a", *, max_objects=16, max_bytes=4 * 1024 * 1024):
        # This is an independent trusted-owner review in each synthetic test.
        return self.owner.review_inflight_scope(
            task_id, review_id="synthetic-review:" + uuid.uuid4().hex,
            max_objects=max_objects, max_bytes=max_bytes)["scope_id"]

    def take(self, ident):
        return executor.create_plan(self.owner, "task-a", artifact_ids=[ident])

    def approve_collect(self, plan, operation):
        grant = executor.approve_plan(self.owner, plan, operation)
        return executor.collect(self.owner, plan, execute=True,
                                approval_id=grant["approval_id"], operation_id=operation)

    def test_active_task_releases_a_but_keeps_b_then_continues(self):
        first = self.a.write(b"A" * 71)
        second = self.a.write(b"B" * 37)
        protected = self.a.write(b"P" * 17, artifact_class="session-history", disposable=False)
        plan = self.take(first)
        self.assertEqual(plan["candidate"]["count"], 0)
        self.assertIn("artifact_not_sealed", plan["decisions"][0]["reasons"])

        self.assertEqual(self.a.seal_disposable(first)["status"], "sealed")
        time.sleep(1.07)  # Managed grace, not an assumption that the task is complete.
        plan = executor.create_plan(self.owner, "task-a")
        candidates = set(plan["candidate"]["artifact_ids"])
        self.assertEqual(candidates, {first})
        self.assertNotIn(second, candidates)
        self.assertNotIn(protected, candidates)
        result = self.approve_collect(plan, "inflight:only-first")
        self.assertEqual(result["removed"], {"count": 1, "bytes": 71})
        self.assertEqual(self.owner.snapshot("task-a")["task_status"], "active")
        # Exact same producer credentials MUST remain valid (no task generation rotate).
        self.assertEqual(self.a.read(second), b"B" * 37)
        self.assertEqual(self.a.read(protected), b"P" * 17)
        later = self.a.write(b"late build output")
        self.assertEqual(self.a.read(later), b"late build output")
        with self.assertRaises(AuthorityError):
            self.a.read(first)
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_cross_agent_reader_blocks_until_release(self):
        first = self.a.write(b"shared intermediate")
        claim = self.b.reference(first, "reader-b")
        self.assertEqual(self.a.seal_disposable(first), {"status": "sealed", "artifact_id": first})
        self.assertEqual(self.b.read(first), b"shared intermediate")
        # No new reference (including same agent) can arrive after seal.
        for client in (self.a, self.b):
            with self.assertRaises(AuthorityError):
                client.reference(first)
            with self.assertRaises(AuthorityError):
                client.lease(first)
        with self.assertRaises(AuthorityError):
            self.a.read(first)
        time.sleep(1.07)
        self.assertEqual(self.take(first)["candidate"]["count"], 0)
        self.b.release(claim)
        plan = self.take(first)
        self.assertEqual(plan["candidate"]["artifact_ids"], [first])
        result = self.approve_collect(plan, "inflight:shared")
        self.assertEqual(result["removed"]["count"], 1)
        self.assertEqual(self.owner.snapshot("task-b")["task_status"], "active")
        self.assertEqual(self.b.read(self.b.write(b"other work continues")), b"other work continues")

    def test_resume_fences_out_stale_plan_and_old_producer(self):
        first = self.a.write(b"need to stay protected")
        self.a.seal_disposable(first)
        time.sleep(1.07)
        stale = self.take(first)
        renewed = self.owner.resume("task-a")
        with self.assertRaises(Exception):
            executor.approve_plan(self.owner, stale, "inflight:stale")
        with self.assertRaises(AuthorityError):
            self.a.write(b"stale output")
        fresh = ProducerClient(self.server.socket_path, renewed)
        fresh.start()
        self.assertEqual(fresh.read(fresh.write(b"new generation")), b"new generation")
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_pending_inflight_intent_blocks_and_requires_owner_reconcile(self):
        first = self.a.write(b"synthetic pending")
        self.a.seal_disposable(first)
        time.sleep(1.07)
        plan = self.take(first)
        grant = executor.approve_plan(self.owner, plan, "inflight:interrupted")
        identity = plan["decisions"][0]["identity"]
        with self.owner.transaction("task-a", plan["revision"], time.monotonic() + 2) as fence:
            fence.prepare("inflight:interrupted", plan["plan_digest"], first, identity, grant["approval_id"])
            # Simulate crash before unlink. This must not count as reclaimed.
        self.assertTrue(self.owner.snapshot("task-a")["recovery_required"])
        with self.assertRaises(AuthorityError):
            self.a.write(b"cannot proceed before reconciliation")
        with self.assertRaises(AuthorityError):
            executor.create_plan(self.owner, "task-a")
        receipt = self.owner.reconcile("inflight:interrupted", first)
        self.assertNotEqual(receipt["outcome"], "unlinked")
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_symlink_swap_fails_closed_and_original_is_untouched(self):
        first = self.a.write(b"disposable before tamper")
        self.a.seal_disposable(first)
        time.sleep(1.07)
        plan = self.take(first)
        grant = executor.approve_plan(self.owner, plan, "inflight:tamper")
        snapshot = self.owner.snapshot("task-a")
        path = Path(snapshot["root"]["path"]) / snapshot["artifacts"][0]["name"]
        path.unlink()
        path.symlink_to(self.original)
        with self.assertRaises(Exception):
            executor.collect(self.owner, plan, execute=True, approval_id=grant["approval_id"],
                             operation_id="inflight:tamper")
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_replay_seal_idempotent_and_protected_never_sealed(self):
        first = self.a.write(b"fresh intermediate")
        outcome = self.a.seal_disposable(first, request_id="seal-one")
        self.assertEqual(self.a.seal_disposable(first, request_id="seal-one"), outcome)
        with self.assertRaises(AuthorityError):
            self.a.seal_disposable(first, request_id="another-seal")
        protected = self.a.write(b"user content", artifact_class="session-history", disposable=False)
        with self.assertRaises(AuthorityError):
            self.a.seal_disposable(protected)
        self.assertEqual(self.a.read(protected), b"user content")
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")


    def test_auto_collector_only_opted_in_owner_task_dryrun_by_default(self):
        first = self.a.write(b"first opt-in test" * 3)
        self.a.seal_disposable(first)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, interval_seconds=.2)
        self.addCleanup(gc.close)
        with self.assertRaises(InflightGCError):
            gc.enable("task-a", execute=True)
        with self.assertRaises(Exception):
            gc.enable("*", execute=True, scope_id=self.scope())
        gc.enable("task-a")
        observed = gc.cycle()
        self.assertEqual(observed["candidate_objects"], 1)
        self.assertEqual(observed["removed_objects"], 0)
        self.assertEqual(self.owner.snapshot("task-a")["task_status"], "active")
        gc.enable("task-a", execute=True, scope_id=self.scope())
        removed = gc.cycle()
        self.assertEqual(removed["removed_objects"], 1)
        self.assertEqual(removed["confirmed_removed_bytes"], len(b"first opt-in test" * 3))
        self.assertEqual(gc.cycle()["removed_objects"], 0)
        self.assertEqual(self.owner.snapshot("task-a")["task_status"], "active")
        self.assertEqual(self.a.read(self.a.write(b"still active")), b"still active")

    def test_collector_byte_budget_never_overrides_safety(self):
        first = self.a.write(b"e" * 99)
        self.a.seal_disposable(first)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, max_bytes=50)
        self.addCleanup(gc.close)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        summary = gc.cycle()
        self.assertEqual(summary["candidate_objects"], 0)
        self.assertEqual(summary["removed_objects"], 0)
        self.assertEqual(summary["effects_not_attempted"], 1)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_broker_event_background_collection_before_task_terminal(self):
        gc = InflightCollector(self.owner, interval_seconds=.15)
        self.addCleanup(gc.close)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        self.server.collector = gc
        gc.start().activate()
        keep = self.a.write(b"persistent build")
        first = self.a.write(b"released intermediate" * 2)
        claim = self.b.reference(first, "consumer-reader")
        started = time.monotonic()
        self.a.seal_disposable(first)
        time.sleep(1.07)
        self.assertEqual(gc.cycle()["removed_objects"], 0)
        self.b.release(claim)
        # Release wakes the same broker collector; it never blocks this writer.
        self.assertEqual(self.a.read(keep), b"persistent build")
        self.assertEqual(self.a.read(self.a.write(b"further independent work")), b"further independent work")
        deadline = time.monotonic() + 4
        retired = False
        while time.monotonic() < deadline:
            state = self.owner.snapshot("task-a")
            item = next(a for a in state["artifacts"] if a["artifact_id"] == first)
            if item["retired"] and not item["pending"]:
                retired = True
                break
            time.sleep(.1)
        self.assertTrue(retired, "eligible managed intermediate should be reclaimed")
        self.assertEqual(state["task_status"], "active")
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")
        self.assertLess(time.monotonic() - started, 6)
        self.assertGreaterEqual(gc.status()["cycles_recorded"], 1)


    def test_concurrent_cycle_calls_have_one_physical_effect(self):
        first = self.a.write(b"single-effect-only")
        self.a.seal_disposable(first)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, interval_seconds=.2)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: gc.cycle(), range(4)))
        self.assertEqual(sum(x["removed_objects"] for x in results), 1)
        self.assertEqual(sum(x["confirmed_removed_bytes"] for x in results), 18)
        self.assertEqual(self.a.read(self.a.write(b"continued producer")), b"continued producer")

    def test_round_robin_does_not_starve_unleased_later_artifacts(self):
        gc = InflightCollector(self.owner, max_per_cycle=8)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        claimed = []
        for i in range(8):
            artifact = self.a.write(("pinned-" + str(i)).encode())
            claimed.append(self.b.reference(artifact, "claim-" + str(i)))
            self.a.seal_disposable(artifact)
        late = self.a.write(b"free-later")
        self.a.seal_disposable(late)
        time.sleep(1.07)
        self.assertEqual(sum(gc.cycle()["removed_objects"] for _ in range(2)), 1)
        self.assertEqual(self.a.read(self.a.write(b"more work")), b"more work")
        for claim in claimed:
            self.b.release(claim)
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")


    def test_revoke_waits_for_active_pass_and_no_later_effects(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        obj = self.a.write(b"revocation-canary")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        entered, release = threading.Event(), threading.Event()
        real_snapshot = self.owner.snapshot

        def slow_snapshot(task_id, **kwargs):
            if task_id == "task-a" and not entered.is_set():
                entered.set()
                release.wait(timeout=3)
            return real_snapshot(task_id, **kwargs)

        with mock.patch.object(self.owner, "snapshot", side_effect=slow_snapshot):
            with ThreadPoolExecutor(max_workers=2) as pool:
                work = pool.submit(gc.cycle)
                self.assertTrue(entered.wait(timeout=2))
                revoke = pool.submit(gc.disable, "task-a")
                self.assertFalse(revoke.done(), "disable must serialize with in-flight effects")
                release.set()
                work.result(timeout=6)
                revoke.result(timeout=6)
        self.assertEqual(gc.status()["enabled_tasks"], 0)
        later = self.a.write(b"after disable")
        self.a.seal_disposable(later)
        time.sleep(1.07)
        self.assertEqual(gc.cycle()["removed_objects"], 0)
        self.assertFalse(next(x for x in self.owner.snapshot("task-a")["artifacts"]
                              if x["artifact_id"] == later)["retired"])

    def test_aggregate_object_and_byte_budget_across_tasks(self):
        a = self.a.write(b"a" * 7)
        b = self.b.write(b"b" * 7)
        self.a.seal_disposable(a)
        self.b.seal_disposable(b)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, max_per_cycle=1, max_bytes=9)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        gc.enable("task-b", execute=True, scope_id=self.scope("task-b"))
        first = gc.cycle()
        self.assertLessEqual(first["removed_objects"], 1)
        self.assertLessEqual(first["confirmed_removed_bytes"], 9)
        second = gc.cycle()
        self.assertEqual(first["removed_objects"] + second["removed_objects"], 2)
        self.assertEqual(first["confirmed_removed_bytes"] + second["confirmed_removed_bytes"], 14)

    def test_two_small_objects_progress_with_one_object_byte_budget(self):
        artifacts = [self.a.write(b"x" * 7), self.a.write(b"y" * 7)]
        for ident in artifacts:
            self.a.seal_disposable(ident)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, max_per_cycle=2, max_bytes=9)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        outcomes = [gc.cycle(), gc.cycle()]
        self.assertEqual(sum(x["removed_objects"] for x in outcomes), 2)
        self.assertTrue(all(x["confirmed_removed_bytes"] <= 9 for x in outcomes))
        self.assertEqual(self.owner.snapshot("task-a")["task_status"], "active")

    def test_terminal_transition_between_snapshot_and_plan_is_not_auto_approved(self):
        artifact = self.a.write(b"term-race")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        original = self.owner.snapshot
        triggered = [False]

        def terminal_after_snapshot(task_id, **kwargs):
            snap = original(task_id, **kwargs)
            if task_id == "task-a" and not triggered[0]:
                triggered[0] = True
                self.a.terminal("completed")
            return snap

        with mock.patch.object(self.owner, "snapshot", side_effect=terminal_after_snapshot):
            self.assertEqual(gc.cycle()["removed_objects"], 0)
        self.assertEqual(original("task-a")["task_status"], "completed")
        self.assertFalse(original("task-a")["artifacts"][0]["retired"])

    def test_preapproval_conflict_then_fresh_plan(self):
        artifact = self.a.write(b"safe-contention-fixture")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        self.addCleanup(gc.close)
        scope = self.scope()
        gc.enable("task-a", execute=True, scope_id=scope)
        original_approve = self.owner.approve
        # Every plan in these cycles is genuinely stale BEFORE approval.
        def contend(*args, **kwargs):
            self.b.write(b"independent activity", disposable=False)
            return original_approve(*args, **kwargs)
        with mock.patch.object(self.owner, "approve", side_effect=contend):
            for _ in range(4):
                cycle = gc.cycle()
                self.assertEqual(cycle["removed_objects"], 0)
                self.assertEqual(cycle["stale_plans"], 1)
                self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 0)
                self.assertEqual(self.owner.pending_inflight_scope_reviews("task-a"), [])
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])
        # Fresh cycle re-evaluates a new exact plan under existing policy.
        result = gc.cycle()
        self.assertEqual(result["removed_objects"], 1)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 1)
        self.assertEqual(self.owner.pending_inflight_scope_reviews("task-a"), [])
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_preapproval_contention_with_unverified_pending_status(self):
        artifact = self.a.write(b"retained-when-proof-unavailable")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        self.addCleanup(gc.close)
        scope = self.scope()
        gc.enable("task-a", execute=True, scope_id=scope)
        original_approve = self.owner.approve
        def contend(*args, **kwargs):
            self.b.write(b"unrelated activity", disposable=False)
            return original_approve(*args, **kwargs)
        with mock.patch.object(self.owner, "approve", side_effect=contend), mock.patch.object(
                self.owner, "pending_inflight_scope_reviews", side_effect=RuntimeError("proof unavailable")):
            for _ in range(3):
                self.assertEqual(gc.cycle()["removed_objects"], 0)
        self.assertEqual(gc.status()["manual_review_tasks"], 1)
        self.assertEqual(gc.cycle()["removed_objects"], 0)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 0)
        self.assertEqual(self.owner.pending_inflight_scope_reviews("task-a"), [])
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_preapproval_revision_contention_is_visible(self):
        artifact = self.a.write(b"approved-scope-contention-fixture")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        self.addCleanup(gc.close)
        scope = self.scope()
        gc.enable("task-a", execute=True, scope_id=scope)
        original_approve = self.owner.approve
        def change_revision(*args, **kwargs):
            # Real independent producer changes the registry before a grant can exist.
            self.b.write(b"unrelated producer work", disposable=False)
            return original_approve(*args, **kwargs)
        with mock.patch.object(self.owner, "approve", side_effect=change_revision):
            first = gc.cycle()
            self.assertEqual(first["removed_objects"], 0)
            self.assertEqual(first["stale_plans"], 1)
            self.assertEqual(first["errors"], 1)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 0)
        self.assertEqual(self.owner.pending_inflight_scope_reviews("task-a"), [])
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_stale_approval_failures_are_bounded_and_need_review(self):
        artifact = self.a.write(b"stale-grant-canary")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        with mock.patch.object(executor, "collect", side_effect=executor.ExecutionRefused("synthetic stale plan")):
            for _ in range(5):
                gc.cycle()
        self.assertEqual(gc.status()["manual_review_tasks"], 1)
        self.assertGreaterEqual(gc.status()["last_cycle"]["manual_review_tasks"], 1)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_recovery_gate_remains_visible_in_collector_status(self):
        prior_scope = self.scope()
        first = self.a.write(b"pending canary")
        self.a.seal_disposable(first)
        time.sleep(1.07)
        plan = self.take(first)
        grant = executor.approve_plan(self.owner, plan, "inflight:recovery-gate")
        with self.owner.transaction("task-a", plan["revision"], time.monotonic() + 2) as fence:
            fence.prepare("inflight:recovery-gate", plan["plan_digest"], first,
                          plan["decisions"][0]["identity"], grant["approval_id"])
        gc = InflightCollector(self.owner)
        # Can't enable after a recovery gate, but an already enabled session
        # must keep the incident visible across repeated passes.
        with self.assertRaises(InflightGCError):
            gc.enable("task-a", execute=True, scope_id=prior_scope)
        gc._enabled["task-a"] = prior_scope  # test-only fixture for pre-existing policy
        self.assertEqual(gc.cycle()["recovery_required_tasks"], 1)
        self.assertEqual(gc.cycle()["recovery_required_tasks"], 1)
        self.assertEqual(gc.status()["last_cycle"]["recovery_required_tasks"], 1)
        receipt = self.owner.reconcile("inflight:recovery-gate", first)
        self.assertEqual(receipt["outcome"], "reconciled_present")
        # Resolving the pending effect does NOT silently renew auto-delete
        # permission; a trusted owner must explicitly re-enroll this task.
        subsequent = gc.cycle()
        self.assertEqual(subsequent["manual_review_tasks"], 1)
        self.assertEqual(subsequent["removed_objects"], 0)


    def test_pre_upgrade_store_cannot_seal_active_artifacts(self):
        artifact = self.a.write(b"old store remains legacy")
        with self.owner.transaction("task-a", deadline=time.monotonic() + 2) as fence:
            self.assertEqual(fence.state.pop("inflight_scope_version"), 1)
            self.owner._commit(fence.conn, fence.state)
        with self.assertRaises(AuthorityError) as denied:
            self.a.seal_disposable(artifact)
        self.assertIn("fresh_store", str(denied.exception))
        self.assertEqual(self.a.read(artifact), b"old store remains legacy")
        self.assertEqual(self.owner.snapshot("task-a")["task_status"], "active")

    def test_reconciliation_result_is_counted_once(self):
        artifact = self.a.write(b"reconciliation-count-fixture")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        self.addCleanup(gc.close)
        scope = self.scope()
        gc.enable("task-a", execute=True, scope_id=scope)
        result = {"status": "PARTIAL", "removed": {"count": 0, "bytes": 0},
                  "reconciliation_required": True}
        with mock.patch.object(executor, "collect", return_value=result) as collecting:
            first = gc.cycle()
            self.assertEqual(first["manual_review_tasks"], 1)
            self.assertEqual(first["recovery_required_tasks"], 1)
            self.assertEqual(first["errors"], 1)
            self.assertEqual(first["removed_objects"], 0)
            self.assertEqual(gc.cycle()["manual_review_tasks"], 1)
            collecting.assert_called_once()
        self.assertIsNotNone(self.owner.inspect_inflight_scope("task-a", scope)["pending_operation_id"])
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_partial_result_blocks_future_automatic_attempts(self):
        artifact = self.a.write(b"partial transaction")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        partial = {"status": "PARTIAL", "removed": {"count": 1, "bytes": 19},
                   "reconciliation_required": False}
        with mock.patch.object(executor, "collect", return_value=partial) as collecting:
            first = gc.cycle()
            self.assertEqual(first["removed_objects"], 1)
            self.assertEqual(first["manual_review_tasks"], 1)
            self.assertEqual(first["errors"], 1)
            second = gc.cycle()
            self.assertEqual(second["removed_objects"], 0)
            self.assertEqual(second["manual_review_tasks"], 1)
            collecting.assert_called_once()
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_dry_run_task_does_not_starve_later_collecting_task(self):
        left = self.a.write(b"first task dry run")
        right = self.b.write(b"second task auto")
        self.a.seal_disposable(left)
        self.b.seal_disposable(right)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, max_per_cycle=1, max_bytes=256)
        gc.enable("task-a", execute=False)
        gc.enable("task-b", execute=True, scope_id=self.scope("task-b"))
        results = [gc.cycle() for _ in range(4)]
        self.assertEqual(sum(r["removed_objects"] for r in results), 1)
        self.assertEqual(self.owner.snapshot("task-b")["task_status"], "active")
        self.assertEqual(self.b.read(self.b.write(b"additional work")), b"additional work")

    def test_absolute_cycle_deadline_blocks_late_effect_after_lookup(self):
        artifact = self.a.write(b"absolute-deadline-protection")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        plan = self.take(artifact)
        grant = executor.approve_plan(self.owner, plan, "absolute-deadline-test")
        real_receipts = self.owner.operation_receipts

        def slow_receipts(*args, **kwargs):
            time.sleep(.07)
            return real_receipts(*args, **kwargs)

        with mock.patch.object(self.owner, "operation_receipts", side_effect=slow_receipts):
            with self.assertRaises((executor.ExecutionRefused, AuthorityError)):
                executor.collect(self.owner, plan, execute=True,
                                 approval_id=grant["approval_id"],
                                 operation_id="absolute-deadline-test",
                                 deadline_seconds=2,
                                 deadline_at=time.monotonic() + .04)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])
        self.assertEqual(self.a.read(self.a.write(b"still developing")), b"still developing")

    def test_background_start_close_are_synchronized(self):
        gc = InflightCollector(self.owner, interval_seconds=.2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            start = pool.submit(gc.start)
            start.result(timeout=3)
            close = pool.submit(gc.close)
            close.result(timeout=3)
        self.assertEqual(gc.status()["enabled_tasks"], 0)


    def test_scope_cannot_be_forged_reused_for_other_task_or_expired(self):
        scope = self.scope("task-a")
        gc = InflightCollector(self.owner)
        self.addCleanup(gc.close)
        with self.assertRaises(InflightGCError):
            gc.enable("task-a", execute=True)
        with self.assertRaises(AuthorityError):
            gc.enable("task-b", execute=True, scope_id=scope)
        with self.assertRaises(AuthorityError):
            gc.enable("task-a", execute=True, scope_id="unauthorized-policy")
        gc.enable("task-a", execute=True, scope_id=scope)
        import agent_pooper_scooper.authority as authority_module
        with mock.patch.object(authority_module, "_now", side_effect=lambda: time.time() + 7200):
            with self.assertRaises(AuthorityError):
                self.owner.inspect_inflight_scope("task-a", scope)

    def test_preapproved_scope_only_applies_to_broker_temp_never_build_cache(self):
        obj = self.a.write(b"not-approved-build-cache" * 2, artifact_class="build-output")
        self.a.seal_disposable(obj)
        time.sleep(1.06)
        gc = InflightCollector(self.owner)
        self.addCleanup(gc.close)
        scope = self.scope()
        gc.enable("task-a", execute=True, scope_id=scope)
        first = gc.cycle()
        self.assertEqual(first["removed_objects"], 0)
        self.assertEqual(first["errors"], 0)
        self.assertEqual(first["candidate_objects"], 0)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 0)
        self.assertEqual(self.owner.snapshot("task-a")["artifacts"][0]["retired"], False)
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_durable_scope_budget_cannot_be_renewed_without_new_review(self):
        ids = [self.a.write(b"one" * 5), self.a.write(b"two" * 5)]
        for ident in ids:
            self.a.seal_disposable(ident)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, max_per_cycle=1)
        self.addCleanup(gc.close)
        scope = self.scope(max_objects=1, max_bytes=32)
        gc.enable("task-a", execute=True, scope_id=scope)
        results = [gc.cycle(), gc.cycle()]
        self.assertEqual(sum(x["removed_objects"] for x in results), 1)
        budget = self.owner.inspect_inflight_scope("task-a", scope)
        self.assertEqual(budget["used_objects"], 1)
        self.assertEqual(budget["used_bytes"], 15)
        self.assertEqual(len([a for a in self.owner.snapshot("task-a")["artifacts"] if not a["retired"]]), 1)
        with self.assertRaises(InflightGCError):
            gc.enable("task-a", execute=True, scope_id=scope)

    def test_unexpected_postapproval_failure_requires_fresh_scope_not_toggle(self):
        obj = self.a.write(b"simulated-unknown-after-grant")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        gc = InflightCollector(self.owner)
        self.addCleanup(gc.close)
        policy = self.scope()
        gc.enable("task-a", execute=True, scope_id=policy)
        with mock.patch.object(executor, "collect", side_effect=RuntimeError("simulated unknown effect")) as run:
            first = gc.cycle()
            self.assertEqual(first["removed_objects"], 0)
            self.assertEqual(first["manual_review_tasks"], 1)
            self.assertEqual(gc.cycle()["removed_objects"], 0)
            run.assert_called_once()
        gc.disable("task-a")
        with self.assertRaises(InflightGCError):
            gc.enable("task-a", execute=True, scope_id=policy)
        # A different *pre-existing* or even newly minted scope cannot bypass
        # the durable unknown-operation gate until owner reconciliation.
        later_policy = self.scope()
        gc.enable("task-a", execute=True, scope_id=later_policy)
        self.assertEqual(gc.cycle()["removed_objects"], 0)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_reconcile_invalidates_old_scoped_review(self):
        prior_scope = self.scope()
        obj = self.a.write(b"uncertain-retirement")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        plan = self.take(obj)
        grant = executor.approve_plan(self.owner, plan, "explicit-fixture-crash")
        with self.owner.transaction("task-a", plan["revision"], time.monotonic() + 2) as fence:
            fence.prepare("explicit-fixture-crash", plan["plan_digest"], obj,
                          plan["decisions"][0]["identity"], grant["approval_id"])
        receipt = self.owner.reconcile("explicit-fixture-crash", obj)
        self.assertEqual(receipt["outcome"], "reconciled_present")
        with self.assertRaises(AuthorityError):
            self.owner.inspect_inflight_scope("task-a", prior_scope)

    def test_absolute_deadline_prevents_creation_of_late_approval(self):
        obj = self.a.write(b"do-not-approve-after-budget")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        policy = self.scope()
        plan = self.take(obj)
        original = executor._fresh
        def slow_fresh(*args, **kwargs):
            result = original(*args, **kwargs)
            time.sleep(.06)
            return result
        with mock.patch.object(executor, "_fresh", side_effect=slow_fresh), mock.patch.object(
                self.owner, "approve", wraps=self.owner.approve) as approve:
            with self.assertRaises(executor.ExecutionRefused):
                executor.approve_plan(self.owner, plan, "late-operation",
                                      deadline_seconds=1, deadline_at=time.monotonic()+.02,
                                      scope_id=policy)
            approve.assert_not_called()
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", policy)["used_objects"], 0)

    def test_cursor_visits_oversize_and_leased_then_reclaims_small(self):
        too_large = self.a.write(b"L" * 37)
        held = self.a.write(b"H" * 15)
        small = self.a.write(b"S" * 7)
        claim = self.b.reference(held, "hold")
        for ident in (too_large, held, small):
            self.a.seal_disposable(ident)
        time.sleep(1.07)
        gc = InflightCollector(self.owner, max_per_cycle=1, max_bytes=18)
        self.addCleanup(gc.close)
        gc.enable("task-a", execute=True, scope_id=self.scope())
        first = gc.cycle()
        second = gc.cycle()
        self.assertEqual(first["removed_objects"]+second["removed_objects"], 1)
        snap = self.owner.snapshot("task-a")
        statuses = {a["artifact_id"]: a["retired"] for a in snap["artifacts"]}
        self.assertTrue(statuses[small])
        self.assertFalse(statuses[too_large])
        self.assertFalse(statuses[held])
        self.b.release(claim)

    def test_concurrent_start_close_repeated_does_not_orphan_collector(self):
        gc = InflightCollector(self.owner, interval_seconds=.1)
        self.addCleanup(gc.close)
        for _ in range(4):
            with ThreadPoolExecutor(max_workers=3) as pool:
                starting = pool.submit(gc.start)
                # serialize stop with start even when scheduler interleaves
                closing = pool.submit(gc.close)
                starting.result(timeout=3)
                closing.result(timeout=3)
                second_close = pool.submit(gc.close)
                second_close.result(timeout=3)
            self.assertIsNone(gc._thread)


    def test_review_retry_has_same_id_and_quota_no_duplicate_or_extension(self):
        review_id = "exact-review-" + uuid.uuid4().hex
        first = self.owner.review_inflight_scope(
            "task-a", review_id=review_id, max_objects=1, max_bytes=99, ttl_seconds=60)
        again = self.owner.review_inflight_scope(
            "task-a", review_id=review_id, max_objects=1, max_bytes=99, ttl_seconds=60)
        self.assertEqual(first, again)
        with self.assertRaises(AuthorityError):
            self.owner.review_inflight_scope("task-a", review_id=review_id,
                                             max_objects=2, max_bytes=99, ttl_seconds=60)
        with self.assertRaises(AuthorityError):
            self.owner.review_inflight_scope("task-b", review_id=review_id,
                                             max_objects=1, max_bytes=99, ttl_seconds=60)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", first["scope_id"])["used_objects"], 0)

    def test_scoped_multi_object_approval_is_hard_denied(self):
        objs = [self.a.write(b"temp-one"), self.a.write(b"temp-two")]
        for obj in objs:
            self.a.seal_disposable(obj)
        time.sleep(1.07)
        scope = self.scope()
        plan = executor.create_plan(self.owner, "task-a", artifact_ids=objs)
        self.assertEqual(plan["candidate"]["count"], 2)
        with self.assertRaises(AuthorityError):
            executor.approve_plan(self.owner, plan, "should-not-batch",
                                  scope_id=scope, ttl_seconds=15)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 0)
        self.assertEqual(sum(a["retired"] for a in self.owner.snapshot("task-a")["artifacts"]), 0)

    def test_grant_effect_is_bound_to_scope_expiry_not_just_plan_ttl(self):
        obj = self.a.write(b"expires-before-effect")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        import agent_pooper_scooper.authority as authority_module
        # Advance the issuer wall clock just after owner review while keeping
        # the plan timestamp valid; prepare must enforce the independent scope.
        now = time.time()
        with mock.patch.object(authority_module, "_now", return_value=now):
            policy = self.owner.review_inflight_scope(
                "task-a", review_id="expire-"+uuid.uuid4().hex,
                max_objects=1, max_bytes=128, ttl_seconds=1)
            plan = self.take(obj)
            grant = executor.approve_plan(self.owner, plan, "near-expiry",
                                          scope_id=policy["scope_id"], ttl_seconds=15)
        # Explicit grant cannot outlive independent reviewed scope.
        self.assertEqual(grant["expires_at"], policy["expires_at"])
        with mock.patch.object(authority_module, "_now", return_value=now+2):
            with self.assertRaises(AuthorityError):
                with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
                    fence.prepare("near-expiry", plan["plan_digest"], obj,
                                  plan["decisions"][0]["identity"], grant["approval_id"])
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_interrupted_start_after_native_spawn_does_not_orphan_worker(self):
        import threading
        gc = InflightCollector(self.owner, interval_seconds=.1)
        self.addCleanup(gc.close)
        native_start = threading.Thread.start
        def start_and_interrupt(worker):
            native_start(worker)
            raise KeyboardInterrupt("synthetic interrupted start")
        with mock.patch("agent_pooper_scooper.inflight_gc.threading.Thread.start", start_and_interrupt):
            with self.assertRaises(KeyboardInterrupt):
                gc.start()
        self.assertTrue(gc._startup_poisoned)
        gc.close()
        self.assertIsNone(gc._thread)
        with self.assertRaises(InflightGCError):
            gc.start()

    def test_deadline_check_after_sql_write_rolls_back_late_grant(self):
        obj = self.a.write(b"late-sql-approval")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(obj)
        original_commit = self.owner._commit
        def late_commit(conn, state, statements=(), **kwargs):
            # Inject delay inside the approval SQL transaction, *after* plan
            # freshness checks. The trusted commit must re-check its deadline.
            if kwargs.get("deadline") is not None:
                deadline = kwargs["deadline"]
                return original_commit(conn, state, statements, deadline=deadline - 100)
            return original_commit(conn, state, statements, **kwargs)
        with mock.patch.object(self.owner, "_commit", side_effect=late_commit):
            with self.assertRaises(AuthorityError):
                executor.approve_plan(self.owner, plan, "late-sql-approval",
                                      scope_id=scope, deadline_seconds=2,
                                      deadline_at=time.monotonic()+1)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 0)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])


    def test_postapproval_crash_blocks_new_collector_and_alternate_owner_scope(self):
        obj = self.a.write(b"exact-once-policy")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        first, other = self.scope(), self.scope()
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=first)
        with mock.patch.object(executor, "collect", side_effect=KeyboardInterrupt("synthetic lost response")):
            result = gc.cycle()
        self.assertEqual(result["removed_objects"], 0)
        self.assertEqual(result["manual_review_tasks"], 1)
        # Verify explicit pending operation in independent OWNER record, not
        # only the GC object's in-memory blocked set.
        self.assertIsNotNone(self.owner.inspect_inflight_scope("task-a", first)["pending_operation_id"])
        replacement = InflightCollector(self.owner)
        replacement.enable("task-a", execute=True, scope_id=other)
        self.assertEqual(replacement.cycle()["removed_objects"], 0)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_confirmed_unlink_clears_one_pending_gate_under_owner_authority(self):
        obj = self.a.write(b"auto-ack-test")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        scope = self.scope(max_objects=2, max_bytes=1024)
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=scope)
        self.assertEqual(gc.cycle()["removed_objects"], 1)
        policy = self.owner.inspect_inflight_scope("task-a", scope)
        self.assertIsNone(policy["pending_operation_id"])
        later = self.a.write(b"second-object")
        self.a.seal_disposable(later)
        time.sleep(1.07)
        self.assertEqual(gc.cycle()["removed_objects"], 1)
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", scope)["used_objects"], 2)

    def test_scope_monotonic_expiry_survives_backward_wall_clock_step(self):
        import agent_pooper_scooper.authority as a
        now = time.time()
        tick = time.monotonic()
        with mock.patch.object(a, "_now", return_value=now), mock.patch.object(
                a.time, "monotonic", return_value=tick):
            policy = self.owner.review_inflight_scope("task-a",
                                                       review_id="clock-"+uuid.uuid4().hex,
                                                       max_objects=1, max_bytes=512,
                                                       ttl_seconds=2)
        # Wall-clock appears *earlier*, but monotonic proves TTL already elapsed.
        with mock.patch.object(a, "_now", return_value=now - 7200), mock.patch.object(
                a.time, "monotonic", return_value=tick + 3):
            with self.assertRaises(AuthorityError):
                self.owner.inspect_inflight_scope("task-a", policy["scope_id"])

    def test_last_effect_fence_rejects_scope_expiry_after_prepare(self):
        obj = self.a.write(b"expires-between-preflight-and-unlink")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        policy = self.scope()
        plan = self.take(obj)
        grant = executor.approve_plan(self.owner, plan, "scope-expires-after-prepare",
                                      scope_id=policy)
        import agent_pooper_scooper.authority as a
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
            intent = fence.prepare("scope-expires-after-prepare", plan["plan_digest"], obj,
                                   plan["decisions"][0]["identity"], grant["approval_id"])
            # Simulate clock expiry AFTER prepare, BEFORE final unlink admission.
            with mock.patch.object(a, "_now", return_value=time.time()+7200):
                with self.assertRaises(AuthorityError):
                    fence.check(intent)
        self.assertFalse((self.original).read_bytes() != b"untouchable user original")
        # Prepared intent now requires recovery, not auto replay.
        self.assertTrue(self.owner.snapshot("task-a")["recovery_required"])


    def test_final_consent_expiry_after_prepare_rejects_scope_on_last_check(self):
        import agent_pooper_scooper.authority as a
        artifact = self.a.write(b"independent-expiry-after-prepare")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(artifact)
        grant = executor.approve_plan(self.owner, plan, "final-mono-expiry", scope_id=scope)
        policy = self.owner.inspect_inflight_scope("task-a", scope)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic() + 3) as fence:
            intent = fence.prepare("final-mono-expiry", plan["plan_digest"], artifact,
                                   plan["decisions"][0]["identity"], grant["approval_id"])
            fence.deadline = policy["monotonic_expires"] + 10
            with mock.patch.object(a.time, "monotonic", return_value=policy["monotonic_expires"] + .01):
                with self.assertRaises(AuthorityError):
                    fence.check(intent)
        self.assertTrue(self.owner.snapshot("task-a")["recovery_required"])
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_last_check_for_manual_exact_grant_also_checks_expiry(self):
        import agent_pooper_scooper.authority as a
        artifact = self.a.write(b"manual-grant-expiry")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        plan = self.take(artifact)
        grant = executor.approve_plan(self.owner, plan, "manual-grant-expiry",
                                      ttl_seconds=1)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+3) as fence:
            intent = fence.prepare("manual-grant-expiry", plan["plan_digest"], artifact,
                                   plan["decisions"][0]["identity"], grant["approval_id"])
            with mock.patch.object(a, "_now", return_value=time.time()+10):
                with self.assertRaises(AuthorityError):
                    fence.check(intent)
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_owner_can_ack_real_completed_unlink_after_pause_and_resume(self):
        artifact = self.a.write(b"durable-ack-lost")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=scope)
        with mock.patch.object(self.owner, "confirm_inflight_operation",
                               side_effect=RuntimeError("ack lost")):
            result = gc.cycle()
            self.assertEqual(result["removed_objects"], 1)
        pending = self.owner.inspect_inflight_scope("task-a", scope)["pending_operation_id"]
        self.assertIsNotNone(pending)
        self.a.set_state("paused")
        resumed_credentials = self.owner.resume("task-a")
        receipt = self.owner.confirm_inflight_operation("task-a", scope, pending)
        self.assertTrue(receipt["confirmed"])
        later = ProducerClient(self.server.socket_path, resumed_credentials)
        later.start()
        self.assertEqual(later.read(later.write(b"resumed-task-alive")), b"resumed-task-alive")
        new_scope = self.scope()
        self.assertNotEqual(new_scope, scope)

    def test_owner_settles_abandoned_pre_intent_approval_and_fences_old_plan(self):
        artifact = self.a.write(b"grant-not-dispatched")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(artifact)
        operation = "lost-before-retirement-intent"
        grant = executor.approve_plan(self.owner, plan, operation, scope_id=scope)
        record = self.owner.settle_inflight_operation(
            "task-a", scope, operation,
            settlement_review_id="independent-settlement-"+uuid.uuid4().hex,
            acknowledge_uncertain=True)
        self.assertEqual(record["observed_outcome"], "no_intent")
        self.assertIsNone(record["deleted_bytes_claimed"])
        with self.assertRaises(Exception):
            executor.collect(self.owner, plan, execute=True,
                             approval_id=grant["approval_id"], operation_id=operation)
        replacement = self.scope()
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=replacement)
        self.assertEqual(gc.cycle()["removed_objects"], 1)

    def test_owner_settles_reconciled_present_then_new_scope_allows_new_work(self):
        artifact = self.a.write(b"recover-intent-before-unlink")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(artifact)
        operation = "aborted-before-unlink"
        grant = executor.approve_plan(self.owner, plan, operation, scope_id=scope)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+3) as fence:
            fence.prepare(operation, plan["plan_digest"], artifact,
                          plan["decisions"][0]["identity"], grant["approval_id"])
        self.assertEqual(self.owner.reconcile(operation, artifact)["outcome"], "reconciled_present")
        settled = self.owner.settle_inflight_operation(
            "task-a", scope, operation, settlement_review_id="review-settle-"+uuid.uuid4().hex,
            acknowledge_uncertain=True)
        self.assertEqual(settled["observed_outcome"], "reconciled_present")
        second = self.a.write(b"new-independent-task-temp")
        self.a.seal_disposable(second)
        time.sleep(1.07)
        new_scope = self.scope()
        gc = InflightCollector(self.owner)
        gc.enable("task-a", execute=True, scope_id=new_scope)
        self.assertEqual(gc.cycle()["removed_objects"], 1)
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")

    def test_owner_settlement_refuses_unreconciled_intent(self):
        artifact = self.a.write(b"unknown-effect")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(artifact)
        op = "pending-effect"
        grant = executor.approve_plan(self.owner, plan, op, scope_id=scope)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
            fence.prepare(op, plan["plan_digest"], artifact,
                          plan["decisions"][0]["identity"], grant["approval_id"])
        with self.assertRaises(AuthorityError):
            self.owner.settle_inflight_operation(
                "task-a", scope, op,
                settlement_review_id="unsafe-review-"+uuid.uuid4().hex,
                acknowledge_uncertain=True)
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")


    def test_last_admission_refuses_expiry_between_precheck_and_physical_unlink(self):
        import agent_pooper_scooper.authority as a
        import agent_pooper_scooper.executor as ex
        artifact = self.a.write(b"last-effect-grant")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.owner.review_inflight_scope(
            "task-a", review_id="short-live-"+uuid.uuid4().hex,
            max_objects=1, max_bytes=256, ttl_seconds=2)["scope_id"]
        plan = self.take(artifact)
        grant = ex.approve_plan(self.owner, plan, "last-effect-grant-op", scope_id=scope)
        snap = self.owner.snapshot("task-a")
        item = next(x for x in snap["artifacts"] if x["artifact_id"] == artifact)
        fd = os.open(snap["root"]["path"], os.O_RDONLY)
        try:
            info = ex._fingerprint(os.stat(item["name"], dir_fd=fd))
        finally:
            os.close(fd)
        policy = self.owner.inspect_inflight_scope("task-a", scope)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+3) as fence:
            intent = fence.prepare("last-effect-grant-op", plan["plan_digest"], artifact,
                                   plan["decisions"][0]["identity"], grant["approval_id"])
            before = time.monotonic()
            now = [before]
            native_check = fence.check
            def precheck_then_expire(prepared):
                native_check(prepared)
                now[0] = policy["monotonic_expires"] + .1
            with mock.patch.object(a.time, "monotonic", side_effect=lambda: now[0]),                  mock.patch.object(fence, "check", side_effect=precheck_then_expire),                  mock.patch.object(a.os, "unlink", side_effect=AssertionError("unlink must not execute")) as unlink:
                with self.assertRaises(AuthorityError):
                    fence.unlink_prepared(intent, item["name"], info)
                unlink.assert_not_called()

    def test_pending_owner_status_includes_preintent_grant(self):
        artifact = self.a.write(b"approved-no-intent")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(artifact)
        operation = "pending-scope-no-intent"
        executor.approve_plan(self.owner, plan, operation, scope_id=scope)
        self.assertEqual(self.owner.pending_operations("task-a"), [])
        pending = self.owner.pending_inflight_scope_reviews("task-a")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["operation_id"], operation)
        self.assertEqual(pending[0]["status"], "NO_INTENT_REVIEW_REQUIRED")
        self.owner.settle_inflight_operation("task-a", scope, operation,
             settlement_review_id="review-status-"+uuid.uuid4().hex, acknowledge_uncertain=True)
        self.assertEqual(self.owner.pending_inflight_scope_reviews("task-a"), [])

    def test_legacy_approval_without_monotonic_bound_cannot_unlink(self):
        import json
        import agent_pooper_scooper.authority as a
        import agent_pooper_scooper.executor as ex
        artifact = self.a.write(b"old-grant")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        plan = self.take(artifact)
        grant = ex.approve_plan(self.owner, plan, "old-grant")
        with self.owner.transaction("task-a", deadline=time.monotonic()+2) as fence:
            row = fence.conn.execute("SELECT body FROM approvals WHERE id=?", (grant["approval_id"],)).fetchone()
            body = json.loads(row[0]); body.pop("monotonic_expires"); body.pop("monotonic_issued")
            fence.conn.execute("UPDATE approvals SET body=? WHERE id=?",
                               (json.dumps(body), grant["approval_id"]))
        snap = self.owner.snapshot("task-a")
        item = next(x for x in snap["artifacts"] if x["artifact_id"] == artifact)
        fd = os.open(snap["root"]["path"], os.O_RDONLY)
        try:
            info = ex._fingerprint(os.stat(item["name"], dir_fd=fd))
        finally:
            os.close(fd)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
            # Stronger contract: a pre-monotonic legacy grant is rejected
            # BEFORE a durable retirement intent could quarantine the file.
            with mock.patch.object(a.os, "unlink", side_effect=AssertionError("cannot unlink")) as unlink:
                with self.assertRaises(AuthorityError):
                    fence.prepare("old-grant", plan["plan_digest"], artifact,
                                  plan["decisions"][0]["identity"], grant["approval_id"])
                unlink.assert_not_called()
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])


    def test_kernel_boot_identity_is_stable_for_current_test_host(self):
        import agent_pooper_scooper.authority as a
        one = a._boot_identity()
        self.assertTrue(one.startswith("darwin:") or one.startswith("linux:"))
        self.assertEqual(one, a._boot_identity())

    def test_previous_boot_scope_and_grant_cannot_be_reused_after_restart(self):
        import agent_pooper_scooper.authority as a
        artifact = self.a.write(b"from-earlier-boot")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(artifact)
        grant = executor.approve_plan(self.owner, plan, "prior-boot", scope_id=scope)
        with mock.patch.object(a, "_boot_identity", return_value="foreign-boot-never-equal"):
            with self.assertRaises(AuthorityError):
                self.owner.inspect_inflight_scope("task-a", scope)
            with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
                with self.assertRaises(AuthorityError):
                    fence.prepare("prior-boot", plan["plan_digest"], artifact,
                                  plan["decisions"][0]["identity"], grant["approval_id"])
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_previous_boot_manual_exact_grant_also_fails_closed(self):
        import agent_pooper_scooper.authority as a
        artifact = self.a.write(b"older-manual-grant")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        plan = self.take(artifact)
        grant = executor.approve_plan(self.owner, plan, "prior-boot-manual")
        with mock.patch.object(a, "_boot_identity", return_value="new-boot-identity"):
            with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
                with self.assertRaises(AuthorityError):
                    fence.prepare("prior-boot-manual", plan["plan_digest"], artifact,
                                  plan["decisions"][0]["identity"], grant["approval_id"])
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_owner_unlink_helper_refuses_registered_wrong_target(self):
        import agent_pooper_scooper.authority as a
        first = self.a.write(b"approved-exact-A")
        second = self.a.write(b"do-not-delete-B")
        foreign = self.b.reference(second, "foreign-lease-B")
        self.a.seal_disposable(first)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(first)
        grant = executor.approve_plan(self.owner, plan, "exact-target-A", scope_id=scope)
        snap = self.owner.snapshot("task-a")
        b = next(x for x in snap["artifacts"] if x["artifact_id"] == second)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
            intent = fence.prepare("exact-target-A", plan["plan_digest"], first,
                                   plan["decisions"][0]["identity"], grant["approval_id"])
            info_b = executor._fingerprint(
                os.stat(b["name"], dir_fd=fence.root_fd, follow_symlinks=False))
            with mock.patch.object(a.os, "unlink", side_effect=AssertionError("wrong target unlink")) as unlink:
                with self.assertRaises(AuthorityError):
                    fence.unlink_prepared(intent, b["name"], info_b)
                unlink.assert_not_called()
        # A prepared but aborted retirement intentionally pauses producer
        # actions until the owner reconciles A's untouched physical identity.
        self.assertTrue(self.owner.snapshot("task-a")["recovery_required"])
        self.assertEqual(self.owner.reconcile("exact-target-A", first)["outcome"],
                         "reconciled_present")
        self.assertEqual(self.b.read(second), b"do-not-delete-B")
        self.b.release(foreign)


    def test_suspend_elapsed_policy_expiry_blocks_clock_rollback(self):
        import agent_pooper_scooper.authority as a
        scope = self.scope()
        policy = self.owner.inspect_inflight_scope("task-a", scope)
        # A suspend-aware tick exceeds TTL while Python's mach_absolute_time
        # and UTC remain within their original windows after clock rollback.
        with mock.patch.object(a, "_continuous_time",
                               return_value=policy["continuous_expires"] + .02):
            with self.assertRaises(AuthorityError):
                self.owner.inspect_inflight_scope("task-a", scope)

    def test_suspend_elapsed_grant_refuses_final_unlink(self):
        import agent_pooper_scooper.authority as a
        artifact = self.a.write(b"sleep-expired-review")
        self.a.seal_disposable(artifact)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(artifact)
        grant = executor.approve_plan(self.owner, plan, "suspend-expired-grant",
                                      scope_id=scope)
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+2) as fence:
            intent = fence.prepare("suspend-expired-grant", plan["plan_digest"], artifact,
                                   plan["decisions"][0]["identity"], grant["approval_id"])
            item = next(x for x in self.owner._snapshot(fence.state, "task-a")["artifacts"]
                        if x["artifact_id"] == artifact)
            info = executor._fingerprint(
                os.stat(item["name"], dir_fd=fence.root_fd, follow_symlinks=False))
            with mock.patch.object(a, "_continuous_time",
                                   return_value=grant["continuous_expires"] + .1):
                with mock.patch.object(a.os, "unlink",
                                       side_effect=AssertionError("expired consent unlink")) as unlink:
                    with self.assertRaises(AuthorityError):
                        fence.unlink_prepared(intent, item["name"], info)
                    unlink.assert_not_called()
        self.assertTrue(self.owner.snapshot("task-a")["recovery_required"])


    def test_owner_revocation_is_permanent_even_when_wall_clock_was_forward(self):
        from agent_pooper_scooper import authority as a
        policy_id = self.scope()
        with mock.patch.object(a, "_now", return_value=time.time()+86400):
            result = self.owner.revoke_inflight_scope("task-a", policy_id)
        self.assertEqual(result["revoked"], True)
        self.assertEqual(self.owner.revoke_inflight_scope("task-a", policy_id), result)
        with mock.patch.object(a, "_now", return_value=time.time()-86400):
            with self.assertRaises(AuthorityError):
                self.owner.inspect_inflight_scope("task-a", policy_id)

    def test_interrupted_startup_barrier_disallows_background_collection(self):
        import threading
        gc = InflightCollector(self.owner, interval_seconds=.1)
        self.addCleanup(gc.close)
        observed = []
        native_start = threading.Thread.start
        def spawn_then_interrupt(worker):
            native_start(worker)
            time.sleep(.015)
            raise KeyboardInterrupt("start interrupted before acknowledgement")
        with mock.patch.object(gc, "cycle", side_effect=lambda: observed.append("gc")):
            with mock.patch.object(threading.Thread, "start", spawn_then_interrupt):
                with self.assertRaises(KeyboardInterrupt):
                    gc.start()
            gc.close()
        self.assertEqual(observed, [])
        self.assertTrue(gc._startup_poisoned)

    def test_final_continuous_clock_read_cannot_outlive_transaction_deadline(self):
        import threading
        from agent_pooper_scooper import authority as a
        obj = self.a.write(b"deadline-race-control")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(obj)
        grant = executor.approve_plan(self.owner, plan, "final-deadline-race", scope_id=scope)
        snap = self.owner.snapshot("task-a")
        item = next(x for x in snap["artifacts"] if x["artifact_id"] == obj)
        fd = os.open(snap["root"]["path"], os.O_RDONLY)
        try:
            info = executor._fingerprint(os.stat(item["name"], dir_fd=fd))
        finally:
            os.close(fd)
        native_continuous = a._continuous_time
        with self.owner.transaction("task-a", plan["revision"], time.monotonic()+4) as fence:
            intent = fence.prepare("final-deadline-race", plan["plan_digest"], obj,
                                   plan["decisions"][0]["identity"], grant["approval_id"])
            counter = [0]
            def slow_final_continuous():
                counter[0]+=1
                if counter[0] >= 4:
                    time.sleep(.03)
                return native_continuous()
            fence.deadline = time.monotonic() + .02
            with mock.patch.object(a, "_continuous_time", side_effect=slow_final_continuous):
                with mock.patch.object(a.os, "unlink", side_effect=AssertionError("no unlink")) as unlink:
                    with self.assertRaises((AuthorityError, AssertionError)):
                        fence.unlink_prepared(intent, item["name"], info)
                    unlink.assert_not_called()
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")


    def test_clock_jump_forward_does_not_satisfy_inflight_grace(self):
        from datetime import datetime, timezone, timedelta
        obj = self.a.write(b"clock-jump-early-grace")
        self.a.seal_disposable(obj)
        with self.owner.transaction("task-a", deadline=time.monotonic()+3) as fence:
            plan, _, _, _ = executor._make_plan(
                fence, artifact_ids=[obj],
                now=datetime.now(timezone.utc) + timedelta(days=2))
        self.assertEqual(plan["candidate"]["count"], 0)
        self.assertIn("grace_period", plan["decisions"][0]["reasons"])
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")



    def test_replayed_grant_on_different_owner_cannot_delete_without_live_permit(self):
        obj = self.a.write(b"scope-owner-instance-fence")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        scope = self.scope()
        plan = self.take(obj)
        operation = "scope-grant-replay-before-intent"
        grant = executor.approve_plan(self.owner, plan, operation, scope_id=scope)
        fresh = ManagedAuthority(self.owner.path, owner_key=self.owner.owner_key)
        self.assertEqual(fresh.snapshot("task-a")["revision"], plan["revision"])
        # A persisted grant and exact operation ID are NOT a dispatch permit:
        # a replacement owner process/object cannot replay abandoned approval.
        with self.assertRaises((AuthorityError, executor.ExecutionRefused)):
            executor.collect(fresh, plan, execute=True, approval_id=grant["approval_id"],
                             operation_id=operation)
        self.assertEqual(len(self.owner.pending_inflight_scope_reviews("task-a")), 1)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])
        self.assertEqual(self.original.read_bytes(), b"untouchable user original")
        self.owner.discard_auto_permit(operation)
        with self.assertRaises((AuthorityError, executor.ExecutionRefused)):
            executor.collect(self.owner, plan, execute=True, approval_id=grant["approval_id"],
                             operation_id=operation)
        receipt = self.owner.settle_inflight_operation(
            "task-a", scope, operation, settlement_review_id="review-abandoned-"+uuid.uuid4().hex,
            acknowledge_uncertain=True)
        self.assertEqual(receipt["observed_outcome"], "no_intent")

    def test_dispatch_permit_binds_issuing_thread_object_not_reusable_identifier(self):
        import threading
        obj = self.a.write(b"thread-fence-fixture")
        self.a.seal_disposable(obj)
        time.sleep(1.07)
        scope = self.scope(); plan = self.take(obj); operation = "thread-bound-permit"
        grants = []
        def issue():
            grants.append(executor.approve_plan(self.owner, plan, operation, scope_id=scope))
        issuer = threading.Thread(target=issue); issuer.start(); issuer.join(5)
        self.assertFalse(issuer.is_alive()); self.assertEqual(len(grants), 1)
        grant = grants[0]
        proof = self.owner._auto_permits[grant["approval_id"]]
        self.assertIs(proof[3], issuer)
        refused = []
        def consume():
            try:
                self.owner._consume_auto_permit(grant, "task-a", plan["revision"])
            except AuthorityError as exc:
                refused.append(exc.code)
        replacement = threading.Thread(target=consume); replacement.start(); replacement.join(5)
        self.assertFalse(replacement.is_alive())
        self.assertEqual(refused, ["inflight_live_dispatch_permit_required"])
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_activation_is_bound_to_the_successful_start(self):
        gc = InflightCollector(self.owner, interval_seconds=.1)
        self.addCleanup(gc.close)
        gc.enable("task-a")
        old = gc.start()
        gc.close()
        current = gc.start()
        with self.assertRaises(InflightGCError):
            old.activate()
        gc.notify(); time.sleep(.2)
        self.assertEqual(gc.status()["cycles_recorded"], 0)
        current.activate(); gc.notify()
        deadline = time.monotonic()+1
        while time.monotonic()<deadline and gc.status()["cycles_recorded"]==0:
            time.sleep(.02)
        self.assertGreaterEqual(gc.status()["cycles_recorded"], 1)

    def test_queued_wake_and_interrupted_start_never_admit_first_gc_cycle(self):
        import threading
        gc = InflightCollector(self.owner, interval_seconds=.1)
        self.addCleanup(gc.close)
        seen = []
        gc.notify()
        native_start = threading.Thread.start
        def start_then_interrupt(worker):
            native_start(worker)
            time.sleep(.03)
            raise KeyboardInterrupt("interrupted after native worker spawned")
        with mock.patch.object(gc, "cycle", side_effect=lambda: seen.append("ran")):
            with mock.patch.object(threading.Thread, "start", start_then_interrupt):
                with self.assertRaises(KeyboardInterrupt):
                    gc.start()
            gc.close()
        self.assertEqual(seen, [])
        with self.assertRaises(InflightGCError):
            gc.activate()
        with self.assertRaises(InflightGCError):
            gc.start()

    def test_two_phase_start_requires_explicit_trusted_activation(self):
        gc = InflightCollector(self.owner, interval_seconds=.1)
        self.addCleanup(gc.close)
        gc.enable("task-a")
        gc.notify()
        ticket = gc.start()
        time.sleep(.1)
        self.assertEqual(gc.status()["cycles_recorded"], 0)
        ticket.activate()
        gc.notify()
        deadline = time.monotonic()+1
        while time.monotonic()<deadline and gc.status()["cycles_recorded"]==0:
            time.sleep(.02)
        self.assertGreaterEqual(gc.status()["cycles_recorded"], 1)
        self.assertEqual(self.owner.snapshot("task-a")["task_status"], "active")


if __name__ == "__main__":
    unittest.main()
