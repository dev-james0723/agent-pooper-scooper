"""Authority-only cancellation guards in fresh synthetic stores.

These tests never invoke an executor unlink or replace a platform/Git safety
check. They exercise real SQLite transactions, producer calls and dispatch
permits. Native collection/replanning is a separate integration acceptance.
"""
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_pooper_scooper.authority import AuthorityError, ManagedAuthority


class InflightCancellationTests(unittest.TestCase):
    def setUp(self):
        parent = os.environ.get("APS_TEST_TMPDIR") or ("/private/tmp" if sys.platform == "darwin" else None)
        self.temp = tempfile.TemporaryDirectory(prefix="aps-cancel-", dir=parent)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.owner = ManagedAuthority.create(str(self.base / "store"))
        self.credentials = self.owner.register("task-a", "producer-a", grace_seconds=1)
        self.call("start", {})
        self.keep = self.call("write", {"data": b"keep", "artifact_class": "temp", "disposable": False})
        self.artifact = self.call("write", {"data": b"tiny-owned-fixture", "artifact_class": "temp", "disposable": True})
        self.call("seal_disposable", {"artifact_id": self.artifact})
        self.scope = self.owner.review_inflight_scope("task-a", review_id="independent-fixture-review",
                                                      max_objects=2, max_bytes=1024)["scope_id"]
        snap = self.owner.snapshot("task-a")
        self.item = next(item for item in snap["artifacts"] if item["artifact_id"] == self.artifact)
        self.path = Path(snap["root"]["path"]) / self.item["name"]
        self.original = self.path.read_bytes()
        self.operation = "inflight:fixture-operation"
        self.digest = "a" * 64

    def call(self, method, params, request_id=None):
        return self.owner.producer_call(self.credentials, method, params, request_id)

    def arm(self, *, stale=True):
        self.revision = self.owner.snapshot("task-a")["revision"]
        self.grant = self.owner.approve("task-a", self.digest, [self.artifact], self.revision,
                                        self.operation, scope_id=self.scope)
        if stale:
            # A real ordinary producer read is the only source of contention.
            self.assertEqual(self.call("read", {"artifact_id": self.keep}), b"keep")
        return self.grant

    def cancel(self, owner=None, **overrides):
        arguments = {"task_id": "task-a", "scope_id": self.scope, "operation_id": self.operation,
                     "approval_id": self.grant["approval_id"], "expected_revision": self.revision,
                     "plan_digest": self.digest, "deadline": time.monotonic() + 3}
        arguments.update(overrides)
        return (owner or self.owner).cancel_undispatched_inflight(**arguments)

    def view(self):
        with self.owner._locked() as (conn, state, root, deadline):
            rows = conn.execute("SELECT id,hash,result FROM requests WHERE id=?",
                                ("inflight-cancel:" + self.operation,)).fetchall()
            grants = conn.execute("SELECT body FROM approvals WHERE id=?", (self.grant["approval_id"],)).fetchall()
            return json.loads(json.dumps(state)), rows, grants

    def mutate(self, update, statements=()):
        # Deliberately malformed/private fixture state only; never a live store.
        with self.owner._locked() as (conn, state, root, deadline):
            update(state)
            self.owner._commit(conn, state, statements)

    def assert_refused(self, *, owner=None, **overrides):
        with self.assertRaises(AuthorityError) as error:
            self.cancel(owner, **overrides)
        state, rows, grants = self.view()
        self.assertEqual(state["inflight_policies"][self.scope]["pending_operation_id"], self.operation)
        self.assertEqual(rows, [])
        self.assertEqual(len(grants), 1)
        self.assertEqual(state["inflight_policies"][self.scope]["used_objects"], 1)
        return error.exception.code

    def test_real_read_cancellation_preserves_quota_ttl_approval_and_file(self):
        self.arm()
        before, _, grants = self.view()
        result = self.cancel()
        after, rows, grants_after = self.view()
        self.assertEqual(result["status"], "CANCELLED_UNDISPATCHED")
        self.assertEqual((result["removed_objects"], result["removed_bytes"]), (0, 0))
        self.assertEqual(after["revision"], before["revision"] + 1)
        self.assertIsNone(after["inflight_policies"][self.scope]["pending_operation_id"])
        self.assertEqual(grants_after, grants)
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0][2]), result)
        for key in ("used_objects", "used_bytes", "expires_at", "monotonic_expires", "continuous_expires", "revoked"):
            self.assertEqual(before["inflight_policies"][self.scope][key], after["inflight_policies"][self.scope][key])
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertFalse(after["artifacts"][self.artifact]["retired"])
        self.assertFalse(after["artifacts"][self.artifact]["pending"])
        self.assertNotIn(self.grant["approval_id"], self.owner._auto_permits)

    def test_old_plan_grant_and_cancellation_replay_cannot_reauthorize(self):
        self.arm()
        self.cancel()
        with self.assertRaises(AuthorityError):
            self.cancel()
        with self.assertRaises(AuthorityError):
            self.owner._consume_auto_permit(self.grant, "task-a", self.revision)
        with self.assertRaises(AuthorityError):
            with self.owner.transaction("task-a", self.revision, time.monotonic() + 3):
                self.fail("old plan acquired an execution fence")
        with self.assertRaises(AuthorityError):
            self.owner.approve("task-a", self.digest, [self.artifact], self.revision,
                               self.operation, scope_id=self.scope)
        fresh_revision = self.owner.snapshot("task-a")["revision"]
        fresh = self.owner.approve("task-a", "b" * 64, [self.artifact], fresh_revision,
                                   "inflight:fresh-operation", scope_id=self.scope)
        self.assertNotEqual(fresh["approval_id"], self.grant["approval_id"])
        self.assertEqual(self.owner.inspect_inflight_scope("task-a", self.scope)["used_objects"], 2)

    def test_producer_has_no_cancellation_route(self):
        self.arm()
        with self.assertRaises(AuthorityError) as error:
            self.call("cancel_undispatched_inflight", {})
        self.assertEqual(error.exception.code, "producer_operation_refused")
        self.assertEqual(self.view()[0]["inflight_policies"][self.scope]["pending_operation_id"], self.operation)

    def test_public_request_ids_cannot_alias_internal_receipt(self):
        self.arm()
        internal_text = "inflight-cancel:" + self.operation
        self.owner.register("task-b", "producer-b", request_id=internal_text)
        self.assertEqual(self.call("read", {"artifact_id": self.keep}, internal_text), b"keep")
        self.cancel()
        with self.owner._locked() as (conn, state, root, deadline):
            keys = [row[0] for row in conn.execute("SELECT id FROM requests WHERE id IN (?,?,?)",
                    (internal_text, "owner:" + internal_text, "producer:" + internal_text))]
        self.assertEqual(set(keys), {internal_text, "owner:" + internal_text, "producer:" + internal_text})
        self.assertEqual(len(self.view()[1]), 1)

    def test_no_revision_change_refuses(self):
        self.arm(stale=False)
        self.assertEqual(self.assert_refused(), "inflight_cancellation_grant_mismatch")

    def test_wrong_binding_refuses(self):
        self.arm()
        for overrides in ({"plan_digest": "c" * 64}, {"expected_revision": self.revision + 1},
                          {"approval_id": "foreign-approval"}, {"operation_id": "inflight:foreign"}):
            with self.subTest(overrides=overrides):
                self.assert_refused(**overrides)

    def test_missing_permit_refuses(self):
        self.arm()
        self.owner.discard_auto_permit(self.operation)
        self.assertEqual(self.assert_refused(), "inflight_live_dispatch_permit_required")

    def test_consumed_permit_refuses(self):
        self.arm()
        self.owner._consume_auto_permit(self.grant, "task-a", self.revision)
        self.assertEqual(self.assert_refused(), "inflight_live_dispatch_permit_required")

    def test_expired_permit_refuses(self):
        self.arm()
        with self.owner._auto_permits_guard:
            proof = self.owner._auto_permits[self.grant["approval_id"]]
            self.owner._auto_permits[self.grant["approval_id"]] = (*proof[:4], time.monotonic() - 1)
        self.assertEqual(self.assert_refused(), "inflight_live_dispatch_permit_required")

    def test_replacement_owner_has_no_live_permit(self):
        self.arm()
        replacement = ManagedAuthority(self.owner.path, owner_key=self.owner.owner_key)
        self.assertEqual(self.assert_refused(owner=replacement), "inflight_live_dispatch_permit_required")

    def test_foreign_thread_refuses(self):
        self.arm()
        errors = []
        def attempt():
            try:
                self.cancel()
            except AuthorityError as error:
                errors.append(error.code)
        worker = threading.Thread(target=attempt)
        worker.start()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, ["inflight_live_dispatch_permit_required"])
        self.assertEqual(self.view()[0]["inflight_policies"][self.scope]["pending_operation_id"], self.operation)
        self.assertEqual(self.view()[1], [])

    @unittest.skipUnless(hasattr(os, "fork"), "fork is unavailable")
    def test_inherited_owner_after_fork_refuses(self):
        self.arm()
        read_fd, write_fd = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(read_fd)
            try:
                self.cancel()
                os.write(write_fd, b"UNEXPECTED_SUCCESS")
            except AuthorityError as error:
                os.write(write_fd, error.code.encode())
            finally:
                os.close(write_fd)
                os._exit(0)
        os.close(write_fd)
        try:
            result = os.read(read_fd, 256)
        finally:
            os.close(read_fd)
            os.waitpid(child, 0)
        self.assertEqual(result, b"inherited_authority_after_fork")
        self.assertEqual(self.view()[1], [])

    def test_any_intent_outcome_refuses(self):
        self.arm()
        for outcome in ("pending", "unknown", "unlinked", "not_removed", "reconciled_missing", "reconciled_present"):
            with self.subTest(outcome=outcome):
                self.mutate(lambda state: None, [("INSERT INTO intents VALUES(?,?,?,?,?,?)",
                    (self.operation, self.artifact, "fixture", "{}", outcome, "{}"))])
                self.assertEqual(self.assert_refused(), "inflight_cancellation_has_intent")
                self.mutate(lambda state: None, [("DELETE FROM intents WHERE operation=?", (self.operation,))])

    def test_recovery_required_refuses(self):
        self.arm()
        self.mutate(lambda state: state.update(recovery_required=True))
        self.assertEqual(self.assert_refused(), "RECOVERY_REQUIRED")

    def test_existing_claim_refuses(self):
        self.arm()
        self.mutate(lambda state: state["claims"].update({"fixture-claim": {"artifact_id": self.artifact}}))
        self.assertEqual(self.assert_refused(), "inflight_cancellation_artifact_unverified")

    def test_retired_or_pending_object_refuses(self):
        self.arm()
        for key in ("retired", "pending"):
            with self.subTest(key=key):
                self.mutate(lambda state: state["artifacts"][self.artifact].update({key: True}))
                self.assertEqual(self.assert_refused(), "artifact_unavailable")
                self.mutate(lambda state: state["artifacts"][self.artifact].update({key: False}))

    def test_changed_artifact_refuses(self):
        self.arm()
        self.path.write_bytes(b"changed fixture")
        self.assertEqual(self.assert_refused(), "inflight_cancellation_artifact_changed")

    def test_missing_artifact_refuses(self):
        self.arm()
        self.path.unlink()
        self.assertEqual(self.assert_refused(), "authority_storage_unavailable")

    def test_symlink_artifact_refuses(self):
        self.arm()
        self.path.unlink()
        self.path.symlink_to(self.base / "absent-owned-target")
        self.assertEqual(self.assert_refused(), "inflight_cancellation_artifact_changed")

    def test_hardlinked_artifact_refuses(self):
        self.arm()
        os.link(self.path, self.base / "fixture-hardlink")
        self.assertEqual(self.assert_refused(), "inflight_cancellation_artifact_changed")

    def test_resumed_generation_refuses(self):
        self.arm()
        self.owner.resume("task-a")
        self.assertEqual(self.assert_refused(), "inflight_reviewed_scope_required")

    def test_paused_task_refuses(self):
        self.arm()
        self.call("set_state", {"status": "paused"})
        self.assertEqual(self.assert_refused(), "inflight_reviewed_scope_required")

    def test_revoked_scope_refuses(self):
        self.arm()
        self.owner.revoke_inflight_scope("task-a", self.scope)
        self.assertEqual(self.assert_refused(), "inflight_reviewed_scope_required")

    def test_expired_scope_refuses(self):
        self.arm()
        self.mutate(lambda state: state["inflight_policies"][self.scope].update(monotonic_expires=time.monotonic()-1))
        self.assertEqual(self.assert_refused(), "inflight_reviewed_scope_required")

    def test_expired_grant_refuses(self):
        self.arm()
        expired = dict(self.grant, monotonic_expires=time.monotonic()-1)
        self.mutate(lambda state: None, [("UPDATE approvals SET body=? WHERE id=?",
                                         (json.dumps(expired), self.grant["approval_id"]))])
        self.assertEqual(self.assert_refused(), "inflight_cancellation_grant_expired")

    def test_real_sql_rollback_retains_pending_without_restoring_permit(self):
        self.arm()
        original_commit = self.owner._commit
        def fail_after_writes(conn, state, statements=(), *, deadline=None):
            # State UPDATE and cancellation receipt INSERT both happen before
            # this real UNIQUE failure; _commit must roll the transaction back.
            original_commit(conn, state, list(statements) + [
                ("INSERT INTO state(id,body) VALUES(1,?)", ("{}",))], deadline=deadline)
        with mock.patch.object(self.owner, "_commit", side_effect=fail_after_writes):
            self.assertEqual(self.assert_refused(), "authority_storage_unavailable")
        self.assertNotIn(self.grant["approval_id"], self.owner._auto_permits)
        self.assertEqual(self.assert_refused(), "inflight_live_dispatch_permit_required")

    def test_commit_response_loss_is_not_reported_as_success(self):
        self.arm()
        original_commit = self.owner._commit
        def commit_then_lose_reply(*args, **kwargs):
            original_commit(*args, **kwargs)
            raise RuntimeError("synthetic cancellation ACK loss")
        with mock.patch.object(self.owner, "_commit", side_effect=commit_then_lose_reply):
            with self.assertRaisesRegex(RuntimeError, "ACK loss"):
                self.cancel()
        state, rows, grants = self.view()
        self.assertIsNone(state["inflight_policies"][self.scope]["pending_operation_id"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(grants), 1)
        self.assertNotIn(self.grant["approval_id"], self.owner._auto_permits)
        with self.assertRaises(AuthorityError):
            self.cancel()
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_exhausted_quota_stays_exhausted_after_cancellation(self):
        self.arm()
        self.mutate(lambda state: state["inflight_policies"][self.scope].update(max_objects=1))
        self.cancel()
        policy = self.owner.inspect_inflight_scope("task-a", self.scope)
        self.assertEqual((policy["used_objects"], policy["max_objects"]), (1, 1))
        with self.assertRaises(AuthorityError) as error:
            self.owner.approve("task-a", "b" * 64, [self.artifact], self.owner.snapshot("task-a")["revision"],
                               "inflight:next-operation", scope_id=self.scope)
        self.assertEqual(error.exception.code, "inflight_scope_quota_exhausted")


if __name__ == "__main__":
    unittest.main()
