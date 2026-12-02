"""Opt-in, bounded GC for NEW APS-owned opaque broker files, not user data.

Only an exact trusted owner can authorize one named task. All actions use the
existing fenced managed executor; no native files or worktrees are adopted.
"""
import threading
import time
import uuid

from .authority import ManagedAuthority
from . import executor

MAX_ENROLLED = 64
MAX_TASKS_PER_CYCLE = 4
MAX_PER_CYCLE = 32
MAX_LOGICAL_BYTES = 256 * 1024 * 1024
MAX_CYCLE_SECONDS = 5.0
MIN_EFFECT_ADMISSION_SECONDS = 1.25
MAX_STALE_GRANTS = 3


class InflightGCError(ValueError):
    pass


class _StartupAdmission:
    """One exact successful worker start; never authorize a replacement."""
    def __init__(self, collector):
        self._collector = collector

    def activate(self):
        return self._collector.activate(self)


class InflightCollector:
    """Process-ephemeral owner policy; default dry-run, no global daemon.

    enable/disable are serialized with the active collector. A disable may
    wait for an in-progress effect but no effect can start after it returns.
    """

    def __init__(self, owner, *, interval_seconds=2, max_per_cycle=MAX_PER_CYCLE,
                 max_bytes=MAX_LOGICAL_BYTES):
        if type(owner) is not ManagedAuthority:
            raise InflightGCError("exact owner authority required")
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float))
                or not .1 <= interval_seconds <= 60):
            raise InflightGCError("invalid cycle interval")
        if type(max_per_cycle) is not int or not 1 <= max_per_cycle <= MAX_PER_CYCLE:
            raise InflightGCError("invalid cycle object bound")
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_LOGICAL_BYTES:
            raise InflightGCError("invalid cycle byte bound")
        self.owner, self.interval_seconds = owner, interval_seconds
        self.max_per_cycle, self.max_bytes = max_per_cycle, max_bytes
        self._enabled, self._cursor = {}, {}
        self._guard, self._cycle_guard = threading.Lock(), threading.Lock()
        self._lifecycle_guard = threading.RLock()
        self._task_cursor = 0
        self._failed_grants, self._blocked = {}, set()
        self._blocked_scopes = {}  # exact prior scope cannot be replayed after an incident
        self._wake, self._stop = threading.Event(), threading.Event()
        self._thread, self._history = None, []
        self._startup_poisoned = False
        self._startup_ready = threading.Event()
        self._startup_ticket = None

    def enable(self, task_id, *, execute=False, scope_id=None):
        if type(execute) is not bool:
            raise InflightGCError("explicit execution boolean required")
        if execute and (not isinstance(scope_id, str) or not scope_id):
            raise InflightGCError("independently reviewed narrow owner scope required")
        if not execute and scope_id is not None:
            raise InflightGCError("dry-run does not consume owner scope")
        with self._cycle_guard:
            snap = self.owner.snapshot(task_id)
            if snap["task_status"] != "active" or snap["recovery_required"]:
                raise InflightGCError("task not eligible for in-flight enrollment")
            if execute:
                # Fresh, revocable owner approval is scoped to task, store,
                # generation, temp category, expiry and cumulative quota.
                self.owner.inspect_inflight_scope(task_id, scope_id)
            with self._guard:
                if execute and self._blocked_scopes.get(task_id) == scope_id:
                    raise InflightGCError("fresh independent scope review required after incident")
                if task_id not in self._enabled and len(self._enabled) >= MAX_ENROLLED:
                    raise InflightGCError("maximum enrolled tasks reached")
                self._enabled[task_id] = scope_id if execute else None
                if execute:
                    self._blocked.discard(task_id)
                    self._failed_grants.pop(task_id, None)
            self._wake.set()

    def disable(self, task_id):
        with self._cycle_guard:
            with self._guard:
                self._enabled.pop(task_id, None)
                # Keep the incident fence: disable/re-enable is not a new review.
                self._failed_grants.pop(task_id, None)

    def _block_for_review(self, task_id, scope_id):
        self._blocked.add(task_id)
        if scope_id is not None:
            self._blocked_scopes[task_id] = scope_id

    def notify(self, task_id=None):
        """Constant-time event hint. The producer never waits for I/O."""
        self._wake.set()

    def cycle(self):
        if not self._cycle_guard.acquire(blocking=False):
            return {"status": "SKIPPED_ALREADY_RUNNING",
                    "removed_objects": 0, "confirmed_removed_bytes": 0}
        try:
            return self._cycle_once()
        finally:
            self._cycle_guard.release()

    def _cycle_once(self):
        from .authority import AuthorityError
        with self._guard:
            ordered = sorted(self._enabled.items())
            if ordered:
                start = self._task_cursor % len(ordered)
                tasks = (ordered[start:] + ordered[:start])[:MAX_TASKS_PER_CYCLE]
                # Advance after each task actually visited, not the whole
                # candidate slice: a budget-exhausted dry-run must not starve
                # a later enrolled task.
            else:
                tasks = []
                start = 0
        visited = 0
        deadline = time.monotonic() + MAX_CYCLE_SECONDS
        objects_left, bytes_left = self.max_per_cycle, self.max_bytes
        summary = {"tasks_checked": 0, "candidate_objects": 0, "logical_candidate_bytes": 0,
                   "removed_objects": 0, "confirmed_removed_bytes": 0, "errors": 0,
                   "dry_run_tasks": 0, "effects_not_attempted": 0,
                   "recovery_required_tasks": 0, "manual_review_tasks": 0,
                   "stale_plans": 0}
        manual_review_task_ids = set()
        for task_id, scope_id in tasks:
            execute = scope_id is not None
            if time.monotonic() >= deadline or objects_left <= 0 or bytes_left <= 0:
                break
            visited += 1
            if task_id in self._blocked:
                manual_review_task_ids.add(task_id)
                try:
                    if self.owner.snapshot(task_id, deadline=deadline)["recovery_required"]:
                        summary["recovery_required_tasks"] += 1
                except Exception:
                    summary["errors"] += 1
                continue
            approved = False
            operation_id = None
            try:
                remaining = deadline - time.monotonic()
                if remaining <= .02:
                    break
                snap = self.owner.snapshot(task_id, deadline=time.monotonic() + remaining)
                if snap["recovery_required"]:
                    # Reconciliation alone does not restore cleanup authority:
                    # a fresh owner enrollment is required after an incident.
                    self._block_for_review(task_id, scope_id)
                    manual_review_task_ids.add(task_id)
                    summary["recovery_required_tasks"] += 1
                    continue
                if snap["task_status"] != "active":
                    continue
                policy = None
                if execute:
                    # Re-check policy at each event: revoked, expired or
                    # exhausted scopes cannot authorize further effects.
                    policy = self.owner.inspect_inflight_scope(task_id, scope_id)
                    if (policy["used_objects"] >= policy["max_objects"]
                            or policy["used_bytes"] >= policy["max_bytes"]):
                        self._block_for_review(task_id, scope_id)
                        manual_review_task_ids.add(task_id)
                        continue
                claimed_ids = {c["artifact_id"] for c in snap["references"] + snap["leases"]}
                artifacts = {a["artifact_id"]: a for a in snap["artifacts"]
                             if a.get("inflight_sealed_at") and not a["retired"] and not a["pending"]
                             and (not execute or
                                  (a["class"] == policy["artifact_class"] and a["disposable"]
                                   and a["origin_generation"] == policy["producer_generation"]
                                   and a["artifact_id"] not in claimed_ids))}
                ids = sorted(artifacts)
                if not ids:
                    continue
                cursor = self._cursor.get(task_id, 0) % len(ids)
                selected, selected_bytes, examined = [], 0, 0
                select_limit = 1 if execute else objects_left
                allowed_bytes = bytes_left
                if execute:
                    allowed_bytes = min(allowed_bytes, policy["max_bytes"] - policy["used_bytes"])
                # Cursor must advance by *examined* IDs, not successful
                # selections; oversized/leased candidates cannot starve
                # smaller future objects indefinitely.
                for ident in ids[cursor:] + ids[:cursor]:
                    if len(selected) >= select_limit:
                        break
                    examined += 1
                    size = artifacts[ident].get("size")
                    if type(size) is not int or size < 0:
                        raise InflightGCError("unverified artifact size")
                    if size <= allowed_bytes - selected_bytes:
                        selected.append(ident)
                        selected_bytes += size
                self._cursor[task_id] = (cursor + max(1, examined)) % len(ids)
                if not selected:
                    summary["effects_not_attempted"] += len(ids)
                    continue
                objects_left -= len(selected)
                remaining = deadline - time.monotonic()
                if remaining <= .02:
                    summary["effects_not_attempted"] += len(selected)
                    continue
                plan = executor.create_plan(self.owner, task_id, artifact_ids=selected,
                                            deadline_seconds=min(remaining, 5))
                remaining = deadline - time.monotonic()
                if remaining <= .02:
                    summary["effects_not_attempted"] += len(selected)
                    continue
                confirmed = self.owner.snapshot(task_id, deadline=time.monotonic() + remaining)
                if (confirmed["revision"] != plan["revision"] or confirmed["task_status"] != "active"
                        or confirmed["recovery_required"]):
                    summary["stale_plans"] += 1
                    continue
                candidate = plan["candidate"]
                summary["tasks_checked"] += 1
                summary["candidate_objects"] += candidate["count"]
                summary["logical_candidate_bytes"] += candidate["apparent_bytes"]
                bytes_left -= candidate["apparent_bytes"]
                if not execute:
                    summary["dry_run_tasks"] += 1
                    continue
                if not candidate["count"]:
                    continue
                remaining = deadline - time.monotonic()
                if remaining < MIN_EFFECT_ADMISSION_SECONDS:
                    summary["effects_not_attempted"] += candidate["count"]
                    continue
                operation_id = "inflight:" + uuid.uuid4().hex
                grant = executor.approve_plan(self.owner, plan, operation_id,
                                              ttl_seconds=15, deadline_seconds=min(remaining, 2),
                                              scope_id=scope_id, deadline_at=deadline)
                approved = True
                remaining = deadline - time.monotonic()
                if remaining < MIN_EFFECT_ADMISSION_SECONDS:
                    raise InflightGCError("cycle exhausted after approval")
                result = executor.collect(self.owner, plan, execute=True,
                                          approval_id=grant["approval_id"], operation_id=operation_id,
                                          deadline_seconds=min(remaining, 3), deadline_at=deadline)
                summary["removed_objects"] += result["removed"]["count"]
                summary["confirmed_removed_bytes"] += result["removed"]["bytes"]
                if result["reconciliation_required"]:
                    self._block_for_review(task_id, scope_id)
                    manual_review_task_ids.add(task_id)
                    summary["recovery_required_tasks"] += 1
                    raise InflightGCError("owner reconciliation required")
                if result["status"] != "COMPLETED":
                    # PARTIAL has a valid receipt for earlier effects; an
                    # untouched remainder needs an explicit owner review.
                    # Do not automatically generate another grant for it.
                    self._block_for_review(task_id, scope_id)
                    manual_review_task_ids.add(task_id)
                    summary["errors"] += 1
                    continue
                # The owner verifies the exact durable receipt, then removes
                # the persistent per-task in-flight gate. A lost ACK or crash
                # leaves the gate CLOSED; no replacement collector may reuse
                # old consent for another effect.
                self.owner.confirm_inflight_operation(task_id, scope_id, operation_id)
                self._failed_grants.pop(task_id, None)
            except BaseException as exc:
                # The reviewed-revision check rejects a stale plan before
                # approval is committed. Never reuse that exact plan or operation.
                contention = (not approved and operation_id is not None
                              and isinstance(exc, AuthorityError)
                              and exc.code == "reviewed_revision_changed")
                if contention:
                    summary["stale_plans"] += 1
                # An unknown exception after issuing a grant is treated as a
                # possibly delivered effect; fail closed, never auto-retry.
                summary["errors"] += 1
                if approved:
                    if isinstance(exc, AuthorityError) and exc.code == "reviewed_revision_changed":
                        try:
                            cancelled = self.owner.cancel_undispatched_inflight(
                                task_id, scope_id, operation_id, grant["approval_id"],
                                expected_revision=plan["revision"], plan_digest=plan["plan_digest"],
                                deadline=deadline)
                            if (not isinstance(cancelled, dict)
                                    or cancelled.get("status") != "CANCELLED_UNDISPATCHED"
                                    or any(cancelled.get(key) != value for key, value in {
                                        "task_id": task_id, "scope_id": scope_id,
                                        "operation_id": operation_id, "approval_id": grant["approval_id"],
                                        "plan_digest": plan["plan_digest"], "revision": plan["revision"],
                                        "artifact_id": candidate["artifact_ids"][0],
                                        "removed_objects": 0, "removed_bytes": 0}.items())):
                                raise InflightGCError("undispatched cancellation unverified")
                        except BaseException:
                            pass  # Any missing proof or uncertain ACK keeps the review block.
                        else:
                            summary["stale_plans"] += 1
                            summary["effects_not_attempted"] += 1
                            self._failed_grants.pop(task_id, None)
                            continue
                    # Once a grant exists, a timeout/unknown/partial effect is
                    # NOT safely replayable. Require a fresh owner scope review.
                    self._block_for_review(task_id, scope_id)
                    manual_review_task_ids.add(task_id)
                elif execute:
                    if contention:
                        # Prove no pending operation before deferring to a later
                        # ordinary cycle. All existing owner/expiry/quota checks
                        # still apply to its new exact plan. Any uncertainty
                        # follows the existing bounded incident path.
                        try:
                            policy_now = self.owner.inspect_inflight_scope(task_id, scope_id)
                            pending = self.owner.pending_inflight_scope_reviews(task_id)
                            if policy_now["pending_operation_id"] is None and not pending:
                                continue
                        except Exception:
                            pass
                    failures = self._failed_grants.get(task_id, 0) + 1
                    self._failed_grants[task_id] = failures
                    if failures >= MAX_STALE_GRANTS:
                        self._block_for_review(task_id, scope_id)
                        manual_review_task_ids.add(task_id)
            finally:
                # Unused approval never survives the owning collector cycle.
                if operation_id is not None:
                    self.owner.discard_auto_permit(operation_id)
        with self._guard:
            if tasks and ordered:
                self._task_cursor = (start + visited) % len(ordered)
        summary["manual_review_tasks"] = len(manual_review_task_ids)
        self._history.append(summary)
        if len(self._history) > 64:
            del self._history[:-64]
        return summary

    def start(self):
        with self._lifecycle_guard:
            if self._startup_poisoned:
                raise InflightGCError("collector interrupted startup; replacement requires new instance")
            if self._thread is not None:
                raise InflightGCError("collector already started")
            self._stop.clear()
            self._startup_ready.clear()
            worker = threading.Thread(target=self._loop, name="aps-inflight-collector", daemon=True)
            # Only close or another start can mutate the handle; both use
            # the same lifecycle lock even across a join.
            self._thread = worker
            try:
                worker.start()
                # Starting is only a thread allocation, not permission for
                # an in-flight GC effect. Caller must call activate() after
                # start() has successfully returned (two-stage admission).
            except BaseException:
                # Native thread may exist before Python's _started event is
                # set, so is_alive() can be a false negative. Keep the handle
                # and poison this collector instance; NEVER restart it with
                # the shared stop signal. close() may independently reconcile.
                self._startup_poisoned = True
                self._stop.set()
                self._wake.set()
                self._startup_ready.set()  # release startup wait to exit
                raise
            self._startup_ticket = _StartupAdmission(self)
            return self._startup_ticket

    def activate(self, ticket=None):
        """Admit only the exact successful start, once."""
        with self._lifecycle_guard:
            if (self._startup_poisoned or self._stop.is_set() or self._thread is None
                    or ticket is None or ticket is not self._startup_ticket):
                raise InflightGCError("collector startup cannot be activated")
            self._startup_ticket = None
            self._startup_ready.set()
        return self

    def _loop(self):
        self._startup_ready.wait()
        if self._stop.is_set():
            return
        while not self._stop.is_set():
            self._wake.wait(self.interval_seconds)
            self._wake.clear()
            if not self._stop.is_set():
                self.cycle()

    def close(self):
        with self._lifecycle_guard:
            self._startup_ticket = None
            worker = self._thread
            if worker is not None:
                self._stop.set()
                self._wake.set()
                self._startup_ready.set()  # allow inactive worker to exit
                try:
                    worker.join(timeout=8)
                except RuntimeError:
                    # Interrupted Thread.start before the _started flag is
                    # set: keep the collector poisoned and stopped, never
                    # clear the handle nor start a replacement worker.
                    self._startup_poisoned = True
                    raise InflightGCError("collector startup not joinable")
                if worker.is_alive():
                    raise InflightGCError("collector shutdown unverified")
                # Compare identity to avoid orphaning a replacement worker.
                if self._thread is worker:
                    self._thread = None

    def status(self):
        with self._guard:
            enabled = len(self._enabled)
            dry = sum(1 for v in self._enabled.values() if v is None)
        return {"enabled_tasks": enabled, "dry_run_tasks": dry,
                "manual_review_tasks": len(self._blocked),
                "cycles_recorded": len(self._history),
                "last_cycle": dict(self._history[-1]) if self._history else None}
