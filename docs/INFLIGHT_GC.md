# In-flight managed artifact reclamation (experimental)

This implementation is an **opt-in preview for newly created APS-owned, closed, cooperating producer stores**. It is not a system-wide Mac cleanup service, and it cannot delete historic worktrees, Xcode build caches, user files, sessions, VM disks, or arbitrary files an AI agent created outside its broker.

**Existing-store compatibility:** stores created before this feature remain valid
for their original task-terminal collection protocol but lack the native
`inflight_scope_version` marker. Their producers cannot call
`seal_disposable`, and even a forged seal on such a store cannot authorize
active-task retirement. Do not adopt a legacy store by rewriting its registry.
Only a fresh broker store with this feature marker is eligible.

**Revocation and uncertain outcomes:** owner-side disable waits for an already
started collector cycle to settle before returning; nothing may start afterwards.
A `PARTIAL` result retains confirmed receipts but blocks new automatic grants
for that task until explicit owner review. Ambiguous/pending effects require
native reconciliation, not retry. Aggregate object and byte limits and fair
round-robin task admission protect high-concurrency development.

## New lifecycle boundary

1. A trusted host creates a fresh `ManagedAuthority` store, with new task IDs and a `ProducerClient` per cooperating worker.
2. Producers create artifacts using broker `write(..., disposable=True)`. The broker durably writes and closes an opaque, private regular file before returning an ID.
3. Consumers obtain broker `reference` or `lease` claims **before** producer seal.
4. Once the downstream checkpoint has been verified and no further consumers are expected, the original owning producer calls `seal_disposable(artifact_id)`. The broker stores a timestamp, disables new claims and disables producer reads without an existing claim; existing claim holders may continue reading.
5. After the configured grace period and the last claim release, the trusted owner can plan and approve only that single sealed object, **while the task remains active**. The existing collector rechecks owner, registry, root, inode, symlink, mount, leases, revision, plan identity and short authorization window under its shared fence.
6. For an **active** task, preparing one object's retirement does **not** revoke the task's producer generation or affect other objects; completed tasks retain their previous generation-revocation semantics. Crashes and ambiguous retirements require owner reconciliation.

A seal is **not** delete permission. Broker clients cannot approve plans, grant trusted owner authority or adopt arbitrary local files.

## Optional low-overhead event collector

`InflightCollector` is a trusted owner-side Python object. It has no default permission to delete: all enrollments default to dry-run. To allow automatic retirements, the host must separately and explicitly opt in for an exact task ID in the new store:

```python
from agent_pooper_scooper.authority import ManagedAuthority, AuthorityServer, ProducerClient
from agent_pooper_scooper.inflight_gc import InflightCollector

owner = ManagedAuthority.create("/physical/approved/new-aps-store")
collector = InflightCollector(owner, interval_seconds=2)
with AuthorityServer(owner, collector=collector) as server:
    client = ProducerClient.register(server.socket_path, owner.owner_key, "bounded-task", "worker")
    client.start()
    # A separate trusted operator action reviews the new-store, exact-task
    # broker-temporary-only scope, its generation and strict future byte/file
    # budget. The producer socket cannot create this approval.
    scope = owner.review_inflight_scope(
        "bounded-task", review_id="external-operator-review-id",
        max_objects=16, max_bytes=4 * 1024 * 1024, ttl_seconds=900)
    collector.enable("bounded-task", execute=True, scope_id=scope["scope_id"])
    collector.start().activate()
    try:
        transient = client.write(b"intermediate", disposable=True)
        # Verify downstream output and release consumer leases first.
        client.seal_disposable(transient)
        # Client continues working independently while GC checks asynchronously.
        final = client.write(b"canonical", artifact_class="session-history", disposable=False)
    finally:
        collector.close()
```

Do not copy this exact-path example directly; supply an approved absolute physical path and a real producer with verified retention evidence. In an application, enable only task-owned, explicitly registered intermediate artifacts and preserve the canonical result. No global permissions, third-party directories or active-user data should be exposed.

The collector is a single cooperative thread for that store. Notifications from `seal_disposable` and `release` only wake the thread; periodic short passes cover missed hints. It limits enrolled tasks, examined objects and aggregate candidate bytes per pass; owner revocation waits for an in-flight cycle to complete before returning, and post-approval errors/partial or unknown outcomes block further automatic effects until **a fresh independent owner scope review**. It skips older/unregistered artifacts, retains private root boundaries and uses the existing exact-plan owner approval mechanism.

**Authorization boundary:** `InflightCollector.enable(execute=True)` refuses without a previously minted `ManagedAuthority.review_inflight_scope` receipt. This separate **trusted-owner** call must follow an actual independent operator review. It binds the exact store, task, producer generation, physical root identity, immutable `temp` class, maximum **16 MiB / 32 objects**, and at most one hour expiry; default example is stricter. Every candidate is revalidated at exact-plan approval, quotas are persisted and charged **before** any effect, and a collector restart does not re-enroll tasks. An owner review ID is an audit assertion, not proof by itself that a human examined the policy: the host integration must supply genuine consent and keep the owner capability outside agents. Native AC, Codex and Claude agents may only publish owned lifecycle events, not create owner review receipts or approve deletes.

Disk full or an error never weakens these checks. An unknown effect invalidates old auto-review scopes even after reconciliation; disable/re-enable cannot replay the same blocked scope. The installed skill does not enable any deletion by itself. There is no automatic service installation, launch agent, or AC-wide runtime enrollment.

## Pilot and QA evidence

`python3 -m unittest discover -s tests -p 'test_inflight_artifact_gc.py' -v`

Test scenarios include two concurrently active producers, foreign readers held beyond seal, a subsequent release waking GC, existing protected media, changed generation, stale owner approval, crash after durable intent, symlink swap, bounded budget and idempotent events. Tests only create/delete synthetic bytes in isolated new APS-managed temporary stores.

**Required before broad release:** full existing suite, independent security review, package publication gate, two-producer live canary with actual task reference binding, 24-hour workload measurements (verified tasks/hour, event overhead, GC I/O, RSS pressure, genuine disk delta), and supported native AC/Codex/Claude owner-side runtime adapters. No evidence that the installed instructional skill itself performs cleanup.

**Single-object automatic collection:** Each scope-authorized execution
plans exactly one currently sealed, broker-owned `temp` artifact and performs
one fully bound owner approval and retirement. Native managed **manual**
exact-set collection still has its existing multi-object protocol; automatic
scope approval refuses batches. This removes the partial-batch replay window
from automatic GC at the cost of lower maximum per-task reclaim throughput.

**Owner consent replay and expiry:** Reusing the same review ID with the same
scope request returns the existing persisted policy, cumulative usage and
original expiry; changing any reviewed field refuses. A per-object grant's
expiry cannot exceed its policy expiry, and the final fenced unlink rechecks
the policy. Approval commits recheck absolute cycle admission before commit.
An interrupted collector `Thread.start` must join the launched worker before
another start can clear its stop signal. Collector budget fairness skips
leased/non-allowlisted objects and advances by visited positions.

## Durable owner operation gate (high-concurrency fail-closed mode)

A previously reviewed scope is a **bounded policy**, never permanent permission
to mass-delete. Each automatic cycle approves exactly **one** sealed,
broker-managed `temp` object and atomically persists the object ID, plan,
cumulative policy quota and an in-flight **operation ID** before dispatch. This
blocks all competing or restarted collectors for the same task from approving
another object until the trusted owner validates the exact durable unlink
receipt and acknowledges the operation. A timeout, process interruption,
partial result or unknown effect leaves this gate closed; it cannot be cleared
by re-enabling an old scope, selecting a different old scope, or restarting.
Recovery requires explicit owner investigation and authorized new policy.

The independent scope's lifetime is dual-bounded by a persisted UTC expiration
and same-boot monotonic issue/expiry values; the latter cannot be extended by a
backward wall-clock adjustment. The scope expiry also bounds per-plan grants,
and consent is rechecked at the final fenced effect-admission check immediately
before unlink. A review-ID retry returns the same persisted scope/quota and
original deadline; changed replay parameters fail.

The owner's policy record can be approved only by a trusted operator who has
actually inspected its scope, object category and budget. Caller-provided
`review_id` text is audit metadata, *not itself proof of human consent*.
No native AC/Codex/Claude auto-enrollment is provided by this research branch.

## Owner settlement and last-effect admission (experimental)

The owner API can list `pending_inflight_scope_reviews(task_id)`, including
a persisted approval for which **no retirement intent was ever created**. If
the exact durable unlink receipt is valid, the owner can call
`confirm_inflight_operation(task_id, scope_id, operation_id)` to release the
operation gate even if the original policy has expired or the task was paused
and resumed. This confirmation cannot authorize a new unlink.

For an interrupted/unknown operation, the trusted owner must first inspect
the physical namespace and call the existing `reconcile` protocol if an
intent exists. After independent review, it may explicitly call
`settle_inflight_operation(..., settlement_review_id=...,
acknowledge_uncertain=True)`. That settlement records **no claimed reclaimed
bytes**, revokes all prior task policies and advances the registry revision.
It allows only a **new separately reviewed scope** to authorize later work.
Unknown or altered file identities never silently clear the gate. Producers
and ordinary Agent Skills cannot call these owner-only methods through RPC.

The executor physically unlinks only through the trusted owner
`Fence.unlink_prepared` path. Its final consent check and the `unlink`
syscall are adjacent, after all slower file identity and SQLite checks.
Both manual and scope-approved grants require current UTC **and**
same-boot monotonic bounds; approvals missing these bounds fail closed.
Explicitly managed historical stores remain excluded from active-task GC.
The protocol cannot guarantee absolute clock-to-syscall atomicity against
out-of-protocol kernel scheduling or unrelated same-UID filesystem writers.

## Stable boot and suspend-aware consent

On macOS the owner reads the kernel `kern.bootsessionuuid` rather than
`kern.boottime`, which can be adjusted with calendar-clock corrections.
On Linux the owner uses the kernel boot UUID. Old approvals without matching
boot identity cannot perform **new** unlinks. Clock evidence is strictly
bounded per store/generation; unsupported/unreadable kernel data denies new
retirement, not ordinary user files.

Scopes and per-object grants additionally record suspend-inclusive elapsed
time. macOS uses `mach_continuous_time()` with kernel timebase conversion;
Linux uses `CLOCK_BOOTTIME`. A normal monotonic deadline (which may exclude
sleep) is retained for bounded command execution, but *cannot by itself*
authorize deletion. A wall-clock rollback after a lengthy suspend cannot
revive consent once the suspend-inclusive TTL expires. Both UTC and continuous
expiry are rechecked inside the same guarded operation as the physical unlink.
Tests must simulate suspension where ordinary monotonic/UTC appear valid while
the continuous clock is already outside the review window.

## Pending production gates

1. Complete full-suite regression and an independent security review of scoped future-artifact consent, no-follow unlink, error recovery, fairness and lifecycle threads.
2. Run `PYTHONPATH=src python3 tools/inflight_canary.py` with two simultaneous **synthetic** broker producers; require one durable unlink, foreign-reader lease protection, continued task execution, protected original unchanged.
3. Integrate a real native producer with explicit root authority and complete ref graph. Reject unmanaged files and native caches; never grant filesystem-wide deletion permission or adopt prior stores.
4. Record 24-hour safe measured throughput and low-impact disk I/O under real load before full deployment to all agents. This project does not establish that stage yet.

## v12 ephemeral dispatch and startup admission (experimental)

Persisted owner approval and quota are intentionally **not enough** to
authorize a future automatic unlink. A newly issued scoped grant also
requires one process-local, thread- and revision-bound, single-use permit.
Only the issuing trusted owner instance can consume it during a live
collector attempt. Restart, replay, incomplete approval and another owner
instance lose the permit; the durable pending-operation gate still
requires independent owner review and settlement before later work.

## JUALM v1.0 Universal Artifact Lifecycle Broker (`aps jualm`, 0.3.0)

In addition to the closed opaque `.blob` store above, `0.3.0` provides the
Universal Artifact Lifecycle Management (`jualm`) module for explicitly granted,
canary-verified per-task scratch roots:

- **Three layers:** (1) source prevention (`allocate-scratch` preferring verified
  external volumes, byte budgets, and `browser-context` isolating downloads and
  captures outside user `Downloads`), (2) active in-flight lifecycle collection
  (`register`, `write_open`, `seal`, `reader_acquire`, `heartbeat`, `release`,
  `future_ref_add`, `pin`, `checkpoint_verified`, `subagent_stop`,
  `session_stop`, `session_end`, `crash`, `resume`) with descriptor-relative
  `O_NOFOLLOW` fenced unlinks while sessions remain active, and (3) continuous
  background maintenance integrated into `aps autopilot tick` (`5m` bounded
  sweep, `30m` orphan/expired-lease reconciliation, `24h` audit compaction, and
  configurable `500 GB` + `25 GB` hysteresis pressure admission).
- **Discovery-only legacy classification:** vendors MIT `agent-cleanup`
  (`8f8d610937d0af4d603cfb589470fc48b59fc5bc`) strictly as a read-only candidate
  classifier (`aps jualm legacy-scan`), disabling `apply`, `--force`, `--remote`,
  cache pruning, and trash mutations.
- **Accountability and POD B compatibility:** emits deduplicated same-thread
  `cleanup_receipt` outbox entries separating logical, allocated, and volume
  free-space delta bytes, and exports path-free UID-isolated POD B envelopes
  (`export-pod-b`).
