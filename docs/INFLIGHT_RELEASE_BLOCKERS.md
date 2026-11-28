# In-flight GC: independent release review — NO-GO

This is an experimental owner-authorized, broker-managed **synthetic temp-only** capability. The source branch is **not production deployed** or globally bound to native AC, Codex, or Claude agent artifacts. Do not claim user disk space was reclaimed by fixture canaries.

## Verified implementation evidence

- In-flight producer seal / cross-task reference and lease protection, owner-scoped lifetime and quota, persisted in-flight operation fence, one-object automatic plan, crash reconciliation.
- Python full suite for current v5 working tree: **605 tests, 0 failures, 2 skipped** (M3 Max; observed exit code 0).
- Targeted in-flight suite: **39 tests passed**.
- Synthetic same-process canary: 327,680 bytes of *broker-owned test data* unlinked; 1 durable receipt, both tasks active, protected control retained.
- Synthetic two-OS-process canary: 131,072 bytes unlinked, 1 durable receipt, external consumer held reference until release; both tasks active, protected control retained.
- No production native-agent enrollment or 24-hour sustainable throughput test. No effect on unknown historical worktrees, user files, build caches, VM disks, secrets, databases, source history or personal media.

## Independent adversarial review results (latest)

Release gate: **NO-GO**. Read-only independent review completed after the above tests, assessing the v5 diff and both synthetic canaries. It found no proven P0 arbitrary path/inode or live-reference deletion path within the cooperative model, but the following blockers remain:

**P1-1: Last effect-admission deadline.** The owner-scoped policy can expire after the monotonic clock was sampled but before `unlink` dispatch. Final `Fence.check` must enforce the earliest of (a) transaction monotonic deadline, (b) reviewed scope monotonic expiry, and (c) grant expiry immediately before syscall; legacy manually approved plans need the same final grant expiry recheck. Add fault-injection test with time crossing expiry within the final preflight.

**P1-2: Recoverable durable pending operation.** A pending per-task auto-operation fence is safe against replay but can permanently block further safe cleanup after reconcile(), pause/resume, or a crash before creation of a retirement intent. Implement a **trusted-owner-only**, explicit reviewed settlement protocol for exactly one operation with source identity, durable intent/receipt verification, and a new later consent policy; never let producers or a service unilaterally clear a pending marker. Test interrupted pre-intent, reconciled-present, verified completed intent and pause/resume generation changes. Unknown physical effect remains blocked.

**P2:** Receipt acknowledgment needs stronger store/identity/approval-to-intent verification; forward-then-back wall clock could revive an earlier wall-expired consent inside monotonic TTL; an approval commit begun before cycle deadline may end after it, leaving quota pending (but not unlink); interrupted early thread startup must fail closed with recoverable error; post-approval KeyboardInterrupt currently blocks its task but proceeds with other tasks in same cycle; pregrant revision churn/fairness and long-lived metadata/cursor growth need bounds.

Do not weaken data-protection or policy checks to make tests green. Run exact revision full regression and independent security review once fixed. For any installation, require native task/agent ownership and scoped root grants, standalone runtime canary, resource/latency/GC-I/O evidence and 24-hour zero-wrongful-delete soak before broader operation.

## Deployment and authorization blockers

The approved instructional Skill `inflight-artifact-gc` was assigned to 97 of 97 **visible** AC agents in 7 workspaces in an earlier authenticated MCP verification; this does not enable the native collector. A one-shot native AC MCP instruction to engineering coordinator Max was **refused** because the caller policy required approval and the bridge had `approval: never`. Do not reroute around the refusal by direct DB edits, unexpected UI actions or another provider. Continue native integration only after supported approval and a distinct real task reference.

This review document intentionally contains no private transcript, credentials, user host identifiers, runtime paths or actual user data.


## Experimental v10 follow-up — still no production release

This branch now includes a stronger exact-inflight-owner transaction, boot-session
identity, and suspend-inclusive monotonic consent using Darwin
`mach_continuous_time` / Linux `CLOCK_BOOTTIME`. It adds owner-only discovery
and settlement for interrupted approvals, explicit signed/identity-bound
on-disk receipt checks, precise unlink-target binding, and regression tests for
clock rollback during suspend. The installed native APS/agent service was not
changed by this research branch. Earlier independent reviews flagged P1
consent-expiry races and P2 retention/recovery availability concerns. New code
was verified by targeted synthetic tests, but **an independent acceptance PASS
on the exact v10 commit has not been obtained**.

Outstanding security and release gates remain: full-suite PASS on exact source,
independent review with zero release-blocking security issues, original-data
preservation, host owner permission checks, and real native agent adapter
with an accurately synchronized reference/lease graph and sustained
concurrency/no-delete-error measurements. Unknown worktrees, original files,
caches, databases, models, sessions and historical provider outputs are still
excluded by construction. **No global automatic cleanup is authorized or
enabled by this branch.**
