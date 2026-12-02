# JUALM 2.0 Product Requirements Document (PRD) — Revision 1.1

**Release:** `0.4.0` (Proactive Storage Intelligence)
**Spec Revision:** 1.1 (incorporating `PSI-01`–`PSI-13`, with `PSI-13` Permanent Delete First as mandatory P0)

## 1. Objective

Transform JUALM from a managed-scratch in-flight collector into a whole-machine autonomous storage intelligence engine that maintains healthy internal SSD capacity across concurrent agents, prevents waste at the source via external-first routing and atomic reservations, retires completed reconstructible worktrees promptly, and reclaims historical waste through autonomous permanent deletion of verified eligible artifacts with durable evidence.

## 2. Core User Outcomes & Requirements (`PSI-01`–`PSI-13`)

| ID | Priority | Outcome |
| --- | --- | --- |
| `PSI-01` | P0 | Event-driven cooperative retirement of finished reconstructible Git worktrees (`<= 60s` target), preserving branches, tags, commits, and open PRs. |
| `PSI-02` | P0 | Resumable whole-machine historical inventory across all approved roots, arbitrary depth, small-file clusters, inode deduplication, and `SF_DATALESS` cloud protection. |
| `PSI-03` | P1 | Same-volume native `pnpm` / `uv` store metadata detection and safe reuse without forced package-manager migration. |
| `PSI-04` | P1 | Exact SHA-256 duplicate and Merkle directory deduplication with canonical preservation; semantic resemblance remains strictly review-only. |
| `PSI-05` | P1 | Context-aware Colima/Docker build-cache reclamation guarding persistent volumes, stopped VMs, and active `buildx`/`buildkit` builders, with 4 separate metrics. |
| `PSI-06` | P1 | Lease-aware build cache lifecycle respecting warm floors, offline risk, regeneration cost, and concurrent task cache leases. |
| `PSI-07` | P0 | External-first routing with verified volume UUID, non-bare-mount check, read-only check, and physical headroom; zero silent spill to internal SSD. |
| `PSI-08` | P0 | Statistical storage pressure forecasting (`UNKNOWN` on sparse/noisy samples), preserving target + hysteresis in explicit GB and GiB units. |
| `PSI-09` | P0 | Per-agent atomic storage reservations across concurrent tasks with checkpoint adjustment and terminal-state release. |
| `PSI-10` | P1 | Evidence-aware lossless media optimization with independent decoded verification, headroom gates, and original preservation on ambiguity. |
| `PSI-11` | P0 | Durable task lifecycle tracking distinguishing paused, quota-blocked, crashed, and resumable tasks from explicitly abandoned/completed work. |
| `PSI-12` | P0 | Single authoritative Storage Guardian controller, SQLite WAL DB, File Room v2.1 bridge, receipts, and immediate kill switches/volume pauses. |
| `PSI-13` | **P0** | **Autonomous Permanent Delete First**: cleanup executes permanent deletion via guarded `O_NOFOLLOW` `dir_fd` unlink or native non-force removal — never macOS Trash relocation, manual Trash emptying, or dry-run substitution. |

## 3. Non-Negotiable Safety & Policy Invariants

1. **Permanent Delete First (`PSI-13`)**:
   - Approved disposable artifacts and authorized historical enrollments execute permanent deletion directly when policy, identity, generation, `policy_rev`, and safety gates pass, without per-file prompts.
   - Ordinary reproducible disposable artifacts do not require Trash or recovery copies when `collection_mode = permanent_delete`. Where `collection_mode = recovery_copy_then_delete`, the verified SHA-256 recovery copy MUST be written and synced before unlinking the source, or else the source is retained.
   - Same-volume quarantine is an exceptional non-reclaiming outcome (`0 B` physical reclaim) and is never reported as permanent deletion.
   - Every receipt distinguishes `PERMANENTLY_DELETED`, `RECOVERY_COPY_THEN_DELETED`, `RETAINED`, `QUARANTINED`, `UNKNOWN_EFFECT`, and `CANDIDATE_ONLY`.
2. **Never Weaken Safety Under Pressure**: Extreme disk deficits tighten budgets and defer optional allocations, never bypass hard-deny rules or delete protected/unpushed/dirty/active/unknown artifacts.
3. **Fail-Closed Public Defaults**: Fresh public installs keep automatic cleanup **OFF** (`review_only`) until explicit owner opt-in, and private paths/secrets never enter the public repository (`tools/publication_gate.py`).
4. **Zero Duplicate Daemons & Read-Only Classifier**: `cleanup_classifier.py` remains strictly read-only; one broker (`jualm.py`), one SQLite database (`jualm.sqlite3`), and one scheduler (`io.agent-pooper-scooper.autopilot`) govern all layers.
