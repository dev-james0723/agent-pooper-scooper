# JUALM 2.0 — Whole-Machine Storage Intelligence Architecture

**Version:** 2.0 (`agent-pooper-scooper` 0.4.0)
**Status:** Production Architecture
**Scope:** Portable macOS/POSIX local-first autonomous storage intelligence and lifecycle management (POD A broker/CLI/adapters + POD B File Room Storage Guardian bridge).

## 1. Seven-Layer Unified Architecture

JUALM 2.0 extends JUALM v1.0 (`jualm.py` SQLite WAL broker) into seven coordinated layers sharing one single-writer SQLite WAL database (`jualm.sqlite3`) and one background scheduler (`io.agent-pooper-scooper.autopilot` — zero duplicate daemons):

```text
+-------------------------------------------------------------------------+
| L7 Continuous Prevention & Artifact Hygiene                             |
|   Universal agent hooks, skill policies, scratch budgets, canonical     |
|   reuse, isolated browser contexts, real-time deduplicated receipts     |
+-------------------------------------------------------------------------+
| L6 Autonomous Storage Target Controller (jualm_controller.py)           |
|   Per-volume targets (bytes or %), hysteresis, pressure tiers,          |
|   priority optimizer, 13-metric physical accounting, self-compaction    |
+-------------------------------------------------------------------------+
| L5 Native Storage Reclamation Engine (jualm_adapters.py)                |
|   [A] Git Worktrees   [B] Redundant Repos   [C] Colima & Docker         |
|   [D] Build & Dep Caches  [E] Archives/Installers  [F] Agent Artifacts  |
+-------------------------------------------------------------------------+
| L4 Redundancy & Supersession Intelligence (jualm_intelligence.py)       |
|   Exact SHA-256 duplicates, Merkle dir duplicates, archive content      |
|   equivalence, versioned supersession proof, cross-reference checks     |
+-------------------------------------------------------------------------+
| L3 Artifact Intelligence & Semantic Classification (jualm_intelligence) |
|   Deterministic provenance, content fingerprints, small-file clusters,  |
|   local shingle similarity (discovery signal only), 4-class decisions   |
+-------------------------------------------------------------------------+
| L2 Whole-Machine Historical Discovery Engine (jualm_discovery.py)       |
|   Incremental resumable cursors, directory aggregation, zero depth/size |
|   blind spots, cloud-file/dataless safety, Mac Brain read-only bridge   |
+-------------------------------------------------------------------------+
| L1 Continuous Inflight Artifact Lifecycle (jualm.py + agent_hook.py)    |
|   Registration, leases, generation fences, O_NOFOLLOW dir_fd unlink,    |
|   quarantine/restore, crash reconciliation, tool-write provenance fix   |
+-------------------------------------------------------------------------+
```

## 2. Four-Class Autonomous Decision Engine

Every evaluated object is classified deterministically into one of four classes:

| Class | Code | Collection Authority | Requirements |
| --- | --- | --- | --- |
| **Class A** | `CLASS_A_VERIFIED_DISPOSABLE` | Auto-collectible under active policy | Sealed managed scratch, verified regenerable build cache, or unused Docker build cache with zero active writers/readers/locks/references. |
| **Class B** | `CLASS_B_VERIFIED_REDUNDANT` | Auto-collectible only after enrollment verification | Independently verified retained copy (SHA-256/git ancestry/archive member match/100% content supersession), unique data ruled out, inactive verified, category/root policy enabled, pre-delete identity revalidated. |
| **Class C** | `CLASS_C_PROBABLE_REDUNDANT` | Deeper analysis or batched category review | Partial evidence or similarity signal; triggers targeted hashing, reference lookup, or category-level review queue. Never auto-deleted on similarity alone. |
| **Class D** | `CLASS_D_PROTECTED_OR_UNKNOWN` | Preserve (`KEEP`) | Unique data, active process/session, unpushed commits, dirty worktree, protected path, credential/key/DB/model/transcript, cloud-only file, or incomplete evidence. Records exact keep reason and future resolution path. |

## 3. Trusted Legacy Artifact Enrollment Pipeline

`cleanup_classifier.py` (wrapping pinned MIT `agent-cleanup`) remains permanently read-only (`CANDIDATE_REVIEW_ONLY`, `cleanup_authorized: False`).
Separately, `LegacyEnrollmentBroker` (`jualm_intelligence.py`) converts provably redundant or disposable historical files through a 10-step auditable workflow:

1. Discover unregistered historical candidate (from L2 index, L1 `unobserved_unregistered`, or `cleanup_classifier`).
2. Infer origin, agent runtime, and owner UID.
3. Resolve project, Git, and dependency context.
4. Locate and verify retained canonical copy or deterministic regeneration recipe.
5. Verify inactivity (`lsof`/open-FD/process-CWD check + staleness grace period + no active JUALM lease).
6. Match an explicitly enabled category/root policy (fail-closed if disabled or paused).
7. Persist versioned `enrollment_records` entry with full evidence digest.
8. Revalidate file identity immediately before collection (`O_NOFOLLOW`, `dev`, `inode`, `nlink == 1`, `size`, `mtime_ns`, `sha256`, no symlink/traversal).
9. Collect via deterministic fenced unlink, Git-native `git worktree remove` (never `--force`), Docker native `docker builder prune`, or reversible off-volume recovery copy where configured.
10. Persist durable receipt and 13-metric physical accounting delta.

## 4. Physical Storage Accounting (13 Separate Metrics)

JUALM 2.0 never equates logical bytes removed or same-volume Trash/quarantine moves with physical reclaimed disk space. Every controller run reports:

1. `logical_bytes_discovered`
2. `allocated_bytes_discovered`
3. `estimated_reclaimable_physical_bytes` (low/high bounds accounting for APFS clones, sparse blocks, hard links)
4. `verified_logical_bytes_removed`
5. `verified_allocated_bytes_removed`
6. `actual_volume_free_space_delta_bytes` (measured via `statvfs` before/after)
7. `bytes_moved_to_external`
8. `bytes_archived`
9. `bytes_retained`
10. `snapshot_uncertainty` (active local APFS snapshots via `tmutil listlocalsnapshots` on macOS)
11. `regeneration_cost_bytes_est`
12. `jualm_overhead_bytes` (SQLite DB + WAL + SHM + logs + quarantine)
13. `net_storage_benefit_bytes`

## 5. Additive SQLite Schema v2

All new tables are strictly additive inside `jualm.sqlite3` (WAL mode, `synchronous=FULL`, `0600` permissions, `fcntl.flock` single-writer lock):

- `discovery_roots`, `discovery_cursors`, `discovery_files`, `discovery_dir_stats`, `discovery_coverage`
- `intelligence_assessments`, `duplicate_groups`, `enrollment_records`
- `category_policies`, `volume_targets`, `protected_exclusions`
- `controller_runs`, `accounting_snapshots`, `recovery_archive_records`

Existing JUALM v1.0 tables (`roots`, `sessions`, `artifacts`, `leases`, `refs`, `checkpoints`, `events`, `ops`, `receipts`, `outbox`, `policies`) remain fully backward-compatible.
