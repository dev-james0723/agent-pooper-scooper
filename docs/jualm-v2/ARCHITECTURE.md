# JUALM 2.0 — Whole-Machine Proactive Storage Intelligence Architecture (Rev 1.1)

**Version:** 2.0 (`agent-pooper-scooper` 0.4.0, Spec Rev 1.1)
**Status:** Release Candidate Architecture
**Scope:** Portable macOS/POSIX local-first autonomous storage intelligence and Permanent-Delete-First lifecycle management (POD A Python broker/CLI/adapters + POD B File Room Storage Guardian Swift bridge).

## 1. Seven-Layer Single-Authority Architecture

All seven layers share one single-writer SQLite WAL database (`jualm.sqlite3`, schema `v21`) and one scheduler (`io.agent-pooper-scooper.autopilot`) — zero duplicate daemons:

```text
+-------------------------------------------------------------------------+
| L7 Continuous Prevention, Reservations & Forecasting                    |
|   External-first verified mounts, atomic storage_reservation,           |
|   pressure_sample forecasting (GB/GiB), compatible pnpm/uv reuse        |
+-------------------------------------------------------------------------+
| L6 Autonomous Storage Target Controller (jualm_controller.py)           |
|   Per-volume targets + hysteresis, task_lifecycle FSM, 13-metric        |
|   physical accounting, Permanent-Delete-First controller & Bridge 2.1   |
+-------------------------------------------------------------------------+
| L5 Native Storage Reclamation Engine (jualm_adapters.py)                |
|   [A] Cooperative Git Worktrees  [B] Redundant Repos  [C] Colima/Docker |
|   [D] Lease-Aware Build Caches   [E] Archives         [F] Agent Stores  |
+-------------------------------------------------------------------------+
| L4 Redundancy, Supersession & Lossless Media (jualm_intelligence.py)    |
|   Exact SHA-256/Merkle dedup, 100% content supersession proof,          |
|   decoded-verified lossless media retention                             |
+-------------------------------------------------------------------------+
| L3 Artifact Intelligence & Fail-Closed Classification                   |
|   Deterministic provenance, collection_mode & policy_rev enforcement    |
+-------------------------------------------------------------------------+
| L2 Whole-Machine Historical Discovery Engine (jualm_discovery.py)       |
|   Resumable cursors, small-file clusters, SF_DATALESS & Mac Brain RO    |
+-------------------------------------------------------------------------+
| L1 Continuous Inflight Artifact Lifecycle (jualm.py + agent_hook.py)    |
|   O_NOFOLLOW dir_fd permanent unlink, reader release sweep, receipts    |
+-------------------------------------------------------------------------+
```

## 2. Permanent Delete First & Outcome Taxonomy (`PSI-13`)

Cleanup permanently deletes verified eligible sources (`PERMANENTLY_DELETED`, or `RECOVERY_COPY_THEN_DELETED` where `collection_mode = recovery_copy_then_delete` requires an off-source verified copy first) rather than moving items to macOS Trash (`trash_moved = false`) or leaving dry-run reports as cleanup. Quarantine (`QUARANTINED`) is strictly an exceptional protective state reporting `0 B` physical reclaim. Missing/uncertain outcomes reconcile read-only as `UNKNOWN_EFFECT`.

## 3. Cooperative Worktree & Cache Retirement (`PSI-01`, `PSI-03`, `PSI-06`, `PSI-11`)

- Cooperative bound worktrees transition `DISCOVERED -> BOUND_ACTIVE -> TERMINAL_PENDING -> ELIGIBLE -> RETIRING -> RETIRED` (or `RETAINED_WITH_REASON`) with `git status --porcelain=v1 -z --ignored=matching`, recursive `O_NOFOLLOW` inspection of gitignored subtrees, open-PR / durable archival guards, non-force `git worktree remove`, and external reconstructible manifests.
- `BuildCacheAdapter` protects active `cache_lease` holders, warm floors, and offline-risk caches, and checks `st_dev` compatibility for `pnpm` / `uv` same-volume stores without forced manager migration.
