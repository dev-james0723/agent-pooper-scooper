# JUALM 2.0 Engineering Specification — Revision 1.1

## 1. Module Map (`src/agent_pooper_scooper/`)

- `jualm.py`: L1 broker, SQLite WAL schema v1 + v2/v21 initializer, generation-fenced permanent unlink (`trash_moved=false`, `action_mode`, `actual_outcome`), quarantine restore (non-default exception), crash reconciliation, tool-write provenance capture, cached scratch scan, Unix socket RPC server (`JualmServer`), POD B export.
- `jualm_discovery.py`: L2 incremental whole-machine discovery engine (`DiscoveryEngine`), schema v21 migration with pre-migration `.pre-v21.bak` (`0600`) + `PRAGMA integrity_check`, persistent BFS cursors, directory-level small-file aggregation, `SF_DATALESS`/cloud-sync detection, sparse/hardlink awareness, Mac Brain read-only SQLite ingestion.
- `jualm_intelligence.py`: L3/L4 intelligence & Section 5 enrollment (`ArtifactIntelligence`, `RedundancyEngine`, `LegacyEnrollmentBroker`), fail-closed `collection_mode` validation (`permanent_delete`, `recovery_copy_then_delete`, `disabled`), recovery headroom + SHA-256 verification before permanent source unlink, live pre-unlink pause/L1/policy-rev checks, lossless media optimization with decoded roundtrip proof.
- `jualm_adapters.py`: L5 native subsystem adapters:
  - `GitWorktreeAdapter`: NUL-safe `-z` porcelain parsing, recursive `O_NOFOLLOW` gitignored inspection (`protected_ignored_files`), open/unknown PR blocking (`open_pr_branches`), unverified-squash protection (`durable_archival_proof`), non-force `git worktree remove`, reconstructible manifest save/restore, and cooperative worktree binding/retirement pipeline.
  - `RedundantRepoAdapter`: origin/root-commit duplicate repo detection preserving unique branches/tags/stashes/dirty files/hooks.
  - `ColimaDockerAdapter`: profile + `DOCKER_HOST`/context guard, active `buildx`/`buildkit` builder inspection, 4 distinct VM/Docker size metrics, `docker builder prune` permanent cache reclamation, persistent volume and stopped VM protection.
  - `BuildCacheAdapter`: lease-aware (`cache_lease`) cache lifecycle, warm floor (`warm_floor_bytes`), offline risk guard, same-filesystem `st_dev` `pnpm`/`uv` store compatibility metadata (zero forced manager migration).
  - `ArchiveInstallerAdapter` & `AgentArtifactAdapter`: CRC/SHA-256 archive verification, standalone backup protection, abandoned session detection with transcripts/memory/credentials protected.
- `jualm_controller.py`: L6 autonomous closed-loop controller (`StorageTargetController`), external mount UUID/headroom/read-only verification (no bare mount / internal spill), atomic `storage_reservation` admission/adjust/release, statistical `pressure_sample` / `forecast_pressure` (`UNKNOWN` on `< 3` samples or high dispersion, explicit GB + GiB), durable `task_lifecycle` state machine, 13-metric physical accounting, self-compaction, File Room bridge `2.1` export.
- `jualm_cli.py`: CLI subcommands including `reserve`, `reservation-adjust`, `reservation-release`, `forecast`, `cache-lease`, `task-event`, `worktree-retire`, `worktree-retire restore`, `media-optimize`, and v1/v2 subcommands.
- `cleanup_classifier.py`: Strictly read-only vendored classifier (`CANDIDATE_REVIEW_ONLY`, `cleanup_authorized=False`).

## 2. Additive SQLite Schema v21 Tables

- Baseline v2 tables: `discovery_roots`, `discovery_cursors`, `discovery_files`, `discovery_dir_stats`, `discovery_coverage`, `intelligence_assessments`, `duplicate_groups`, `enrollment_records`, `category_policies` (extended with `collection_mode`, `policy_rev`), `volume_targets`, `protected_exclusions`, `controller_runs`, `accounting_snapshots`, `recovery_records`, `recovery_archive_records`.
- Rev 1.1 (`schema_version = 21`) additive tables:
  - `task_lifecycle(task_id, provider, generation, terminal_state, resume_checkpoint_ref, last_event_seq, heartbeat_at, evidence_digest, policy_rev, updated_at)`
  - `worktree_binding(worktree_id, repo_id, volume_uuid, dev, ino, root_relpath, worktree_path, head_sha, branch, task_id, generation, state, reason, proof_digest, manifest_path, policy_rev, updated_at)`
  - `storage_reservation(reservation_id, task_id, session_id, generation, volume_uuid, mount_path, requested_bytes, margin_bytes, committed_bytes, state, expires_at, created_at, updated_at)`
  - `cache_lease(lease_id, cache_key, cache_path, volume_uuid, task_id, generation, lockfile_sha, abi_key, state, expires_at, created_at, updated_at)`
  - `pressure_sample(sample_id, volume_uuid, volume_key, ts, available_bytes, total_bytes, attributed_growth_bytes, reserved_future_bytes, quality)`

## 3. Permanent Delete First (`PSI-13`) Contract

- Every executed unlink or native removal writes a durable receipt containing:
  - `action_mode`: `PERMANENT_DELETE` | `RECOVERY_COPY_THEN_DELETE` | `NONE`
  - `actual_outcome`: `PERMANENTLY_DELETED` | `RECOVERY_COPY_THEN_DELETED` | `RETAINED` | `QUARANTINED` | `UNKNOWN_EFFECT` | `CANDIDATE_ONLY`
  - `trash_moved`: `false` (never routes eligible cleanup through macOS Trash)
  - `policy_rev`, `identity_proof_digest`, `verified_removed` (`logical_bytes`, `allocated_bytes`), `capacity` (`free_before_bytes`, `free_after_bytes`, `free_delta_bytes`, `causal_reclaim_bytes`).
- Public fresh-install defaults preserve `review_only` until explicit owner opt-in.
