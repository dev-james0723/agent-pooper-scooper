# JUALM 2.0 Engineering Specification

## 1. Module Map (`src/agent_pooper_scooper/`)

- `jualm.py`: L1 broker, SQLite WAL schema v1 + v2 initializer, generation-fenced unlink, quarantine restore, crash reconciliation, tool-write provenance capture, cached scratch scan, Unix socket RPC server (`JualmServer`), POD B export.
- `jualm_discovery.py`: L2 incremental whole-machine discovery engine (`DiscoveryEngine`), persistent BFS cursors, directory-level small-file aggregation, `SF_DATALESS`/cloud-sync detection, sparse/hardlink awareness, Mac Brain read-only SQLite ingestion, coverage reporting.
- `jualm_intelligence.py`: L3/L4 intelligence & Section 5 enrollment (`ArtifactIntelligence`, `RedundancyEngine`, `LegacyEnrollmentBroker`), deterministic provenance/content classifier, size->partial-hash->SHA-256 exact deduplicator, Merkle directory duplicates, archive-vs-extracted equivalence, versioned document supersession verifier (strict unique-content preservation check + cross-reference check), 4-class decision engine, 10-step legacy enrollment broker.
- `jualm_adapters.py`: L5 native adapters:
  - `GitWorktreeAdapter`: 12-point verification + `git worktree remove` (non-force) + orphan clean worktree collection.
  - `RedundantRepoAdapter`: origin/root-commit duplicate repo detection + full branch/tag/stash/dirty/config preservation proof.
  - `ColimaDockerAdapter`: Colima profile physical-vs-virtual disk accounting, stopped-profile safety analysis, per-profile `DOCKER_HOST` inspection, `docker builder prune` safe reclamation, persistent volume protection.
  - `BuildCacheAdapter`: Xcode/SwiftPM/npm/pnpm/yarn/node_modules/pip/uv/venv/Cargo/Gradle/Homebrew/Next.js/Vite/Playwright/AI-model cache discovery, rebuild-cost & bandwidth scoring, active-process/FD protection.
  - `ArchiveInstallerAdapter`: `.zip`/`.tar`/`.tgz`/`.gz`/`.dmg`/`.pkg` extraction/installation verification + standalone backup protection.
  - `AgentArtifactAdapter`: historical Antigravity/Gemini/Codex/Claude/Grok/AC/Kynlo discovery, abandoned session detection, hard protection of transcripts/memory/credentials/skills.
- `jualm_controller.py`: L6 autonomous closed-loop storage target controller (`StorageTargetController`), per-volume byte/percentage targets with hysteresis, priority optimization engine, 13-metric physical storage accounting (including macOS `tmutil` snapshot uncertainty), category policy engine, kill switch / per-volume pause, off-volume recovery copy staging, DB/log self-compaction, Mac Performance Controller / load-average adaptive governor, unified File Room bridge export.
- `jualm_cli.py`: CLI subcommands (`discover`, `analyze`, `scan-worktrees`, `scan-repos`, `scan-colima`, `scan-caches`, `scan-archives`, `scan-agents`, `enroll`, `policy`, `reclaim`, `accounting`, `compact`, `bridge-export`) preserving full v1 CLI compatibility.
- `agent_hook.py`: Non-blocking provider hooks capturing `PostToolUse`/`AfterTool` written scratch paths to fix `unobserved_unregistered` at the root.
- `autopilot.py`: Integrates bounded JUALM 2.0 discovery and controller ticks inside `run_background_maintenance()` with zero duplicate daemons.

## 2. File Room POD B Integration (`StorageGuardianCore`, `StorageGuardianService`, `StorageGuardianUI`)

- `ExternalBrokerAdapter.swift`: recognizes `.jualm-root.json` alongside `.jualm-owner.json` and `.aps-store.json`.
- `JualmEngineBridge.swift`: portable local bridge reading JUALM 2.0 bridge JSON / Unix socket / `aps jualm bridge-export`, plus optional Mac Brain read-only SQLite summary integration.
- `GuardianModels.swift` & `GuardianPolicy.swift`: adds percentage volume targets, category auto-cleanup policies, JUALM 2.0 intelligence summaries (historical discovery, duplicates/supersession, worktrees, Colima/Docker, caches, 13-metric accounting, growth trends).
- `StorageGuardianDashboardView.swift` & `StorageGuardianSettingsView.swift`: progressive-disclosure Storage Intelligence tab and controls with localized English & Traditional Chinese strings (`GuardianStrings.swift`).

## 3. Security & Performance Budgets

- Zero third-party Python dependencies (`Requires-Dist` empty).
- Every filesystem open uses `O_NOFOLLOW` + descriptor-relative checks (`dir_fd`) + `st_uid == os.getuid()` + `st_nlink == 1` where unlinking.
- Never follow symlinks during walks or removals; reject `..`, NUL bytes, control characters, and cross-mount traversal.
- Bounded per-tick budgets: default discovery slice `<= 2.5s` / `4000` entries per background tick; collection batch ceilings enforced; adaptive slowdown under high host load; `os.nice` / low I/O priority respected.
- Public repository gate (`tools/publication_gate.py`) enforced on every commit.
