# ADR-001: JUALM 2.0 Whole-Machine Storage Intelligence & Trusted Legacy Enrollment

**Date:** 2026-12-01
**Status:** Accepted

## Context

JUALM v1.0 (`0.3.0`) delivered strong generation-fenced in-flight garbage collection for newly created managed scratch roots, but live workstation audits revealed structural gaps:

1. **Managed-scratch-only coverage**: Existing historical waste (hundreds of merged Git worktrees, redundant clones, cold build caches, extracted archives, and stopped VM disks) sat outside managed roots and remained unmeasured or permanently stuck in `CANDIDATE_REVIEW_ONLY`.
2. **Excessive `unobserved_unregistered` backlog**: Sessions writing files into allocated task scratch directories without explicit CLI `register` calls triggered `auto:<provider>` registration as `role=unknown` (`KEEP`), causing tens of thousands of files to accumulate and repeatedly trigger bounded rescans.
3. **Monolithic scan timeouts and blind spots**: Fixed 2-level depth caps, 20 MiB minimum file size filters, and 30-second monolithic scan timeouts prevented discovering deep historical trees and collective small-file accumulation.
4. **Conflated metrics**: Virtual disk capacities (e.g., sparse Lima/Colima raw disks) and logical byte sums differ dramatically from physical allocated bytes and actual APFS free-space deltas.

## Decision

1. **Single Authoritative Engine (Zero Duplicate Daemons)**: Extend `agent-pooper-scooper` (`jualm.sqlite3` + `io.agent-pooper-scooper.autopilot`) with additive SQLite schema v2 tables and modular Python stdlib-only engines (`jualm_discovery.py`, `jualm_intelligence.py`, `jualm_adapters.py`, `jualm_controller.py`).
2. **Preserve Read-Only Vendored Classifier Contract**: Keep `cleanup_classifier.py` strictly read-only (`CANDIDATE_REVIEW_ONLY`, mutation entrypoints blocked). Introduce a separate trusted `LegacyEnrollmentBroker` that promotes historical items to `CLASS_A` or `CLASS_B` only with deterministic verification evidence and explicit category/root policy authorization.
3. **Root-Cause Fix for L1 Provenance Without Blind Relabeling**: Capture tool-written paths in `agent_hook.py` for files inside a session's allocated scratch root and auto-attribute designated disposable subdirectories (`browser/captures`, `browser/downloads`, `logs`, `disposable`) while keeping unrecognized files `unknown` until verified by L2–L4. Cache unchanged directory mtimes to stop rescan storms.
4. **Native Subsystem Adapters Over Blanket Shell Deletes**:
   - Git worktrees: 12-point verification + `git worktree remove` (never `--force`, never auto-delete branches).
   - Colima/Docker: separate physical vs virtual disk reporting; `docker builder prune` for verified unused build cache; stopped profiles inspected read-only and never blindly unlinked.
   - Build caches: regeneration-cost scoring + active process/FD checks.
   - Archives: cryptographic/CRC member verification against preserved extracted copies before eligibility.
   - Cloud/dataless files: macOS `SF_DATALESS` + cloud-sync path detection prevents triggering cloud hydration or synchronized deletion.
5. **Closed-Loop Target Controller With Unbreakable Safety**: Default 500 GiB configurable internal free-space target (per-volume bytes or %) with hysteresis and priority ranking favoring unmet internal volumes. Storage pressure NEVER weakens any safety gate.
6. **Public-Safe File Room Bridge (POD B)**: File Room Storage Guardian consumes JUALM 2.0 via a clean local bridge + Mac Brain index reuse, keeping automatic cleanup OFF by default for public users and separating personal host policies from portable product defaults.

## Consequences

- Zero third-party Python dependencies (`Requires-Dist` remains empty; `tools/publication_gate.py` remains green).
- Full backward compatibility with JUALM v1.0 CLI, SQLite state, and POD B v1 protocol.
- Measurable, audited physical disk reclamation across historical and live workloads without risking unique user data, unpushed Git work, active sessions, or credentials.
