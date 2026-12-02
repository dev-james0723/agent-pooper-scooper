# JUALM 2.0 Product Lifecycle Document (PLD) & Acceptance Matrix — Revision 1.1

**Release:** `0.4.0` (Proactive Storage Intelligence, Spec Rev 1.1)
**Lifecycle Gate:** `RECOVER -> PREFLIGHT -> BASELINE -> RECONCILE -> IMPLEMENT -> VERIFY -> REPAIR -> INDEPENDENT REVIEW -> RELEASE GATE -> ACCEPT`

## 1. Mandatory Baseline Matrix (`AT01`–`AT38`)

| ID | Acceptance Requirement | Verification Layer |
| --- | --- | --- |
| AT01 | Discover a deeply nested historical artifact absent from existing registry | L2 `jualm_discovery` |
| AT02 | Discover accumulated small MD/JSON/TXT/HTML files without individual min-size filter | L2/L3 `discovery_dir_stats` |
| AT03 | Identify identical file contents despite different filenames | L4 exact SHA-256 duplicates |
| AT04 | Preserve a unique document incorrectly resembling a duplicate | L4 supersession & diff verifier |
| AT05 | Identify a superseded document only when relevant info & refs are demonstrably preserved | L4 supersession verifier |
| AT06 | Safely collect a merged, inactive, clean worktree | L5-A `GitWorktreeAdapter` |
| AT07 | Protect a worktree containing unique uncommitted changes | L5-A `GitWorktreeAdapter` |
| AT08 | Protect a worktree containing unpushed commits | L5-A `GitWorktreeAdapter` |
| AT09 | Protect an active worktree even when old | L5-A active CWD/FD check |
| AT10 | Detect redundant repository copies without losing unique branches or config | L5-B `RedundantRepoAdapter` |
| AT11 | Detect a disposable historical archive with verified preserved contents | L5-E `ArchiveInstallerAdapter` |
| AT12 | Preserve an independently valuable backup | L5-E `ArchiveInstallerAdapter` |
| AT13 | Detect unused Docker build cache and reclaim safely | L5-C `ColimaDockerAdapter` |
| AT14 | Preserve Docker persistent volumes containing unique data | L5-C `ColimaDockerAdapter` |
| AT15 | Analyze a stopped Colima profile without assuming it is disposable | L5-C `ColimaDockerAdapter` |
| AT16 | Distinguish apparent virtual disk size from physical allocation | L5-C `st_blocks*512` vs `st_size` |
| AT17 | Protect shared caches still in active use | L5-D `BuildCacheAdapter` |
| AT18 | Detect interrupted and abandoned agent sessions | L5-F `AgentArtifactAdapter` |
| AT19 | Safely enroll an unregistered historical artifact under verified collection policy | Section 5 `LegacyEnrollmentBroker` |
| AT20 | Reject malicious filenames, symlinks, path traversal, and identity substitution | L1/L5 `O_NOFOLLOW` + traversal guards |
| AT21 | Prevent concurrent writer and collector races | L1/L5 `flock` + CAS + pre-unlink stat |
| AT22 | Reconcile interrupted collection after crash without duplicate deletion | L1/L5 durable intent journal |
| AT23 | Preserve canonical specs, release evidence, and rollback artifacts | L3/L4 canonical protection rules |
| AT24 | Execute real cleanup rather than merely producing candidates | L5/L6 live collection execution |
| AT25 | Measure actual volume free-space changes | L6 `statvfs` delta measurement |
| AT26 | Prioritize internal SSD reclamation when configured target is unmet | L6 priority optimizer |
| AT27 | Continue a historical scan after timeout or interruption | L2 persistent cursor resume |
| AT28 | Maintain bounded performance during concurrent agent workloads | Section 9 CPU/IO/batch budgets |
| AT29 | Verify actual lifecycle enrollment in supported agent runtimes | POD A runtime hook verification |
| AT30 | Verify File Room Storage Guardian integration | POD B Swift tests & bridge |
| AT31 | Verify kill switch, pause, and policy revocation | L1/L6 pause & revocation gates |
| AT32 | Verify collision-safe recovery restoration never overwrites existing targets | L1/L5 off-volume restore |
| AT33 | Verify JUALM's own DB, logs, and evidence do not accumulate unbounded | L6 self-compaction & WAL truncate |
| AT34 | Verify storage pressure never overrides safety protections | L6 pressure controller invariant |
| AT35 | Verify sustained autonomous operation across repeated cleanup cycles | L6 multi-cycle closed loop |
| AT36 | Preserve cloud-only files and prevent unintended synchronized deletion | L2/L5 `SF_DATALESS` + cloud roots |
| AT37 | Distinguish actual physical reclamation from same-volume Trash/quarantine | L6 accounting contract |
| AT38 | Demonstrate positive net storage benefit after JUALM overhead & regen costs | L6 13-metric net benefit proof |

## 2. Proactive Storage Intelligence Addendum (`PSI-T01`–`PSI-T25`)

| ID | Requirement | Verification |
| --- | --- | --- |
| PSI-T01 | PSI-01 | Bound cooperative worktree retirement `<= 60s` after terminal event via non-force `git worktree remove`, preserving branch & emitting single receipt |
| PSI-T02 | PSI-01/11 | Active, paused, resumable, open-PR, unknown-PR, dirty, untracked, unique-gitignored, stale-remote, local-commit, LFS, submodule, main checkout, and locked worktrees stay unchanged |
| PSI-T03 | PSI-01 | Concurrent new reader lease, symlink/path/mount swap, incomplete FD check, and policy revision changes fail closed without `--force` |
| PSI-T04 | PSI-01 | Crash before/after native op or duplicate event reconciles read-only without replay/false count; reconstructible manifest restores worktree |
| PSI-T05 | PSI-02 | Deep/small files, inode aliases, inaccessible/cloud roots, and cursor interruption resume read-only with truthful coverage |
| PSI-T06 | PSI-03 | Compatible native `pnpm`/`uv` same-volume store detection/reuse without forced manager migration |
| PSI-T07 | PSI-03 | Cross-volume fallback, incompatible lockfile/ABI, active store, or offline external storage isolates/refuses safely |
| PSI-T08 | PSI-04 | Exact vs near duplicates, unique metadata/references, hardlink/canonical preservation; zero similarity-only deletion |
| PSI-T09 | PSI-05 | Multi-daemon context guard, wrong socket, active `buildx` builder, and unsupported flag fail closed; isolated build-cache prune succeeds |
| PSI-T10 | PSI-05 | Persistent Docker volumes and stopped Colima VMs stay unchanged; 4 size metrics tracked distinctly |
| PSI-T11 | PSI-06 | Lease-aware build cache lifecycle, offline risk guard, warm-floor retention, and native cache cleanup |
| PSI-T12 | PSI-07 | External UUID/mount/read-only/headroom gates reject bare unmounted dirs and prevent internal spill |
| PSI-T13 | PSI-08 | Pressure forecast returns `UNKNOWN` on sparse/noisy samples and emits preemptive triggers on sustained positive growth |
| PSI-T14 | PSI-08 | Critical pressure with no eligible items keeps protected data intact, reports deficit, and separates GB vs GiB + hysteresis |
| PSI-T15 | PSI-09 | Concurrent atomic storage reservations prevent overcommit, track checkpoint adjust vs unconsumed bytes, and gate release on terminal state |
| PSI-T16 | PSI-10 | Lossless media retention with independent decoded verification, manifest record, headroom gate, and original preservation |
| PSI-T17 | PSI-11 | Resumable, quota-blocked, and stale-heartbeat tasks stay preserved while explicitly abandoned/completed tasks transition deterministically |
| PSI-T18 | PSI-12 | Bridge v2.1 backward compatibility, UI states/localization/redaction, and fresh public install auto-cleanup OFF |
| PSI-T19 | PSI-12 | Pre-v21 migration backup + `PRAGMA integrity_check`, pre-unlink pause/revocation checks, bounded DB/WAL compaction, and single scheduler |
| PSI-T20 | All | Isolated provider canaries & p95 latency benchmark; multi-day 24h soak & 7d pilot explicitly tracked (`BLOCKED_EXTERNAL` until multi-day elapsed run) |
| PSI-T21 | PSI-13 | Direct permanent deletion of approved sealed disposable fixture while producer stays active, immediately on final reader release, zero Trash/quarantine, exact single receipt |
| PSI-T22 | PSI-13 | Terminal cooperative worktree and scheduled/pressure-cycle fixtures execute permanent removal without Trash relocation or dry-run false PASS |
| PSI-T23 | PSI-13 | Missing/revoked scope, `disabled`/`quarantine_only` `collection_mode`, `policy_rev` mismatch, live pre-unlink pause, and unsafe identity retain fail closed |
| PSI-T24 | PSI-13 | Mandatory recovery copy verified before permanent source deletion; insufficient destination space retains; quarantine reports `0 B` reclaim |
| PSI-T25 | PSI-13 | Crash/duplicate event reconciliation, distinct outcome taxonomy (`PERMANENTLY_DELETED`/`RECOVERY_COPY_THEN_DELETED`/`RETAINED`/`QUARANTINED`/`UNKNOWN_EFFECT`/`CANDIDATE_ONLY`), public OFF |
