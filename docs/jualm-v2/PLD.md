# JUALM 2.0 Product Lifecycle Document (PLD) & Acceptance Matrix

**Release:** `0.4.0` (JUALM 2.0)
**Lifecycle Gate:** `RECOVER -> PREFLIGHT -> BASELINE -> EXECUTE -> VERIFY -> REPAIR -> VERIFY -> INDEPENDENT REVIEW -> RELEASE -> ACCEPT`

## Mandatory Acceptance Criteria (AT01–AT38)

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
| AT19 | Safely enroll an unregistered historical artifact into a verified collection policy | Section 5 `LegacyEnrollmentBroker` |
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
| AT32 | Verify safe recovery of artifacts where restoration is required | L1/L5 quarantine & off-volume restore |
| AT33 | Verify JUALM's own DB, logs, and evidence do not accumulate unbounded | L6 self-compaction & WAL truncate |
| AT34 | Verify storage pressure never overrides safety protections | L6 pressure controller invariant |
| AT35 | Verify sustained autonomous operation across repeated cleanup cycles | L6 multi-cycle closed loop |
| AT36 | Preserve cloud-only files and prevent unintended synchronized deletion | L2/L5 `SF_DATALESS` + cloud roots |
| AT37 | Distinguish actual physical reclamation from same-volume Trash/quarantine | L6 accounting contract |
| AT38 | Demonstrate positive net storage benefit after JUALM overhead & regen costs | L6 13-metric net benefit proof |
