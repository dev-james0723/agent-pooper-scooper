# JUALM 2.0 Product Requirements Document (PRD)

## 1. Objective

Transform JUALM from a managed-scratch in-flight collector into a whole-machine autonomous storage intelligence engine that maximizes safely recoverable physical storage, prevents future waste at its source, and maintains configurable per-volume free-space targets (default 500 GiB on internal SSD) without manual file-by-file intervention.

## 2. Core User Outcomes

1. **Zero Blind Spots**: Discover historical files at arbitrary depth and any individual file size (including small-file clusters) via incremental resumable cursors that survive interruptions without hanging.
2. **Evidence-Based Redundancy Resolution**: Resolve historical unknowns safely by proving exact duplication, verified archive extraction, genuine document supersession, or clean merged Git ancestry — never by age, extension, or AI confidence alone.
3. **Native Subsystem Safety**: Use dedicated native adapters for Git worktrees, duplicate repositories, Colima/Docker, build/dependency caches, archives/installers, and historical agent artifacts.
4. **Closed-Loop Storage Target Enforcement**: Measure physical free space, rank highest net-benefit internal SSD opportunities first, execute authorized batches, verify physical delta, and report exact remaining deficits and protected blockers if the target cannot safely be reached.
5. **Truthful Physical Accounting**: Separate logical bytes, allocated bytes, APFS clone/sparse/snapshot uncertainty, same-volume quarantine (0 B reclaimed), regeneration cost, JUALM self-overhead, and measured free-space delta.
6. **Unified Ecosystem (POD A + POD B)**:
   - **POD A**: Universal agent hooks (`claude`, `codex`, `gemini`, `antigravity`, `ac`, `kynlo`) with real-time `🧹 GC Receipt` delivery and root-cause elimination of `unobserved_unregistered` backlog.
   - **POD B**: Portable public-ready File Room Storage Guardian integration reusing Mac Brain indexing and exposing progressive-disclosure storage controls, worktree/Colima/cache/duplicate views, trends, receipts, and collision-safe restore.

## 3. Non-Negotiable Safety Invariants

- Never execute LLM-generated shell deletes, blanket `rm -rf`, unrestricted `git clean`, `git worktree remove --force`, or indiscriminate `docker volume prune`.
- Never weaken safety gates under critical disk pressure.
- Never delete credentials, keychains, protected memory/conversation databases, active worktrees, unpushed commits, dirty files, unique documents, or cloud-synced/dataless files.
- Keep public product defaults fail-closed (automatic cleanup OFF until explicit opt-in) and strictly separate personal host policies from portable code.
