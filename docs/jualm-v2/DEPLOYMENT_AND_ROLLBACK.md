# JUALM 2.0 Deployment, Verification & Rollback Guide — Revision 1.1

## 1. Local CI & Offline Wheel Build

Run the canonical offline Local CI pipeline from a clean committed HEAD:

```bash
python3 tools/local_ci.py --repo . --wheel-out /tmp/agent_pooper_scooper-0.4.0-py3-none-any.whl
```

The aggregate Python-suite deadline defaults to 900 seconds. On a slower host,
`--unit-timeout-seconds 1800` allows a longer bounded run (maximum 3600 seconds).
The receipt records the requested deadline and elapsed time; individual test and
operation deadlines are unchanged. A timeout fails the gate and retains partial
diagnostic output.

This verifies:
- `tools/publication_gate.py` (public-repo hygiene, zero secrets/user-paths, noreply commit identities across unpushed commits)
- Complete `unittest` regression, adversarial concurrency, fault-injection, `AT01`–`AT38`, and `PSI-T01`–`PSI-T25` suites
- Case-sensitive APFS planner invariants, offline sdist/wheel build, isolated venv `pip check`, CLI/preview/autopilot smoke tests, and `APSMenuBar` Swift tests

## 2. Migration (`schema_version = 21`) & Release Verification

Before applying schema `v21` tables (`task_lifecycle`, `worktree_binding`, `storage_reservation`, `cache_lease`, `pressure_sample`) or adding `collection_mode` / `policy_rev` to `category_policies`:
1. `PRAGMA integrity_check` verifies source SQLite health (fails closed on corruption).
2. A consistent online backup of `jualm.sqlite3` (+ WAL/SHM if present) is written to `<state_dir>/jualm.sqlite3.pre-v21.bak` (`0600`).
3. Fresh public installs keep automatic category cleanup OFF (`review_only`) until explicit owner opt-in.

## 3. Instant Kill Switch, Policy Pause & Rollback

1. Global pause: `aps jualm pause --state-dir ~/.local/share/agent-pooper-scooper/jualm`
2. Volume pause: `aps jualm policy set-volume-pause --volume-key <vol> --paused --state-dir ~/.local/share/agent-pooper-scooper/jualm`
3. Category lockdown: `aps jualm policy set-category --category <cat> --mode review_only --state-dir ~/.local/share/agent-pooper-scooper/jualm`
4. After a schema-v21 migration, keep global pause enabled and both APS services stopped until rollback is verified. A binary-only downgrade to a pre-v21 release against the migrated database is unsupported because it does not enforce the newer policy and operation state. Prefer forward repair with a v21-compatible release. Restore a verified pre-migration database only through an owner-reviewed, quiesced rollback that preserves the current database and evidence and proves no post-backup claims or effects will be lost; otherwise reconcile before any downgrade. Restore only verified matching entrypoint changes, preserving unrelated settings, then verify database compatibility, policy, the native canary, and the writer boundary before resuming.
5. Reconstructible worktrees retired via cooperative `WorktreeBinding` can be recreated from their external manifest via `aps jualm worktree-retire restore --manifest-path <path>`; files deleted under `recovery_copy_then_delete` restore bit-for-bit via `aps jualm restore-recovery --recovery-id <id>`. Direct `permanent_delete` on disposable scratch/caches cannot be undone via Trash.

## 4. Scoped safety repair

See [SAFETY_REPAIR_NOTES.md](SAFETY_REPAIR_NOTES.md) for the repaired disposal boundaries, opt-in scheduler, and limited-pilot gates. The actual 24-hour and seven-day observation requirements remain open until observed.
