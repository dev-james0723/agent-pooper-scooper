# JUALM 2.0 Deployment, Verification & Rollback Guide

## 1. Local CI & Offline Wheel Build

Run the canonical offline Local CI pipeline from a clean worktree:

```bash
python3 tools/local_ci.py --repo . --wheel-out /tmp/agent_pooper_scooper-0.4.0-py3-none-any.whl
```

This verifies:
- `tools/publication_gate.py` (public-repo hygiene, zero secrets/user-paths, noreply commit identities)
- Complete `unittest` regression, adversarial, fault-injection, and AT01–AT38 acceptance suites
- Case-sensitive APFS planner invariants
- Offline sdist + wheel build with zero `Requires-Dist`
- Isolated venv install + `pip check` + installed CLI/preview/autopilot smoke tests
- Swift `APSMenuBar` tests

## 2. Release Installation (Side-by-Side Immutable Release)

1. Compute the built wheel SHA-256.
2. Create a new versioned release directory `~/.local/share/agent-pooper-scooper/releases/0.4.0-<short-sha>/` with a fresh isolated venv and offline wheel install (`pip install --no-index --no-deps`).
3. Verify the new binary (`<release>/venv/bin/aps --version` outputs `aps 0.4.0`).
4. Atomically repoint `~/.local/bin/aps` symlink to the new release binary.
5. Update `io.agent-pooper-scooper.autopilot` and `io.agent-pooper-scooper.monitor` LaunchAgent plists atomically and reload via `launchctl bootout` / `launchctl bootstrap`.
6. Upgrade provider hooks (`claude`, `codex`, `gemini`, `antigravity`) using `tools/install_agent_hooks.py` (which creates private backups in `hook-backups/` before CAS atomic replacement).
7. Update `~/.local/share/agent-pooper-scooper/installation.json` receipt.
8. Run `aps jualm status` and `aps jualm accounting` to verify live SQLite v2 migration preserved 100% of existing v1 roots, sessions, artifacts, and receipts.

## 3. Instant Kill Switch & Pause

- Pause all automatic collection immediately:
  ```bash
  aps jualm pause --state-dir ~/.local/share/agent-pooper-scooper/jualm
  ```
- Pause a single volume:
  ```bash
  aps jualm policy set-volume-pause --volume-id <vol> --paused --state-dir ~/.local/share/agent-pooper-scooper/jualm
  ```
- Disable a single category policy:
  ```bash
  aps jualm policy set-category --category merged_clean_worktrees --mode review_only --state-dir ~/.local/share/agent-pooper-scooper/jualm
  ```

## 4. Rollback Procedure

Because every release lives in its own immutable directory under `~/.local/share/agent-pooper-scooper/releases/<tag>/` and SQLite v2 schema additions are strictly additive:

1. Pause JUALM: `aps jualm pause --state-dir ~/.local/share/agent-pooper-scooper/jualm`.
2. Repoint `~/.local/bin/aps` symlink back to the prior release (`releases/<prior-tag>/venv/bin/aps`).
3. Restore LaunchAgent plists to the prior release executable and re-bootstrap via `launchctl`.
4. Restore provider hook backups from `~/.local/share/agent-pooper-scooper/hook-backups/` if needed.
5. Restore any quarantined/staged artifacts via `aps jualm restore --artifact-id <id>` or off-volume recovery records.
