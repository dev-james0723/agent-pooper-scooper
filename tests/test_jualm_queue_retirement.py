"""Queued lifecycle observations cannot authorize worktree removal."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper import jualm, jualm_adapters, jualm_controller


class JualmQueueRetirementTests(unittest.TestCase):
    def test_terminal_events_record_lifecycle_without_authorizing_retirement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aps-queue-retirement-") as temporary:
            root = Path(temporary).resolve()
            broker = jualm.JualmBroker.initialize(str(root / "state"))
            scratch = broker.grant_root(str(root / "scratch"), label="fixture-scratch", is_external=True)
            broker.run_root_canary(scratch["root_id"])
            controller = jualm_controller.StorageTargetController(broker)
            policy = controller.set_category_policy(
                "merged_clean_worktrees", mode="auto_eligible", collection_mode="permanent_delete",
                allowed_roots=[str(root)],
            )

            repo = root / "repo"
            repo.mkdir()
            git_env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

            def git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false",
                     "-c", "user.name=APS Queue Fixture", "-c", "user.email=ci@example.invalid", *args],
                    env=git_env, stdin=subprocess.DEVNULL, capture_output=True, check=True,
                )

            git("init", "-b", "main")
            (repo / "retained.txt").write_text("fixture\n", encoding="utf-8")
            git("add", "retained.txt")
            git("commit", "-m", "queue retirement fixture")

            terminal_events = (
                ("task_complete", "COMPLETED"),
                ("session_end", "COMPLETED"),
                ("abandon_authorized", "ABANDONED_AUTHORIZED"),
            )
            adapter = jualm_adapters.GitWorktreeAdapter
            for kind, state in terminal_events:
                with self.subTest(kind=kind):
                    task_id = f"task-{kind}"
                    session_id = f"session-{kind}"
                    producer_id = "codex-queue-fixture"
                    worktree = root / kind
                    git("worktree", "add", "-b", kind, str(worktree))
                    broker.allocate_task_scratch(
                        task_id=task_id, session_id=session_id, producer_id=producer_id, provider="codex",
                    )
                    binding = adapter.bind_worktree(
                        broker, worktree_path=str(worktree), task_id=task_id, session_id=session_id,
                        policy_rev=policy["policy_rev"],
                    )
                    broker.enqueue_hook_event({
                        "kind": kind,
                        "provider": "codex",
                        "producer_id": producer_id,
                        "task_id": task_id,
                        "session_id": session_id,
                        "open_pr_branches": [],
                        "durable_archival_proof": "unverified-fixture-evidence",
                        "require_known_pr_state": False,
                        "require_remote_ref": False,
                    })
                    with patch.object(
                        adapter, "execute_retirement", side_effect=AssertionError("queued worktree removal is unauthorized"),
                    ) as retire:
                        drained = broker.drain_event_queue()
                        retire.assert_not_called()

                    self.assertEqual(drained["processed_events"], 1)
                    self.assertEqual(drained["worktree_retirements"], [{
                        "worktree_id": binding["worktree_id"],
                        "status": "KEEP_TRUSTED_RETIREMENT_EVIDENCE_REQUIRED",
                        "action_mode": "NONE",
                        "actual_outcome": "RETAINED",
                    }])
                    with broker._tx() as conn:
                        lifecycle = conn.execute(
                            "SELECT terminal_state FROM task_lifecycle WHERE task_id=?", (task_id,),
                        ).fetchone()
                        current = conn.execute(
                            "SELECT state FROM worktree_binding WHERE worktree_id=?", (binding["worktree_id"],),
                        ).fetchone()
                    self.assertEqual(lifecycle["terminal_state"], state)
                    self.assertEqual(current["state"], "BOUND_ACTIVE")
                    self.assertTrue((worktree / "retained.txt").is_file())
