"""Tests for canonical offline Local CI policy and workflow_dispatch-only GitHub workflow."""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from tools import local_ci, publication_gate

REPO_ROOT = Path(__file__).resolve().parents[1]


class LocalCiPolicyTests(unittest.TestCase):
    def test_github_workflow_is_manual_workflow_dispatch_only(self):
        workflow = publication_gate.parse_workflow((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text())
        self.assertEqual(list(workflow["on"]), ["workflow_dispatch"])

    def test_local_ci_refuses_dirty_worktree_before_executing_steps(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "dirty.txt").write_text("untracked\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "dirty_worktree_refused_for_local_ci"):
                with mock.patch("subprocess.check_output", side_effect=["0" * 40 + "\n", "?? dirty.txt\n"]):
                    local_ci.run_local_ci(root)


if __name__ == "__main__":
    unittest.main()
