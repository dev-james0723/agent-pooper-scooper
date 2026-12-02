"""Tests for canonical offline Local CI policy and workflow_dispatch-only GitHub workflow."""
from __future__ import annotations

from pathlib import Path
import io
import subprocess
import sys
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

    def test_unit_deadline_is_bounded_before_any_repository_effect(self):
        for timeout in (None, True, 899, 3601, 1800.0):
            with self.subTest(timeout=timeout):
                with mock.patch("subprocess.check_output") as command:
                    with self.assertRaisesRegex(ValueError, "unit_timeout_seconds"):
                        local_ci.run_local_ci(REPO_ROOT, unit_timeout_seconds=timeout)
                    command.assert_not_called()

    def test_timeout_remains_failure_and_preserves_partial_diagnostics(self):
        failure = subprocess.TimeoutExpired(
            ["test-worker"], 900, output=b"partial stdout",
            stderr=b"partial safety-test stderr")
        captured = io.StringIO()
        with mock.patch("subprocess.run", side_effect=failure):
            with mock.patch("sys.stderr", captured):
                with self.assertRaisesRegex(RuntimeError, "step_timed_out:unit_suite:limit_900"):
                    local_ci._run_step("unit_suite", ["test-worker"], cwd=REPO_ROOT, timeout=900)
        diagnostic = captured.getvalue()
        self.assertIn("[LOCAL-CI TIMEOUT]", diagnostic)
        self.assertIn("partial stdout", diagnostic)
        self.assertIn("partial safety-test stderr", diagnostic)

    def test_offline_sdist_to_wheel_places_single_wheel_in_dist_dir(self):
        builder_py = local_ci._find_wheel_builder_python(sys.executable)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            pkg = tmp / "pkg"
            (pkg / "src" / "sample_pkg").mkdir(parents=True)
            (pkg / "src" / "sample_pkg" / "__init__.py").write_text("__version__ = '0.1.0'\n", encoding="utf-8")
            (pkg / "pyproject.toml").write_text(
                '[build-system]\nrequires = ["setuptools>=58", "wheel"]\nbuild-backend = "setuptools.build_meta"\n',
                encoding="utf-8",
            )
            (pkg / "setup.cfg").write_text(
                "[metadata]\nname = sample-pkg\nversion = 0.1.0\n\n"
                "[options]\npackage_dir =\n    = src\npackages = find:\n\n"
                "[options.packages.find]\nwhere = src\n",
                encoding="utf-8",
            )
            (pkg / "setup.py").write_text("from setuptools import setup\nsetup()\n", encoding="utf-8")
            dist_dir = tmp / "dist"
            dist_dir.mkdir(mode=0o700)
            sdist, wheel, steps = local_ci.build_sdist_and_wheel_offline(pkg, dist_dir, builder_py, tmp / "work")
            self.assertEqual(sdist.parent, dist_dir)
            self.assertEqual(wheel.parent, dist_dir)
            self.assertTrue(sdist.name.endswith(".tar.gz"))
            self.assertTrue(wheel.name.endswith(".whl"))
            self.assertEqual([s["name"] for s in steps], ["build_sdist_offline", "build_wheel_from_sdist_offline"])
            self.assertFalse((pkg / "sdist").exists())


if __name__ == "__main__":
    unittest.main()
