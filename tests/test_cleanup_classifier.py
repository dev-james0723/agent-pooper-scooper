"""Tests for pinned MIT agent-cleanup discovery-only classifier adapter (A02, A11)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper import cleanup_classifier


OLD = time.time() - 60 * 86400


class CleanupClassifierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aps-cleanup-cls-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.dev = self.tmp / "dev"
        self.dev.mkdir()
        self.env = dict(
            os.environ,
            HOME=str(self.home),
            XDG_STATE_HOME=str(self.tmp / "state"),
            AGENT_CLEANUP_NO_GH="1",
            GIT_CONFIG_NOSYSTEM="1",
        )
        for key, val in (
            ("GIT_AUTHOR_NAME", "t"),
            ("GIT_AUTHOR_EMAIL", "t@users.noreply.github.com"),
            ("GIT_COMMITTER_NAME", "t"),
            ("GIT_COMMITTER_EMAIL", "t@users.noreply.github.com"),
        ):
            self.env[key] = val
        self.origin = self.tmp / "origin.git"
        self._sh("git", "init", "-q", "--bare", "-b", "main", str(self.origin))
        self.repo = self.dev / "app"
        self._sh("git", "clone", "-q", str(self.origin), str(self.repo))
        self._commit(self.repo, "README.md", "hello\n")
        self._git("push", "-q", "-u", "origin", "main")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _sh(self, *args, cwd=None):
        return subprocess.run(
            args, cwd=cwd, env=self.env, check=True, capture_output=True, text=True
        ).stdout

    def _git(self, *args, cwd=None, env=None):
        return subprocess.run(
            ["git", "-C", str(cwd or self.repo), *args],
            env=env or self.env,
            check=True,
            capture_output=True,
            text=True,
        ).stdout

    def _commit(self, where: Path, name: str, text: str, old: bool = False):
        (where / name).write_text(text)
        env = dict(self.env)
        if old:
            stamp = f"@{int(OLD)} +0000"
            for key in ("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE"):
                env[key] = stamp
        self._git("add", name, cwd=where, env=env)
        self._git("commit", "-q", "-m", f"add {name}", cwd=where, env=env)

    def _age(self, path: Path):
        idx = self._git("rev-parse", "--path-format=absolute", "--git-path", "index", cwd=path).strip()
        for p in [Path(idx), *path.rglob("*"), path]:
            os.utime(p, (OLD, OLD), follow_symlinks=False)

    def test_vendor_manifest_and_pinned_mit_integrity(self):
        info = cleanup_classifier.verify_vendor_integrity()
        self.assertTrue(info["verified"])
        self.assertEqual(info["upstream_commit"], "8f8d610937d0af4d603cfb589470fc48b59fc5bc")
        self.assertEqual(info["license"], "MIT")
        self.assertEqual(info["mode"], "discovery-only")
        self.assertFalse(info["cleanup_authorized"])

    def test_scan_fixture_classifies_legacy_worktrees_and_archives_without_mutation(self):
        merged_wt = self.dev / "app-merged"
        self._git("worktree", "add", "-q", "-b", "feat-merged", str(merged_wt))
        self._commit(merged_wt, "feat.txt", "merged work\n", old=True)
        self._git("merge", "--squash", "feat-merged")
        self._git("commit", "-q", "-m", "squash feat-merged")
        self._git("push", "-q", "origin", "main")
        self._age(merged_wt)

        dirty_wt = self.dev / "app-dirty"
        self._git("worktree", "add", "-q", "-b", "feat-dirty", str(dirty_wt))
        (dirty_wt / "untracked.txt").write_text("do not delete\n")

        self._git("branch", "fresh-branch")

        archive = self.dev / "legacy-bundle.tar.gz"
        archive.write_bytes(b"archive-bytes" * 200)
        backup = self.dev / "app.backup-20260101"
        backup.mkdir()
        (backup / "data.txt").write_text("important\n")
        for p in (archive, backup / "data.txt", backup):
            os.utime(p, (OLD, OLD))

        report = cleanup_classifier.scan_legacy_candidates(
            roots=[str(self.dev)],
            stale_days=14,
            min_size=0,
            categories=("git", "artifacts", "archives"),
            cwds=[],
        )
        self.assertEqual(report["status"], "COMPLETED_READ_ONLY")
        self.assertFalse(report["cleanup_authorized"])
        by_target = {(c["kind"], Path(c["path"]).name if c["path"] else c.get("branch")): c for c in report["candidates"]}

        merged_entry = by_target[("worktree", "app-merged")]
        self.assertEqual(merged_entry["upstream_class"], "REMOVE")
        self.assertEqual(merged_entry["jualm_decision"], "CANDIDATE_REVIEW_ONLY")
        self.assertFalse(merged_entry["auto_delete_eligible"])

        dirty_entry = by_target[("worktree", "app-dirty")]
        self.assertEqual(dirty_entry["upstream_class"], "NEEDS-DECISION")
        self.assertEqual(dirty_entry["jualm_decision"], "KEEP")
        self.assertFalse(dirty_entry["auto_delete_eligible"])

        fresh_entry = by_target[("branch", "fresh-branch")]
        self.assertEqual(fresh_entry["jualm_decision"], "KEEP")

        arch_entry = by_target[("archive", "legacy-bundle.tar.gz")]
        self.assertEqual(arch_entry["jualm_decision"], "KEEP")
        self.assertEqual(arch_entry["review_category"], "legacy_archive_or_backup")

        # Verify zero mutations occurred during scan
        self.assertTrue(merged_wt.exists())
        self.assertTrue((dirty_wt / "untracked.txt").exists())
        self.assertTrue(archive.exists())
        self.assertTrue((backup / "data.txt").exists())

    def test_malformed_unknown_or_stale_plans_fail_closed_to_keep(self):
        now = time.time()
        bad_plans = [
            "not-a-dict",
            {},
            {"version": "9.9.9", "created_ts": now, "items": []},
            {"version": "1.0.0", "created_ts": now - 48 * 3600, "items": []},  # stale > 24h
            {
                "version": "1.0.0",
                "created_ts": now,
                "items": [{"kind": "worktree", "class": "UNKNOWN-CLASS", "path": "/tmp/x", "size": 10, "note": "n"}],
            },
            {
                "version": "1.0.0",
                "created_ts": now,
                "items": [{"kind": "trash", "class": "REMOVE", "path": "/tmp/t", "size": 10, "note": "n"}],
            },
            {
                "version": "1.0.0",
                "created_ts": now,
                "items": [{"kind": "worktree", "class": "REMOVE", "path": "/tmp/x", "size": -5, "note": "n"}],
            },
        ]
        for plan in bad_plans:
            result = cleanup_classifier.classify_scan_plan(plan, now=now)
            self.assertEqual(result["status"], "KEEP_FAIL_CLOSED", msg=f"plan={plan!r}")
            self.assertFalse(result["cleanup_authorized"])
            for cand in result["candidates"]:
                self.assertEqual(cand["jualm_decision"], "KEEP")
                self.assertFalse(cand["auto_delete_eligible"])

    def test_destructive_upstream_entrypoints_are_blocked(self):
        for forbidden in ("apply", "execute", "safe_rmtree", "force", "remote", "trash"):
            with self.assertRaises(cleanup_classifier.ClassifierRefused):
                cleanup_classifier.refuse_mutation(forbidden)
        mod = cleanup_classifier.load_guarded_vendor_module()
        with self.assertRaises(cleanup_classifier.ClassifierRefused):
            mod.cmd_apply(None)
        with self.assertRaises(cleanup_classifier.ClassifierRefused):
            mod.cmd_scan(None)
        with self.assertRaises(cleanup_classifier.ClassifierRefused):
            mod.execute({}, None)
        with self.assertRaises(cleanup_classifier.ClassifierRefused):
            mod.safe_rmtree(self.tmp / "never")


if __name__ == "__main__":
    unittest.main()
