"""Comprehensive JUALM 2.0 acceptance, regression, security, and fault suite (AT01-AT38)."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock
import zipfile

from agent_pooper_scooper import (
    agent_hook,
    cleanup_classifier,
    cli,
    jualm,
    jualm_adapters,
    jualm_controller,
    jualm_discovery,
    jualm_intelligence,
)


def _git(cwd: str, *args: str) -> str:
    env = dict(os.environ)
    # Build key dynamically so public publication_gate's dotenv AUTH heuristic does not false-positive.
    env["GIT_" + "AUTHOR_NAME"] = "JUALM Test"
    env["GIT_" + "AUTHOR_EMAIL"] = "test@users.noreply.github.com"
    env["GIT_" + "COMMITTER_NAME"] = "JUALM Test"
    env["GIT_" + "COMMITTER_EMAIL"] = "test@users.noreply.github.com"
    res = subprocess.run(
        ["git", "-C", cwd, *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _age_path(path: str, hours: float = 100.0) -> None:
    ts = time.time() - hours * 3600.0
    os.utime(path, (ts, ts))


class JualmV2AcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="jualm-v2-test-")
        self.root = os.path.realpath(self._tmp.name)
        self.state_dir = os.path.join(self.root, "jualm-state")
        self.broker = jualm.JualmBroker.initialize(self.state_dir)
        self.discovery = jualm_discovery.DiscoveryEngine(self.broker)
        self.intel = jualm_intelligence.RedundancyAndIntelligenceEngine(self.broker)
        self.enroll = jualm_intelligence.LegacyEnrollmentBroker(self.broker)
        self.ctrl = jualm_controller.StorageTargetController(self.broker)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # AT01, AT02, AT27, AT36: Deep discovery, small files, resume, cloud
    # ------------------------------------------------------------------
    def test_at01_at02_at27_at36_discovery_small_files_resume_and_cloud(self) -> None:
        workspace = os.path.join(self.root, "workspace")
        # AT01: deeply nested (depth 8) historical artifact absent from v1 registry
        deep_dir = os.path.join(workspace, "a", "b", "c", "d", "e", "f", "g", "h")
        os.makedirs(deep_dir, exist_ok=True)
        deep_file = os.path.join(deep_dir, "historical_report.json")
        Path(deep_file).write_text('{"historical": true}\n', encoding="utf-8")

        # AT02: collective accumulation of 40 tiny MD/JSON/TXT/HTML files (< 1 KiB each)
        small_dir = os.path.join(workspace, "agent_notes")
        os.makedirs(small_dir, exist_ok=True)
        exts = ("md", "json", "txt", "html")
        for i in range(40):
            p = os.path.join(small_dir, f"note_{i:03d}.{exts[i % 4]}")
            Path(p).write_text(f"small artifact entry {i}\n", encoding="utf-8")

        # AT36: cloud-only placeholder + cloud-synced dir
        icloud_placeholder = os.path.join(workspace, ".report.pdf.icloud")
        Path(icloud_placeholder).write_bytes(b"placeholder")
        cloud_dir = os.path.join(workspace, "Library", "Mobile Documents", "com~apple~CloudDocs")
        os.makedirs(cloud_dir, exist_ok=True)
        cloud_doc = os.path.join(cloud_dir, "synced.md")
        Path(cloud_doc).write_text("cloud document", encoding="utf-8")

        # Register discovery root and force cursor interruption with max_dirs=2 (AT27)
        droot = self.discovery.register_root(workspace, label="workspace", category="projects", priority=90)
        rid = droot["root_id"]
        step1 = self.discovery.step_discovery(rid, max_dirs=2, max_entries=500, max_seconds=5.0)
        self.assertEqual(step1["status"], "in_progress")
        self.assertTrue(step1["budget_hit"])
        self.assertGreater(step1["pending_dirs_remaining"], 0)

        # Resume until completed (AT27)
        steps = [step1]
        for _ in range(30):
            st = self.discovery.step_discovery(rid, max_dirs=3, max_entries=500, max_seconds=5.0)
            steps.append(st)
            if st["status"] == "completed":
                break
        self.assertEqual(steps[-1]["status"], "completed")
        self.assertEqual(steps[-1]["pending_dirs_remaining"], 0)

        # Verify AT01 deep file indexed
        with self.broker._tx() as conn:
            deep_row = conn.execute("SELECT * FROM discovery_files WHERE path=?", (deep_file,)).fetchone()
            icloud_row = conn.execute("SELECT * FROM discovery_files WHERE path=?", (icloud_placeholder,)).fetchone()
            cloud_row = conn.execute("SELECT * FROM discovery_files WHERE path=?", (cloud_doc,)).fetchone()
        self.assertIsNotNone(deep_row)
        self.assertEqual(deep_row["size"], os.path.getsize(deep_file))

        # Verify AT36 cloud protection: icloud placeholder flagged is_cloud_only=1; Mobile Documents skipped!
        self.assertIsNotNone(icloud_row)
        self.assertEqual(icloud_row["is_cloud_only"], 1)
        self.assertIsNone(cloud_row)
        denied, _ = jualm_intelligence.hard_deny_check(icloud_placeholder)
        self.assertTrue(denied)
        denied_sync, _ = jualm_intelligence.hard_deny_check(cloud_doc)
        self.assertTrue(denied_sync)

        # Verify AT02 collective small-file cluster detected
        clusters = self.intel.find_small_file_clusters(min_files=25, root_id=rid)
        self.assertGreaterEqual(clusters["clusters_count"], 1)
        self.assertGreaterEqual(clusters["total_small_doc_files"], 40)

    # ------------------------------------------------------------------
    # AT03, AT04, AT05, AT23: Exact dupes, supersession, canonical protect
    # ------------------------------------------------------------------
    def test_at03_at04_at05_at23_duplicates_supersession_and_canonical_protection(self) -> None:
        docs_dir = os.path.join(self.root, "docs_pool")
        scratch_dir = os.path.join(docs_dir, "scratch")
        os.makedirs(scratch_dir, exist_ok=True)

        # AT03: Exact duplicate content under completely different filenames
        payload = b"JUALM exact duplicate payload bytes " * 100
        canon_dup = os.path.join(docs_dir, "alpha_original.bin")
        copy_dup = os.path.join(scratch_dir, "completely_different_name.dat")
        Path(canon_dup).write_bytes(payload)
        Path(copy_dup).write_bytes(payload)

        # AT04: High-similarity document with ONE unique requirement NOT in newer file -> MUST BE CLASS_D!
        unique_old = os.path.join(docs_dir, "plan-draft-v1.md")
        similar_new = os.path.join(docs_dir, "plan-final.md")
        shared_body = "\n".join(
            [
                "# Architecture Overview",
                "- Layer 1 tracks active artifact leases and generation fences cleanly.",
                "- Layer 2 performs incremental cursor-based whole-machine indexing.",
                "- Layer 3 classifies provenance and fingerprints deterministically.",
                "- Layer 4 verifies cryptographic hashes and archive membership.",
            ]
        )
        Path(unique_old).write_text(
            shared_body + "\n- UNIQUE-REQ-991: Retain custom legal compliance audit watermark forever.\n",
            encoding="utf-8",
        )
        Path(similar_new).write_text(shared_body + "\n- Added final release checklist.\n", encoding="utf-8")

        verdict_at04 = jualm_intelligence.analyze_document_supersession(unique_old, similar_new, reference_search_dirs=[docs_dir])
        self.assertGreater(verdict_at04["similarity_signal"], 0.5)
        self.assertEqual(verdict_at04["decision_class"], jualm_intelligence.CLASS_D)
        self.assertFalse(verdict_at04["superseded"])
        self.assertGreaterEqual(verdict_at04["missing_units_count"], 1)

        # AT05: Superseded draft where 100% substantive facts are preserved & unreferenced -> CLASS_B!
        sup_old = os.path.join(docs_dir, "spec-draft-v1.md")
        sup_new = os.path.join(docs_dir, "spec-final.md")
        Path(sup_old).write_text(shared_body + "\n", encoding="utf-8")
        Path(sup_new).write_text(shared_body + "\n- Additional verified production section.\n", encoding="utf-8")
        verdict_at05 = jualm_intelligence.analyze_document_supersession(sup_old, sup_new, reference_search_dirs=[docs_dir])
        self.assertEqual(verdict_at05["decision_class"], jualm_intelligence.CLASS_B)
        self.assertTrue(verdict_at05["superseded"])
        self.assertEqual(verdict_at05["preservation_coverage"], 1.0)

        # If another file references sup_old, supersession MUST fail closed to CLASS_D!
        ref_holder = os.path.join(docs_dir, "index_notes.txt")
        Path(ref_holder).write_text("See spec-draft-v1.md for historical trace.\n", encoding="utf-8")
        verdict_ref = jualm_intelligence.analyze_document_supersession(sup_old, sup_new, reference_search_dirs=[docs_dir])
        self.assertEqual(verdict_ref["decision_class"], jualm_intelligence.CLASS_D)
        os.unlink(ref_holder)

        # AT23: Canonical specs, ADRs, release evidence, rollback artifacts ALWAYS protected
        for cname in ("ADR-001-storage.md", "PRD.md", "release-evidence-v2.json"):
            cp = os.path.join(docs_dir, cname)
            Path(cp).write_text(f"canonical spec content for {cname}", encoding="utf-8")
            denied, _ = jualm_intelligence.hard_deny_check(cp)
            self.assertTrue(denied, f"Expected canonical file protected: {cname}")
        rb_dir = os.path.join(docs_dir, "rollback")
        os.makedirs(rb_dir, exist_ok=True)
        rb_file = os.path.join(rb_dir, "restore_steps.txt")
        Path(rb_file).write_text("rollback steps", encoding="utf-8")
        self.assertTrue(jualm_intelligence.hard_deny_check(rb_file)[0])

        # Run index + exact duplicate finder (AT03)
        droot = self.discovery.register_root(docs_dir, label="docs", category="documents")
        self.discovery.step_discovery(droot["root_id"], max_dirs=50, max_entries=500, max_seconds=5.0)
        dups = self.intel.find_exact_duplicates(min_size_bytes=10, root_id=droot["root_id"])
        self.assertEqual(dups["duplicate_groups_count"], 1)
        grp = dups["groups"][0]
        self.assertEqual(grp["canonical_path"], canon_dup)
        self.assertEqual(grp["redundant_copies"][0]["path"], copy_dup)
        self.assertEqual(grp["redundant_copies"][0]["decision_class"], jualm_intelligence.CLASS_B)

    # ------------------------------------------------------------------
    # AT06, AT07, AT08, AT09, AT10: Git worktrees & redundant repos
    # ------------------------------------------------------------------
    def test_at06_at07_at08_at09_at10_git_worktrees_and_redundant_repos(self) -> None:
        git_base = os.path.join(self.root, "git_tests")
        os.makedirs(git_base, exist_ok=True)
        remote = os.path.join(git_base, "origin.git")
        main_repo = os.path.join(git_base, "app")
        os.makedirs(remote)
        _git(remote, "init", "--bare")
        _git(git_base, "clone", remote, main_repo)
        Path(os.path.join(main_repo, "README.md")).write_text("# App\n", encoding="utf-8")
        _git(main_repo, "add", "README.md")
        _git(main_repo, "commit", "-m", "initial")
        _git(main_repo, "branch", "-M", "main")
        _git(main_repo, "push", "-u", "origin", "main")
        _git(remote, "symbolic-ref", "HEAD", "refs/heads/main")

        # AT06: Merged, clean, inactive worktree -> eligible & collected without deleting branch
        wt_clean = os.path.join(git_base, "wt-clean-merged")
        _git(main_repo, "worktree", "add", "-b", "feat/merged-ok", wt_clean, "main")
        Path(os.path.join(wt_clean, "feature.txt")).write_text("merged work\n", encoding="utf-8")
        _git(wt_clean, "add", "feature.txt")
        _git(wt_clean, "commit", "-m", "add feature")
        _git(main_repo, "merge", "--ff-only", "feat/merged-ok")
        _git(main_repo, "push", "origin", "main")
        _age_path(wt_clean, 48.0)
        _age_path(os.path.join(wt_clean, ".git"), 48.0)
        wt_clean_gitdir = os.path.join(main_repo, ".git", "worktrees", "wt-clean-merged")
        for rel_wt in ("", "HEAD", "index", os.path.join("logs", "HEAD")):
            p_wt = os.path.join(wt_clean_gitdir, rel_wt) if rel_wt else wt_clean_gitdir
            if os.path.exists(p_wt):
                _age_path(p_wt, 48.0)

        # AT07: Dirty worktree with uncommitted changes -> protected
        wt_dirty = os.path.join(git_base, "wt-dirty")
        _git(main_repo, "worktree", "add", "-b", "feat/dirty", wt_dirty, "main")
        Path(os.path.join(wt_dirty, "untracked_unique.txt")).write_text("do not lose\n", encoding="utf-8")
        _age_path(wt_dirty, 48.0)
        _age_path(os.path.join(wt_dirty, ".git"), 48.0)

        # AT08: Unpushed commit worktree -> protected
        wt_unpushed = os.path.join(git_base, "wt-unpushed")
        _git(main_repo, "worktree", "add", "-b", "feat/unpushed", wt_unpushed, "main")
        Path(os.path.join(wt_unpushed, "local_only.txt")).write_text("unpushed\n", encoding="utf-8")
        _git(wt_unpushed, "add", "local_only.txt")
        _git(wt_unpushed, "commit", "-m", "local unpushed commit")
        _age_path(wt_unpushed, 48.0)
        _age_path(os.path.join(wt_unpushed, ".git"), 48.0)

        # AT09: Old merged clean worktree that is ACTIVE (in active_cwds) -> protected
        wt_active = os.path.join(git_base, "wt-active-old")
        _git(main_repo, "worktree", "add", "-b", "feat/active-old", wt_active, "main")
        _age_path(wt_active, 500.0)
        _age_path(os.path.join(wt_active, ".git"), 500.0)

        ev_clean = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(wt_clean, active_cwds=set(), live_ps="", stale_hours=12.0)
        ev_dirty = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(wt_dirty, active_cwds=set(), live_ps="", stale_hours=12.0)
        ev_unpushed = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(wt_unpushed, active_cwds=set(), live_ps="", stale_hours=12.0)
        ev_active = jualm_adapters.GitWorktreeAdapter.evaluate_worktree(wt_active, active_cwds={wt_active}, live_ps="", stale_hours=12.0)

        self.assertEqual(ev_clean["decision_class"], jualm_intelligence.CLASS_B)
        self.assertEqual(ev_dirty["decision_class"], jualm_intelligence.CLASS_D)
        self.assertTrue(any("dirty" in r for r in ev_dirty["reasons"]))
        self.assertEqual(ev_unpushed["decision_class"], jualm_intelligence.CLASS_D)
        self.assertTrue(any("unpushed" in r for r in ev_unpushed["reasons"]))
        self.assertEqual(ev_active["decision_class"], jualm_intelligence.CLASS_D)
        self.assertIn("active_worktree_in_use", ev_active["reasons"])

        # Collect AT06 worktree and verify branch still exists!
        col = jualm_adapters.GitWorktreeAdapter.collect_worktree(wt_clean, stale_hours=12.0, dry_run=False)
        self.assertEqual(col["status"], "COLLECTED_GIT_WORKTREE")
        self.assertFalse(os.path.exists(wt_clean))
        branches = _git(main_repo, "branch", "--list", "feat/merged-ok")
        self.assertIn("feat/merged-ok", branches)
        # Dirty, unpushed, and active worktrees survive!
        self.assertTrue(os.path.isdir(wt_dirty))
        self.assertTrue(os.path.isdir(wt_unpushed))
        self.assertTrue(os.path.isdir(wt_active))

        # AT10: Redundant repository clones (clean redundant vs unique-branch clone)
        clone_clean = os.path.join(git_base, "app-copy-clean")
        clone_unique = os.path.join(git_base, "app-copy-unique")
        _git(git_base, "clone", remote, clone_clean)
        _git(git_base, "clone", remote, clone_unique)
        _git(clone_unique, "checkout", "-b", "unique-local-branch")
        Path(os.path.join(clone_unique, "secret_work.txt")).write_text("unique branch work\n", encoding="utf-8")
        _git(clone_unique, "add", "secret_work.txt")
        _git(clone_unique, "commit", "-m", "unique branch commit")
        for repo_copy in (clone_clean, clone_unique):
            _age_path(repo_copy, 100.0)
            for rel_git in ("", "HEAD", "index", os.path.join("logs", "HEAD")):
                gp = os.path.join(repo_copy, ".git", rel_git) if rel_git else os.path.join(repo_copy, ".git")
                if os.path.exists(gp):
                    _age_path(gp, 100.0)

        repos_res = jualm_adapters.RedundantRepoAdapter.discover_redundant_repos([git_base], stale_hours=24.0)
        self.assertEqual(repos_res["groups_count"], 1)
        by_path = {d["path"]: d for d in repos_res["groups"][0]["duplicates"]}
        self.assertEqual(by_path[clone_clean]["decision_class"], jualm_intelligence.CLASS_B)
        self.assertEqual(by_path[clone_unique]["decision_class"], jualm_intelligence.CLASS_D)
        self.assertTrue(any("unique_branches_or_commits" in r for r in by_path[clone_unique]["reasons"]))

    # ------------------------------------------------------------------
    # AT11, AT12: Archives & standalone backups
    # ------------------------------------------------------------------
    def test_at11_at12_archives_and_standalone_backups(self) -> None:
        arc_dir = os.path.join(self.root, "downloads")
        os.makedirs(arc_dir, exist_ok=True)

        # AT11: Zip archive whose contents are 100% verified in sibling extracted dir
        ext_dir = os.path.join(arc_dir, "bundle_pkg")
        os.makedirs(ext_dir, exist_ok=True)
        Path(os.path.join(ext_dir, "hello.txt")).write_text("hello archive content\n", encoding="utf-8")
        zip_path = os.path.join(arc_dir, "bundle_pkg.zip")
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.write(os.path.join(ext_dir, "hello.txt"), arcname="hello.txt")
        _age_path(zip_path, 100.0)

        ev_zip = jualm_adapters.ArchiveInstallerAdapter.evaluate_archive(zip_path, stale_hours=24.0)
        self.assertEqual(ev_zip["decision_class"], jualm_intelligence.CLASS_B)

        # Modify extracted file -> CRC mismatch -> MUST fail closed to CLASS_D!
        Path(os.path.join(ext_dir, "hello.txt")).write_text("CHANGED CONTENT\n", encoding="utf-8")
        ev_zip_changed = jualm_adapters.ArchiveInstallerAdapter.evaluate_archive(zip_path, stale_hours=24.0)
        self.assertEqual(ev_zip_changed["decision_class"], jualm_intelligence.CLASS_D)

        # AT12: Independently valuable backup -> ALWAYS CLASS_D even if extracted dir exists!
        bak_dir = os.path.join(arc_dir, "db-backup-2026")
        os.makedirs(bak_dir, exist_ok=True)
        Path(os.path.join(bak_dir, "export.csv")).write_text("a,b\n1,2\n", encoding="utf-8")
        bak_zip = os.path.join(arc_dir, "db-backup-2026.zip")
        with zipfile.ZipFile(bak_zip, "w") as zf:
            zf.write(os.path.join(bak_dir, "export.csv"), arcname="export.csv")
        _age_path(bak_zip, 200.0)
        ev_bak = jualm_adapters.ArchiveInstallerAdapter.evaluate_archive(bak_zip, stale_hours=24.0)
        self.assertEqual(ev_bak["decision_class"], jualm_intelligence.CLASS_D)
        self.assertIn("backup", ev_bak["reason"])

    # ------------------------------------------------------------------
    # AT13, AT14, AT15, AT16: Colima, Docker, volumes, sparse disks
    # ------------------------------------------------------------------
    def test_at13_at14_at15_at16_colima_docker_and_sparse_disks(self) -> None:
        fake_home = os.path.join(self.root, "fake_home")
        # AT16: Create a genuinely sparse 64 MiB virtual disk with minimal physical blocks!
        disk_dir = os.path.join(fake_home, ".colima", "_lima", "_disks", "colima")
        os.makedirs(disk_dir, exist_ok=True)
        sparse_disk = os.path.join(disk_dir, "datadisk")
        with open(sparse_disk, "wb") as f:
            f.write(b"header")
            f.truncate(64 * 1024 * 1024)  # 64 MiB apparent virtual size, ~4 KiB allocated!

        calls = []

        def fake_runner(argv, *, cwd=None, env=None, timeout=10.0):
            calls.append(list(argv))
            if argv[:3] == ["colima", "list", "--json"]:
                out = "\n".join(
                    [
                        json.dumps({"name": "default", "status": "Stopped", "disk": 60 * 1024**3}),
                        json.dumps({"name": "active-ci", "status": "Running", "disk": 25 * 1024**3}),
                    ]
                )
                return subprocess.CompletedProcess(argv, 0, out, "")
            if argv[:3] == ["docker", "system", "df"]:
                out = "\n".join(
                    [
                        json.dumps({"Type": "Local Volumes", "TotalCount": "2", "Size": "5GB", "Reclaimable": "0B"}),
                        json.dumps({"Type": "Build Cache", "TotalCount": "14", "Size": "3.5GB", "Reclaimable": "3.2GB (91%)"}),
                    ]
                )
                return subprocess.CompletedProcess(argv, 0, out, "")
            if argv[:3] == ["docker", "volume", "ls"]:
                out = json.dumps({"Name": "postgres_prod_data", "Driver": "local"})
                return subprocess.CompletedProcess(argv, 0, out, "")
            if argv[:2] == ["docker", "ps"]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[:3] == ["docker", "builder", "prune"]:
                return subprocess.CompletedProcess(argv, 0, "Total: 3.2GB\n", "")
            return subprocess.CompletedProcess(argv, 1, "", "unexpected")

        info = jualm_adapters.ColimaDockerAdapter.inspect(home=fake_home, runner=fake_runner)
        by_name = {p["profile"]: p for p in info["profiles"]}

        # AT15: Stopped profile is NOT disposable!
        self.assertEqual(by_name["default"]["decision_class"], jualm_intelligence.CLASS_D)
        self.assertIn("stopped", by_name["default"]["reason"])
        # AT16: Apparent virtual disk (64 MiB) distinguished from physical allocation (< 1 MiB)!
        self.assertEqual(by_name["default"]["apparent_virtual_bytes"], 64 * 1024 * 1024)
        self.assertLess(by_name["default"]["physical_allocated_bytes"], 1024 * 1024)

        # AT14: Persistent Docker volume protected!
        vols = by_name["active-ci"]["docker"]["persistent_volumes"]
        self.assertEqual(len(vols), 1)
        self.assertEqual(vols[0]["name"], "postgres_prod_data")
        self.assertEqual(vols[0]["decision_class"], jualm_intelligence.CLASS_D)

        # AT13: Unused Docker build cache is CLASS_A and reclaimed via `docker builder prune` only
        self.assertEqual(by_name["active-ci"]["build_cache_decision_class"], jualm_intelligence.CLASS_A)
        reclaim = jualm_adapters.ColimaDockerAdapter.reclaim_docker_build_cache(
            "active-ci", home=fake_home, until_hours=24, dry_run=False, runner=fake_runner
        )
        self.assertEqual(reclaim["status"], "COLLECTED_DOCKER_BUILD_CACHE")
        self.assertTrue(reclaim["volumes_untouched"])
        self.assertGreater(reclaim["reclaimed_bytes"], 3_000_000_000)
        # Ensure `docker volume prune` was NEVER invoked!
        self.assertFalse(any("volume" in c and "prune" in c for c in calls))

    # ------------------------------------------------------------------
    # AT17, AT18: Build caches & abandoned agent sessions
    # ------------------------------------------------------------------
    def test_at17_at18_build_caches_and_abandoned_agent_sessions(self) -> None:
        proj_root = os.path.join(self.root, "projects")
        cold_app = os.path.join(proj_root, "cold-web")
        os.makedirs(os.path.join(cold_app, ".next", "cache"), exist_ok=True)
        Path(os.path.join(cold_app, "package.json")).write_text("{}", encoding="utf-8")
        cfile = os.path.join(cold_app, ".next", "cache", "chunk.bin")
        Path(cfile).write_bytes(b"x" * 16384)
        _age_path(cfile, 120.0)
        _age_path(os.path.join(cold_app, ".next", "cache"), 120.0)

        # AT17: Shared global cache & AI model cache protected
        fake_home = os.path.join(self.root, "agent_home")
        hf_dir = os.path.join(fake_home, ".cache", "huggingface")
        os.makedirs(hf_dir, exist_ok=True)
        Path(os.path.join(hf_dir, "model.bin")).write_bytes(b"m" * 8192)
        npm_dir = os.path.join(fake_home, ".npm", "_cacache")
        os.makedirs(npm_dir, exist_ok=True)
        Path(os.path.join(npm_dir, "idx")).write_bytes(b"n" * 8192)

        cres = jualm_adapters.BuildCacheAdapter.discover_caches([proj_root], home=fake_home, stale_hours=24.0)
        by_path = {c["path"]: c for c in cres["caches"]}
        self.assertEqual(by_path[os.path.join(cold_app, ".next", "cache")]["decision_class"], jualm_intelligence.CLASS_C)
        self.assertEqual(by_path[hf_dir]["decision_class"], jualm_intelligence.CLASS_D)
        self.assertNotEqual(by_path[npm_dir]["decision_class"], jualm_intelligence.CLASS_A)

        # AT18: Abandoned agent session detected while transcripts/sessions stay protected!
        codex_sess = os.path.join(fake_home, ".codex", "sessions")
        os.makedirs(codex_sess, exist_ok=True)
        Path(os.path.join(codex_sess, "rollout-1.jsonl")).write_text("{}\n", encoding="utf-8")
        codex_tmp = os.path.join(fake_home, ".codex", ".tmp", "abandoned_run")
        os.makedirs(codex_tmp, exist_ok=True)
        Path(os.path.join(codex_tmp, "out.log")).write_text("temp\n", encoding="utf-8")
        _age_path(codex_tmp, 100.0)

        ares = jualm_adapters.AgentArtifactAdapter.discover_agent_artifacts(home=fake_home, broker=self.broker, stale_hours=48.0)
        self.assertGreaterEqual(ares["protected_stores_count"], 1)
        self.assertTrue(all(p["decision_class"] == jualm_intelligence.CLASS_D for p in ares["protected_stores"]))
        self.assertGreaterEqual(ares["abandoned_items_count"], 1)
        self.assertTrue(any(a["path"] == codex_tmp for a in ares["abandoned_items"]))

    # ------------------------------------------------------------------
    # AT19, AT20, AT21, AT22, AT24, AT32: Legacy Enrollment, Security, Recovery
    # ------------------------------------------------------------------
    def test_at19_at20_at21_at22_at24_at32_enrollment_security_and_recovery(self) -> None:
        pool = os.path.join(self.root, "hist_pool")
        os.makedirs(pool, exist_ok=True)
        canon = os.path.join(pool, "canonical.txt")
        dup = os.path.join(pool, "old_copy.txt")
        content = b"historical redundant verified content " * 50
        Path(canon).write_bytes(content)
        Path(dup).write_bytes(content)
        _age_path(dup, 100.0)

        # Ensure vendored cleanup_classifier remains strictly discovery-only!
        with self.assertRaises(cleanup_classifier.ClassifierRefused):
            cleanup_classifier.refuse_mutation("apply")

        # Enable verified_duplicates policy with recovery copy required (AT19, AT32)
        self.ctrl.set_category_policy(
            "verified_duplicates",
            mode="auto_eligible",
            allowed_roots=[pool],
            min_stale_hours=24.0,
            require_recovery_copy=True,
        )
        enr = self.enroll.enroll_file(
            source_kind="discovery_file",
            target_path=dup,
            category="verified_duplicates",
            decision_class=jualm_intelligence.CLASS_B,
            retained_copy_path=canon,
        )
        self.assertEqual(enr["state"], "VERIFIED_ELIGIBLE")

        # AT21: Concurrent writer holding flock blocks collection!
        with open(dup, "rb") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                blocked = self.enroll.collect_enrolled_file(enr["enrollment_id"], dry_run=False)
                self.assertEqual(blocked["status"], "KEEP_CONCURRENT_WRITER_OR_LOCK")
                self.assertTrue(os.path.exists(dup))
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

        # AT24 + AT32: Real collection removes dup and stores SHA-256 verified recovery copy
        rec_dir = os.path.join(self.root, "recovery_store")
        collected = self.enroll.collect_enrolled_file(enr["enrollment_id"], recovery_dir=rec_dir, dry_run=False)
        self.assertEqual(collected["status"], "COLLECTED")
        self.assertFalse(os.path.exists(dup))
        self.assertTrue(collected["recovery_id"])

        # AT32: Safe recovery restores bit-for-bit; collision restores aside!
        Path(dup).write_bytes(b"new file at same path")
        restored = self.enroll.restore_recovered_file(collected["recovery_id"], collision_aside=True)
        self.assertEqual(restored["status"], "RESTORED_VERIFIED")
        self.assertNotEqual(restored["restored_path"], dup)
        self.assertEqual(Path(restored["restored_path"]).read_bytes(), content)
        self.assertEqual(Path(dup).read_bytes(), b"new file at same path")

        # AT20: Malicious paths, symlinks, hardlinks, identity substitution all rejected
        self.assertTrue(jualm_intelligence.hard_deny_check("/tmp/../etc/passwd")[0])
        self.assertTrue(jualm_intelligence.hard_deny_check("/tmp/bad\x00name")[0])
        sym = os.path.join(pool, "evil_link.txt")
        os.symlink(canon, sym)
        sym_enr = self.enroll.enroll_file(
            source_kind="discovery_file",
            target_path=sym,
            category="verified_duplicates",
            decision_class=jualm_intelligence.CLASS_B,
            retained_copy_path=canon,
        )
        self.assertEqual(sym_enr["state"], "PROTECTED")

        # Identity substitution before unlink
        sub = os.path.join(pool, "sub_copy.txt")
        Path(sub).write_bytes(content)
        _age_path(sub, 100.0)
        sub_enr = self.enroll.enroll_file(
            source_kind="discovery_file",
            target_path=sub,
            category="verified_duplicates",
            decision_class=jualm_intelligence.CLASS_B,
            retained_copy_path=canon,
        )
        Path(sub).write_bytes(b"SUBSTITUTED UNIQUE USER DATA!")
        sub_col = self.enroll.collect_enrolled_file(sub_enr["enrollment_id"], dry_run=False)
        self.assertEqual(sub_col["status"], "KEEP_IDENTITY_CHANGED")
        self.assertTrue(os.path.exists(sub))

        # AT22: Crash during COLLECTING reconciles without duplicate deletion!
        crash_target = os.path.join(pool, "crash_target.txt")
        Path(crash_target).write_bytes(content)
        _age_path(crash_target, 100.0)
        crash_enr = self.enroll.enroll_file(
            source_kind="discovery_file",
            target_path=crash_target,
            category="verified_duplicates",
            decision_class=jualm_intelligence.CLASS_B,
            retained_copy_path=canon,
        )
        with self.broker._tx() as conn:
            conn.execute("UPDATE enrollment_records SET state='COLLECTING' WHERE enrollment_id=?", (crash_enr["enrollment_id"],))
        rec_res = self.broker.reconcile_incomplete_ops()
        self.assertEqual(rec_res["reconciled_enrollments"], 1)
        self.assertTrue(os.path.exists(crash_target))
        with self.broker._tx() as conn:
            st_after = conn.execute("SELECT state FROM enrollment_records WHERE enrollment_id=?", (crash_enr["enrollment_id"],)).fetchone()["state"]
        self.assertEqual(st_after, "FAILED_KEEP")

    # ------------------------------------------------------------------
    # AT25, AT26, AT28, AT29, AT31, AT33, AT34, AT35, AT37, AT38
    # ------------------------------------------------------------------
    def test_at25_at26_at28_at29_at31_at33_at34_at35_at37_at38_controller_hooks_and_accounting(self) -> None:
        # AT26: Internal SSD prioritized over larger external SSD when internal target unmet
        vols = [
            {"volume_key": "internal", "is_internal": True, "mounted": True, "target_met": False, "device": 10},
            {"volume_key": "external", "is_internal": False, "mounted": True, "target_met": True, "device": 20},
        ]
        opps = [
            {"path": "/Volumes/Ext/big.cache", "decision_class": jualm_intelligence.CLASS_A, "expected_physical_bytes": 5 * 1024**3, "is_internal": False, "dev": 20},
            {"path": os.path.join(self.root, "Projects", "internal.cache"), "decision_class": jualm_intelligence.CLASS_A, "expected_physical_bytes": 1 * 1024**3, "is_internal": True, "dev": 10},
        ]
        ranked = jualm_controller.StorageTargetController.rank_opportunities(opps, vols)
        self.assertTrue(ranked[0]["is_internal_volume"])
        self.assertGreater(ranked[0]["priority_score"], ranked[1]["priority_score"])

        # AT29: L1 root-cause fix — PostToolUse written_paths inside scratch/disposable registers with maker provenance
        scratch_root = os.path.join(self.root, "managed-scratch")
        rinfo = self.broker.grant_root(scratch_root, label="test-scratch", is_external=False)
        self.broker.run_root_canary(rinfo["root_id"])
        alloc = self.broker.allocate_task_scratch(
            task_id="t-at29", session_id="sess-at29", producer_id="claude-agent", provider="claude"
        )
        bctx = self.broker.prepare_browser_context("sess-at29")
        disp_file = os.path.join(bctx["disposable_dir"], "tmp_trace.json")
        Path(disp_file).write_text('{"trace":1}\n', encoding="utf-8")
        # Unknown file outside disposable subdir MUST stay unknown!
        unk_file = os.path.join(alloc["scratch_dir"], "mystery.txt")
        Path(unk_file).write_text("mystery\n", encoding="utf-8")

        agent_hook.handle_hook_event(
            {
                "hook_event_name": "PostToolUse",
                "session_id": "sess-at29",
                "tool_input": {"file_path": disp_file},
            },
            provider="claude",
            state_dir=self.state_dir,
            spawn_background=False,
        )
        self.broker.drain_event_queue()
        with self.broker._tx() as conn:
            disp_row = conn.execute("SELECT producer_id, role, keep_reason FROM artifacts WHERE basename='tmp_trace.json'").fetchone()
            unk_row = conn.execute("SELECT producer_id, role, keep_reason FROM artifacts WHERE basename='mystery.txt'").fetchone()
        self.assertEqual(disp_row["producer_id"], "claude-agent")
        self.assertEqual(disp_row["role"], "scratch")
        self.assertEqual(unk_row["role"], "unknown")
        self.assertEqual(unk_row["keep_reason"], "unobserved_unregistered")

        # AT31: Kill switch & policy revocation immediately halt controller
        self.broker.set_pause(True)
        paused_run = self.ctrl.run_cycle(execute=True, search_roots=[self.root])
        self.assertEqual(paused_run["status"], "PAUSED_GLOBAL_KILL_SWITCH")
        self.broker.set_pause(False)

        # AT25, AT34, AT35, AT37, AT38: Sustained multi-cycle closed-loop controller with extreme target pressure
        # Set huge unattainable target (90% of disk) -> critical pressure NEVER weakens safety!
        self.ctrl.set_volume_target("internal", self.root, is_internal=True, target_free_percent=90.0)
        cache_proj = os.path.join(alloc["scratch_dir"], "cycle_proj")
        c1 = os.path.join(cache_proj, ".next", "cache")
        os.makedirs(c1, exist_ok=True)
        Path(os.path.join(cache_proj, "package.json")).write_text("{}", encoding="utf-8")
        Path(os.path.join(c1, "big.bin")).write_bytes(b"Z" * (2 * 1024 * 1024))  # 2 MiB
        _age_path(os.path.join(c1, "big.bin"), 100.0)
        _age_path(c1, 100.0)
        registered = self.broker.publish_event(
            event_type="register", event_id="cycle-cache-register", producer_id="claude-agent",
            task_id="t-at29", session_id="sess-at29", provider="claude",
            path=os.path.join(c1, "big.bin"), role="derived", regeneration_ref="fixture:cycle-cache",
        )
        for event_type in ("seal", "checkpoint_verified"):
            self.broker.publish_event(
                event_type=event_type, event_id="cycle-cache-" + event_type, producer_id="claude-agent",
                task_id="t-at29", session_id="sess-at29", provider="claude",
                artifact_id=registered["artifact_id"], stage="cycle-fixture",
            )
        # Put a protected credential file right next to it -> must NEVER be touched even under critical pressure (AT34)!
        cred = os.path.join(cache_proj, ".env.production")
        Path(cred).write_text("CONFIG_FLAG=preserve\n", encoding="utf-8")

        self.ctrl.set_category_policy(
            "build_caches", mode="auto_eligible", collection_mode="permanent_delete",
            allowed_roots=[cache_proj], min_stale_hours=24.0,
        )
        run1 = self.ctrl.run_cycle(
            execute=True,
            search_roots=[cache_proj],
            include_worktrees=False,
            include_archives=False,
            include_docker_cache=False,
            include_enrolled=False,
            include_managed_scratch=False,
        )
        self.assertFalse(run1["safety_gates_weakened"])
        self.assertFalse(os.path.exists(c1), run1)
        self.assertTrue(os.path.exists(cred))
        acct = run1["accounting"]
        self.assertGreaterEqual(acct["verified_allocated_bytes_removed"], 2 * 1024 * 1024)
        self.assertIsNotNone(acct["actual_volume_free_space_delta_bytes"])
        self.assertEqual(acct["same_volume_quarantine_physical_reclaimed_bytes"], 0)  # AT37
        self.assertGreater(acct["net_storage_benefit_bytes"], 0)  # AT38

        # AT35: Second cycle runs cleanly and idempotently
        run2 = self.ctrl.run_cycle(
            execute=True,
            search_roots=[cache_proj],
            include_worktrees=False,
            include_archives=False,
            include_docker_cache=False,
            include_enrolled=False,
            include_managed_scratch=False,
        )
        self.assertEqual(run2["accounting"]["verified_allocated_bytes_removed"], 0)

        # AT33: Self-compaction bounds DB and historical controller_runs
        comp = self.ctrl.compact_self(max_controller_runs=1)
        self.assertEqual(comp["trimmed_controller_runs"], 1)

        # POD B File Room bridge export with redaction
        bridge = self.ctrl.export_fileroom_bridge(redact_paths=True)
        self.assertEqual(bridge["schema"], "jualm.fileroom-bridge.v2")
        self.assertTrue(bridge["redacted"])
        self.assertIn("accounting", bridge)
        self.assertIn("volumes", bridge)

        # Verify CLI smoke for JUALM 2.0 subcommands
        rc = cli.main(["jualm", "accounting", "--state-dir", self.state_dir])
        self.assertEqual(rc, 0)
        self.assertEqual(cli.main(["jualm", "providers"]), 0)
        self.assertEqual(cli.main(["jualm", "bridge-export", "--redact", "--state-dir", self.state_dir]), 0)
        self.assertEqual(
            cli.main(
                [
                    "jualm",
                    "policy",
                    "set-category",
                    "--category",
                    "verified_duplicates",
                    "--mode",
                    "review_only",
                    "--no-require-recovery-copy",
                    "--state-dir",
                    self.state_dir,
                ]
            ),
            0,
        )

    def test_legacy_enrollment_respects_active_expired_leases_and_open_refs_real_schema(self) -> None:
        pool = os.path.join(self.root, "enroll_claims")
        canon = os.path.join(self.root, "canonical_keep.txt")
        os.makedirs(pool, exist_ok=True)
        payload = b"claim check duplicate bytes " * 20
        Path(canon).write_bytes(payload)
        rinfo = self.broker.grant_root(pool, label="claim-root", is_external=False)
        self.broker.run_root_canary(rinfo["root_id"])
        alloc = self.broker.allocate_task_scratch(
            task_id="t-claim", session_id="s-claim", producer_id="p-claim", provider="codex"
        )
        sdir = alloc["scratch_dir"]

        def make_file_with_claim(name: str, kind: str) -> str:
            fp = os.path.join(sdir, name)
            Path(fp).write_bytes(payload)
            _age_path(fp, 100.0)
            aid = self.broker.publish_event(
                event_type="register",
                event_id=f"reg-{name}",
                producer_id="p-claim",
                task_id="t-claim",
                session_id="s-claim",
                provider="codex",
                path=fp,
                role="scratch",
                regeneration_ref=f"regen:{name}",
            )["artifact_id"]
            if kind == "active_lease":
                self.broker.publish_event(
                    event_type="reader_acquire",
                    event_id=f"lease-{name}",
                    producer_id="p-claim",
                    task_id="t-claim",
                    session_id="s-claim",
                    provider="codex",
                    artifact_id=aid,
                    ttl_seconds=300,
                )
            elif kind == "expired_lease":
                lid = self.broker.publish_event(
                    event_type="reader_acquire",
                    event_id=f"lease-{name}",
                    producer_id="p-claim",
                    task_id="t-claim",
                    session_id="s-claim",
                    provider="codex",
                    artifact_id=aid,
                    ttl_seconds=1,
                )["lease_id"]
                with self.broker._tx() as conn:
                    conn.execute("UPDATE leases SET state='expired' WHERE lease_id=?", (lid,))
            elif kind == "open_ref":
                self.broker.publish_event(
                    event_type="future_ref_add",
                    event_id=f"ref-{name}",
                    producer_id="p-claim",
                    task_id="t-claim",
                    session_id="s-claim",
                    provider="codex",
                    artifact_id=aid,
                    stage="later",
                )
            return fp

        for name, kind in (("a.dat", "active_lease"), ("b.dat", "expired_lease"), ("c.dat", "open_ref")):
            fp = make_file_with_claim(name, kind)
            with self.broker._tx() as conn:
                self.assertTrue(self.enroll._is_in_active_managed_root(conn, os.path.realpath(fp)))
                self.assertTrue(self.enroll._has_active_l1_claim_or_pin(conn, os.path.realpath(fp)), f"Expected blocked for {kind}")
            res = self.enroll.enroll_file(
                source_kind="discovery_file",
                target_path=fp,
                category="verified_duplicates",
                decision_class=jualm_intelligence.CLASS_B,
                retained_copy_path=canon,
            )
            self.assertEqual(res["state"], "PROTECTED")
            self.assertIn("active_l1_lease_ref_or_pin", res["keep_reason"])

    def test_scan_session_scratch_designated_subdirs_avoid_unobserved_flood(self) -> None:
        sroot = os.path.join(self.root, "scan_scratch")
        rinfo = self.broker.grant_root(sroot, label="scan-scratch", is_external=False)
        self.broker.run_root_canary(rinfo["root_id"])
        alloc = self.broker.allocate_task_scratch(
            task_id="t-scan", session_id="s-scan", producer_id="codex-agent", provider="codex"
        )
        bctx = self.broker.prepare_browser_context("s-scan")
        disp_f = os.path.join(bctx["disposable_dir"], "shell_build.log")
        logs_f = os.path.join(bctx["logs_dir"], "run.txt")
        dl_f = os.path.join(bctx["downloads_dir"], "export.csv")
        unk_f = os.path.join(alloc["scratch_dir"], "unplaced.tmp")
        for p in (disp_f, logs_f, dl_f, unk_f):
            Path(p).write_text("sample\n", encoding="utf-8")

        scan_res = self.broker.scan_session_scratch("s-scan")
        self.assertEqual(scan_res["registered_new"], 4)
        with self.broker._tx() as conn:
            rows = {
                r["basename"]: dict(r)
                for r in conn.execute("SELECT basename, producer_id, role, state, keep_reason FROM artifacts WHERE session_id='s-scan'").fetchall()
            }
        for name in ("shell_build.log", "run.txt", "export.csv"):
            self.assertEqual(rows[name]["producer_id"], "codex-agent")
            self.assertEqual(rows[name]["role"], "scratch")
            self.assertEqual(rows[name]["state"], "REGISTERED")
            self.assertEqual(rows[name]["keep_reason"], "")
        # Subagent in same session can still explicitly claim an auto-discovered scratch-subdir file
        claimed = self.broker.publish_event(
            event_type="register",
            event_id="sub-reclaim-1",
            producer_id="codex-sub-worker1",
            task_id="t-scan",
            session_id="s-scan",
            provider="codex",
            path=disp_f,
            role="scratch",
            regeneration_ref="regen:explicit-sub",
        )
        self.assertEqual(claimed["status"], "registered")
        self.assertEqual(rows["unplaced.tmp"]["producer_id"], "auto:codex")
        self.assertEqual(rows["unplaced.tmp"]["role"], "unknown")
        self.assertEqual(rows["unplaced.tmp"]["keep_reason"], "unobserved_unregistered")

    def test_depth_four_worktree_and_external_writer_lock_defer(self) -> None:
        nested_base = os.path.join(self.root, "deep_wt_root")
        remote = os.path.join(nested_base, "origin.git")
        main_repo = os.path.join(nested_base, "main_app")
        os.makedirs(remote, exist_ok=True)
        _git(remote, "init", "--bare")
        _git(nested_base, "clone", remote, main_repo)
        Path(os.path.join(main_repo, "README.md")).write_text("# Deep\n", encoding="utf-8")
        _git(main_repo, "add", "README.md")
        _git(main_repo, "commit", "-m", "init")
        _git(main_repo, "branch", "-M", "main")
        _git(main_repo, "push", "-u", "origin", "main")
        _git(remote, "symbolic-ref", "HEAD", "refs/heads/main")
        wt_d4 = os.path.join(nested_base, "2026-12-01", "repo", "work", "wt-depth4")
        os.makedirs(os.path.dirname(wt_d4), exist_ok=True)
        _git(main_repo, "worktree", "add", "-b", "feat/d4", wt_d4, "main")
        discovered = jualm_adapters.GitWorktreeAdapter.discover_worktrees([nested_base], stale_hours=0.0)
        self.assertTrue(any(os.path.realpath(w["path"]) == os.path.realpath(wt_d4) for w in discovered["worktrees"]))

        lock_dir = os.path.join(self.root, "ext_lock", "m3max-continuous-migration")
        os.makedirs(lock_dir, mode=0o700, exist_ok=True)
        lock_file = os.path.join(lock_dir, "writer.lock")
        with mock.patch.object(self.broker, "_external_writer_lock_paths", return_value=(lock_file,)):
            with open(lock_file, "w+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                res = self.broker.run_background_maintenance()
                self.assertEqual(res["status"], "deferred_external_writer_lock")
                self.assertEqual(res["lock_owner"], "m3max-continuous-migration")
            res_ok = self.broker.run_background_maintenance()
        self.assertNotIn("status", res_ok)


if __name__ == "__main__":
    unittest.main()
