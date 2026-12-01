"""JUALM 2.0 Layer 5 — Native Storage Reclamation Engine (Six Dedicated Adapters).

Dedicated, independently validated adapters for each storage subsystem:
  A. GitWorktreeAdapter      — 12-point verification + non-force git worktree remove
  B. RedundantRepoAdapter    — duplicate clone equivalence + branch/tag/config safety
  C. ColimaDockerAdapter     — physical vs virtual disk accounting, stopped-profile
                               safety, Docker build-cache prune, volume protection
  D. BuildCacheAdapter       — Xcode/Swift/npm/pnpm/yarn/pip/uv/Cargo/Gradle/Brew/
                               Next/Vite/Playwright/AI-model caches + regen cost
  E. ArchiveInstallerAdapter — ZIP/TAR/GZ/DMG/PKG member-verified extraction &
                               standalone backup protection
  F. AgentArtifactAdapter    — Antigravity/Gemini/Codex/Claude/Kynlo/AC/AO
                               abandoned-session detection + transcript protection
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import time
import zipfile

from . import disk, jualm, jualm_discovery, jualm_intelligence

CLASS_A = jualm_intelligence.CLASS_A
CLASS_B = jualm_intelligence.CLASS_B
CLASS_C = jualm_intelligence.CLASS_C
CLASS_D = jualm_intelligence.CLASS_D

SAFE_IGNORED_BUILD_DIRS = frozenset(
    {
        ".next",
        ".nuxt",
        ".build",
        ".swiftpm",
        "node_modules",
        "dist",
        "build",
        "out",
        "target",
        "deriveddata",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".turbo",
        ".vite",
        ".parcel-cache",
        ".cache",
        "coverage",
        ".nyc_output",
        "playwright-report",
        "test-results",
    }
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


_SAFE_PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
_TRUSTED_BIN_DIRS = ("/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin")


def _resolve_trusted_bin(name: str) -> str:
    """Resolve CLI binary from fixed trusted directories verifying ownership & non-writability."""
    uid = os.getuid()
    for bdir in _TRUSTED_BIN_DIRS:
        cand = os.path.join(bdir, name)
        try:
            st = os.stat(cand)
            if stat.S_ISREG(st.st_mode) and (st.st_mode & 0o111) and st.st_uid in (0, uid) and (st.st_mode & 0o022) == 0:
                return cand
        except OSError:
            continue
    found = shutil.which(name)
    if found:
        try:
            st = os.stat(found)
            if stat.S_ISREG(st.st_mode) and st.st_uid in (0, uid) and (st.st_mode & 0o022) == 0:
                return found
        except OSError:
            pass
    return name


def _run(argv: list[str], *, cwd: str | None = None, env: dict[str, str] | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _run_git(repo_dir: str, git_args: list[str], *, timeout: float = 15.0) -> subprocess.CompletedProcess:
    """Execute git with untrusted repo-local execution configs strictly disabled."""
    norm = os.path.normpath(os.path.abspath(repo_dir))
    try:
        st = os.lstat(norm)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            return subprocess.CompletedProcess(git_args, 126, "", "unowned_or_symlink_git_dir")
    except OSError as exc:
        return subprocess.CompletedProcess(git_args, 127, "", str(exc))
    git_bin = _resolve_trusted_bin("git")
    safe_argv = [
        git_bin,
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.pager=cat",
        "-c", "diff.external=",
        "-c", "protocol.ext.allow=never",
        "-c", "safe.bareRepository=explicit",
        "-C", norm,
        *git_args,
    ]
    safe_env = dict(os.environ)
    safe_env["GIT_CONFIG_NOSYSTEM"] = "1"
    safe_env["GIT_TERMINAL_PROMPT"] = "0"
    safe_env["GIT_OPTIONAL_LOCKS"] = "0"
    return _run(safe_argv, env=safe_env, timeout=timeout)


def _live_process_snapshot(*, include_lsof: bool = True) -> tuple[set[str], str]:
    """Capture active process args and (best-effort bounded) process CWDs."""
    live_args = ""
    cwds: set[str] = set()
    try:
        r = _run(["/bin/ps", "-axo", "args"], timeout=5.0)
        if r.returncode == 0:
            live_args = r.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    if include_lsof and shutil.which("lsof"):
        try:
            r = _run(["/usr/sbin/lsof", "-nP", "-d", "cwd", "-Fn"], timeout=8.0)
            if r.returncode in (0, 1):
                for line in r.stdout.splitlines():
                    if line.startswith("n/"):
                        cwds.add(os.path.normpath(line[1:]))
        except (OSError, subprocess.SubprocessError):
            pass
    return cwds, live_args


def _is_path_active(path: str, active_cwds: set[str], live_ps: str) -> bool:
    norm = os.path.normpath(os.path.abspath(path))
    for cwd in active_cwds:
        if cwd == norm or cwd.startswith(norm + "/"):
            return True
    if norm + "/" in live_ps or norm + "\n" in live_ps or (norm + " ") in live_ps or live_ps.endswith(norm):
        return True
    return False


def _measure_tree(path: str, *, max_entries: int = 80_000, max_depth: int = 32) -> dict:
    u = disk.walk_usage(path, max_entries=max_entries, max_depth=max_depth)
    return {
        "logical_bytes": int(u.apparent_bytes),
        "allocated_bytes": int(u.allocated_bytes),
        "files": int(u.files),
        "directories": int(u.directories),
        "complete": bool(u.complete),
    }


def _safe_remove_directory_tree(
    path: str,
    *,
    expected_dev: int | None = None,
    forbid_git: bool = False,
    protected_exclusions: list[str] | tuple[str, ...] = (),
) -> tuple[int, int]:
    """Deterministic symlink-safe directory removal without calling shell ``rm -rf``.

    Verifies directory identity via ``fstat``, refuses cloud dataless files,
    mount escapes, unowned entries, and hard-denied paths, and deduplicates
    hardlink inodes when accounting allocated bytes removed.
    """
    norm = os.path.normpath(os.path.abspath(path))
    bad, reason = jualm_intelligence._has_malicious_filename(norm)
    if bad:
        raise jualm.JualmError("unsafe_directory_path", reason)
    if jualm_discovery.is_system_protected_path(norm):
        raise jualm.JualmError("system_directory_refused", norm)
    denied, deny_reason = jualm_intelligence.hard_deny_check(norm, protected_exclusions=protected_exclusions)
    if denied:
        raise jualm.JualmError("hard_deny_directory_refused", deny_reason)
    cloud, cloud_reason = jualm_discovery.is_cloud_only_or_synced(norm)
    if cloud:
        raise jualm.JualmError("cloud_directory_refused", cloud_reason)
    home = os.path.normpath(os.path.expanduser("~"))
    if any(jualm_discovery.canonical_path_key(norm) == jualm_discovery.canonical_path_key(b) for b in ("/", "/Users", "/Volumes", "/tmp", "/private/tmp", home)):
        raise jualm.JualmError("broad_directory_refused", norm)
    my_uid = os.getuid()
    st = os.lstat(norm)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != my_uid:
        raise jualm.JualmError("not_owned_physical_directory", norm)
    if expected_dev is not None and int(st.st_dev) != expected_dev:
        raise jualm.JualmError("directory_device_mismatch", norm)
    root_dev = int(st.st_dev)
    root_ino = int(st.st_ino)
    files_removed = 0
    alloc_removed = 0
    seen_inodes: set[tuple[int, int]] = set()

    def _walk_rm(cur_fd: int) -> None:
        nonlocal files_removed, alloc_removed
        entries = list(os.scandir(cur_fd))
        for ent in entries:
            if forbid_git and ent.name == ".git":
                raise jualm.JualmError("nested_git_marker_refused")
            est = ent.stat(follow_symlinks=False)
            if int(est.st_dev) != root_dev:
                raise jualm.JualmError("mount_boundary_crossed_during_remove")
            if est.st_uid != my_uid:
                raise jualm.JualmError("unowned_entry_during_remove")
            if getattr(est, "st_flags", 0) & jualm_discovery.SF_DATALESS:
                raise jualm.JualmError("cloud_dataless_entry_refused")
            if stat.S_ISLNK(est.st_mode) or not stat.S_ISDIR(est.st_mode):
                key = (int(est.st_dev), int(est.st_ino))
                if key not in seen_inodes:
                    seen_inodes.add(key)
                    alloc_removed += int(getattr(est, "st_blocks", 0) * 512)
                files_removed += 1
                os.unlink(ent.name, dir_fd=cur_fd)
            else:
                sub_fd = os.open(ent.name, disk._DIR_FLAGS, dir_fd=cur_fd)
                try:
                    sst = os.fstat(sub_fd)
                    if (
                        not stat.S_ISDIR(sst.st_mode)
                        or int(sst.st_dev) != root_dev
                        or int(sst.st_ino) != int(est.st_ino)
                        or sst.st_uid != my_uid
                    ):
                        raise jualm.JualmError("subdir_toctou_or_mount_mismatch")
                    if (stat.S_IMODE(sst.st_mode) & 0o700) != 0o700:
                        try:
                            os.fchmod(sub_fd, stat.S_IMODE(sst.st_mode) | 0o700)
                        except OSError:
                            pass
                    _walk_rm(sub_fd)
                finally:
                    os.close(sub_fd)
                os.rmdir(ent.name, dir_fd=cur_fd)

    parent_fd, leaf = disk._open_parent(norm)
    try:
        dfd = os.open(leaf, disk._DIR_FLAGS, dir_fd=parent_fd)
        try:
            dst = os.fstat(dfd)
            if (
                not stat.S_ISDIR(dst.st_mode)
                or int(dst.st_dev) != root_dev
                or int(dst.st_ino) != root_ino
                or dst.st_uid != my_uid
            ):
                raise jualm.JualmError("root_directory_toctou_mismatch", norm)
            _walk_rm(dfd)
        finally:
            os.close(dfd)
        os.rmdir(leaf, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    return files_removed, alloc_removed


# ---------------------------------------------------------------------------
# L5-A: Git Worktree Intelligence (AT06, AT07, AT08, AT09)
# ---------------------------------------------------------------------------
class GitWorktreeAdapter:
    """12-point verification & Git-native non-force collection for historical worktrees."""

    @staticmethod
    def _parse_worktree_list(main_repo: str) -> dict[str, dict]:
        r = _run_git(main_repo, ["worktree", "list", "--porcelain"], timeout=10.0)
        if r.returncode != 0:
            return {}
        out: dict[str, dict] = {}
        cur: dict = {}
        for line in r.stdout.splitlines():
            if not line.strip():
                if cur.get("path"):
                    out[os.path.realpath(cur["path"])] = cur
                cur = {}
                continue
            if line.startswith("worktree "):
                cur["path"] = os.path.normpath(line[9:].strip())
            elif line.startswith("HEAD "):
                cur["head"] = line[5:].strip()
            elif line.startswith("branch "):
                cur["branch"] = line[7:].strip()
            elif line == "detached":
                cur["detached"] = True
            elif line == "bare":
                cur["bare"] = True
            elif line.startswith("locked"):
                cur["locked"] = True
            elif line.startswith("prunable"):
                cur["prunable"] = True
        if cur.get("path"):
            out[os.path.realpath(cur["path"])] = cur
        return out

    @staticmethod
    def _resolve_main_repo(wt_path: str) -> tuple[str | None, str | None, str | None]:
        """Resolve (main_repo, common_git_dir, worktree_gitdir) for a secondary worktree."""
        git_marker = os.path.join(wt_path, ".git")
        if not os.path.isfile(git_marker) or os.path.islink(git_marker):
            return None, None, None
        try:
            raw = Path(git_marker).read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            return None, None, None
        if not raw.startswith("gitdir:"):
            return None, None, None
        gitdir_rel = raw.split("gitdir:", 1)[1].strip()
        gitdir = os.path.normpath(os.path.join(wt_path, gitdir_rel)) if not os.path.isabs(gitdir_rel) else os.path.normpath(gitdir_rel)
        r = _run_git(wt_path, ["rev-parse", "--git-common-dir"], timeout=8.0)
        if r.returncode == 0 and r.stdout.strip():
            common = r.stdout.strip()
            common_abs = os.path.normpath(os.path.join(wt_path, common)) if not os.path.isabs(common) else os.path.normpath(common)
            if os.path.basename(common_abs) == ".git":
                return os.path.dirname(common_abs), common_abs, gitdir
            return common_abs, common_abs, gitdir
        # Fallback if gitdir was pruned: infer from <repo>/.git/worktrees/<name>
        parts = gitdir.split(os.sep)
        if "worktrees" in parts and ".git" in parts:
            gidx = parts.index(".git")
            main_dir = os.sep.join(parts[:gidx]) or "/"
            common_dir = os.sep.join(parts[: gidx + 1])
            if os.path.isdir(common_dir):
                return main_dir, common_dir, gitdir
        return None, None, gitdir

    @staticmethod
    def _early_protected(path: str, reason: str) -> dict:
        return {
            "kind": "git_worktree",
            "path": path,
            "main_repo": "",
            "branch": "",
            "head": "",
            "registered": False,
            "logical_bytes": 0,
            "allocated_bytes": 0,
            "expected_physical_bytes": 0,
            "files": 0,
            "decision_class": CLASS_D,
            "reasons": [reason],
            "checks": {},
        }

    @classmethod
    def evaluate_worktree(
        cls,
        wt_path: str,
        *,
        active_cwds: set[str] | None = None,
        live_ps: str | None = None,
        stale_hours: float = 12.0,
        open_pr_branches: set[str] | None = None,
        protected_exclusions: list[str] | tuple[str, ...] = (),
        measure_size: bool = True,
    ) -> dict:
        norm = os.path.normpath(os.path.abspath(wt_path))
        if active_cwds is None or live_ps is None:
            active_cwds, live_ps = _live_process_snapshot()

        reasons: list[str] = []
        checks: dict[str, object] = {}

        if not os.path.isdir(norm) or os.path.islink(norm):
            return cls._early_protected(norm, "not_physical_directory")
        if any(jualm_discovery.path_matches_prefix(norm, ex) for ex in protected_exclusions):
            return cls._early_protected(norm, "owner_protected_exclusion")
        git_marker = os.path.join(norm, ".git")
        if os.path.isdir(git_marker):
            return cls._early_protected(norm, "primary_repo_not_secondary_worktree")
        if not os.path.isfile(git_marker) or os.path.islink(git_marker):
            return cls._early_protected(norm, "not_a_git_worktree")

        main_repo, common_git, wt_gitdir = cls._resolve_main_repo(norm)
        checks["main_repo"] = main_repo or ""
        checks["common_git"] = common_git or ""
        if not main_repo or not common_git or not os.path.isdir(common_git):
            reasons.append("missing_or_broken_main_repository")

        wt_table = cls._parse_worktree_list(main_repo) if main_repo and os.path.isdir(main_repo) else {}
        real_norm = os.path.realpath(norm)
        reg_entry = wt_table.get(real_norm)
        checks["registered"] = reg_entry is not None
        if reg_entry and reg_entry.get("locked"):
            reasons.append("worktree_locked")

        # Active process / agent usage check (AT09)
        if _is_path_active(norm, active_cwds, live_ps) or _is_path_active(real_norm, active_cwds, live_ps):
            reasons.append("active_worktree_in_use")
        checks["active_in_use"] = "active_worktree_in_use" in reasons

        # Staleness check: top-level dir, .git pointer, AND worktree gitdir HEAD/index/logs!
        mtime_candidates = [norm, git_marker]
        if wt_gitdir and os.path.isdir(wt_gitdir):
            mtime_candidates.extend(
                [
                    os.path.join(wt_gitdir, "HEAD"),
                    os.path.join(wt_gitdir, "index"),
                    os.path.join(wt_gitdir, "logs", "HEAD"),
                ]
            )
        latest_mtime = 0.0
        for mp in mtime_candidates:
            try:
                latest_mtime = max(latest_mtime, os.lstat(mp).st_mtime)
            except OSError:
                continue
        if latest_mtime == 0.0:
            latest_mtime = time.time()
        age_hours = max(0.0, (time.time() - latest_mtime) / 3600.0)
        checks["age_hours"] = round(age_hours, 2)
        if age_hours < stale_hours:
            reasons.append(f"recent_activity:{age_hours:.1f}h<{stale_hours}h")

        # HEAD & branch
        head_sha = ""
        branch_name = ""
        r_head = _run_git(norm, ["rev-parse", "--verify", "HEAD"], timeout=8.0)
        if r_head.returncode == 0:
            head_sha = r_head.stdout.strip()
        else:
            reasons.append("head_unresolvable")
        r_br = _run_git(norm, ["symbolic-ref", "--short", "HEAD"], timeout=8.0)
        if r_br.returncode == 0:
            branch_name = r_br.stdout.strip()
        checks["head"] = head_sha
        checks["branch"] = branch_name

        # Rollback/release name guard & open PR guard
        low_path = norm.lower()
        if any(tok in low_path for tok in ("rollback", "recovery-backup", "release-evidence")):
            reasons.append("rollback_or_recovery_path_protected")
        if open_pr_branches and branch_name and branch_name in open_pr_branches:
            reasons.append("pending_open_pr")

        # Cleanliness check: staged, unstaged, AND untracked files (AT07)
        r_stat = _run_git(norm, ["status", "--porcelain=v1", "--untracked-files=all"], timeout=15.0)
        if r_stat.returncode != 0:
            reasons.append("git_status_failed")
        elif r_stat.stdout.strip():
            lines = [ln for ln in r_stat.stdout.splitlines() if ln.strip()]
            checks["dirty_count"] = len(lines)
            reasons.append(f"dirty_or_untracked_files:{len(lines)}")
        else:
            checks["dirty_count"] = 0

        # Ignored non-build unique files check (--ignored=traditional catches files inside ignored dirs!)
        r_ign = _run_git(norm, ["status", "--porcelain=v1", "--ignored=traditional", "--untracked-files=all"], timeout=15.0)
        if r_ign.returncode != 0:
            reasons.append("git_ignored_status_failed")
        else:
            unique_ignored = []
            for ln in r_ign.stdout.splitlines():
                if not ln.startswith("!! "):
                    continue
                rel_p = ln[3:].strip().rstrip("/")
                top_seg = rel_p.split("/", 1)[0].lower()
                base = os.path.basename(rel_p).lower()
                ext = Path(base).suffix.lstrip(".")
                is_sensitive_or_db = (
                    base.startswith(".env")
                    or base in jualm_intelligence.SENSITIVE_EXACT_NAMES
                    or base.endswith(("-wal", "-shm", "-journal"))
                    or ext in (jualm_intelligence.SENSITIVE_EXTENSIONS | jualm_intelligence.PROTECTED_DB_AND_MODEL_EXTENSIONS)
                )
                if top_seg in SAFE_IGNORED_BUILD_DIRS and not is_sensitive_or_db:
                    continue
                unique_ignored.append(rel_p)
            if unique_ignored:
                checks["protected_ignored_files"] = unique_ignored[:5]
                reasons.append(f"protected_ignored_files:{len(unique_ignored)}")

        # Submodule cleanliness check
        if os.path.isfile(os.path.join(norm, ".gitmodules")):
            r_sub = _run_git(norm, ["submodule", "status"], timeout=10.0)
            if r_sub.returncode != 0 or any(ln.startswith(("+", "U")) for ln in r_sub.stdout.splitlines()):
                reasons.append("dirty_or_modified_submodule")

        # Git LFS unpushed object check (fail closed if filter=lfs present and git-lfs missing/unreadable!)
        gitattrs = os.path.join(norm, ".gitattributes")
        if os.path.isfile(gitattrs):
            try:
                attrs_text = Path(gitattrs).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                reasons.append("gitattributes_unreadable")
                attrs_text = ""
            if "filter=lfs" in attrs_text:
                if not shutil.which("git-lfs"):
                    reasons.append("git_lfs_unavailable")
                else:
                    r_lfs = _run_git(norm, ["lfs", "status", "--porcelain"], timeout=10.0)
                    if r_lfs.returncode != 0 or r_lfs.stdout.strip():
                        reasons.append("git_lfs_unpushed_or_dirty")

        # Merge ancestry check (AT06, AT08) — unmerged pushed branches stay CLASS_C, not auto CLASS_B!
        preserved = False
        pushed_only = False
        preservation_proof = ""
        if head_sha and main_repo and os.path.isdir(main_repo):
            r_cat = _run_git(main_repo, ["cat-file", "-e", f"{head_sha}^{{commit}}"], timeout=8.0)
            if r_cat.returncode != 0:
                reasons.append("commit_absent_in_main_repo")
            else:
                for ref in ("origin/main", "origin/master", "main", "master"):
                    r_ref = _run_git(main_repo, ["rev-parse", "--verify", "--quiet", ref], timeout=5.0)
                    if r_ref.returncode != 0:
                        continue
                    r_anc = _run_git(main_repo, ["merge-base", "--is-ancestor", head_sha, ref], timeout=8.0)
                    if r_anc.returncode == 0:
                        preserved = True
                        preservation_proof = f"ancestor_of:{ref}"
                        break
                    if branch_name:
                        r_diff = _run_git(main_repo, ["diff", "--no-ext-diff", "--no-textconv", "--quiet", head_sha, ref], timeout=8.0)
                        if r_diff.returncode == 0:
                            preserved = True
                            preservation_proof = f"tree_identical_to:{ref}"
                            break
                if not preserved:
                    r_unpushed = _run_git(main_repo, ["rev-list", head_sha, "--not", "--remotes"], timeout=8.0)
                    r_has_remotes = _run_git(main_repo, ["for-each-ref", "--count=1", "refs/remotes/"], timeout=5.0)
                    if r_has_remotes.returncode == 0 and r_has_remotes.stdout.strip():
                        if r_unpushed.returncode == 0 and not r_unpushed.stdout.strip():
                            pushed_only = True
                            preservation_proof = "pushed_unmerged_branch_review_only"
                        else:
                            reasons.append("unpushed_commits")
                    else:
                        reasons.append("unmerged_local_commits")
        checks["preserved"] = preserved
        checks["preservation_proof"] = preservation_proof

        # Stash check (fail closed on error; detached HEAD requires empty stash list!)
        if main_repo and os.path.isdir(main_repo):
            r_st = _run_git(main_repo, ["stash", "list"], timeout=8.0)
            if r_st.returncode != 0:
                reasons.append("git_stash_list_failed")
            elif branch_name and f"On {branch_name}:" in r_st.stdout:
                reasons.append("branch_has_git_stash")
            elif not branch_name and r_st.stdout.strip():
                reasons.append("detached_head_with_repo_stashes")

        size_info = _measure_tree(norm) if measure_size else {"logical_bytes": 0, "allocated_bytes": 0, "files": 0, "complete": False}
        if not reasons and preserved:
            decision = CLASS_B
        elif not reasons and pushed_only:
            decision = CLASS_C
            reasons.append("pushed_to_remote_but_unmerged_requires_review")
        else:
            decision = CLASS_D
        return {
            "kind": "git_worktree",
            "path": norm,
            "main_repo": main_repo or "",
            "branch": branch_name,
            "head": head_sha,
            "registered": bool(reg_entry),
            "logical_bytes": size_info["logical_bytes"],
            "allocated_bytes": size_info["allocated_bytes"],
            "expected_physical_bytes": size_info["allocated_bytes"],
            "files": size_info["files"],
            "decision_class": decision,
            "reasons": reasons if reasons else [f"clean_inactive_preserved:{preservation_proof}"],
            "checks": checks,
        }

    @classmethod
    def discover_worktrees(
        cls,
        search_roots: list[str],
        *,
        stale_hours: float = 12.0,
        open_pr_branches: set[str] | None = None,
        protected_exclusions: list[str] | tuple[str, ...] = (),
        max_worktrees: int = 400,
    ) -> dict:
        active_cwds, live_ps = _live_process_snapshot()
        discovered_paths: list[str] = []
        seen: set[str] = set()

        def _add(p: str) -> None:
            n = os.path.normpath(os.path.abspath(p))
            if n not in seen and len(discovered_paths) < max_worktrees:
                seen.add(n)
                discovered_paths.append(n)

        for root in search_roots:
            rnorm = os.path.normpath(os.path.abspath(root))
            if not os.path.isdir(rnorm) or os.path.islink(rnorm):
                continue
            # Check root itself and up to depth 3 for `.git` files (catches ~/Projects/*, **/.claude/worktrees/*, ~/.ao/data/worktrees/*/*)
            for dirpath, dirnames, filenames in os.walk(rnorm, followlinks=False):
                depth = 0 if dirpath == rnorm else os.path.relpath(dirpath, rnorm).count(os.sep) + 1
                if ".git" in filenames:
                    _add(dirpath)
                    dirnames[:] = []
                    continue
                if ".git" in dirnames:
                    # Also check .claude/worktrees nested inside a main repo!
                    cw = os.path.join(dirpath, ".claude", "worktrees")
                    if os.path.isdir(cw) and not os.path.islink(cw):
                        try:
                            for entry in sorted(os.listdir(cw)):
                                cand = os.path.join(cw, entry)
                                if os.path.isfile(os.path.join(cand, ".git")):
                                    _add(cand)
                        except OSError:
                            pass
                    dirnames[:] = []
                    continue
                if depth >= 6:
                    dirnames[:] = []
                else:
                    dirnames[:] = [d for d in sorted(dirnames) if d not in ("node_modules", ".build", "DerivedData", ".venv", "target", ".Trash", "Library", ".git")]

        assessments = [
            cls.evaluate_worktree(
                p,
                active_cwds=active_cwds,
                live_ps=live_ps,
                stale_hours=stale_hours,
                open_pr_branches=open_pr_branches,
                protected_exclusions=protected_exclusions,
            )
            for p in discovered_paths
        ]
        assessments.sort(key=lambda a: (0 if a["decision_class"] == CLASS_B else 1, -a["allocated_bytes"]))
        eligible = [a for a in assessments if a["decision_class"] == CLASS_B]
        return {
            "schema": "jualm.git-worktrees.v2",
            "total_worktrees": len(assessments),
            "eligible_count": len(eligible),
            "protected_count": len(assessments) - len(eligible),
            "eligible_allocated_bytes": sum(a["allocated_bytes"] for a in eligible),
            "total_allocated_bytes": sum(a["allocated_bytes"] for a in assessments),
            "worktrees": assessments,
        }

    @classmethod
    def collect_worktree(
        cls,
        wt_path: str,
        *,
        stale_hours: float = 12.0,
        open_pr_branches: set[str] | None = None,
        protected_exclusions: list[str] | tuple[str, ...] = (),
        dry_run: bool = False,
    ) -> dict:
        """Revalidate all 12 checks and collect safely using Git-native non-force remove."""
        fresh = cls.evaluate_worktree(
            wt_path,
            stale_hours=stale_hours,
            open_pr_branches=open_pr_branches,
            protected_exclusions=protected_exclusions,
            measure_size=True,
        )
        if fresh["decision_class"] != CLASS_B:
            return {
                "path": fresh["path"],
                "status": "KEEP_PROTECTED",
                "reasons": fresh["reasons"],
                "allocated_bytes_removed": 0,
            }
        if dry_run:
            return {
                "path": fresh["path"],
                "status": "DRY_RUN_ELIGIBLE",
                "main_repo": fresh["main_repo"],
                "branch": fresh["branch"],
                "allocated_bytes": fresh["allocated_bytes"],
                "allocated_bytes_removed": 0,
            }
        main_repo = fresh["main_repo"]
        norm = fresh["path"]
        # NEVER use --force! NEVER delete the branch!
        if fresh["registered"] and main_repo and os.path.isdir(main_repo):
            r = _run_git(main_repo, ["worktree", "remove", "--", norm], timeout=60.0)
            if r.returncode != 0:
                return {
                    "path": norm,
                    "status": "KEEP_GIT_WORKTREE_REMOVE_REFUSED",
                    "error": (r.stderr or r.stdout).strip()[:300],
                    "allocated_bytes_removed": 0,
                }
            return {
                "path": norm,
                "status": "COLLECTED_GIT_WORKTREE",
                "main_repo": main_repo,
                "branch_preserved": fresh["branch"],
                "logical_bytes_removed": fresh["logical_bytes"],
                "allocated_bytes_removed": fresh["allocated_bytes"],
            }
        # Clean orphan worktree whose commit is verified in main_repo
        _files, alloc_rm = _safe_remove_directory_tree(norm, protected_exclusions=protected_exclusions)
        if main_repo and os.path.isdir(main_repo):
            _run_git(main_repo, ["worktree", "prune"], timeout=15.0)
        return {
            "path": norm,
            "status": "COLLECTED_ORPHAN_WORKTREE",
            "main_repo": main_repo,
            "branch_preserved": fresh["branch"],
            "logical_bytes_removed": fresh["logical_bytes"],
            "allocated_bytes_removed": max(alloc_rm, fresh["allocated_bytes"]),
        }


# ---------------------------------------------------------------------------
# L5-B: Redundant Repository Intelligence (AT10)
# ---------------------------------------------------------------------------
class RedundantRepoAdapter:
    """Detect duplicate full clones while preserving unique branches, commits, stashes, and config."""

    @staticmethod
    def _normalize_remote(url: str) -> str:
        s = url.strip().lower().rstrip("/")
        if s.endswith(".git"):
            s = s[:-4]
        s = re.sub(r"^git@([^:]+):", r"https://\1/", s)
        return s

    @classmethod
    def discover_redundant_repos(
        cls,
        search_roots: list[str],
        *,
        stale_hours: float = 72.0,
        protected_exclusions: list[str] | tuple[str, ...] = (),
    ) -> dict:
        active_cwds, live_ps = _live_process_snapshot()
        repos: list[dict] = []
        seen: set[str] = set()

        for root in search_roots:
            rnorm = os.path.normpath(os.path.abspath(root))
            if not os.path.isdir(rnorm) or os.path.islink(rnorm):
                continue
            for dirpath, dirnames, _filenames in os.walk(rnorm, followlinks=False):
                depth = 0 if dirpath == rnorm else os.path.relpath(dirpath, rnorm).count(os.sep) + 1
                if ".git" in dirnames:
                    norm = os.path.normpath(dirpath)
                    if norm not in seen:
                        seen.add(norm)
                        r_orig = _run_git(norm, ["config", "--get", "remote.origin.url"], timeout=5.0)
                        r_root = _run_git(norm, ["rev-list", "--max-parents=0", "--all"], timeout=5.0)
                        origin = cls._normalize_remote(r_orig.stdout) if r_orig.returncode == 0 else ""
                        root_sha = sorted(r_root.stdout.splitlines())[0].strip() if r_root.returncode == 0 and r_root.stdout.strip() else ""
                        if origin or root_sha:
                            repos.append({"path": norm, "origin": origin, "root_sha": root_sha})
                    dirnames[:] = []
                    continue
                if depth >= 6:
                    dirnames[:] = []
                else:
                    dirnames[:] = [d for d in sorted(dirnames) if d not in ("node_modules", ".build", "DerivedData", ".venv", "target", ".Trash", "Library", ".git")]

        by_identity: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for repo in repos:
            key = (repo["origin"] or repo["root_sha"], repo["root_sha"])
            by_identity[key].append(repo)

        groups = []
        eligible_bytes = 0
        for (_k1, _k2), members in by_identity.items():
            if len(members) < 2:
                continue
            # Choose canonical repo: active process > shortest/cleanest path > most branches
            def _rank(m: dict) -> tuple:
                p = m["path"]
                active = _is_path_active(p, active_cwds, live_ps)
                is_backup = bool(jualm_intelligence.BACKUP_MARKER_RE.search(p))
                return (0 if active else 1, 1 if is_backup else 0, p.count("/"), len(p), p)

            ranked = sorted(members, key=_rank)
            canonical = ranked[0]
            dup_results = []
            for dup in ranked[1:]:
                p = dup["path"]
                reasons: list[str] = []
                if any(jualm_discovery.path_matches_prefix(p, ex) for ex in protected_exclusions):
                    reasons.append("owner_protected_exclusion")
                if _is_path_active(p, active_cwds, live_ps):
                    reasons.append("active_repo_in_use")
                # Check if repo hosts linked secondary worktrees
                wt_dir = os.path.join(p, ".git", "worktrees")
                if os.path.isdir(wt_dir):
                    try:
                        if any(os.listdir(wt_dir)):
                            reasons.append("has_linked_secondary_worktrees")
                    except OSError:
                        reasons.append("linked_worktrees_unreadable")
                # Check cleanliness
                r_st = _run_git(p, ["status", "--porcelain=v1", "--untracked-files=all"], timeout=12.0)
                if r_st.returncode != 0 or r_st.stdout.strip():
                    reasons.append("dirty_or_untracked_changes")
                # Check ignored non-build files
                r_ign = _run_git(p, ["status", "--porcelain=v1", "--ignored=traditional", "--untracked-files=all"], timeout=12.0)
                if r_ign.returncode != 0:
                    reasons.append("git_ignored_status_failed")
                else:
                    for ln in r_ign.stdout.splitlines():
                        if ln.startswith("!! "):
                            rel_p = ln[3:].strip().rstrip("/")
                            top_seg = rel_p.split("/", 1)[0].lower()
                            if top_seg not in SAFE_IGNORED_BUILD_DIRS:
                                reasons.append(f"unique_ignored_file:{rel_p}")
                                break
                # Check stashes
                r_sh = _run_git(p, ["stash", "list"], timeout=5.0)
                if r_sh.returncode != 0 or r_sh.stdout.strip():
                    reasons.append("has_git_stashes")
                # Check EVERY local branch tip, tag, AND detached HEAD exists in canonical repo!
                r_refs = _run_git(p, ["for-each-ref", "--format=%(objectname) %(refname)", "refs/heads/", "refs/tags/"], timeout=8.0)
                missing_refs = []
                if r_refs.returncode != 0:
                    reasons.append("refs_unreadable")
                else:
                    for ln in r_refs.stdout.splitlines():
                        parts = ln.split(" ", 1)
                        if len(parts) != 2:
                            continue
                        oid, refname = parts
                        chk = _run_git(canonical["path"], ["cat-file", "-e", oid], timeout=5.0)
                        if chk.returncode != 0:
                            missing_refs.append(refname)
                r_hd = _run_git(p, ["rev-parse", "--verify", "HEAD"], timeout=5.0)
                if r_hd.returncode == 0 and r_hd.stdout.strip():
                    chk_hd = _run_git(canonical["path"], ["cat-file", "-e", f"{r_hd.stdout.strip()}^{{commit}}"], timeout=5.0)
                    if chk_hd.returncode != 0:
                        missing_refs.append("HEAD")
                if missing_refs:
                    reasons.append(f"unique_branches_or_commits:{','.join(missing_refs[:5])}")
                # Check unique local env/config files not present in canonical
                for cfg_name in (".env", ".env.local", ".env.production", "config.local.json"):
                    dp_cfg = os.path.join(p, cfg_name)
                    if os.path.isfile(dp_cfg):
                        cp_cfg = os.path.join(canonical["path"], cfg_name)
                        if not os.path.isfile(cp_cfg):
                            reasons.append(f"unique_config:{cfg_name}")
                # Check staleness (include .git/HEAD, index, logs/HEAD)
                latest_m = 0.0
                for mp in (p, os.path.join(p, ".git", "HEAD"), os.path.join(p, ".git", "index"), os.path.join(p, ".git", "logs", "HEAD")):
                    try:
                        latest_m = max(latest_m, os.lstat(mp).st_mtime)
                    except OSError:
                        continue
                age_h = max(0.0, (time.time() - (latest_m or time.time())) / 3600.0)
                if age_h < stale_hours:
                    reasons.append(f"recent_repo:{age_h:.1f}h<{stale_hours}h")

                sz = _measure_tree(p)
                decision = CLASS_B if not reasons else CLASS_D
                if decision == CLASS_B:
                    eligible_bytes += sz["allocated_bytes"]
                dup_results.append(
                    {
                        "path": p,
                        "canonical_path": canonical["path"],
                        "decision_class": decision,
                        "reasons": reasons if reasons else ["verified_redundant_clone_all_refs_in_canonical"],
                        "logical_bytes": sz["logical_bytes"],
                        "allocated_bytes": sz["allocated_bytes"],
                    }
                )
            groups.append({"canonical_path": canonical["path"], "origin": canonical["origin"], "duplicates": dup_results})

        return {
            "schema": "jualm.redundant-repos.v2",
            "groups_count": len(groups),
            "eligible_allocated_bytes": eligible_bytes,
            "groups": groups,
        }


# ---------------------------------------------------------------------------
# L5-C: Colima, Docker & Virtualization Intelligence (AT13, AT14, AT15, AT16)
# ---------------------------------------------------------------------------
class ColimaDockerAdapter:
    """Physical vs virtual VM disk accounting, stopped-profile safety, and safe Docker build-cache reclaim."""

    @staticmethod
    def _parse_docker_size(raw: str) -> int:
        s = raw.strip().split(" ", 1)[0]
        m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([kKmMgGtTpP]?i?[bB])$", s)
        if not m:
            return 0
        val = float(m.group(1))
        unit = m.group(2).lower()
        mult = {
            "b": 1,
            "kb": 1000,
            "kib": 1024,
            "mb": 1000**2,
            "mib": 1024**2,
            "gb": 1000**3,
            "gib": 1024**3,
            "tb": 1000**4,
            "tib": 1024**4,
        }.get(unit, 1)
        return int(val * mult)

    @classmethod
    def inspect(cls, *, home: str | None = None, runner=None) -> dict:
        exec_fn = runner or _run
        home_dir = os.path.normpath(os.path.abspath(home or os.path.expanduser("~")))
        colima_dir = os.path.join(home_dir, ".colima")
        profiles: list[dict] = []

        if shutil.which("colima") or runner is not None:
            try:
                r = exec_fn(["colima", "list", "--json"], timeout=10.0)
                if r.returncode == 0 and r.stdout.strip():
                    for line in r.stdout.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            item = json.loads(line)
                            if isinstance(item, dict) and item.get("name"):
                                profiles.append(item)
                        except ValueError:
                            continue
            except (OSError, subprocess.SubprocessError):
                pass

        # Measure apparent virtual disk vs physical allocated bytes for each Colima/Lima disk (AT16)
        lima_dir = os.path.join(colima_dir, "_lima")
        profile_reports = []
        total_apparent = 0
        total_physical = 0
        reclaimable_build_cache_bytes = 0

        for prof in profiles:
            pname = str(prof.get("name", "default"))
            if not _SAFE_PROFILE_RE.fullmatch(pname) or pname in (".", ".."):
                continue
            status = str(prof.get("status", "Unknown"))
            vm_key = "colima" if pname == "default" else f"colima-{pname}"
            disk_files = []
            for cand_dir in (os.path.join(lima_dir, vm_key), os.path.join(lima_dir, "_disks", vm_key)):
                if not os.path.isdir(cand_dir):
                    continue
                try:
                    for fn in sorted(os.listdir(cand_dir)):
                        fp = os.path.join(cand_dir, fn)
                        try:
                            st = os.lstat(fp)
                        except OSError:
                            continue
                        if stat.S_ISREG(st.st_mode) and (st.st_size >= 1024 * 1024 or fn in ("disk", "datadisk", "diffdisk")):
                            app_b = int(st.st_size)
                            phy_b = int(getattr(st, "st_blocks", 0) * 512)
                            disk_files.append(
                                {
                                    "name": os.path.relpath(fp, lima_dir),
                                    "apparent_virtual_bytes": app_b,
                                    "physical_allocated_bytes": phy_b,
                                    "is_sparse": phy_b < app_b,
                                }
                            )
                except OSError:
                    pass

            p_app = sum(d["apparent_virtual_bytes"] for d in disk_files)
            p_phy = sum(d["physical_allocated_bytes"] for d in disk_files)
            total_apparent += p_app
            total_physical += p_phy

            docker_info: dict = {"available": False, "build_cache_reclaimable_bytes": 0, "persistent_volumes": []}
            sock_path = os.path.join(colima_dir, pname, "docker.sock")
            sock_ok = runner is not None
            if not sock_ok:
                try:
                    sst = os.lstat(sock_path)
                    sock_ok = stat.S_ISSOCK(sst.st_mode) and sst.st_uid == os.getuid()
                except OSError:
                    sock_ok = False
            if status.lower() == "running" and sock_ok:
                docker_bin = "docker" if runner is not None else _resolve_trusted_bin("docker")
                denv = dict(os.environ, DOCKER_HOST=f"unix://{sock_path}")
                try:
                    rdf = exec_fn([docker_bin, "system", "df", "--format", "{{json .}}"], env=denv, timeout=10.0)
                    if rdf.returncode == 0 and rdf.stdout.strip():
                        docker_info["available"] = True
                        docker_info["resources"] = []
                        for ln in rdf.stdout.splitlines():
                            ln = ln.strip()
                            if not ln:
                                continue
                            try:
                                row = json.loads(ln)
                                docker_info["resources"].append(row)
                                if str(row.get("Type", "")).lower() == "build cache":
                                    rec_b = cls._parse_docker_size(str(row.get("Reclaimable", "0B")))
                                    docker_info["build_cache_reclaimable_bytes"] = rec_b
                                    reclaimable_build_cache_bytes += rec_b
                            except ValueError:
                                continue
                    rvol = exec_fn([docker_bin, "volume", "ls", "--format", "{{json .}}"], env=denv, timeout=10.0)
                    if rvol.returncode == 0 and rvol.stdout.strip():
                        for ln in rvol.stdout.splitlines():
                            ln = ln.strip()
                            if not ln:
                                continue
                            try:
                                vrow = json.loads(ln)
                                docker_info["persistent_volumes"].append(
                                    {
                                        "name": vrow.get("Name", ""),
                                        "driver": vrow.get("Driver", ""),
                                        "decision_class": CLASS_D,
                                        "reason": "docker_persistent_volume_protected",
                                    }
                                )
                            except ValueError:
                                continue
                except (OSError, subprocess.SubprocessError):
                    pass

            # AT15: Stopped profile is NEVER assumed disposable!
            if status.lower() == "stopped":
                prof_decision = CLASS_D
                prof_reason = "stopped_colima_profile_not_disposable_may_contain_unique_volumes_or_databases"
            else:
                prof_decision = CLASS_D
                prof_reason = "running_colima_profile_protected_only_unused_build_cache_eligible"

            profile_reports.append(
                {
                    "profile": pname,
                    "status": status,
                    "configured_disk_bytes": int(prof.get("disk", 0)),
                    "apparent_virtual_bytes": p_app,
                    "physical_allocated_bytes": p_phy,
                    "disks": disk_files,
                    "decision_class": prof_decision,
                    "reason": prof_reason,
                    "docker": docker_info,
                    "build_cache_decision_class": CLASS_A if docker_info["build_cache_reclaimable_bytes"] > 0 else CLASS_D,
                }
            )

        return {
            "schema": "jualm.colima-docker.v2",
            "profiles_count": len(profile_reports),
            "running_count": sum(1 for p in profile_reports if p["status"].lower() == "running"),
            "stopped_count": sum(1 for p in profile_reports if p["status"].lower() == "stopped"),
            "total_apparent_virtual_bytes": total_apparent,
            "total_physical_allocated_bytes": total_physical,
            "reclaimable_docker_build_cache_bytes": reclaimable_build_cache_bytes,
            "profiles": profile_reports,
        }

    @classmethod
    def reclaim_docker_build_cache(
        cls,
        profile: str,
        *,
        home: str | None = None,
        until_hours: int = 24,
        dry_run: bool = False,
        runner=None,
    ) -> dict:
        """Safely reclaim unused Docker build cache via native ``docker builder prune``.

        NEVER prunes Docker persistent volumes or deletes VM disks (AT13, AT14).
        """
        exec_fn = runner or _run
        if not _SAFE_PROFILE_RE.fullmatch(str(profile)) or profile in (".", ".."):
            return {"profile": str(profile), "status": "SKIPPED_INVALID_PROFILE_NAME", "reclaimed_bytes": 0}
        home_dir = os.path.normpath(os.path.abspath(home or os.path.expanduser("~")))
        sock_path = os.path.join(home_dir, ".colima", profile, "docker.sock")
        if runner is None:
            try:
                sst = os.lstat(sock_path)
                if not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != os.getuid():
                    return {"profile": profile, "status": "SKIPPED_SOCKET_UNVERIFIED", "reclaimed_bytes": 0}
            except OSError:
                return {"profile": profile, "status": "SKIPPED_SOCKET_UNAVAILABLE", "reclaimed_bytes": 0}
        if dry_run:
            return {"profile": profile, "status": "DRY_RUN_DOCKER_BUILDER_PRUNE", "until_hours": until_hours, "reclaimed_bytes": 0}
        docker_bin = "docker" if runner is not None else _resolve_trusted_bin("docker")
        denv = dict(os.environ, DOCKER_HOST=f"unix://{sock_path}")
        r = exec_fn(
            [docker_bin, "builder", "prune", "--force", "--filter", f"until={max(1, int(until_hours))}h"],
            env=denv,
            timeout=120.0,
        )
        if r.returncode != 0:
            return {"profile": profile, "status": "FAILED", "error": (r.stderr or r.stdout).strip()[:300], "reclaimed_bytes": 0}
        reclaimed = 0
        m = re.search(r"Total:\s*([0-9.]+\s*[A-Za-z]+)", r.stdout)
        if m:
            reclaimed = cls._parse_docker_size(m.group(1))
        return {
            "profile": profile,
            "status": "COLLECTED_DOCKER_BUILD_CACHE",
            "volumes_untouched": True,
            "reclaimed_bytes": reclaimed,
        }


# ---------------------------------------------------------------------------
# L5-D: Build & Dependency Cache Intelligence (AT17)
# ---------------------------------------------------------------------------
class BuildCacheAdapter:
    """Discover and score build/dependency caches with active-usage and regeneration-cost guards."""

    PROJECT_CACHE_RULES: tuple[tuple[str, str, tuple[str, ...], float], ...] = (
        # (relative_subpath, ecosystem, required_any_project_markers, regen_cost_score)
        (".next/cache", "nextjs", ("package.json",), 0.15),
        (".next/dev/cache", "nextjs", ("package.json",), 0.10),
        (".turbo", "turborepo", ("package.json",), 0.15),
        (".vite", "vite", ("package.json",), 0.10),
        ("node_modules/.vite", "vite", ("package.json",), 0.10),
        (".build", "swiftpm", ("Package.swift",), 0.45),
        ("target", "cargo", ("Cargo.toml",), 0.65),
        (".pytest_cache", "pytest", ("pyproject.toml", "pytest.ini", "setup.py", "setup.cfg", ".git"), 0.05),
        ("__pycache__", "python", ("pyproject.toml", "setup.py", "requirements.txt", ".git"), 0.05),
        ("playwright-report", "playwright", ("package.json", "playwright.config.ts", "playwright.config.js"), 0.10),
        ("test-results", "test-runner", ("package.json", "playwright.config.ts", "pyproject.toml"), 0.10),
    )

    @classmethod
    def _match_project_cache_rule(cls, norm_path: str) -> tuple[str, str, float, float] | None:
        """Return (project_root, ecosystem, regen_cost, min_extra_stale) if norm_path matches an allowed project cache rule."""
        for rel_sub, eco, markers, cost in cls.PROJECT_CACHE_RULES:
            suffix = "/" + rel_sub
            if norm_path.endswith(suffix):
                proj_root = norm_path[: -len(suffix)]
                if proj_root and any(os.path.exists(os.path.join(proj_root, m)) for m in markers):
                    return proj_root, eco, cost, 0.0
        if norm_path.endswith("/node_modules"):
            proj_root = os.path.dirname(norm_path)
            if any(
                os.path.isfile(os.path.join(proj_root, lf))
                for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")
            ):
                return proj_root, "node_modules", 0.75, 168.0
        return None

    @staticmethod
    def _scan_cache_recency(norm: str, *, max_files: int = 5000) -> tuple[float, bool]:
        """Return (age_hours, truncated). Callers MUST fail closed when truncated."""
        latest_m = os.lstat(norm).st_mtime
        checked = 0
        truncated = False
        for dp, _dns, fns in os.walk(norm, followlinks=False):
            for fn in fns:
                checked += 1
                try:
                    mt = os.lstat(os.path.join(dp, fn)).st_mtime
                    if mt > latest_m:
                        latest_m = mt
                except OSError:
                    pass
                if checked >= max_files:
                    truncated = True
                    break
            if truncated:
                break
        return max(0.0, (time.time() - latest_m) / 3600.0), truncated

    @classmethod
    def discover_caches(
        cls,
        search_roots: list[str],
        *,
        home: str | None = None,
        stale_hours: float = 72.0,
        protected_exclusions: list[str] | tuple[str, ...] = (),
        include_shared_global: bool = True,
    ) -> dict:
        active_cwds, live_ps = _live_process_snapshot()
        home_dir = os.path.normpath(os.path.abspath(home or os.path.expanduser("~")))
        items: list[dict] = []
        seen: set[str] = set()

        def _eval_cache(
            path: str,
            ecosystem: str,
            shared: bool,
            regen_cost: float,
            min_stale_h: float,
            *,
            project_root: str | None = None,
            ai_model: bool = False,
        ) -> None:
            norm = os.path.normpath(os.path.abspath(path))
            if norm in seen or not os.path.isdir(norm) or os.path.islink(norm):
                return
            seen.add(norm)
            reasons: list[str] = []
            denied, deny_reason = jualm_intelligence.hard_deny_check(norm, protected_exclusions=protected_exclusions)
            if denied:
                reasons.append(f"hard_deny:{deny_reason}")
            if ai_model:
                reasons.append("ai_model_cache_high_regen_cost_protected")
            real_project = project_root or (os.path.dirname(norm) if not shared else norm)
            if _is_path_active(norm, active_cwds, live_ps) or (not shared and _is_path_active(real_project, active_cwds, live_ps)):
                reasons.append("active_cache_or_project_in_use")
            try:
                age_h, truncated = cls._scan_cache_recency(norm)
            except OSError:
                age_h, truncated = 0.0, True
            if truncated and age_h >= min_stale_h:
                reasons.append("recency_scan_truncated_fail_closed")
            if age_h < min_stale_h:
                reasons.append(f"recently_used:{age_h:.1f}h<{min_stale_h}h")
            if shared and regen_cost >= 0.6:
                reasons.append("reusable_shared_cache_high_redownload_cost")

            sz = _measure_tree(norm, max_entries=50_000)
            if sz["allocated_bytes"] < 4096 and not reasons:
                return
            decision = CLASS_A if not reasons else (CLASS_C if shared and not ai_model and "active_cache_or_project_in_use" not in reasons else CLASS_D)
            items.append(
                {
                    "kind": "build_cache",
                    "path": norm,
                    "project_root": real_project,
                    "ecosystem": ecosystem,
                    "is_shared_cache": shared,
                    "age_hours": round(age_h, 2),
                    "regen_cost_score": regen_cost,
                    "logical_bytes": sz["logical_bytes"],
                    "allocated_bytes": sz["allocated_bytes"],
                    "expected_physical_bytes": sz["allocated_bytes"],
                    "files": sz["files"],
                    "decision_class": decision,
                    "reasons": reasons if reasons else ["cold_regenerable_build_cache"],
                }
            )

        # 1. Scan project-local build caches inside search_roots
        for root in search_roots:
            rnorm = os.path.normpath(os.path.abspath(root))
            if not os.path.isdir(rnorm) or os.path.islink(rnorm):
                continue
            for dirpath, dirnames, filenames in os.walk(rnorm, followlinks=False):
                depth = 0 if dirpath == rnorm else os.path.relpath(dirpath, rnorm).count(os.sep) + 1
                for rel_sub, eco, markers, cost in cls.PROJECT_CACHE_RULES:
                    cand = os.path.join(dirpath, rel_sub)
                    if os.path.isdir(cand) and not os.path.islink(cand):
                        if any(os.path.exists(os.path.join(dirpath, m)) for m in markers):
                            _eval_cache(cand, eco, False, cost, stale_hours, project_root=dirpath)
                # Stale project node_modules ONLY when lockfile present
                nm = os.path.join(dirpath, "node_modules")
                if os.path.isdir(nm) and not os.path.islink(nm):
                    has_lock = any(
                        os.path.isfile(os.path.join(dirpath, lf))
                        for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")
                    )
                    if has_lock:
                        _eval_cache(nm, "node_modules", False, 0.75, max(stale_hours, 168.0), project_root=dirpath)
                if depth >= 2:
                    dirnames[:] = []
                else:
                    dirnames[:] = [d for d in sorted(dirnames) if d not in ("node_modules", ".git", ".build", "target", ".venv")]

        # 2. Shared global caches (distinguished carefully from disposable project caches!)
        if include_shared_global:
            shared_specs = [
                (os.path.join(home_dir, "Library", "Developer", "Xcode", "DerivedData"), "xcode_derived_data", False, 0.35, stale_hours, False),
                (os.path.join(home_dir, "Library", "Caches", "Homebrew"), "homebrew", True, 0.25, max(stale_hours, 168.0), False),
                (os.path.join(home_dir, "Library", "Caches", "ms-playwright"), "playwright_browsers", True, 0.75, 336.0, False),
                (os.path.join(home_dir, ".npm", "_cacache"), "npm_global", True, 0.70, 336.0, False),
                (os.path.join(home_dir, ".cache", "pip"), "pip_global", True, 0.65, 336.0, False),
                (os.path.join(home_dir, ".cache", "uv"), "uv_global", True, 0.65, 336.0, False),
                (os.path.join(home_dir, ".cache", "huggingface"), "ai_models_hf", True, 1.0, 9999.0, True),
                (os.path.join(home_dir, ".ollama", "models"), "ai_models_ollama", True, 1.0, 9999.0, True),
                (os.path.join(home_dir, ".gradle", "caches"), "gradle_global", True, 0.70, 336.0, False),
                (os.path.join(home_dir, "Library", "Developer", "CoreSimulator", "Caches"), "coresimulator_caches", True, 0.35, max(stale_hours, 168.0), False),
                (os.path.join(home_dir, "Library", "Caches", "Yarn"), "yarn_global", True, 0.50, 336.0, False),
                (os.path.join(home_dir, "Library", "Caches", "pip"), "pip_macos_cache", True, 0.50, 336.0, False),
                (os.path.join(home_dir, "Library", "Caches", "Codex"), "codex_macos_cache", True, 0.40, max(stale_hours, 168.0), False),
                (os.path.join(home_dir, "Library", "pnpm", "store"), "pnpm_store", True, 0.70, 336.0, False),
                (os.path.join(home_dir, ".cargo", "registry", "cache"), "cargo_registry_cache", True, 0.65, 336.0, False),
            ]
            for spath, eco, is_sh, cost, min_h, is_ai in shared_specs:
                if os.path.isdir(spath):
                    _eval_cache(spath, eco, is_sh, cost, min_h, project_root=spath, ai_model=is_ai)

        items.sort(key=lambda x: (0 if x["decision_class"] == CLASS_A else 1, -x["allocated_bytes"]))
        eligible = [i for i in items if i["decision_class"] == CLASS_A]
        return {
            "schema": "jualm.build-caches.v2",
            "total_caches": len(items),
            "eligible_count": len(eligible),
            "eligible_allocated_bytes": sum(i["allocated_bytes"] for i in eligible),
            "total_allocated_bytes": sum(i["allocated_bytes"] for i in items),
            "caches": items,
        }

    @classmethod
    def collect_cache(cls, cache_path: str, *, stale_hours: float = 72.0, protected_exclusions: list[str] | tuple[str, ...] = (), dry_run: bool = False) -> dict:
        norm = os.path.normpath(os.path.abspath(cache_path))
        denied, deny_reason = jualm_intelligence.hard_deny_check(norm, protected_exclusions=protected_exclusions)
        if denied:
            return {"path": norm, "status": "KEEP_HARD_DENY", "reason": deny_reason, "allocated_bytes_removed": 0}
        cloud, cloud_reason = jualm_discovery.is_cloud_only_or_synced(norm)
        if cloud:
            return {"path": norm, "status": "KEEP_CLOUD_PROTECTED", "reason": cloud_reason, "allocated_bytes_removed": 0}
        rule_match = cls._match_project_cache_rule(norm)
        if rule_match is None:
            return {"path": norm, "status": "KEEP_UNVERIFIED_NON_CACHE_PATH", "allocated_bytes_removed": 0}
        proj_root, _eco, _cost, extra_stale = rule_match
        eff_stale = max(float(stale_hours), extra_stale)
        active_cwds, live_ps = _live_process_snapshot()
        if _is_path_active(norm, active_cwds, live_ps) or _is_path_active(proj_root, active_cwds, live_ps):
            return {"path": norm, "status": "KEEP_ACTIVE_IN_USE", "allocated_bytes_removed": 0}
        if os.path.exists(os.path.join(norm, ".git")):
            return {"path": norm, "status": "KEEP_GIT_ROOT_REFUSED", "allocated_bytes_removed": 0}
        try:
            age_h, truncated = cls._scan_cache_recency(norm)
        except OSError:
            return {"path": norm, "status": "KEEP_RECENCY_UNVERIFIABLE", "allocated_bytes_removed": 0}
        if truncated or age_h < eff_stale:
            return {"path": norm, "status": "KEEP_RECENT_OR_TRUNCATED", "age_hours": round(age_h, 2), "allocated_bytes_removed": 0}
        sz = _measure_tree(norm, max_entries=50_000)
        if dry_run:
            return {"path": norm, "status": "DRY_RUN_ELIGIBLE", "allocated_bytes": sz["allocated_bytes"], "allocated_bytes_removed": 0}
        files_rm, alloc_rm = _safe_remove_directory_tree(norm, forbid_git=True, protected_exclusions=protected_exclusions)
        return {
            "path": norm,
            "status": "COLLECTED_BUILD_CACHE",
            "files_removed": files_rm,
            "logical_bytes_removed": sz["logical_bytes"],
            "allocated_bytes_removed": alloc_rm,
        }


# ---------------------------------------------------------------------------
# L5-E: Archive, Installer & Download Intelligence (AT11, AT12)
# ---------------------------------------------------------------------------
class ArchiveInstallerAdapter:
    """Verify extracted archives and completed installers while protecting standalone backups."""

    ARCHIVE_EXTS = frozenset({"zip", "tar", "tgz", "gz", "dmg", "pkg"})

    @staticmethod
    def _strip_dot_slash(rel: str) -> str:
        while rel.startswith("./"):
            rel = rel[2:]
        return rel

    @staticmethod
    def _open_extracted_nofollow(extract_dir: str, rel: str) -> tuple[int, os.stat_result] | None:
        """Open extracted regular file strictly within extract_dir via O_NOFOLLOW + SF_DATALESS check."""
        parts = [p for p in rel.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            return None
        try:
            epfd, eleaf = disk._open_parent(extract_dir)
            try:
                cur_fd = os.open(eleaf, disk._DIR_FLAGS, dir_fd=epfd)
            finally:
                os.close(epfd)
        except OSError:
            return None
        try:
            root_dev = int(os.fstat(cur_fd).st_dev)
            for comp in parts[:-1]:
                nxt = os.open(comp, disk._DIR_FLAGS, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
                if int(os.fstat(cur_fd).st_dev) != root_dev:
                    return None
            leaf = parts[-1]
            pre = os.stat(leaf, dir_fd=cur_fd, follow_symlinks=False)
            if not stat.S_ISREG(pre.st_mode) or pre.st_uid != os.getuid() or (getattr(pre, "st_flags", 0) & jualm_discovery.SF_DATALESS):
                return None
            ffd = os.open(leaf, jualm._FILE_FLAGS, dir_fd=cur_fd)
            fst = os.fstat(ffd)
            if (fst.st_dev, fst.st_ino) != (pre.st_dev, pre.st_ino) or int(fst.st_dev) != root_dev:
                os.close(ffd)
                return None
            return ffd, fst
        except OSError:
            return None
        finally:
            try:
                os.close(cur_fd)
            except OSError:
                pass

    @classmethod
    def _verify_zip_extracted(cls, zip_path: str, extract_dir: str, *, max_members: int = 2000, max_total_bytes: int = 2 * 1024 * 1024 * 1024) -> tuple[bool, str]:
        if not os.path.isdir(extract_dir) or os.path.islink(extract_dir):
            return False, "extracted_dir_missing"
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                infos = [i for i in zf.infolist() if not i.is_dir() and not i.filename.startswith("__MACOSX/")]
                if not infos or len(infos) > max_members:
                    return False, "empty_or_too_many_members"
                top_dirs = {i.filename.split("/", 1)[0] for i in infos if "/" in i.filename}
                strip_prefix = next(iter(top_dirs)) + "/" if len(top_dirs) == 1 and all(i.filename.startswith(next(iter(top_dirs)) + "/") for i in infos) else ""
                total_read = 0
                for info in infos:
                    # Reject symlink entries stored in UNIX external_attr
                    if ((info.external_attr >> 16) & 0o170000) == stat.S_IFLNK:
                        return False, f"archive_contains_symlink:{info.filename}"
                    rel = cls._strip_dot_slash(info.filename)
                    if rel.startswith("/") or ".." in rel.split("/"):
                        return False, "unsafe_archive_member_path"
                    opened = cls._open_extracted_nofollow(extract_dir, rel)
                    if opened is None and strip_prefix and rel.startswith(strip_prefix):
                        opened = cls._open_extracted_nofollow(extract_dir, rel[len(strip_prefix) :])
                    if opened is None:
                        return False, f"member_missing:{rel}"
                    ffd, st = opened
                    try:
                        if int(st.st_size) != int(info.file_size):
                            return False, f"member_size_mismatch:{rel}"
                        h_arc = hashlib.sha256()
                        with zf.open(info, "r") as mfh:
                            while True:
                                chunk = mfh.read(262144)
                                if not chunk:
                                    break
                                total_read += len(chunk)
                                if total_read > max_total_bytes:
                                    return False, "archive_decompressed_budget_exceeded"
                                h_arc.update(chunk)
                        h_disk, _ = jualm._sha256_fd(ffd, max_bytes=max_total_bytes)
                        if h_arc.hexdigest() != h_disk:
                            return False, f"member_sha256_mismatch:{rel}"
                    finally:
                        os.close(ffd)
                return True, f"all_{len(infos)}_zip_members_sha256_verified"
        except (OSError, zipfile.BadZipFile, jualm.JualmError):
            return False, "invalid_zip_archive"

    @classmethod
    def _verify_tar_extracted(cls, tar_path: str, extract_dir: str, *, max_members: int = 2000, max_total_bytes: int = 2 * 1024 * 1024 * 1024) -> tuple[bool, str]:
        if not os.path.isdir(extract_dir) or os.path.islink(extract_dir):
            return False, "extracted_dir_missing"
        try:
            with tarfile.open(tar_path, "r:*") as tf:
                all_members = tf.getmembers()
                if len(all_members) > max_members * 2:
                    return False, "too_many_tar_members"
                for m in all_members:
                    if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                        return False, f"archive_contains_special_member:{m.name}"
                members = [m for m in all_members if m.isfile()]
                if not members or len(members) > max_members:
                    return False, "empty_or_too_many_members"
                rels = [cls._strip_dot_slash(m.name) for m in members]
                top_dirs = {r.split("/", 1)[0] for r in rels if "/" in r}
                strip_prefix = next(iter(top_dirs)) + "/" if len(top_dirs) == 1 else ""
                total_read = 0
                for m, rel in zip(members, rels):
                    if rel.startswith("/") or ".." in rel.split("/"):
                        return False, "unsafe_tar_member_path"
                    opened = cls._open_extracted_nofollow(extract_dir, rel)
                    if opened is None and strip_prefix and rel.startswith(strip_prefix):
                        opened = cls._open_extracted_nofollow(extract_dir, rel[len(strip_prefix) :])
                    if opened is None:
                        return False, f"member_missing:{rel}"
                    ffd, st = opened
                    try:
                        if int(st.st_size) != int(m.size):
                            return False, f"member_size_mismatch:{rel}"
                        ef = tf.extractfile(m)
                        if ef is None:
                            return False, f"member_unreadable:{rel}"
                        h_arc = hashlib.sha256()
                        while True:
                            chunk = ef.read(262144)
                            if not chunk:
                                break
                            total_read += len(chunk)
                            if total_read > max_total_bytes:
                                return False, "archive_decompressed_budget_exceeded"
                            h_arc.update(chunk)
                        h_disk, _ = jualm._sha256_fd(ffd, max_bytes=max_total_bytes)
                        if h_arc.hexdigest() != h_disk:
                            return False, f"member_sha256_mismatch:{rel}"
                    finally:
                        os.close(ffd)
                return True, f"all_{len(members)}_tar_members_sha256_verified"
        except (OSError, tarfile.TarError, jualm.JualmError):
            return False, "invalid_tar_archive"

    @classmethod
    def evaluate_archive(
        cls,
        archive_path: str,
        *,
        applications_dir: str = "/Applications",
        stale_hours: float = 72.0,
        protected_exclusions: list[str] | tuple[str, ...] = (),
    ) -> dict:
        norm = os.path.normpath(os.path.abspath(archive_path))
        denied, deny_reason = jualm_intelligence.hard_deny_check(norm, protected_exclusions=protected_exclusions)
        if denied:
            return {"path": norm, "decision_class": CLASS_D, "reason": deny_reason, "logical_bytes": 0, "allocated_bytes": 0}
        try:
            st = os.lstat(norm)
        except OSError:
            return {"path": norm, "decision_class": CLASS_D, "reason": "missing_or_unreadable", "logical_bytes": 0, "allocated_bytes": 0}
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return {"path": norm, "decision_class": CLASS_D, "reason": "not_regular_file", "logical_bytes": 0, "allocated_bytes": 0}

        logical_b = int(st.st_size)
        alloc_b = int(getattr(st, "st_blocks", 0) * 512)
        age_h = max(0.0, (time.time() - st.st_mtime) / 3600.0)
        base = os.path.basename(norm)
        low = base.lower()

        # AT12: Standalone backups are explicitly protected unless proven extracted/preserved AND non-backup
        is_backup_named = bool(jualm_intelligence.BACKUP_MARKER_RE.search(norm))
        parent = os.path.dirname(norm)

        stem = base
        for suf in (".tar.gz", ".tgz", ".tar", ".zip", ".gz", ".dmg", ".pkg"):
            if low.endswith(suf):
                stem = base[: -len(suf)]
                break

        if is_backup_named:
            return {
                "kind": "archive_or_installer",
                "path": norm,
                "logical_bytes": logical_b,
                "allocated_bytes": alloc_b,
                "decision_class": CLASS_D,
                "reason": "independently_valuable_backup_protected",
                "verified_preserved_path": "",
            }

        if low.endswith(".zip"):
            sib = os.path.join(parent, stem)
            ok, detail = cls._verify_zip_extracted(norm, sib)
            if ok and age_h >= stale_hours:
                return {
                    "kind": "archive_or_installer",
                    "path": norm,
                    "logical_bytes": logical_b,
                    "allocated_bytes": alloc_b,
                    "decision_class": CLASS_B,
                    "reason": detail,
                    "verified_preserved_path": sib,
                }
            return {
                "kind": "archive_or_installer",
                "path": norm,
                "logical_bytes": logical_b,
                "allocated_bytes": alloc_b,
                "decision_class": CLASS_D,
                "reason": detail if not ok else f"archive_recent:{age_h:.1f}h<{stale_hours}h",
                "verified_preserved_path": sib if ok else "",
            }

        if low.endswith((".tar.gz", ".tgz", ".tar")):
            sib = os.path.join(parent, stem)
            ok, detail = cls._verify_tar_extracted(norm, sib)
            if ok and age_h >= stale_hours:
                return {
                    "kind": "archive_or_installer",
                    "path": norm,
                    "logical_bytes": logical_b,
                    "allocated_bytes": alloc_b,
                    "decision_class": CLASS_B,
                    "reason": detail,
                    "verified_preserved_path": sib,
                }
            return {
                "kind": "archive_or_installer",
                "path": norm,
                "logical_bytes": logical_b,
                "allocated_bytes": alloc_b,
                "decision_class": CLASS_D,
                "reason": detail if not ok else f"archive_recent:{age_h:.1f}h<{stale_hours}h",
                "verified_preserved_path": sib if ok else "",
            }

        if low.endswith((".dmg", ".pkg")):
            installed_match = ""
            if os.path.isdir(applications_dir):
                clean_stem = re.sub(r"[-_ ]?(?:v?\d+(?:\.\d+)*|arm64|x86_64|universal|macos|darwin|installer)$", "", stem, flags=re.IGNORECASE).strip(" -_.")
                try:
                    for app in sorted(os.listdir(applications_dir)):
                        if not app.endswith(".app"):
                            continue
                        app_stem = app[:-4]
                        # Exact app name match only — NEVER substring match, and keep CLASS_C (approval required)!
                        if clean_stem and len(clean_stem) >= 3 and app_stem.lower() == clean_stem.lower():
                            installed_match = os.path.join(applications_dir, app)
                            break
                except OSError:
                    pass
            if installed_match and age_h >= stale_hours:
                return {
                    "kind": "archive_or_installer",
                    "path": norm,
                    "logical_bytes": logical_b,
                    "allocated_bytes": alloc_b,
                    "decision_class": CLASS_C,
                    "reason": f"installer_candidate_review_required:{os.path.basename(installed_match)}",
                    "verified_preserved_path": installed_match,
                }
            return {
                "kind": "archive_or_installer",
                "path": norm,
                "logical_bytes": logical_b,
                "allocated_bytes": alloc_b,
                "decision_class": CLASS_D,
                "reason": "installer_not_verified_installed_or_recent",
                "verified_preserved_path": installed_match,
            }

        return {
            "kind": "archive_or_installer",
            "path": norm,
            "logical_bytes": logical_b,
            "allocated_bytes": alloc_b,
            "decision_class": CLASS_D,
            "reason": "archive_contents_not_independently_verified",
            "verified_preserved_path": "",
        }

    @classmethod
    def discover_archives(
        cls,
        search_roots: list[str],
        *,
        applications_dir: str = "/Applications",
        stale_hours: float = 72.0,
        protected_exclusions: list[str] | tuple[str, ...] = (),
        max_items: int = 300,
    ) -> dict:
        found = []
        for root in search_roots:
            rnorm = os.path.normpath(os.path.abspath(root))
            if not os.path.isdir(rnorm) or os.path.islink(rnorm):
                continue
            for dp, dns, fns in os.walk(rnorm, followlinks=False):
                dns[:] = [d for d in sorted(dns) if d not in jualm_discovery.SKIP_RAW_DESCENT_NAMES and d not in ("node_modules", ".build", ".venv")]
                for fn in sorted(fns):
                    if len(found) >= max_items:
                        break
                    ext = Path(fn).suffix.lower().lstrip(".")
                    if ext not in cls.ARCHIVE_EXTS:
                        continue
                    found.append(
                        cls.evaluate_archive(
                            os.path.join(dp, fn),
                            applications_dir=applications_dir,
                            stale_hours=stale_hours,
                            protected_exclusions=protected_exclusions,
                        )
                    )
                if len(found) >= max_items:
                    break
        eligible = [f for f in found if f["decision_class"] == CLASS_B]
        return {
            "schema": "jualm.archives.v2",
            "total_archives": len(found),
            "eligible_count": len(eligible),
            "eligible_allocated_bytes": sum(f["allocated_bytes"] for f in eligible),
            "total_allocated_bytes": sum(f["allocated_bytes"] for f in found),
            "items": found,
        }


# ---------------------------------------------------------------------------
# L5-F: Historical Agent Artifact Intelligence (AT18)
# ---------------------------------------------------------------------------
class AgentArtifactAdapter:
    """Detect abandoned agent sessions & temporary outputs while hard-protecting transcripts/memory."""

    @classmethod
    def discover_agent_artifacts(
        cls,
        *,
        home: str | None = None,
        broker: jualm.JualmBroker | None = None,
        stale_hours: float = 48.0,
    ) -> dict:
        home_dir = os.path.normpath(os.path.abspath(home or os.path.expanduser("~")))
        active_cwds, live_ps = _live_process_snapshot(include_lsof=False)
        protected_stores: list[dict] = []
        abandoned_items: list[dict] = []

        # 1. Inventory protected conversation/memory stores (SEPARATE archival policy, NEVER generic garbage!)
        protected_specs = [
            ("codex", "session_history", os.path.join(home_dir, ".codex", "sessions")),
            ("codex", "thread_history_db", os.path.join(home_dir, ".codex", "thread_history_1.sqlite")),
            ("claude", "session_history", os.path.join(home_dir, ".claude", "projects")),
            ("antigravity", "conversations", os.path.join(home_dir, ".gemini", "antigravity", "conversations")),
        ]
        for runtime, kind, p in protected_specs:
            if not os.path.exists(p):
                continue
            if os.path.isfile(p):
                st = os.lstat(p)
                sz = {"logical_bytes": int(st.st_size), "allocated_bytes": int(getattr(st, "st_blocks", 0) * 512), "files": 1}
            else:
                sz = _measure_tree(p, max_entries=50_000)
            protected_stores.append(
                {
                    "runtime": runtime,
                    "kind": kind,
                    "path": p,
                    "logical_bytes": sz["logical_bytes"],
                    "allocated_bytes": sz["allocated_bytes"],
                    "decision_class": CLASS_D,
                    "reason": "protected_agent_session_history_or_memory_separate_archival_policy",
                }
            )

        # 2. Detect abandoned JUALM sessions in broker DB (active status, untouched > stale_hours, no live process)
        if broker is not None:
            cutoff_ts = time.time() - stale_hours * 3600.0
            with broker._tx() as conn:
                rows = conn.execute("SELECT * FROM sessions WHERE status IN ('active','stopped_checkpoint','crashed')").fetchall()
                for s in rows:
                    sdir = s["scratch_dir"]
                    if not sdir or not os.path.isdir(sdir):
                        continue
                    try:
                        mt = os.lstat(sdir).st_mtime
                    except OSError:
                        continue
                    in_use = _is_path_active(sdir, active_cwds, live_ps) or (s["session_id"] in live_ps)
                    if mt < cutoff_ts and not in_use:
                        sz = _measure_tree(sdir, max_entries=20_000)
                        abandoned_items.append(
                            {
                                "runtime": s["provider"],
                                "kind": "abandoned_agent_session_scratch",
                                "session_id": s["session_id"],
                                "task_id": s["task_id"],
                                "path": sdir,
                                "age_hours": round((time.time() - mt) / 3600.0, 2),
                                "logical_bytes": sz["logical_bytes"],
                                "allocated_bytes": sz["allocated_bytes"],
                                "decision_class": CLASS_C,
                                "reason": "interrupted_or_abandoned_session_detected_enroll_for_verification",
                            }
                        )

        # 3. Inspect known agent temporary directories (.codex/.tmp, .gemini/tmp, .gemini/antigravity/browser_recordings)
        temp_specs = [
            ("codex", "agent_tmp", os.path.join(home_dir, ".codex", ".tmp")),
            ("gemini", "agent_tmp", os.path.join(home_dir, ".gemini", "tmp")),
            ("antigravity", "browser_recordings", os.path.join(home_dir, ".gemini", "antigravity", "browser_recordings")),
        ]
        for runtime, kind, tdir in temp_specs:
            if not os.path.isdir(tdir) or os.path.islink(tdir):
                continue
            try:
                for entry in sorted(os.listdir(tdir))[:100]:
                    ep = os.path.join(tdir, entry)
                    try:
                        st = os.lstat(ep)
                    except OSError:
                        continue
                    age_h = max(0.0, (time.time() - st.st_mtime) / 3600.0)
                    if age_h < stale_hours or _is_path_active(ep, active_cwds, live_ps):
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        sz = _measure_tree(ep, max_entries=10_000)
                    elif stat.S_ISREG(st.st_mode):
                        sz = {"logical_bytes": int(st.st_size), "allocated_bytes": int(getattr(st, "st_blocks", 0) * 512), "files": 1}
                    else:
                        continue
                    abandoned_items.append(
                        {
                            "runtime": runtime,
                            "kind": kind,
                            "path": ep,
                            "age_hours": round(age_h, 2),
                            "logical_bytes": sz["logical_bytes"],
                            "allocated_bytes": sz["allocated_bytes"],
                            "decision_class": CLASS_A if kind == "agent_tmp" else CLASS_C,
                            "reason": "stale_abandoned_agent_temp_output" if kind == "agent_tmp" else "stale_agent_capture_review_or_archive",
                        }
                    )
            except OSError:
                continue

        return {
            "schema": "jualm.agent-artifacts.v2",
            "protected_stores_count": len(protected_stores),
            "protected_allocated_bytes": sum(p["allocated_bytes"] for p in protected_stores),
            "abandoned_items_count": len(abandoned_items),
            "abandoned_allocated_bytes": sum(a["allocated_bytes"] for a in abandoned_items),
            "protected_stores": protected_stores,
            "abandoned_items": abandoned_items,
        }
