"""Discovery-only candidate classifier adapter wrapping pinned MIT agent-cleanup.

Upstream ``REMOVE`` is strictly a review candidate (``CANDIDATE_REVIEW_ONLY``),
never automatic deletion authorization. Unknown schemas, stale plans, trash
actions, remote branch mutations, and destructive upstream entrypoints fail closed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import time

VENDOR_DIR = Path(__file__).resolve().parent / "vendor" / "agent_cleanup"
PINNED_COMMIT = "8f8d610937d0af4d603cfb589470fc48b59fc5bc"
PINNED_VERSION = "1.0.0"
ALLOWED_SCAN_CATEGORIES = frozenset({"git", "artifacts", "archives", "caches", "agents"})
ALLOWED_ITEM_KINDS = frozenset(
    {"worktree", "branch", "orphan-worktree", "repo", "artifacts", "build-output", "archive", "backup", "cache", "agent-data"}
)
ALLOWED_UPSTREAM_CLASSES = frozenset({"REMOVE", "NEEDS-DECISION", "KEEP-ACTIVE", "SKIP"})


class ClassifierRefused(RuntimeError):
    """Raised when a mutating or unverified upstream capability is requested."""


def refuse_mutation(capability: str = "apply") -> None:
    raise ClassifierRefused(f"upstream capability {capability!r} is permanently disabled in JUALM discovery-only mode")


def verify_vendor_integrity(vendor_dir: Path | None = None) -> dict:
    root = Path(vendor_dir or VENDOR_DIR)
    manifest_path = root / "VENDOR_MANIFEST.json"
    if not manifest_path.is_file():
        raise ClassifierRefused("vendor manifest missing")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema") != "agent-pooper-scooper/vendor-manifest"
        or manifest.get("schema_version") != 1
        or manifest.get("name") != "agent-cleanup"
        or manifest.get("upstream_commit") != PINNED_COMMIT
        or manifest.get("license") != "MIT"
        or manifest.get("mode") != "discovery-only"
        or not isinstance(manifest.get("files"), dict)
    ):
        raise ClassifierRefused("vendor manifest schema or commit pin invalid")
    expected_files = manifest["files"]
    if set(expected_files) != {"LICENSE", "agent_cleanup.py"}:
        raise ClassifierRefused("vendor file set mismatch")
    verified_digests = {}
    for name, expected_sha in expected_files.items():
        fpath = root / name
        if not fpath.is_file() or fpath.is_symlink():
            raise ClassifierRefused(f"vendor file unavailable: {name}")
        digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if digest != expected_sha:
            raise ClassifierRefused(f"vendor file digest mismatch: {name}")
        verified_digests[name] = digest
    return {
        "verified": True,
        "name": "agent-cleanup",
        "upstream_url": manifest["upstream_url"],
        "upstream_commit": PINNED_COMMIT,
        "license": "MIT",
        "mode": "discovery-only",
        "cleanup_authorized": False,
        "files": verified_digests,
    }


def load_guarded_vendor_module(vendor_dir: Path | None = None):
    verify_vendor_integrity(vendor_dir)
    root = Path(vendor_dir or VENDOR_DIR)
    script = root / "agent_cleanup.py"
    spec = importlib.util.spec_from_file_location("agent_pooper_scooper._vendored_agent_cleanup", script)
    if spec is None or spec.loader is None:
        raise ClassifierRefused("unable to load vendored agent_cleanup")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def _blocked_apply(*_args, **_kwargs):
        refuse_mutation("apply")

    def _blocked_execute(*_args, **_kwargs):
        refuse_mutation("execute")

    def _blocked_rmtree(*_args, **_kwargs):
        refuse_mutation("safe_rmtree")

    def _blocked_rescue(*_args, **_kwargs):
        refuse_mutation("rescue_branch")

    def _blocked_trash(*_args, **_kwargs):
        refuse_mutation("trash")

    def _blocked_cmd_scan(*_args, **_kwargs):
        refuse_mutation("cmd_scan")

    module.cmd_apply = _blocked_apply
    module.cmd_scan = _blocked_cmd_scan
    module.execute = _blocked_execute
    module.safe_rmtree = _blocked_rmtree
    module.rescue_branch = _blocked_rescue
    module.trash_items = _blocked_trash
    module.main = _blocked_apply
    return module


def _classify_item(item: object) -> tuple[dict, bool]:
    if not isinstance(item, dict):
        return {
            "kind": "unknown",
            "path": "",
            "upstream_class": "UNKNOWN",
            "jualm_decision": "KEEP",
            "review_category": "malformed_item",
            "auto_delete_eligible": False,
            "size_bytes": 0,
            "reason": "malformed_item_schema",
        }, False
    kind = item.get("kind")
    cls = item.get("class")
    path = item.get("path", "")
    note = item.get("note", "")
    size = item.get("size", 0)
    if (
        not isinstance(kind, str)
        or kind not in ALLOWED_ITEM_KINDS
        or not isinstance(cls, str)
        or cls not in ALLOWED_UPSTREAM_CLASSES
        or not isinstance(path, str)
        or not isinstance(note, str)
        or type(size) is not int
        or size < 0
    ):
        return {
            "kind": kind if isinstance(kind, str) else "unknown",
            "path": path if isinstance(path, str) else "",
            "upstream_class": cls if isinstance(cls, str) else "UNKNOWN",
            "jualm_decision": "KEEP",
            "review_category": "unsupported_or_invalid_entry",
            "auto_delete_eligible": False,
            "size_bytes": size if type(size) is int and size >= 0 else 0,
            "reason": "unsupported_kind_class_or_size",
        }, False

    if kind in ("archive", "backup"):
        review_category = "legacy_archive_or_backup"
    elif kind in ("worktree", "orphan-worktree", "branch", "repo"):
        review_category = "legacy_git_or_worktree"
    elif kind == "agent-data":
        review_category = "legacy_agent_logs"
    elif kind == "cache":
        review_category = "tool_native_cache"
    else:
        review_category = "project_build_artifacts"

    # Upstream REMOVE is strictly a candidate hint requiring a separate exact-plan review;
    # every other upstream class resolves to KEEP.
    decision = "CANDIDATE_REVIEW_ONLY" if cls == "REMOVE" else "KEEP"
    return {
        "kind": kind,
        "path": path,
        "repo": item.get("repo", "") if isinstance(item.get("repo", ""), str) else "",
        "branch": item.get("branch", "") if isinstance(item.get("branch", ""), str) else "",
        "fingerprint": item.get("fingerprint", "") if isinstance(item.get("fingerprint", ""), str) else "",
        "upstream_class": cls,
        "jualm_decision": decision,
        "review_category": review_category,
        "auto_delete_eligible": False,
        "size_bytes": size,
        "reason": note,
    }, True


def classify_scan_plan(plan: object, *, max_age_hours: float = 24.0, now: float | None = None) -> dict:
    """Validate and map an agent-cleanup scan plan into fail-closed JUALM candidates."""
    current = time.time() if now is None else now
    if (
        not isinstance(plan, dict)
        or plan.get("version") != PINNED_VERSION
        or type(plan.get("created_ts")) not in (int, float)
        or not math.isfinite(plan["created_ts"])
        or plan["created_ts"] > current + 60
        or (current - plan["created_ts"]) > max_age_hours * 3600
        or not isinstance(plan.get("items"), list)
    ):
        raw_items = plan.get("items") if isinstance(plan, dict) and isinstance(plan.get("items"), list) else []
        forced = []
        for entry in raw_items[:256]:
            mapped, _ = _classify_item(entry)
            mapped["jualm_decision"] = "KEEP"
            mapped["reason"] = "plan_schema_or_freshness_invalid"
            forced.append(mapped)
        return {
            "schema": "agent-pooper-scooper/cleanup-classification",
            "schema_version": 1,
            "status": "KEEP_FAIL_CLOSED",
            "cleanup_authorized": False,
            "vendor_commit": PINNED_COMMIT,
            "candidates": forced,
            "summary": {
                "total": len(forced),
                "candidate_review_only": 0,
                "keep": len(forced),
                "candidate_bytes": 0,
            },
        }

    mapped_items = []
    all_valid = True
    for raw in plan["items"]:
        mapped, valid = _classify_item(raw)
        if not valid:
            all_valid = False
        mapped_items.append(mapped)

    if not all_valid:
        for m in mapped_items:
            m["jualm_decision"] = "KEEP"
            m["auto_delete_eligible"] = False
        return {
            "schema": "agent-pooper-scooper/cleanup-classification",
            "schema_version": 1,
            "status": "KEEP_FAIL_CLOSED",
            "cleanup_authorized": False,
            "vendor_commit": PINNED_COMMIT,
            "candidates": mapped_items,
            "summary": {
                "total": len(mapped_items),
                "candidate_review_only": 0,
                "keep": len(mapped_items),
                "candidate_bytes": 0,
            },
        }

    review_candidates = [m for m in mapped_items if m["jualm_decision"] == "CANDIDATE_REVIEW_ONLY"]
    return {
        "schema": "agent-pooper-scooper/cleanup-classification",
        "schema_version": 1,
        "status": "COMPLETED_READ_ONLY",
        "cleanup_authorized": False,
        "vendor_commit": PINNED_COMMIT,
        "candidates": mapped_items,
        "summary": {
            "total": len(mapped_items),
            "candidate_review_only": len(review_candidates),
            "keep": len(mapped_items) - len(review_candidates),
            "candidate_bytes": sum(m["size_bytes"] for m in review_candidates),
        },
    }


def scan_legacy_candidates(
    roots: list[str] | tuple[str, ...] = (),
    *,
    repos: list[str] | tuple[str, ...] = (),
    stale_days: int = 14,
    keep_days: int = 30,
    recent_hours: int = 24,
    min_size: int = 20 * 1024 * 1024,
    depth: int = 2,
    categories: list[str] | tuple[str, ...] = ("git", "artifacts", "archives"),
    cwds: list[str] | None = None,
    tree_limit: int = 25_000,
) -> dict:
    """Run a bounded read-only legacy scan without writing to XDG state or touching remotes/trash."""
    requested = set(categories)
    if not requested or not requested.issubset(ALLOWED_SCAN_CATEGORIES):
        raise ClassifierRefused("unsupported or disallowed scan categories")
    if depth < 1 or depth > 4 or tree_limit < 1 or tree_limit > 200_000:
        raise ClassifierRefused("unbounded legacy scan depth or tree limit")

    mod = load_guarded_vendor_module()
    mod.NOW = time.time()
    mod.TREE_LIMIT = tree_limit
    mod.AGENT_WORKTREE_ROOTS = []
    # Disable gh network queries and implicit global worktree roots inside bounded local classification
    prev_no_gh = os.environ.get("AGENT_CLEANUP_NO_GH")
    prev_wt_roots = os.environ.pop("AGENT_CLEANUP_WORKTREE_ROOTS", None)
    os.environ["AGENT_CLEANUP_NO_GH"] = "1"
    orig_cwds = mod.process_cwds
    if cwds is not None:
        mod.process_cwds = lambda: list(cwds)
    try:
        opts = argparse.Namespace(
            repo=[os.path.abspath(r) for r in repos],
            root=[os.path.abspath(r) for r in roots],
            agent_root=[],
            only=sorted(requested),
            base=None,
            stale_days=max(1, int(stale_days)),
            keep_days=max(1, int(keep_days)),
            recent_hours=max(0, int(recent_hours)),
            min_size=max(0, int(min_size)),
            depth=int(depth),
            fetch=False,
            remote=False,
            all=True,
            json=True,
        )
        items = mod.scan(opts)
    finally:
        mod.process_cwds = orig_cwds
        if prev_no_gh is None:
            os.environ.pop("AGENT_CLEANUP_NO_GH", None)
        else:
            os.environ["AGENT_CLEANUP_NO_GH"] = prev_no_gh
        if prev_wt_roots is not None:
            os.environ["AGENT_CLEANUP_WORKTREE_ROOTS"] = prev_wt_roots

    plan = {
        "version": mod.VERSION,
        "created_ts": mod.NOW,
        "options": {"only": sorted(requested), "remote": False, "fetch": False},
        "items": items,
    }
    return classify_scan_plan(plan, now=mod.NOW)
