"""JUALM 2.0 Layer 6 — Autonomous Storage Target Controller, Priority Optimizer,
13-Metric Physical Storage Accounting, Self-Compaction, and File Room Bridge.

Core guarantees:
  * Configurable per-volume free-space targets (bytes OR percentage) with
    hysteresis; default 500 GiB on internal volume.
  * Internal SSD opportunities receive highest priority whenever internal
    free-space target is unmet (AT26).
  * Pressure tiers (normal/elevated/high/critical) throttle optional captures
    and prioritize reclamation — NEVER weaken safety gates (AT34).
  * 13 separate accounting metrics: never conflates logical bytes, apparent
    virtual disk sizes, or same-volume Trash/quarantine with physical reclaim
    (AT25, AT37, AT38).
  * Bounded self-compaction prevents JUALM DB/WAL/logs from unbounded growth
    (AT33).
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
import uuid

from . import (
    disk,
    jualm,
    jualm_adapters,
    jualm_discovery,
    jualm_intelligence,
)

CLASS_A = jualm_intelligence.CLASS_A
CLASS_B = jualm_intelligence.CLASS_B
CLASS_C = jualm_intelligence.CLASS_C
CLASS_D = jualm_intelligence.CLASS_D

DEFAULT_INTERNAL_TARGET_BYTES = 500 * 1024 * 1024 * 1024  # 500 GiB
DEFAULT_HYSTERESIS_BYTES = 25 * 1024 * 1024 * 1024        # 25 GiB


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _json_dumps(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _query_apfs_local_snapshots() -> list[str]:
    if sys.platform != "darwin":
        return []
    try:
        r = subprocess.run(
            ["/usr/bin/tmutil", "listlocalsnapshots", "/"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if r.returncode != 0:
            return []
        return [ln.strip() for ln in r.stdout.splitlines() if ln.strip().startswith("com.apple.")]
    except (OSError, subprocess.SubprocessError):
        return []


def _dir_tree_overhead_bytes(path: str) -> int:
    if not os.path.exists(path):
        return 0
    total = 0
    if os.path.isfile(path):
        try:
            return int(os.lstat(path).st_blocks * 512)
        except OSError:
            return 0
    for dp, _dns, fns in os.walk(path, followlinks=False):
        for fn in fns:
            try:
                total += int(os.lstat(os.path.join(dp, fn)).st_blocks * 512)
            except OSError:
                continue
    return total


def _measure_volume_capacity(mount_path: str) -> dict | None:
    try:
        v = disk.volume_usage(mount_path)
        return {
            "mount_path": mount_path,
            "device": int(v["device"]),
            "total_bytes": int(v["total_bytes"]),
            "free_bytes": int(v["free_bytes"]),
            "available_bytes": int(v["available_bytes"]),
            "free_percent": round(100.0 * v["available_bytes"] / v["total_bytes"], 2) if v["total_bytes"] > 0 else 0.0,
        }
    except OSError:
        return None


def _pressure_tier(available: int | None, target: int | None, hysteresis: int) -> str:
    if available is None:
        return "unknown"
    if target is None or target <= 0:
        return "normal"
    if available >= target + hysteresis:
        return "normal"
    if available >= target:
        return "normal"
    deficit = target - available
    if available < 50 * 1024 * 1024 * 1024 or deficit > target * 0.75:
        return "critical"
    if deficit > target * 0.40:
        return "high"
    return "elevated"


class StorageTargetController:
    """Autonomous closed-loop storage controller + policy manager + 13-metric accounting."""

    def __init__(self, broker: jualm.JualmBroker):
        self.broker = broker
        self.discovery = jualm_discovery.DiscoveryEngine(broker)
        self.intelligence = jualm_intelligence.RedundancyAndIntelligenceEngine(broker)
        self.enrollment = jualm_intelligence.LegacyEnrollmentBroker(broker)
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            self._ensure_default_internal_target(conn)

    def _ensure_default_internal_target(self, conn: sqlite3.Connection) -> None:
        existing = conn.execute("SELECT 1 FROM volume_targets WHERE volume_key='internal'").fetchone()
        if existing is None:
            mount = "/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/"
            pol = self.broker._get_policy(conn, "pressure_policy")
            target = int(pol.get("target_free_bytes", DEFAULT_INTERNAL_TARGET_BYTES))
            hyst = int(pol.get("hysteresis_bytes", DEFAULT_HYSTERESIS_BYTES))
            conn.execute(
                "INSERT INTO volume_targets(volume_key,mount_path,is_internal,target_free_bytes,"
                "target_free_percent,hysteresis_bytes,paused,updated_at) VALUES('internal',?,1,?,NULL,?,0,?)",
                (mount, target, hyst, _utc_now()),
            )

    # ------------------------------------------------------------------
    # Policy, Volume Target, Protected Exclusions & Kill-Switch Controls
    # ------------------------------------------------------------------
    def set_volume_target(
        self,
        volume_key: str,
        mount_path: str,
        *,
        is_internal: bool = True,
        target_free_bytes: int | None = None,
        target_free_percent: float | None = None,
        hysteresis_bytes: int = DEFAULT_HYSTERESIS_BYTES,
        paused: bool | None = None,
    ) -> dict:
        if target_free_bytes is not None and target_free_bytes < 0:
            raise jualm.JualmError("invalid_target_free_bytes")
        if target_free_percent is not None and not (0.0 <= float(target_free_percent) <= 95.0):
            raise jualm.JualmError("invalid_target_free_percent")
        now = _utc_now()
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            prev = conn.execute("SELECT paused FROM volume_targets WHERE volume_key=?", (volume_key,)).fetchone()
            eff_paused = int(paused) if paused is not None else (int(prev["paused"]) if prev else 0)
            conn.execute(
                "INSERT INTO volume_targets(volume_key,mount_path,is_internal,target_free_bytes,"
                "target_free_percent,hysteresis_bytes,paused,updated_at) VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(volume_key) DO UPDATE SET mount_path=excluded.mount_path,"
                "is_internal=excluded.is_internal,target_free_bytes=excluded.target_free_bytes,"
                "target_free_percent=excluded.target_free_percent,hysteresis_bytes=excluded.hysteresis_bytes,"
                "paused=excluded.paused,updated_at=excluded.updated_at",
                (
                    volume_key,
                    os.path.normpath(os.path.abspath(mount_path)),
                    1 if is_internal else 0,
                    target_free_bytes,
                    target_free_percent,
                    int(hysteresis_bytes),
                    eff_paused,
                    now,
                ),
            )
            if volume_key == "internal" and target_free_bytes is not None:
                pol = self.broker._get_policy(conn, "pressure_policy")
                pol["target_free_bytes"] = int(target_free_bytes)
                pol["hysteresis_bytes"] = int(hysteresis_bytes)
                self.broker._set_policy(conn, "pressure_policy", pol)
            return dict(conn.execute("SELECT * FROM volume_targets WHERE volume_key=?", (volume_key,)).fetchone())

    def set_volume_pause(self, volume_key: str, paused: bool) -> dict:
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            cur = conn.execute(
                "UPDATE volume_targets SET paused=?, updated_at=? WHERE volume_key=?",
                (1 if paused else 0, _utc_now(), volume_key),
            )
            if cur.rowcount != 1:
                raise jualm.JualmError("unknown_volume_target", volume_key)
            return dict(conn.execute("SELECT * FROM volume_targets WHERE volume_key=?", (volume_key,)).fetchone())

    def set_category_policy(
        self,
        category: str,
        *,
        mode: str,
        allowed_roots: list[str] | None = None,
        min_stale_hours: float | None = None,
        require_recovery_copy: bool | None = None,
        max_batch_bytes: int | None = None,
    ) -> dict:
        if mode not in ("auto_eligible", "review_only", "disabled", "protected_archive_only"):
            raise jualm.JualmError("invalid_policy_mode", mode)
        now = _utc_now()
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            prev = conn.execute("SELECT * FROM category_policies WHERE category=?", (category,)).fetchone()
            eff_roots = (
                [os.path.normpath(os.path.abspath(r)) for r in allowed_roots]
                if allowed_roots is not None
                else (json.loads(prev["allowed_roots_json"]) if prev else [])
            )
            eff_stale = float(min_stale_hours) if min_stale_hours is not None else (float(prev["min_stale_hours"]) if prev else 24.0)
            eff_rec = int(require_recovery_copy) if require_recovery_copy is not None else (int(prev["require_recovery_copy"]) if prev else 0)
            eff_max = int(max_batch_bytes) if max_batch_bytes is not None else (int(prev["max_batch_bytes"]) if prev else 10 * 1024**3)
            conn.execute(
                "INSERT INTO category_policies(category,mode,allowed_roots_json,min_stale_hours,"
                "require_recovery_copy,max_batch_bytes,updated_at) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(category) DO UPDATE SET mode=excluded.mode, allowed_roots_json=excluded.allowed_roots_json,"
                "min_stale_hours=excluded.min_stale_hours, require_recovery_copy=excluded.require_recovery_copy,"
                "max_batch_bytes=excluded.max_batch_bytes, updated_at=excluded.updated_at",
                (category, mode, _json_dumps(eff_roots), eff_stale, eff_rec, eff_max, now),
            )
            row = dict(conn.execute("SELECT * FROM category_policies WHERE category=?", (category,)).fetchone())
            row["allowed_roots"] = json.loads(row.pop("allowed_roots_json"))
            return row

    def list_policies(self) -> dict:
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            gpause = bool(self.broker._get_policy(conn, "global_pause").get("paused", False))
            cats = []
            for r in conn.execute("SELECT * FROM category_policies ORDER BY category").fetchall():
                d = dict(r)
                d["allowed_roots"] = json.loads(d.pop("allowed_roots_json") or "[]")
                d["require_recovery_copy"] = bool(d.get("require_recovery_copy"))
                cats.append(d)
            vols = []
            for r in conn.execute("SELECT * FROM volume_targets ORDER BY is_internal DESC, volume_key").fetchall():
                vd = dict(r)
                vd["is_internal"] = bool(vd.get("is_internal"))
                vd["paused"] = bool(vd.get("paused"))
                vols.append(vd)
            excls = [dict(r) for r in conn.execute("SELECT * FROM protected_exclusions ORDER BY path").fetchall()]
        return {"global_paused": gpause, "category_policies": cats, "volume_targets": vols, "protected_exclusions": excls}

    def add_protected_exclusion(self, path: str, reason: str = "owner_protected") -> dict:
        norm = os.path.normpath(os.path.abspath(path))
        eid = "excl_" + uuid.uuid4().hex[:12]
        now = _utc_now()
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            conn.execute(
                "INSERT OR REPLACE INTO protected_exclusions(exclusion_id,path,reason,created_at) VALUES(?,?,?,?)",
                (eid, norm, reason, now),
            )
            return dict(conn.execute("SELECT * FROM protected_exclusions WHERE path=?", (norm,)).fetchone())

    def remove_protected_exclusion(self, path: str) -> dict:
        norm = os.path.normpath(os.path.abspath(path))
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            cur = conn.execute("DELETE FROM protected_exclusions WHERE path=?", (norm,))
            return {"removed": cur.rowcount, "path": norm}

    # ------------------------------------------------------------------
    # Volume Evaluation & Priority Ranking (Section 7, AT26)
    # ------------------------------------------------------------------
    def evaluate_volumes(self) -> list[dict]:
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            targets = [dict(r) for r in conn.execute("SELECT * FROM volume_targets ORDER BY is_internal DESC, volume_key").fetchall()]
        results = []
        for t in targets:
            t["is_internal"] = bool(t.get("is_internal"))
            t["paused"] = bool(t.get("paused"))
            cap = _measure_volume_capacity(t["mount_path"])
            if cap is None:
                results.append(
                    {
                        **t,
                        "mounted": False,
                        "available_bytes": None,
                        "total_bytes": None,
                        "effective_target_bytes": t["target_free_bytes"],
                        "deficit_bytes": None,
                        "pressure_tier": "offline",
                        "target_met": False,
                    }
                )
                continue
            eff_target = t["target_free_bytes"]
            if eff_target is None and t["target_free_percent"] is not None:
                eff_target = int(cap["total_bytes"] * (float(t["target_free_percent"]) / 100.0))
            avail = cap["available_bytes"]
            deficit = max(0, eff_target - avail) if eff_target is not None else 0
            tier = _pressure_tier(avail, eff_target, int(t["hysteresis_bytes"]))
            results.append(
                {
                    **t,
                    **cap,
                    "mounted": True,
                    "effective_target_bytes": eff_target,
                    "deficit_bytes": deficit,
                    "pressure_tier": tier,
                    "target_met": (eff_target is None) or (avail >= eff_target),
                    "safety_gates_weakened": False,
                }
            )
        return results

    @staticmethod
    def rank_opportunities(opportunities: list[dict], volumes: list[dict]) -> list[dict]:
        """Priority optimization engine: maximizes net physical storage recovered.

        Internal SSD opportunities receive 10x urgency when internal free-space
        target is unmet (AT26). Small-file clusters rank after large high-yield items.
        """
        internal_unmet = any(v.get("is_internal") and v.get("mounted") and not v.get("target_met") for v in volumes)
        internal_devs = {v.get("device") for v in volumes if v.get("is_internal") and v.get("device") is not None}

        scored = []
        for opp in opportunities:
            cls_name = opp.get("decision_class", CLASS_D)
            ev_weight = {CLASS_A: 1.0, CLASS_B: 0.9, CLASS_C: 0.15, CLASS_D: 0.0}.get(cls_name, 0.0)
            phys = max(0, int(opp.get("expected_physical_bytes", opp.get("allocated_bytes", 0))))
            path = str(opp.get("path", ""))
            is_internal = bool(opp.get("is_internal", not path.startswith("/Volumes/")))
            if opp.get("dev") in internal_devs:
                is_internal = True
            urgency = 10.0 if (is_internal and internal_unmet) else (1.0 if is_internal else 0.5)
            regen = max(0.0, float(opp.get("regen_cost_score", 0.1)))
            risk = max(0.0, float(opp.get("risk_score", 0.1)))
            small_penalty = 0.25 if opp.get("is_small_file_cluster") else 1.0
            score = round((phys * urgency * ev_weight * small_penalty) / (1.0 + regen + risk * 2.0), 2)
            enriched = dict(opp)
            enriched["priority_score"] = score
            enriched["is_internal_volume"] = is_internal
            scored.append(enriched)
        scored.sort(key=lambda x: (-x["priority_score"], -int(x.get("expected_physical_bytes", 0))))
        return scored

    # ------------------------------------------------------------------
    # 13-Metric Physical Storage Accounting (Section 6, AT25, AT37, AT38)
    # ------------------------------------------------------------------
    def compute_accounting(
        self,
        *,
        free_before_bytes: int | None = None,
        free_after_bytes: int | None = None,
        verified_logical_removed: int = 0,
        verified_allocated_removed: int = 0,
        bytes_moved_to_external: int = 0,
        bytes_archived: int = 0,
        regeneration_cost_bytes_est: int = 0,
    ) -> dict:
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            disc = conn.execute(
                "SELECT COALESCE(SUM(size),0) AS lb, COALESCE(SUM(allocated_bytes),0) AS ab FROM discovery_files WHERE missing=0"
            ).fetchone()
            enr_elig = conn.execute(
                "SELECT COALESCE(SUM(expected_physical_bytes),0) AS ep FROM enrollment_records WHERE state='VERIFIED_ELIGIBLE'"
            ).fetchone()
            enr_ret = conn.execute(
                "SELECT COALESCE(SUM(allocated_bytes),0) AS rb FROM enrollment_records WHERE state IN ('PROTECTED','REVIEW_QUEUE','DISCOVERED')"
            ).fetchone()
            v1_rem = conn.execute(
                "SELECT COALESCE(SUM(logical_bytes),0) AS lb, COALESCE(SUM(allocated_bytes),0) AS ab FROM artifacts WHERE state='VERIFIED_REMOVED'"
            ).fetchone()
            v1_quar = conn.execute(
                "SELECT COALESCE(SUM(logical_bytes),0) AS qb FROM artifacts WHERE state='QUARANTINED'"
            ).fetchone()
            enr_col = conn.execute(
                "SELECT COALESCE(SUM(logical_bytes),0) AS lb, COALESCE(SUM(allocated_bytes),0) AS ab FROM enrollment_records WHERE state='COLLECTED'"
            ).fetchone()

        overhead = _dir_tree_overhead_bytes(self.broker.state_dir)
        snapshots = _query_apfs_local_snapshots()
        cum_logical_removed = int(v1_rem["lb"] or 0) + int(enr_col["lb"] or 0) + int(verified_logical_removed)
        cum_alloc_removed = int(v1_rem["ab"] or 0) + int(enr_col["ab"] or 0) + int(verified_allocated_removed)
        free_delta = (free_after_bytes - free_before_bytes) if (free_before_bytes is not None and free_after_bytes is not None) else None
        net_benefit = (verified_allocated_removed if verified_allocated_removed > 0 else cum_alloc_removed) - overhead - int(regeneration_cost_bytes_est)

        return {
            "schema": "jualm.physical-accounting.v2",
            "logical_bytes_discovered": int(disc["lb"] or 0),
            "allocated_bytes_discovered": int(disc["ab"] or 0),
            "estimated_reclaimable_physical_bytes": int(enr_elig["ep"] or 0),
            "verified_logical_bytes_removed": int(verified_logical_removed),
            "verified_allocated_bytes_removed": int(verified_allocated_removed),
            "cumulative_verified_logical_bytes_removed": cum_logical_removed,
            "cumulative_verified_allocated_bytes_removed": cum_alloc_removed,
            "actual_volume_free_space_delta_bytes": free_delta,
            "same_volume_quarantine_or_trash_bytes": int(v1_quar["qb"] or 0),
            "same_volume_quarantine_physical_reclaimed_bytes": 0,  # AT37: NEVER count same-vol quarantine as reclaim!
            "bytes_moved_to_external": int(bytes_moved_to_external),
            "bytes_archived": int(bytes_archived),
            "bytes_retained": int(enr_ret["rb"] or 0),
            "snapshot_uncertainty": {
                "local_apfs_snapshots_count": len(snapshots),
                "snapshots": snapshots[:20],
                "note": "Active APFS local snapshots can delay physical block reclamation after verified unlink.",
            },
            "regeneration_cost_bytes_est": int(regeneration_cost_bytes_est),
            "jualm_overhead_bytes": overhead,
            "net_storage_benefit_bytes": net_benefit,
        }

    # ------------------------------------------------------------------
    # Closed-Loop Autonomous Reclamation Cycle (AT24, AT25, AT26, AT31, AT34, AT35)
    # ------------------------------------------------------------------
    def run_cycle(
        self,
        *,
        trigger: str = "controller_cycle",
        execute: bool = False,
        search_roots: list[str] | None = None,
        max_actions: int = 25,
        max_bytes: int = 64 * 1024 * 1024 * 1024,
        max_seconds: float = 45.0,
        recovery_dir: str | None = None,
        include_worktrees: bool = True,
        include_caches: bool = True,
        include_archives: bool = True,
        include_duplicates: bool = True,
        include_docker_cache: bool = True,
        include_enrolled: bool = True,
    ) -> dict:
        started_iso = _utc_now()
        t0 = time.monotonic()
        deadline = t0 + max(1.0, float(max_seconds))
        run_id = "crun_" + uuid.uuid4().hex[:16]

        policies = self.list_policies()
        volumes_before = self.evaluate_volumes()
        internal_before = next((v for v in volumes_before if v.get("is_internal") and v.get("mounted")), None)
        free_before = internal_before["available_bytes"] if internal_before else None

        if policies["global_paused"]:
            acct = self.compute_accounting(free_before_bytes=free_before, free_after_bytes=free_before)
            return {
                "run_id": run_id,
                "status": "PAUSED_GLOBAL_KILL_SWITCH",
                "execute": execute,
                "safety_gates_weakened": False,
                "actions": [],
                "accounting": acct,
                "volumes": volumes_before,
            }

        cat_map = {c["category"]: c for c in policies["category_policies"]}
        exclusions = [e["path"] for e in policies["protected_exclusions"]]
        paused_vol_devs = {v.get("device") for v in volumes_before if v.get("paused") and v.get("device") is not None}

        def _is_cat_allowed(cat: str, target_path: str) -> bool:
            cp = cat_map.get(cat)
            if not cp or cp.get("mode") != "auto_eligible":
                return False
            ar = cp.get("allowed_roots") or []
            if ar and target_path:
                norm = os.path.normpath(os.path.abspath(target_path))
                if not any(norm == os.path.normpath(r) or norm.startswith(os.path.normpath(r) + "/") for r in ar):
                    return False
            if target_path and os.path.exists(target_path):
                try:
                    if int(os.lstat(target_path).st_dev) in paused_vol_devs:
                        return False
                except OSError:
                    return False
            return True

        # Step 1: Collect ranked opportunity pool
        roots_to_scan = [os.path.normpath(os.path.abspath(r)) for r in (search_roots or []) if os.path.isdir(r)]
        if not roots_to_scan:
            roots_to_scan = [r["path"] for r in self.discovery.list_roots() if os.path.isdir(r["path"])]

        opportunities: list[dict] = []
        unresolved_categories: dict[str, dict] = {}

        # 1a. L1 managed scratch sweep
        if execute and _is_cat_allowed("managed_scratch", ""):
            l1_res = self.broker.sweep(trigger=f"controller:{trigger}")
        else:
            l1_res = {"removed_count": 0, "removed_logical_bytes": 0, "removed_allocated_bytes": 0}

        # 1b. Worktrees (L5-A)
        if include_worktrees and roots_to_scan:
            wt_stale = float(cat_map.get("merged_clean_worktrees", {}).get("min_stale_hours", 12.0))
            wt_res = jualm_adapters.GitWorktreeAdapter.discover_worktrees(
                roots_to_scan, stale_hours=wt_stale, protected_exclusions=exclusions
            )
            prot_wt_bytes = 0
            for wt in wt_res["worktrees"]:
                if wt["decision_class"] == CLASS_B:
                    opportunities.append(
                        {
                            "adapter": "git_worktree",
                            "category": "merged_clean_worktrees",
                            "path": wt["path"],
                            "decision_class": CLASS_B,
                            "logical_bytes": wt["logical_bytes"],
                            "allocated_bytes": wt["allocated_bytes"],
                            "expected_physical_bytes": wt["allocated_bytes"],
                            "regen_cost_score": 0.05,
                            "risk_score": 0.05,
                            "detail": wt,
                        }
                    )
                else:
                    prot_wt_bytes += wt["allocated_bytes"]
            if prot_wt_bytes > 0:
                unresolved_categories["protected_git_worktrees"] = {
                    "bytes": prot_wt_bytes,
                    "count": wt_res["protected_count"],
                    "reason": "dirty, unpushed, active, locked, or recent worktrees preserved",
                }

        # 1c. Build caches (L5-D)
        if include_caches and roots_to_scan:
            c_stale = float(cat_map.get("build_caches", {}).get("min_stale_hours", 72.0))
            c_res = jualm_adapters.BuildCacheAdapter.discover_caches(
                roots_to_scan, stale_hours=c_stale, protected_exclusions=exclusions, include_shared_global=False
            )
            for item in c_res["caches"]:
                if item["decision_class"] == CLASS_A:
                    opportunities.append(
                        {
                            "adapter": "build_cache",
                            "category": "build_caches",
                            "path": item["path"],
                            "decision_class": CLASS_A,
                            "logical_bytes": item["logical_bytes"],
                            "allocated_bytes": item["allocated_bytes"],
                            "expected_physical_bytes": item["allocated_bytes"],
                            "regen_cost_score": item["regen_cost_score"],
                            "risk_score": 0.1,
                            "detail": item,
                        }
                    )

        # 1d. Archives & installers (L5-E)
        if include_archives and roots_to_scan:
            a_stale = float(cat_map.get("verified_archives", {}).get("min_stale_hours", 72.0))
            a_res = jualm_adapters.ArchiveInstallerAdapter.discover_archives(
                roots_to_scan, stale_hours=a_stale, protected_exclusions=exclusions
            )
            for item in a_res["items"]:
                if item["decision_class"] == CLASS_B:
                    opportunities.append(
                        {
                            "adapter": "archive_file",
                            "category": "verified_archives",
                            "path": item["path"],
                            "decision_class": CLASS_B,
                            "logical_bytes": item["logical_bytes"],
                            "allocated_bytes": item["allocated_bytes"],
                            "expected_physical_bytes": item["allocated_bytes"],
                            "regen_cost_score": 0.1,
                            "risk_score": 0.1,
                            "detail": item,
                        }
                    )

        # 1e. Enrolled historical files (Section 5)
        if include_enrolled:
            with self.broker._tx() as conn:
                enr_rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM enrollment_records WHERE state='VERIFIED_ELIGIBLE' AND decision_class IN (?,?)",
                        (CLASS_A, CLASS_B),
                    ).fetchall()
                ]
            for er in enr_rows:
                opportunities.append(
                    {
                        "adapter": "legacy_enrolled",
                        "category": er["category"],
                        "path": er["target_path"],
                        "enrollment_id": er["enrollment_id"],
                        "decision_class": er["decision_class"],
                        "logical_bytes": int(er["logical_bytes"]),
                        "allocated_bytes": int(er["allocated_bytes"]),
                        "expected_physical_bytes": int(er["expected_physical_bytes"]),
                        "regen_cost_score": float(er["regen_cost_score"]),
                        "risk_score": float(er["risk_score"]),
                        "detail": er,
                    }
                )

        # 1f. Docker build cache (L5-C)
        if include_docker_cache and _is_cat_allowed("docker_build_cache", ""):
            cd_res = jualm_adapters.ColimaDockerAdapter.inspect()
            for prof in cd_res["profiles"]:
                bc_bytes = int(prof.get("docker", {}).get("build_cache_reclaimable_bytes", 0))
                if bc_bytes > 0:
                    opportunities.append(
                        {
                            "adapter": "docker_build_cache",
                            "category": "docker_build_cache",
                            "path": f"colima://{prof['profile']}/build-cache",
                            "profile": prof["profile"],
                            "is_internal": True,
                            "decision_class": CLASS_A,
                            "logical_bytes": bc_bytes,
                            "allocated_bytes": bc_bytes,
                            "expected_physical_bytes": bc_bytes,
                            "regen_cost_score": 0.2,
                            "risk_score": 0.05,
                            "detail": prof,
                        }
                    )
                if prof["status"].lower() == "stopped" and prof["physical_allocated_bytes"] > 0:
                    unresolved_categories[f"stopped_colima:{prof['profile']}"] = {
                        "bytes": prof["physical_allocated_bytes"],
                        "apparent_virtual_bytes": prof["apparent_virtual_bytes"],
                        "reason": prof["reason"],
                    }

        ranked = self.rank_opportunities(opportunities, volumes_before)

        # Step 2: Execute bounded authorized actions in priority order
        actions: list[dict] = []
        ver_logical = int(l1_res.get("removed_logical_bytes", 0))
        ver_alloc = int(l1_res.get("removed_allocated_bytes", 0))
        regen_est = 0

        for opp in ranked:
            if time.monotonic() >= deadline or len(actions) >= max_actions or ver_alloc >= max_bytes:
                break
            cat = opp["category"]
            path = opp["path"]
            is_docker = opp["adapter"] == "docker_build_cache"
            if not _is_cat_allowed(cat, "" if is_docker else path):
                actions.append(
                    {
                        "adapter": opp["adapter"],
                        "category": cat,
                        "path": path,
                        "priority_score": opp["priority_score"],
                        "status": "SKIPPED_POLICY_NOT_AUTO_OR_PAUSED",
                        "allocated_bytes_removed": 0,
                    }
                )
                continue

            if opp["adapter"] == "git_worktree":
                res = jualm_adapters.GitWorktreeAdapter.collect_worktree(
                    path,
                    stale_hours=float(cat_map[cat]["min_stale_hours"]),
                    protected_exclusions=exclusions,
                    dry_run=not execute,
                )
            elif opp["adapter"] == "build_cache":
                res = jualm_adapters.BuildCacheAdapter.collect_cache(
                    path,
                    stale_hours=float(cat_map[cat]["min_stale_hours"]),
                    protected_exclusions=exclusions,
                    dry_run=not execute,
                )
                if res.get("status") == "COLLECTED_BUILD_CACHE":
                    regen_est += int(opp["allocated_bytes"] * float(opp["regen_cost_score"]) * 0.25)
            elif opp["adapter"] == "archive_file":
                # Enroll first through Section 5 broker so identity + recovery guarantees apply!
                enr = self.enrollment.enroll_file(
                    source_kind="archive",
                    target_path=path,
                    category="verified_archives",
                    decision_class=CLASS_B,
                    retained_copy_path="",
                    regeneration_ref=f"extracted:{os.path.basename(opp['detail'].get('verified_preserved_path', ''))}",
                    evidence=opp["detail"],
                )
                res = self.enrollment.collect_enrolled_file(enr["enrollment_id"], recovery_dir=recovery_dir, dry_run=not execute)
            elif opp["adapter"] == "legacy_enrolled":
                res = self.enrollment.collect_enrolled_file(opp["enrollment_id"], recovery_dir=recovery_dir, dry_run=not execute)
            elif opp["adapter"] == "docker_build_cache":
                res = jualm_adapters.ColimaDockerAdapter.reclaim_docker_build_cache(
                    opp["profile"],
                    until_hours=int(max(1, cat_map[cat]["min_stale_hours"])),
                    dry_run=not execute,
                )
                res["allocated_bytes_removed"] = res.get("reclaimed_bytes", 0)
                res["logical_bytes_removed"] = res.get("reclaimed_bytes", 0)
            else:
                continue

            ver_alloc += int(res.get("allocated_bytes_removed", 0))
            ver_logical += int(res.get("logical_bytes_removed", 0))
            actions.append(
                {
                    "adapter": opp["adapter"],
                    "category": cat,
                    "path": path,
                    "priority_score": opp["priority_score"],
                    **res,
                }
            )

        if execute and ver_alloc > 0:
            time.sleep(0.05)

        volumes_after = self.evaluate_volumes()
        internal_after = next((v for v in volumes_after if v.get("is_internal") and v.get("mounted")), None)
        free_after = internal_after["available_bytes"] if internal_after else None

        accounting = self.compute_accounting(
            free_before_bytes=free_before,
            free_after_bytes=free_after,
            verified_logical_removed=ver_logical,
            verified_allocated_removed=ver_alloc,
            regeneration_cost_bytes_est=regen_est,
        )

        deficit_report = {
            "internal_target_bytes": internal_after["effective_target_bytes"] if internal_after else None,
            "internal_available_bytes": free_after,
            "internal_deficit_bytes": internal_after["deficit_bytes"] if internal_after else None,
            "target_reached": bool(internal_after and internal_after["target_met"]),
            "unresolved_or_protected_categories": unresolved_categories,
            "safety_gates_weakened": False,
        }

        finished_iso = _utc_now()
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            conn.execute(
                "INSERT INTO controller_runs(run_id,mode,trigger_name,started_at,finished_at,"
                "accounting_json,actions_json,deficit_json) VALUES(?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    "execute" if execute else "dry_run",
                    trigger,
                    started_iso,
                    finished_iso,
                    _json_dumps(accounting),
                    _json_dumps(actions[:200]),
                    _json_dumps(deficit_report),
                ),
            )

        return {
            "schema": "jualm.controller-run.v2",
            "run_id": run_id,
            "mode": "execute" if execute else "dry_run",
            "trigger": trigger,
            "started_at": started_iso,
            "finished_at": finished_iso,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 3),
            "safety_gates_weakened": False,
            "l1_sweep": l1_res,
            "opportunities_discovered": len(ranked),
            "actions_count": len(actions),
            "actions": actions,
            "accounting": accounting,
            "deficit": deficit_report,
            "volumes_before": volumes_before,
            "volumes_after": volumes_after,
        }

    # ------------------------------------------------------------------
    # Self-Compaction (AT33: JUALM DB/logs never grow unbounded)
    # ------------------------------------------------------------------
    def compact_self(
        self,
        *,
        max_receipts: int = 2048,
        max_ops: int = 4096,
        max_controller_runs: int = 256,
        max_missing_files: int = 5000,
    ) -> dict:
        bytes_before = _dir_tree_overhead_bytes(self.broker.state_dir)
        base_res = self.broker.compact_audit(max_receipts=max_receipts, max_ops=max_ops)
        trimmed_runs = 0
        trimmed_missing = 0
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            rcnt = conn.execute("SELECT COUNT(*) AS c FROM controller_runs").fetchone()["c"]
            if rcnt > max_controller_runs:
                excess = rcnt - max_controller_runs
                cur = conn.execute(
                    "DELETE FROM controller_runs WHERE run_id IN "
                    "(SELECT run_id FROM controller_runs ORDER BY finished_at ASC LIMIT ?)",
                    (excess,),
                )
                trimmed_runs = cur.rowcount
            mcnt = conn.execute("SELECT COUNT(*) AS c FROM discovery_files WHERE missing=1").fetchone()["c"]
            if mcnt > max_missing_files:
                excess = mcnt - max_missing_files
                cur = conn.execute(
                    "DELETE FROM discovery_files WHERE file_id IN "
                    "(SELECT file_id FROM discovery_files WHERE missing=1 ORDER BY updated_at ASC LIMIT ?)",
                    (excess,),
                )
                trimmed_missing = cur.rowcount
            conn.execute("PRAGMA optimize")

        # Truncate WAL outside transaction so SQLite reclaims WAL file space
        try:
            conn = sqlite3.connect(self.broker.db_path, timeout=5.0)
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                conn.close()
        except sqlite3.Error:
            pass

        bytes_after = _dir_tree_overhead_bytes(self.broker.state_dir)
        return {
            "schema": "jualm.self-compaction.v2",
            "trimmed_receipts": base_res["trimmed_receipts"],
            "trimmed_ops": base_res["trimmed_ops"],
            "trimmed_controller_runs": trimmed_runs,
            "trimmed_missing_discovery_files": trimmed_missing,
            "state_bytes_before": bytes_before,
            "state_bytes_after": bytes_after,
            "state_bytes_saved": max(0, bytes_before - bytes_after),
        }

    # ------------------------------------------------------------------
    # Unified File Room Storage Guardian Bridge Export (POD B, AT30)
    # ------------------------------------------------------------------
    def export_fileroom_bridge(self, *, redact_paths: bool = False) -> dict:
        """Export unified JUALM 2.0 snapshot for File Room Storage Guardian UI."""
        volumes = self.evaluate_volumes()
        policies = self.list_policies()
        coverage = self.discovery.coverage_summary()
        accounting = self.compute_accounting()
        status = self.broker.status()

        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            recent_runs = [
                {
                    "run_id": r["run_id"],
                    "mode": r["mode"],
                    "trigger": r["trigger_name"],
                    "finished_at": r["finished_at"],
                    "accounting": json.loads(r["accounting_json"]),
                    "deficit": json.loads(r["deficit_json"]),
                }
                for r in conn.execute("SELECT * FROM controller_runs ORDER BY finished_at DESC LIMIT 30").fetchall()
            ]
            enrollments = [
                dict(r)
                for r in conn.execute(
                    "SELECT enrollment_id, source_kind, target_path, category, decision_class, state, "
                    "keep_reason, logical_bytes, allocated_bytes, expected_physical_bytes, updated_at "
                    "FROM enrollment_records ORDER BY allocated_bytes DESC LIMIT 100"
                ).fetchall()
            ]
            recoveries = [
                dict(r)
                for r in conn.execute("SELECT * FROM recovery_records ORDER BY created_at DESC LIMIT 50").fetchall()
            ]

        def _scrub(p: str) -> str:
            if not redact_paths or not p:
                return p
            return "<redacted>/" + os.path.basename(p)

        if redact_paths:
            for e in enrollments:
                e["target_path"] = _scrub(e["target_path"])
            for rec in recoveries:
                rec["original_path"] = _scrub(rec["original_path"])
                rec["backup_path"] = _scrub(rec["backup_path"])
            for ex in policies["protected_exclusions"]:
                ex["path"] = _scrub(ex["path"])
            for rt in coverage["roots"]:
                rt["path"] = _scrub(rt["path"])
            for cl in coverage["small_file_clusters"]:
                cl["dir_path"] = _scrub(cl["dir_path"])

        return {
            "schema": "jualm.fileroom-bridge.v2",
            "schema_version": 2,
            "generated_at": _utc_now(),
            "redacted": redact_paths,
            "l1_status": status,
            "volumes": volumes,
            "policies": policies,
            "discovery": coverage,
            "accounting": accounting,
            "enrollments": enrollments,
            "recoveries": recoveries,
            "trends": [
                {
                    "at": r["finished_at"],
                    "internal_available_bytes": r["deficit"].get("internal_available_bytes"),
                    "verified_allocated_removed": r["accounting"].get("verified_allocated_bytes_removed", 0),
                }
                for r in reversed(recent_runs)
            ],
            "recent_runs": recent_runs[:10],
        }
