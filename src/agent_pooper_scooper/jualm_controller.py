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
        collection_mode: str | None = None,
        policy_rev: int | None = None,
    ) -> dict:
        if mode not in ("auto_eligible", "review_only", "disabled", "protected_archive_only"):
            raise jualm.JualmError("invalid_policy_mode", mode)
        if collection_mode is not None and collection_mode not in ("permanent_delete", "recovery_copy_then_delete", "quarantine_only", "disabled"):
            raise jualm.JualmError("invalid_collection_mode", collection_mode)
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
            eff_max = int(max_batch_bytes) if max_batch_bytes is not None else (int(prev["max_batch_bytes"]) if prev else 10 * 1024**3)
            default_cm = jualm_discovery.DEFAULT_CATEGORY_POLICIES.get(category, {}).get(
                "collection_mode", "recovery_copy_then_delete",
            )
            if collection_mode is not None:
                eff_cm = collection_mode
                eff_rec = (
                    int(require_recovery_copy)
                    if require_recovery_copy is not None
                    else (1 if collection_mode == "recovery_copy_then_delete" else 0)
                )
            elif require_recovery_copy is not None:
                eff_rec = int(require_recovery_copy)
                eff_cm = "recovery_copy_then_delete" if eff_rec else "permanent_delete"
            else:
                eff_rec = int(prev["require_recovery_copy"]) if prev else (1 if default_cm == "recovery_copy_then_delete" else 0)
                eff_cm = (dict(prev).get("collection_mode") if prev else None) or default_cm
            eff_rev = int(policy_rev) if policy_rev is not None else ((int(dict(prev).get("policy_rev") or 1) + 1) if prev else 1)
            conn.execute(
                "INSERT INTO category_policies(category,mode,allowed_roots_json,min_stale_hours,"
                "require_recovery_copy,max_batch_bytes,collection_mode,policy_rev,updated_at) VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(category) DO UPDATE SET mode=excluded.mode, allowed_roots_json=excluded.allowed_roots_json,"
                "min_stale_hours=excluded.min_stale_hours, require_recovery_copy=excluded.require_recovery_copy,"
                "max_batch_bytes=excluded.max_batch_bytes, collection_mode=excluded.collection_mode,"
                "policy_rev=excluded.policy_rev, updated_at=excluded.updated_at",
                (category, mode, _json_dumps(eff_roots), eff_stale, eff_rec, eff_max, eff_cm, eff_rev, now),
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
    # PSI-07/08/09/10: External Verification, Atomic Reservations, Forecast & Media
    # ------------------------------------------------------------------
    def verify_external_destination(
        self,
        mount_path: str,
        *,
        expected_uuid: str | None = None,
        required_bytes: int = 0,
        require_separate_from_internal: bool = False,
    ) -> dict:
        """Verify external mount identity, writability, non-bare-mount and physical headroom."""
        norm = os.path.normpath(os.path.abspath(mount_path))
        if not os.path.isdir(norm) or os.path.islink(norm):
            return {"eligible": False, "reason": "destination_missing_or_symlink", "mount_path": norm, "never_spill_to_internal": True}
        internal_ref = "/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/"
        try:
            st = os.lstat(norm)
            int_st = os.lstat(internal_ref)
        except OSError as exc:
            return {"eligible": False, "reason": f"stat_failed:{exc}", "mount_path": norm, "never_spill_to_internal": True}
        if require_separate_from_internal and int(st.st_dev) == int(int_st.st_dev) and not os.path.ismount(norm):
            return {"eligible": False, "reason": "bare_unmounted_directory_on_internal_volume", "mount_path": norm, "never_spill_to_internal": True}
        vol_uuid = jualm_discovery.get_volume_uuid(norm, refresh=True)
        if expected_uuid and vol_uuid != expected_uuid:
            return {"eligible": False, "reason": f"volume_uuid_mismatch:{vol_uuid}!={expected_uuid}", "mount_path": norm, "volume_uuid": vol_uuid, "never_spill_to_internal": True}
        try:
            vfs = os.statvfs(norm)
            if getattr(os, "ST_RDONLY", None) is not None and (vfs.f_flag & os.ST_RDONLY):
                return {"eligible": False, "reason": "destination_read_only_mount", "mount_path": norm, "volume_uuid": vol_uuid, "never_spill_to_internal": True}
            if not os.access(norm, os.W_OK):
                return {"eligible": False, "reason": "destination_not_writable", "mount_path": norm, "volume_uuid": vol_uuid, "never_spill_to_internal": True}
            avail = int(vfs.f_bavail * vfs.f_frsize)
        except OSError as exc:
            return {"eligible": False, "reason": f"statvfs_failed:{exc}", "mount_path": norm, "volume_uuid": vol_uuid, "never_spill_to_internal": True}
        if avail < max(0, int(required_bytes)):
            return {"eligible": False, "reason": f"insufficient_destination_headroom:{avail}<{required_bytes}", "mount_path": norm, "volume_uuid": vol_uuid, "available_bytes": avail, "never_spill_to_internal": True}
        return {
            "eligible": True,
            "reason": "verified_external_destination",
            "mount_path": norm,
            "volume_uuid": vol_uuid,
            "dev": int(st.st_dev),
            "available_bytes": avail,
            "writable": True,
            "never_spill_to_internal": True,
        }

    def reserve_storage(
        self,
        *,
        task_id: str,
        volume_path: str,
        requested_bytes: int,
        margin_bytes: int = 0,
        session_id: str = "",
        generation: int = 1,
        expected_uuid: str | None = None,
        require_external: bool = False,
        ttl_seconds: int = 3600,
    ) -> dict:
        """Atomically admit & reserve future storage capacity across concurrent tasks."""
        if requested_bytes < 0 or margin_bytes < 0:
            raise jualm.JualmError("invalid_reservation_bytes")
        dest = self.verify_external_destination(
            volume_path,
            expected_uuid=expected_uuid,
            required_bytes=int(requested_bytes) + int(margin_bytes),
            require_separate_from_internal=require_external,
        )
        if not dest.get("eligible"):
            return {"admitted": False, "reason": dest.get("reason", "destination_ineligible"), "destination": dest, "never_spill_to_internal": True}

        vol_uuid = dest["volume_uuid"]
        avail = int(dest["available_bytes"])
        need = int(requested_bytes) + int(margin_bytes)
        now_ts = time.time()
        now_iso = _utc_now()
        rid = "res_" + uuid.uuid4().hex[:16]
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            outstanding = conn.execute(
                "SELECT COALESCE(SUM(MAX(0, (requested_bytes + margin_bytes) - committed_bytes)), 0) AS rem "
                "FROM storage_reservation WHERE volume_uuid=? AND state IN ('RESERVED','ADJUSTED')",
                (vol_uuid,),
            ).fetchone()["rem"]
            effective_avail = max(0, avail - int(outstanding or 0))
            if need > effective_avail:
                return {
                    "admitted": False,
                    "reason": f"insufficient_available_after_reservations:{effective_avail}<{need}",
                    "volume_uuid": vol_uuid,
                    "available_bytes": avail,
                    "outstanding_reserved_bytes": int(outstanding or 0),
                    "effective_available_bytes": effective_avail,
                    "never_spill_to_internal": True,
                }
            conn.execute(
                "INSERT INTO storage_reservation("
                "reservation_id,task_id,session_id,generation,volume_uuid,mount_path,"
                "requested_bytes,margin_bytes,committed_bytes,state,expires_at,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,0,'RESERVED',?,?,?)",
                (
                    rid, task_id, session_id, int(generation), vol_uuid, dest["mount_path"],
                    int(requested_bytes), int(margin_bytes), now_ts + max(60, int(ttl_seconds)), now_iso, now_iso,
                ),
            )
            row = dict(conn.execute("SELECT * FROM storage_reservation WHERE reservation_id=?", (rid,)).fetchone())
        row["admitted"] = True
        row["effective_available_after_bytes"] = effective_avail - need
        return row

    def adjust_reservation(self, reservation_id: str, *, committed_bytes: int, generation: int | None = None) -> dict:
        if committed_bytes < 0:
            raise jualm.JualmError("invalid_committed_bytes")
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            cur = conn.execute("SELECT * FROM storage_reservation WHERE reservation_id=?", (reservation_id,)).fetchone()
            if cur is None:
                raise jualm.JualmError("unknown_reservation", reservation_id)
            if cur["state"] not in ("RESERVED", "ADJUSTED"):
                raise jualm.JualmError("reservation_not_active", cur["state"])
            if generation is not None and int(cur["generation"]) != int(generation):
                raise jualm.JualmError("reservation_generation_mismatch")
            total_cap = int(cur["requested_bytes"]) + int(cur["margin_bytes"])
            new_committed = min(total_cap, max(int(cur["committed_bytes"]), int(committed_bytes)))
            conn.execute(
                "UPDATE storage_reservation SET committed_bytes=?, state='ADJUSTED', updated_at=? WHERE reservation_id=?",
                (new_committed, _utc_now(), reservation_id),
            )
            return dict(conn.execute("SELECT * FROM storage_reservation WHERE reservation_id=?", (reservation_id,)).fetchone())

    def release_reservation(self, reservation_id: str, *, require_terminal_if_tracked: bool = True) -> dict:
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            cur = conn.execute("SELECT * FROM storage_reservation WHERE reservation_id=?", (reservation_id,)).fetchone()
            if cur is None:
                raise jualm.JualmError("unknown_reservation", reservation_id)
            if require_terminal_if_tracked:
                tl = conn.execute("SELECT terminal_state FROM task_lifecycle WHERE task_id=?", (cur["task_id"],)).fetchone()
                if tl is not None and tl["terminal_state"] not in ("COMPLETED", "ABANDONED_AUTHORIZED", "FAILED_TERMINAL"):
                    raise jualm.JualmError("cannot_release_non_terminal_task_reservation", tl["terminal_state"])
            conn.execute(
                "UPDATE storage_reservation SET state='RELEASED', updated_at=? WHERE reservation_id=?",
                (_utc_now(), reservation_id),
            )
            return dict(conn.execute("SELECT * FROM storage_reservation WHERE reservation_id=?", (reservation_id,)).fetchone())

    def get_reservation_summary(self, volume_uuid: str | None = None) -> dict:
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            if volume_uuid:
                rows = [dict(r) for r in conn.execute("SELECT * FROM storage_reservation WHERE volume_uuid=? AND state IN ('RESERVED','ADJUSTED')", (volume_uuid,)).fetchall()]
            else:
                rows = [dict(r) for r in conn.execute("SELECT * FROM storage_reservation WHERE state IN ('RESERVED','ADJUSTED')").fetchall()]
        unconsumed = sum(max(0, int(r["requested_bytes"]) + int(r["margin_bytes"]) - int(r["committed_bytes"])) for r in rows)
        return {
            "active_count": len(rows),
            "requested_bytes": sum(int(r["requested_bytes"]) for r in rows),
            "margin_bytes": sum(int(r["margin_bytes"]) for r in rows),
            "committed_bytes": sum(int(r["committed_bytes"]) for r in rows),
            "unconsumed_reserved_bytes": unconsumed,
            "reservations": rows,
        }

    def record_pressure_sample(
        self,
        *,
        volume_path: str,
        volume_key: str = "internal",
        available_bytes: int | None = None,
        total_bytes: int | None = None,
        attributed_growth: int = 0,
        ts: float | None = None,
        quality: str = "measured",
    ) -> dict:
        vol_uuid = jualm_discovery.get_volume_uuid(volume_path)
        if available_bytes is None or total_bytes is None:
            cap = _measure_volume_capacity(volume_path)
            if cap is None:
                raise jualm.JualmError("volume_capacity_unavailable", volume_path)
            available_bytes = int(cap["available_bytes"]) if available_bytes is None else int(available_bytes)
            total_bytes = int(cap["total_bytes"]) if total_bytes is None else int(total_bytes)
        sample_ts = time.time() if ts is None else float(ts)
        sid = "smp_" + uuid.uuid4().hex[:16]
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            uncons = conn.execute(
                "SELECT COALESCE(SUM(MAX(0, (requested_bytes + margin_bytes) - committed_bytes)), 0) AS rem "
                "FROM storage_reservation WHERE volume_uuid=? AND state IN ('RESERVED','ADJUSTED')",
                (vol_uuid,),
            ).fetchone()["rem"]
            conn.execute(
                "INSERT INTO pressure_sample VALUES(?,?,?,?,?,?,?,?,?)",
                (sid, vol_uuid, volume_key, sample_ts, int(available_bytes), int(total_bytes), int(attributed_growth), int(uncons or 0), quality),
            )
            # Keep last 720 samples per volume
            cnt = conn.execute("SELECT COUNT(*) AS c FROM pressure_sample WHERE volume_uuid=?", (vol_uuid,)).fetchone()["c"]
            if cnt > 720:
                conn.execute(
                    "DELETE FROM pressure_sample WHERE sample_id IN (SELECT sample_id FROM pressure_sample WHERE volume_uuid=? ORDER BY ts ASC LIMIT ?)",
                    (vol_uuid, cnt - 720),
                )
        return {"sample_id": sid, "volume_uuid": vol_uuid, "ts": sample_ts, "available_bytes": int(available_bytes), "reserved_future_bytes": int(uncons or 0)}

    def forecast_pressure(
        self,
        *,
        volume_path: str,
        volume_key: str = "internal",
        now: float | None = None,
        horizon_seconds: int = 1800,
    ) -> dict:
        """Predict storage headroom using robust multi-window burn rate minus unconsumed reservations."""
        import statistics as _stats
        cur_ts = time.time() if now is None else float(now)
        vol_uuid = jualm_discovery.get_volume_uuid(volume_path)
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            samples = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM pressure_sample WHERE volume_uuid=? AND ts >= ? ORDER BY ts ASC",
                    (vol_uuid, cur_ts - 7200.0),
                ).fetchall()
            ]
            t_row = conn.execute("SELECT * FROM volume_targets WHERE volume_key=?", (volume_key,)).fetchone()
            uncons = conn.execute(
                "SELECT COALESCE(SUM(MAX(0, (requested_bytes + margin_bytes) - committed_bytes)), 0) AS rem "
                "FROM storage_reservation WHERE volume_uuid=? AND state IN ('RESERVED','ADJUSTED')",
                (vol_uuid,),
            ).fetchone()["rem"]
        cap = _measure_volume_capacity(volume_path)
        latest_avail = int(samples[-1]["available_bytes"]) if samples else (int(cap["available_bytes"]) if cap else 0)
        latest_total = int(samples[-1]["total_bytes"]) if samples else (int(cap["total_bytes"]) if cap else 0)
        target_bytes = DEFAULT_INTERNAL_TARGET_BYTES
        hyst_bytes = DEFAULT_HYSTERESIS_BYTES
        if t_row is not None:
            if t_row["target_free_bytes"] is not None:
                target_bytes = int(t_row["target_free_bytes"])
            elif t_row["target_free_percent"] is not None and latest_total > 0:
                target_bytes = int(latest_total * (float(t_row["target_free_percent"]) / 100.0))
            hyst_bytes = int(t_row["hysteresis_bytes"])

        res_future = int(uncons or 0)
        unit_summary = {
            "available_bytes": latest_avail,
            "available_gb_decimal": round(latest_avail / 1_000_000_000.0, 3),
            "available_gib": round(latest_avail / (1024.0 ** 3), 3),
            "target_bytes": target_bytes,
            "target_gb_decimal": round(target_bytes / 1_000_000_000.0, 3),
            "target_gib": round(target_bytes / (1024.0 ** 3), 3),
            "hysteresis_bytes": hyst_bytes,
        }

        if len(samples) < 3 or (samples[-1]["ts"] - samples[0]["ts"]) < 60.0:
            return {
                "schema": "jualm.pressure-forecast.v1",
                "status": "UNKNOWN",
                "reason": "insufficient_samples",
                "volume_uuid": vol_uuid,
                "volume_key": volume_key,
                "samples_count": len(samples),
                "unconsumed_reservations_bytes": res_future,
                "projected_growth_bytes": None,
                "projected_available_bytes": None,
                "estimated_seconds_to_breach": None,
                "preemptive_trigger": False,
                "units": unit_summary,
            }

        window_rates: dict[str, float | None] = {}
        for wlabel, wsec in (("5m", 300.0), ("30m", 1800.0), ("120m", 7200.0)):
            w_pts = [s for s in samples if s["ts"] >= samples[-1]["ts"] - wsec]
            if len(w_pts) < 2:
                window_rates[wlabel] = None
                continue
            slopes = []
            for a, b in zip(w_pts, w_pts[1:]):
                dt = float(b["ts"]) - float(a["ts"])
                if dt <= 0:
                    continue
                consumption = float(a["available_bytes"]) - float(b["available_bytes"])
                slopes.append(consumption / dt)
            if not slopes:
                window_rates[wlabel] = None
                continue
            med = _stats.median(slopes)
            # Outlier clamp: reject wild single spikes (>4x positive median magnitude)
            filtered = [s for s in slopes if abs(s) <= max(abs(med) * 4.0, 1024.0)] or slopes
            mean_rate = sum(filtered) / len(filtered)
            window_rates[wlabel] = max(0.0, mean_rate)

        # Noisy check: if non-zero slopes have huge dispersion without consistent consumption, return UNKNOWN
        valid_rates = [r for r in window_rates.values() if r is not None]
        all_step_slopes = [
            (float(a["available_bytes"]) - float(b["available_bytes"])) / max(1.0, float(b["ts"]) - float(a["ts"]))
            for a, b in zip(samples, samples[1:])
        ]
        if len(all_step_slopes) >= 3:
            med_step = _stats.median(all_step_slopes)
            mad = _stats.median([abs(x - med_step) for x in all_step_slopes])
            if abs(med_step) > 0 and mad > abs(med_step) * 5.0 and len(samples) < 6:
                return {
                    "schema": "jualm.pressure-forecast.v1",
                    "status": "UNKNOWN",
                    "reason": "noisy_erratic_samples",
                    "volume_uuid": vol_uuid,
                    "volume_key": volume_key,
                    "samples_count": len(samples),
                    "unconsumed_reservations_bytes": res_future,
                    "projected_growth_bytes": None,
                    "projected_available_bytes": None,
                    "estimated_seconds_to_breach": None,
                    "preemptive_trigger": False,
                    "units": unit_summary,
                }

        burn_bps = max(valid_rates) if valid_rates else 0.0
        projected_growth = int(burn_bps * max(60, int(horizon_seconds)))
        projected_avail = max(0, latest_avail - res_future - projected_growth)
        preemptive = projected_avail < target_bytes or (latest_avail - res_future) < (target_bytes + hyst_bytes)
        est_breach = None
        if burn_bps > 1.0 and (latest_avail - res_future) > target_bytes:
            est_breach = int((latest_avail - res_future - target_bytes) / burn_bps)
        elif (latest_avail - res_future) <= target_bytes:
            est_breach = 0
        return {
            "schema": "jualm.pressure-forecast.v1",
            "status": "PREEMPTIVE_PRESSURE" if preemptive else "HEALTHY",
            "volume_uuid": vol_uuid,
            "volume_key": volume_key,
            "samples_count": len(samples),
            "window_burn_rates_bps": window_rates,
            "robust_burn_rate_bps": round(burn_bps, 2),
            "unconsumed_reservations_bytes": res_future,
            "projected_growth_bytes": projected_growth,
            "projected_available_bytes": projected_avail,
            "estimated_seconds_to_breach": est_breach,
            "preemptive_trigger": preemptive,
            "units": unit_summary,
        }

    def optimize_media_evidence(
        self,
        media_path: str,
        *,
        manifest_path: str,
        coverage_map: dict,
        output_dir: str,
        min_headroom_bytes: int = 16 * 1024 * 1024,
        dry_run: bool = False,
    ) -> dict:
        """Compress disposable UI/test media strictly with verified manifest, coverage, lossless roundtrip SHA-256."""
        import gzip as _gzip
        import hashlib as _hashlib
        import stat as _stat
        norm = os.path.normpath(os.path.abspath(media_path))
        denied, deny_reason = jualm_intelligence.hard_deny_check(norm)
        if denied:
            return {"path": norm, "status": "KEEP_HARD_DENY", "reason": deny_reason, "action_mode": "NONE", "actual_outcome": "RETAINED"}
        if not manifest_path or not os.path.isfile(manifest_path):
            return {"path": norm, "status": "KEEP_MISSING_MANIFEST", "action_mode": "NONE", "actual_outcome": "RETAINED"}
        if not isinstance(coverage_map, dict) or not coverage_map:
            return {"path": norm, "status": "KEEP_MISSING_COVERAGE_MAP", "action_mode": "NONE", "actual_outcome": "RETAINED"}
        if dry_run:
            return {"path": norm, "status": "DRY_RUN_ELIGIBLE", "action_mode": "NONE", "actual_outcome": "CANDIDATE_ONLY"}

        pfd, leaf = disk._open_parent(norm)
        try:
            st = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
            if not _stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
                return {"path": norm, "status": "KEEP_INVALID_SOURCE", "action_mode": "NONE", "actual_outcome": "RETAINED"}
            src_sha, _ = jualm_intelligence.compute_full_sha256(norm)
            out_dir_norm = os.path.normpath(os.path.abspath(output_dir))
            os.makedirs(out_dir_norm, mode=0o700, exist_ok=True)
            vfs = os.statvfs(out_dir_norm)
            if int(vfs.f_bavail * vfs.f_frsize) < int(st.st_size) + max(0, int(min_headroom_bytes)):
                return {"path": norm, "status": "KEEP_INSUFFICIENT_SPACE", "action_mode": "NONE", "actual_outcome": "RETAINED"}
            raw_bytes = Path(norm).read_bytes()
            out_path = os.path.join(out_dir_norm, os.path.basename(norm) + ".gz")
            with _gzip.open(out_path, "wb", compresslevel=6) as gz:
                gz.write(raw_bytes)
            with _gzip.open(out_path, "rb") as gz:
                roundtrip = gz.read()
            rt_sha = _hashlib.sha256(roundtrip).hexdigest()
            if rt_sha != src_sha or len(roundtrip) != len(raw_bytes):
                try:
                    os.unlink(out_path)
                except OSError:
                    pass
                return {"path": norm, "status": "KEEP_LOSSLESS_ROUNDTRIP_MISMATCH", "action_mode": "NONE", "actual_outcome": "RETAINED"}
            os.unlink(leaf, dir_fd=pfd)
            comp_bytes = int(os.lstat(out_path).st_size)
            return {
                "path": norm,
                "compressed_path": out_path,
                "manifest_path": manifest_path,
                "status": "COLLECTED_MEDIA_LOSSLESS",
                "action_mode": "PERMANENT_DELETE",
                "actual_outcome": "PERMANENTLY_DELETED",
                "roundtrip_sha256": rt_sha,
                "logical_bytes_removed": int(st.st_size),
                "compressed_bytes": comp_bytes,
                "net_bytes_saved": int(st.st_size) - comp_bytes,
            }
        finally:
            os.close(pfd)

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
                            "decision_class": prof.get("build_cache_decision_class", CLASS_D),
                            "logical_bytes": 0,
                            "allocated_bytes": 0,
                            "expected_physical_bytes": 0,
                            "guest_reclaimable_bytes": bc_bytes,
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
            # PSI-12/13: Live recheck global_pause & per-volume pause immediately before mutation!
            live_paused = False
            with self.broker._tx() as conn:
                if bool(self.broker._get_policy(conn, "global_pause").get("paused", False)):
                    live_paused = True
                elif not is_docker and path and os.path.lexists(path):
                    try:
                        pdev = int(os.lstat(path).st_dev)
                        prow = conn.execute(
                            "SELECT paused FROM volume_targets WHERE volume_key=? OR mount_path=?",
                            ("internal" if not path.startswith("/Volumes/") else "", path),
                        ).fetchall()
                        if pdev in paused_vol_devs or any(bool(r["paused"]) for r in prow):
                            live_paused = True
                        elif not is_docker:
                            for vr in conn.execute("SELECT mount_path, paused FROM volume_targets WHERE paused=1").fetchall():
                                mp = os.path.normpath(vr["mount_path"])
                                if path == mp or path.startswith(mp + "/") or (mp == "/" and not path.startswith("/Volumes/")):
                                    live_paused = True
                                    break
                    except OSError:
                        pass
            if live_paused or not _is_cat_allowed(cat, "" if is_docker else path):
                actions.append(
                    {
                        "adapter": opp["adapter"],
                        "category": cat,
                        "path": path,
                        "priority_score": opp["priority_score"],
                        "status": "SKIPPED_PAUSED_PRE_UNLINK" if live_paused else "SKIPPED_POLICY_NOT_AUTO_OR_PAUSED",
                        "action_mode": "NONE",
                        "actual_outcome": "RETAINED",
                        "trash_moved": False,
                        "allocated_bytes_removed": 0,
                    }
                )
                continue

            if opp["adapter"] == "git_worktree":
                if execute:
                    res = {
                        "status": "KEEP_COOPERATIVE_RETIREMENT_REQUIRED",
                        "action_mode": "NONE",
                        "actual_outcome": "RETAINED",
                    }
                else:
                    res = jualm_adapters.GitWorktreeAdapter.collect_worktree(
                        path,
                        stale_hours=float(cat_map[cat]["min_stale_hours"]),
                        protected_exclusions=exclusions,
                        dry_run=True,
                        policy_rev=int(cat_map[cat].get("policy_rev") or 1),
                    )
            elif opp["adapter"] == "build_cache":
                res = jualm_adapters.BuildCacheAdapter.collect_cache(
                    path,
                    stale_hours=float(cat_map[cat]["min_stale_hours"]),
                    protected_exclusions=exclusions,
                    dry_run=not execute,
                    broker=self.broker,
                    expected_policy_rev=int(cat_map[cat]["policy_rev"]),
                    expected_identity=(opp["detail"]["device"], opp["detail"]["inode"]),
                    keep_warm_floor_bytes=opp["detail"].get("min_warm_floor_bytes", 0),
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
                res = {
                    "status": "KEEP_DOCKER_BUILDER_AUTHORITY_UNVERIFIED" if execute else "CANDIDATE_DOCKER_BUILD_CACHE",
                    "action_mode": "NONE",
                    "actual_outcome": "RETAINED" if execute else "CANDIDATE_ONLY",
                    "allocated_bytes_removed": 0,
                    "logical_bytes_removed": 0,
                    "guest_reclaimable_bytes": opp["guest_reclaimable_bytes"],
                }
            else:
                continue

            st_str = str(res.get("status", ""))
            if "actual_outcome" not in res:
                if not execute or st_str.startswith("DRY_RUN"):
                    res["action_mode"] = "NONE"
                    res["actual_outcome"] = "CANDIDATE_ONLY"
                elif st_str in ("COLLECTED", "COLLECTED_WORKTREE", "COLLECTED_BUILD_CACHE", "COLLECTED_DOCKER_BUILD_CACHE", "COLLECTED_MEDIA_LOSSLESS"):
                    res["action_mode"] = "RECOVERY_COPY_THEN_DELETE" if res.get("recovery_id") else "PERMANENT_DELETE"
                    res["actual_outcome"] = "RECOVERY_COPY_THEN_DELETED" if res.get("recovery_id") else "PERMANENTLY_DELETED"
                else:
                    res["action_mode"] = "NONE"
                    res["actual_outcome"] = "RETAINED"
            res.setdefault("trash_moved", False)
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

        if execute and internal_after and internal_after.get("available_bytes") is not None:
            try:
                self.record_pressure_sample(
                    volume_path=internal_after["mount_path"],
                    volume_key=internal_after["volume_key"],
                    available_bytes=int(internal_after["available_bytes"]),
                    total_bytes=int(internal_after["total_bytes"] or 0),
                    quality="measured",
                )
            except (jualm.JualmError, sqlite3.Error, OSError):
                pass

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

        deleted_any = any(a.get("actual_outcome") in ("PERMANENTLY_DELETED", "RECOVERY_COPY_THEN_DELETED") for a in actions) or int(l1_res.get("removed_count", 0)) > 0
        run_actual_outcome = "CANDIDATE_ONLY"
        if execute:
            if any(action.get("actual_outcome") == "UNKNOWN_EFFECT" for action in actions):
                run_actual_outcome = "UNKNOWN_EFFECT"
            else:
                run_actual_outcome = "PERMANENTLY_DELETED" if deleted_any else "RETAINED"

        return {
            "schema": "jualm.controller-run.v2",
            "run_id": run_id,
            "mode": "execute" if execute else "dry_run",
            "action_mode": "PERMANENT_DELETE" if execute else "NONE",
            "actual_outcome": run_actual_outcome,
            "trash_moved": False,
            "causal_reclaim_bytes": None,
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
    # Unified File Room Storage Guardian Bridge Export (POD B, AT30, PSI-12)
    # ------------------------------------------------------------------
    def export_fileroom_bridge(self, *, redact_paths: bool = False) -> dict:
        """Export unified JUALM 2.0/2.1 snapshot for File Room Storage Guardian UI."""
        volumes = self.evaluate_volumes()
        policies = self.list_policies()
        coverage = self.discovery.coverage_summary()
        accounting = self.compute_accounting()
        status = self.broker.status()
        reservations = self.get_reservation_summary()

        forecasts = []
        for vol in volumes:
            if vol.get("mounted"):
                try:
                    forecasts.append(
                        self.forecast_pressure(
                            volume_path=vol["mount_path"],
                            volume_key=vol["volume_key"],
                        )
                    )
                except (jualm.JualmError, OSError):
                    continue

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
            wt_bindings = [
                dict(r)
                for r in conn.execute(
                    "SELECT worktree_id, repo_id, volume_uuid, root_relpath, worktree_path, head_sha, branch, "
                    "task_id, generation, state, reason, manifest_path, policy_rev, updated_at "
                    "FROM worktree_binding ORDER BY updated_at DESC LIMIT 100"
                ).fetchall()
            ]
            cache_leases = [
                dict(r)
                for r in conn.execute(
                    "SELECT lease_id, cache_key, cache_path, volume_uuid, task_id, generation, state, expires_at, updated_at "
                    "FROM cache_lease ORDER BY updated_at DESC LIMIT 100"
                ).fetchall()
            ]
            task_lifecycles = [
                dict(r)
                for r in conn.execute(
                    "SELECT task_id, provider, generation, terminal_state, last_event_seq, heartbeat_at, policy_rev, updated_at "
                    "FROM task_lifecycle ORDER BY updated_at DESC LIMIT 100"
                ).fetchall()
            ]
            rcpt_rows = conn.execute(
                "SELECT body_json FROM receipts ORDER BY created_at DESC LIMIT 200"
            ).fetchall()

        outcome_counts: dict[str, int] = {
            "PERMANENTLY_DELETED": 0,
            "RECOVERY_COPY_THEN_DELETED": 0,
            "RETAINED": 0,
            "QUARANTINED": 0,
            "UNKNOWN_EFFECT": 0,
            "CANDIDATE_ONLY": 0,
        }
        trash_moved_count = 0
        for rr in rcpt_rows:
            try:
                body = json.loads(rr["body_json"])
            except ValueError:
                continue
            ao = body.get("actual_outcome")
            if ao in outcome_counts:
                outcome_counts[ao] += 1
            if body.get("trash_moved"):
                trash_moved_count += 1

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
            for wb in wt_bindings:
                wb["worktree_path"] = _scrub(wb.get("worktree_path", ""))
                wb["manifest_path"] = _scrub(wb.get("manifest_path", ""))
                wb["root_relpath"] = _scrub(wb.get("root_relpath", ""))
            for cl_row in cache_leases:
                cl_row["cache_path"] = _scrub(cl_row.get("cache_path", ""))
            for rsv in reservations["reservations"]:
                rsv["mount_path"] = _scrub(rsv.get("mount_path", ""))

        return {
            "schema": "jualm.fileroom-bridge.v2",
            "schema_version": 2,
            "bridge_revision": "2.1",
            "generated_at": _utc_now(),
            "redacted": redact_paths,
            "l1_status": status,
            "volumes": volumes,
            "policies": policies,
            "discovery": coverage,
            "accounting": accounting,
            "enrollments": enrollments,
            "recoveries": recoveries,
            "reservations": reservations,
            "forecasts": forecasts,
            "worktree_bindings": wt_bindings,
            "cache_leases": cache_leases,
            "task_lifecycles": task_lifecycles,
            "permanent_deletion_summary": {
                "outcome_counts": outcome_counts,
                "trash_moved_count": trash_moved_count,
                "collection_modes": {c["category"]: c.get("collection_mode", "review_only") for c in policies["category_policies"]},
            },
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
