"""Read-only receipt snapshots and opt-in visual reporting.

Reporting never initializes a broker, drains an event queue, changes a policy,
claims delivery, probes an artifact path, or performs collection.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from urllib.parse import quote

MAX_ROWS = 1000
MAX_JSON_BYTES = 8 * 1024 * 1024
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


def _check_id(value: str) -> None:
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise ValueError("invalid_report_identity")


def _read_json(path: str, limit: int = MAX_JSON_BYTES) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("report_input_not_bounded_regular_file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("report_input_too_large")
        value = json.loads(data)
        if not isinstance(value, dict):
            raise ValueError("report_input_not_object")
        return value
    finally:
        os.close(fd)


def configured_output(state_dir: str) -> str | None:
    """A dedicated existing parent avoids silently spilling onto another disk."""
    try:
        cfg = _read_json(os.path.join(state_dir, "visual-receipts.json"), 8192)
        path = cfg.get("output_dir")
        if cfg.get("enabled") is not True or not isinstance(path, str):
            return None
        if not os.path.isabs(path) or len(path) > 2048 or any(ord(c) < 32 for c in path):
            return None
        parent = Path(path).parent
        if not parent.is_dir():
            return None
        for part in [Path(path), *Path(path).parents]:
            if part.is_symlink():
                return None
        return path
    except (OSError, ValueError, TypeError):
        return None


def artifact_snapshot(conn: sqlite3.Connection, session_id: str | None) -> dict:
    """Freeze registered metadata in the caller's transaction; no path probes."""
    where = " WHERE session_id=?" if session_id else ""
    params = (session_id,) if session_id else ()
    groups = conn.execute(
        "SELECT role,state,COUNT(*) AS n,COALESCE(SUM(logical_bytes),0) AS lb,"
        "COALESCE(SUM(allocated_bytes),0) AS ab FROM artifacts" + where + " GROUP BY role,state",
        params,
    ).fetchall()
    counts = {"retained": 0, "verified_removed": 0, "unresolved": 0, "quarantined": 0}
    sizes = {key: {"logical_bytes": 0, "allocated_bytes": 0} for key in counts}
    roles: dict[str, int] = {}
    total = logical = allocated = 0
    for row in groups:
        role, state, number, lb, ab = row
        outcome = ("verified_removed" if state == "VERIFIED_REMOVED" else
                   "quarantined" if state == "QUARANTINED" else
                   "unresolved" if role == "unknown" or state in ("REVIEW", "COLLECTING", "RESERVED") else "retained")
        counts[outcome] += number
        sizes[outcome]["logical_bytes"] += lb
        sizes[outcome]["allocated_bytes"] += ab
        roles[role] = roles.get(role, 0) + number
        total += number
        logical += lb
        allocated += ab
    columns = ("artifact_id,basename,relative_path,role,state,logical_bytes,allocated_bytes,"
               "keep_reason,volume_id,created_at,updated_at,generation,version")
    cursor = conn.execute("SELECT " + columns + " FROM artifacts" + where +
                          " ORDER BY updated_at DESC,artifact_id LIMIT ?", (*params, MAX_ROWS))
    names = [column[0] for column in cursor.description]
    items = [dict(zip(names, row)) for row in cursor.fetchall()]
    return {
        "schema": "jualm.artifact-snapshot.v1", "inventory_kind": "registered_artifacts",
        "creation_attribution": "not_recorded", "total_count": total,
        "limit": MAX_ROWS, "omitted_count": max(0, total - len(items)), "items": items,
        "outcome_counts": counts, "outcome_sizes": sizes, "by_role": roles,
        "logical_bytes": logical, "allocated_bytes": allocated,
        "scope_note": "Current registered rows only; registration is not proof of creation. Re-registration can replace an older row.",
    }


def _connect(state_dir: str) -> sqlite3.Connection:
    path = Path(state_dir) / "jualm.sqlite3"
    if not path.is_absolute():
        path = path.absolute()
    for part in [path, *path.parents]:
        if part.is_symlink():
            raise ValueError("report_state_symlink_refused")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("report_database_not_regular")
    conn = sqlite3.connect("file:" + quote(str(path), safe="/") + "?mode=ro", uri=True, timeout=1)
    conn.execute("PRAGMA query_only=ON")
    conn.execute("BEGIN")
    return conn


def load_receipt(state_dir: str, receipt_id: str) -> dict:
    _check_id(receipt_id)
    conn = _connect(state_dir)
    try:
        row = conn.execute("SELECT body_json FROM receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
        if row is None:
            raise ValueError("receipt_not_found")
        if len(row[0].encode("utf-8")) > MAX_JSON_BYTES:
            raise ValueError("receipt_too_large")
        return json.loads(row[0])
    finally:
        conn.close()


def session_inventory(state_dir: str, session_id: str) -> dict:
    _check_id(session_id)
    conn = _connect(state_dir)
    try:
        sess = conn.execute("SELECT task_id,producer_id,provider,status,generation,updated_at,scan_truncated "
                            "FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        pause = conn.execute("SELECT body_json,updated_at FROM policies WHERE policy_key='global_pause'").fetchone()
        paused = json.loads(pause[0]).get("paused") if pause else None
        snap = artifact_snapshot(conn, session_id)
        latest = conn.execute("SELECT receipt_id,created_at FROM receipts WHERE session_id=? "
                              "ORDER BY created_at DESC LIMIT 1", (session_id,)).fetchone()
        counts = snap["outcome_counts"]
        sizes = snap["outcome_sizes"]
        known = sess is not None
        if not known:
            snap.update(total_count=None, logical_bytes=None, allocated_bytes=None,
                        outcome_counts={key: None for key in counts})
        times = [row["updated_at"] for row in snap["items"]]
        if sess:
            times.append(sess[5])
        if pause:
            times.append(pause[1])
        if latest:
            times.append(latest[1])
        body = {
            "schema": "jualm.session-inventory.v1", "schema_version": 1,
            "receipt_kind": "session_inventory", "timestamp": max(times) if times else "unrecorded",
            "trigger": "report_only", "session_id": session_id,
            "task_id": sess[0] if sess else "unrecorded", "producer_id": sess[1] if sess else "unrecorded",
            "provider": sess[2] if sess else "unrecorded", "status": "PAUSED" if paused else "INVENTORY_ONLY",
            "action_mode": "NONE", "actual_outcome": "READ_ONLY_REPORT", "trash_moved": False,
            "collection_state": {"global_paused": paused, "session_status": sess[3] if sess else "unrecorded",
                                 "session_generation": sess[4] if sess else None,
                                 "queue_status": "unprocessed_events_may_exist; report_does_not_drain"},
            "generated": {"count": snap["total_count"], "logical_bytes": snap["logical_bytes"],
                          "allocated_bytes": snap["allocated_bytes"], "by_role": snap["by_role"]},
            "verified_removed": {"count": None, "logical_bytes": None, "allocated_bytes": None,
                                 "cumulative_session_count": counts["verified_removed"] if known else None,
                                 "cumulative_session_logical_bytes": sizes["verified_removed"]["logical_bytes"] if known else None},
            "retained": {"count": counts["retained"] if known else None,
                         "logical_bytes": sizes["retained"]["logical_bytes"] if known else None, "by_reason": {}},
            "unknown": {"count": counts["unresolved"] if known else None,
                        "bytes": sizes["unresolved"]["logical_bytes"] if known else None,
                        "completeness": "unrecorded_session" if not known else
                        "truncated_bounded_scan" if sess[6] else "registered_inventory_only"},
            "quarantined": {"count": counts["quarantined"] if known else None, "reclaimed_bytes": 0},
            "capacity": {"free_before_bytes": None, "free_after_bytes": None, "free_delta_bytes": None,
                         "causal_reclaim_bytes": None, "note": "No filesystem capacity probe in report-only snapshots."},
            "artifact_snapshot": snap, "source": {"mode": "readonly_database_snapshot",
                "last_cleanup_receipt_id": latest[0] if latest else None,
                "last_cleanup_receipt_at": latest[1] if latest else None},
        }
        digest = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        body["receipt_id"] = "inventory_" + digest[:24]
        return body
    finally:
        conn.close()


def _report_source(state_dir: str, *, session_id: str | None = None,
                   receipt_id: str | None = None, input_json: str | None = None) -> dict:
    if sum(value is not None for value in (session_id, receipt_id, input_json)) != 1:
        raise ValueError("choose_one_report_source")
    return (_read_json(input_json) if input_json else load_receipt(state_dir, receipt_id)
            if receipt_id else session_inventory(state_dir, session_id))


def generate_preview(state_dir: str, *, session_id: str | None = None,
                     receipt_id: str | None = None, input_json: str | None = None,
                     format: str = "svg", theme: str = "light") -> dict:
    """Return image bytes without creating a local preview or archive."""
    from .receipt_preview import preview_visual_receipt
    body = _report_source(state_dir, session_id=session_id, receipt_id=receipt_id,
                          input_json=input_json)
    result = preview_visual_receipt(body, format=format, theme=theme)
    result["source_mode"] = body.get("receipt_kind", "cleanup_receipt")
    return result


def generate_report(state_dir: str, *, session_id: str | None = None,
                    receipt_id: str | None = None, input_json: str | None = None,
                    output_dir: str | None = None, png: bool = True,
                    keep: bool = False) -> dict:
    """Compatibility entrypoint: memory preview unless an archive is explicit."""
    if not keep:
        if output_dir is not None:
            return {"status": "error", "reason": "explicit_keep_required",
                    "local_files_written": 0}
        return generate_preview(state_dir, session_id=session_id, receipt_id=receipt_id,
                                input_json=input_json)
    from .receipt_export import export_visual_receipt
    if sum(value is not None for value in (session_id, receipt_id, input_json)) != 1:
        raise ValueError("choose_one_report_source")
    target = output_dir or configured_output(state_dir)
    if target is None:
        return {"status": "not_configured", "reason": "visual_output_unavailable"}
    body = _report_source(state_dir, session_id=session_id, receipt_id=receipt_id,
                          input_json=input_json)
    result = export_visual_receipt(body, target, png=png)
    result["source_mode"] = body.get("receipt_kind", "cleanup_receipt")
    result["retention_mode"] = "explicit_archive"
    return result


def prepare_reports(state_dir: str, receipt_ids: list[str], session_id: str | None = None) -> list[dict]:
    """Legacy hook compatibility: never create an automatic persistent report.

    A stale enabled:true configuration is not an explicit request to save a
    preview. On-demand clients call generate_preview and consume its bytes.
    """
    return []


def prepared_reference(state_dir: str, receipt_id: str, receipt: dict | None = None) -> str | None:
    """Never advertise a legacy archive as a default disposable preview.

    Returning a path does not prove image presentation or consumer release.
    The normal outbox keeps its existing raw receipt and delivery identity.
    """
    return None
