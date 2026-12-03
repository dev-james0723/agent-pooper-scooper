"""Universal Artifact Lifecycle Management (JUALM) broker and collector.

Implements all three JUALM layers for enrolled non-AC roots:
1. Source prevention: per-task bounded scratch allocation (external SSD preferred)
   and isolated browser/download contexts that never touch user Downloads.
2. Active in-flight lifecycle collection: SQLite registry, leases, cross-agent
   and future-stage references, generation fences, and descriptor-relative
   O_NOFOLLOW automatic unlink during active tasks, checkpoints, subagent stops,
   and session completion.
3. Continuous background sweeps, disk-pressure admission with hysteresis,
   crash/orphan reconciliation, quarantine restore, same-thread deduplicated
   receipts, and POD B public-compatible path-free export.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import sqlite3
import stat
import struct
import sys
import threading
import time
import uuid

from . import disk, executor_platform, planner, schema

PROTOCOL_VERSION = 1
ROLES = ("scratch", "derived", "evidence", "canonical", "unknown")
DISPOSABLE_ROLES = ("scratch", "derived")
STATES = (
    "REGISTERED",
    "WRITING",
    "SEALED",
    "WAITING_REFS",
    "ELIGIBLE",
    "RESERVED",
    "QUARANTINED",
    "VERIFIED_REMOVED",
    "KEEP",
    "REVIEW",
)
EVENT_TYPES = (
    "register",
    "write_open",
    "seal",
    "reader_acquire",
    "heartbeat",
    "release",
    "future_ref_add",
    "future_ref_remove",
    "pin",
    "unpin",
    "checkpoint_verified",
    "subagent_start",
    "subagent_stop",
    "interrupt",
    "session_stop",
    "session_end",
    "crash",
    "resume",
)
PROVIDERS = ("codex", "claude", "gemini", "antigravity", "ac", "kynlo", "subagent", "aps")
DEFAULT_TASK_BUDGET_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
DEFAULT_CAPTURE_CAP_BYTES = 256 * 1024 * 1024       # 256 MiB
DEFAULT_LOG_CAP_BYTES = 64 * 1024 * 1024            # 64 MiB
DEFAULT_TARGET_FREE_BYTES = 500 * 1024 * 1024 * 1024  # 500 GiB
DEFAULT_HYSTERESIS_BYTES = 25 * 1024 * 1024 * 1024    # 25 GiB
PILOT_MAX_OBJECTS = 50
PILOT_MAX_BYTES = 256 * 1024 * 1024
PILOT_MAX_SECONDS = 2.0
DEFAULT_LEASE_TTL = 900
DEFAULT_FUTURE_TTL = 86400
MAX_RPC_FRAME = 1024 * 1024
MAX_AUDIT_EVENTS = 4096

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}\Z")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)

PROTECTED_HOME_RELATIVES = (
    "Downloads",
    "Documents",
    "Desktop",
    "Pictures",
    "Movies",
    "Music",
    "Projects",
    "Developer",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".1password",
    ".config",
    ".agents",
    ".claude",
    ".codex",
    ".gemini",
    "Library/Keychains",
    "Library/Mobile Documents",
    "Library/CloudStorage",
    "Library/Application Support",
    "Library/Containers",
)

FORBIDDEN_SYSTEM_TREES = (
    "/Applications",
    "/Library",
    "/System",
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/private/etc",
    "/opt",
)

ROOT_MARKER_FILENAME = ".jualm-root.json"


class JualmError(RuntimeError):
    """Fail-closed JUALM lifecycle error."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _check_id(value: object, field: str = "id") -> str:
    if not isinstance(value, str) or not _SAFE_ID.fullmatch(value):
        raise JualmError("invalid_identifier", field)
    return value


def _json_dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_fd(fd: int, max_bytes: int = 512 * 1024 * 1024) -> tuple[str, int]:
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, 262144)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise JualmError("artifact_exceeds_hash_bound")
        h.update(chunk)
    return h.hexdigest(), total


def _peer_uid(conn: socket.socket) -> int:
    """Return authenticated OS UID of a connected Unix domain socket peer."""
    if sys.platform == "darwin":
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        euid = ctypes.c_uint32(0xFFFFFFFF)
        egid = ctypes.c_uint32(0xFFFFFFFF)
        lib.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)]
        lib.getpeereid.restype = ctypes.c_int
        if lib.getpeereid(conn.fileno(), ctypes.byref(euid), ctypes.byref(egid)) != 0:
            raise JualmError("peer_credentials_unavailable")
        return int(euid.value)
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        fmt = "3i"
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(fmt))
        _pid, uid, _gid = struct.unpack(fmt, raw)
        return int(uid)
    raise JualmError("peer_credentials_unsupported_platform")


def _perform_unlink(parent_fd: int, leaf_name: str) -> None:
    os.unlink(leaf_name, dir_fd=parent_fd)


def _open_root_nofollow(path: str) -> tuple[int, os.stat_result]:
    norm = os.path.normpath(os.fspath(path))
    if not os.path.isabs(norm) or norm != os.fspath(path):
        raise JualmError("nonphysical_root_path")
    if os.path.realpath(norm) != norm:
        raise JualmError("symlink_in_root_ancestry")
    parent_fd, leaf = disk._open_parent(norm)
    try:
        fd = os.open(leaf, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise JualmError("root_open_failed", exc.strerror or "os_error") from None
    finally:
        os.close(parent_fd)
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o022):
        os.close(fd)
        raise JualmError("root_permissions_or_owner_invalid")
    return fd, st


_ORIG_VOLUME_USAGE = disk.volume_usage


def _volume_usage_nofollow(
    path: str,
    *,
    expected_dev: int | None = None,
    expected_ino: int | None = None,
) -> dict | None:
    """Measure volume capacity via an O_NOFOLLOW directory descriptor without following symlinks."""
    try:
        raw = os.fspath(path)
        norm = os.path.normpath(raw)
        if not os.path.isabs(norm) or norm != raw.rstrip("/") or os.path.realpath(norm) != norm:
            return None
        parent_fd, leaf = disk._open_parent(norm)
        try:
            fd = os.open(leaf, _DIR_FLAGS, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
    except Exception:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o022):
            return None
        if expected_dev is not None and expected_ino is not None:
            if (st.st_dev, st.st_ino) != (expected_dev, expected_ino):
                return None
        if disk.volume_usage is not _ORIG_VOLUME_USAGE:
            return dict(disk.volume_usage(norm))
        vfs = os.statvfs(fd)
        return {
            "device": st.st_dev,
            "total_bytes": vfs.f_blocks * vfs.f_frsize,
            "free_bytes": vfs.f_bfree * vfs.f_frsize,
            "available_bytes": vfs.f_bavail * vfs.f_frsize,
        }
    except OSError:
        return None
    finally:
        os.close(fd)


@contextmanager
def _open_relative_parent(root_fd: int, relative_path: str):
    if (
        not isinstance(relative_path, str)
        or not relative_path
        or relative_path.startswith("/")
        or "\\" in relative_path
        or "\x00" in relative_path
    ):
        raise JualmError("invalid_relative_path")
    parts = relative_path.split("/")
    if any(
        p in ("", ".", "..", ".git", ROOT_MARKER_FILENAME, ".quarantine") or p.startswith(".canary")
        for p in parts
    ):
        raise JualmError("forbidden_relative_component")
    cur_fd = os.dup(root_fd)
    try:
        for comp in parts[:-1]:
            nxt = os.open(comp, _DIR_FLAGS, dir_fd=cur_fd)
            st = os.fstat(nxt)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o022):
                os.close(nxt)
                raise JualmError("intermediate_directory_untrusted")
            os.close(cur_fd)
            cur_fd = nxt
        yield cur_fd, parts[-1]
    except OSError:
        raise JualmError("relative_traversal_failed") from None
    finally:
        os.close(cur_fd)


def _ensure_subdir_nofollow(parent_fd: int, name: str) -> int:
    if not name or "/" in name or "\\" in name or "\x00" in name or name in (".", "..", ".git"):
        raise JualmError("invalid_subdir_name")
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        executor_platform.sync_directory(parent_fd)
    except FileExistsError:
        pass
    except OSError as exc:
        raise JualmError("subdir_create_failed", exc.strerror or "os_error") from None
    try:
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise JualmError("subdir_open_failed", exc.strerror or "os_error") from None
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o022):
        os.close(fd)
        raise JualmError("subdir_permissions_or_owner_invalid")
    return fd


def _is_path_free_ref(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 512:
        return False
    if "\x00" in value or "\\" in value:
        return False
    if value.startswith(("/", "~")):
        return False
    lowered = value.lower()
    for token in ("/users", "/volumes", "/home", "/private", "/var/", "file://", ".."):
        if token in lowered:
            return False
    return True


def export_pod_b_record(artifact: dict) -> dict:
    """Export a public/cloud-compatible POD B artifact envelope without private host paths."""
    rel = artifact["relative_path"]
    if (
        not isinstance(rel, str)
        or not rel
        or rel.startswith("/")
        or "\\" in rel
        or "\x00" in rel
        or any(seg in ("", ".", "..", ".git") for seg in rel.split("/"))
    ):
        raise JualmError("pod_b_private_or_unsafe_path_rejected")
    raw_ref = artifact["regeneration_ref"]
    safe_ref = raw_ref if _is_path_free_ref(raw_ref) else "redacted:local-only-ref"
    return {
        "schema": "jualm.pod-b.artifact.v1",
        "schemaVersion": PROTOCOL_VERSION,
        "artifactId": artifact["artifact_id"],
        "ownerUid": artifact["owner_uid"],
        "rootId": artifact["root_id"],
        "volumeId": artifact["volume_id"],
        "taskId": artifact["task_id"],
        "runId": artifact["run_id"],
        "sessionId": artifact["session_id"],
        "producerId": artifact["producer_id"],
        "provider": artifact["provider"],
        "role": artifact["role"],
        "relativePath": rel,
        "identity": {
            "dev": artifact["dev"],
            "inode": artifact["inode"],
            "type": artifact["file_type"],
            "size": artifact["size"],
            "mtimeNs": artifact["mtime_ns"],
            "ctimeNs": artifact["ctime_ns"],
            "sha256": artifact["sha256"],
        },
        "generation": artifact["generation"],
        "version": artifact["version"],
        "logicalBytes": artifact["logical_bytes"],
        "allocatedBytes": artifact["allocated_bytes"],
        "privacy": artifact["privacy"],
        "regenerationRef": safe_ref,
        "verifiedCopyDigest": artifact["verified_copy_digest"],
        "policyVersion": artifact["policy_version"],
        "state": artifact["state"],
    }


def validate_pod_b_record(record: object, *, expected_uid: int | None = None) -> dict:
    """Fail-closed validator for shared POD B / File Room artifact envelopes (UID isolated, path-free)."""
    required = {
        "schema",
        "schemaVersion",
        "artifactId",
        "ownerUid",
        "rootId",
        "volumeId",
        "taskId",
        "runId",
        "sessionId",
        "producerId",
        "provider",
        "role",
        "relativePath",
        "identity",
        "generation",
        "version",
        "logicalBytes",
        "allocatedBytes",
        "privacy",
        "regenerationRef",
        "verifiedCopyDigest",
        "policyVersion",
        "state",
    }
    if not isinstance(record, dict) or set(record) != required:
        raise JualmError("pod_b_schema_mismatch")
    if record["schema"] != "jualm.pod-b.artifact.v1" or record["schemaVersion"] != PROTOCOL_VERSION:
        raise JualmError("pod_b_version_unsupported")
    uid = record["ownerUid"]
    target_uid = os.getuid() if expected_uid is None else expected_uid
    if type(uid) is not int or uid < 0 or type(target_uid) is not int or target_uid < 0:
        raise JualmError("pod_b_invalid_uid")
    if uid != target_uid:
        raise JualmError("pod_b_uid_isolation_violation")
    rel = record["relativePath"]
    if (
        not isinstance(rel, str)
        or not rel
        or rel.startswith("/")
        or "\\" in rel
        or "\x00" in rel
        or any(seg in ("", ".", "..", ".git") for seg in rel.split("/"))
    ):
        raise JualmError("pod_b_private_or_unsafe_path_rejected")
    if not _is_path_free_ref(record["regenerationRef"]):
        raise JualmError("pod_b_private_or_unsafe_path_rejected")
    if record["role"] not in ROLES or record["state"] not in STATES:
        raise JualmError("pod_b_invalid_role_or_state")
    ident = record["identity"]
    if not isinstance(ident, dict) or set(ident) != {"dev", "inode", "type", "size", "mtimeNs", "ctimeNs", "sha256"}:
        raise JualmError("pod_b_invalid_identity")
    return dict(record)


def _outbox_hint_name(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:32]


def _sanitize_receipt_item(raw: object) -> str:
    return re.sub(r"[^A-Za-z0-9_. ()-]+", "_", str(raw))[:96].replace("```", "___")


def format_gc_receipt(receipt: dict) -> str:
    """Format Traditional Chinese / Cantonese same-thread GC receipt per inflight-artifact-gc contract."""
    status = "PAUSED" if (receipt.get("collection_state") or {}).get("global_paused") is True else receipt["status"]
    agent = _sanitize_receipt_item(receipt.get("producer_id") or receipt.get("provider") or "agent")
    gen = receipt["generated"]
    rem = receipt["verified_removed"]
    ret = receipt["retained"]
    unk = receipt["unknown"]
    cap = receipt["capacity"]

    del_mib = rem["logical_bytes"] / (1024 * 1024)
    gen_mib = gen["logical_bytes"] / (1024 * 1024)
    if cap.get("free_delta_bytes") is None:
        delta_str = "unmeasured"
    else:
        delta_mib = cap["free_delta_bytes"] / (1024 * 1024)
        delta_str = f"measured {delta_mib:+.2f} MiB (APFS volume Δ, includes concurrent writers)"

    reasons = ret.get("by_reason") or {}
    reason_str = ", ".join(f"{_sanitize_receipt_item(k)}:{v}" for k, v in sorted(reasons.items())) if reasons else "none"
    samples = [_sanitize_receipt_item(s) for s in (receipt.get("sample_basenames") or [])[:5]]
    sample_suffix = f" | items: {', '.join(samples)}" if samples else ""
    unk_suffix = f" | unknown: {unk['count']} ({unk.get('bytes', 0)} B)" if unk["count"] else " | unknown: 0 (0 B)"

    return (
        f"🧹 GC Receipt · {status} | Agent {agent} | skill: inflight-artifact-gc "
        f"| registered: {gen['count']} ({gen_mib:.2f} MiB logical / {gen['allocated_bytes']} B alloc; creation unrecorded) "
        f"| verified deleted: {rem['count']} (logical {del_mib:.2f} MiB / {rem['logical_bytes']} B) "
        f"| retained: {ret['count']} ({ret['logical_bytes']} B; {reason_str})"
        f"{unk_suffix} "
        f"| free-space Δ: {delta_str} "
        f"| receipt: {receipt['receipt_id']}{sample_suffix}"
    )


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS roots (
    root_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    volume_id TEXT NOT NULL,
    dev INTEGER NOT NULL,
    ino INTEGER NOT NULL,
    owner_uid INTEGER NOT NULL,
    is_external INTEGER NOT NULL DEFAULT 0,
    ac_owned INTEGER NOT NULL DEFAULT 0,
    canary_verified INTEGER NOT NULL DEFAULT 0,
    paused INTEGER NOT NULL DEFAULT 0,
    max_task_bytes INTEGER NOT NULL,
    policy_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    producer_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    root_id TEXT NOT NULL,
    scratch_dir TEXT NOT NULL,
    budget_bytes INTEGER NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    scan_truncated INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    owner_uid INTEGER NOT NULL,
    root_id TEXT NOT NULL,
    volume_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    producer_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    role TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    basename TEXT NOT NULL,
    dev INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    file_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    generation INTEGER NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    logical_bytes INTEGER NOT NULL,
    allocated_bytes INTEGER NOT NULL,
    privacy TEXT NOT NULL DEFAULT 'private',
    regeneration_ref TEXT NOT NULL DEFAULT '',
    verified_copy_digest TEXT NOT NULL DEFAULT '',
    pinned INTEGER NOT NULL DEFAULT 0,
    checkpoint_verified INTEGER NOT NULL DEFAULT 0,
    policy_version INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL,
    keep_reason TEXT NOT NULL DEFAULT '',
    sealed_at REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(root_id, relative_path)
);

CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    holder_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    generation INTEGER NOT NULL,
    heartbeat_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    state TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS refs (
    ref_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    consumer_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    kind TEXT NOT NULL,
    expires_at REAL NOT NULL,
    state TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    producer_id TEXT NOT NULL,
    verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    producer_id TEXT NOT NULL,
    sequence INTEGER,
    event_type TEXT NOT NULL,
    artifact_id TEXT,
    task_id TEXT,
    session_id TEXT,
    payload_hash TEXT NOT NULL,
    result_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    UNIQUE(producer_id, sequence)
);

CREATE TABLE IF NOT EXISTS ops (
    op_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    action TEXT NOT NULL,
    expected_version INTEGER NOT NULL,
    expected_generation INTEGER NOT NULL,
    expected_identity_json TEXT NOT NULL,
    quarantine_name TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS receipts (
    receipt_id TEXT PRIMARY KEY,
    op_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    producer_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    trigger_name TEXT NOT NULL,
    body_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox (
    receipt_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    formatted_text TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    delivered_at TEXT
);

CREATE TABLE IF NOT EXISTS policies (
    policy_key TEXT PRIMARY KEY,
    body_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

INDEX_SQL_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS idx_artifacts_session_state ON artifacts(session_id, state, role);",
    "CREATE INDEX IF NOT EXISTS idx_artifacts_sweep ON artifacts(state, role, pinned, updated_at);",
    "CREATE INDEX IF NOT EXISTS idx_artifacts_root_state ON artifacts(root_id, state, dev);",
    "CREATE INDEX IF NOT EXISTS idx_artifacts_sha_role ON artifacts(sha256, role, state);",
    "CREATE INDEX IF NOT EXISTS idx_leases_artifact_state ON leases(artifact_id, state);",
    "CREATE INDEX IF NOT EXISTS idx_leases_active_expires ON leases(state, expires_at);",
    "CREATE INDEX IF NOT EXISTS idx_leases_session_state ON leases(session_id, state, holder_id);",
    "CREATE INDEX IF NOT EXISTS idx_refs_artifact_state ON refs(artifact_id, state);",
    "CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON events(occurred_at);",
    "CREATE INDEX IF NOT EXISTS idx_ops_state_created ON ops(state, created_at);",
    "CREATE INDEX IF NOT EXISTS idx_ops_artifact_action ON ops(artifact_id, action, state);",
    "CREATE INDEX IF NOT EXISTS idx_ops_artifact_state ON ops(artifact_id, state);",
    "CREATE INDEX IF NOT EXISTS idx_outbox_session_state ON outbox(session_id, state);",
    "CREATE INDEX IF NOT EXISTS idx_receipts_created_at ON receipts(created_at);",
)

SCHEMA_SQL = SCHEMA_SQL + "\n".join(INDEX_SQL_STATEMENTS) + "\n"


class JualmBroker:
    """Durable, generation-fenced Universal Artifact Lifecycle broker and collector."""

    @classmethod
    def initialize(
        cls, state_dir: str, *, migration_backup_path: str | os.PathLike[str] | None = None
    ) -> "JualmBroker":
        """Initialize the broker. Only a pre-v21 upgrade uses the optional backup path."""
        norm = os.path.normpath(os.path.abspath(state_dir))
        parent = Path(norm).parent
        parent.mkdir(parents=True, exist_ok=True)
        if not os.path.lexists(norm):
            os.mkdir(norm, 0o700)
        st_dir = os.lstat(norm)
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != os.getuid():
            raise JualmError("invalid_state_directory", norm)
        dir_fd = os.open(norm, _DIR_FLAGS)
        try:
            os.fchmod(dir_fd, 0o700)
        finally:
            os.close(dir_fd)
        lock_path = os.path.join(norm, "broker.lock")
        if not os.path.exists(lock_path):
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
        os.makedirs(os.path.join(norm, "queue"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(norm, "outbox-pending"), mode=0o700, exist_ok=True)
        broker = cls(norm)
        with broker._tx() as conn:
            conn.executescript(SCHEMA_SQL)
            from . import jualm_discovery
            jualm_discovery.ensure_v2_schema(
                conn, db_path=broker.db_path, migration_backup_path=migration_backup_path
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
            if "scan_truncated" not in cols:
                conn.execute("ALTER TABLE sessions ADD COLUMN scan_truncated INTEGER NOT NULL DEFAULT 0")
            broker._indexes_ensured = True
            now = _utc_now()
            conn.execute(
                "INSERT OR IGNORE INTO policies VALUES(?,?,?)",
                ("global_pause", _json_dumps({"paused": False}), now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO policies VALUES(?,?,?)",
                (
                    "pressure_policy",
                    _json_dumps(
                        {
                            "target_free_bytes": DEFAULT_TARGET_FREE_BYTES,
                            "hysteresis_bytes": DEFAULT_HYSTERESIS_BYTES,
                            "prefer_external_ssd": True,
                            "mode": "normal",
                            "last_sweep_epoch": 0.0,
                            "last_orphan_epoch": 0.0,
                            "last_audit_epoch": 0.0,
                        }
                    ),
                    now,
                ),
            )
            conn.execute(
                "INSERT OR IGNORE INTO policies VALUES(?,?,?)",
                ("ac_owned_roots", _json_dumps({"paths": []}), now),
            )
        return broker

    def __init__(self, state_dir: str):
        self.state_dir = os.path.normpath(os.path.abspath(state_dir))
        if not os.path.isdir(self.state_dir):
            raise JualmError("broker_state_missing")
        st = os.lstat(self.state_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o077):
            raise JualmError("broker_state_not_private")
        self.db_path = os.path.join(self.state_dir, "jualm.sqlite3")
        self.lock_path = os.path.join(self.state_dir, "broker.lock")
        self._mutex = threading.RLock()
        self._indexes_ensured = False

    def _ensure_indexes(self, conn: sqlite3.Connection) -> None:
        if self._indexes_ensured:
            return
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
        if "scan_truncated" not in cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN scan_truncated INTEGER NOT NULL DEFAULT 0")
        idx_names = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
        if "idx_receipts_created_at" not in idx_names or "idx_ops_artifact_state" not in idx_names:
            for stmt in INDEX_SQL_STATEMENTS:
                conn.execute(stmt)
        if (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_lifecycle'"
            ).fetchone()
            is None
        ):
            from . import jualm_discovery
            jualm_discovery.ensure_v2_schema(conn, db_path=self.db_path)
        self._indexes_ensured = True

    def close(self) -> None:
        return None

    @contextmanager
    def _tx(self, timeout: float = 15.0):
        deadline = time.monotonic() + timeout
        if not self._mutex.acquire(timeout=timeout):
            raise JualmError("broker_mutex_timeout")
        lock_fd = None
        conn = None
        locked = False
        try:
            lock_fd = os.open(self.lock_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise JualmError("broker_flock_timeout") from None
                    time.sleep(0.005)
            conn = sqlite3.connect(self.db_path, timeout=max(0.5, deadline - time.monotonic()), isolation_level=None)
            conn.row_factory = sqlite3.Row
            if os.path.exists(self.db_path):
                os.chmod(self.db_path, 0o600)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        finally:
            if conn is not None:
                conn.close()
            if locked and lock_fd is not None:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            if lock_fd is not None:
                os.close(lock_fd)
            self._mutex.release()

    def _get_policy(self, conn: sqlite3.Connection, key: str) -> dict:
        row = conn.execute("SELECT body_json FROM policies WHERE policy_key=?", (key,)).fetchone()
        return json.loads(row["body_json"]) if row else {}

    def _set_policy(self, conn: sqlite3.Connection, key: str, value: dict) -> None:
        conn.execute(
            "INSERT INTO policies(policy_key, body_json, updated_at) VALUES(?,?,?) "
            "ON CONFLICT(policy_key) DO UPDATE SET body_json=excluded.body_json, updated_at=excluded.updated_at",
            (key, _json_dumps(value), _utc_now()),
        )

    def set_pause(self, paused: bool, *, root_id: str | None = None) -> dict:
        if type(paused) is not bool:
            raise JualmError("boolean_required")
        with self._tx() as conn:
            if root_id is None:
                self._set_policy(conn, "global_pause", {"paused": paused})
                return {"scope": "global", "paused": paused}
            cur = conn.execute("UPDATE roots SET paused=? WHERE root_id=?", (1 if paused else 0, root_id))
            if cur.rowcount != 1:
                raise JualmError("unknown_root", root_id)
            return {"scope": "root", "root_id": root_id, "paused": paused}

    def register_ac_owned_root(self, path: str) -> dict:
        norm = os.path.normpath(os.path.abspath(path))
        with self._tx() as conn:
            pol = self._get_policy(conn, "ac_owned_roots")
            paths = sorted(set(pol.get("paths", []) + [norm]))
            for r in conn.execute("SELECT path FROM roots WHERE ac_owned=0").fetchall():
                if planner._intersects(norm, r["path"]):
                    raise JualmError("root_overlaps_existing_jualm_root")
            self._set_policy(conn, "ac_owned_roots", {"paths": paths})
        return {"ac_owned_roots": paths}

    def _validate_candidate_root_path(self, conn: sqlite3.Connection, norm: str, fd: int | None = None) -> None:
        if not os.path.isabs(norm):
            raise JualmError("nonphysical_root_path")
        home = os.path.normpath(os.path.expanduser("~"))
        broad = {"/", "/Users", "/home", "/Volumes", "/private", "/tmp", "/private/tmp", "/var", "/private/var", home}
        if norm in broad:
            raise JualmError("root_too_broad")
        if os.path.ismount(norm):
            raise JualmError("mountpoint_root_refused")
        for sys_tree in FORBIDDEN_SYSTEM_TREES:
            if planner._intersects(norm, sys_tree):
                raise JualmError("system_tree_refused", sys_tree)
        for rel in PROTECTED_HOME_RELATIVES:
            prot = os.path.normpath(os.path.join(home, rel))
            if planner._intersects(norm, prot):
                raise JualmError("protected_user_tree_refused", rel)
        if fd is not None and planner._ancestor_git(fd) is not None:
            raise JualmError("git_worktree_intersection_refused")
        if planner._intersects(norm, self.state_dir):
            raise JualmError("broker_state_overlap_refused")
        ac_paths = self._get_policy(conn, "ac_owned_roots").get("paths", [])
        for acp in ac_paths:
            if planner._intersects(norm, acp):
                raise JualmError("ac_owned_root_overlap_refused")
        for row in conn.execute("SELECT path FROM roots").fetchall():
            if planner._intersects(norm, row["path"]):
                raise JualmError("overlapping_managed_root_refused")

    def grant_root(
        self,
        path: str,
        *,
        label: str,
        is_external: bool = False,
        max_task_bytes: int = DEFAULT_TASK_BUDGET_BYTES,
    ) -> dict:
        _check_id(label, "label")
        raw_str = os.fspath(path)
        norm = os.path.normpath(raw_str)
        if not os.path.isabs(norm) or norm != raw_str.rstrip("/"):
            raise JualmError("nonphysical_root_path")

        # Pre-validate logical path boundaries BEFORE any filesystem mutation
        with self._tx() as conn:
            self._validate_candidate_root_path(conn, norm, fd=None)

        try:
            parent_fd, leaf = disk._open_parent(norm)
        except Exception as exc:
            raise JualmError("symlink_or_invalid_root_ancestry", str(exc)) from None
        try:
            if planner._ancestor_git(parent_fd) is not None:
                raise JualmError("git_worktree_intersection_refused")
            pst = os.fstat(parent_fd)
            if pst.st_uid != os.getuid() or (stat.S_IMODE(pst.st_mode) & 0o022):
                raise JualmError("root_parent_permissions_or_owner_invalid")
            created_new = False
            try:
                os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                os.mkdir(leaf, 0o700, dir_fd=parent_fd)
                executor_platform.sync_directory(parent_fd)
                created_new = True
            try:
                fd = os.open(leaf, _DIR_FLAGS, dir_fd=parent_fd)
            except OSError as exc:
                raise JualmError("root_open_failed", exc.strerror or "os_error") from None
        finally:
            os.close(parent_fd)

        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (stat.S_IMODE(st.st_mode) & 0o022):
                raise JualmError("root_permissions_or_owner_invalid")
            if os.path.realpath(norm) != norm or os.path.ismount(norm):
                raise JualmError("symlink_or_mountpoint_root_refused")
            existing_entries = os.listdir(fd)
            if existing_entries and ROOT_MARKER_FILENAME not in existing_entries:
                raise JualmError("non_empty_unmanaged_directory_refused")
            if ".git" in existing_entries:
                raise JualmError("git_worktree_intersection_refused")

            obs = executor_platform.observe(fd, norm)
            volume_id = f"{obs['fstype']}:{obs['mount_id']}"
            with self._tx() as conn:
                self._validate_candidate_root_path(conn, norm, fd=fd)
                tfd = _ensure_subdir_nofollow(fd, "tasks")
                os.close(tfd)
                qfd = _ensure_subdir_nofollow(fd, ".quarantine")
                os.close(qfd)
                root_id = "root_" + uuid.uuid4().hex[:16]
                if ROOT_MARKER_FILENAME not in existing_entries:
                    mfd = os.open(
                        ROOT_MARKER_FILENAME,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                        0o600,
                        dir_fd=fd,
                    )
                    try:
                        os.write(mfd, (_json_dumps({"root_id": root_id, "label": label}) + "\n").encode("utf-8"))
                        os.fsync(mfd)
                    finally:
                        os.close(mfd)
                    executor_platform.sync_directory(fd)
                conn.execute(
                    "INSERT INTO roots(root_id,label,path,volume_id,dev,ino,owner_uid,is_external,ac_owned,"
                    "canary_verified,paused,max_task_bytes,policy_version,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,0,0,0,?,1,?)",
                    (
                        root_id,
                        label,
                        norm,
                        volume_id,
                        st.st_dev,
                        st.st_ino,
                        st.st_uid,
                        1 if is_external else 0,
                        int(max_task_bytes),
                        _utc_now(),
                    ),
                )
            return {
                "root_id": root_id,
                "label": label,
                "path": norm,
                "volume_id": volume_id,
                "is_external": bool(is_external),
                "canary_verified": False,
                "created_new": created_new,
            }
        finally:
            os.close(fd)

    def _reconcile_reboot_mount_identities(self, conn: sqlite3.Connection) -> None:
        """Reconcile dynamic OS/XNU st_dev and f_fsid shifts across reboots ONLY when
        O_NOFOLLOW directory inode, owner_uid, fstype, and private single-link .jualm-root.json
        root_id all match the enrolled root."""
        rows = conn.execute("SELECT * FROM roots WHERE ac_owned=0 AND paused=0").fetchall()
        for r in rows:
            try:
                rfd, rst = _open_root_nofollow(r["path"])
            except JualmError:
                continue
            try:
                if rst.st_ino != r["ino"] or rst.st_uid != r["owner_uid"] or rst.st_uid != os.getuid():
                    continue
                obs = executor_platform.observe(rfd, r["path"])
                new_vol_id = f"{obs['fstype']}:{obs['mount_id']}"
                if rst.st_dev == r["dev"] and new_vol_id == r["volume_id"]:
                    continue
                old_fstype = str(r["volume_id"]).split(":", 1)[0]
                if obs["fstype"] != old_fstype:
                    continue
                try:
                    mfd = os.open(ROOT_MARKER_FILENAME, _FILE_FLAGS, dir_fd=rfd)
                except OSError:
                    continue
                try:
                    mst = os.fstat(mfd)
                    if (
                        not stat.S_ISREG(mst.st_mode)
                        or mst.st_uid != r["owner_uid"]
                        or mst.st_nlink != 1
                        or (stat.S_IMODE(mst.st_mode) & 0o077) != 0
                        or mst.st_dev != rst.st_dev
                        or mst.st_size > 4096
                    ):
                        continue
                    raw_marker = os.read(mfd, 4097)
                finally:
                    os.close(mfd)
                if len(raw_marker) > 4096:
                    continue
                marker = json.loads(raw_marker.decode("utf-8"))
                if not isinstance(marker, dict) or marker.get("root_id") != r["root_id"]:
                    continue
                conn.execute(
                    "UPDATE roots SET dev=?, volume_id=? WHERE root_id=? AND ino=? AND owner_uid=?",
                    (rst.st_dev, new_vol_id, r["root_id"], r["ino"], r["owner_uid"]),
                )
                conn.execute(
                    "UPDATE artifacts SET dev=?, volume_id=? "
                    "WHERE root_id=? AND dev=? AND state NOT IN ('VERIFIED_REMOVED')",
                    (rst.st_dev, new_vol_id, r["root_id"], r["dev"]),
                )
            except Exception:
                continue
            finally:
                os.close(rfd)

    def run_root_canary(self, root_id: str) -> dict:
        """Execute an isolated two-producer + foreign-lease + fenced-unlink canary inside root_id."""
        _check_id(root_id, "root_id")
        with self._tx() as conn:
            self._reconcile_reboot_mount_identities(conn)
            row = conn.execute("SELECT * FROM roots WHERE root_id=?", (root_id,)).fetchone()
            if row is None or row["ac_owned"]:
                raise JualmError("unknown_or_foreign_root", root_id)
            root_path = row["path"]
        fd, st = _open_root_nofollow(root_path)
        canary_name = ".canary-" + uuid.uuid4().hex[:12]
        try:
            if (st.st_dev, st.st_ino) != (row["dev"], row["ino"]):
                raise JualmError("root_identity_changed")
            os.mkdir(canary_name, 0o700, dir_fd=fd)
            cfd = os.open(canary_name, _DIR_FLAGS, dir_fd=fd)
            try:
                pfd = os.open(
                    "probe_a.tmp",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=cfd,
                )
                try:
                    os.write(pfd, b"jualm-canary-probe")
                    os.fsync(pfd)
                    pst = os.fstat(pfd)
                finally:
                    os.close(pfd)
                # Verify descriptor-relative no-follow reopen + identity match + unlink
                rfd = os.open("probe_a.tmp", _FILE_FLAGS, dir_fd=cfd)
                try:
                    rst = os.fstat(rfd)
                    if (rst.st_dev, rst.st_ino, rst.st_size) != (pst.st_dev, pst.st_ino, 18):
                        raise JualmError("canary_identity_mismatch")
                    _perform_unlink(cfd, "probe_a.tmp")
                    executor_platform.sync_directory(cfd)
                finally:
                    os.close(rfd)
            finally:
                os.close(cfd)
                os.rmdir(canary_name, dir_fd=fd)
                executor_platform.sync_directory(fd)
        finally:
            os.close(fd)
        with self._tx() as conn:
            conn.execute("UPDATE roots SET canary_verified=1 WHERE root_id=?", (root_id,))
        return {"root_id": root_id, "status": "PASSED", "canary_verified": True}

    def configure_pressure_policy(
        self,
        *,
        target_free_bytes: int = DEFAULT_TARGET_FREE_BYTES,
        hysteresis_bytes: int = DEFAULT_HYSTERESIS_BYTES,
        prefer_external_ssd: bool = True,
    ) -> dict:
        if target_free_bytes < 0 or hysteresis_bytes < 0:
            raise JualmError("invalid_pressure_thresholds")
        with self._tx() as conn:
            pol = self._get_policy(conn, "pressure_policy")
            pol.update(
                target_free_bytes=int(target_free_bytes),
                hysteresis_bytes=int(hysteresis_bytes),
                prefer_external_ssd=bool(prefer_external_ssd),
            )
            self._set_policy(conn, "pressure_policy", pol)
            return pol

    def evaluate_pressure(self, probe_path: str | None = None) -> dict:
        with self._tx() as conn:
            if probe_path is None:
                self._reconcile_reboot_mount_identities(conn)
            pol = self._get_policy(conn, "pressure_policy")
            roots = [dict(r) for r in conn.execute("SELECT * FROM roots WHERE paused=0 AND ac_owned=0").fetchall()]

        ext_available = False
        fail_closed_probe = False
        measured_volumes: dict[int, dict] = {}

        for r in roots:
            r_vol = _volume_usage_nofollow(r["path"], expected_dev=r["dev"], expected_ino=r["ino"])
            if r["is_external"] and r["canary_verified"] and r_vol is not None:
                ext_available = True
            if probe_path is None:
                if r_vol is not None:
                    dev = int(r_vol["device"])
                    if dev not in measured_volumes or r_vol["free_bytes"] < measured_volumes[dev]["free_bytes"]:
                        measured_volumes[dev] = r_vol
                elif not r["is_external"] or os.path.lexists(r["path"]):
                    fail_closed_probe = True

        if probe_path is not None:
            p_vol = _volume_usage_nofollow(probe_path)
            if p_vol is not None:
                free_bytes = p_vol["free_bytes"]
                total_bytes = p_vol["total_bytes"]
            else:
                free_bytes = None
                total_bytes = None
        else:
            state_vol = _volume_usage_nofollow(self.state_dir)
            if state_vol is None or fail_closed_probe:
                free_bytes = None
                total_bytes = None
            else:
                s_dev = int(state_vol["device"])
                if s_dev not in measured_volumes or state_vol["free_bytes"] < measured_volumes[s_dev]["free_bytes"]:
                    measured_volumes[s_dev] = state_vol
                constrained = min(measured_volumes.values(), key=lambda v: v["free_bytes"])
                free_bytes = constrained["free_bytes"]
                total_bytes = constrained["total_bytes"]

        target = pol.get("target_free_bytes", DEFAULT_TARGET_FREE_BYTES)
        hyst = pol.get("hysteresis_bytes", DEFAULT_HYSTERESIS_BYTES)
        prev_mode = pol.get("mode", "normal")

        if free_bytes is None:
            mode = "unknown_volume_conservative"
        elif prev_mode == "normal":
            mode = "pressure_elevated" if free_bytes < max(0, target - hyst) else "normal"
        else:
            mode = "normal" if free_bytes >= target + hyst else "pressure_elevated"

        if probe_path is None:
            with self._tx() as conn:
                cur = self._get_policy(conn, "pressure_policy")
                cur["mode"] = mode
                self._set_policy(conn, "pressure_policy", cur)

        return {
            "mode": mode,
            "free_bytes": free_bytes,
            "total_bytes": total_bytes,
            "target_free_bytes": target,
            "hysteresis_bytes": hyst,
            "external_ssd_available": ext_available,
            "optional_captures_throttled": mode != "normal",
            "safety_gates_weakened": False,
        }

    def allocate_task_scratch(
        self,
        *,
        task_id: str,
        session_id: str,
        producer_id: str,
        provider: str,
        run_id: str | None = None,
        budget_bytes: int | None = None,
        prefer_external: bool = True,
        allow_inferred_task_id: bool = False,
    ) -> dict:
        _check_id(task_id, "task_id")
        _check_id(session_id, "session_id")
        if session_id.endswith("-anon"):
            raise JualmError("anonymous_session_refused", session_id)
        _check_id(producer_id, "producer_id")
        if provider not in PROVIDERS:
            raise JualmError("unsupported_provider", provider)
        run_id = _check_id(run_id or session_id, "run_id")

        pressure = self.evaluate_pressure()
        with self._tx() as conn:
            existing = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if existing is not None:
                if (existing["provider"], existing["producer_id"]) != (provider, producer_id):
                    raise JualmError("session_identity_conflict")
                if not allow_inferred_task_id and existing["task_id"] != task_id:
                    raise JualmError("session_identity_conflict")
            if existing is not None and os.path.isdir(existing["scratch_dir"]):
                return {
                    "session_id": session_id,
                    "task_id": existing["task_id"],
                    "run_id": existing["run_id"],
                    "root_id": existing["root_id"],
                    "scratch_dir": existing["scratch_dir"],
                    "budget_bytes": existing["budget_bytes"],
                    "generation": existing["generation"],
                    "pressure_mode": pressure["mode"],
                    "reused": True,
                }
            rows = conn.execute(
                "SELECT * FROM roots WHERE paused=0 AND ac_owned=0 AND canary_verified=1 "
                "ORDER BY is_external DESC, created_at ASC"
            ).fetchall()
            chosen = None
            ordered = list(rows) if (prefer_external or pressure["mode"] != "normal") else sorted(rows, key=lambda r: r["is_external"])
            for candidate in ordered:
                if os.path.isdir(candidate["path"]):
                    try:
                        fd, st = _open_root_nofollow(candidate["path"])
                        os.close(fd)
                        if (st.st_dev, st.st_ino) == (candidate["dev"], candidate["ino"]):
                            chosen = candidate
                            break
                    except JualmError:
                        continue
            if chosen is None:
                raise JualmError("no_verified_managed_root_available")

            max_budget = chosen["max_task_bytes"]
            if pressure["mode"] != "normal" and not chosen["is_external"]:
                max_budget = max(64 * 1024 * 1024, max_budget // 2)
            effective_budget = min(int(budget_bytes or max_budget), max_budget)

            safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", session_id)[:48]
            leaf = f"{safe_slug}-{secrets.token_hex(4)}"
            scratch_dir = os.path.join(chosen["path"], "tasks", leaf)
            rfd, _ = _open_root_nofollow(chosen["path"])
            try:
                tfd = _ensure_subdir_nofollow(rfd, "tasks")
                try:
                    os.mkdir(leaf, 0o700, dir_fd=tfd)
                    executor_platform.sync_directory(tfd)
                finally:
                    os.close(tfd)
            finally:
                os.close(rfd)
            now = _utc_now()
            now_ts = time.time()
            self._ensure_indexes(conn)
            conn.execute(
                "INSERT INTO sessions(session_id,task_id,run_id,producer_id,provider,root_id,scratch_dir,"
                "budget_bytes,generation,scan_truncated,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,1,0,'active',?,?)",
                (session_id, task_id, run_id, producer_id, provider, chosen["root_id"], scratch_dir, effective_budget, now, now),
            )
            conn.execute(
                "INSERT INTO task_lifecycle(task_id,provider,generation,terminal_state,resume_checkpoint_ref,"
                "last_event_seq,heartbeat_at,evidence_digest,policy_rev,updated_at) "
                "VALUES(?,?,1,'ACTIVE','',0,?,'',1,?) "
                "ON CONFLICT(task_id) DO UPDATE SET provider=excluded.provider, heartbeat_at=excluded.heartbeat_at, "
                "terminal_state='ACTIVE', updated_at=excluded.updated_at",
                (task_id, provider, now_ts, now),
            )
            return {
                "session_id": session_id,
                "task_id": task_id,
                "run_id": run_id,
                "root_id": chosen["root_id"],
                "scratch_dir": scratch_dir,
                "budget_bytes": effective_budget,
                "capture_cap_bytes": min(DEFAULT_CAPTURE_CAP_BYTES, effective_budget // 2),
                "log_cap_bytes": min(DEFAULT_LOG_CAP_BYTES, effective_budget // 4),
                "generation": 1,
                "pressure_mode": pressure["mode"],
                "is_external": bool(chosen["is_external"]),
                "reused": False,
            }

    def prepare_browser_context(self, session_id: str) -> dict:
        _check_id(session_id, "session_id")
        with self._tx() as conn:
            self._ensure_indexes(conn)
            sess = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if sess is None:
                raise JualmError("unknown_session", session_id)
            base = os.path.join(sess["scratch_dir"], "browser")
            profile_dir = os.path.join(base, "profile")
            downloads_dir = os.path.join(base, "downloads")
            captures_dir = os.path.join(base, "captures")
            logs_dir = os.path.join(sess["scratch_dir"], "logs")
            disposable_dir = os.path.join(sess["scratch_dir"], "disposable")
            sfd, _ = _open_root_nofollow(sess["scratch_dir"])
            try:
                bfd = _ensure_subdir_nofollow(sfd, "browser")
                try:
                    for subname in ("profile", "downloads", "captures"):
                        cfd = _ensure_subdir_nofollow(bfd, subname)
                        os.close(cfd)
                finally:
                    os.close(bfd)
                lfd = _ensure_subdir_nofollow(sfd, "logs")
                os.close(lfd)
                dfd = _ensure_subdir_nofollow(sfd, "disposable")
                os.close(dfd)
            finally:
                os.close(sfd)
            return {
                "session_id": session_id,
                "profile_dir": profile_dir,
                "downloads_dir": downloads_dir,
                "captures_dir": captures_dir,
                "logs_dir": logs_dir,
                "disposable_dir": disposable_dir,
                "playwright_launch_options": {
                    "downloadsPath": downloads_dir,
                    "tracesDir": captures_dir,
                },
                "capture_cap_bytes": min(DEFAULT_CAPTURE_CAP_BYTES, sess["budget_bytes"] // 2),
            }

    def get_session(self, session_id: str) -> dict:
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if row is None:
                raise JualmError("unknown_session", session_id)
            return dict(row)

    def get_artifact(self, artifact_id: str) -> dict:
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
            if row is None:
                raise JualmError("unknown_artifact", artifact_id)
            return dict(row)

    def _resolve_managed_path(self, conn: sqlite3.Connection, path: str) -> tuple[sqlite3.Row, str]:
        norm = os.path.normpath(os.path.abspath(path))
        for root in conn.execute("SELECT * FROM roots WHERE ac_owned=0").fetchall():
            rpath = root["path"]
            if norm.startswith(rpath + os.sep):
                rel = norm[len(rpath) + 1 :]
                return root, rel
        raise JualmError("path_outside_managed_roots")

    def _sync_task_lifecycle_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        task_id: str,
        provider: str,
        generation: int,
        terminal_state: str | None = None,
        resume_checkpoint_ref: str | None = None,
        sequence: int | None = None,
        heartbeat_at: float | None = None,
        evidence_digest: str | None = None,
        policy_rev: int = 1,
        now_iso: str,
    ) -> None:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_lifecycle'").fetchone() is None:
            return
        row = conn.execute("SELECT * FROM task_lifecycle WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO task_lifecycle(task_id,provider,generation,terminal_state,resume_checkpoint_ref,"
                "last_event_seq,heartbeat_at,evidence_digest,policy_rev,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    task_id,
                    provider,
                    int(generation),
                    terminal_state or "ACTIVE",
                    resume_checkpoint_ref or "",
                    int(sequence) if sequence is not None else 0,
                    float(heartbeat_at if heartbeat_at is not None else time.time()),
                    evidence_digest or "",
                    int(policy_rev),
                    now_iso,
                ),
            )
            return
        eff_state = terminal_state if terminal_state is not None else row["terminal_state"]
        eff_ref = resume_checkpoint_ref if resume_checkpoint_ref is not None else row["resume_checkpoint_ref"]
        eff_seq = max(int(row["last_event_seq"]), int(sequence)) if sequence is not None else int(row["last_event_seq"])
        eff_hb = float(heartbeat_at) if heartbeat_at is not None else float(row["heartbeat_at"])
        eff_ev = evidence_digest if evidence_digest is not None else row["evidence_digest"]
        conn.execute(
            "UPDATE task_lifecycle SET generation=?, terminal_state=?, resume_checkpoint_ref=?, "
            "last_event_seq=?, heartbeat_at=?, evidence_digest=?, policy_rev=?, updated_at=? WHERE task_id=?",
            (max(int(row["generation"]), int(generation)), eff_state, eff_ref, eff_seq, eff_hb, eff_ev, int(policy_rev), now_iso, task_id),
        )

    def publish_task_lifecycle_event(
        self,
        *,
        task_id: str,
        provider: str,
        event_kind: str,
        generation: int = 1,
        event_seq: int | None = None,
        resume_checkpoint_ref: str = "",
        evidence_digest: str = "",
        policy_rev: int = 1,
    ) -> dict:
        """Record generation-fenced PSI-11 task lifecycle state transition."""
        _check_id(task_id, "task_id")
        if provider not in PROVIDERS:
            raise JualmError("unsupported_provider", provider)
        state_map = {
            "heartbeat": "ACTIVE",
            "quota_pause": "PAUSED_QUOTA",
            "quota_resume": "ACTIVE",
            "checkpoint": "PAUSED_CHECKPOINT",
            "crash": "CRASHED_RESUMABLE",
            "task_complete": "COMPLETED",
            "abandon_authorized": "ABANDONED_AUTHORIZED",
            "task_failed": "FAILED_TERMINAL",
            "resume": "ACTIVE",
        }
        if event_kind not in state_map:
            raise JualmError("unsupported_task_event_kind", event_kind)
        if type(generation) is not int or generation < 1:
            raise JualmError("invalid_generation")
        now_iso = _utc_now()
        now_ts = time.time()
        target_state = state_map[event_kind]
        with self._tx() as conn:
            self._ensure_indexes(conn)
            cur = conn.execute("SELECT * FROM task_lifecycle WHERE task_id=?", (task_id,)).fetchone()
            if cur is not None:
                if cur["provider"] != provider:
                    raise JualmError("task_provider_mismatch", cur["provider"])
                if generation < int(cur["generation"]):
                    raise JualmError("stale_task_generation", f"{generation}<{cur['generation']}")
                if event_seq is not None and int(event_seq) < int(cur["last_event_seq"]) and generation == int(cur["generation"]):
                    raise JualmError("stale_task_event_sequence")
                if event_seq is not None and int(event_seq) == int(cur["last_event_seq"]) and generation == int(cur["generation"]):
                    if cur["terminal_state"] == target_state:
                        d = dict(cur)
                        d["deduplicated"] = True
                        return d
                    raise JualmError("task_event_sequence_conflict")
                # Never downgrade explicit terminal completion back into COMPLETED duplicates or clobber resume
            self._sync_task_lifecycle_in_tx(
                conn,
                task_id=task_id,
                provider=provider,
                generation=generation,
                terminal_state=target_state,
                resume_checkpoint_ref=resume_checkpoint_ref or None,
                sequence=event_seq,
                heartbeat_at=now_ts,
                evidence_digest=evidence_digest or None,
                policy_rev=policy_rev,
                now_iso=now_iso,
            )
            row = dict(conn.execute("SELECT * FROM task_lifecycle WHERE task_id=?", (task_id,)).fetchone())
            row["eligible_for_terminal_retirement"] = row["terminal_state"] in ("COMPLETED", "ABANDONED_AUTHORIZED")
            row["deduplicated"] = False
            return row

    def evaluate_task_liveness(self, task_id: str, *, stale_heartbeat_seconds: float = 3600.0) -> dict:
        """Classify task liveness fail-closed: expired heartbeat is STALE_UNKNOWN, NEVER disposable."""
        _check_id(task_id, "task_id")
        with self._tx() as conn:
            self._ensure_indexes(conn)
            row = conn.execute("SELECT * FROM task_lifecycle WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            return {
                "task_id": task_id,
                "stored_state": "UNKNOWN",
                "effective_state": "STALE_UNKNOWN",
                "resumable_or_protected": True,
                "eligible_for_deletion": False,
                "reason": "unregistered_task_fail_closed",
            }
        stored = row["terminal_state"]
        age_sec = max(0.0, time.time() - float(row["heartbeat_at"] or 0.0))
        if stored in ("COMPLETED", "ABANDONED_AUTHORIZED"):
            return {
                "task_id": task_id,
                "generation": int(row["generation"]),
                "stored_state": stored,
                "effective_state": stored,
                "heartbeat_age_seconds": round(age_sec, 2),
                "resumable_or_protected": False,
                "eligible_for_deletion": True,
                "reason": f"explicit_terminal_state:{stored}",
            }
        if stored == "ACTIVE" and age_sec > float(stale_heartbeat_seconds):
            return {
                "task_id": task_id,
                "generation": int(row["generation"]),
                "stored_state": stored,
                "effective_state": "STALE_UNKNOWN",
                "heartbeat_age_seconds": round(age_sec, 2),
                "resumable_or_protected": True,
                "eligible_for_deletion": False,
                "reason": "expired_heartbeat_fail_closed_not_abandonment",
            }
        return {
            "task_id": task_id,
            "generation": int(row["generation"]),
            "stored_state": stored,
            "effective_state": stored,
            "heartbeat_age_seconds": round(age_sec, 2),
            "resumable_or_protected": True,
            "eligible_for_deletion": False,
            "reason": f"non_terminal_or_resumable_state:{stored}",
        }

    def publish_event(
        self,
        *,
        event_type: str,
        event_id: str,
        producer_id: str,
        task_id: str,
        session_id: str,
        provider: str,
        sequence: int | None = None,
        run_id: str | None = None,
        artifact_id: str | None = None,
        path: str | None = None,
        role: str = "unknown",
        regeneration_ref: str = "",
        verified_copy_digest: str = "",
        lease_id: str | None = None,
        ref_id: str | None = None,
        stage: str = "",
        ttl_seconds: int = DEFAULT_LEASE_TTL,
        owner_authorized: bool = False,
    ) -> dict:
        if event_type not in EVENT_TYPES:
            raise JualmError("unsupported_event_type", event_type)
        _check_id(event_id, "event_id")
        _check_id(producer_id, "producer_id")
        _check_id(task_id, "task_id")
        _check_id(session_id, "session_id")
        if provider not in PROVIDERS:
            raise JualmError("unsupported_provider", provider)
        if sequence is not None and (type(sequence) is not int or sequence < 0):
            raise JualmError("invalid_sequence")

        payload_sig = _sha256_bytes(
            _json_dumps(
                {
                    "event_type": event_type,
                    "producer_id": producer_id,
                    "sequence": sequence,
                    "task_id": task_id,
                    "session_id": session_id,
                    "provider": provider,
                    "artifact_id": artifact_id,
                    "path": path,
                    "role": role,
                    "regeneration_ref": regeneration_ref,
                    "verified_copy_digest": verified_copy_digest,
                    "lease_id": lease_id,
                    "ref_id": ref_id,
                    "stage": stage,
                }
            ).encode("utf-8")
        )

        with self._tx() as conn:
            self._ensure_indexes(conn)
            prior = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
            if prior is None and sequence is not None:
                prior = conn.execute(
                    "SELECT * FROM events WHERE producer_id=? AND sequence=?",
                    (producer_id, sequence),
                ).fetchone()
            if prior is not None:
                if prior["payload_hash"] != payload_sig:
                    raise JualmError("idempotency_conflict", event_id)
                cached = json.loads(prior["result_json"])
                cached["deduplicated"] = True
                return cached

            sess = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if event_type in ("subagent_start", "subagent_stop", "interrupt", "session_stop", "session_end", "resume"):
                if sess is None or (sess["provider"], sess["task_id"]) != (provider, task_id):
                    raise JualmError("lifecycle_session_identity_mismatch")
            gen = sess["generation"] if sess is not None else 1
            eff_run_id = run_id or (sess["run_id"] if sess is not None else session_id)
            now_iso = _utc_now()
            now_ts = time.time()
            if event_type in ("register", "write_open", "seal"):
                self._reconcile_reboot_mount_identities(conn)

            if event_type == "register":
                if not path or role not in ROLES:
                    raise JualmError("register_requires_path_and_valid_role")
                root, rel = self._resolve_managed_path(conn, path)
                norm_target = os.path.normpath(os.path.join(root["path"], rel))
                foreign_sessions = conn.execute(
                    "SELECT session_id, scratch_dir FROM sessions WHERE root_id=? AND session_id != ?",
                    (root["root_id"], session_id),
                ).fetchall()
                for fs in foreign_sessions:
                    fdir = os.path.normpath(fs["scratch_dir"])
                    if norm_target == fdir or norm_target.startswith(fdir + os.sep):
                        raise JualmError("foreign_session_scratch_refused", fs["session_id"])
                root_fd, _ = _open_root_nofollow(root["path"])
                try:
                    with _open_relative_parent(root_fd, rel) as (pfd, leaf):
                        ffd = os.open(leaf, _FILE_FLAGS, dir_fd=pfd)
                        try:
                            st = os.fstat(ffd)
                            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                                raise JualmError("register_requires_owned_single_link_regular_file")
                            digest, _ = _sha256_fd(ffd)
                        finally:
                            os.close(ffd)
                finally:
                    os.close(root_fd)

                existing_art = conn.execute(
                    "SELECT * FROM artifacts WHERE root_id=? AND relative_path=?",
                    (root["root_id"], rel),
                ).fetchone()
                exclude_aid = existing_art["artifact_id"] if existing_art is not None else ""
                if sess is not None and role in DISPOSABLE_ROLES and not producer_id.startswith("auto:"):
                    active_bytes = conn.execute(
                        "SELECT COALESCE(SUM(logical_bytes), 0) AS b FROM artifacts "
                        "WHERE session_id=? AND artifact_id != ? AND role IN ('scratch','derived') "
                        "AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED')",
                        (session_id, exclude_aid),
                    ).fetchone()["b"]
                    if active_bytes + st.st_size > sess["budget_bytes"]:
                        raise JualmError("session_scratch_budget_exceeded")

                if producer_id.startswith("auto:"):
                    initial_state = "KEEP"
                    keep_reason = "unobserved_unregistered"
                    eff_role = "unknown"
                else:
                    eff_role = role
                    initial_state = "REGISTERED" if eff_role in DISPOSABLE_ROLES else "KEEP"
                    keep_reason = "" if eff_role in DISPOSABLE_ROLES else f"protected_or_unknown_role:{eff_role}"
                alloc_bytes = getattr(st, "st_blocks", 0) * 512
                if existing_art is not None and existing_art["state"] != "VERIFIED_REMOVED":
                    aid = existing_art["artifact_id"]
                    prev_maker = existing_art["producer_id"]
                    auto_claimed_subdir = (
                        existing_art["session_id"] == session_id
                        and str(existing_art["regeneration_ref"] or "").startswith("scratch-subdir:")
                    )
                    if prev_maker != producer_id and not prev_maker.startswith("auto:") and not auto_claimed_subdir:
                        raise JualmError("register_maker_conflict")
                    if existing_art["role"] in ("canonical", "evidence") and eff_role in DISPOSABLE_ROLES and not owner_authorized:
                        raise JualmError("protected_role_downgrade_refused")
                    next_maker = producer_id if (not producer_id.startswith("auto:") or prev_maker.startswith("auto:")) else prev_maker
                    upd_state = "KEEP" if existing_art["pinned"] else initial_state
                    upd_reason = "pinned" if existing_art["pinned"] else keep_reason
                    conn.execute(
                        "UPDATE artifacts SET task_id=?, run_id=?, session_id=?, producer_id=?, provider=?, role=?, "
                        "dev=?, inode=?, size=?, mtime_ns=?, ctime_ns=?, sha256=?, "
                        "generation=?, version=version+1, logical_bytes=?, allocated_bytes=?, regeneration_ref=?, "
                        "verified_copy_digest=?, checkpoint_verified=0, sealed_at=NULL, state=?, keep_reason=?, updated_at=? "
                        "WHERE artifact_id=?",
                        (
                            task_id,
                            eff_run_id,
                            session_id,
                            next_maker,
                            provider,
                            eff_role,
                            st.st_dev,
                            st.st_ino,
                            st.st_size,
                            st.st_mtime_ns,
                            st.st_ctime_ns,
                            digest,
                            gen,
                            st.st_size,
                            alloc_bytes,
                            regeneration_ref,
                            verified_copy_digest,
                            upd_state,
                            upd_reason,
                            now_iso,
                            aid,
                        ),
                    )
                else:
                    if existing_art is not None:
                        conn.execute("DELETE FROM artifacts WHERE artifact_id=?", (existing_art["artifact_id"],))
                    aid = "art_" + uuid.uuid4().hex
                    conn.execute(
                        "INSERT INTO artifacts(artifact_id,schema_version,owner_uid,root_id,volume_id,task_id,run_id,"
                        "session_id,producer_id,provider,role,relative_path,basename,dev,inode,file_type,size,"
                        "mtime_ns,ctime_ns,sha256,generation,version,logical_bytes,allocated_bytes,privacy,"
                        "regeneration_ref,verified_copy_digest,pinned,checkpoint_verified,policy_version,state,"
                        "keep_reason,sealed_at,created_at,updated_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'regular',?,?,?,?,?,1,?,?,'private',?,?,0,0,1,?,?,NULL,?,?)",
                        (
                            aid,
                            PROTOCOL_VERSION,
                            st.st_uid,
                            root["root_id"],
                            root["volume_id"],
                            task_id,
                            eff_run_id,
                            session_id,
                            producer_id,
                            provider,
                            eff_role,
                            rel,
                            os.path.basename(rel),
                            st.st_dev,
                            st.st_ino,
                            st.st_size,
                            st.st_mtime_ns,
                            st.st_ctime_ns,
                            digest,
                            gen,
                            st.st_size,
                            alloc_bytes,
                            regeneration_ref,
                            verified_copy_digest,
                            initial_state,
                            keep_reason,
                            now_iso,
                            now_iso,
                        ),
                    )
                result = {"status": "registered", "artifact_id": aid, "state": initial_state, "logical_bytes": st.st_size}

            elif event_type == "write_open":
                art = self._require_art(conn, artifact_id)
                if art["producer_id"] != producer_id:
                    raise JualmError("write_open_not_maker")
                if art["state"] in ("VERIFIED_REMOVED", "QUARANTINED", "REVIEW"):
                    raise JualmError("artifact_not_writable")
                lid = lease_id or ("lease_w_" + uuid.uuid4().hex[:16])
                conn.execute(
                    "INSERT INTO leases VALUES(?,?,?,?,?,?,?,?,'active')",
                    (lid, art["artifact_id"], producer_id, session_id, "write", gen, now_ts, now_ts + ttl_seconds),
                )
                next_write_state = "KEEP" if art["pinned"] else "WRITING"
                conn.execute(
                    "UPDATE artifacts SET state=?, sealed_at=NULL, checkpoint_verified=0, version=version+1, updated_at=? "
                    "WHERE artifact_id=?",
                    (next_write_state, now_iso, art["artifact_id"]),
                )
                result = {"status": "writing", "artifact_id": art["artifact_id"], "lease_id": lid}

            elif event_type == "seal":
                art = self._require_art(conn, artifact_id)
                if art["producer_id"] != producer_id:
                    raise JualmError("seal_requires_maker")
                if art["role"] not in DISPOSABLE_ROLES or art["pinned"] or art["state"] in (
                    "VERIFIED_REMOVED",
                    "QUARANTINED",
                    "KEEP",
                    "REVIEW",
                ):
                    raise JualmError("seal_refused_for_protected_or_pinned")
                open_write = conn.execute(
                    "SELECT 1 FROM leases WHERE artifact_id=? AND kind='write' AND state='active'",
                    (art["artifact_id"],),
                ).fetchone()
                if open_write:
                    raise JualmError("seal_refused_while_writer_open")
                root = conn.execute("SELECT * FROM roots WHERE root_id=?", (art["root_id"],)).fetchone()
                root_fd, _ = _open_root_nofollow(root["path"])
                try:
                    with _open_relative_parent(root_fd, art["relative_path"]) as (pfd, leaf):
                        ffd = os.open(leaf, _FILE_FLAGS, dir_fd=pfd)
                        try:
                            st = os.fstat(ffd)
                            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                                raise JualmError("seal_target_invalid")
                            digest, _ = _sha256_fd(ffd)
                        finally:
                            os.close(ffd)
                finally:
                    os.close(root_fd)
                has_claims = self._has_open_claims(conn, art["artifact_id"])
                next_state = "WAITING_REFS" if has_claims else "SEALED"
                conn.execute(
                    "UPDATE artifacts SET dev=?, inode=?, size=?, mtime_ns=?, ctime_ns=?, sha256=?, "
                    "logical_bytes=?, allocated_bytes=?, sealed_at=?, state=?, version=version+1, updated_at=? "
                    "WHERE artifact_id=?",
                    (
                        st.st_dev,
                        st.st_ino,
                        st.st_size,
                        st.st_mtime_ns,
                        st.st_ctime_ns,
                        digest,
                        st.st_size,
                        getattr(st, "st_blocks", 0) * 512,
                        now_ts,
                        next_state,
                        now_iso,
                        art["artifact_id"],
                    ),
                )
                result = {"status": "sealed", "artifact_id": art["artifact_id"], "state": next_state}

            elif event_type == "reader_acquire":
                art = self._require_art(conn, artifact_id)
                if art["state"] in ("VERIFIED_REMOVED", "QUARANTINED"):
                    raise JualmError("artifact_already_retired")
                lid = lease_id or ("lease_r_" + uuid.uuid4().hex[:16])
                conn.execute(
                    "INSERT INTO leases VALUES(?,?,?,?,?,?,?,?,'active')",
                    (lid, art["artifact_id"], producer_id, session_id, "read", gen, now_ts, now_ts + max(1, int(ttl_seconds))),
                )
                if art["state"] in ("SEALED", "ELIGIBLE", "RESERVED"):
                    conn.execute(
                        "UPDATE artifacts SET state='WAITING_REFS', keep_reason='active_reader_lease', version=version+1, updated_at=? WHERE artifact_id=?",
                        (now_iso, art["artifact_id"]),
                    )
                result = {"status": "lease_acquired", "artifact_id": art["artifact_id"], "lease_id": lid}

            elif event_type == "heartbeat":
                if not lease_id:
                    raise JualmError("lease_id_required")
                cur = conn.execute(
                    "UPDATE leases SET heartbeat_at=?, expires_at=? WHERE lease_id=? AND holder_id=? AND state='active'",
                    (now_ts, now_ts + max(1, int(ttl_seconds)), lease_id, producer_id),
                )
                if cur.rowcount != 1:
                    raise JualmError("active_lease_not_found")
                result = {"status": "heartbeat_recorded", "lease_id": lease_id}

            elif event_type == "release":
                if lease_id:
                    row = conn.execute("SELECT * FROM leases WHERE lease_id=?", (lease_id,)).fetchone()
                    if row is None or row["holder_id"] != producer_id:
                        raise JualmError("lease_release_refused")
                    conn.execute("UPDATE leases SET state='released' WHERE lease_id=?", (lease_id,))
                    aid = row["artifact_id"]
                elif ref_id:
                    row = conn.execute("SELECT * FROM refs WHERE ref_id=?", (ref_id,)).fetchone()
                    if row is None or row["consumer_id"] != producer_id:
                        raise JualmError("ref_release_refused")
                    conn.execute("UPDATE refs SET state='released' WHERE ref_id=?", (ref_id,))
                    aid = row["artifact_id"]
                else:
                    raise JualmError("lease_or_ref_id_required")
                result = {"status": "released", "artifact_id": aid}

            elif event_type == "future_ref_add":
                art = self._require_art(conn, artifact_id)
                rid = ref_id or ("ref_f_" + uuid.uuid4().hex[:16])
                conn.execute(
                    "INSERT INTO refs VALUES(?,?,?,?,'future',?,'open')",
                    (rid, art["artifact_id"], producer_id, stage or "downstream", now_ts + DEFAULT_FUTURE_TTL),
                )
                if art["state"] in ("SEALED", "ELIGIBLE"):
                    conn.execute(
                        "UPDATE artifacts SET state='WAITING_REFS', keep_reason='future_stage_ref', version=version+1, updated_at=? WHERE artifact_id=?",
                        (now_iso, art["artifact_id"]),
                    )
                result = {"status": "future_ref_added", "ref_id": rid, "artifact_id": art["artifact_id"]}

            elif event_type == "future_ref_remove":
                if not ref_id:
                    raise JualmError("ref_id_required")
                row = conn.execute("SELECT * FROM refs WHERE ref_id=?", (ref_id,)).fetchone()
                if row is None or row["consumer_id"] != producer_id:
                    raise JualmError("ref_release_refused")
                conn.execute("UPDATE refs SET state='released' WHERE ref_id=?", (ref_id,))
                result = {"status": "future_ref_removed", "ref_id": ref_id}

            elif event_type == "pin":
                art = self._require_art(conn, artifact_id)
                conn.execute(
                    "UPDATE artifacts SET pinned=1, state='KEEP', keep_reason='pinned', version=version+1, updated_at=? WHERE artifact_id=?",
                    (now_iso, art["artifact_id"]),
                )
                result = {"status": "pinned", "artifact_id": art["artifact_id"]}

            elif event_type == "unpin":
                if not owner_authorized:
                    raise JualmError("unpin_requires_owner_authorization")
                art = self._require_art(conn, artifact_id)
                if art["state"] in ("VERIFIED_REMOVED", "QUARANTINED", "REVIEW"):
                    raise JualmError("artifact_not_unpinnable")
                if art["sealed_at"] and art["role"] in DISPOSABLE_ROLES:
                    next_st = "WAITING_REFS" if self._has_open_claims(conn, art["artifact_id"]) else "SEALED"
                else:
                    next_st = "KEEP"
                conn.execute(
                    "UPDATE artifacts SET pinned=0, state=?, keep_reason='', version=version+1, updated_at=? WHERE artifact_id=?",
                    (next_st, now_iso, art["artifact_id"]),
                )
                result = {"status": "unpinned", "artifact_id": art["artifact_id"]}

            elif event_type == "checkpoint_verified":
                cid = "chk_" + uuid.uuid4().hex[:16]
                if artifact_id:
                    art = self._require_art(conn, artifact_id)
                    if art["session_id"] != session_id or art["task_id"] != task_id:
                        raise JualmError("checkpoint_session_or_task_mismatch")
                conn.execute(
                    "INSERT INTO checkpoints VALUES(?,?,?,?,?)",
                    (cid, task_id, session_id, producer_id, now_iso),
                )
                if artifact_id:
                    conn.execute(
                        "UPDATE artifacts SET checkpoint_verified=1, version=version+1, updated_at=? WHERE artifact_id=?",
                        (now_iso, artifact_id),
                    )
                else:
                    conn.execute(
                        "UPDATE artifacts SET checkpoint_verified=1, version=version+1, updated_at=? "
                        "WHERE task_id=? AND session_id=? AND role IN ('scratch','derived')",
                        (now_iso, task_id, session_id),
                    )
                self._sync_task_lifecycle_in_tx(
                    conn,
                    task_id=task_id,
                    provider=provider,
                    generation=gen,
                    terminal_state="ACTIVE",
                    resume_checkpoint_ref=cid,
                    sequence=sequence,
                    heartbeat_at=now_ts,
                    now_iso=now_iso,
                )
                result = {"status": "checkpoint_verified", "checkpoint_id": cid}

            elif event_type in ("subagent_start", "subagent_stop"):
                # Native lifecycle signals are observations, not lease-release proof.
                result = {
                    "status": "subagent_started" if event_type == "subagent_start" else "subagent_stopped",
                    "producer_id": producer_id,
                    "claims_released": 0,
                }

            elif event_type == "interrupt":
                conn.execute(
                    "UPDATE sessions SET status='interrupted', updated_at=? WHERE session_id=?",
                    (now_iso, session_id),
                )
                # Background children may survive an interruption. Preserve every
                # claim and require explicit revalidation rather than cleaning up.
                conn.execute(
                    "UPDATE artifacts SET state='REVIEW', keep_reason='interruption_review_required', "
                    "version=version+1, updated_at=? WHERE session_id=? "
                    "AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED','KEEP')",
                    (now_iso, session_id),
                )
                self._sync_task_lifecycle_in_tx(
                    conn,
                    task_id=task_id,
                    provider=provider,
                    generation=gen,
                    terminal_state="PAUSED_QUOTA_OR_INTERRUPT",
                    sequence=sequence,
                    heartbeat_at=now_ts,
                    now_iso=now_iso,
                )
                result = {"status": "interrupted_review_required", "session_id": session_id}

            elif event_type == "session_stop":
                # Stop is a checkpoint, NOT necessarily session end.
                conn.execute(
                    "UPDATE sessions SET status='stopped_checkpoint', updated_at=? WHERE session_id=?",
                    (now_iso, session_id),
                )
                self._sync_task_lifecycle_in_tx(
                    conn,
                    task_id=task_id,
                    provider=provider,
                    generation=gen,
                    terminal_state="PAUSED_CHECKPOINT",
                    sequence=sequence,
                    heartbeat_at=now_ts,
                    now_iso=now_iso,
                )
                result = {"status": "stopped_checkpoint", "session_id": session_id}

            elif event_type == "session_end":
                conn.execute(
                    "UPDATE sessions SET status='ended', updated_at=? WHERE session_id=?",
                    (now_iso, session_id),
                )
                self._sync_task_lifecycle_in_tx(
                    conn,
                    task_id=task_id,
                    provider=provider,
                    generation=gen,
                    terminal_state="COMPLETED",
                    sequence=sequence,
                    heartbeat_at=now_ts,
                    now_iso=now_iso,
                )
                # Provider termination does not prove writer/reader closure.
                # Only the existing explicit release protocol may release claims.
                result = {"status": "session_ended", "session_id": session_id, "claims_released": 0}

            elif event_type == "crash":
                conn.execute(
                    "UPDATE sessions SET status='crashed', updated_at=? WHERE session_id=?",
                    (now_iso, session_id),
                )
                conn.execute(
                    "UPDATE leases SET state='expired' WHERE session_id=? AND state='active'",
                    (session_id,),
                )
                conn.execute(
                    "UPDATE artifacts SET state='REVIEW', keep_reason='session_crash_review_required', version=version+1, updated_at=? "
                    "WHERE session_id=? AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED','KEEP')",
                    (now_iso, session_id),
                )
                self._sync_task_lifecycle_in_tx(
                    conn,
                    task_id=task_id,
                    provider=provider,
                    generation=gen,
                    terminal_state="CRASHED_RESUMABLE",
                    sequence=sequence,
                    heartbeat_at=now_ts,
                    now_iso=now_iso,
                )
                result = {"status": "crash_recorded_fail_closed", "session_id": session_id}

            elif event_type == "resume":
                if sess is None:
                    raise JualmError("unknown_session", session_id)
                new_gen = sess["generation"] + 1
                conn.execute(
                    "UPDATE sessions SET generation=?, status='active', updated_at=? WHERE session_id=?",
                    (new_gen, now_iso, session_id),
                )
                self._sync_task_lifecycle_in_tx(
                    conn,
                    task_id=task_id,
                    provider=provider,
                    generation=new_gen,
                    terminal_state="ACTIVE",
                    sequence=sequence,
                    heartbeat_at=now_ts,
                    now_iso=now_iso,
                )
                result = {"status": "resumed", "session_id": session_id, "generation": new_gen}

            result["deduplicated"] = False
            conn.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    event_id,
                    producer_id,
                    sequence,
                    event_type,
                    artifact_id or result.get("artifact_id"),
                    task_id,
                    session_id,
                    payload_sig,
                    _json_dumps(result),
                    now_iso,
                ),
            )
            # Bounded audit compaction on events table while preserving recent history
            total_events = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
            if total_events > MAX_AUDIT_EVENTS:
                excess = total_events - MAX_AUDIT_EVENTS
                conn.execute(
                    "DELETE FROM events WHERE event_id IN "
                    "(SELECT event_id FROM events ORDER BY occurred_at ASC LIMIT ?)",
                    (excess,),
                )
            return result

    @staticmethod
    def _require_art(conn: sqlite3.Connection, artifact_id: str | None) -> sqlite3.Row:
        if not artifact_id:
            raise JualmError("artifact_id_required")
        row = conn.execute("SELECT * FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
        if row is None:
            raise JualmError("unknown_artifact", artifact_id)
        return row

    @staticmethod
    def _has_open_claims(conn: sqlite3.Connection, artifact_id: str) -> bool:
        lrow = conn.execute(
            "SELECT 1 FROM leases WHERE artifact_id=? AND state IN ('active','expired')",
            (artifact_id,),
        ).fetchone()
        if lrow:
            return True
        rrow = conn.execute(
            "SELECT 1 FROM refs WHERE artifact_id=? AND state='open'",
            (artifact_id,),
        ).fetchone()
        return rrow is not None

    def _verify_recovery_proof(self, conn: sqlite3.Connection, art: sqlite3.Row) -> bool:
        if art["regeneration_ref"]:
            return True
        digest = art["verified_copy_digest"]
        if not digest or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return False
        kept = conn.execute(
            "SELECT * FROM artifacts WHERE sha256=? AND role IN ('canonical','evidence') "
            "AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED')",
            (digest,),
        ).fetchone()
        return kept is not None

    def _v2_collection_denial(
        self, conn: sqlite3.Connection, path: str, *, category: str = "managed_scratch",
        mode: str = "unlink", expected_policy_rev: int | None = None,
        logical_bytes: int = 0,
    ) -> str:
        """Check live owner policy inside the caller's broker mutation fence.

        Empty managed-scratch scopes mean only the separately granted, identity-
        verified L1 roots. Other categories require explicit, valid root scopes.
        """
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='category_policies'").fetchone() is None:
            return ""  # A pre-v2 broker has only its explicit L1 root grants.
        from . import jualm_discovery, jualm_intelligence
        try:
            if self._get_policy(conn, "global_pause").get("paused", False):
                return "global_paused"
            row = conn.execute("SELECT * FROM category_policies WHERE category=?", (category,)).fetchone()
            if row is None or row["mode"] != "auto_eligible":
                return "category_not_auto_eligible"
            pol = dict(row)
            revision = int(pol.get("policy_rev", 0))
            if revision < 1 or (expected_policy_rev is not None and revision != expected_policy_rev):
                return "category_policy_revision_changed"
            cm = pol.get("collection_mode", "disabled")
            if cm == "disabled":
                return "collection_mode_disabled"
            if mode == "unlink" and (cm != "permanent_delete" or pol["require_recovery_copy"]):
                return "collection_mode_requires_supported_recovery"
            if mode == "quarantine" and cm not in ("permanent_delete", "quarantine_only"):
                return "collection_mode_disallows_quarantine"
            if mode == "recovery_copy_then_delete" and cm not in ("permanent_delete", "recovery_copy_then_delete"):
                return "collection_mode_disallows_recovery_collection"
            if mode not in ("unlink", "quarantine", "recovery_copy_then_delete"):
                return "collection_mode_unsupported"
            if int(pol["max_batch_bytes"]) <= 0 or logical_bytes > int(pol["max_batch_bytes"]):
                return "category_byte_budget_exceeded"
            if not path or not os.path.isabs(path) or os.path.normpath(path) != path:
                return "category_scope_invalid_path"
            # Cache leases protect the member through every cleanup route, not
            # just the native cache adapter. Expiry never implies release.
            for lease in conn.execute("SELECT cache_path FROM cache_lease WHERE state!='RELEASED'"):
                lease_path = lease["cache_path"]
                if (not isinstance(lease_path, str) or not os.path.isabs(lease_path)
                        or os.path.normpath(lease_path) != lease_path
                        or any(ord(ch) < 32 for ch in lease_path)
                        or os.path.realpath(lease_path) != lease_path):
                    return "cache_lease_scope_unverifiable"
                if (jualm_discovery.path_matches_prefix(path, lease_path)
                        or jualm_discovery.path_matches_prefix(lease_path, path)):
                    return "active_or_expired_cache_lease"
            allowed = json.loads(pol["allowed_roots_json"])
            if not isinstance(allowed, list) or any(not isinstance(p, str) or not os.path.isabs(p) or os.path.normpath(p) != p for p in allowed):
                return "category_scope_invalid"
            if not allowed and category != "managed_scratch":
                return "category_scope_required"
            matched = not allowed
            for scope in allowed:
                if scope in (os.path.sep, os.path.expanduser("~")):
                    return "category_scope_too_broad"
                scope_fd, scope_st = _open_root_nofollow(scope)
                try:
                    if scope_st.st_uid != os.getuid():
                        return "category_scope_owner_changed"
                finally:
                    os.close(scope_fd)
                matched = matched or jualm_discovery.path_matches_prefix(path, scope)
            if not matched:
                return "category_scope_mismatch"
            exclusions = [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions")]
            denied, reason = jualm_intelligence.hard_deny_check(path, protected_exclusions=exclusions)
            if denied:
                return "hard_deny:" + reason
            dev = os.lstat(path).st_dev
            for volume in conn.execute("SELECT mount_path FROM volume_targets WHERE paused=1"):
                mount = volume["mount_path"]
                if not isinstance(mount, str) or not os.path.isabs(mount):
                    return "volume_pause_unverifiable"
                if jualm_discovery.path_matches_prefix(path, mount):
                    return "volume_paused"
                vfd, vst = _open_root_nofollow(mount)
                try:
                    if vst.st_dev == dev:
                        return "volume_paused"
                finally:
                    os.close(vfd)
            return ""
        except (OSError, JualmError, sqlite3.Error, ValueError, TypeError, KeyError):
            return "collection_policy_unverifiable"

    def sweep(
        self,
        *,
        trigger: str = "periodic",
        session_id: str | None = None,
        mode: str = "unlink",
        max_objects: int = PILOT_MAX_OBJECTS,
        max_bytes: int = PILOT_MAX_BYTES,
        max_seconds: float = PILOT_MAX_SECONDS,
    ) -> dict:
        if mode not in ("unlink", "quarantine"):
            raise JualmError("invalid_sweep_mode", mode)
        started = time.monotonic()
        deadline = started + min(max(0.1, float(max_seconds)), 10.0)
        obj_limit = min(max(1, int(max_objects)), PILOT_MAX_OBJECTS)
        byte_limit = min(max(1, int(max_bytes)), PILOT_MAX_BYTES)

        # Adaptive load governor: shrink batch under extreme host run-queue load, never below 8 objects
        try:
            load1 = os.getloadavg()[0]
            cpus = os.cpu_count() or 8
            if load1 > cpus * 20:
                obj_limit = min(obj_limit, 16)
        except OSError:
            pass

        removed_count = 0
        removed_logical = 0
        removed_allocated = 0
        quarantined_count = 0
        retained_reasons: dict[str, int] = {}
        sample_basenames: list[str] = []
        op_id = "op_" + uuid.uuid4().hex[:16]

        def bump_reason(reason: str, count: int = 1) -> None:
            retained_reasons[reason] = retained_reasons.get(reason, 0) + count

        with self._tx() as conn:
            self._ensure_indexes(conn)
            gpause = self._get_policy(conn, "global_pause").get("paused", False)
            if gpause:
                # Pause is checked before root identity, capacity, or lease work.
                # Record only current ledger state; no maintenance epoch advances.
                scope_filter = " AND session_id=?" if session_id else ""
                scope_params = (session_id,) if session_id else ()
                paused_total = conn.execute(
                    "SELECT COUNT(*) FROM artifacts "
                    f"WHERE state NOT IN ('VERIFIED_REMOVED','QUARANTINED'){scope_filter}",
                    scope_params,
                ).fetchone()[0]
                if paused_total:
                    bump_reason("global_paused", int(paused_total))
                receipt = self._build_and_store_receipt(
                    conn, op_id=op_id, trigger=trigger, session_id=session_id,
                    removed_count=0, removed_logical=0, removed_allocated=0,
                    quarantined_count=0, retained_reasons=retained_reasons,
                    free_before=None, free_after=None, sample_basenames=[],
                    elapsed_ms=round((time.monotonic() - started) * 1000, 3),
                )
                return self._sweep_result(receipt)
            self._reconcile_reboot_mount_identities(conn)
            roots_map = {r["root_id"]: dict(r) for r in conn.execute("SELECT * FROM roots").fetchall()}
            sessions_map = {s["session_id"]: dict(s) for s in conn.execute("SELECT * FROM sessions").fetchall()}
            now_ts = time.time()
            now_iso = _utc_now()

            # Step 1: Expire overdue leases -> fail closed to REVIEW (NEVER release!)
            overdue = conn.execute(
                "SELECT lease_id, artifact_id FROM leases WHERE state='active' AND expires_at <= ?",
                (now_ts,),
            ).fetchall()
            for ov in overdue:
                conn.execute("UPDATE leases SET state='expired' WHERE lease_id=?", (ov["lease_id"],))
                conn.execute(
                    "UPDATE artifacts SET state='REVIEW', keep_reason='expired_lease_review_required', "
                    "version=version+1, updated_at=? WHERE artifact_id=? AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED')",
                    (now_iso, ov["artifact_id"]),
                )

            scope_filter = " AND a.session_id=?" if session_id else ""
            scope_params: tuple = (session_id,) if session_id else ()

            non_actionable_rows = conn.execute(
                "SELECT "
                "(CASE WHEN r.root_id IS NULL OR r.ac_owned != 0 OR r.canary_verified = 0 OR r.paused != 0 THEN 1 ELSE 0 END) AS root_blocked, "
                "(CASE WHEN a.state = 'RESERVED' OR EXISTS ("
                "  SELECT 1 FROM ops o WHERE o.artifact_id = a.artifact_id AND o.state IN ('intent','unknown')"
                ") THEN 1 ELSE 0 END) AS has_pending_op, "
                "a.state, a.pinned, a.role, a.keep_reason, "
                "(CASE WHEN a.sealed_at IS NULL THEN 1 ELSE 0 END) AS is_unsealed, "
                "COUNT(*) AS cnt "
                "FROM artifacts a LEFT JOIN roots r ON a.root_id = r.root_id "
                f"WHERE a.state NOT IN ('VERIFIED_REMOVED','QUARANTINED'){scope_filter} "
                "AND (r.root_id IS NULL OR r.ac_owned != 0 OR r.canary_verified = 0 OR r.paused != 0 "
                "     OR a.state NOT IN ('SEALED','ELIGIBLE','WAITING_REFS') OR a.sealed_at IS NULL "
                "     OR a.pinned != 0 OR a.role NOT IN ('scratch','derived') "
                "     OR EXISTS (SELECT 1 FROM ops o WHERE o.artifact_id = a.artifact_id AND o.state IN ('intent','unknown'))) "
                "GROUP BY root_blocked, has_pending_op, a.state, a.pinned, a.role, a.keep_reason, is_unsealed",
                scope_params,
            ).fetchall()
            for srow in non_actionable_rows:
                cnt = int(srow["cnt"])
                if srow["root_blocked"]:
                    bump_reason("root_paused_or_unverified", cnt)
                elif srow["state"] == "REVIEW":
                    bump_reason(srow["keep_reason"] or "review_required", cnt)
                elif srow["pinned"]:
                    bump_reason("pinned", cnt)
                elif srow["role"] not in DISPOSABLE_ROLES:
                    bump_reason(f"role_{srow['role']}", cnt)
                elif srow["has_pending_op"]:
                    bump_reason("pending_op_reconcile_required", cnt)
                elif srow["state"] == "KEEP":
                    bump_reason(srow["keep_reason"] or "retained_keep", cnt)
                elif srow["is_unsealed"] or srow["state"] in ("REGISTERED", "WRITING"):
                    bump_reason("unsealed", cnt)
                else:
                    bump_reason(srow["keep_reason"] or f"state_{srow['state']}", cnt)

            candidates = conn.execute(
                "SELECT a.* FROM artifacts a JOIN roots r ON a.root_id = r.root_id "
                f"WHERE a.state IN ('SEALED','ELIGIBLE','WAITING_REFS'){scope_filter} "
                "AND a.sealed_at IS NOT NULL "
                "AND a.pinned = 0 AND a.role IN ('scratch','derived') "
                "AND r.ac_owned = 0 AND r.canary_verified = 1 AND r.paused = 0 "
                "AND NOT EXISTS (SELECT 1 FROM ops o WHERE o.artifact_id = a.artifact_id AND o.state IN ('intent','unknown')) "
                "ORDER BY "
                "CASE WHEN a.checkpoint_verified = 1 THEN 0 ELSE 1 END ASC, "
                "a.updated_at ASC",
                scope_params,
            ).fetchall()

            before_by_dev: dict[int, int] = {}
            probe_specs_by_dev: dict[int, tuple[str, int | None, int | None]] = {}
            root_dev_map: dict[str, int] = {}
            for r in roots_map.values():
                if r["ac_owned"] or r["paused"] or not r["canary_verified"]:
                    continue
                rvol = _volume_usage_nofollow(r["path"], expected_dev=r["dev"], expected_ino=r["ino"])
                if rvol is not None:
                    rdev = int(rvol["device"])
                    root_dev_map[r["root_id"]] = rdev
                    if rdev not in before_by_dev:
                        before_by_dev[rdev] = rvol["free_bytes"]
                        probe_specs_by_dev[rdev] = (r["path"], r["dev"], r["ino"])
            state_vol = _volume_usage_nofollow(self.state_dir)
            state_dev: int | None = None
            if state_vol is not None:
                state_dev = int(state_vol["device"])
                if state_dev not in before_by_dev:
                    before_by_dev[state_dev] = state_vol["free_bytes"]
                    probe_specs_by_dev[state_dev] = (self.state_dir, None, None)
            mutated_devs: set[int] = set()

            for idx, art in enumerate(candidates):
                if time.monotonic() >= deadline or (removed_count + quarantined_count) >= obj_limit or removed_logical >= byte_limit:
                    remaining = len(candidates) - idx
                    if remaining > 0:
                        bump_reason("batch_or_time_budget_deferred", remaining)
                    break
                aid = art["artifact_id"]
                root = roots_map.get(art["root_id"])
                if gpause:
                    bump_reason("global_paused")
                    continue
                if root is None or root["ac_owned"] or not root["canary_verified"] or root["paused"]:
                    bump_reason("root_paused_or_unverified")
                    continue
                artifact_path = os.path.join(root["path"], art["relative_path"])
                policy_denial = self._v2_collection_denial(
                    conn, artifact_path, mode=mode,
                    logical_bytes=removed_logical + int(art["logical_bytes"]),
                )
                if policy_denial:
                    bump_reason(policy_denial)
                    continue
                policy_row = conn.execute("SELECT policy_rev FROM category_policies WHERE category='managed_scratch'").fetchone()
                sweep_policy_rev = int(policy_row["policy_rev"]) if policy_row is not None else None
                if art["state"] not in ("SEALED", "ELIGIBLE", "WAITING_REFS"):
                    if art["state"] == "REVIEW":
                        bump_reason(art["keep_reason"] or "review_required")
                    elif art["state"] == "KEEP":
                        bump_reason(art["keep_reason"] or "retained_keep")
                    elif art["state"] == "RESERVED":
                        bump_reason("pending_op_reconcile_required")
                    else:
                        bump_reason("unsealed")
                    continue
                if art["pinned"]:
                    bump_reason("pinned")
                    continue
                if art["role"] not in DISPOSABLE_ROLES:
                    bump_reason(f"role_{art['role']}")
                    continue
                open_op = conn.execute(
                    "SELECT 1 FROM ops WHERE artifact_id=? AND state IN ('intent','unknown') LIMIT 1",
                    (aid,),
                ).fetchone()
                if open_op:
                    bump_reason("pending_op_reconcile_required")
                    continue
                sess_row = sessions_map.get(art["session_id"])
                if sess_row is None or art["generation"] != sess_row["generation"]:
                    conn.execute(
                        "UPDATE artifacts SET state='REVIEW', keep_reason='stale_session_generation', "
                        "version=version+1, updated_at=? WHERE artifact_id=?",
                        (now_iso, aid),
                    )
                    bump_reason("stale_session_generation")
                    continue
                if art["sealed_at"] is None:
                    bump_reason("unsealed")
                    continue

                expired_l = conn.execute(
                    "SELECT 1 FROM leases WHERE artifact_id=? AND state='expired'",
                    (aid,),
                ).fetchone()
                if expired_l:
                    conn.execute(
                        "UPDATE artifacts SET state='REVIEW', keep_reason='expired_lease_review_required', updated_at=? WHERE artifact_id=?",
                        (now_iso, aid),
                    )
                    bump_reason("expired_lease_review_required")
                    continue

                active_l = conn.execute(
                    "SELECT kind FROM leases WHERE artifact_id=? AND state='active'",
                    (aid,),
                ).fetchall()
                if active_l:
                    reason = "active_writer_lease" if any(r["kind"] == "write" for r in active_l) else "active_reader_lease"
                    conn.execute(
                        "UPDATE artifacts SET state='WAITING_REFS', keep_reason=?, updated_at=? WHERE artifact_id=?",
                        (reason, now_iso, aid),
                    )
                    bump_reason(reason)
                    continue

                open_r = conn.execute(
                    "SELECT kind FROM refs WHERE artifact_id=? AND state='open'",
                    (aid,),
                ).fetchall()
                if open_r:
                    conn.execute(
                        "UPDATE artifacts SET state='WAITING_REFS', keep_reason='future_stage_ref', updated_at=? WHERE artifact_id=?",
                        (now_iso, aid),
                    )
                    bump_reason("future_stage_ref")
                    continue

                if not art["checkpoint_verified"]:
                    bump_reason("checkpoint_unverified")
                    continue

                if not self._verify_recovery_proof(conn, art):
                    conn.execute(
                        "UPDATE artifacts SET state='KEEP', keep_reason='missing_regeneration_or_copy_proof', updated_at=? WHERE artifact_id=?",
                        (now_iso, aid),
                    )
                    bump_reason("missing_regeneration_or_copy_proof")
                    continue

                if removed_logical + art["logical_bytes"] > byte_limit and (removed_count + quarantined_count) > 0:
                    bump_reason("batch_byte_budget_deferred")
                    continue

                # Step 2: Descriptor-relative O_NOFOLLOW verification under CAS generation fence
                try:
                    root_fd, rst = _open_root_nofollow(root["path"])
                except JualmError:
                    conn.execute(
                        "UPDATE artifacts SET state='KEEP', keep_reason='root_unavailable', updated_at=? WHERE artifact_id=?",
                        (now_iso, aid),
                    )
                    bump_reason("root_unavailable")
                    continue

                try:
                    if (rst.st_dev, rst.st_ino, rst.st_uid) != (root["dev"], root["ino"], root["owner_uid"]):
                        conn.execute(
                            "UPDATE artifacts SET state='KEEP', keep_reason='root_identity_changed', updated_at=? WHERE artifact_id=?",
                            (now_iso, aid),
                        )
                        bump_reason("root_identity_changed")
                        continue
                    mount_obs = executor_platform.observe(root_fd, root["path"])
                    if f"{mount_obs['fstype']}:{mount_obs['mount_id']}" != root["volume_id"]:
                        conn.execute(
                            "UPDATE artifacts SET state='KEEP', keep_reason='mount_identity_changed', updated_at=? WHERE artifact_id=?",
                            (now_iso, aid),
                        )
                        bump_reason("mount_identity_changed")
                        continue

                    with _open_relative_parent(root_fd, art["relative_path"]) as (pfd, leaf):
                        if planner._ancestor_git(pfd) is not None:
                            conn.execute(
                                "UPDATE artifacts SET state='KEEP', keep_reason='git_intersection', updated_at=? WHERE artifact_id=?",
                                (now_iso, aid),
                            )
                            bump_reason("git_intersection")
                            continue
                        try:
                            ffd = os.open(leaf, _FILE_FLAGS, dir_fd=pfd)
                        except OSError:
                            conn.execute(
                                "UPDATE artifacts SET state='KEEP', keep_reason='nofollow_open_refused_or_symlink', updated_at=? WHERE artifact_id=?",
                                (now_iso, aid),
                            )
                            bump_reason("nofollow_open_refused_or_symlink")
                            continue
                        try:
                            fst = os.fstat(ffd)
                            named_st = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
                            if (
                                not stat.S_ISREG(fst.st_mode)
                                or fst.st_uid != os.getuid()
                                or fst.st_uid != art["owner_uid"]
                                or fst.st_nlink != 1
                                or (fst.st_dev, fst.st_ino, fst.st_size, fst.st_mtime_ns, fst.st_ctime_ns)
                                != (art["dev"], art["inode"], art["size"], art["mtime_ns"], art["ctime_ns"])
                                or (named_st.st_dev, named_st.st_ino, named_st.st_nlink) != (fst.st_dev, fst.st_ino, 1)
                            ):
                                conn.execute(
                                    "UPDATE artifacts SET state='KEEP', keep_reason='identity_or_link_changed', updated_at=? WHERE artifact_id=?",
                                    (now_iso, aid),
                                )
                                bump_reason("identity_or_link_changed")
                                continue
                            try:
                                fcntl.flock(ffd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            except BlockingIOError:
                                bump_reason("foreign_flock_reader")
                                continue
                            try:
                                digest, _ = _sha256_fd(ffd)
                                if digest != art["sha256"]:
                                    conn.execute(
                                        "UPDATE artifacts SET state='KEEP', keep_reason='content_digest_changed', updated_at=? WHERE artifact_id=?",
                                        (now_iso, aid),
                                    )
                                    bump_reason("content_digest_changed")
                                    continue

                                # CAS reservation + durable journal intent BEFORE filesystem effect
                                item_op_id = f"{op_id}:{aid[-8:]}"
                                qname = f"{item_op_id}_{art['basename']}" if mode == "quarantine" else ""
                                cas = conn.execute(
                                    "UPDATE artifacts SET state='RESERVED', version=version+1, updated_at=? "
                                    "WHERE artifact_id=? AND version=? AND generation=? "
                                    "AND state IN ('SEALED','ELIGIBLE','WAITING_REFS') "
                                    "AND NOT EXISTS (SELECT 1 FROM ops o WHERE o.artifact_id=artifacts.artifact_id AND o.state IN ('intent','unknown')) "
                                    "AND EXISTS (SELECT 1 FROM sessions s WHERE s.session_id=artifacts.session_id AND s.generation=?)",
                                    (now_iso, aid, art["version"], sess_row["generation"], sess_row["generation"]),
                                )
                                if cas.rowcount != 1:
                                    bump_reason("cas_version_conflict")
                                    continue
                                conn.execute(
                                    "INSERT INTO ops VALUES(?,?,?,?,?,?,?,'intent',?,NULL)",
                                    (
                                        item_op_id,
                                        aid,
                                        mode,
                                        art["version"] + 1,
                                        sess_row["generation"],
                                        _json_dumps({"dev": fst.st_dev, "ino": fst.st_ino, "size": fst.st_size, "sha256": digest}),
                                        qname,
                                        now_iso,
                                    ),
                                )
                                conn.commit()
                                conn.execute("BEGIN IMMEDIATE")

                                try:
                                    cur_gpause = self._get_policy(conn, "global_pause").get("paused", False)
                                    cur_rrow = conn.execute("SELECT paused FROM roots WHERE root_id=?", (art["root_id"],)).fetchone()
                                    if cur_gpause or cur_rrow is None or cur_rrow["paused"]:
                                        conn.execute(
                                            "UPDATE ops SET state='reconciled', finished_at=? WHERE op_id=?",
                                            (_utc_now(), item_op_id),
                                        )
                                        conn.execute(
                                            "UPDATE artifacts SET state='KEEP', keep_reason=?, version=version+1, updated_at=? WHERE artifact_id=?",
                                            ("global_paused_mid_batch" if cur_gpause else "root_paused_mid_batch", _utc_now(), aid),
                                        )
                                        bump_reason("global_paused" if cur_gpause else "root_paused_or_unverified")
                                        gpause = bool(cur_gpause)
                                        break
                                    policy_denial = self._v2_collection_denial(
                                        conn, artifact_path, mode=mode, expected_policy_rev=sweep_policy_rev,
                                        logical_bytes=removed_logical + int(art["logical_bytes"]),
                                    )
                                    if policy_denial:
                                        conn.execute("UPDATE ops SET state='reconciled', finished_at=? WHERE op_id=?", (_utc_now(), item_op_id))
                                        conn.execute(
                                            "UPDATE artifacts SET state='SEALED', keep_reason=?, version=version+1, updated_at=? WHERE artifact_id=?",
                                            (policy_denial, _utc_now(), aid),
                                        )
                                        bump_reason(policy_denial)
                                        continue
                                    post_commit_st = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
                                    if (
                                        not stat.S_ISREG(post_commit_st.st_mode)
                                        or (post_commit_st.st_dev, post_commit_st.st_ino, post_commit_st.st_nlink)
                                        != (fst.st_dev, fst.st_ino, 1)
                                    ):
                                        raise JualmError("pre_unlink_identity_race_detected")
                                    if mode == "quarantine":
                                        qdir_fd = os.open(".quarantine", _DIR_FLAGS, dir_fd=root_fd)
                                        try:
                                            os.replace(leaf, qname, src_dir_fd=pfd, dst_dir_fd=qdir_fd)
                                            executor_platform.sync_directory(qdir_fd)
                                        finally:
                                            os.close(qdir_fd)
                                        executor_platform.sync_directory(pfd)
                                        conn.execute(
                                            "UPDATE ops SET state='completed', finished_at=? WHERE op_id=?",
                                            (_utc_now(), item_op_id),
                                        )
                                        conn.execute(
                                            "UPDATE artifacts SET state='QUARANTINED', keep_reason='quarantined_same_volume', "
                                            "version=version+1, updated_at=? WHERE artifact_id=?",
                                            (_utc_now(), aid),
                                        )
                                        quarantined_count += 1
                                    else:
                                        _perform_unlink(pfd, leaf)
                                        executor_platform.sync_directory(pfd)
                                        conn.execute(
                                            "UPDATE ops SET state='completed', finished_at=? WHERE op_id=?",
                                            (_utc_now(), item_op_id),
                                        )
                                        conn.execute(
                                            "UPDATE artifacts SET state='VERIFIED_REMOVED', keep_reason='', "
                                            "version=version+1, updated_at=? WHERE artifact_id=?",
                                            (_utc_now(), aid),
                                        )
                                        removed_count += 1
                                        removed_logical += art["logical_bytes"]
                                        removed_allocated += art["allocated_bytes"]
                                        mutated_devs.add(int(fst.st_dev))
                                        if len(sample_basenames) < 5:
                                            safe_bname = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(art["basename"]))[:80]
                                            sample_basenames.append(f"{safe_bname} ({art['role']})")
                                except Exception:
                                    conn.execute(
                                        "UPDATE ops SET state='unknown', finished_at=? WHERE op_id=?",
                                        (_utc_now(), item_op_id),
                                    )
                                    conn.execute(
                                        "UPDATE artifacts SET state='REVIEW', keep_reason='interrupted_effect_reconcile_required', "
                                        "version=version+1, updated_at=? WHERE artifact_id=?",
                                        (_utc_now(), aid),
                                    )
                                    bump_reason("interrupted_effect_reconcile_required")
                            finally:
                                try:
                                    fcntl.flock(ffd, fcntl.LOCK_UN)
                                except OSError:
                                    pass
                        finally:
                            os.close(ffd)
                except JualmError as exc:
                    conn.execute(
                        "UPDATE artifacts SET state='KEEP', keep_reason=?, updated_at=? WHERE artifact_id=?",
                        (exc.code, now_iso, aid),
                    )
                    bump_reason(exc.code)
                finally:
                    os.close(root_fd)

            target_dev: int | None = None
            if len(mutated_devs) > 1:
                target_dev = None
            elif len(mutated_devs) == 1:
                target_dev = next(iter(mutated_devs))
            else:
                if session_id and session_id in sessions_map:
                    target_dev = root_dev_map.get(sessions_map[session_id]["root_id"])
                if target_dev is None:
                    for cand in candidates:
                        if (
                            cand["role"] in DISPOSABLE_ROLES
                            and cand["sealed_at"] is not None
                            and cand["state"] not in ("KEEP", "REVIEW")
                            and not cand["pinned"]
                            and cand["root_id"] in root_dev_map
                        ):
                            target_dev = root_dev_map[cand["root_id"]]
                            break
                    if target_dev is None and gpause:
                        trow = conn.execute(
                            "SELECT a.root_id FROM artifacts a JOIN roots r ON a.root_id = r.root_id "
                            "WHERE a.role IN ('scratch','derived') AND a.sealed_at IS NOT NULL "
                            "AND a.state NOT IN ('VERIFIED_REMOVED','QUARANTINED','KEEP','REVIEW') "
                            f"AND a.pinned = 0 AND r.ac_owned = 0 AND r.canary_verified = 1 AND r.paused = 0{scope_filter} "
                            "ORDER BY a.updated_at ASC LIMIT 1",
                            scope_params,
                        ).fetchone()
                        if trow is not None and trow["root_id"] in root_dev_map:
                            target_dev = root_dev_map[trow["root_id"]]
                if target_dev is None and root_dev_map:
                    target_dev = next(iter(root_dev_map.values()))
                if target_dev is None:
                    target_dev = state_dev

            if target_dev is not None and target_dev in probe_specs_by_dev:
                free_before = before_by_dev.get(target_dev)
                ppath, edev, eino = probe_specs_by_dev[target_dev]
                after_vol = _volume_usage_nofollow(ppath, expected_dev=edev, expected_ino=eino)
                free_after = after_vol["free_bytes"] if after_vol is not None else None
            else:
                free_before = None
                free_after = None

            receipt = self._build_and_store_receipt(
                conn,
                op_id=op_id,
                trigger=trigger,
                session_id=session_id,
                removed_count=removed_count,
                removed_logical=removed_logical,
                removed_allocated=removed_allocated,
                quarantined_count=quarantined_count,
                retained_reasons=retained_reasons,
                free_before=free_before,
                free_after=free_after,
                sample_basenames=sample_basenames,
                elapsed_ms=round((time.monotonic() - started) * 1000.0, 3),
                mutated_dev_count=len(mutated_devs),
            )
            if session_id is None:
                pol = self._get_policy(conn, "pressure_policy")
                pol["last_sweep_epoch"] = time.time()
                self._set_policy(conn, "pressure_policy", pol)
            return self._sweep_result(receipt)

    @staticmethod
    def _sweep_result(receipt: dict) -> dict:
        """Use the same public result schema for active and paused sweeps."""
        removed = receipt["verified_removed"]
        return {
            "status": receipt["status"],
            "action_mode": receipt["action_mode"],
            "actual_outcome": receipt["actual_outcome"],
            "trash_moved": receipt["trash_moved"],
            "policy_rev": receipt["policy_rev"],
            "receipt_id": receipt["receipt_id"],
            "op_id": receipt["op_id"],
            "removed_count": removed["count"],
            "removed_logical_bytes": removed["logical_bytes"],
            "removed_allocated_bytes": removed["allocated_bytes"],
            "quarantined_count": receipt["quarantined"]["count"],
            "retained": receipt["retained"],
            "unknown": receipt["unknown"],
            "capacity": receipt["capacity"],
            "formatted_receipt": receipt["formatted_receipt"],
            "elapsed_ms": receipt["elapsed_ms"],
        }

    def _build_and_store_receipt(
        self,
        conn: sqlite3.Connection,
        *,
        op_id: str,
        trigger: str,
        session_id: str | None,
        removed_count: int,
        removed_logical: int,
        removed_allocated: int,
        quarantined_count: int,
        retained_reasons: dict[str, int],
        free_before: int | None,
        free_after: int | None,
        sample_basenames: list[str],
        elapsed_ms: float,
        mutated_dev_count: int = 0,
        policy_rev: int = 1,
    ) -> dict:
        scope_where = "WHERE session_id=?" if session_id else ""
        scope_params = (session_id,) if session_id else ()

        sess_row = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone() if session_id else None
        task_id = sess_row["task_id"] if sess_row else "fleet"
        producer_id = sess_row["producer_id"] if sess_row else "autopilot-collector"
        provider = sess_row["provider"] if sess_row else "aps"
        eff_sess = session_id or "global"

        grouped = conn.execute(
            f"SELECT role, state, COUNT(*) AS c, "
            f"COALESCE(SUM(logical_bytes), 0) AS lb, "
            f"COALESCE(SUM(allocated_bytes), 0) AS ab "
            f"FROM artifacts {scope_where} GROUP BY role, state",
            scope_params,
        ).fetchall()
        gen_count = 0
        gen_logical = 0
        gen_alloc = 0
        by_role: dict[str, int] = {}
        cum_removed_count = 0
        cum_removed_logical = 0
        retained_count = 0
        retained_logical = 0
        unknown_count = 0
        unknown_bytes = 0
        for r in grouped:
            role = r["role"]
            st_val = r["state"]
            c = int(r["c"])
            lb = int(r["lb"])
            ab = int(r["ab"])
            gen_count += c
            gen_logical += lb
            gen_alloc += ab
            by_role[role] = by_role.get(role, 0) + c
            if st_val == "VERIFIED_REMOVED":
                cum_removed_count += c
                cum_removed_logical += lb
            if st_val != "VERIFIED_REMOVED" and role != "unknown":
                retained_count += c
                retained_logical += lb
            if role == "unknown" or st_val == "REVIEW":
                unknown_count += c
                unknown_bytes += lb

        free_delta = (free_after - free_before) if (free_before is not None and free_after is not None and mode_reclaims(removed_count)) else None
        if removed_count > 0:
            status = "ACTIVE_REMOVED"
            action_mode = "PERMANENT_DELETE"
            actual_outcome = "PERMANENTLY_DELETED"
            # statvfs also includes concurrent writers, snapshots and delayed frees.
            causal_reclaim = None
        elif quarantined_count > 0:
            status = "QUARANTINED_NO_RECLAIM"
            action_mode = "QUARANTINE"
            actual_outcome = "QUARANTINED"
            causal_reclaim = 0
        elif unknown_count > 0:
            status = "RETAINED_WITH_REVIEW"
            action_mode = "NONE"
            actual_outcome = "RETAINED"
            causal_reclaim = None
        else:
            status = "ACTIVE_NOOP_OR_RETAINED"
            action_mode = "NONE"
            actual_outcome = "RETAINED"
            causal_reclaim = None

        if sess_row is not None:
            is_truncated = bool(sess_row["scan_truncated"])
        else:
            trunc_row = conn.execute("SELECT 1 FROM sessions WHERE scan_truncated=1 LIMIT 1").fetchone()
            is_truncated = trunc_row is not None
        completeness = "truncated_bounded_scan" if is_truncated else "complete_for_enrolled_roots"

        receipt_id = "rcpt_" + uuid.uuid4().hex[:16]
        body = {
            "schema": "jualm.cleanup-receipt.v1",
            "schema_version": 1,
            "receipt_id": receipt_id,
            "op_id": op_id,
            "operation_id": op_id,
            "timestamp": _utc_now(),
            "trigger": trigger,
            "task_id": task_id,
            "session_id": eff_sess,
            "producer_id": producer_id,
            "provider": provider,
            "status": status,
            "action_mode": action_mode,
            "actual_outcome": actual_outcome,
            "trash_moved": False,
            "policy_rev": int(policy_rev),
            "generated": {
                "count": gen_count,
                "by_role": by_role,
                "logical_bytes": gen_logical,
                "allocated_bytes": gen_alloc,
            },
            "verified_removed": {
                "count": removed_count,
                "logical_bytes": removed_logical,
                "allocated_bytes": removed_allocated,
                "cumulative_session_count": cum_removed_count,
                "cumulative_session_logical_bytes": cum_removed_logical,
            },
            "quarantined": {
                "count": quarantined_count,
                "reclaimed_bytes": 0,
            },
            "retained": {
                "count": retained_count,
                "logical_bytes": retained_logical,
                "by_reason": retained_reasons,
            },
            "unknown": {
                "count": unknown_count,
                "bytes": unknown_bytes,
                "completeness": completeness,
            },
            "capacity": {
                "free_before_bytes": free_before,
                "free_after_bytes": free_after,
                "free_delta_bytes": free_delta,
                "causal_reclaim_bytes": causal_reclaim,
                "note": "APFS physical reclaim may lag and includes concurrent host writes; never conflate with logical_bytes.",
            },
            "sample_basenames": sample_basenames,
            "elapsed_ms": elapsed_ms,
        }
        # Freeze existing metadata, not filesystem observations, in this receipt.
        from .receipt_service import artifact_snapshot
        body["artifact_snapshot"] = artifact_snapshot(conn, session_id)
        body["collection_state"] = {
            "global_paused": bool(self._get_policy(conn, "global_pause").get("paused", False)),
            "session_status": sess_row["status"] if sess_row is not None else "fleet",
            "session_generation": sess_row["generation"] if sess_row is not None else None,
        }
        formatted = format_gc_receipt(body)
        body["formatted_receipt"] = formatted
        conn.execute(
            "INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",
            (receipt_id, op_id, task_id, eff_sess, producer_id, provider, trigger, _json_dumps(body), body["timestamp"]),
        )
        outbox_state = "pending" if session_id is not None else "not_applicable"
        conn.execute(
            "INSERT INTO outbox VALUES(?,?,?, ?,?,?,0,NULL)",
            (receipt_id, eff_sess, provider, f"idem:{receipt_id}", formatted, outbox_state),
        )
        if outbox_state == "pending":
            pdir = os.path.join(self.state_dir, "outbox-pending")
            os.makedirs(pdir, mode=0o700, exist_ok=True)
            hint = os.path.join(pdir, _outbox_hint_name(eff_sess))
            try:
                Path(hint).write_bytes(b"1")
                os.chmod(hint, 0o600)
            except OSError:
                pass
        return body

    def has_pending_outbox_fast(self, session_id: str) -> bool:
        hint = os.path.join(
            self.state_dir,
            "outbox-pending",
            _outbox_hint_name(session_id),
        )
        return os.path.exists(hint)

    def drain_outbox(self, *, session_id: str, mark_delivered: bool = True) -> list[dict]:
        """Fetch pending same-thread receipts for session_id with idempotent single delivery."""
        _check_id(session_id, "session_id")
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT o.*, r.body_json FROM outbox o JOIN receipts r ON o.receipt_id = r.receipt_id "
                "WHERE o.session_id=? AND o.state='pending' ORDER BY r.created_at ASC",
                (session_id,),
            ).fetchall()
            items = []
            now_iso = _utc_now()
            for row in rows:
                items.append(
                    {
                        "receipt_id": row["receipt_id"],
                        "idempotency_key": row["idempotency_key"],
                        "formatted_text": row["formatted_text"],
                        "receipt": json.loads(row["body_json"]),
                    }
                )
                if mark_delivered:
                    conn.execute(
                        "UPDATE outbox SET state='delivered', attempts=attempts+1, delivered_at=? WHERE receipt_id=?",
                        (now_iso, row["receipt_id"]),
                    )
            if mark_delivered:
                hint = os.path.join(
                    self.state_dir,
                    "outbox-pending",
                    _outbox_hint_name(session_id),
                )
                try:
                    os.unlink(hint)
                except OSError:
                    pass
        # Lookup prepared output only after the delivery transaction releases.
        from .receipt_service import prepared_reference
        for item in items:
            try:
                reference = prepared_reference(self.state_dir, item["receipt_id"], item["receipt"])
            except Exception:
                reference = None  # Reporting failure must preserve the delivered raw receipt.
            if reference:
                item["visual_reference"] = reference
                item["visual_message"] = "🧹 GC 視覺收據 · " + item["receipt_id"] + "\n" + reference
        return items

    def restore_quarantined(self, artifact_id: str) -> dict:
        """Collision-safe verified restore of a same-volume quarantined artifact."""
        _check_id(artifact_id, "artifact_id")
        with self._tx() as conn:
            art = self._require_art(conn, artifact_id)
            if art["state"] != "QUARANTINED":
                raise JualmError("artifact_not_quarantined", artifact_id)
            op = conn.execute(
                "SELECT * FROM ops WHERE artifact_id=? AND action='quarantine' AND state='completed' "
                "ORDER BY created_at DESC LIMIT 1",
                (artifact_id,),
            ).fetchone()
            if op is None or not op["quarantine_name"]:
                raise JualmError("quarantine_record_missing")
            root = conn.execute("SELECT * FROM roots WHERE root_id=?", (art["root_id"],)).fetchone()
            root_fd, _ = _open_root_nofollow(root["path"])
            try:
                qdir_fd = os.open(".quarantine", _DIR_FLAGS, dir_fd=root_fd)
                try:
                    qfd = os.open(op["quarantine_name"], _FILE_FLAGS, dir_fd=qdir_fd)
                    try:
                        qst = os.fstat(qfd)
                        if not stat.S_ISREG(qst.st_mode) or qst.st_nlink != 1:
                            raise JualmError("quarantine_blob_invalid")
                        digest, size = _sha256_fd(qfd)
                        if digest != art["sha256"] or size != art["size"]:
                            raise JualmError("quarantine_digest_mismatch")
                    finally:
                        os.close(qfd)

                    with _open_relative_parent(root_fd, art["relative_path"]) as (pfd, leaf):
                        try:
                            os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
                            raise JualmError("restore_target_collision")
                        except FileNotFoundError:
                            pass
                        os.link(
                            op["quarantine_name"],
                            leaf,
                            src_dir_fd=qdir_fd,
                            dst_dir_fd=pfd,
                            follow_symlinks=False,
                        )
                        os.unlink(op["quarantine_name"], dir_fd=qdir_fd)
                        executor_platform.sync_directory(pfd)
                        executor_platform.sync_directory(qdir_fd)
                        rst = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
                finally:
                    os.close(qdir_fd)
            finally:
                os.close(root_fd)

            now_iso = _utc_now()
            conn.execute(
                "UPDATE artifacts SET state='KEEP', keep_reason='restored_from_quarantine', "
                "dev=?, inode=?, mtime_ns=?, ctime_ns=?, version=version+1, updated_at=? WHERE artifact_id=?",
                (rst.st_dev, rst.st_ino, rst.st_mtime_ns, rst.st_ctime_ns, now_iso, artifact_id),
            )
            return {"status": "RESTORED_VERIFIED", "artifact_id": artifact_id, "sha256": digest}

    def reconcile_incomplete_ops(self) -> dict:
        """Inspect interrupted/unknown ops and expired leases without blind retry."""
        reconciled = 0
        now_ts = time.time()
        now_iso = _utc_now()
        with self._tx() as conn:
            self._ensure_indexes(conn)
            # Expire stale leases -> REVIEW
            overdue = conn.execute(
                "SELECT lease_id, artifact_id FROM leases WHERE state='active' AND expires_at <= ?",
                (now_ts,),
            ).fetchall()
            for ov in overdue:
                conn.execute("UPDATE leases SET state='expired' WHERE lease_id=?", (ov["lease_id"],))
                conn.execute(
                    "UPDATE artifacts SET state='REVIEW', keep_reason='expired_lease_review_required', "
                    "version=version+1, updated_at=? WHERE artifact_id=? AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED')",
                    (now_iso, ov["artifact_id"]),
                )

            rows = conn.execute("SELECT * FROM ops WHERE state IN ('intent','unknown')").fetchall()
            for op in rows:
                art = conn.execute("SELECT * FROM artifacts WHERE artifact_id=?", (op["artifact_id"],)).fetchone()
                if art is None:
                    conn.execute("UPDATE ops SET state='reconciled', finished_at=? WHERE op_id=?", (now_iso, op["op_id"]))
                    reconciled += 1
                    continue
                root = conn.execute("SELECT * FROM roots WHERE root_id=?", (art["root_id"],)).fetchone()
                present = None
                if root and os.path.isdir(root["path"]):
                    try:
                        rfd, _ = _open_root_nofollow(root["path"])
                        try:
                            with _open_relative_parent(rfd, art["relative_path"]) as (pfd, leaf):
                                try:
                                    os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
                                    present = True
                                except FileNotFoundError:
                                    present = False
                        finally:
                            os.close(rfd)
                    except JualmError:
                        present = None
                if present is True:
                    # File still physically present: fail closed to KEEP/REVIEW, never blindly re-unlink!
                    conn.execute(
                        "UPDATE artifacts SET state='KEEP', keep_reason='reconciled_present_retained', "
                        "version=version+1, updated_at=? WHERE artifact_id=?",
                        (now_iso, art["artifact_id"]),
                    )
                else:
                    # Ambiguous absence: record REVIEW rather than claiming verified removal without receipt!
                    conn.execute(
                        "UPDATE artifacts SET state='REVIEW', keep_reason='reconciled_absent_causality_unverified', "
                        "version=version+1, updated_at=? WHERE artifact_id=?",
                        (now_iso, art["artifact_id"]),
                    )
                conn.execute("UPDATE ops SET state='reconciled', finished_at=? WHERE op_id=?", (now_iso, op["op_id"]))
                reconciled += 1

            # JUALM 2.0 (AT22): reconcile interrupted enrollment_records stuck in COLLECTING
            reconciled_enrollments = 0
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='enrollment_records'").fetchone():
                stuck = conn.execute("SELECT * FROM enrollment_records WHERE state='COLLECTING'").fetchall()
                for er in stuck:
                    tpath = er["target_path"]
                    exists_now = os.path.lexists(tpath)
                    if exists_now:
                        conn.execute(
                            "UPDATE enrollment_records SET state='FAILED_KEEP', keep_reason='reconciled_present_after_crash_no_replay', "
                            "version=version+1, updated_at=? WHERE enrollment_id=?",
                            (now_iso, er["enrollment_id"]),
                        )
                    else:
                        conn.execute(
                            "UPDATE enrollment_records SET state='REVIEW_QUEUE', keep_reason='reconciled_absent_causality_unverified', "
                            "version=version+1, updated_at=? WHERE enrollment_id=?",
                            (now_iso, er["enrollment_id"]),
                        )
                    reconciled_enrollments += 1

            # JUALM 2.1 (PSI-T04/T25): read-only reconcile of worktree_binding rows stuck in RETIRING
            reconciled_worktrees = 0
            wt_outcomes: dict[str, int] = {"UNKNOWN_EFFECT": 0, "RETAINED": 0}
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='worktree_binding'").fetchone():
                wt_rows = conn.execute("SELECT * FROM worktree_binding WHERE state='RETIRING'").fetchall()
                if wt_rows:
                    from . import jualm_adapters
                for wt in wt_rows:
                    wpath = wt["worktree_path"]
                    mrepo = wt["main_repo_path"]
                    exists_dir = os.path.lexists(wpath)
                    registered_now = False
                    if mrepo and os.path.isdir(mrepo):
                        wt_map = jualm_adapters.GitWorktreeAdapter._parse_worktree_list(mrepo)
                        registered_now = os.path.realpath(wpath) in wt_map or os.path.normpath(wpath) in {os.path.normpath(k) for k in wt_map}
                    if not exists_dir and not registered_now:
                        conn.execute(
                            "UPDATE worktree_binding SET state='UNKNOWN_EFFECT', "
                            "reason='reconciled_absent_after_crash_unverified_effect', updated_at=? "
                            "WHERE worktree_id=?",
                            (now_iso, wt["worktree_id"]),
                        )
                        wt_outcomes["UNKNOWN_EFFECT"] += 1
                    else:
                        conn.execute(
                            "UPDATE worktree_binding SET state='RETAINED_WITH_REASON', "
                            "reason='reconciled_present_after_crash_no_replay', updated_at=? "
                            "WHERE worktree_id=?",
                            (now_iso, wt["worktree_id"]),
                        )
                        wt_outcomes["RETAINED"] += 1
                    reconciled_worktrees += 1

            pol = self._get_policy(conn, "pressure_policy")
            pol["last_orphan_epoch"] = now_ts
            self._set_policy(conn, "pressure_policy", pol)
        return {
            "status": "RECONCILED",
            "reconciled_ops": reconciled,
            "reconciled_enrollments": reconciled_enrollments,
            "reconciled_worktrees": reconciled_worktrees,
            "actual_outcomes": wt_outcomes,
            "expired_leases": len(overdue),
        }

    def scan_session_scratch(self, session_id: str) -> dict:
        """Bounded scan of a session's dedicated scratch_dir to register unobserved files safely."""
        _check_id(session_id, "session_id")
        with self._tx() as conn:
            self._ensure_indexes(conn)
            sess = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if sess is None or not os.path.isdir(sess["scratch_dir"]):
                return {"registered_new": 0}
            scratch_dir = sess["scratch_dir"]
            task_id = sess["task_id"]
            producer_id = sess["producer_id"]
            provider = sess["provider"]
            root = conn.execute("SELECT * FROM roots WHERE root_id=?", (sess["root_id"],)).fetchone()
            if root is None:
                return {"registered_new": 0}
            known_rels = {
                row["relative_path"]
                for row in conn.execute(
                    "SELECT relative_path FROM artifacts WHERE root_id=? AND state != 'VERIFIED_REMOVED'",
                    (root["root_id"],),
                ).fetchall()
            }
            unobs_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM artifacts WHERE session_id=? AND keep_reason='unobserved_unregistered'",
                (session_id,),
            ).fetchone()["c"]
            if unobs_cnt >= 2000 and sess["updated_at"]:
                try:
                    last_dt = datetime.strptime(sess["updated_at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
                    if (datetime.now(timezone.utc) - last_dt).total_seconds() < 60.0:
                        return {"registered_new": 0, "truncated": bool(sess["scan_truncated"]), "throttled": True}
                except ValueError:
                    pass

        discovered = 0
        truncated = False
        rprefix = root["path"] + os.sep
        sdir_norm = os.path.normpath(scratch_dir)
        designated_prefixes = (
            os.path.join(sdir_norm, "disposable") + os.sep,
            os.path.join(sdir_norm, "logs") + os.sep,
            os.path.join(sdir_norm, "browser", "captures") + os.sep,
            os.path.join(sdir_norm, "browser", "downloads") + os.sep,
        )
        browser_profile_prefix = os.path.normpath(os.path.join(sdir_norm, "browser", "profile"))
        auto_maker = f"auto:{provider}"
        for dirpath, dirnames, filenames in os.walk(scratch_dir, followlinks=False):
            norm_dir = os.path.normpath(dirpath)
            if norm_dir == browser_profile_prefix or norm_dir.startswith(browser_profile_prefix + os.sep):
                dirnames[:] = []
                continue
            dirnames[:] = [
                d
                for d in dirnames
                if not d.startswith(".canary")
                and os.path.normpath(os.path.join(dirpath, d)) != browser_profile_prefix
            ]
            for fname in filenames:
                if fname == ROOT_MARKER_FILENAME:
                    continue
                fpath = os.path.normpath(os.path.join(dirpath, fname))
                if fpath.startswith(rprefix) and fpath[len(rprefix) :] in known_rels:
                    continue
                try:
                    lst = os.lstat(fpath)
                except OSError:
                    continue
                if not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1:
                    continue
                if discovered >= 128:
                    truncated = True
                    break
                in_designated = any(fpath.startswith(pref) for pref in designated_prefixes)
                eff_maker = producer_id if in_designated else auto_maker
                eff_role = "scratch" if in_designated else "unknown"
                eff_regen = f"scratch-subdir:{provider}" if in_designated else ""
                ev_id = "auto_" + _sha256_bytes(f"{session_id}:{fpath}:{lst.st_ino}:{lst.st_mtime_ns}".encode())[:24]
                try:
                    res = self.publish_event(
                        event_type="register",
                        event_id=ev_id,
                        producer_id=eff_maker,
                        task_id=task_id,
                        session_id=session_id,
                        provider=provider,
                        path=fpath,
                        role=eff_role,
                        regeneration_ref=eff_regen,
                    )
                    if not res.get("deduplicated"):
                        discovered += 1
                except JualmError as exc:
                    if in_designated and exc.code == "session_scratch_budget_exceeded":
                        try:
                            res = self.publish_event(
                                event_type="register",
                                event_id=ev_id + "_over",
                                producer_id=auto_maker,
                                task_id=task_id,
                                session_id=session_id,
                                provider=provider,
                                path=fpath,
                                role="unknown",
                            )
                            if not res.get("deduplicated"):
                                discovered += 1
                        except JualmError:
                            continue
                    continue
            if truncated:
                break
        with self._tx() as conn:
            conn.execute(
                "UPDATE sessions SET scan_truncated=?, updated_at=? WHERE session_id=?",
                (1 if truncated else 0, _utc_now(), session_id),
            )
        return {"registered_new": discovered, "truncated": truncated}

    def enqueue_hook_event(self, payload: dict) -> str:
        """Fast (<5ms) non-blocking atomic file enqueue into private queue directory."""
        qdir = os.path.join(self.state_dir, "queue")
        os.makedirs(qdir, mode=0o700, exist_ok=True)
        qid = f"{int(time.time() * 1_000_000):018d}-{uuid.uuid4().hex[:12]}"
        stage = os.path.join(qdir, f".stage-{qid}.json")
        dest = os.path.join(qdir, f"{qid}.json")
        raw = (_json_dumps(payload) + "\n").encode("utf-8")
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
        os.replace(stage, dest)
        return qid

    def drain_event_queue(self, *, max_items: int = 128) -> dict:
        """Drain hook events unless paused; sweep budgets are cooperative."""
        # Detached hook drains enter here directly, bypassing the scheduler.
        # Preserve envelopes while paused instead of allocating or scanning roots.
        with self._tx() as conn:
            if self._get_policy(conn, "global_pause").get("paused", False):
                return {"processed_events": 0, "sweeps": 0, "skipped": "global_paused"}
        qdir = os.path.join(self.state_dir, "queue")
        if not os.path.isdir(qdir):
            return {"processed_events": 0, "sweeps": 0}
        qlock_path = os.path.join(self.state_dir, "queue.lock")
        lfd = os.open(qlock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return {"processed_events": 0, "sweeps": 0, "skipped": "already_draining"}

            files = sorted(f for f in os.listdir(qdir) if f.endswith(".json") and not f.startswith("."))[:max_items]
            processed = 0
            sessions_to_sweep: list[tuple[str, str]] = []
            worktrees_needing_evidence: set[str] = set()
            for fname in files:
                fpath = os.path.join(qdir, fname)
                retain_on_timeout = False
                try:
                    item = json.loads(Path(fpath).read_text(encoding="utf-8"))
                    kind = item.get("kind")
                    sid = item.get("session_id")
                    prov = item.get("provider", "aps")
                    if (
                        not isinstance(sid, str)
                        or not _SAFE_ID.fullmatch(sid)
                        or sid.endswith("-anon")
                        or prov not in PROVIDERS
                    ):
                        processed += 1
                        continue
                    tid = item.get("task_id") or f"task-{sid}"
                    tid_inferred = bool(item.get("task_id_inferred", False))
                    pid = item.get("producer_id") or f"{prov}-agent"
                    ev_id = item.get("event_id") or ("q_" + fname[:-5].replace("-", "_"))

                    if kind == "resume":
                        with self._tx() as conn:
                            res_identity = conn.execute(
                                "SELECT provider,task_id FROM sessions WHERE session_id=?",
                                (sid,),
                            ).fetchone()
                        if res_identity is not None and res_identity["provider"] == prov and tid_inferred:
                            tid = res_identity["task_id"]
                        self.publish_event(
                            event_type="resume",
                            event_id=ev_id,
                            producer_id=pid,
                            task_id=tid,
                            session_id=sid,
                            provider=prov,
                        )
                    elif kind in ("release", "future_ref_remove"):
                        with self._tx() as conn:
                            rel_identity = conn.execute(
                                "SELECT provider,task_id FROM sessions WHERE session_id=?",
                                (sid,),
                            ).fetchone()
                        if rel_identity is not None:
                            if rel_identity["provider"] != prov:
                                raise JualmError("lifecycle_session_identity_mismatch")
                            if tid_inferred:
                                tid = rel_identity["task_id"]
                        rel_res = self.publish_event(
                            event_type=kind,
                            event_id=ev_id,
                            producer_id=pid,
                            task_id=tid,
                            session_id=sid,
                            provider=prov,
                            artifact_id=item.get("artifact_id"),
                            lease_id=item.get("lease_id"),
                            ref_id=item.get("ref_id"),
                        )
                        target_aid = rel_res.get("artifact_id") or item.get("artifact_id")
                        with self._tx() as conn:
                            if target_aid:
                                el = conn.execute(
                                    "SELECT 1 FROM artifacts WHERE artifact_id=? AND sealed_at IS NOT NULL "
                                    "AND pinned=0 AND role IN ('scratch','derived') AND checkpoint_verified=1 "
                                    "AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED','KEEP','REVIEW') "
                                    "AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.artifact_id=artifacts.artifact_id AND l.state IN ('active','expired')) "
                                    "AND NOT EXISTS (SELECT 1 FROM refs r WHERE r.artifact_id=artifacts.artifact_id AND r.state='open')",
                                    (target_aid,),
                                ).fetchone()
                            else:
                                el = conn.execute(
                                    "SELECT 1 FROM artifacts WHERE session_id=? AND sealed_at IS NOT NULL "
                                    "AND pinned=0 AND role IN ('scratch','derived') AND checkpoint_verified=1 "
                                    "AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED','KEEP','REVIEW') "
                                    "AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.artifact_id=artifacts.artifact_id AND l.state IN ('active','expired')) "
                                    "AND NOT EXISTS (SELECT 1 FROM refs r WHERE r.artifact_id=artifacts.artifact_id AND r.state='open') LIMIT 1",
                                    (sid,),
                                ).fetchone()
                        if el is not None:
                            sessions_to_sweep.append((sid, kind))
                    elif kind in ("task_complete", "abandon_authorized", "quota_pause", "quota_resume", "task_failed", "heartbeat"):
                        with self._tx() as conn:
                            tl_identity = conn.execute(
                                "SELECT provider,task_id,generation FROM sessions WHERE session_id=?",
                                (sid,),
                            ).fetchone()
                        if tl_identity is not None:
                            if tl_identity["provider"] != prov:
                                raise JualmError("lifecycle_session_identity_mismatch")
                            if tid_inferred:
                                tid = tl_identity["task_id"]
                        eff_gen = int(item.get("generation") or (tl_identity["generation"] if tl_identity is not None else 1))
                        self.publish_task_lifecycle_event(
                            task_id=tid,
                            provider=prov,
                            event_kind=kind,
                            generation=eff_gen,
                            event_seq=item.get("sequence"),
                            resume_checkpoint_ref=str(item.get("resume_checkpoint_ref") or ""),
                            evidence_digest=str(item.get("evidence_digest") or ""),
                            policy_rev=int(item.get("policy_rev") or 1),
                        )
                    elif kind in ("subagent_start", "interrupt"):
                        with self._tx() as conn:
                            sub_identity = conn.execute(
                                "SELECT provider,task_id FROM sessions WHERE session_id=?",
                                (sid,),
                            ).fetchone()
                        if sub_identity is not None and sub_identity["provider"] == prov and tid_inferred:
                            tid = sub_identity["task_id"]
                        self.publish_event(
                            event_type=kind,
                            event_id=ev_id,
                            producer_id=pid,
                            task_id=tid,
                            session_id=sid,
                            provider=prov,
                        )
                    elif kind in ("post_tool", "checkpoint", "stop", "subagent_stop", "session_end"):
                        with self._tx() as conn:
                            session_identity = conn.execute(
                                "SELECT provider,task_id FROM sessions WHERE session_id=?",
                                (sid,),
                            ).fetchone()
                        if session_identity is not None:
                            if session_identity["provider"] != prov:
                                raise JualmError("lifecycle_session_identity_mismatch")
                            if tid_inferred:
                                tid = session_identity["task_id"]
                            elif session_identity["task_id"] != tid:
                                raise JualmError("lifecycle_session_identity_mismatch")
                        if kind in ("post_tool", "checkpoint", "stop"):
                            with self._tx() as conn:
                                has_sess = conn.execute("SELECT 1 FROM sessions WHERE session_id=?", (sid,)).fetchone()
                            if has_sess is None:
                                try:
                                    self.allocate_task_scratch(
                                        task_id=tid,
                                        session_id=sid,
                                        producer_id=pid,
                                        provider=prov,
                                    )
                                    self.prepare_browser_context(sid)
                                except JualmError as alloc_exc:
                                    if alloc_exc.code in ("broker_flock_timeout", "broker_mutex_timeout"):
                                        raise
                        # JUALM 2.0 L1 provenance fix: enroll hook-observed files written into designated
                        # disposable scratch subdirectories with honest maker provenance instead of auto:unknown
                        written_paths = item.get("written_paths") or []
                        if isinstance(written_paths, list) and written_paths:
                            with self._tx() as conn:
                                srow = conn.execute("SELECT scratch_dir FROM sessions WHERE session_id=?", (sid,)).fetchone()
                            if srow is not None and srow["scratch_dir"]:
                                sdir_norm = os.path.normpath(srow["scratch_dir"])
                                designated = (
                                    os.path.join(sdir_norm, "disposable") + os.sep,
                                    os.path.join(sdir_norm, "logs") + os.sep,
                                    os.path.join(sdir_norm, "browser", "captures") + os.sep,
                                    os.path.join(sdir_norm, "browser", "downloads") + os.sep,
                                )
                                for wp in written_paths[:16]:
                                    if not isinstance(wp, str):
                                        continue
                                    wp_norm = os.path.normpath(wp)
                                    if not any(wp_norm.startswith(pref) for pref in designated):
                                        continue
                                    try:
                                        wst = os.lstat(wp_norm)
                                        if not stat.S_ISREG(wst.st_mode) or wst.st_nlink != 1:
                                            continue
                                        reg_ev = "hkwr_" + _sha256_bytes(f"{sid}:{wp_norm}:{wst.st_ino}:{wst.st_mtime_ns}".encode())[:20]
                                        self.publish_event(
                                            event_type="register",
                                            event_id=reg_ev,
                                            producer_id=pid,
                                            task_id=tid,
                                            session_id=sid,
                                            provider=prov,
                                            path=wp_norm,
                                            role="scratch",
                                            regeneration_ref=f"hook:{prov}:disposable-scratch",
                                        )
                                    except (OSError, JualmError):
                                        continue
                        scan_res = self.scan_session_scratch(sid)
                        if kind == "checkpoint":
                            self.publish_event(
                                event_type="checkpoint_verified",
                                event_id=ev_id + "_chk",
                                producer_id=pid,
                                task_id=tid,
                                session_id=sid,
                                provider=prov,
                            )
                        if kind == "subagent_stop":
                            self.publish_event(
                                event_type="subagent_stop",
                                event_id=ev_id + "_sub",
                                producer_id=pid,
                                task_id=tid,
                                session_id=sid,
                                provider=prov,
                            )
                        elif kind == "stop":
                            self.publish_event(
                                event_type="session_stop",
                                event_id=ev_id + "_stp",
                                producer_id=pid,
                                task_id=tid,
                                session_id=sid,
                                provider=prov,
                            )
                        elif kind == "session_end":
                            self.publish_event(
                                event_type="session_end",
                                event_id=ev_id + "_end",
                                producer_id=pid,
                                task_id=tid,
                                session_id=sid,
                                provider=prov,
                            )
                        if kind == "post_tool":
                            with self._tx() as conn:
                                has_eligible = conn.execute(
                                    "SELECT 1 FROM artifacts WHERE session_id=? AND checkpoint_verified=1 "
                                    "AND sealed_at IS NOT NULL AND state NOT IN ('VERIFIED_REMOVED','QUARANTINED','KEEP','REVIEW') LIMIT 1",
                                    (sid,),
                                ).fetchone()
                            if has_eligible or scan_res.get("registered_new", 0) > 0:
                                sessions_to_sweep.append((sid, kind))
                        else:
                            sessions_to_sweep.append((sid, kind))
                    if kind in ("task_complete", "abandon_authorized", "session_end"):
                        # Queue events observe lifecycle. Worktree removal requires independent Git evidence.
                        with self._tx() as conn:
                            candidates = conn.execute(
                                "SELECT worktree_id FROM worktree_binding WHERE (session_id=? OR task_id=?) "
                                "AND retirement_intent=1 AND state IN ('BOUND_ACTIVE','TERMINAL_PENDING','ELIGIBLE')",
                                (sid, tid),
                            )
                            worktrees_needing_evidence.update(row["worktree_id"] for row in candidates)
                    processed += 1
                except JualmError as exc:
                    if exc.code in ("broker_flock_timeout", "broker_mutex_timeout"):
                        try:
                            if (time.time() - os.path.getmtime(fpath)) <= 3600.0:
                                retain_on_timeout = True
                        except OSError:
                            pass
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if "locked" in msg or "busy" in msg:
                        try:
                            if (time.time() - os.path.getmtime(fpath)) <= 3600.0:
                                retain_on_timeout = True
                        except OSError:
                            pass
                except Exception:
                    pass
                finally:
                    if not retain_on_timeout:
                        try:
                            os.unlink(fpath)
                        except OSError:
                            pass

            sweeps = 0
            receipt_ids = []
            seen_sweeps = set()
            for sid, trig in sessions_to_sweep:
                if (sid, trig) in seen_sweeps:
                    continue
                seen_sweeps.add((sid, trig))
                sweep_result = self.sweep(trigger=trig, session_id=sid)
                receipt_ids.append(sweep_result["receipt_id"])
                sweeps += 1

            worktree_retirements = [
                {
                    "worktree_id": worktree_id,
                    "status": "KEEP_TRUSTED_RETIREMENT_EVIDENCE_REQUIRED",
                    "action_mode": "NONE",
                    "actual_outcome": "RETAINED",
                }
                for worktree_id in sorted(worktrees_needing_evidence)
            ]
            return {"processed_events": processed, "sweeps": sweeps, "worktree_retirements": worktree_retirements, "receipt_ids": receipt_ids}
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lfd)

    def compact_audit(self, *, max_receipts: int = 2048, max_ops: int = 4096, now: float | None = None) -> dict:
        """Bounded daily inventory and audit compaction preserving incomplete ops and active pending outbox."""
        ts = time.time() if now is None else float(now)
        stale_cutoff_iso = datetime.fromtimestamp(max(0.0, ts - 86400.0 * 7), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self._tx() as conn:
            self._ensure_indexes(conn)
            total_rcpts = conn.execute("SELECT COUNT(*) AS c FROM receipts").fetchone()["c"]
            trimmed = 0
            if total_rcpts > max_receipts:
                excess = total_rcpts - max_receipts
                old_ids = [
                    r["receipt_id"]
                    for r in conn.execute(
                        "SELECT r.receipt_id FROM receipts r JOIN outbox o ON r.receipt_id = o.receipt_id "
                        "WHERE o.state IN ('delivered', 'not_applicable') "
                        "OR (o.state='pending' AND r.created_at < ? AND EXISTS ("
                        "  SELECT 1 FROM sessions s WHERE s.session_id=o.session_id AND s.status IN ('ended','crashed')"
                        ")) "
                        "ORDER BY r.created_at ASC LIMIT ?",
                        (stale_cutoff_iso, excess),
                    ).fetchall()
                ]
                for rid in old_ids:
                    conn.execute("DELETE FROM outbox WHERE receipt_id=?", (rid,))
                    conn.execute("DELETE FROM receipts WHERE receipt_id=?", (rid,))
                    trimmed += 1

            total_done_ops = conn.execute("SELECT COUNT(*) AS c FROM ops WHERE state IN ('completed','reconciled')").fetchone()["c"]
            trimmed_ops = 0
            if total_done_ops > max_ops:
                op_excess = total_done_ops - max_ops
                old_ops = [
                    r["op_id"]
                    for r in conn.execute(
                        "SELECT op_id FROM ops WHERE state IN ('completed','reconciled') ORDER BY created_at ASC LIMIT ?",
                        (op_excess,),
                    ).fetchall()
                ]
                for oid in old_ops:
                    conn.execute("DELETE FROM ops WHERE op_id=?", (oid,))
                    trimmed_ops += 1

            pol = self._get_policy(conn, "pressure_policy")
            pol["last_audit_epoch"] = ts
            self._set_policy(conn, "pressure_policy", pol)
        return {"trimmed_receipts": trimmed, "trimmed_ops": trimmed_ops}

    def _external_writer_lock_paths(self) -> tuple[str, ...]:
        home = os.path.expanduser("~")
        return (
            os.path.join(home, ".local", "state", "m3max-continuous-migration", "writer.lock"),
            os.path.join(home, ".local", "state", "m3max-storage-milestone", "single-writer.lock"),
        )

    def _external_writer_lock_held(self) -> str | None:
        """Non-blocking probe for external host migration writer locks owned by current UID."""
        uid = os.getuid()
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        for lock_path in self._external_writer_lock_paths():
            if not lock_path or not os.path.isabs(lock_path):
                continue
            try:
                fd = os.open(lock_path, flags)
            except OSError:
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1:
                    continue
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except BlockingIOError:
                    return os.path.basename(os.path.dirname(lock_path))
            except OSError:
                continue
            finally:
                os.close(fd)
        return None

    def configure_controller_maintenance(
        self, *, enabled: bool, include_build_caches: bool = False,
        include_enrolled: bool = False, interval_seconds: float = 300.0,
        max_actions: int = 5, max_bytes: int = PILOT_MAX_BYTES,
        max_seconds: float = 5.0,
    ) -> dict:
        """Opt in to target maintenance in the existing scheduler, with hard caps.

        Enabling scheduling grants no new category or path authority. Every
        category still needs its own explicit scopes and final mutation proofs.
        """
        if max_actions < 1 or max_bytes < 1 or max_seconds <= 0 or interval_seconds < 300:
            raise JualmError("invalid_controller_maintenance_budget")
        with self._tx() as conn:
            config = self._get_policy(conn, "storage_controller")
            config.update(
                enabled=bool(enabled), include_build_caches=bool(include_build_caches),
                include_enrolled=bool(include_enrolled),
                interval_seconds=min(86400.0, float(interval_seconds)),
                max_actions=min(5, int(max_actions)), max_bytes=min(PILOT_MAX_BYTES, int(max_bytes)),
                max_seconds=min(5.0, float(max_seconds)),
            )
            self._set_policy(conn, "storage_controller", config)
            return config

    def _run_due_storage_controller(self, now: float) -> dict:
        from . import jualm_controller
        with self._tx() as conn:
            cfg = self._get_policy(conn, "storage_controller")
            if cfg.get("enabled") is not True:
                return {"status": "disabled", "ran": False}
            if self._get_policy(conn, "global_pause").get("paused", False):
                return {"status": "global_paused", "ran": False}
            try:
                interval = max(300.0, float(cfg.get("interval_seconds", 300.0)))
                if now - float(cfg.get("last_run_epoch", 0.0)) < interval:
                    return {"status": "not_due", "ran": False}
                max_actions = min(5, max(1, int(cfg.get("max_actions", 5))))
                max_bytes = min(PILOT_MAX_BYTES, max(1, int(cfg.get("max_bytes", PILOT_MAX_BYTES))))
                max_seconds = min(5.0, max(0.1, float(cfg.get("max_seconds", 5.0))))
            except (TypeError, ValueError):
                return {"status": "invalid_configuration", "ran": False}
            roots: list[str] = []
            if cfg.get("include_build_caches") is True:
                policy = conn.execute("SELECT * FROM category_policies WHERE category='build_caches'").fetchone()
                if policy is not None:
                    try:
                        scopes = json.loads(policy["allowed_roots_json"])
                        if not isinstance(scopes, list) or len(scopes) > 4:
                            scopes = []
                        for path in scopes:
                            if not self._v2_collection_denial(conn, path, category="build_caches"):
                                roots.append(path)
                    except (ValueError, TypeError):
                        pass
            include_enrolled = cfg.get("include_enrolled") is True
            if not roots and not include_enrolled:
                return {"status": "no_authorized_categories", "ran": False}
            # Claim one finite interval under the same broker fence as config.
            cfg["last_run_epoch"] = now
            self._set_policy(conn, "storage_controller", cfg)
        controller = jualm_controller.StorageTargetController(self)
        volumes = controller.evaluate_volumes()
        if not any(v.get("mounted") and not v.get("paused") and not v.get("target_met") for v in volumes):
            return {"status": "target_met_or_volume_unavailable", "ran": False}
        result = controller.run_cycle(
            trigger="autopilot_storage_target", execute=True, search_roots=roots,
            max_actions=max_actions, max_bytes=max_bytes, max_seconds=max_seconds,
            include_managed_scratch=False, include_worktrees=False,
            include_caches=bool(roots), include_archives=False,
            include_duplicates=False, include_docker_cache=False,
            include_enrolled=include_enrolled,
        )
        return {
            "status": result.get("status", "completed"), "ran": True,
            "run_id": result.get("run_id"),
            "verified_logical_bytes_removed": result.get("accounting", {}).get("verified_logical_bytes_removed", 0),
            "verified_allocated_bytes_removed": result.get("accounting", {}).get("verified_allocated_bytes_removed", 0),
        }

    def run_background_maintenance(self, *, now: float | None = None) -> dict:
        """Run due maintenance with cooperative budgets, or read metadata while paused."""
        # This must precede even the external-writer-lock branch, which otherwise
        # evaluates pressure and traverses managed-root filesystems.
        with self._tx() as conn:
            if self._get_policy(conn, "global_pause").get("paused", False):
                policy = self._get_policy(conn, "pressure_policy")
                return {
                    "status": "global_paused",
                    "controller_step": {"status": "global_paused", "ran": False},
                    "processed_events": 0,
                    "queue_sweeps": 0,
                    "sweep_ran": False,
                    "sweep_removed_count": 0,
                    "sweep_removed_bytes": 0,
                    "orphan_reconcile_ran": False,
                    "reconciled_ops": 0,
                    "daily_audit_ran": False,
                    "discovery_step": {"status": "global_paused"},
                    "pressure_mode": policy.get("mode", "unknown"),
                    "pressure_mode_source": "stored_policy",
                }
        ext_lock = self._external_writer_lock_held()
        if ext_lock is not None:
            return {
                "status": "deferred_external_writer_lock",
                "lock_owner": ext_lock,
                "processed_events": 0,
                "queue_sweeps": 0,
                "sweep_ran": False,
                "sweep_removed_count": 0,
                "sweep_removed_bytes": 0,
                "orphan_reconcile_ran": False,
                "reconciled_ops": 0,
                "daily_audit_ran": False,
                "discovery_step": {"status": "deferred_external_writer_lock"},
                "pressure_mode": self.evaluate_pressure()["mode"],
            }
        ts = time.time() if now is None else float(now)
        qres = self.drain_event_queue()
        with self._tx() as conn:
            pol = self._get_policy(conn, "pressure_policy")
        last_sweep = float(pol.get("last_sweep_epoch", 0.0))
        last_orphan = float(pol.get("last_orphan_epoch", 0.0))
        last_audit = float(pol.get("last_audit_epoch", 0.0))

        sweep_ran = False
        removed_count = 0
        removed_bytes = 0
        if ts - last_sweep >= 300.0:
            sres = self.sweep(trigger="autopilot_5m_sweep")
            with self._tx() as conn:
                cpol = self._get_policy(conn, "pressure_policy")
                cpol["last_sweep_epoch"] = ts
                self._set_policy(conn, "pressure_policy", cpol)
            sweep_ran = True
            removed_count = sres["removed_count"]
            removed_bytes = sres["removed_logical_bytes"]

        orphan_ran = False
        reconciled_ops = 0
        if ts - last_orphan >= 1800.0:
            ores = self.reconcile_incomplete_ops()
            with self._tx() as conn:
                cpol = self._get_policy(conn, "pressure_policy")
                cpol["last_orphan_epoch"] = ts
                self._set_policy(conn, "pressure_policy", cpol)
            orphan_ran = True
            reconciled_ops = ores["reconciled_ops"]

        audit_ran = False
        if ts - last_audit >= 86400.0:
            try:
                from . import jualm_controller
                jualm_controller.StorageTargetController(self).compact_self()
            except Exception:
                self.compact_audit(now=ts)
            audit_ran = True

        # JUALM 2.0 incremental discovery uses a cooperative 1.0s loop budget.
        # This does not interrupt a blocking filesystem syscall.
        discovery_step = None
        try:
            from . import jualm_discovery
            deng = jualm_discovery.DiscoveryEngine(self)
            if deng.list_roots():
                discovery_step = deng.step_discovery(max_entries=1500, max_seconds=1.0, max_dirs=150, prioritize_internal=True)
        except Exception:
            discovery_step = {"status": "skipped_error"}

        controller_step = {"status": "not_run", "ran": False}
        try:
            controller_step = self._run_due_storage_controller(ts)
        except (JualmError, OSError, sqlite3.Error, ValueError) as exc:
            controller_step = {"status": "retained_controller_error", "ran": False, "reason": type(exc).__name__}
        pres = self.evaluate_pressure()
        return {
            "controller_step": controller_step,
            "processed_events": qres.get("processed_events", 0),
            "queue_sweeps": qres.get("sweeps", 0),
            "sweep_ran": sweep_ran,
            "sweep_removed_count": removed_count,
            "sweep_removed_bytes": removed_bytes,
            "orphan_reconcile_ran": orphan_ran,
            "reconciled_ops": reconciled_ops,
            "daily_audit_ran": audit_ran,
            "discovery_step": discovery_step,
            "pressure_mode": pres["mode"],
        }

    def bridge_snapshot(self, *, redact_paths: bool = False) -> dict:
        from . import jualm_controller
        return jualm_controller.StorageTargetController(self).export_fileroom_bridge(redact_paths=redact_paths)

    def accounting_report(self) -> dict:
        from . import jualm_controller
        return jualm_controller.StorageTargetController(self).compute_accounting()

    def status(self) -> dict:
        with self._tx() as conn:
            self._ensure_indexes(conn)
            roots = [dict(r) for r in conn.execute("SELECT * FROM roots").fetchall()]
            by_state = {
                row["state"]: {"count": row["c"], "logical_bytes": row["b"] or 0}
                for row in conn.execute(
                    "SELECT state, COUNT(*) AS c, SUM(logical_bytes) AS b FROM artifacts GROUP BY state"
                ).fetchall()
            }
            sessions = conn.execute("SELECT COUNT(*) AS c FROM sessions WHERE status='active'").fetchone()["c"]
            pending_outbox = conn.execute("SELECT COUNT(*) AS c FROM outbox WHERE state='pending'").fetchone()["c"]
            gpause = self._get_policy(conn, "global_pause").get("paused", False)
            pol = self._get_policy(conn, "pressure_policy")
        pressure = self.evaluate_pressure()
        return {
            "schema": "jualm.status.v1",
            "paused": gpause,
            "roots_count": len(roots),
            "verified_roots": sum(1 for r in roots if r["canary_verified"] and not r["ac_owned"]),
            "active_sessions": sessions,
            "artifacts_by_state": by_state,
            "pending_outbox_receipts": pending_outbox,
            "pressure": pressure,
            "last_sweep_epoch": pol.get("last_sweep_epoch", 0.0),
            "last_orphan_epoch": pol.get("last_orphan_epoch", 0.0),
        }


def mode_reclaims(removed_count: int) -> bool:
    return removed_count > 0


class _ThreadedUnixStreamServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class JualmServer:
    """UID-authenticated 0600 Unix domain socket RPC server for JualmBroker."""

    ALLOWED_METHODS = frozenset(
        {
            "allocate_task_scratch",
            "prepare_browser_context",
            "publish_event",
            "sweep",
            "drain_outbox",
            "status",
            "bridge_snapshot",
            "accounting_report",
        }
    )

    def __init__(self, broker: JualmBroker, socket_path: str):
        self.broker = broker
        self.socket_path = os.path.normpath(os.path.abspath(socket_path))
        self._server: _ThreadedUnixStreamServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> "JualmServer":
        parent_dir = os.path.dirname(self.socket_path)
        pfd, _ = _open_root_nofollow(parent_dir)
        os.close(pfd)
        if os.path.lexists(self.socket_path):
            st = os.lstat(self.socket_path)
            if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid():
                raise JualmError("socket_path_occupied_by_non_socket")
            os.unlink(self.socket_path)

        outer = self
        conn_slots = threading.Semaphore(16)

        class Handler(socketserver.StreamRequestHandler):
            def handle(self_h):
                if not conn_slots.acquire(timeout=2.0):
                    return
                try:
                    self_h.connection.settimeout(5.0)
                    peer = _peer_uid(self_h.connection)
                    if peer != os.getuid():
                        resp = {"ok": False, "error": "peer_uid_mismatch"}
                        try:
                            self_h.wfile.write((_json_dumps(resp) + "\n").encode("utf-8"))
                        except OSError:
                            pass
                        return
                    raw = self_h.rfile.readline(MAX_RPC_FRAME + 1)
                    if not raw or len(raw) > MAX_RPC_FRAME:
                        return
                    req = json.loads(raw.decode("utf-8"))
                    method = req.get("method")
                    params = req.get("params") or {}
                    if method not in outer.ALLOWED_METHODS or not isinstance(params, dict):
                        raise JualmError("rpc_method_refused")
                    if method == "publish_event" and params.get("owner_authorized"):
                        raise JualmError("rpc_owner_override_refused")
                    fn = getattr(outer.broker, method)
                    data = fn(**params)
                    resp = {"ok": True, "result": data}
                except JualmError as exc:
                    resp = {"ok": False, "error": exc.code, "detail": exc.detail}
                except Exception:
                    resp = {"ok": False, "error": "rpc_internal_error"}
                try:
                    self_h.wfile.write((_json_dumps(resp) + "\n").encode("utf-8"))
                    self_h.wfile.flush()
                except OSError:
                    pass
                finally:
                    conn_slots.release()

        prev_umask = os.umask(0o177)
        try:
            self._server = _ThreadedUnixStreamServer(self.socket_path, Handler)
            os.chmod(self.socket_path, 0o600)
        finally:
            os.umask(prev_umask)
        self._thread = threading.Thread(target=self._server.serve_forever, name="jualm-rpc", daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        try:
            if os.path.lexists(self.socket_path) and stat.S_ISSOCK(os.lstat(self.socket_path).st_mode):
                os.unlink(self.socket_path)
        except OSError:
            pass

    def __enter__(self) -> "JualmServer":
        return self.start()

    def __exit__(self, *_args) -> None:
        self.close()


class JualmClient:
    """Bounded client for JualmServer 0600 Unix domain socket."""

    def __init__(self, socket_path: str, *, timeout: float = 5.0):
        self.socket_path = os.path.normpath(os.path.abspath(socket_path))
        self.timeout = timeout

    def call(self, method: str, params: dict | None = None) -> dict:
        st = os.lstat(self.socket_path)
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600:
            raise JualmError("untrusted_broker_socket")
        payload = (_json_dumps({"method": method, "params": params or {}}) + "\n").encode("utf-8")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
            if _peer_uid(sock) != os.getuid():
                raise JualmError("peer_uid_mismatch")
            sock.sendall(payload)
            chunks = bytearray()
            while not chunks.endswith(b"\n"):
                part = sock.recv(65536)
                if not part:
                    break
                chunks.extend(part)
                if len(chunks) > MAX_RPC_FRAME:
                    raise JualmError("rpc_response_too_large")
        resp = json.loads(chunks.decode("utf-8"))
        if not resp.get("ok"):
            raise JualmError(resp.get("error", "rpc_failed"), resp.get("detail", ""))
        return resp["result"]
