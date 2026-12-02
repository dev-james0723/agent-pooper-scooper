"""JUALM 2.0 Layer 2 — Whole-Machine Incremental Historical Discovery Engine.

Replaces fixed 2-level depth caps, 20 MiB individual size filters, and single
monolithic scan timeouts with:
  * Additive SQLite WAL schema v2 inside ``jualm.sqlite3``
  * Persistent resumable BFS scan cursors (survives timeouts/interruptions)
  * Arbitrary depth & zero minimum individual file-size blind spots
  * Directory-level small-file accumulation aggregation
  * Low-overhead metadata-first indexing with configurable CPU/time/entry budgets
  * Strict symlink (``O_NOFOLLOW``), mount-boundary, permission, and macOS
    cloud-only / ``SF_DATALESS`` protection (never hydrates cloud placeholders)
  * Optional read-only File Room Mac Brain SQLite index ingestion
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
import uuid
from xml.parsers.expat import ExpatError

from . import disk, executor_platform, jualm, planner

# macOS <sys/stat.h> flags:
# SF_DATALESS (0x40000000): cloud-evicted / dataless placeholder file (iCloud/FileProvider)
# UF_COMPRESSED (0x00000020): HFS+/APFS transparent filesystem compression
SF_DATALESS = 0x40000000
UF_COMPRESSED = 0x00000020

MAX_SAFE_DEPTH = 128
SMALL_FILE_THRESHOLD_BYTES = 1024 * 1024  # 1 MiB
SMALL_DOC_EXTENSIONS = frozenset(
    {
        "md",
        "markdown",
        "txt",
        "json",
        "jsonl",
        "ndjson",
        "html",
        "htm",
        "xml",
        "yaml",
        "yml",
        "csv",
        "tsv",
        "log",
    }
)

CLOUD_SYNC_SEGMENTS = frozenset(
    {
        "mobile documents",
        "cloudstorage",
        "icloud drive",
        "dropbox",
        "onedrive",
        "google drive",
        "box",
        "box sync",
    }
)

# Directories whose internal object stores are inspected natively by L5 Git/VM
# adapters rather than enumerated file-by-file into discovery_files.
SKIP_RAW_DESCENT_NAMES = frozenset({".git", ".hg", ".svn", ".quarantine", ".storage-guardian-quarantine"})

# System trees that are never modified and skipped during generic home/volume walks.
SYSTEM_SKIP_PREFIXES = (
    "/System",
    "/Library",
    "/Applications",
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/private/etc",
    "/dev",
    "/proc",
    "/sys",
    "/net",
    "/home",
)

SENSITIVE_DIR_NAMES = frozenset(
    {
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".1password",
        "keychains",
        "mail",
        "messages",
        "cookies",
        "safari",
    }
)

SCHEMA_V2_SQL = """
CREATE TABLE IF NOT EXISTS discovery_roots (
    root_id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    category TEXT NOT NULL,
    volume_id TEXT NOT NULL,
    dev INTEGER NOT NULL,
    is_external INTEGER NOT NULL DEFAULT 0,
    priority INTEGER NOT NULL DEFAULT 50,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discovery_cursors (
    root_id TEXT PRIMARY KEY,
    scan_epoch INTEGER NOT NULL DEFAULT 1,
    pending_dirs_json TEXT NOT NULL DEFAULT '[]',
    scanned_files INTEGER NOT NULL DEFAULT 0,
    scanned_dirs INTEGER NOT NULL DEFAULT 0,
    logical_bytes INTEGER NOT NULL DEFAULT 0,
    allocated_bytes INTEGER NOT NULL DEFAULT 0,
    skipped_symlink INTEGER NOT NULL DEFAULT 0,
    skipped_mount INTEGER NOT NULL DEFAULT 0,
    skipped_cloud INTEGER NOT NULL DEFAULT 0,
    skipped_protected INTEGER NOT NULL DEFAULT 0,
    permission_denied INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'idle',
    last_error TEXT NOT NULL DEFAULT '',
    elapsed_ms REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discovery_files (
    file_id TEXT PRIMARY KEY,
    root_id TEXT NOT NULL,
    volume_id TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    relative_path TEXT NOT NULL,
    parent_dir TEXT NOT NULL,
    basename TEXT NOT NULL,
    ext TEXT NOT NULL,
    dev INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    nlink INTEGER NOT NULL DEFAULT 1,
    size INTEGER NOT NULL,
    allocated_bytes INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    atime_ns INTEGER NOT NULL,
    is_cloud_only INTEGER NOT NULL DEFAULT 0,
    is_sparse INTEGER NOT NULL DEFAULT 0,
    is_compressed INTEGER NOT NULL DEFAULT 0,
    partial_hash TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'unknown',
    provenance_agent TEXT NOT NULL DEFAULT '',
    decision_class TEXT NOT NULL DEFAULT 'CLASS_D_PROTECTED_OR_UNKNOWN',
    decision_reason TEXT NOT NULL DEFAULT '',
    scan_epoch INTEGER NOT NULL DEFAULT 1,
    missing INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discovery_dir_stats (
    dir_path TEXT PRIMARY KEY,
    root_id TEXT NOT NULL,
    volume_id TEXT NOT NULL,
    file_count INTEGER NOT NULL DEFAULT 0,
    small_file_count INTEGER NOT NULL DEFAULT 0,
    small_file_bytes INTEGER NOT NULL DEFAULT 0,
    small_doc_count INTEGER NOT NULL DEFAULT 0,
    small_doc_bytes INTEGER NOT NULL DEFAULT 0,
    logical_bytes INTEGER NOT NULL DEFAULT 0,
    allocated_bytes INTEGER NOT NULL DEFAULT 0,
    mtime_ns INTEGER NOT NULL DEFAULT 0,
    has_git_marker INTEGER NOT NULL DEFAULT 0,
    category TEXT NOT NULL DEFAULT 'unknown',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrollment_records (
    enrollment_id TEXT PRIMARY KEY,
    source_kind TEXT NOT NULL,
    target_path TEXT NOT NULL,
    volume_id TEXT NOT NULL,
    category TEXT NOT NULL,
    decision_class TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    retained_copy_path TEXT NOT NULL DEFAULT '',
    retained_copy_sha256 TEXT NOT NULL DEFAULT '',
    regeneration_ref TEXT NOT NULL DEFAULT '',
    identity_json TEXT NOT NULL,
    logical_bytes INTEGER NOT NULL DEFAULT 0,
    allocated_bytes INTEGER NOT NULL DEFAULT 0,
    expected_physical_bytes INTEGER NOT NULL DEFAULT 0,
    regen_cost_score REAL NOT NULL DEFAULT 0.0,
    risk_score REAL NOT NULL DEFAULT 0.0,
    evidence_json TEXT NOT NULL,
    state TEXT NOT NULL,
    keep_reason TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS category_policies (
    category TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    allowed_roots_json TEXT NOT NULL DEFAULT '[]',
    min_stale_hours REAL NOT NULL DEFAULT 24.0,
    require_recovery_copy INTEGER NOT NULL DEFAULT 0,
    max_batch_bytes INTEGER NOT NULL DEFAULT 10737418240,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS volume_targets (
    volume_key TEXT PRIMARY KEY,
    mount_path TEXT NOT NULL,
    is_internal INTEGER NOT NULL DEFAULT 1,
    target_free_bytes INTEGER,
    target_free_percent REAL,
    hysteresis_bytes INTEGER NOT NULL DEFAULT 26843545600,
    paused INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protected_exclusions (
    exclusion_id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS controller_runs (
    run_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    trigger_name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    accounting_json TEXT NOT NULL,
    actions_json TEXT NOT NULL,
    deficit_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_records (
    recovery_id TEXT PRIMARY KEY,
    enrollment_id TEXT NOT NULL,
    original_path TEXT NOT NULL,
    backup_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    restored_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_disc_files_root_epoch ON discovery_files(root_id, missing, scan_epoch);
CREATE INDEX IF NOT EXISTS idx_disc_files_size ON discovery_files(size, missing);
CREATE INDEX IF NOT EXISTS idx_disc_files_sha ON discovery_files(sha256, missing);
CREATE INDEX IF NOT EXISTS idx_disc_files_parent ON discovery_files(parent_dir, missing);
CREATE INDEX IF NOT EXISTS idx_disc_files_decision ON discovery_files(decision_class, category, missing);
CREATE INDEX IF NOT EXISTS idx_disc_dir_small ON discovery_dir_stats(root_id, small_doc_count DESC);
CREATE INDEX IF NOT EXISTS idx_disc_dir_alloc ON discovery_dir_stats(root_id, allocated_bytes DESC);
CREATE INDEX IF NOT EXISTS idx_enroll_state_class ON enrollment_records(state, decision_class, category);
CREATE INDEX IF NOT EXISTS idx_enroll_target ON enrollment_records(target_path, state);
CREATE INDEX IF NOT EXISTS idx_controller_runs_time ON controller_runs(finished_at DESC);
"""

SCHEMA_V21_SQL = """
CREATE TABLE IF NOT EXISTS task_lifecycle (
    task_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    terminal_state TEXT NOT NULL DEFAULT 'ACTIVE',
    resume_checkpoint_ref TEXT NOT NULL DEFAULT '',
    last_event_seq INTEGER NOT NULL DEFAULT 0,
    heartbeat_at REAL NOT NULL DEFAULT 0.0,
    evidence_digest TEXT NOT NULL DEFAULT '',
    policy_rev INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS worktree_binding (
    worktree_id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL,
    worktree_path TEXT NOT NULL UNIQUE,
    main_repo_path TEXT NOT NULL,
    volume_uuid TEXT NOT NULL,
    dev INTEGER NOT NULL,
    ino INTEGER NOT NULL,
    root_relpath TEXT NOT NULL DEFAULT '',
    head_sha TEXT NOT NULL,
    branch TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    generation INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'DISCOVERED',
    retirement_intent INTEGER NOT NULL DEFAULT 0,
    proof_digest TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    manifest_path TEXT NOT NULL DEFAULT '',
    policy_rev INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_reservation (
    reservation_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    generation INTEGER NOT NULL DEFAULT 1,
    volume_uuid TEXT NOT NULL,
    mount_path TEXT NOT NULL DEFAULT '',
    requested_bytes INTEGER NOT NULL,
    margin_bytes INTEGER NOT NULL DEFAULT 0,
    committed_bytes INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'RESERVED',
    expires_at REAL NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cache_lease (
    lease_id TEXT PRIMARY KEY,
    cache_key TEXT NOT NULL,
    cache_path TEXT NOT NULL,
    volume_uuid TEXT NOT NULL,
    task_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    lockfile_sha TEXT NOT NULL DEFAULT '',
    abi_key TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'ACTIVE',
    expires_at REAL NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pressure_sample (
    sample_id TEXT PRIMARY KEY,
    volume_uuid TEXT NOT NULL,
    volume_key TEXT NOT NULL DEFAULT '',
    ts REAL NOT NULL,
    available_bytes INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    attributed_growth INTEGER NOT NULL DEFAULT 0,
    reserved_future_bytes INTEGER NOT NULL DEFAULT 0,
    quality TEXT NOT NULL DEFAULT 'measured'
);

CREATE INDEX IF NOT EXISTS idx_task_lifecycle_state ON task_lifecycle(terminal_state, updated_at);
CREATE INDEX IF NOT EXISTS idx_wt_binding_task_state ON worktree_binding(task_id, state);
CREATE INDEX IF NOT EXISTS idx_wt_binding_state ON worktree_binding(state, updated_at);
CREATE INDEX IF NOT EXISTS idx_res_vol_state ON storage_reservation(volume_uuid, state);
CREATE INDEX IF NOT EXISTS idx_res_task_state ON storage_reservation(task_id, state);
CREATE INDEX IF NOT EXISTS idx_cache_lease_path_state ON cache_lease(cache_path, state);
CREATE INDEX IF NOT EXISTS idx_pressure_sample_vol_ts ON pressure_sample(volume_uuid, ts DESC);
"""

DEFAULT_CATEGORY_POLICIES: dict[str, dict] = {
    "managed_scratch": {
        "mode": "auto_eligible",
        "min_stale_hours": 0.0,
        "require_recovery_copy": 0,
        "max_batch_bytes": 10 * 1024 * 1024 * 1024,
        "collection_mode": "permanent_delete",
        "policy_rev": 1,
    },
    "merged_clean_worktrees": {
        "mode": "review_only",
        "min_stale_hours": 12.0,
        "require_recovery_copy": 0,
        "max_batch_bytes": 64 * 1024 * 1024 * 1024,
        "collection_mode": "disabled",
        "policy_rev": 1,
    },
    "redundant_repos": {
        "mode": "review_only",
        "min_stale_hours": 72.0,
        "require_recovery_copy": 0,
        "max_batch_bytes": 32 * 1024 * 1024 * 1024,
        "collection_mode": "permanent_delete",
        "policy_rev": 1,
    },
    "build_caches": {
        "mode": "review_only",
        "min_stale_hours": 72.0,
        "require_recovery_copy": 0,
        "max_batch_bytes": 32 * 1024 * 1024 * 1024,
        "collection_mode": "disabled",
        "policy_rev": 1,
    },
    "docker_build_cache": {
        "mode": "review_only",
        "min_stale_hours": 24.0,
        "require_recovery_copy": 0,
        "max_batch_bytes": 32 * 1024 * 1024 * 1024,
        "collection_mode": "disabled",
        "policy_rev": 1,
    },
    "colima_profiles": {
        "mode": "review_only",
        "min_stale_hours": 168.0,
        "require_recovery_copy": 0,
        "max_batch_bytes": 64 * 1024 * 1024 * 1024,
        "collection_mode": "permanent_delete",
        "policy_rev": 1,
    },
    "verified_archives": {
        "mode": "review_only",
        "min_stale_hours": 72.0,
        "require_recovery_copy": 1,
        "max_batch_bytes": 16 * 1024 * 1024 * 1024,
        "collection_mode": "recovery_copy_then_delete",
        "policy_rev": 1,
    },
    "verified_duplicates": {
        "mode": "review_only",
        "min_stale_hours": 24.0,
        "require_recovery_copy": 1,
        "max_batch_bytes": 16 * 1024 * 1024 * 1024,
        "collection_mode": "recovery_copy_then_delete",
        "policy_rev": 1,
    },
    "superseded_drafts": {
        "mode": "review_only",
        "min_stale_hours": 48.0,
        "require_recovery_copy": 1,
        "max_batch_bytes": 4 * 1024 * 1024 * 1024,
        "collection_mode": "recovery_copy_then_delete",
        "policy_rev": 1,
    },
    "historical_agent_artifacts": {
        "mode": "review_only",
        "min_stale_hours": 72.0,
        "require_recovery_copy": 1,
        "max_batch_bytes": 16 * 1024 * 1024 * 1024,
        "collection_mode": "recovery_copy_then_delete",
        "policy_rev": 1,
    },
    "agent_session_history": {
        "mode": "protected_archive_only",
        "min_stale_hours": 720.0,
        "require_recovery_copy": 1,
        "max_batch_bytes": 0,
        "collection_mode": "recovery_copy_then_delete",
        "policy_rev": 1,
    },
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _json_dumps(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


_SCHEMA_V2_STATEMENTS: tuple[str, ...] = tuple(
    stmt.strip() for stmt in SCHEMA_V2_SQL.split(";") if stmt.strip()
)
_SCHEMA_V21_STATEMENTS: tuple[str, ...] = tuple(
    stmt.strip() for stmt in SCHEMA_V21_SQL.split(";") if stmt.strip()
)
_VOL_UUID_CACHE: dict[int, str] = {}


def get_darwin_volume_info(path: str) -> dict:
    if sys.platform != "darwin" or not os.path.exists("/usr/sbin/diskutil"):
        return {}
    try:
        result = subprocess.run(
            ["/usr/sbin/diskutil", "info", "-plist", path],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=2.0,
            check=False,
        )
        if result.returncode == 0 and result.stdout:
            info = plistlib.loads(result.stdout)
            if isinstance(info, dict):
                return info
    except (OSError, subprocess.SubprocessError, ValueError, plistlib.InvalidFileException, ExpatError):
        pass
    return {}


def get_volume_uuid(path: str, *, refresh: bool = False) -> str:
    """Resolve persistent OS volume UUID without following leaf symlinks."""
    norm = os.path.normpath(os.path.abspath(path))
    st = os.lstat(norm)
    dev = int(st.st_dev)
    if not refresh and dev in _VOL_UUID_CACHE:
        return _VOL_UUID_CACHE[dev]
    info = get_darwin_volume_info(norm)
    val = str(info.get("VolumeUUID") or info.get("DiskUUID") or "").strip() or f"dev:{dev}"
    _VOL_UUID_CACHE[dev] = val
    return val


def canonical_path_key(path: str) -> str:
    """Case- and Unicode-normalized lexical path key for APFS/Darwin-safe prefix matching."""
    norm = os.path.normpath(os.path.abspath(path)) if os.path.isabs(path) else os.path.normpath(path)
    if sys.platform == "darwin":
        norm = unicodedata.normalize("NFC", norm).lower()
    else:
        norm = os.path.normcase(norm)
    return norm


def _darwin_getpath(fd: int) -> str | None:
    if sys.platform != "darwin":
        return None
    f_getpath = getattr(fcntl, "F_GETPATH", 50)
    try:
        raw = fcntl.fcntl(fd, f_getpath, b"\x00" * 1024)
        out = raw.split(b"\x00", 1)[0].decode("utf-8", errors="surrogateescape")
        return os.path.normpath(out) if out else None
    except OSError:
        return None


def _ancestor_dev_inos(path: str) -> set[tuple[int, int]]:
    """Collect (st_dev, st_ino) for path and its existing ancestors without following leaf symlink."""
    seen: set[tuple[int, int]] = set()
    cur = os.path.normpath(path)
    for _ in range(MAX_SAFE_DEPTH + 4):
        try:
            st = os.lstat(cur)
            seen.add((int(st.st_dev), int(st.st_ino)))
        except OSError:
            pass
        parent = os.path.dirname(cur)
        if not parent or parent == cur:
            break
        cur = parent
    return seen


def path_matches_prefix(path: str, prefix: str) -> bool:
    """APFS case-insensitive & root-safe containment check (lexical + inode ancestor match)."""
    if not path or not prefix:
        return False
    p_key = canonical_path_key(path)
    pre_key = canonical_path_key(prefix)
    if pre_key == "/":
        return p_key.startswith("/")
    if p_key == pre_key or p_key.startswith(pre_key + "/"):
        return True
    # Also resolve /tmp -> /private/tmp, /var -> /private/var, and APFS case aliases via (dev, ino)
    try:
        pst = os.lstat(os.path.normpath(prefix))
        if (int(pst.st_dev), int(pst.st_ino)) in _ancestor_dev_inos(path):
            return True
    except OSError:
        pass
    return False


def ensure_v2_schema(
    conn: sqlite3.Connection, *, db_path: str | None = None,
    migration_backup_path: str | os.PathLike[str] | None = None,
) -> None:
    """Idempotently install additive JUALM 2.0/2.1 tables inside the active SQLite transaction.

    Uses ``conn.execute()`` statement-by-statement instead of ``conn.executescript()``
    so active ``BEGIN IMMEDIATE`` transactions are NEVER implicitly committed.
    Before upgrading an existing pre-v2.1 database with rows, validates
    ``PRAGMA integrity_check`` and writes an atomic 0600 backup copy once.
    An explicit destination must be a normalized physical absolute path in an
    existing private directory owned by this user. The caller must independently
    establish that the parent namespace and its mount remain under its control.
    """
    if db_path is None:
        # Standalone engines may call this without a broker path. On-disk
        # migrations still require a backup; only in-memory databases lack one.
        db_path = next((r[2] for r in conn.execute("PRAGMA database_list") if r[1] == "main" and r[2]), None)
    existing_tables = {
        r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    if db_path and "artifacts" in existing_tables and "task_lifecycle" not in existing_tables:
        parent_fd = None
        stage_fd = None
        stage_name = None
        ro_conn = None
        try:
            dst_st = os.lstat(db_path)
            if not stat.S_ISREG(dst_st.st_mode) or dst_st.st_nlink != 1 or dst_st.st_uid != os.getuid() or dst_st.st_size <= 0:
                raise jualm.JualmError("sqlite_pre_migration_source_invalid")
            chk = conn.execute("PRAGMA integrity_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise jualm.JualmError("sqlite_pre_migration_integrity_check_failed")
            bak_path = db_path + ".pre-v21.bak"
            if migration_backup_path is not None:
                try:
                    bak_path = os.fspath(migration_backup_path)
                except TypeError:
                    raise jualm.JualmError("sqlite_pre_migration_backup_path_invalid") from None
                if (not isinstance(bak_path, str) or not bak_path.startswith("/") or bak_path.startswith("//")
                        or bak_path == "/" or os.path.normpath(bak_path) != bak_path):
                    raise jualm.JualmError("sqlite_pre_migration_backup_path_invalid")
            parent_fd, backup_name = disk._open_parent(bak_path)
            parent = os.fstat(parent_fd)
            if migration_backup_path is not None:
                if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o077:
                    raise jualm.JualmError("sqlite_pre_migration_backup_parent_not_private")
                source_dir = os.stat(os.path.dirname(db_path) or ".")
                source_name = os.path.basename(db_path)
                if os.path.samestat(parent, source_dir) and canonical_path_key(backup_name) in {
                    canonical_path_key(source_name + suffix) for suffix in ("", "-wal", "-shm", "-journal")
                }:
                    raise jualm.JualmError("sqlite_pre_migration_backup_path_is_source")
            uri_src = "file:" + urllib.parse.quote(db_path, safe="/") + "?mode=ro"
            ro_conn = sqlite3.connect(uri_src, uri=True, timeout=5.0)

            def dump_digest(database: sqlite3.Connection) -> str:
                digest = hashlib.sha256()
                for line in database.iterdump():
                    digest.update(line.encode("utf-8"))
                    digest.update(b"\n")
                return digest.hexdigest()

            def check_parent() -> None:
                current_fd, _ = disk._open_parent(bak_path)
                try:
                    current = os.fstat(current_fd)
                    if not os.path.samestat(parent, current) or (
                        migration_backup_path is not None
                        and (current.st_uid != os.getuid() or stat.S_IMODE(current.st_mode) & 0o077)
                    ):
                        raise jualm.JualmError("sqlite_pre_migration_backup_parent_changed")
                finally:
                    os.close(current_fd)

            def entry_stat(name: str) -> os.stat_result:
                return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)

            def backup_uri(name: str, mode: str) -> str:
                check_parent()
                path = os.path.join(os.path.dirname(bak_path), name)
                return "file:" + urllib.parse.quote(path, safe="/") + "?mode=" + mode

            def check_sidecars(name: str) -> None:
                if migration_backup_path is None:
                    return
                for suffix in ("-wal", "-shm", "-journal"):
                    try:
                        entry_stat(name + suffix)
                    except FileNotFoundError:
                        continue
                    raise jualm.JualmError("sqlite_pre_migration_backup_has_sidecar")

            def verify_backup(name: str) -> os.stat_result:
                bst = entry_stat(name)
                if (not stat.S_ISREG(bst.st_mode) or bst.st_nlink != 1 or bst.st_uid != os.getuid()
                        or stat.S_IMODE(bst.st_mode) != 0o600 or bst.st_size <= 0
                        or os.path.samestat(bst, dst_st)):
                    raise jualm.JualmError("sqlite_pre_migration_backup_invalid")
                check_sidecars(name)
                uri = backup_uri(name, "ro")
                # Explicit backups are verified as standalone files. A normal
                # read-only SQLite open can create WAL/SHM for a WAL-mode file.
                if migration_backup_path is not None:
                    uri += "&immutable=1"
                backup = sqlite3.connect(uri, uri=True, timeout=5.0)
                try:
                    check = backup.execute("PRAGMA integrity_check").fetchone()
                    if not check or str(check[0]).lower() != "ok":
                        raise jualm.JualmError("sqlite_pre_migration_backup_integrity_failed")
                    if dump_digest(backup) != dump_digest(ro_conn):
                        raise jualm.JualmError("sqlite_pre_migration_backup_does_not_match_source")
                    check_parent()
                    if not os.path.samestat(bst, entry_stat(name)):
                        raise jualm.JualmError("sqlite_pre_migration_backup_identity_changed")
                finally:
                    backup.close()
                return bst

            try:
                entry_stat(backup_name)
            except FileNotFoundError:
                check_sidecars(backup_name)
                name = backup_name + ".tmp-" + uuid.uuid4().hex
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                stage_fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
                stage_name = name
                os.fchmod(stage_fd, 0o600)
                bconn = sqlite3.connect(backup_uri(name, "rw"), uri=True, timeout=5.0)
                try:
                    check_parent()
                    if not os.path.samestat(os.fstat(stage_fd), entry_stat(name)):
                        raise jualm.JualmError("sqlite_pre_migration_backup_identity_changed")
                    ro_conn.backup(bconn)
                    if migration_backup_path is not None and bconn.execute(
                        "PRAGMA journal_mode=DELETE"
                    ).fetchone()[0] != "delete":
                        raise jualm.JualmError("sqlite_pre_migration_backup_not_standalone")
                finally:
                    bconn.close()
                verify_backup(name)
                if not os.path.samestat(os.fstat(stage_fd), entry_stat(name)):
                    raise jualm.JualmError("sqlite_pre_migration_backup_identity_changed")
                os.fsync(stage_fd)
                # Publish without replacing an existing backup or following a link.
                os.link(name, backup_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd, follow_symlinks=False)
                if not os.path.samestat(os.fstat(stage_fd), entry_stat(name)):
                    raise jualm.JualmError("sqlite_pre_migration_backup_identity_changed")
                os.unlink(name, dir_fd=parent_fd)
                stage_name = None
                executor_platform.sync_directory(parent_fd)
                if not os.path.samestat(os.fstat(stage_fd), entry_stat(backup_name)):
                    raise jualm.JualmError("sqlite_pre_migration_backup_identity_changed")
            verified = verify_backup(backup_name)
            if stage_fd is None:
                # A preceding attempt may have published this backup and
                # failed to sync the directory. Sync the verified inode and
                # its parent before an explicit retry can change the schema.
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(backup_name, flags, dir_fd=parent_fd)
                try:
                    if not os.path.samestat(verified, os.fstat(fd)):
                        raise jualm.JualmError("sqlite_pre_migration_backup_identity_changed")
                    os.fsync(fd)
                    executor_platform.sync_directory(parent_fd)
                    check_parent()
                    if not os.path.samestat(verified, entry_stat(backup_name)):
                        raise jualm.JualmError("sqlite_pre_migration_backup_identity_changed")
                finally:
                    os.close(fd)
        except jualm.JualmError:
            raise
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise jualm.JualmError("sqlite_pre_migration_backup_failed", type(exc).__name__) from exc
        finally:
            if ro_conn is not None:
                ro_conn.close()
            if stage_fd is not None:
                if stage_name is not None:
                    try:
                        if os.path.samestat(os.fstat(stage_fd), entry_stat(stage_name)):
                            os.unlink(stage_name, dir_fd=parent_fd)
                    except OSError:
                        pass
                os.close(stage_fd)
            if parent_fd is not None:
                os.close(parent_fd)

    for stmt in _SCHEMA_V2_STATEMENTS:
        conn.execute(stmt)
    for stmt in _SCHEMA_V21_STATEMENTS:
        conn.execute(stmt)

    cp_cols = {r[1] for r in conn.execute("PRAGMA table_info(category_policies)").fetchall()}
    if "collection_mode" not in cp_cols:
        conn.execute("ALTER TABLE category_policies ADD COLUMN collection_mode TEXT NOT NULL DEFAULT 'permanent_delete'")
        conn.execute(
            "UPDATE category_policies SET collection_mode='disabled' "
            "WHERE category IN ('merged_clean_worktrees','build_caches','docker_build_cache')"
        )
    if "policy_rev" not in cp_cols:
        conn.execute("ALTER TABLE category_policies ADD COLUMN policy_rev INTEGER NOT NULL DEFAULT 1")

    now = _utc_now()
    for cat, cfg in DEFAULT_CATEGORY_POLICIES.items():
        conn.execute(
            "INSERT OR IGNORE INTO category_policies"
            "(category, mode, allowed_roots_json, min_stale_hours, require_recovery_copy, max_batch_bytes, collection_mode, policy_rev, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (
                cat,
                cfg["mode"],
                "[]",
                float(cfg["min_stale_hours"]),
                int(cfg["require_recovery_copy"]),
                int(cfg["max_batch_bytes"]),
                cfg.get("collection_mode", "permanent_delete"),
                int(cfg.get("policy_rev", 1)),
                now,
            ),
        )
        # Ensure existing archival defaults preserve recovery copy collection mode unless owner customized
        if cfg.get("collection_mode") == "recovery_copy_then_delete" and cfg.get("require_recovery_copy"):
            conn.execute(
                "UPDATE category_policies SET collection_mode='recovery_copy_then_delete' "
                "WHERE category=? AND require_recovery_copy=1 AND collection_mode='permanent_delete' AND mode='review_only'",
                (cat,),
            )


def is_cloud_only_or_synced(path: str, st: os.stat_result | None = None) -> tuple[bool, str]:
    """Detect macOS SF_DATALESS cloud placeholders and cloud-synchronized trees.

    Never opens the file (opening a dataless file can trigger cloud hydration).
    """
    norm = os.path.normpath(path)
    base = os.path.basename(norm)
    lower_base = base.lower()
    if lower_base.endswith(".icloud") or (base.startswith(".") and lower_base.endswith(".icloud")):
        return True, "icloud_placeholder"
    if st is not None:
        st_flags = getattr(st, "st_flags", 0)
        if st_flags & SF_DATALESS:
            return True, "darwin_sf_dataless"
    parts = [unicodedata.normalize("NFC", p).lower() for p in norm.split("/") if p]
    for seg in parts:
        if seg in CLOUD_SYNC_SEGMENTS or seg.startswith("onedrive -") or seg.startswith("dropbox ("):
            return True, f"cloud_synced_root:{seg}"
    return False, ""


def is_system_protected_path(path: str) -> bool:
    norm = os.path.normpath(path)
    if norm == "/":
        return True
    for prefix in SYSTEM_SKIP_PREFIXES:
        if path_matches_prefix(norm, prefix):
            return True
    return False


def is_sensitive_directory(name: str, full_path: str) -> bool:
    lower = unicodedata.normalize("NFC", name).lower()
    if lower in SENSITIVE_DIR_NAMES or lower.endswith(".photoslibrary") or lower.endswith(".keychain-db"):
        return True
    low_full = unicodedata.normalize("NFC", full_path).lower()
    for tok in ("/library/keychains", "/library/mail", "/library/messages", "/library/safari", "/library/cookies"):
        if tok in low_full:
            return True
    return False


def _file_id(root_id: str, relative_path: str) -> str:
    return "df_" + hashlib.sha256(f"{root_id}:{relative_path}".encode("utf-8", errors="replace")).hexdigest()[:24]


def _safe_volume_id(path: str) -> tuple[str, int, bool]:
    """Resolve volume_id, st_dev, and is_external without following symlinks on leaf."""
    norm = os.path.normpath(os.path.abspath(path))
    st = os.lstat(norm)
    try:
        root_dev = os.stat("/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/").st_dev
        is_ext = int(st.st_dev) != int(root_dev)
    except OSError:
        is_ext = norm.startswith("/Volumes/")
    try:
        fd = os.open(norm, disk._DIR_FLAGS)
        try:
            obs = executor_platform.observe(fd, norm)
            return f"{obs['fstype']}:{obs['mount_id']}", int(st.st_dev), is_ext
        finally:
            os.close(fd)
    except Exception:
        return f"dev:{st.st_dev}", int(st.st_dev), is_ext


def default_whole_machine_roots(home: str | None = None) -> list[dict]:
    """Return portable owner-authorized discovery roots present on this machine.

    Zero user-specific hardcoded names: discovers standard macOS/POSIX locations
    plus any mounted writable external volumes under ``/Volumes`` dynamically.
    """
    home_dir = os.path.normpath(os.path.abspath(home or os.path.expanduser("~")))
    candidates = [
        (os.path.join(home_dir, "Projects"), "projects", "projects", 95),
        (os.path.join(home_dir, ".ao", "data", "worktrees"), "ao-worktrees", "worktrees", 95),
        (os.path.join(home_dir, "Agentes-Worktrees"), "agentes-worktrees", "worktrees", 90),
        (os.path.join(home_dir, "Documents"), "documents", "documents", 85),
        (os.path.join(home_dir, "Downloads"), "downloads", "downloads", 85),
        (os.path.join(home_dir, "Desktop"), "desktop", "desktop", 60),
        (os.path.join(home_dir, "Library", "Caches"), "library-caches", "caches", 90),
        (os.path.join(home_dir, "Library", "Developer"), "library-developer", "caches", 90),
        (os.path.join(home_dir, ".cache"), "dot-cache", "caches", 85),
        (os.path.join(home_dir, ".npm"), "npm-cache", "caches", 80),
        (os.path.join(home_dir, ".cargo"), "cargo-cache", "caches", 70),
        (os.path.join(home_dir, ".colima"), "colima", "colima", 90),
        (os.path.join(home_dir, ".docker"), "docker", "colima", 75),
        (os.path.join(home_dir, ".gemini"), "gemini-agents", "agent_data", 80),
        (os.path.join(home_dir, ".codex"), "codex-agents", "agent_data", 80),
        (os.path.join(home_dir, ".claude"), "claude-agents", "agent_data", 80),
        (os.path.join(home_dir, ".Trash"), "trash", "trash", 65),
        (os.path.join(home_dir, "Library", "Logs"), "library-logs", "logs", 70),
        (os.path.join(home_dir, "Library", "Application Support"), "app-support", "agent_data", 65),
    ]
    roots = []
    for path, label, category, priority in candidates:
        if os.path.isdir(path) and not os.path.islink(path):
            roots.append(
                {
                    "path": os.path.normpath(path),
                    "label": label,
                    "category": category,
                    "priority": priority,
                    "is_external": False,
                }
            )
    # Dynamically detect mounted external writable volumes under /Volumes (excluding system/recovery)
    vols_dir = "/Volumes"
    if sys.platform == "darwin" and os.path.isdir(vols_dir):
        try:
            home_dev = os.stat(home_dir).st_dev
            for name in sorted(os.listdir(vols_dir)):
                if name.startswith(".") or name in ("Macintosh HD", "Recovery", "Preboot", "VM"):
                    continue
                vpath = os.path.join(vols_dir, name)
                if os.path.islink(vpath) or not os.path.isdir(vpath):
                    continue
                try:
                    vst = os.stat(vpath)
                except OSError:
                    continue
                if vst.st_dev == home_dev:
                    continue
                # Skip tiny read-only disk images / simulators
                try:
                    vfs = os.statvfs(vpath)
                    total_b = vfs.f_blocks * vfs.f_frsize
                    if total_b < 64 * 1024 * 1024 * 1024:  # < 64 GiB (skip simulator DMGs)
                        continue
                except OSError:
                    continue
                # Skip Time Machine backup volumes and read-only mounts
                if os.path.exists(os.path.join(vpath, "Backups.backupdb")) or os.path.exists(os.path.join(vpath, ".MobileBackups")):
                    continue
                if os.access(vpath, os.R_OK | os.W_OK):
                    roots.append(
                        {
                            "path": os.path.normpath(vpath),
                            "label": f"external-{name}",
                            "category": "external_storage",
                            "priority": 40,
                            "is_external": True,
                        }
                    )
        except OSError:
            pass
    return roots


class DiscoveryEngine:
    """Incremental, resumable, bounded whole-machine discovery backed by JualmBroker SQLite."""

    def __init__(self, broker: jualm.JualmBroker):
        self.broker = broker
        with self.broker._tx() as conn:
            ensure_v2_schema(conn, db_path=self.broker.db_path)

    def register_root(
        self,
        path: str,
        *,
        label: str,
        category: str = "custom",
        priority: int = 50,
        is_external: bool | None = None,
    ) -> dict:
        raw = os.fspath(path)
        norm = os.path.normpath(os.path.abspath(raw))
        if not os.path.isdir(norm) or os.path.islink(norm):
            raise jualm.JualmError("discovery_root_must_be_physical_directory", norm)
        if is_system_protected_path(norm):
            raise jualm.JualmError("discovery_root_system_protected", norm)
        vol_id, dev, detected_ext = _safe_volume_id(norm)
        eff_ext = detected_ext if is_external is None else bool(is_external)
        now = _utc_now()
        with self.broker._tx() as conn:
            ensure_v2_schema(conn)
            existing = conn.execute("SELECT * FROM discovery_roots WHERE path=?", (norm,)).fetchone()
            if existing is not None:
                conn.execute(
                    "UPDATE discovery_roots SET label=?, category=?, volume_id=?, dev=?, "
                    "is_external=?, priority=?, enabled=1, updated_at=? WHERE root_id=?",
                    (label, category, vol_id, dev, 1 if eff_ext else 0, int(priority), now, existing["root_id"]),
                )
                return dict(conn.execute("SELECT * FROM discovery_roots WHERE root_id=?", (existing["root_id"],)).fetchone())
            rid = "droot_" + hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
            conn.execute(
                "INSERT INTO discovery_roots(root_id,path,label,category,volume_id,dev,is_external,"
                "priority,enabled,last_completed_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,1,NULL,?,?)",
                (rid, norm, label, category, vol_id, dev, 1 if eff_ext else 0, int(priority), now, now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO discovery_cursors(root_id,scan_epoch,pending_dirs_json,status,updated_at) "
                "VALUES(?,1,'[\"\"]','idle',?)",
                (rid, now),
            )
            return dict(conn.execute("SELECT * FROM discovery_roots WHERE root_id=?", (rid,)).fetchone())

    def ensure_default_roots(self, home: str | None = None) -> list[dict]:
        registered = []
        for spec in default_whole_machine_roots(home):
            try:
                registered.append(
                    self.register_root(
                        spec["path"],
                        label=spec["label"],
                        category=spec["category"],
                        priority=spec["priority"],
                        is_external=spec["is_external"],
                    )
                )
            except (jualm.JualmError, OSError):
                continue
        return registered

    def list_roots(self) -> list[dict]:
        with self.broker._tx() as conn:
            ensure_v2_schema(conn)
            rows = conn.execute(
                "SELECT r.*, c.scan_epoch, c.scanned_files, c.scanned_dirs, c.logical_bytes, "
                "c.allocated_bytes, c.skipped_symlink, c.skipped_mount, c.skipped_cloud, "
                "c.skipped_protected, c.permission_denied, c.status AS cursor_status, "
                "c.pending_dirs_json, c.elapsed_ms, c.updated_at AS cursor_updated_at "
                "FROM discovery_roots r LEFT JOIN discovery_cursors c ON r.root_id=c.root_id "
                "WHERE r.enabled=1 ORDER BY r.is_external ASC, r.priority DESC, r.label ASC"
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                pending = json.loads(d.pop("pending_dirs_json", "[]") or "[]")
                d["pending_dirs_count"] = len(pending)
                out.append(d)
            return out

    def reset_cursor(self, root_id: str) -> dict:
        with self.broker._tx() as conn:
            ensure_v2_schema(conn)
            cur = conn.execute("SELECT scan_epoch FROM discovery_cursors WHERE root_id=?", (root_id,)).fetchone()
            next_epoch = (int(cur["scan_epoch"]) + 1) if cur else 1
            now = _utc_now()
            conn.execute(
                "INSERT INTO discovery_cursors(root_id,scan_epoch,pending_dirs_json,scanned_files,scanned_dirs,"
                "logical_bytes,allocated_bytes,skipped_symlink,skipped_mount,skipped_cloud,skipped_protected,"
                "permission_denied,status,last_error,elapsed_ms,updated_at) "
                "VALUES(?,?,?,0,0,0,0,0,0,0,0,0,'in_progress','',0.0,?) "
                "ON CONFLICT(root_id) DO UPDATE SET scan_epoch=excluded.scan_epoch,"
                "pending_dirs_json='[\"\"]',scanned_files=0,scanned_dirs=0,logical_bytes=0,allocated_bytes=0,"
                "skipped_symlink=0,skipped_mount=0,skipped_cloud=0,skipped_protected=0,permission_denied=0,"
                "status='in_progress',last_error='',elapsed_ms=0.0,updated_at=excluded.updated_at",
                (root_id, next_epoch, '[""]', now),
            )
            return {"root_id": root_id, "scan_epoch": next_epoch, "status": "in_progress"}

    def step_discovery(
        self,
        root_id: str | None = None,
        *,
        max_entries: int = 4000,
        max_seconds: float = 2.5,
        max_dirs: int = 500,
        prioritize_internal: bool = True,
        restart_if_completed: bool = False,
    ) -> dict:
        """Execute one bounded, resumable incremental discovery slice.

        Never hits a monolithic timeout: stops cleanly when ``max_entries``,
        ``max_dirs``, or ``max_seconds`` is reached and persists the exact
        unvisited directory queue in ``discovery_cursors`` for seamless resume.
        """
        started = time.monotonic()
        deadline = started + max(0.05, float(max_seconds))

        # Adaptive load governor: reduce work slice under heavy host CPU contention
        eff_entries = max(1, int(max_entries))
        eff_dirs = max(1, int(max_dirs))
        try:
            load1 = os.getloadavg()[0]
            cpus = os.cpu_count() or 8
            if load1 > cpus * 4:
                eff_entries = min(eff_entries, max(200, eff_entries // 4))
                eff_dirs = min(eff_dirs, max(25, eff_dirs // 4))
        except OSError:
            pass

        with self.broker._tx() as conn:
            ensure_v2_schema(conn)
            if root_id is not None:
                root_row = conn.execute("SELECT * FROM discovery_roots WHERE root_id=? AND enabled=1", (root_id,)).fetchone()
            else:
                order = "r.is_external ASC, " if prioritize_internal else ""
                # Prefer roots currently in_progress, then never completed, then oldest completed
                root_row = conn.execute(
                    f"SELECT r.* FROM discovery_roots r LEFT JOIN discovery_cursors c ON r.root_id=c.root_id "
                    f"WHERE r.enabled=1 ORDER BY "
                    f"CASE WHEN c.status='in_progress' THEN 0 WHEN r.last_completed_at IS NULL THEN 1 ELSE 2 END ASC, "
                    f"{order}r.priority DESC, COALESCE(r.last_completed_at, '') ASC LIMIT 1"
                ).fetchone()
            if root_row is None:
                return {"status": "no_enabled_roots", "scanned_files": 0, "scanned_dirs": 0}
            root = dict(root_row)
            cur_row = conn.execute("SELECT * FROM discovery_cursors WHERE root_id=?", (root["root_id"],)).fetchone()
            exclusions = [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions").fetchall()]

        rid = root["root_id"]
        root_path = root["path"]
        if not os.path.isdir(root_path) or os.path.islink(root_path):
            with self.broker._tx() as conn:
                conn.execute(
                    "UPDATE discovery_cursors SET status='error', last_error='root_unavailable', updated_at=? WHERE root_id=?",
                    (_utc_now(), rid),
                )
            return {"root_id": rid, "path": root_path, "status": "error", "error": "root_unavailable"}

        try:
            root_st = os.lstat(root_path)
            root_dev = int(root_st.st_dev)
        except OSError as exc:
            return {"root_id": rid, "path": root_path, "status": "error", "error": str(exc)}

        if cur_row is None:
            pending: list[str] = [""]
            scan_epoch = 1
            totals = {
                "scanned_files": 0,
                "scanned_dirs": 0,
                "logical_bytes": 0,
                "allocated_bytes": 0,
                "skipped_symlink": 0,
                "skipped_mount": 0,
                "skipped_cloud": 0,
                "skipped_protected": 0,
                "permission_denied": 0,
            }
        else:
            pending = json.loads(cur_row["pending_dirs_json"] or "[]")
            scan_epoch = int(cur_row["scan_epoch"])
            if cur_row["status"] == "completed" and not pending:
                if not restart_if_completed:
                    return {
                        "root_id": rid,
                        "path": root_path,
                        "status": "completed",
                        "scan_epoch": scan_epoch,
                        "scanned_files_delta": 0,
                        "scanned_dirs_delta": 0,
                        "total_scanned_files": int(cur_row["scanned_files"]),
                        "pending_dirs_remaining": 0,
                    }
                self.reset_cursor(rid)
                pending = [""]
                scan_epoch += 1
                totals = {k: 0 for k in (
                    "scanned_files", "scanned_dirs", "logical_bytes", "allocated_bytes",
                    "skipped_symlink", "skipped_mount", "skipped_cloud", "skipped_protected", "permission_denied",
                )}
            elif not pending and cur_row["status"] == "idle":
                pending = [""]
                totals = {k: 0 for k in (
                    "scanned_files", "scanned_dirs", "logical_bytes", "allocated_bytes",
                    "skipped_symlink", "skipped_mount", "skipped_cloud", "skipped_protected", "permission_denied",
                )}
            else:
                totals = {
                    "scanned_files": int(cur_row["scanned_files"]),
                    "scanned_dirs": int(cur_row["scanned_dirs"]),
                    "logical_bytes": int(cur_row["logical_bytes"]),
                    "allocated_bytes": int(cur_row["allocated_bytes"]),
                    "skipped_symlink": int(cur_row["skipped_symlink"]),
                    "skipped_mount": int(cur_row["skipped_mount"]),
                    "skipped_cloud": int(cur_row["skipped_cloud"]),
                    "skipped_protected": int(cur_row["skipped_protected"]),
                    "permission_denied": int(cur_row["permission_denied"]),
                }

        entries_this_slice = 0
        dirs_this_slice = 0
        files_batch: list[tuple] = []
        dir_stats_batch: list[tuple] = []
        budget_hit = False
        now_iso = _utc_now()
        vol_id = root["volume_id"]
        root_category = root["category"]
        pending_q: deque[str] = deque(pending)

        # Anchor root directory via O_NOFOLLOW to prevent ancestor symlink traversal
        try:
            r_pfd, r_leaf = disk._open_parent(root_path)
            try:
                root_fd = os.open(r_leaf, disk._DIR_FLAGS, dir_fd=r_pfd)
            finally:
                os.close(r_pfd)
            rst = os.fstat(root_fd)
            if int(rst.st_dev) != root_dev:
                os.close(root_fd)
                return {"root_id": rid, "status": "error", "error": "root_device_changed"}
        except OSError as exc:
            return {"root_id": rid, "status": "error", "error": str(exc)}

        def _open_rel_dir_nofollow(rel_path: str) -> int:
            if not rel_path:
                return os.dup(root_fd)
            if rel_path.startswith("/") or "\x00" in rel_path:
                raise OSError(errno.ELOOP, "unsafe_rel_dir")
            parts = rel_path.split("/")
            if any(p in ("", ".", "..") for p in parts):
                raise OSError(errno.ELOOP, "unsafe_rel_dir_component")
            cur_fd = os.dup(root_fd)
            try:
                for comp in parts:
                    nxt = os.open(comp, disk._DIR_FLAGS, dir_fd=cur_fd)
                    os.close(cur_fd)
                    cur_fd = nxt
                    cst = os.fstat(cur_fd)
                    if int(cst.st_dev) != root_dev:
                        raise OSError(errno.EXDEV, "mount_boundary_crossed")
                return cur_fd
            except BaseException:
                try:
                    os.close(cur_fd)
                except OSError:
                    pass
                raise

        try:
            while pending_q:
                if time.monotonic() >= deadline or entries_this_slice >= eff_entries or dirs_this_slice >= eff_dirs:
                    budget_hit = True
                    break
                rel_dir = pending_q.popleft()
                depth = 0 if not rel_dir else rel_dir.count("/") + 1
                if depth > MAX_SAFE_DEPTH:
                    totals["skipped_protected"] += 1
                    continue

                full_dir = root_path if not rel_dir else os.path.join(root_path, rel_dir)
                if any(path_matches_prefix(full_dir, ex) for ex in exclusions):
                    totals["skipped_protected"] += 1
                    continue
                cloud_dir, _ = is_cloud_only_or_synced(full_dir)
                if cloud_dir:
                    totals["skipped_cloud"] += 1
                    continue

                try:
                    dfd = _open_rel_dir_nofollow(rel_dir)
                except OSError as exc:
                    if exc.errno in (errno.EACCES, errno.EPERM):
                        totals["permission_denied"] += 1
                    elif exc.errno == errno.EXDEV:
                        totals["skipped_mount"] += 1
                    elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        totals["skipped_symlink"] += 1
                    continue

                dirs_this_slice += 1
                totals["scanned_dirs"] += 1
                dir_file_count = 0
                dir_small_count = 0
                dir_small_bytes = 0
                dir_small_doc_count = 0
                dir_small_doc_bytes = 0
                dir_logical = 0
                dir_allocated = 0
                dir_has_git = 0
                dir_mtime_ns = 0
                scan_succeeded = False

                try:
                    dst = os.fstat(dfd)
                    if int(dst.st_dev) != root_dev:
                        totals["skipped_mount"] += 1
                        continue
                    dir_mtime_ns = int(dst.st_mtime_ns)
                    with os.scandir(dfd) as it:
                        child_dirs: list[str] = []
                        for entry in it:
                            entries_this_slice += 1
                            name = entry.name
                            if name == ".git":
                                dir_has_git = 1
                            if name in SKIP_RAW_DESCENT_NAMES:
                                continue
                            child_rel = name if not rel_dir else f"{rel_dir}/{name}"
                            child_full = os.path.join(full_dir, name)
                            try:
                                est = entry.stat(follow_symlinks=False)
                            except OSError as exc:
                                if exc.errno in (errno.EACCES, errno.EPERM):
                                    totals["permission_denied"] += 1
                                continue
                            if stat.S_ISLNK(est.st_mode):
                                totals["skipped_symlink"] += 1
                                continue
                            if int(est.st_dev) != root_dev:
                                totals["skipped_mount"] += 1
                                continue
                            is_cloud, _ = is_cloud_only_or_synced(child_full, est)
                            if stat.S_ISDIR(est.st_mode):
                                if is_cloud:
                                    totals["skipped_cloud"] += 1
                                    continue
                                if is_sensitive_directory(name, child_full):
                                    totals["skipped_protected"] += 1
                                    continue
                                child_dirs.append(child_rel)
                                continue
                            if not stat.S_ISREG(est.st_mode):
                                continue

                            size = int(est.st_size)
                            alloc = int(getattr(est, "st_blocks", 0) * 512)
                            is_comp = 1 if (getattr(est, "st_flags", 0) & UF_COMPRESSED) else 0
                            is_sparse = 1 if (size > 0 and alloc < size and not is_comp and not is_cloud) else 0
                            ext = Path(name).suffix.lower().lstrip(".")
                            totals["scanned_files"] += 1
                            totals["logical_bytes"] += size
                            totals["allocated_bytes"] += alloc
                            if is_cloud:
                                totals["skipped_cloud"] += 1

                            dir_file_count += 1
                            dir_logical += size
                            dir_allocated += alloc
                            if size < SMALL_FILE_THRESHOLD_BYTES:
                                dir_small_count += 1
                                dir_small_bytes += size
                                if ext in SMALL_DOC_EXTENSIONS:
                                    dir_small_doc_count += 1
                                    dir_small_doc_bytes += size

                            files_batch.append(
                                (
                                    _file_id(rid, child_rel),
                                    rid,
                                    vol_id,
                                    child_full,
                                    child_rel,
                                    full_dir,
                                    name,
                                    ext,
                                    int(est.st_dev),
                                    int(est.st_ino),
                                    int(est.st_nlink),
                                    size,
                                    alloc,
                                    int(est.st_mtime_ns),
                                    int(est.st_ctime_ns),
                                    int(est.st_atime_ns),
                                    1 if is_cloud else 0,
                                    is_sparse,
                                    is_comp,
                                    root_category,
                                    scan_epoch,
                                    now_iso,
                                )
                            )
                        child_dirs.sort()
                        pending_q.extend(child_dirs)
                        scan_succeeded = True
                except OSError as exc:
                    if exc.errno in (errno.EACCES, errno.EPERM):
                        totals["permission_denied"] += 1
                finally:
                    os.close(dfd)

                if scan_succeeded:
                    dir_stats_batch.append(
                        (
                            full_dir,
                            rid,
                            vol_id,
                            dir_file_count,
                            dir_small_count,
                            dir_small_bytes,
                            dir_small_doc_count,
                            dir_small_doc_bytes,
                            dir_logical,
                            dir_allocated,
                            dir_mtime_ns,
                            dir_has_git,
                            root_category,
                            now_iso,
                        )
                    )
        finally:
            os.close(root_fd)

        pending = list(pending_q)
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 3)
        completed = not pending
        next_status = "completed" if completed else "in_progress"

        with self.broker._tx() as conn:
            ensure_v2_schema(conn)
            if files_batch:
                conn.executemany(
                    "INSERT INTO discovery_files("
                    "file_id,root_id,volume_id,path,relative_path,parent_dir,basename,ext,"
                    "dev,inode,nlink,size,allocated_bytes,mtime_ns,ctime_ns,atime_ns,"
                    "is_cloud_only,is_sparse,is_compressed,category,scan_epoch,missing,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?) "
                    "ON CONFLICT(path) DO UPDATE SET "
                    "dev=excluded.dev, inode=excluded.inode, nlink=excluded.nlink, "
                    "size=excluded.size, allocated_bytes=excluded.allocated_bytes, "
                    "mtime_ns=excluded.mtime_ns, ctime_ns=excluded.ctime_ns, atime_ns=excluded.atime_ns, "
                    "is_cloud_only=excluded.is_cloud_only, is_sparse=excluded.is_sparse, "
                    "is_compressed=excluded.is_compressed, scan_epoch=excluded.scan_epoch, "
                    "missing=0, updated_at=excluded.updated_at, "
                    "partial_hash=CASE WHEN discovery_files.size!=excluded.size OR discovery_files.mtime_ns!=excluded.mtime_ns OR discovery_files.inode!=excluded.inode THEN '' ELSE discovery_files.partial_hash END, "
                    "sha256=CASE WHEN discovery_files.size!=excluded.size OR discovery_files.mtime_ns!=excluded.mtime_ns OR discovery_files.inode!=excluded.inode THEN '' ELSE discovery_files.sha256 END",
                    files_batch,
                )
            if dir_stats_batch:
                conn.executemany(
                    "INSERT INTO discovery_dir_stats("
                    "dir_path,root_id,volume_id,file_count,small_file_count,small_file_bytes,"
                    "small_doc_count,small_doc_bytes,logical_bytes,allocated_bytes,mtime_ns,"
                    "has_git_marker,category,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(dir_path) DO UPDATE SET "
                    "file_count=excluded.file_count, small_file_count=excluded.small_file_count, "
                    "small_file_bytes=excluded.small_file_bytes, small_doc_count=excluded.small_doc_count, "
                    "small_doc_bytes=excluded.small_doc_bytes, logical_bytes=excluded.logical_bytes, "
                    "allocated_bytes=excluded.allocated_bytes, mtime_ns=excluded.mtime_ns, "
                    "has_git_marker=excluded.has_git_marker, updated_at=excluded.updated_at",
                    dir_stats_batch,
                )
            if completed:
                conn.execute(
                    "UPDATE discovery_files SET missing=1, updated_at=? WHERE root_id=? AND scan_epoch < ? AND missing=0",
                    (now_iso, rid, scan_epoch),
                )
                conn.execute(
                    "DELETE FROM discovery_dir_stats WHERE root_id=? AND dir_path NOT IN ("
                    "SELECT DISTINCT parent_dir FROM discovery_files WHERE root_id=? AND missing=0)",
                    (rid, rid),
                )
                conn.execute(
                    "UPDATE discovery_roots SET last_completed_at=?, updated_at=? WHERE root_id=?",
                    (now_iso, now_iso, rid),
                )
            conn.execute(
                "INSERT INTO discovery_cursors("
                "root_id,scan_epoch,pending_dirs_json,scanned_files,scanned_dirs,"
                "logical_bytes,allocated_bytes,skipped_symlink,skipped_mount,skipped_cloud,"
                "skipped_protected,permission_denied,status,last_error,elapsed_ms,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'',?,?) "
                "ON CONFLICT(root_id) DO UPDATE SET "
                "scan_epoch=excluded.scan_epoch, pending_dirs_json=excluded.pending_dirs_json, "
                "scanned_files=excluded.scanned_files, scanned_dirs=excluded.scanned_dirs, "
                "logical_bytes=excluded.logical_bytes, allocated_bytes=excluded.allocated_bytes, "
                "skipped_symlink=excluded.skipped_symlink, skipped_mount=excluded.skipped_mount, "
                "skipped_cloud=excluded.skipped_cloud, skipped_protected=excluded.skipped_protected, "
                "permission_denied=excluded.permission_denied, status=excluded.status, "
                "last_error='', elapsed_ms=discovery_cursors.elapsed_ms+excluded.elapsed_ms, updated_at=excluded.updated_at",
                (
                    rid,
                    scan_epoch,
                    _json_dumps(pending),
                    totals["scanned_files"],
                    totals["scanned_dirs"],
                    totals["logical_bytes"],
                    totals["allocated_bytes"],
                    totals["skipped_symlink"],
                    totals["skipped_mount"],
                    totals["skipped_cloud"],
                    totals["skipped_protected"],
                    totals["permission_denied"],
                    next_status,
                    elapsed_ms,
                    now_iso,
                ),
            )

        return {
            "root_id": rid,
            "path": root_path,
            "category": root_category,
            "scan_epoch": scan_epoch,
            "status": next_status,
            "budget_hit": budget_hit,
            "scanned_files_delta": len(files_batch),
            "scanned_dirs_delta": dirs_this_slice,
            "total_scanned_files": totals["scanned_files"],
            "total_scanned_dirs": totals["scanned_dirs"],
            "logical_bytes": totals["logical_bytes"],
            "allocated_bytes": totals["allocated_bytes"],
            "pending_dirs_remaining": len(pending),
            "coverage": {
                "complete": completed,
                "skipped_symlink": totals["skipped_symlink"],
                "skipped_mount": totals["skipped_mount"],
                "skipped_cloud": totals["skipped_cloud"],
                "skipped_protected": totals["skipped_protected"],
                "permission_denied": totals["permission_denied"],
            },
            "elapsed_ms": elapsed_ms,
        }

    def ingest_mac_brain_index(self, brain_db_path: str, *, max_rows: int = 20000) -> dict:
        """Read-only reuse of File Room Mac Brain SQLite index to avoid duplicate walks."""
        db_norm = os.path.normpath(os.path.abspath(brain_db_path))
        try:
            pfd, leaf = disk._open_parent(db_norm)
            try:
                dst = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
            finally:
                os.close(pfd)
        except OSError:
            return {"status": "not_found", "ingested": 0}
        if not stat.S_ISREG(dst.st_mode) or dst.st_uid != os.getuid():
            return {"status": "unowned_or_non_regular", "ingested": 0}
        ingested = 0
        skipped = 0
        uri_path = urllib.parse.quote(db_norm, safe="/")
        try:
            bconn = sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True, timeout=3.0)
            bconn.execute("PRAGMA query_only = ON")
            bconn.row_factory = sqlite3.Row
        except sqlite3.Error as exc:
            return {"status": "unreadable", "error": str(exc), "ingested": 0}
        try:
            tables = {r[0] for r in bconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "node" not in tables or "locator_alias" not in tables:
                return {"status": "incompatible_schema", "ingested": 0}
            rows = bconn.execute(
                "SELECT n.id, n.kind, n.ext, n.mtime, n.metadata_json, l.path, l.volume_key "
                "FROM node n JOIN locator_alias l ON n.id=l.node_id "
                "WHERE l.state='active' AND n.kind IN ('file','media','archive') LIMIT ?",
                (int(max_rows),),
            ).fetchall()
        except sqlite3.Error as exc:
            return {"status": "query_failed", "error": str(exc), "ingested": 0}
        finally:
            bconn.close()

        with self.broker._tx() as conn:
            ensure_v2_schema(conn)
            exclusions = [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions").fetchall()]

        batch = []
        now_iso = _utc_now()
        my_uid = os.getuid()
        for r in rows:
            fpath = r["path"]
            if (
                not isinstance(fpath, str)
                or not fpath
                or "\x00" in fpath
                or any(ord(c) < 32 for c in fpath)
                or not os.path.isabs(fpath)
                or any(seg in ("..", ".") for seg in fpath.split("/"))
                or is_system_protected_path(fpath)
            ):
                skipped += 1
                continue
            fnorm = os.path.normpath(fpath)
            if any(path_matches_prefix(fnorm, ex) for ex in exclusions):
                skipped += 1
                continue
            if any(is_sensitive_directory(seg, fnorm) for seg in fnorm.split("/") if seg):
                skipped += 1
                continue
            try:
                st = os.lstat(fnorm)
            except OSError:
                skipped += 1
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != my_uid:
                skipped += 1
                continue
            is_cloud, _ = is_cloud_only_or_synced(fnorm, st)
            size = int(st.st_size)
            alloc = int(getattr(st, "st_blocks", 0) * 512)
            is_comp = 1 if (getattr(st, "st_flags", 0) & UF_COMPRESSED) else 0
            is_sparse = 1 if (size > 0 and alloc < size and not is_comp and not is_cloud) else 0
            parent = os.path.dirname(fpath)
            base = os.path.basename(fpath)
            ext = (r["ext"] or Path(base).suffix.lstrip(".")).lower()
            batch.append(
                (
                    _file_id("mac_brain", fpath),
                    "mac_brain",
                    r["volume_key"] or f"dev:{st.st_dev}",
                    fpath,
                    fpath.lstrip("/"),
                    parent,
                    base,
                    ext,
                    int(st.st_dev),
                    int(st.st_ino),
                    int(st.st_nlink),
                    size,
                    alloc,
                    int(st.st_mtime_ns),
                    int(st.st_ctime_ns),
                    int(st.st_atime_ns),
                    1 if is_cloud else 0,
                    is_sparse,
                    is_comp,
                    "mac_brain_index",
                    1,
                    now_iso,
                )
            )
            ingested += 1

        if batch:
            with self.broker._tx() as conn:
                ensure_v2_schema(conn)
                conn.executemany(
                    "INSERT INTO discovery_files("
                    "file_id,root_id,volume_id,path,relative_path,parent_dir,basename,ext,"
                    "dev,inode,nlink,size,allocated_bytes,mtime_ns,ctime_ns,atime_ns,"
                    "is_cloud_only,is_sparse,is_compressed,category,scan_epoch,missing,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?) "
                    "ON CONFLICT(path) DO NOTHING",
                    batch,
                )
        return {"status": "ingested", "ingested": ingested, "skipped": skipped}

    def coverage_summary(self) -> dict:
        roots = self.list_roots()
        with self.broker._tx() as conn:
            ensure_v2_schema(conn)
            file_tot = conn.execute(
                "SELECT COUNT(*) AS files, COALESCE(SUM(size),0) AS logical_bytes, "
                "COALESCE(SUM(allocated_bytes),0) AS allocated_bytes, "
                "SUM(CASE WHEN is_cloud_only=1 THEN 1 ELSE 0 END) AS cloud_files, "
                "SUM(CASE WHEN size < ? THEN 1 ELSE 0 END) AS small_files "
                "FROM discovery_files WHERE missing=0",
                (SMALL_FILE_THRESHOLD_BYTES,),
            ).fetchone()
            small_clusters = conn.execute(
                "SELECT dir_path, root_id, small_doc_count, small_doc_bytes, file_count, allocated_bytes "
                "FROM discovery_dir_stats WHERE small_doc_count >= 25 "
                "ORDER BY small_doc_bytes DESC, small_doc_count DESC LIMIT 50"
            ).fetchall()
        return {
            "schema": "jualm.discovery-coverage.v2",
            "roots_count": len(roots),
            "roots_completed": sum(1 for r in roots if r.get("cursor_status") == "completed"),
            "roots_in_progress": sum(1 for r in roots if r.get("cursor_status") == "in_progress"),
            "indexed_files": int(file_tot["files"] or 0),
            "indexed_small_files": int(file_tot["small_files"] or 0),
            "indexed_cloud_files": int(file_tot["cloud_files"] or 0),
            "logical_bytes_discovered": int(file_tot["logical_bytes"] or 0),
            "allocated_bytes_discovered": int(file_tot["allocated_bytes"] or 0),
            "small_file_clusters": [dict(c) for c in small_clusters],
            "roots": roots,
        }
