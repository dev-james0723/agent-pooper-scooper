"""JUALM 2.0 Layers 3 & 4 + Section 5: Artifact Intelligence, Redundancy,
Supersession Analysis, Four-Class Decision Engine, and Legacy Enrollment Broker.

Core invariants:
  * Deterministic metadata and cryptographic fingerprints come FIRST.
  * Local lexical/structural similarity is a DISCOVERY SIGNAL ONLY — never
    deletion authority.
  * Document supersession requires 100% verifiable preservation of unique
    substantive content + zero cross-file references before classifying as
    CLASS_B_VERIFIED_REDUNDANT. Any unique content -> CLASS_D (Preserve).
  * LegacyEnrollmentBroker is completely separate from read-only
    ``cleanup_classifier.py``: it verifies provenance, retained copy or
    regeneration proof, inactivity, category policy, and O_NOFOLLOW identity
    before authorizing deterministic collection.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import time
import uuid

from . import disk, executor_platform, jualm, jualm_discovery, planner

CLASS_A = "CLASS_A_VERIFIED_DISPOSABLE"
CLASS_B = "CLASS_B_VERIFIED_REDUNDANT"
CLASS_C = "CLASS_C_PROBABLE_REDUNDANT"
CLASS_D = "CLASS_D_PROTECTED_OR_UNKNOWN"

DECISION_CLASSES = (CLASS_A, CLASS_B, CLASS_C, CLASS_D)

SENSITIVE_EXACT_NAMES = frozenset(
    {
        ".env",
        ".envrc",
        ".env.local",
        ".env.production",
        ".env.development",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "credentials",
        "credentials.json",
        "secrets.json",
        "token.json",
        ".git-credentials",
        ".vault-token",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "keychain.db",
        "login.keychain-db",
        ".pgpass",
        "kubeconfig",
    }
)

SENSITIVE_EXTENSIONS = frozenset(
    {"pem", "key", "p8", "p12", "pfx", "jks", "keystore", "ovpn", "mobileprovision", "cer", "crt", "kdbx", "keychain", "gpg", "kbx", "asc"}
)

PROTECTED_DB_AND_MODEL_EXTENSIONS = frozenset(
    {
        "sqlite",
        "sqlite3",
        "db",
        "wal",
        "shm",
        "realm",
        "duckdb",
        "ldb",
        "parquet",
        "lance",
        "gguf",
        "safetensors",
        "ckpt",
        "onnx",
        "mlmodelc",
        "mlpackage",
        "pt",
        "pth",
        "h5",
        "hdf5",
        "tflite",
    }
)

CANONICAL_SPEC_PATTERNS = (
    re.compile(r"(?i)^adr[-_ ]?\d+"),
    re.compile(r"(?i)(?:^|[-_ ])(prd|pld|architecture|engineering[-_ ]spec|security|license|readme|changelog)\b"),
    re.compile(r"(?i)(?:release[-_ ]evidence|rollback|acceptance[-_ ]ledger|postmortem|runbook)"),
)

VERSIONED_DRAFT_RE = re.compile(
    r"^(?P<stem>.+?)(?:[-_. ](?:draft|wip|v\d+(?:\.\d+)*|rev\d+|copy|old|bak|tmp|temp|iter\d+|attempt\d+))+(?P<ext>\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)

FINAL_CANONICAL_RE = re.compile(
    r"^(?P<stem>.+?)(?:[-_. ](?:final|canonical|approved|published|release|spec|v\d+(?:\.\d+)*))(?P<ext>\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)

TEXT_ANALYZABLE_EXTENSIONS = frozenset(
    {"md", "markdown", "txt", "json", "jsonl", "html", "htm", "xml", "yaml", "yml", "csv", "log"}
)

BACKUP_MARKER_RE = re.compile(r"(?i)(?:backup|bak|archive|recovery|snapshot|export|vault|golden|migration[-_ ]backup)")

AGENT_PROVENANCE_HINTS: tuple[tuple[str, str], ...] = (
    (".gemini/antigravity", "antigravity"),
    ("/antigravity/", "antigravity"),
    (".gemini/", "gemini"),
    (".codex/", "codex"),
    (".claude/", "claude"),
    ("/.ao/", "ao"),
    ("/grok", "grok"),
    ("/jualm-scratch/", "jualm_scratch"),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _json_dumps(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _has_malicious_filename(path: str) -> tuple[bool, str]:
    if not isinstance(path, str) or not path or "\x00" in path:
        return True, "nul_or_empty_path"
    if any(ord(c) < 32 for c in path):
        return True, "control_char_in_path"
    if not os.path.isabs(path):
        return True, "non_absolute_path"
    parts = path.split("/")
    if any(p in ("..", ".") for p in parts):
        return True, "path_traversal_component"
    return False, ""


def hard_deny_check(path: str, *, protected_exclusions: list[str] | tuple[str, ...] = ()) -> tuple[bool, str]:
    """Deterministic hard-deny guard that NEVER weakens under disk pressure."""
    bad, bad_reason = _has_malicious_filename(path)
    if bad:
        return True, f"malicious_path:{bad_reason}"
    norm = os.path.normpath(path)
    if jualm_discovery.is_system_protected_path(norm):
        return True, "system_protected_tree"
    cloud, cloud_reason = jualm_discovery.is_cloud_only_or_synced(norm)
    if cloud:
        return True, f"cloud_protected:{cloud_reason}"
    for excl in protected_exclusions:
        if jualm_discovery.path_matches_prefix(norm, excl):
            return True, "owner_protected_exclusion"

    lower_full = norm.lower()
    parts = [p.lower() for p in norm.split("/") if p]
    base = os.path.basename(norm)
    low_base = base.lower()
    ext = Path(base).suffix.lower().lstrip(".")

    for seg in parts:
        if seg in jualm_discovery.SENSITIVE_DIR_NAMES or seg.endswith(".photoslibrary"):
            return True, f"sensitive_directory:{seg}"
    if (
        low_base in SENSITIVE_EXACT_NAMES
        or low_base.startswith(".env")
        or low_base.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"))
        or ext in SENSITIVE_EXTENSIONS
    ):
        return True, "credential_or_key_protected"
    if ext in PROTECTED_DB_AND_MODEL_EXTENSIONS or low_base.endswith(("-wal", "-shm", "-journal")):
        return True, f"database_or_model_protected:{ext or 'sqlite_sidecar'}"

    # Hard-protect agent conversation transcripts and memory systems
    for protected_tok in (
        "/.codex/sessions/",
        "/.claude/projects/",
        "/.gemini/antigravity/conversations/",
        "/shared-brain/",
        "/obsidian vault/",
        "/thread_history_",
    ):
        if protected_tok in lower_full:
            return True, "protected_memory_or_transcript"

    # Protect canonical engineering specs, ADRs, PRDs, release/rollback evidence
    explicit_draft_word = bool(re.search(r"(?i)(?:^|[-_. ])(draft|wip|tmp|temp|copy)(?:[-_. ]|$)", base))
    for pat in CANONICAL_SPEC_PATTERNS:
        if pat.search(base):
            if not explicit_draft_word:
                return True, "canonical_spec_or_release_evidence"
    if any(seg in ("rollback", "release-evidence", "cleanup-recovery", "recovery") for seg in parts):
        return True, "rollback_or_recovery_evidence"

    return False, ""


def infer_provenance(path: str, basename: str | None = None) -> dict:
    """Deterministic local provenance inference from path structure and artifact type."""
    norm = os.path.normpath(path)
    low = norm.lower()
    base = basename or os.path.basename(norm)
    ext = Path(base).suffix.lower().lstrip(".")
    agent = "unknown"
    for marker, name in AGENT_PROVENANCE_HINTS:
        if marker in low:
            agent = name
            break

    artifact_kind = "generic_file"
    if ext in ("zip", "tar", "gz", "tgz", "bz2", "xz", "7z"):
        artifact_kind = "archive"
    elif ext in ("dmg", "pkg"):
        artifact_kind = "installer"
    elif ext in ("log",):
        artifact_kind = "log"
    elif ext in ("png", "jpg", "jpeg", "webp", "gif"):
        artifact_kind = "screenshot_or_image"
    elif ext in ("mp4", "mov", "webm", "mkv"):
        artifact_kind = "video_capture"
    elif ext in ("sql", "dump"):
        artifact_kind = "database_export"
    elif ext in ("md", "markdown", "txt", "html", "htm", "pdf"):
        artifact_kind = "document"
    elif ext in ("json", "jsonl", "yaml", "yml", "xml", "csv"):
        artifact_kind = "structured_data"
    elif ext in ("py", "sh", "js", "ts", "swift", "rs", "go"):
        artifact_kind = "script_or_source"

    is_intermediate_hint = any(
        tok in low
        for tok in ("/tmp/", "/temp/", "/scratch/", "/jualm-scratch/", "/.next/", "/.build/", "/deriveddata/", "/captures/", "/screenshots/", "/test-results/", "/playwright-report/")
    ) or bool(VERSIONED_DRAFT_RE.match(base))

    is_backup_hint = bool(BACKUP_MARKER_RE.search(norm))
    return {
        "agent": agent,
        "artifact_kind": artifact_kind,
        "ext": ext,
        "is_intermediate_hint": is_intermediate_hint,
        "is_backup_hint": is_backup_hint,
        "auto_generated_likely": agent != "unknown" or is_intermediate_hint,
    }


def _open_regular_nofollow(path: str) -> tuple[int, os.stat_result]:
    parent_fd, leaf = disk._open_parent(path)
    try:
        # Stat BEFORE open so macOS FileProvider/iCloud SF_DATALESS placeholders are NEVER hydrated!
        pre = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(pre.st_mode) or pre.st_uid != os.getuid():
            raise jualm.JualmError("not_owned_regular_file")
        if getattr(pre, "st_flags", 0) & jualm_discovery.SF_DATALESS:
            raise jualm.JualmError("cloud_dataless_file_refused")
        fd = os.open(leaf, jualm._FILE_FLAGS, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.getuid()
            or (st.st_dev, st.st_ino) != (pre.st_dev, pre.st_ino)
        ):
            os.close(fd)
            raise jualm.JualmError("not_owned_regular_file")
        if getattr(st, "st_flags", 0) & jualm_discovery.SF_DATALESS:
            os.close(fd)
            raise jualm.JualmError("cloud_dataless_file_refused")
        return fd, st
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def compute_partial_hash(path: str, chunk_size: int = 65536) -> str:
    """Fast 64 KiB head + 64 KiB tail fingerprint via O_NOFOLLOW without hydrating cloud files."""
    cloud, _ = jualm_discovery.is_cloud_only_or_synced(path)
    if cloud:
        raise jualm.JualmError("cloud_file_hash_refused")
    fd, st = _open_regular_nofollow(path)
    try:
        h = hashlib.sha256()
        h.update(str(st.st_size).encode("ascii") + b":")
        head = os.read(fd, chunk_size)
        h.update(head)
        if st.st_size > chunk_size:
            os.lseek(fd, max(0, st.st_size - chunk_size), os.SEEK_SET)
            h.update(os.read(fd, chunk_size))
        return h.hexdigest()
    finally:
        os.close(fd)


def compute_full_sha256(path: str, max_bytes: int = 2 * 1024 * 1024 * 1024, *,
                        deadline_monotonic: float | None = None) -> tuple[str, os.stat_result]:
    """Cryptographic SHA-256 hash via O_NOFOLLOW with bounded size and cloud-file protection."""
    cloud, _ = jualm_discovery.is_cloud_only_or_synced(path)
    if cloud:
        raise jualm.JualmError("cloud_file_hash_refused")
    fd, st = _open_regular_nofollow(path)
    try:
        if st.st_size > max_bytes:
            raise jualm.JualmError("file_exceeds_hash_bound")
        if deadline_monotonic is None:
            digest, _ = jualm._sha256_fd(fd, max_bytes=max_bytes)
        else:
            hasher = hashlib.sha256()
            consumed = 0
            while True:
                if time.monotonic() >= deadline_monotonic:
                    raise jualm.JualmError("hash_deadline_exceeded")
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                consumed += len(chunk)
                if consumed > max_bytes:
                    raise jualm.JualmError("file_exceeds_hash_bound")
                hasher.update(chunk)
            current = os.fstat(fd)
            if (current.st_size, current.st_mtime_ns, current.st_ctime_ns) != (st.st_size, st.st_mtime_ns, st.st_ctime_ns):
                raise jualm.JualmError("file_changed_during_hash")
            digest = hasher.hexdigest()
        return digest, st
    finally:
        os.close(fd)


def verified_managed_disposable_proof(
    broker: jualm.JualmBroker, conn: sqlite3.Connection, path: str, *,
    deadline_monotonic: float | None = None,
    reservation_op_id: str | None = None,
) -> tuple[dict | None, str]:
    """Read-only L1 provenance verification under the caller's broker fence.

    A path name, age, or caller-provided source kind cannot enroll native data.
    Only an identity-bound producer record with a current disposable checkpoint
    can prove CLASS_A. Native cache adapters remain responsible for their grants.
    """
    norm = os.path.normpath(os.path.abspath(path))
    roots = conn.execute(
        "SELECT * FROM roots WHERE paused=0 AND ac_owned=0 AND canary_verified=1"
    ).fetchall()
    for root in roots:
        if not jualm_discovery.path_matches_prefix(norm, root["path"]):
            continue
        root_fd = None
        try:
            root_fd, root_st = jualm._open_root_nofollow(root["path"])
            if (root_st.st_dev, root_st.st_ino, root_st.st_uid) != (
                root["dev"], root["ino"], root["owner_uid"],
            ):
                return None, "managed_root_identity_changed"
            mount = executor_platform.observe(root_fd, root["path"])
            if f"{mount['fstype']}:{mount['mount_id']}" != root["volume_id"]:
                return None, "managed_root_mount_identity_changed"
            rel = os.path.relpath(norm, root["path"])
            art_row = conn.execute(
                "SELECT * FROM artifacts WHERE root_id=? AND relative_path=?",
                (root["root_id"], rel),
            ).fetchone()
            if art_row is None:
                return None, "managed_artifact_provenance_missing"
            art = dict(art_row)
            if art["role"] not in jualm.DISPOSABLE_ROLES or art["pinned"]:
                return None, "managed_artifact_role_or_pin_protected"
            own_reservation = False
            if reservation_op_id is not None and art["state"] == "RESERVED":
                operation = conn.execute("SELECT * FROM ops WHERE op_id=?", (reservation_op_id,)).fetchone()
                own_reservation = bool(
                    operation is not None and operation["state"] == "intent"
                    and operation["action"] == "enrollment_unlink"
                    and operation["artifact_id"] == art["artifact_id"]
                    and operation["expected_version"] == art["version"]
                    and operation["expected_generation"] == art["generation"]
                )
            if art["state"] not in ("SEALED", "ELIGIBLE", "WAITING_REFS") and not own_reservation:
                return None, "managed_artifact_not_sealed"
            if art["sealed_at"] is None or not art["checkpoint_verified"]:
                return None, "managed_checkpoint_unverified"
            if not art["producer_id"] or art["producer_id"].startswith("auto:unknown"):
                return None, "managed_producer_unknown"
            sess = conn.execute(
                "SELECT * FROM sessions WHERE session_id=?", (art["session_id"],)
            ).fetchone()
            if (sess is None or sess["status"] not in ("active", "ended")
                    or sess["generation"] != art["generation"]
                    or sess["root_id"] != root["root_id"]
                    or sess["task_id"] != art["task_id"]):
                return None, "managed_session_resumable_or_generation_changed"
            if broker._has_open_claims(conn, art["artifact_id"]):
                return None, "managed_artifact_has_open_claims"
            if conn.execute(
                "SELECT 1 FROM ops WHERE artifact_id=? AND state IN ('intent','unknown','native_intent','native_unknown') AND op_id!=?",
                (art["artifact_id"], reservation_op_id if own_reservation else ""),
            ).fetchone():
                return None, "managed_artifact_has_pending_operation"
            before_hash = os.lstat(norm)
            if (not stat.S_ISREG(before_hash.st_mode) or before_hash.st_uid != os.getuid()
                    or before_hash.st_nlink != 1 or before_hash.st_dev != root_st.st_dev
                    or (before_hash.st_dev, before_hash.st_ino, before_hash.st_size,
                        before_hash.st_mtime_ns, before_hash.st_ctime_ns) !=
                       (art["dev"], art["inode"], art["size"], art["mtime_ns"], art["ctime_ns"])):
                return None, "managed_artifact_identity_changed"
            digest, current = compute_full_sha256(norm, max_bytes=int(art["size"]), deadline_monotonic=deadline_monotonic)
            if (current.st_dev, current.st_ino, current.st_size,
                    current.st_mtime_ns, current.st_ctime_ns) != (
                art["dev"], art["inode"], art["size"], art["mtime_ns"], art["ctime_ns"],
            ) or current.st_nlink != 1 or current.st_dev != root_st.st_dev:
                return None, "managed_artifact_identity_changed"
            if not art["sha256"] or digest != art["sha256"]:
                return None, "managed_artifact_digest_changed"
            # This is producer-attested regeneration provenance already recorded
            # by L1, never the freeform regeneration_ref passed to enrollment.
            if str(art["regeneration_ref"] or "").strip():
                return art, ""
            copy_digest = art["verified_copy_digest"]
            if copy_digest and copy_digest == digest:
                copies = conn.execute(
                    "SELECT a.*, r.path AS root_path FROM artifacts a JOIN roots r "
                    "ON r.root_id=a.root_id WHERE a.sha256=? "
                    "AND a.role IN ('canonical','evidence') "
                    "AND a.state NOT IN ('VERIFIED_REMOVED','QUARANTINED')",
                    (copy_digest,),
                ).fetchall()
                for kept in copies:
                    kept_path = os.path.join(kept["root_path"], kept["relative_path"])
                    try:
                        kept_before = os.lstat(kept_path)
                        if kept_before.st_size != current.st_size or (kept_before.st_dev, kept_before.st_ino) == (current.st_dev, current.st_ino):
                            continue
                        kept_sha, kept_st = compute_full_sha256(kept_path, max_bytes=current.st_size, deadline_monotonic=deadline_monotonic)
                    except (OSError, jualm.JualmError):
                        continue
                    if (kept_sha == digest and
                            (kept_st.st_dev, kept_st.st_ino) != (current.st_dev, current.st_ino)):
                        return art, ""
            return None, "managed_regeneration_or_retained_copy_unverified"
        except (OSError, ValueError, jualm.JualmError):
            return None, "managed_provenance_unverifiable"
        finally:
            if root_fd is not None:
                os.close(root_fd)
    return None, "managed_artifact_provenance_missing"


def _canonical_rank(row: dict, protected_exclusions: list[str]) -> tuple:
    """Lower tuple = MORE canonical (preferred to KEEP)."""
    path = row["path"]
    low = path.lower()
    base = os.path.basename(path)
    is_hard_deny, _ = hard_deny_check(path, protected_exclusions=protected_exclusions)
    is_scratch = any(tok in low for tok in ("/jualm-scratch/", "/scratch/", "/tmp/", "/downloads/", "/caches/", "/.cache/"))
    is_draft = bool(VERSIONED_DRAFT_RE.match(base)) or ("copy" in base.lower())
    is_final = bool(FINAL_CANONICAL_RE.match(base))
    depth = path.count("/")
    return (
        0 if is_hard_deny else 1,
        1 if is_scratch else 0,
        1 if is_draft else 0,
        0 if is_final else 1,
        depth,
        int(row.get("mtime_ns", 0)),
        path,
    )


def _extract_substantive_units(text: str) -> tuple[set[str], set[str]]:
    """Extract normalized substantive lines/facts and 3-word token shingles from a document."""
    units: set[str] = set()
    tokens: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Strip pure markdown decorators / version headers that naturally change between draft & final
        if re.fullmatch(r"[-=*_#`~]{3,}", line):
            continue
        if re.match(r"(?i)^(?:version|draft|status|updated|date)\s*[:=]", line):
            continue
        # Normalize whitespace and markdown list/heading punctuation for comparison
        norm = re.sub(r"^[#>*\-+\d.)\s]+", "", line)
        norm = re.sub(r"\s+", " ", norm).strip().lower()
        if len(norm) >= 3 or any(ord(ch) > 127 or ch.isdigit() for ch in norm):
            units.add(norm)
        words = re.findall(r"[a-z0-9_./:-]{2,}|[\u4e00-\u9fff]+", norm)
        tokens.extend(words)
    shingles = {" ".join(tokens[i : i + 3]) for i in range(max(0, len(tokens) - 2))}
    if not shingles and tokens:
        shingles = set(tokens)
    return units, shingles


def analyze_document_supersession(
    older_path: str,
    newer_path: str,
    *,
    reference_search_dirs: list[str] | tuple[str, ...] = (),
    max_text_bytes: int = 2 * 1024 * 1024,
) -> dict:
    """Strictly evaluate whether ``newer_path`` genuinely supersedes ``older_path``.

    Rules (AT04 & AT05):
      1. Similarity alone NEVER authorizes cleanup.
      2. Every substantive content unit in ``older_path`` must be verifiably
         preserved in ``newer_path`` (100% coverage) — otherwise CLASS_D (Preserve).
      3. No other file in ``reference_search_dirs`` may reference ``older_path``'s
         basename or stem — otherwise CLASS_D (Preserve).
      4. ``older_path`` must clearly be a draft/versioned intermediate (not a
         canonical spec/deliverable) unless identical SHA-256 duplicate.
    """
    for p in (older_path, newer_path):
        bad, reason = _has_malicious_filename(p)
        if bad:
            return {"decision_class": CLASS_D, "reason": f"invalid_path:{reason}", "superseded": False}
    try:
        fd_old, st_old = _open_regular_nofollow(older_path)
        try:
            if st_old.st_size == 0 or st_old.st_size > max_text_bytes:
                return {"decision_class": CLASS_D, "reason": "empty_or_oversized_older", "superseded": False}
            raw_old = os.read(fd_old, max_text_bytes + 1)
        finally:
            os.close(fd_old)
        fd_new, st_new = _open_regular_nofollow(newer_path)
        try:
            if st_new.st_size == 0 or st_new.st_size > max_text_bytes:
                return {"decision_class": CLASS_D, "reason": "empty_or_oversized_newer", "superseded": False}
            raw_new = os.read(fd_new, max_text_bytes + 1)
        finally:
            os.close(fd_new)
    except (OSError, jualm.JualmError) as exc:
        return {"decision_class": CLASS_D, "reason": f"read_failed:{exc}", "superseded": False}

    if b"\x00" in raw_old or b"\x00" in raw_new:
        return {"decision_class": CLASS_D, "reason": "binary_content_not_text_supersession", "superseded": False}
    try:
        text_old = raw_old.decode("utf-8")
        text_new = raw_new.decode("utf-8")
    except UnicodeDecodeError:
        return {"decision_class": CLASS_D, "reason": "non_utf8_content", "superseded": False}

    sha_old = hashlib.sha256(raw_old).hexdigest()
    sha_new = hashlib.sha256(raw_new).hexdigest()
    old_units, old_shingles = _extract_substantive_units(text_old)
    new_units, new_shingles = _extract_substantive_units(text_new)
    new_norm_full = re.sub(r"\s+", " ", text_new).lower()

    union = old_shingles | new_shingles
    jaccard = round(len(old_shingles & new_shingles) / len(union), 4) if union else 0.0

    # Check exact preservation of EVERY substantive unit from older_path in newer_path
    missing_units = []
    for u in sorted(old_units):
        if u not in new_units and u not in new_norm_full:
            missing_units.append(u)
    preserved_count = len(old_units) - len(missing_units)
    coverage = round(preserved_count / len(old_units), 4) if old_units else 0.0

    # Cross-project reference scan (fail-closed on truncation, O_NOFOLLOW + SF_DATALESS safe)
    old_base = os.path.basename(older_path)
    old_stem = Path(old_base).stem
    refs_found: list[str] = []
    search_roots = list(reference_search_dirs) or [os.path.dirname(older_path)]
    checked = 0
    scan_truncated = False
    for sdir in search_roots:
        if not os.path.isdir(sdir) or os.path.islink(sdir):
            continue
        for dirpath, dirnames, filenames in os.walk(sdir, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in jualm_discovery.SKIP_RAW_DESCENT_NAMES]
            for fn in filenames:
                if checked >= 500:
                    scan_truncated = True
                    break
                fp = os.path.normpath(os.path.join(dirpath, fn))
                if fp in (os.path.normpath(older_path), os.path.normpath(newer_path)):
                    continue
                if Path(fn).suffix.lower().lstrip(".") not in TEXT_ANALYZABLE_EXTENSIONS | {"py", "swift", "ts", "js", "sh"}:
                    continue
                checked += 1
                try:
                    rfd, rst = _open_regular_nofollow(fp)
                    try:
                        if rst.st_size > 512 * 1024:
                            continue
                        raw_ref = os.read(rfd, 512 * 1024)
                    finally:
                        os.close(rfd)
                    txt = raw_ref.decode("utf-8", errors="ignore")
                    if old_base in txt or (len(old_stem) >= 4 and re.search(rf"(?<!\w){re.escape(old_stem)}(?!\w)", txt)):
                        refs_found.append(fp)
                except (OSError, jualm.JualmError):
                    continue
            if scan_truncated:
                break
        if scan_truncated:
            break

    # Evaluate strict eligibility
    old_is_draft = bool(VERSIONED_DRAFT_RE.match(old_base))
    if refs_found:
        decision = CLASS_D
        reason = f"referenced_by_{len(refs_found)}_files"
    elif scan_truncated:
        decision = CLASS_D
        reason = "reference_scan_incomplete"
    elif not old_units:
        decision = CLASS_D
        reason = "insufficient_substantive_content_to_prove"
    elif missing_units:
        # AT04: High similarity with missing unique facts MUST be preserved as CLASS_D!
        decision = CLASS_D
        reason = f"unique_content_not_preserved:{len(missing_units)}_units_missing"
    elif sha_old == sha_new:
        decision = CLASS_B
        reason = "exact_content_identical_to_canonical"
    elif old_is_draft and coverage == 1.0:
        decision = CLASS_B
        reason = "verified_superseded_all_unique_content_preserved"
    elif coverage == 1.0 and jaccard >= 0.7:
        decision = CLASS_C
        reason = "probable_supersession_requires_name_or_policy_review"
    else:
        decision = CLASS_D
        reason = "independent_document_preserved"

    return {
        "older_path": older_path,
        "newer_path": newer_path,
        "older_sha256": sha_old,
        "newer_sha256": sha_new,
        "similarity_signal": jaccard,
        "substantive_units_total": len(old_units),
        "substantive_units_preserved": preserved_count,
        "missing_units_count": len(missing_units),
        "missing_units_sample": missing_units[:3],
        "preservation_coverage": coverage,
        "external_references": refs_found[:10],
        "older_is_versioned_draft": old_is_draft,
        "decision_class": decision,
        "reason": reason,
        "superseded": decision == CLASS_B,
    }


def compute_directory_merkle(dir_path: str, *, max_files: int = 2000) -> dict | None:
    """Deterministic Merkle digest of a directory's regular files for directory-level duplicate detection."""
    norm = os.path.normpath(os.path.abspath(dir_path))
    if not os.path.isdir(norm) or os.path.islink(norm):
        return None
    entries: list[tuple[str, int, str]] = []
    total_bytes = 0
    for dp, dns, fns in os.walk(norm, followlinks=False):
        dns[:] = sorted(d for d in dns if d not in jualm_discovery.SKIP_RAW_DESCENT_NAMES)
        for fn in sorted(fns):
            fp = os.path.join(dp, fn)
            rel = os.path.relpath(fp, norm)
            try:
                lst = os.lstat(fp)
            except OSError:
                return None
            if stat.S_ISLNK(lst.st_mode):
                return None
            if not stat.S_ISREG(lst.st_mode):
                continue
            if len(entries) >= max_files:
                return None
            try:
                sha, _ = compute_full_sha256(fp, max_bytes=256 * 1024 * 1024)
            except (jualm.JualmError, OSError):
                return None
            entries.append((rel, int(lst.st_size), sha))
            total_bytes += int(lst.st_size)
    if not entries:
        return None
    h = hashlib.sha256()
    for rel, sz, sha in sorted(entries):
        h.update(f"{rel}\0{sz}\0{sha}\n".encode("utf-8"))
    return {"dir_path": norm, "file_count": len(entries), "logical_bytes": total_bytes, "merkle_sha256": h.hexdigest()}


class RedundancyAndIntelligenceEngine:
    """L3/L4 engine: provenance, small-file clusters, exact SHA-256 duplicates,
    directory Merkle duplicates, and versioned document supersession."""

    def __init__(self, broker: jualm.JualmBroker):
        self.broker = broker
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)

    def _protected_exclusions(self, conn: sqlite3.Connection) -> list[str]:
        return [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions").fetchall()]

    def find_exact_duplicates(
        self,
        *,
        min_size_bytes: int = 1,
        max_hash_files: int = 2000,
        root_id: str | None = None,
    ) -> dict:
        """Identify exact byte-identical files across different names/paths (AT03).

        Uses size-bucket -> 64 KiB partial hash -> full SHA-256 to minimize I/O.
        """
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            exclusions = self._protected_exclusions(conn)
            where = "WHERE missing=0 AND is_cloud_only=0 AND size >= ?"
            params: list[object] = [max(1, int(min_size_bytes))]
            if root_id:
                where += " AND root_id=?"
                params.append(root_id)
            size_buckets = conn.execute(
                f"SELECT size, COUNT(*) AS c FROM discovery_files {where} GROUP BY size HAVING c > 1 ORDER BY (size * c) DESC LIMIT 500",
                tuple(params),
            ).fetchall()
            candidate_rows = []
            for sb in size_buckets:
                rows = conn.execute(
                    f"SELECT * FROM discovery_files {where} AND size=?",
                    (*params, sb["size"]),
                ).fetchall()
                candidate_rows.extend(dict(r) for r in rows)
                if len(candidate_rows) >= max_hash_files:
                    break

        hashed_count = 0
        partial_groups: dict[tuple[int, str], list[dict]] = defaultdict(list)
        partial_updates: list[tuple[str, str]] = []
        for row in candidate_rows[:max_hash_files]:
            # Never open or hash hard-denied files (credentials, DBs, models, exclusions)
            is_hd, _ = hard_deny_check(row["path"], protected_exclusions=exclusions)
            if is_hd:
                continue
            ph = row.get("partial_hash") or ""
            if not ph:
                try:
                    ph = compute_partial_hash(row["path"])
                    partial_updates.append((ph, row["file_id"]))
                    hashed_count += 1
                except (jualm.JualmError, OSError):
                    continue
            partial_groups[(int(row["size"]), ph)].append(row)

        full_groups: dict[str, list[dict]] = defaultdict(list)
        sha_updates: list[tuple[str, str]] = []
        for (_sz, _ph), items in partial_groups.items():
            if len(items) < 2:
                continue
            for row in items:
                sha = row.get("sha256") or ""
                if not sha:
                    try:
                        sha, _ = compute_full_sha256(row["path"])
                        sha_updates.append((sha, row["file_id"]))
                        hashed_count += 1
                    except (jualm.JualmError, OSError):
                        continue
                row["sha256"] = sha
                full_groups[sha].append(row)

        if partial_updates or sha_updates:
            with self.broker._tx() as conn:
                if partial_updates:
                    conn.executemany("UPDATE discovery_files SET partial_hash=? WHERE file_id=?", partial_updates)
                if sha_updates:
                    conn.executemany("UPDATE discovery_files SET sha256=? WHERE file_id=?", sha_updates)

        duplicate_sets = []
        redundant_logical = 0
        redundant_allocated = 0
        for sha, members in full_groups.items():
            # Deduplicate hardlinks (same dev+inode are NOT independent copies!)
            unique_inodes: dict[tuple[int, int], dict] = {}
            for m in members:
                unique_inodes.setdefault((int(m["dev"]), int(m["inode"])), m)
            distinct = list(unique_inodes.values())
            if len(distinct) < 2:
                continue
            ranked = sorted(distinct, key=lambda r: _canonical_rank(r, exclusions))
            canonical = ranked[0]
            redundants = []
            for dup in ranked[1:]:
                denied, deny_reason = hard_deny_check(dup["path"], protected_exclusions=exclusions)
                if denied or int(dup.get("nlink", 1)) != 1:
                    decision = CLASS_D
                    reason = deny_reason if denied else "hardlink_shared_inode"
                else:
                    decision = CLASS_B
                    reason = "exact_sha256_duplicate_of_verified_canonical"
                    redundant_logical += int(dup["size"])
                    redundant_allocated += int(dup["allocated_bytes"])
                redundants.append(
                    {
                        "file_id": dup["file_id"],
                        "path": dup["path"],
                        "basename": dup["basename"],
                        "size": int(dup["size"]),
                        "allocated_bytes": int(dup["allocated_bytes"]),
                        "decision_class": decision,
                        "reason": reason,
                    }
                )
            duplicate_sets.append(
                {
                    "sha256": sha,
                    "size": int(canonical["size"]),
                    "canonical_path": canonical["path"],
                    "canonical_file_id": canonical["file_id"],
                    "redundant_copies": redundants,
                }
            )

        duplicate_sets.sort(key=lambda d: -sum(r["allocated_bytes"] for r in d["redundant_copies"]))
        return {
            "schema": "jualm.duplicates.v2",
            "hashed_count": hashed_count,
            "duplicate_groups_count": len(duplicate_sets),
            "redundant_logical_bytes": redundant_logical,
            "redundant_allocated_bytes": redundant_allocated,
            "groups": duplicate_sets[:200],
        }

    def find_superseded_documents(self, *, root_id: str | None = None, max_families: int = 200) -> dict:
        """Discover versioned document families and run strict supersession verification (AT04, AT05)."""
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            exclusions = self._protected_exclusions(conn)
            where = "WHERE missing=0 AND is_cloud_only=0 AND ext IN ('md','markdown','txt','json','html','xml','yaml','yml')"
            params: tuple = ()
            if root_id:
                where += " AND root_id=?"
                params = (root_id,)
            rows = [dict(r) for r in conn.execute(f"SELECT * FROM discovery_files {where} LIMIT 20000", params).fetchall()]

        by_dir: dict[str, list[dict]] = defaultdict(list)
        for r in rows:
            by_dir[r["parent_dir"]].append(r)

        results = []
        for parent_dir, files in by_dir.items():
            if len(files) < 2 or len(results) >= max_families:
                continue
            drafts = []
            canonicals = []
            for f in files:
                m_draft = VERSIONED_DRAFT_RE.match(f["basename"])
                if m_draft:
                    drafts.append((m_draft.group("stem").lower(), m_draft.group("ext").lower(), f))
                else:
                    m_fin = FINAL_CANONICAL_RE.match(f["basename"])
                    stem = m_fin.group("stem").lower() if m_fin else Path(f["basename"]).stem.lower()
                    ext = Path(f["basename"]).suffix.lower()
                    canonicals.append((stem, ext, f))

            # Also handle draft-v1.md -> draft-v2.md -> final-spec.md in same directory
            for d_stem, d_ext, df in drafts:
                denied, _ = hard_deny_check(df["path"], protected_exclusions=exclusions)
                if denied:
                    continue
                # Match canonical with same stem/ext or any final/spec doc in same folder
                matched_canons = [cf for c_stem, c_ext, cf in canonicals if c_ext == d_ext and (c_stem == d_stem or d_stem in c_stem or c_stem in d_stem or "final" in cf["basename"].lower())]
                if not matched_canons:
                    # Try highest-version draft in same stem family
                    peer_drafts = [pf for p_stem, p_ext, pf in drafts if p_stem == d_stem and p_ext == d_ext and pf["path"] != df["path"] and pf["basename"] > df["basename"]]
                    if peer_drafts:
                        matched_canons = [sorted(peer_drafts, key=lambda x: x["basename"])[-1]]
                if not matched_canons:
                    continue
                target_canon = sorted(matched_canons, key=lambda x: _canonical_rank(x, exclusions))[0]
                verdict = analyze_document_supersession(
                    df["path"],
                    target_canon["path"],
                    reference_search_dirs=[parent_dir],
                )
                verdict["logical_bytes"] = int(df["size"])
                verdict["allocated_bytes"] = int(df["allocated_bytes"])
                results.append(verdict)
                if len(results) >= max_families:
                    break

        return {
            "schema": "jualm.supersession.v2",
            "evaluated": len(results),
            "verified_superseded": sum(1 for r in results if r["decision_class"] == CLASS_B),
            "probable_review": sum(1 for r in results if r["decision_class"] == CLASS_C),
            "preserved_unique": sum(1 for r in results if r["decision_class"] == CLASS_D),
            "assessments": results,
        }

    def find_small_file_clusters(self, *, min_files: int = 25, root_id: str | None = None) -> dict:
        """Identify directories accumulating large counts of small MD/JSON/TXT/HTML/log files (AT02)."""
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            where = "WHERE small_doc_count >= ?"
            params: list[object] = [max(1, int(min_files))]
            if root_id:
                where += " AND root_id=?"
                params.append(root_id)
            rows = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM discovery_dir_stats {where} ORDER BY small_doc_bytes DESC, small_doc_count DESC LIMIT 200",
                    tuple(params),
                ).fetchall()
            ]
        return {
            "schema": "jualm.small-file-clusters.v2",
            "clusters_count": len(rows),
            "total_small_doc_files": sum(int(r["small_doc_count"]) for r in rows),
            "total_small_doc_bytes": sum(int(r["small_doc_bytes"]) for r in rows),
            "clusters": rows,
        }


class LegacyEnrollmentBroker:
    """Section 5 Trusted Legacy Artifact Enrollment Broker.

    Converts provably disposable or provably redundant historical artifacts
    (including read-only ``cleanup_classifier`` candidates and L1
    ``unobserved_unregistered`` items) into versioned, audited, collectible
    records without ever weakening safety gates or enabling vendored mutations.
    """

    def __init__(self, broker: jualm.JualmBroker):
        self.broker = broker
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)

    def _get_category_policy(self, conn: sqlite3.Connection, category: str) -> dict:
        row = conn.execute("SELECT * FROM category_policies WHERE category=?", (category,)).fetchone()
        default_cm = (
            "permanent_delete"
            if category in ("managed_scratch", "merged_clean_worktrees", "redundant_repos", "build_caches", "docker_build_cache", "colima_profiles")
            else "recovery_copy_then_delete"
        )
        if row is None:
            return {
                "category": category,
                "mode": "review_only",
                "allowed_roots": [],
                "min_stale_hours": 72.0,
                "require_recovery_copy": 1 if default_cm == "recovery_copy_then_delete" else 0,
                "max_batch_bytes": 0,
                "collection_mode": default_cm,
                "policy_rev": 1,
            }
        d = dict(row)
        d["allowed_roots"] = json.loads(d.pop("allowed_roots_json", "[]") or "[]")
        d["collection_mode"] = d.get("collection_mode") or default_cm
        d["policy_rev"] = int(d.get("policy_rev") or 1)
        return d

    def _write_all(self, fd: int, data: bytes) -> None:
        view = memoryview(data)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("short_write_zero")
            total += written

    def _is_volume_paused(self, conn: sqlite3.Connection, target_dev: int | None) -> bool:
        if target_dev is None:
            return False
        for row in conn.execute("SELECT mount_path, paused FROM volume_targets WHERE paused=1").fetchall():
            try:
                if int(os.stat(row["mount_path"]).st_dev) == int(target_dev):
                    return True
            except OSError:
                continue
        return False

    def _is_in_active_managed_root(self, conn: sqlite3.Connection, norm: str) -> bool:
        for row in conn.execute("SELECT path FROM roots WHERE paused=0 AND ac_owned=0 AND canary_verified=1").fetchall():
            if jualm_discovery.path_matches_prefix(norm, row["path"]):
                return True
        return False

    def _has_active_l1_claim_or_pin(self, conn: sqlite3.Connection, norm: str) -> bool:
        for r in conn.execute("SELECT root_id, path FROM roots").fetchall():
            rpath = r["path"]
            if not jualm_discovery.path_matches_prefix(norm, rpath):
                continue
            try:
                rel = os.path.relpath(norm, rpath)
            except ValueError:
                continue
            art = conn.execute(
                "SELECT artifact_id, pinned, state FROM artifacts WHERE root_id=? AND relative_path=? AND state!='VERIFIED_REMOVED'",
                (r["root_id"], rel),
            ).fetchone()
            if art is None:
                continue
            if art["pinned"] or art["state"] in ("WRITING", "RESERVED"):
                return True
            aid = art["artifact_id"]
            # Fail closed: both active and expired leases require explicit owner/holder release.
            if conn.execute("SELECT 1 FROM leases WHERE artifact_id=? AND state IN ('active','expired')", (aid,)).fetchone():
                return True
            if conn.execute("SELECT 1 FROM refs WHERE artifact_id=? AND state='open'", (aid,)).fetchone():
                return True
        return False

    def _is_path_open_by_process(self, path: str, *, own_fd: int | None = None) -> bool:
        """Retain ordinary readers/writers too; flock alone is only cooperative.

        During collection exclude only our exact held descriptor, never our
        entire PID. Unknown, incomplete or failed process inspection retains.
        """
        if own_fd is None:
            try:
                fd, _ = _open_regular_nofollow(path)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
            except (OSError, jualm.JualmError):
                return True
        lsof = shutil.which("lsof")
        if lsof is None:
            return True
        try:
            result = subprocess.run(
                [lsof, "-nP", "-Fpf", "--", path],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=8.0, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return True
        if result.returncode == 1 and not result.stdout.strip() and not result.stderr.strip():
            return False
        if result.returncode != 0 or result.stderr.strip():
            return True
        pid = None
        seen_fd = False
        for line in result.stdout.splitlines():
            if line.startswith("p") and line[1:].isdigit():
                pid = int(line[1:])
            elif line.startswith("f"):
                seen_fd = True
                if not (pid == os.getpid() and own_fd is not None and line[1:] == str(own_fd)):
                    return True
            else:
                return True
        return not seen_fd

    def _in_category_scope(self, conn: sqlite3.Connection, path: str, category: str, policy: dict) -> bool:
        """Discovery registration is observation, never a deletion grant."""
        roots = policy.get("allowed_roots") or []
        managed = self._is_in_active_managed_root(conn, path)
        if category == "managed_scratch" and not managed:
            return False
        if not roots:
            return category == "managed_scratch" and managed
        try:
            target_device = os.lstat(path).st_dev
            for root in roots:
                if not isinstance(root, str) or not os.path.isabs(root):
                    continue
                if not jualm_discovery.path_matches_prefix(path, root):
                    continue
                root_fd, root_st = jualm._open_root_nofollow(root)
                os.close(root_fd)
                if root_st.st_dev == target_device:
                    return True
        except (OSError, ValueError, jualm.JualmError):
            return False
        return False

    def _archive_proof(self, path: str, evidence: dict, policy: dict, exclusions: list[str]) -> dict:
        """Evidence supplies a location only; archive members must match now."""
        from . import jualm_adapters

        adapter = jualm_adapters.ArchiveInstallerAdapter
        evaluated = adapter.evaluate_archive(
            path, stale_hours=float(policy.get("min_stale_hours", 72.0)),
            protected_exclusions=exclusions,
        )
        if evaluated.get("decision_class") == CLASS_B:
            return evaluated
        preserved = evidence.get("verified_preserved_path")
        if (not isinstance(preserved, str) or not os.path.isabs(preserved)
                or BACKUP_MARKER_RE.search(path)
                or hard_deny_check(path, protected_exclusions=exclusions)[0]):
            return evaluated
        low = path.lower()
        if low.endswith(".zip"):
            ok, reason = adapter._verify_zip_extracted(path, preserved)
        elif low.endswith((".tar.gz", ".tgz", ".tar")):
            ok, reason = adapter._verify_tar_extracted(path, preserved)
        else:
            return evaluated
        return {
            "decision_class": CLASS_B if ok else CLASS_D,
            "reason": reason,
            "verified_preserved_path": preserved if ok else "",
        }

    def enroll_file(
        self,
        *,
        source_kind: str,
        target_path: str,
        category: str,
        decision_class: str,
        retained_copy_path: str = "",
        retained_copy_sha256: str = "",
        regeneration_ref: str = "",
        evidence: dict | None = None,
        regen_cost_score: float = 0.0,
        risk_score: float = 0.1,
    ) -> dict:
        """Execute steps 1–7 of the 10-step Legacy Artifact Enrollment pipeline."""
        if decision_class not in DECISION_CLASSES:
            raise jualm.JualmError("invalid_decision_class", decision_class)
        norm = os.path.normpath(os.path.abspath(target_path))
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            exclusions = [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions").fetchall()]
            pol = self._get_category_policy(conn, category)
            in_managed_root = self._is_in_active_managed_root(conn, norm)
            has_l1_claim = self._has_active_l1_claim_or_pin(conn, norm)

        provenance = infer_provenance(norm)
        denied, deny_reason = hard_deny_check(norm, protected_exclusions=exclusions)
        now_iso = _utc_now()
        now_ts = time.time()

        if not denied and has_l1_claim:
            denied = True
            deny_reason = "active_l1_lease_ref_or_pin"

        # Verify physical file identity (O_NOFOLLOW, regular, owned, single link, non-cloud)
        try:
            fd, st = _open_regular_nofollow(norm)
            try:
                if st.st_nlink != 1:
                    denied = True
                    deny_reason = "hardlink_nlink_gt_1"
                target_sha, _ = jualm._sha256_fd(fd, max_bytes=2 * 1024 * 1024 * 1024)
            finally:
                os.close(fd)
        except (OSError, jualm.JualmError) as exc:
            denied = True
            deny_reason = f"identity_unverifiable:{exc}"
            st = None
            target_sha = ""

        # Step 4: Independently verify preservation / disposability proof inside the broker!
        verified_retained_sha = ""
        verified_archive = None
        if not denied and decision_class == CLASS_A:
            with self.broker._tx() as conn:
                managed_proof, proof_reason = verified_managed_disposable_proof(self.broker, conn, norm)
            if managed_proof is None:
                denied = True
                deny_reason = proof_reason

        if not denied and decision_class == CLASS_B:
            if source_kind == "superseded_draft" or category == "superseded_drafts":
                if not retained_copy_path:
                    denied = True
                    deny_reason = "superseded_draft_requires_canonical_path"
                else:
                    rc_norm = os.path.normpath(os.path.abspath(retained_copy_path))
                    sup = analyze_document_supersession(norm, rc_norm, reference_search_dirs=[os.path.dirname(norm)])
                    if sup["decision_class"] != CLASS_B:
                        denied = True
                        deny_reason = f"supersession_not_proven:{sup['reason']}"
                    else:
                        verified_retained_sha = sup["newer_sha256"]
            elif source_kind == "archive" or category == "verified_archives":
                verified_archive = self._archive_proof(norm, evidence or {}, pol, exclusions)
                if verified_archive.get("decision_class") != CLASS_B:
                    denied = True
                    deny_reason = f"archive_not_verified:{verified_archive.get('reason', 'unknown')}"
                else:
                    verified_retained_sha = target_sha
            elif retained_copy_path:
                rc_norm = os.path.normpath(os.path.abspath(retained_copy_path))
                if jualm_discovery.canonical_path_key(rc_norm) == jualm_discovery.canonical_path_key(norm):
                    denied = True
                    deny_reason = "retained_copy_same_as_target"
                else:
                    try:
                        rc_sha, rc_st = compute_full_sha256(rc_norm)
                        if st is not None and (rc_st.st_dev, rc_st.st_ino) == (st.st_dev, st.st_ino):
                            denied = True
                            deny_reason = "retained_copy_same_inode_hardlink"
                        elif rc_sha != target_sha:
                            denied = True
                            deny_reason = "retained_copy_content_sha256_mismatch"
                        elif retained_copy_sha256 and rc_sha != retained_copy_sha256:
                            denied = True
                            deny_reason = "retained_copy_digest_mismatch"
                        else:
                            verified_retained_sha = rc_sha
                    except (OSError, jualm.JualmError):
                        denied = True
                        deny_reason = "retained_copy_unverifiable"
            else:
                denied = True
                deny_reason = "class_b_requires_verified_retained_copy"

        # Step 5: Verify inactivity (staleness + no active flock)
        if not denied and st is not None:
            age_hours = max(0.0, (now_ts - st.st_mtime) / 3600.0)
            if age_hours < float(pol.get("min_stale_hours", 24.0)):
                denied = True
                deny_reason = f"below_min_stale_hours:{age_hours:.1f}h<{pol.get('min_stale_hours')}h"
            elif self._is_path_open_by_process(norm):
                denied = True
                deny_reason = "active_process_lock"

        # Step 6: Scope needs an owner grant; discovery alone grants no deletion.
        with self.broker._tx() as conn:
            in_allowed_root = self._in_category_scope(conn, norm, category, pol)
        policy_mode = pol.get("mode", "review_only")

        if denied:
            final_class = CLASS_D
            state = "PROTECTED"
            keep_reason = deny_reason
        elif decision_class in (CLASS_A, CLASS_B) and policy_mode == "auto_eligible" and in_allowed_root:
            final_class = decision_class
            state = "VERIFIED_ELIGIBLE"
            keep_reason = ""
        elif decision_class in (CLASS_A, CLASS_B, CLASS_C):
            final_class = decision_class
            state = "REVIEW_QUEUE"
            keep_reason = "policy_review_only" if policy_mode != "auto_eligible" else "outside_category_allowed_roots"
        else:
            final_class = CLASS_D
            state = "PROTECTED"
            keep_reason = "unknown_or_unique"

        vol_id = f"dev:{st.st_dev}" if st is not None else "unknown"
        logical_b = int(st.st_size) if st is not None else 0
        alloc_b = int(getattr(st, "st_blocks", 0) * 512) if st is not None else 0
        identity = (
            {
                "dev": int(st.st_dev),
                "inode": int(st.st_ino),
                "nlink": int(st.st_nlink),
                "size": logical_b,
                "mtime_ns": int(st.st_mtime_ns),
                "ctime_ns": int(st.st_ctime_ns),
                "sha256": target_sha,
            }
            if st is not None
            else {}
        )
        eid = "enr_" + hashlib.sha256(f"{source_kind}:{norm}:{category}".encode("utf-8")).hexdigest()[:20]
        ev_doc = dict(evidence or {})
        if verified_archive is not None:
            ev_doc["verified_preserved_path"] = verified_archive.get("verified_preserved_path", "")
            ev_doc["archive_verification_reason"] = verified_archive.get("reason", "")
        ev_doc.update(
            {
                "verified_at": now_iso,
                "policy_mode": policy_mode,
                "in_allowed_root": in_allowed_root,
                "retained_copy_verified_sha256": verified_retained_sha,
            }
        )

        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            conn.execute(
                "INSERT INTO enrollment_records("
                "enrollment_id,source_kind,target_path,volume_id,category,decision_class,policy_id,"
                "provenance_json,retained_copy_path,retained_copy_sha256,regeneration_ref,identity_json,"
                "logical_bytes,allocated_bytes,expected_physical_bytes,regen_cost_score,risk_score,"
                "evidence_json,state,keep_reason,version,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?) "
                "ON CONFLICT(enrollment_id) DO UPDATE SET "
                "decision_class=excluded.decision_class, retained_copy_path=excluded.retained_copy_path, "
                "retained_copy_sha256=excluded.retained_copy_sha256, regeneration_ref=excluded.regeneration_ref, "
                "identity_json=excluded.identity_json, logical_bytes=excluded.logical_bytes, "
                "allocated_bytes=excluded.allocated_bytes, expected_physical_bytes=excluded.expected_physical_bytes, "
                "evidence_json=excluded.evidence_json, state=excluded.state, keep_reason=excluded.keep_reason, "
                "version=enrollment_records.version+1, updated_at=excluded.updated_at",
                (
                    eid,
                    source_kind,
                    norm,
                    vol_id,
                    category,
                    final_class,
                    f"cat:{category}:{policy_mode}",
                    _json_dumps(provenance),
                    retained_copy_path,
                    verified_retained_sha or retained_copy_sha256,
                    regeneration_ref,
                    _json_dumps(identity),
                    logical_b,
                    alloc_b,
                    alloc_b,
                    float(regen_cost_score),
                    float(risk_score),
                    _json_dumps(ev_doc),
                    state,
                    keep_reason,
                    now_iso,
                    now_iso,
                ),
            )
            return dict(conn.execute("SELECT * FROM enrollment_records WHERE enrollment_id=?", (eid,)).fetchone())

    def _preservation_blocker(self, conn: sqlite3.Connection, rec: dict, policy: dict, exclusions: list[str]) -> str:
        """Re-prove preservation at collection, including already-enrolled data."""
        path = rec["target_path"]
        if rec["decision_class"] == CLASS_A:
            proof, reason = verified_managed_disposable_proof(self.broker, conn, path)
            return reason if proof is None else ""
        if rec["decision_class"] != CLASS_B:
            return "unverified_decision_class"
        if rec["source_kind"] == "archive" or rec["category"] == "verified_archives":
            try:
                evidence = json.loads(rec["evidence_json"] or "{}")
                proof = self._archive_proof(path, evidence, policy, exclusions)
            except (TypeError, ValueError, OSError, jualm.JualmError):
                return "archive_preservation_unverifiable"
            return "" if proof.get("decision_class") == CLASS_B else "archive_preservation_changed"
        retained = rec["retained_copy_path"]
        if not retained or os.path.abspath(retained) == os.path.abspath(path):
            return "retained_copy_missing_or_same_path"
        try:
            kept_sha, kept_st = compute_full_sha256(retained)
            source_sha, source_st = compute_full_sha256(path)
        except (OSError, jualm.JualmError):
            return "retained_copy_unverifiable"
        if (kept_st.st_dev, kept_st.st_ino) == (source_st.st_dev, source_st.st_ino):
            return "retained_copy_same_inode"
        if kept_sha != rec["retained_copy_sha256"]:
            return "retained_copy_changed"
        if rec["source_kind"] == "superseded_draft" or rec["category"] == "superseded_drafts":
            proof = analyze_document_supersession(path, retained, reference_search_dirs=[os.path.dirname(path)])
            return "" if proof["decision_class"] == CLASS_B else "supersession_changed"
        return "" if source_sha == kept_sha else "retained_copy_content_mismatch"

    def collect_enrolled_file(
        self,
        enrollment_id: str,
        *,
        recovery_dir: str | None = None,
        dry_run: bool = False,
        expected_policy_rev: int | None = None,
        min_recovery_headroom_bytes: int = 16 * 1024 * 1024,
    ) -> dict:
        """Steps 8–10: Revalidate identity under O_NOFOLLOW, optional verified recovery copy
        BEFORE permanent source deletion, pre-unlink pause/L1 check, fenced unlink, and receipt."""
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            if self.broker._get_policy(conn, "global_pause").get("paused", False):
                return {"enrollment_id": enrollment_id, "status": "SKIPPED_GLOBAL_PAUSED", "action_mode": "NONE", "actual_outcome": "RETAINED", "removed_bytes": 0}
            rec = conn.execute("SELECT * FROM enrollment_records WHERE enrollment_id=?", (enrollment_id,)).fetchone()
            if rec is None:
                raise jualm.JualmError("unknown_enrollment", enrollment_id)
            rec = dict(rec)
            pol = self._get_category_policy(conn, rec["category"])
            exclusions = [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions").fetchall()]
            expected_id = json.loads(rec["identity_json"] or "{}")
            pol_rev = int(pol.get("policy_rev", 1))
            if expected_policy_rev is not None and pol_rev != int(expected_policy_rev):
                return {"enrollment_id": enrollment_id, "status": "KEEP_POLICY_REVISION_MISMATCH", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
            if self._is_volume_paused(conn, expected_id.get("dev")):
                return {"enrollment_id": enrollment_id, "status": "SKIPPED_VOLUME_PAUSED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
            if self._has_active_l1_claim_or_pin(conn, rec["target_path"]):
                return {"enrollment_id": enrollment_id, "status": "KEEP_ACTIVE_L1_CLAIM_OR_PIN", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
            in_managed_root = self._is_in_active_managed_root(conn, rec["target_path"])

        if rec["state"] != "VERIFIED_ELIGIBLE" or rec["decision_class"] not in (CLASS_A, CLASS_B):
            return {"enrollment_id": enrollment_id, "status": "KEEP_NOT_ELIGIBLE", "reason": rec["keep_reason"] or rec["state"], "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
        if pol.get("mode") != "auto_eligible":
            return {"enrollment_id": enrollment_id, "status": "KEEP_POLICY_REVOKED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
        collection_mode = str(pol.get("collection_mode") or ("recovery_copy_then_delete" if pol.get("require_recovery_copy") else "permanent_delete"))
        if collection_mode == "disabled":
            return {"enrollment_id": enrollment_id, "status": "KEEP_COLLECTION_MODE_DISABLED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
        if collection_mode in ("quarantine_only", "quarantine_exception"):
            return {"enrollment_id": enrollment_id, "status": "KEEP_QUARANTINE_NOT_PERMANENT_DELETE", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
        if collection_mode not in ("permanent_delete", "recovery_copy_then_delete"):
            return {"enrollment_id": enrollment_id, "status": f"KEEP_COLLECTION_MODE_{collection_mode.upper()}", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}

        target_path = rec["target_path"]
        budget_bytes = max(int(rec["logical_bytes"]), int(rec["allocated_bytes"]))
        policy_collection_mode = "recovery_copy_then_delete" if collection_mode == "recovery_copy_then_delete" or pol.get("require_recovery_copy") else "unlink"
        with self.broker._tx() as conn:
            policy_denial = self.broker._v2_collection_denial(
                conn, target_path, category=rec["category"], mode=policy_collection_mode,
                expected_policy_rev=pol_rev, logical_bytes=budget_bytes,
            )
        if policy_denial:
            return {"enrollment_id": enrollment_id, "status": "KEEP_CATEGORY_POLICY", "reason": policy_denial,
                    "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
        allowed_roots = pol.get("allowed_roots") or []
        if rec["category"] == "managed_scratch" and not in_managed_root:
            return {"enrollment_id": enrollment_id, "status": "KEEP_OUTSIDE_MANAGED_ROOT", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
        with self.broker._tx() as conn:
            in_scope = self._in_category_scope(conn, target_path, rec["category"], pol)
        if not in_scope:
            return {"enrollment_id": enrollment_id, "status": "KEEP_OUTSIDE_ALLOWED_ROOTS", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}

        denied, deny_reason = hard_deny_check(target_path, protected_exclusions=exclusions)
        if denied:
            with self.broker._tx() as conn:
                conn.execute(
                    "UPDATE enrollment_records SET state='PROTECTED', keep_reason=?, updated_at=? WHERE enrollment_id=?",
                    (deny_reason, _utc_now(), enrollment_id),
                )
            return {"enrollment_id": enrollment_id, "status": "KEEP_HARD_DENY", "reason": deny_reason, "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}

        if dry_run:
            return {
                "enrollment_id": enrollment_id,
                "status": "DRY_RUN_ELIGIBLE",
                "action_mode": "NONE",
                "actual_outcome": "CANDIDATE_ONLY",
                "policy_rev": pol_rev,
                "target_path": target_path,
                "logical_bytes": int(rec["logical_bytes"]),
                "allocated_bytes": int(rec["allocated_bytes"]),
                "removed_bytes": 0,
            }

        # Re-verify retained copy before touching target if CLASS_B
        if rec["decision_class"] == CLASS_B and rec["retained_copy_path"]:
            try:
                rc_sha, _ = compute_full_sha256(rec["retained_copy_path"])
                if rec["retained_copy_sha256"] and rc_sha != rec["retained_copy_sha256"]:
                    return {"enrollment_id": enrollment_id, "status": "KEEP_RETAINED_COPY_CHANGED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
            except (OSError, jualm.JualmError):
                return {"enrollment_id": enrollment_id, "status": "KEEP_RETAINED_COPY_MISSING", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}

        # Step 8: Open parent dir and target with O_NOFOLLOW (stat before open to avoid cloud hydration!)
        operation_id = None
        managed_art = None
        effect_started = False
        operation_finished = False
        parent_fd, leaf = disk._open_parent(target_path)
        try:
            try:
                pre_st = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                if not stat.S_ISREG(pre_st.st_mode) or pre_st.st_uid != os.getuid() or (getattr(pre_st, "st_flags", 0) & jualm_discovery.SF_DATALESS):
                    return {"enrollment_id": enrollment_id, "status": "KEEP_NOFOLLOW_OPEN_FAILED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                ffd = os.open(leaf, jualm._FILE_FLAGS, dir_fd=parent_fd)
            except OSError:
                return {"enrollment_id": enrollment_id, "status": "KEEP_NOFOLLOW_OPEN_FAILED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
            try:
                fst = os.fstat(ffd)
                nst = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                if (
                    not stat.S_ISREG(fst.st_mode)
                    or fst.st_uid != os.getuid()
                    or fst.st_nlink != 1
                    or (fst.st_dev, fst.st_ino, fst.st_size, fst.st_mtime_ns)
                    != (expected_id.get("dev"), expected_id.get("inode"), expected_id.get("size"), expected_id.get("mtime_ns"))
                    or (nst.st_dev, nst.st_ino, nst.st_nlink) != (fst.st_dev, fst.st_ino, 1)
                ):
                    with self.broker._tx() as conn:
                        conn.execute(
                            "UPDATE enrollment_records SET state='FAILED_KEEP', keep_reason='identity_changed_pre_unlink', updated_at=? WHERE enrollment_id=?",
                            (_utc_now(), enrollment_id),
                        )
                    return {"enrollment_id": enrollment_id, "status": "KEEP_IDENTITY_CHANGED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                try:
                    fcntl.flock(ffd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return {"enrollment_id": enrollment_id, "status": "KEEP_CONCURRENT_WRITER_OR_LOCK", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                try:
                    if self._is_path_open_by_process(target_path, own_fd=ffd):
                        return {"enrollment_id": enrollment_id, "status": "KEEP_CONCURRENT_WRITER_OR_LOCK", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                    digest, _ = jualm._sha256_fd(ffd, max_bytes=2 * 1024 * 1024 * 1024)
                    if digest != expected_id.get("sha256"):
                        with self.broker._tx() as conn:
                            conn.execute(
                                "UPDATE enrollment_records SET state='FAILED_KEEP', keep_reason='sha256_changed_pre_unlink', updated_at=? WHERE enrollment_id=?",
                                (_utc_now(), enrollment_id),
                            )
                        return {"enrollment_id": enrollment_id, "status": "KEEP_DIGEST_CHANGED", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}

                    # Durable COLLECTING intent BEFORE creating recovery copy or unlinking (CAS fence!)
                    with self.broker._tx() as conn:
                        cas = conn.execute(
                            "UPDATE enrollment_records SET state='COLLECTING', version=version+1, updated_at=? "
                            "WHERE enrollment_id=? AND version=? AND state='VERIFIED_ELIGIBLE'",
                            (_utc_now(), enrollment_id, rec["version"]),
                        )
                        if cas.rowcount != 1:
                            return {"enrollment_id": enrollment_id, "status": "KEEP_CAS_CONFLICT", "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}

                    # Mandatory verified recovery copy BEFORE permanent source deletion when required (AT32 / PSI-T24)
                    recovery_id = ""
                    staged_bpath = ""
                    need_recovery = bool(pol.get("require_recovery_copy")) or bool(recovery_dir) or collection_mode == "recovery_copy_then_delete"
                    if need_recovery:
                        rec_base = os.path.normpath(os.path.abspath(recovery_dir or os.path.join(self.broker.state_dir, "recovery")))
                        os.makedirs(rec_base, mode=0o700, exist_ok=True)
                        rec_pfd, rec_leaf = disk._open_parent(rec_base)
                        try:
                            rec_fd = os.open(rec_leaf, disk._DIR_FLAGS, dir_fd=rec_pfd)
                        finally:
                            os.close(rec_pfd)
                        try:
                            rst = os.fstat(rec_fd)
                            if not stat.S_ISDIR(rst.st_mode) or rst.st_uid != os.getuid():
                                raise jualm.JualmError("recovery_dir_unowned")
                            os.fchmod(rec_fd, 0o700)
                            # Check destination headroom BEFORE writing backup blob (PSI-T24)
                            try:
                                vfs_rec = os.statvfs(rec_fd)
                                avail_rec = int(vfs_rec.f_bavail * vfs_rec.f_frsize)
                            except OSError as exc:
                                raise jualm.JualmError("recovery_statvfs_failed", str(exc)) from None
                            if avail_rec < int(fst.st_size) + max(0, int(min_recovery_headroom_bytes)):
                                raise jualm.JualmError("insufficient_recovery_headroom")
                            recovery_id = "rec_" + uuid.uuid4().hex[:16]
                            bleaf = f"{recovery_id}_{os.path.basename(target_path)}"
                            bpath = os.path.join(rec_base, bleaf)
                            os.lseek(ffd, 0, os.SEEK_SET)
                            bfd = os.open(
                                bleaf,
                                os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                                0o600,
                                dir_fd=rec_fd,
                            )
                            try:
                                while True:
                                    chunk = os.read(ffd, 262144)
                                    if not chunk:
                                        break
                                    self._write_all(bfd, chunk)
                                os.fsync(bfd)
                                bst = os.fstat(bfd)
                                if int(bst.st_size) != int(fst.st_size):
                                    raise jualm.JualmError("recovery_copy_size_mismatch")
                                os.lseek(bfd, 0, os.SEEK_SET)
                                bsha, _ = jualm._sha256_fd(bfd, max_bytes=2 * 1024 * 1024 * 1024)
                                if bsha != digest:
                                    raise jualm.JualmError("recovery_copy_sha_mismatch")
                            except BaseException:
                                try:
                                    os.unlink(bleaf, dir_fd=rec_fd)
                                except OSError:
                                    pass
                                raise
                            finally:
                                os.close(bfd)
                            executor_platform.sync_directory(rec_fd)
                            staged_bpath = bpath
                        except (OSError, jualm.JualmError) as exc:
                            is_insuff = "insufficient_recovery_headroom" in str(exc)
                            with self.broker._tx() as conn:
                                conn.execute(
                                    "UPDATE enrollment_records SET state=?, keep_reason=?, version=version+1, updated_at=? WHERE enrollment_id=?",
                                    (
                                        "VERIFIED_ELIGIBLE" if is_insuff else "FAILED_KEEP",
                                        "" if is_insuff else f"recovery_copy_failed:{exc}",
                                        _utc_now(),
                                        enrollment_id,
                                    ),
                                )
                            st_name = "KEEP_RECOVERY_COPY_INSUFFICIENT_SPACE" if is_insuff else "KEEP_RECOVERY_COPY_FAILED"
                            return {"enrollment_id": enrollment_id, "status": st_name, "reason": str(exc), "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                        finally:
                            os.close(rec_fd)
                        with self.broker._tx() as conn:
                            conn.execute(
                                "INSERT INTO recovery_records VALUES(?,?,?,?,?,?, 'stored', ?, NULL)",
                                (recovery_id, enrollment_id, target_path, staged_bpath, digest, int(fst.st_size), _utc_now()),
                            )

                    # Hold the broker fence from the final authority/proof check
                    # through unlink, namespace sync and durable receipt. A lease,
                    # pause or policy writer cannot commit in the middle.
                    with self.broker._tx() as conn:
                        mid_gpause = bool(self.broker._get_policy(conn, "global_pause").get("paused", False))
                        mid_vpause = self._is_volume_paused(conn, int(fst.st_dev))
                        mid_l1 = self._has_active_l1_claim_or_pin(conn, target_path)
                        mid_pol = self._get_category_policy(conn, rec["category"])
                        mid_rec = conn.execute(
                            "SELECT state, version FROM enrollment_records WHERE enrollment_id=?",
                            (enrollment_id,),
                        ).fetchone()
                        mid_revoked = mid_pol != pol or int(mid_pol.get("policy_rev", 1)) != pol_rev
                        mid_scope = self._in_category_scope(conn, target_path, rec["category"], mid_pol)
                        mid_exclusions = [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions")]
                        mid_denied, mid_deny_reason = hard_deny_check(target_path, protected_exclusions=mid_exclusions)
                        registered = conn.execute(
                            "SELECT a.artifact_id FROM artifacts a JOIN roots r ON r.root_id=a.root_id "
                            "WHERE r.path || '/' || a.relative_path=?", (target_path,),
                        ).fetchall()
                        # SQL path equality can miss APFS case/Unicode aliases.
                        # Any canonical or physical containment in a registered
                        # root (including paused roots) still requires exact L1 proof.
                        in_registered_root = any(
                            jualm_discovery.path_matches_prefix(target_path, root["path"])
                            for root in conn.execute("SELECT path FROM roots")
                        )
                        if len(registered) > 1:
                            mid_proof = "managed_artifact_registration_ambiguous"
                        elif registered or in_registered_root or rec["decision_class"] == CLASS_A:
                            managed_art, mid_proof = verified_managed_disposable_proof(self.broker, conn, target_path)
                        else:
                            mid_proof = ""
                        if not mid_proof and rec["decision_class"] == CLASS_B:
                            mid_proof = self._preservation_blocker(conn, rec, mid_pol, mid_exclusions)
                        mid_budget = self.broker._v2_collection_denial(
                            conn, target_path, category=rec["category"], mode=policy_collection_mode,
                            expected_policy_rev=pol_rev, logical_bytes=max(int(fst.st_size), int(fst.st_blocks * 512)),
                        )
                        mid_open = self._is_path_open_by_process(target_path, own_fd=ffd)
                        mid_changed = (mid_rec is None or mid_rec["state"] != "COLLECTING"
                                       or mid_rec["version"] != rec["version"] + 1)
                        reason_mid = (
                            "paused_global_pre_unlink" if mid_gpause
                            else "paused_volume_pre_unlink" if mid_vpause
                            else "active_l1_claim_pre_unlink" if mid_l1
                            else "policy_revoked_pre_unlink" if mid_revoked
                            else "outside_scope_pre_unlink" if not mid_scope
                            else mid_deny_reason if mid_denied
                            else mid_proof if mid_proof
                            else mid_budget if mid_budget
                            else "active_process_pre_unlink" if mid_open
                            else "enrollment_changed_pre_unlink" if mid_changed
                            else ""
                        )
                        if reason_mid:
                            # The shared policy guard reports the same pause a
                            # second time; that alone must not revoke enrollment.
                            non_pause_budget = bool(mid_budget) and not (
                                (mid_gpause and mid_budget == "global_paused")
                                or (mid_vpause and mid_budget == "volume_paused")
                            )
                            transient_pause = bool(mid_gpause or mid_vpause) and not (
                                mid_l1 or mid_revoked or not mid_scope or mid_denied or mid_proof
                                or non_pause_budget or mid_open or mid_changed
                            )
                            conn.execute(
                                "UPDATE enrollment_records SET state=?, keep_reason=?, version=version+1, updated_at=? "
                                "WHERE enrollment_id=? AND state='COLLECTING'",
                                ("VERIFIED_ELIGIBLE" if transient_pause else "FAILED_KEEP",
                                 "" if transient_pause else reason_mid, _utc_now(), enrollment_id),
                            )
                            if recovery_id:
                                conn.execute("UPDATE recovery_records SET state='retained_pre_unlink' WHERE recovery_id=?", (recovery_id,))
                            status = (
                                "SKIPPED_PAUSED_PRE_UNLINK" if mid_gpause or mid_vpause
                                else "KEEP_PRE_UNLINK_FENCE_CHANGED"
                            )
                            return {"enrollment_id": enrollment_id, "status": status,
                                    "reason": reason_mid, "action_mode": "NONE", "actual_outcome": "RETAINED",
                                    "policy_rev": pol_rev, "removed_bytes": 0}

                        post_st = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                        post_sha, _ = jualm._sha256_fd(ffd, max_bytes=2 * 1024 * 1024 * 1024)
                        if ((post_st.st_dev, post_st.st_ino, post_st.st_nlink, post_st.st_size,
                             post_st.st_mtime_ns, post_st.st_ctime_ns) !=
                                (fst.st_dev, fst.st_ino, 1, fst.st_size, fst.st_mtime_ns, fst.st_ctime_ns)
                                or post_sha != digest):
                            conn.execute(
                                "UPDATE enrollment_records SET state='FAILED_KEEP', keep_reason='toctou_replaced_pre_unlink', "
                                "version=version+1, updated_at=? WHERE enrollment_id=?",
                                (_utc_now(), enrollment_id),
                            )
                            return {"enrollment_id": enrollment_id, "status": "KEEP_TOCTOU_REPLACED", "action_mode": "NONE",
                                    "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                        # Reserve the exact L1 member independently of A/B labels.
                        # The durable intent blocks every adapter after a crash.
                        operation_id = "op_enr_" + uuid.uuid4().hex[:16]
                        if managed_art is not None:
                            reserved = conn.execute(
                                "UPDATE artifacts SET state='RESERVED', version=version+1, updated_at=? "
                                "WHERE artifact_id=? AND version=? AND generation=? AND state IN ('SEALED','ELIGIBLE','WAITING_REFS')",
                                (_utc_now(), managed_art["artifact_id"], managed_art["version"], managed_art["generation"]),
                            )
                            if reserved.rowcount != 1:
                                operation_id = None
                                return {"enrollment_id": enrollment_id, "status": "KEEP_MANAGED_RESERVATION_CONFLICT",
                                        "action_mode": "NONE", "actual_outcome": "RETAINED", "removed_bytes": 0}
                        conn.execute("INSERT INTO ops VALUES(?,?,?,?,?,?,?,'intent',?,NULL)", (
                            operation_id, managed_art["artifact_id"] if managed_art else enrollment_id,
                            "enrollment_unlink", managed_art["version"] + 1 if managed_art else rec["version"] + 1,
                            managed_art["generation"] if managed_art else 0,
                            _json_dumps({"enrollment_id": enrollment_id, "path": target_path,
                                         "dev": fst.st_dev, "ino": fst.st_ino, "size": fst.st_size, "sha256": digest}),
                            "", _utc_now(),
                        ))
                        conn.commit()
                        conn.execute("BEGIN IMMEDIATE")
                        final_policy = self._get_category_policy(conn, rec["category"])
                        final_exclusions = [r["path"] for r in conn.execute("SELECT path FROM protected_exclusions")]
                        final_denial = self.broker._v2_collection_denial(
                            conn, target_path, category=rec["category"], mode=policy_collection_mode,
                            expected_policy_rev=pol_rev, logical_bytes=max(int(fst.st_size), int(fst.st_blocks * 512)),
                        )
                        if final_policy != pol:
                            final_denial = "policy_changed_after_intent"
                        final_rec = conn.execute("SELECT state, version FROM enrollment_records WHERE enrollment_id=?", (enrollment_id,)).fetchone()
                        if final_rec is None or final_rec["state"] != "COLLECTING" or final_rec["version"] != rec["version"] + 1:
                            final_denial = "enrollment_changed_after_intent"
                        if managed_art is not None:
                            final_art, final_proof_reason = verified_managed_disposable_proof(
                                self.broker, conn, target_path, reservation_op_id=operation_id,
                            )
                            if final_art is None or final_art["artifact_id"] != managed_art["artifact_id"]:
                                final_denial = final_proof_reason or "managed_source_changed_after_intent"
                        elif self._has_active_l1_claim_or_pin(conn, target_path):
                            final_denial = "new_managed_claim_after_intent"
                        if rec["decision_class"] == CLASS_B:
                            final_denial = final_denial or self._preservation_blocker(conn, rec, final_policy, final_exclusions)
                        if self._is_path_open_by_process(target_path, own_fd=ffd):
                            final_denial = "active_process_after_intent"
                        final_named = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                        final_sha, _ = jualm._sha256_fd(ffd, max_bytes=int(fst.st_size))
                        if ((final_named.st_dev, final_named.st_ino, final_named.st_nlink, final_named.st_size,
                             final_named.st_mtime_ns, final_named.st_ctime_ns) !=
                            (fst.st_dev, fst.st_ino, 1, fst.st_size, fst.st_mtime_ns, fst.st_ctime_ns) or final_sha != digest):
                            final_denial = "source_changed_after_intent"
                        if final_denial:
                            conn.execute("UPDATE enrollment_records SET state='FAILED_KEEP', keep_reason=?, version=version+1, updated_at=? WHERE enrollment_id=?",
                                         (final_denial, _utc_now(), enrollment_id))
                            return {"enrollment_id": enrollment_id, "status": "KEEP_FINAL_FENCE_CHANGED", "reason": final_denial,
                                    "action_mode": "NONE", "actual_outcome": "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                        try:
                            vfs_before = os.statvfs(parent_fd)
                            free_before = int(vfs_before.f_bavail * vfs_before.f_frsize)
                        except OSError:
                            free_before = None
                        try:
                            effect_started = True
                            os.unlink(leaf, dir_fd=parent_fd)
                        except OSError as exc:
                            try:
                                unchanged = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                                effect_started = ((unchanged.st_dev, unchanged.st_ino, unchanged.st_size, unchanged.st_mtime_ns, unchanged.st_ctime_ns)
                                                  != (fst.st_dev, fst.st_ino, fst.st_size, fst.st_mtime_ns, fst.st_ctime_ns))
                            except OSError:
                                effect_started = True
                            conn.execute(
                                "UPDATE enrollment_records SET state='FAILED_KEEP', keep_reason=?, version=version+1, "
                                "updated_at=? WHERE enrollment_id=?",
                                (f"unlink_failed:{exc}", _utc_now(), enrollment_id),
                            )
                            return {"enrollment_id": enrollment_id, "status": "KEEP_UNLINK_FAILED", "reason": str(exc),
                                    "action_mode": "NONE", "actual_outcome": "UNKNOWN_EFFECT" if effect_started else "RETAINED", "policy_rev": pol_rev, "removed_bytes": 0}
                        executor_platform.sync_directory(parent_fd)
                        try:
                            os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        else:
                            conn.execute(
                                "UPDATE enrollment_records SET state='FAILED_KEEP', keep_reason='post_unlink_still_present', "
                                "version=version+1, updated_at=? WHERE enrollment_id=?",
                                (_utc_now(), enrollment_id),
                            )
                            return {"enrollment_id": enrollment_id, "status": "KEEP_POST_UNLINK_PRESENT", "action_mode": "NONE",
                                    "actual_outcome": "UNKNOWN_EFFECT", "policy_rev": pol_rev, "removed_bytes": 0}
                        try:
                            vfs_after = os.statvfs(parent_fd)
                            free_after = int(vfs_after.f_bavail * vfs_after.f_frsize)
                        except OSError:
                            free_after = None

                        alloc_removed = int(getattr(fst, "st_blocks", 0) * 512)
                        logical_removed = int(fst.st_size)
                        free_delta = (free_after - free_before) if (free_before is not None and free_after is not None) else None
                        # Concurrent host writes/snapshots prevent causal attribution.
                        causal_reclaim = None
                        op_id = operation_id
                        rcpt_id = "rcpt_enr_" + uuid.uuid4().hex[:16]
                        id_proof = hashlib.sha256(f"{fst.st_dev}:{fst.st_ino}:{fst.st_size}:{digest}:{pol_rev}".encode("utf-8")).hexdigest()
                        act_mode = "RECOVERY_COPY_THEN_DELETE" if recovery_id else "PERMANENT_DELETE"
                        act_outcome = "RECOVERY_COPY_THEN_DELETED" if recovery_id else "PERMANENTLY_DELETED"
                        now_done = _utc_now()
                        rcpt_body = {
                            "schema": "jualm.cleanup-receipt.v1", "schema_version": 1,
                            "receipt_id": rcpt_id, "operation_id": op_id, "enrollment_id": enrollment_id,
                            "category": rec["category"], "action_mode": act_mode, "actual_outcome": act_outcome,
                            "policy_rev": pol_rev, "identity_proof_digest": id_proof, "trash_moved": False,
                            "recovery_id": recovery_id,
                            "verified_removed": {"count": 1, "logical_bytes": logical_removed, "allocated_bytes": alloc_removed},
                            "capacity": {"free_before_bytes": free_before, "free_after_bytes": free_after,
                                         "free_delta_bytes": free_delta, "causal_reclaim_bytes": causal_reclaim},
                            "timestamp": now_done,
                        }
                        conn.execute(
                            "UPDATE enrollment_records SET state='COLLECTED', keep_reason='', version=version+1, updated_at=? WHERE enrollment_id=?",
                            (now_done, enrollment_id),
                        )
                        conn.execute("UPDATE discovery_files SET missing=1, updated_at=? WHERE path=?", (now_done, target_path))
                        if managed_art is not None:
                            finished = conn.execute(
                                "UPDATE artifacts SET state='VERIFIED_REMOVED', keep_reason='', version=version+1, updated_at=? "
                                "WHERE artifact_id=? AND state='RESERVED' AND version=? AND generation=?",
                                (now_done, managed_art["artifact_id"], managed_art["version"] + 1, managed_art["generation"]),
                            )
                            if finished.rowcount != 1:
                                raise jualm.JualmError("managed_finalization_conflict")
                            rcpt_body["accounting_in_artifacts"] = True
                            rcpt_body["managed_artifact_ids"] = [managed_art["artifact_id"]]
                        conn.execute("UPDATE ops SET state='completed', finished_at=? WHERE op_id=?", (now_done, op_id))
                        conn.execute(
                            "INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",
                            (rcpt_id, op_id, enrollment_id, "historical-enrollment", "legacy-enrollment-broker", "aps",
                             "enrollment_collect", _json_dumps(rcpt_body), now_done),
                        )
                        operation_finished = True
                        return {
                            "enrollment_id": enrollment_id, "operation_id": op_id, "receipt_id": rcpt_id,
                            "status": "COLLECTED", "action_mode": act_mode, "actual_outcome": act_outcome,
                            "policy_rev": pol_rev, "identity_proof_digest": id_proof, "trash_moved": False,
                            "target_path": target_path, "logical_bytes_removed": logical_removed,
                            "allocated_bytes_removed": alloc_removed, "free_delta_bytes": free_delta,
                            "causal_reclaim_bytes": causal_reclaim, "recovery_id": recovery_id,
                        }
                finally:
                    try:
                        fcntl.flock(ffd, fcntl.LOCK_UN)
                    except OSError:
                        pass
            finally:
                os.close(ffd)
        finally:
            os.close(parent_fd)
            if operation_id is not None and not operation_finished:
                # The pre-effect intent was committed separately. Resolve only a
                # proven no-effect refusal; all interrupted effects stay blocked.
                with self.broker._tx() as conn:
                    pending = conn.execute("SELECT state FROM ops WHERE op_id=?", (operation_id,)).fetchone()
                    if pending is not None and pending["state"] in ("intent", "unknown"):
                        conn.execute("UPDATE ops SET state=?, finished_at=? WHERE op_id=?",
                                     ("unknown" if effect_started else "reconciled", _utc_now(), operation_id))
                        if managed_art is not None:
                            conn.execute(
                                "UPDATE artifacts SET state=?, keep_reason=?, version=version+1, updated_at=? "
                                "WHERE artifact_id=? AND state='RESERVED' AND version=?",
                                ("REVIEW" if effect_started else managed_art["state"],
                                 "enrollment_effect_unverified" if effect_started else "enrollment_refused_before_effect",
                                 _utc_now(), managed_art["artifact_id"], managed_art["version"] + 1),
                            )
                        if effect_started:
                            conn.execute("UPDATE enrollment_records SET state='REVIEW_QUEUE', keep_reason='interrupted_effect_reconcile_required', version=version+1, updated_at=? WHERE enrollment_id=?",
                                         (_utc_now(), enrollment_id))

    def restore_recovered_file(self, recovery_id: str, *, collision_aside: bool = True) -> dict:
        """Collision-safe verified restoration via O_NOFOLLOW + os.link (never overwrites)."""
        with self.broker._tx() as conn:
            jualm_discovery.ensure_v2_schema(conn)
            row = conn.execute("SELECT * FROM recovery_records WHERE recovery_id=?", (recovery_id,)).fetchone()
            if row is None:
                raise jualm.JualmError("unknown_recovery_record", recovery_id)
            rec = dict(row)
        bpath = rec["backup_path"]
        bfd, bst = _open_regular_nofollow(bpath)
        try:
            if int(bst.st_size) != int(rec["size"]):
                raise jualm.JualmError("recovery_blob_integrity_mismatch")
            bsha, _ = jualm._sha256_fd(bfd, max_bytes=2 * 1024 * 1024 * 1024)
            if bsha != rec["sha256"]:
                raise jualm.JualmError("recovery_blob_integrity_mismatch")

            dest = os.path.normpath(os.path.abspath(rec["original_path"]))
            dest_parent = os.path.dirname(dest)
            os.makedirs(dest_parent, mode=0o755, exist_ok=True)
            pfd, orig_leaf = disk._open_parent(dest)
            try:
                pst = os.fstat(pfd)
                if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.getuid():
                    raise jualm.JualmError("restore_parent_unowned")
                stage_leaf = f".jualm-restore-{uuid.uuid4().hex[:12]}"
                os.lseek(bfd, 0, os.SEEK_SET)
                sfd = os.open(
                    stage_leaf,
                    os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                    dir_fd=pfd,
                )
                try:
                    try:
                        while True:
                            chunk = os.read(bfd, 262144)
                            if not chunk:
                                break
                            self._write_all(sfd, chunk)
                        os.fsync(sfd)
                        os.lseek(sfd, 0, os.SEEK_SET)
                        rsha, _ = jualm._sha256_fd(sfd, max_bytes=2 * 1024 * 1024 * 1024)
                        if rsha != rec["sha256"]:
                            raise jualm.JualmError("restored_file_verification_failed")
                    finally:
                        os.close(sfd)

                    # Atomically link into place without overwriting any existing file!
                    chosen_leaf = ""
                    candidates = [orig_leaf]
                    if collision_aside:
                        stem, ext = os.path.splitext(orig_leaf)
                        candidates.append(f"{stem}.restored-{recovery_id[-6:]}{ext}")
                        for i in range(1, 32):
                            candidates.append(f"{stem}.restored-{recovery_id[-6:]}-{i}{ext}")
                    for cand_leaf in candidates:
                        try:
                            os.link(stage_leaf, cand_leaf, src_dir_fd=pfd, dst_dir_fd=pfd, follow_symlinks=False)
                            chosen_leaf = cand_leaf
                            break
                        except FileExistsError:
                            if not collision_aside:
                                raise jualm.JualmError("restore_target_collision")
                            continue
                    if not chosen_leaf:
                        raise jualm.JualmError("restore_target_collision")
                    executor_platform.sync_directory(pfd)
                    final_dest = os.path.join(dest_parent, chosen_leaf)
                finally:
                    try:
                        os.unlink(stage_leaf, dir_fd=pfd)
                    except OSError:
                        pass
            finally:
                os.close(pfd)
        finally:
            os.close(bfd)

        now_iso = _utc_now()
        with self.broker._tx() as conn:
            conn.execute(
                "UPDATE recovery_records SET state='restored', restored_at=? WHERE recovery_id=?",
                (now_iso, recovery_id),
            )
            conn.execute(
                "UPDATE enrollment_records SET state='RESTORED', updated_at=? WHERE enrollment_id=?",
                (now_iso, rec["enrollment_id"]),
            )
        return {"status": "RESTORED_VERIFIED", "recovery_id": recovery_id, "restored_path": final_dest, "sha256": rsha}
