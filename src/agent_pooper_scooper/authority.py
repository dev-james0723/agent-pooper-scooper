"""Closed, cooperative producer store; not a host-wide filesystem sandbox.

Only this broker creates its flat artifacts. Participating producers exchange
opaque IDs and bytes, never file descriptors or writable paths. A process-wide
mutex and a separately opened flock cover registry commits AND the collector's
effect. Raw same-UID filesystem/mount/namespace writers are outside this model.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
import base64
import copy
import ctypes
import fcntl
import hashlib
import hmac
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
import subprocess
import sys
import threading
import time
import uuid

from . import disk, schema

IDENTITY_FIELDS = ("dev", "ino", "uid", "size", "mtime_ns", "ctime_ns")
MAX_BYTES = 512 * 1024
MAX_FRAME = 1024 * 1024
MAX_OBJECTS = 1024
MAX_FENCE_SECONDS = 30
CONTROL_VERSION = 2


@lru_cache(maxsize=1)
def _boot_identity():
    """Kernel boot identity; never infer a new boot from old monotonic values."""
    try:
        if sys.platform == "darwin":
            # kern.boottime is adjusted after calendar clock corrections in
            # XNU. The per-boot session UUID stays constant across NTP
            # changes, but rotates when macOS boots again.
            raw = subprocess.check_output(
                ("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"),
                timeout=2, stderr=subprocess.DEVNULL).decode("ascii", "strict").strip()
            if not re.fullmatch(r"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}", raw):
                raise ValueError("unrecognized kernel boot session UUID")
            return "darwin:" + raw.lower()
        if sys.platform.startswith("linux"):
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
                value = stream.read(80).strip()
            if not re.fullmatch(r"[0-9a-f-]{36}", value):
                raise ValueError("unrecognized linux boot UUID")
            return "linux:" + value
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    # Unsupported or unreadable boot identity must not silently authorize
    # native automatic deletion; a supported host adapter is required.
    raise AuthorityError("kernel_boot_identity_unverified")


@lru_cache(maxsize=1)
def _continuous_clock_backend():
    """Return suspended-time-inclusive kernel clock, or fail closed.

    mach_continuous_time includes sleeps on Darwin; ordinary time.monotonic
    uses mach_absolute_time and excludes sleep. CLOCK_BOOTTIME includes
    suspend on Linux. A host that cannot supply either cannot issue a
    durable automatic retirement grant.
    """
    if sys.platform == "darwin":
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            lib.mach_continuous_time.restype = ctypes.c_uint64
            lib.mach_continuous_time.argtypes = []
            class Timebase(ctypes.Structure):
                _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]
            info = Timebase()
            lib.mach_timebase_info.restype = ctypes.c_int
            lib.mach_timebase_info.argtypes = [ctypes.POINTER(Timebase)]
            if lib.mach_timebase_info(ctypes.byref(info)) != 0 or not info.denom:
                raise ValueError("unverified Mach clock conversion")
            return (lib.mach_continuous_time, info.numer / (info.denom * 1e9))
        except (OSError, AttributeError, ValueError):
            pass
    if sys.platform.startswith("linux") and hasattr(time, "CLOCK_BOOTTIME"):
        return ("linux", time.CLOCK_BOOTTIME)
    raise AuthorityError("suspend_aware_clock_unavailable")


def _continuous_time():
    backend, scale = _continuous_clock_backend()
    result = (time.clock_gettime(scale) if backend == "linux"
              else backend() * scale)
    if not isinstance(result, float) or not math.isfinite(result) or result < 0:
        raise AuthorityError("suspend_aware_clock_invalid")
    return result


_LOCKS = {}
_LOCKS_GUARD = threading.Lock()


def _after_fork():
    global _LOCKS, _LOCKS_GUARD
    _LOCKS = {}
    _LOCKS_GUARD = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


class AuthorityError(RuntimeError):
    """Bounded diagnostic code; never includes credentials or private paths."""
    def __init__(self, code, *, receipts=None):
        self.code = code
        self.receipts = receipts
        super().__init__(code)


def _now():
    return time.time()


def _iso(value=None):
    return datetime.fromtimestamp(_now() if value is None else value, timezone.utc).isoformat().replace("+00:00", "Z")


def _seconds(value):
    parsed = schema.parse_timestamp(value) if isinstance(value, str) else None
    if parsed is None:
        raise AuthorityError("invalid_timestamp")
    return parsed.timestamp()


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _hash(value):
    return hashlib.sha256(_json(value).encode()).hexdigest()


def _secret_hash(value):
    if not isinstance(value, str) or len(value) > 256:
        raise AuthorityError("invalid_capability")
    return hashlib.sha256(value.encode()).hexdigest()


def _id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise AuthorityError("invalid_identifier")
    return value


def producer_operation_id(request_id):
    """Bound an internal intent domain without shrinking accepted request IDs."""
    return "producer:" + hashlib.sha256(_id(request_id).encode()).hexdigest()


def _collection_id(operation_id):
    value = _id(operation_id)
    if value.startswith(("producer:", "owner:")):
        raise AuthorityError("reserved_operation_domain")
    return value


def _deadline(value=None):
    now = time.monotonic()
    value = now + 3 if value is None else value
    if isinstance(value, bool) or not isinstance(value, (float, int)) or not math.isfinite(value) or not 0 < value - now <= MAX_FENCE_SECONDS:
        raise AuthorityError("deadline_expired_or_unbounded")
    return value


def _identity(st):
    return {"dev": st.st_dev, "ino": st.st_ino, "uid": st.st_uid, "size": st.st_size,
            "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns}


def _flush(fd):
    os.fsync(fd)
    if hasattr(fcntl, "F_FULLFSYNC"):
        fcntl.fcntl(fd, fcntl.F_FULLFSYNC)


def _strict_json(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite")))


@dataclass(frozen=True)
class PreparedIntent:
    operation_id: str
    artifact_id: str
    store_id: str
    cleanup_epoch: str
    revision: int
    plan_digest: str
    expected_identity: dict
    payload_hash: str
    fence_nonce: str


class ManagedAuthority:
    """Trusted owner side. Producers use ProducerClient, not this object."""
    @classmethod
    def create(cls, path):
        path = os.fspath(path)
        if not os.path.isabs(path) or os.path.normpath(path) != path:
            raise AuthorityError("physical_absolute_store_required")
        parent, name = disk._open_parent(path)
        try:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                raise AuthorityError("existing_store_not_adopted") from None
            root = os.open(name, disk._DIR_FLAGS, dir_fd=parent)
            try:
                for child in ("control", "artifacts"):
                    os.mkdir(child, 0o700, dir_fd=root)
                control = os.open("control", disk._DIR_FLAGS, dir_fd=root)
                data = os.open("artifacts", disk._DIR_FLAGS, dir_fd=root)
                try:
                    for child in ("lock", "registry.sqlite3"):
                        fd = os.open(child, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=control)
                        _flush(fd)
                        os.close(fd)
                    owner_key = secrets.token_urlsafe(32)
                    st, dst = os.fstat(root), os.fstat(data)
                    lock = os.stat("lock", dir_fd=control, follow_symlinks=False)
                    state = {"schema_version": CONTROL_VERSION, "store_id": uuid.uuid4().hex,
                             "broker_epoch": uuid.uuid4().hex, "revision": 0,
                             "owner_hash": _secret_hash(owner_key), "store_identity": [st.st_dev, st.st_ino],
                             "lock_identity": [lock.st_dev, lock.st_ino],
                             "root": {"path": path + "/artifacts", "dev": dst.st_dev, "ino": dst.st_ino, "uid": dst.st_uid},
                             "tasks": {}, "artifacts": {}, "claims": {}, "recovery_required": False,
                             # Present only in stores newly created by the in-flight implementation.
                             # Never automatically adopt pre-existing APS stores on upgrade.
                             "inflight_scope_version": 1,
                             "inflight_policies": {}, "inflight_settlements": {}}
                    dbst = os.stat("registry.sqlite3", dir_fd=control, follow_symlinks=False)
                    header = {k: state[k] for k in ("schema_version", "store_id", "owner_hash", "store_identity", "lock_identity", "root")}
                    header["registry_identity"] = [dbst.st_dev, dbst.st_ino]
                    fd = os.open("identity.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=control)
                    try:
                        raw = _json(header).encode()
                        with os.fdopen(fd, "wb", closefd=False) as stream:
                            stream.write(raw)
                            stream.flush()
                        _flush(fd)
                    finally:
                        os.close(fd)
                    conn = cls._connect(path)
                    try:
                        # Begin inside executescript so the schema and its
                        # initial state share one durable SQLite commit.
                        conn.executescript("BEGIN IMMEDIATE;"
                                           "CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);"
                                           "CREATE TABLE approvals (id TEXT PRIMARY KEY, body TEXT NOT NULL);"
                                           "CREATE TABLE intents (operation TEXT, artifact TEXT, hash TEXT, body TEXT, outcome TEXT, receipt TEXT, PRIMARY KEY(operation,artifact));"
                                           "CREATE TABLE requests (id TEXT PRIMARY KEY, hash TEXT, result TEXT);"
                                           "CREATE TABLE notifications (id TEXT PRIMARY KEY, hash TEXT, body TEXT);")
                        conn.execute("INSERT INTO state VALUES(1,?)", (_json(state),))
                        conn.commit()
                    finally:
                        conn.close()
                    _flush(control)
                    _flush(data)
                finally:
                    os.close(data)
                    os.close(control)
                _flush(root)
            finally:
                os.close(root)
            _flush(parent)
        finally:
            os.close(parent)
        return cls(path, owner_key=owner_key)

    @staticmethod
    def _connect(path, timeout=.1):
        conn = sqlite3.connect(str(path) + "/control/registry.sqlite3", timeout=max(0, timeout), isolation_level=None)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA fullfsync=ON")
            journal = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if (journal != "delete" or conn.execute("PRAGMA synchronous").fetchone()[0] != 2
                    or conn.execute("PRAGMA fullfsync").fetchone()[0] != 1):
                raise AuthorityError("database_durability_configuration_unknown")
            return conn
        except BaseException:
            conn.close()
            raise

    def __init__(self, path, *, owner_key):
        self.path = os.fspath(path)
        self.owner_key = owner_key
        self._pid = os.getpid()
        # Process-local SINGLE-USE auto-dispatch admission. A restarted
        # owner, replayed approval, or another caller cannot arm a prior
        # persisted scope grant. The durable pending gate remains fail-closed.
        self._auto_permits = {}
        self._auto_permits_guard = threading.Lock()
        parent, name = disk._open_parent(self.path)
        try:
            fd = os.open(name, disk._DIR_FLAGS, dir_fd=parent)
            try:
                st = os.fstat(fd)
                self._store_identity = (st.st_dev, st.st_ino)
                self._private_directory(st)
            finally:
                os.close(fd)
        finally:
            os.close(parent)
        parent, name = disk._open_parent(self.path + "/control/registry.sqlite3")
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                dbst = os.fstat(fd)
                if not stat.S_ISREG(dbst.st_mode) or dbst.st_uid != os.getuid() or dbst.st_mode & 0o077 or dbst.st_nlink != 1:
                    raise AuthorityError("registry_identity_unverified")
                self._registry_identity = (dbst.st_dev, dbst.st_ino)
            finally:
                os.close(fd)
        finally:
            os.close(parent)
        # Immutable bootstrap authenticates BEFORE SQLite can recover/write.
        header = self._header()
        if header.get("schema_version") != CONTROL_VERSION:
            raise AuthorityError("unsupported_store_control_version")
        if (not hmac.compare_digest(header["owner_hash"], _secret_hash(owner_key))
                or tuple(header["store_identity"]) != self._store_identity
                or tuple(header["registry_identity"]) != self._registry_identity):
            raise AuthorityError("owner_or_store_identity_mismatch")
        self._header_hash = _hash(header)

    def _header(self):
        parent, name = disk._open_parent(self.path + "/control/identity.json")
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or st.st_mode & 0o077:
                    raise AuthorityError("bootstrap_identity_unverified")
                raw = os.read(fd, 16385)
                if len(raw) > 16384:
                    raise AuthorityError("bootstrap_identity_unverified")
                return _strict_json(raw.decode())
            finally:
                os.close(fd)
        finally:
            os.close(parent)

    @staticmethod
    def _private_directory(st):
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise AuthorityError("store_permissions_unverified")

    @contextmanager
    def _locked(self, deadline=None):
        if os.getpid() != self._pid:
            raise AuthorityError("inherited_authority_after_fork")
        deadline = _deadline(deadline)
        key = (self._pid, *self._store_identity)
        with _LOCKS_GUARD:
            mutex = _LOCKS.setdefault(key, threading.RLock())
        if not mutex.acquire(timeout=max(0, deadline - time.monotonic())):
            raise AuthorityError("lock_acquisition_deadline")
        parent = store = control = root = lock = None
        conn = None
        acquired = False
        try:
            parent, name = disk._open_parent(self.path)
            store = os.open(name, disk._DIR_FLAGS, dir_fd=parent)
            st = os.fstat(store)
            self._private_directory(st)
            if (st.st_dev, st.st_ino) != self._store_identity:
                raise AuthorityError("store_identity_changed")
            control = os.open("control", disk._DIR_FLAGS, dir_fd=store)
            self._private_directory(os.fstat(control))
            dbst = os.stat("registry.sqlite3", dir_fd=control, follow_symlinks=False)
            if not stat.S_ISREG(dbst.st_mode) or (dbst.st_dev, dbst.st_ino) != self._registry_identity or dbst.st_uid != os.getuid() or dbst.st_mode & 0o077 or dbst.st_nlink != 1:
                raise AuthorityError("registry_identity_unverified")
            root = os.open("artifacts", disk._DIR_FLAGS, dir_fd=store)
            self._private_directory(os.fstat(root))
            lock = os.open("lock", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=control)
            while True:
                if time.monotonic() >= deadline:
                    raise AuthorityError("lock_acquisition_deadline")
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except BlockingIOError:
                    time.sleep(min(.005, max(0, deadline - time.monotonic())))
            if _hash(self._header()) != self._header_hash:
                raise AuthorityError("bootstrap_identity_changed")
            conn = self._connect(self.path, min(.1, max(0, deadline - time.monotonic())))
            state = _strict_json(conn.execute("SELECT body FROM state WHERE id=1").fetchone()[0])
            if not hmac.compare_digest(state["owner_hash"], _secret_hash(self.owner_key)):
                raise AuthorityError("owner_capability_refused")
            lst, rst = os.fstat(lock), os.fstat(root)
            if list((lst.st_dev, lst.st_ino)) != state["lock_identity"] or not stat.S_ISREG(lst.st_mode) or lst.st_nlink != 1 or lst.st_uid != os.getuid() or lst.st_mode & 0o077:
                raise AuthorityError("stable_lock_identity_changed")
            if (rst.st_dev, rst.st_ino, rst.st_uid) != (state["root"]["dev"], state["root"]["ino"], state["root"]["uid"]):
                raise AuthorityError("managed_root_identity_changed")
            dbst = os.stat("registry.sqlite3", dir_fd=control, follow_symlinks=False)
            if not stat.S_ISREG(dbst.st_mode) or dbst.st_uid != os.getuid() or dbst.st_mode & 0o077 or dbst.st_nlink != 1:
                raise AuthorityError("registry_identity_unverified")
            known = {item["name"] for item in state["artifacts"].values()}
            if set(os.listdir(root)) - known:
                raise AuthorityError("unmanaged_store_entry")
            if time.monotonic() >= deadline:
                raise AuthorityError("lock_acquisition_deadline")
            yield conn, state, root, deadline
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            raise AuthorityError("authority_storage_unavailable") from None
        finally:
            # A fork child must NEVER unlock the parent's inherited open file description.
            if os.getpid() == self._pid:
                if conn is not None:
                    conn.close()
                if acquired:
                    fcntl.flock(lock, fcntl.LOCK_UN)
                for fd in (lock, root, control, store, parent):
                    if fd is not None:
                        os.close(fd)
                mutex.release()

    @staticmethod
    def _commit(conn, state, statements=(), *, deadline=None):
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("UPDATE state SET body=? WHERE id=1", (_json(state),))
            for sql, params in statements:
                conn.execute(sql, params)
            # Recheck just before durable grant commit; a delayed SQL write
            # cannot mint a consent or charge quota after cycle admission.
            if deadline is not None and time.monotonic() >= deadline:
                raise AuthorityError("approval_deadline_expired")
            conn.commit()
        except BaseException:
            conn.rollback()
            raise

    @staticmethod
    def _gate(state):
        if state["recovery_required"]:
            raise AuthorityError("RECOVERY_REQUIRED")

    def _credential(self, state, receipt, payload_hash, cache_key):
        # Reconstruct the SAME bounded capability without storing it in SQLite.
        material = {"domain": "aps-producer-v1", "store_id": state["store_id"],
                    "request": cache_key, "payload_hash": payload_hash, "receipt": receipt}
        token = hmac.new(self.owner_key.encode(), _json(material).encode(), hashlib.sha256).hexdigest()
        return dict(receipt, token=token)

    @staticmethod
    def _owner_replay(conn, cache_key, payload_hash):
        old = conn.execute("SELECT hash,result FROM requests WHERE id=?", (cache_key,)).fetchone()
        if old and old[0] != payload_hash:
            raise AuthorityError("idempotency_payload_changed")
        return _strict_json(old[1]) if old else None

    def register(self, task_id, producer_id, grace_seconds=1, *, deadline=None, request_id=None):
        _id(task_id); _id(producer_id)
        cache_key = "owner:" + _id(request_id or uuid.uuid4().hex)
        payload_hash = _hash({"method": "register", "task_id": task_id, "producer_id": producer_id, "grace_seconds": grace_seconds})
        if type(grace_seconds) is not int or not 1 <= grace_seconds <= 365 * 86400:
            raise AuthorityError("invalid_grace")
        with self._locked(deadline) as (conn, state, root, deadline):
            self._gate(state)
            replay = self._owner_replay(conn, cache_key, payload_hash)
            if replay:
                return self._credential(state, replay, payload_hash, cache_key)
            if task_id in state["tasks"] or len(state["tasks"]) >= MAX_OBJECTS:
                raise AuthorityError("task_exists_or_capacity")
            receipt = {"task_id": task_id, "producer_id": producer_id, "generation": 1}
            credential = self._credential(state, receipt, payload_hash, cache_key)
            state["tasks"][task_id] = {"producer_id": producer_id, "generation": 1,
                                       "token_hash": _secret_hash(credential["token"]), "status": "active",
                                       "terminal_at": None, "grace_seconds": grace_seconds}
            state["revision"] += 1
            self._commit(conn, state, [("INSERT INTO requests VALUES(?,?,?)", (cache_key, payload_hash, _json(receipt)))])
            return credential

    def resume(self, task_id, *, deadline=None, request_id=None):
        cache_key = "owner:" + _id(request_id or uuid.uuid4().hex)
        payload_hash = _hash({"method": "resume", "task_id": task_id})
        with self._locked(deadline) as (conn, state, root, deadline):
            self._gate(state)
            replay = self._owner_replay(conn, cache_key, payload_hash)
            if replay:
                return self._credential(state, replay, payload_hash, cache_key)
            task = state["tasks"].get(_id(task_id))
            if task is None:
                raise AuthorityError("unknown_task")
            receipt = {"task_id": task_id, "producer_id": task["producer_id"], "generation": task["generation"] + 1}
            credential = self._credential(state, receipt, payload_hash, cache_key)
            task.update(generation=receipt["generation"], status="active", terminal_at=None, token_hash=_secret_hash(credential["token"]))
            state["revision"] += 1
            self._commit(conn, state, [("INSERT INTO requests VALUES(?,?,?)", (cache_key, payload_hash, _json(receipt)))])
            return credential

    @staticmethod
    def _task(state, credentials):
        if not isinstance(credentials, dict) or set(credentials) != {"task_id", "producer_id", "generation", "token"}:
            raise AuthorityError("invalid_producer_capability")
        task = state["tasks"].get(credentials["task_id"])
        if (task is None or type(credentials["generation"]) is not int
                or credentials["producer_id"] != task["producer_id"]
                or credentials["generation"] != task["generation"] or not task["token_hash"]
                or not hmac.compare_digest(_secret_hash(credentials["token"]), task["token_hash"])):
            raise AuthorityError("producer_generation_revoked")
        return task

    @staticmethod
    def _item(state, artifact_id):
        item = state["artifacts"].get(_id(artifact_id))
        if item is None or item["retired"] or item.get("pending"):
            raise AuthorityError("artifact_unavailable")
        return item

    def producer_call(self, credentials, method, params, request_id=None, deadline=None):
        request_id = _id(request_id or uuid.uuid4().hex)
        cache_key = "producer:" + request_id
        if not isinstance(params, dict):
            raise AuthorityError("invalid_request")
        params = dict(params)
        if method == "write" and isinstance(params.get("data"), bytes):
            params["data"] = base64.b64encode(params["data"]).decode()
        payload_hash = _hash({"credentials": credentials, "method": method, "params": params})
        with self._locked(deadline) as (conn, state, root, limit):
            self._gate(state)
            old = conn.execute("SELECT hash,result FROM requests WHERE id=?", (cache_key,)).fetchone()
            if old:
                if old[0] != payload_hash:
                    raise AuthorityError("idempotency_payload_changed")
                if method == "read":
                    task = self._task(state, credentials)
                    item = self._item(state, params.get("artifact_id"))
                    claims = any(c["task_id"] == credentials["task_id"] and c["artifact_id"] == item["artifact_id"]
                                 for c in state["claims"].values())
                    if task["status"] != "active" or not (claims or (item["task_id"] == credentials["task_id"]
                                and item.get("inflight_sealed_at") is None)):
                        raise AuthorityError("read_reference_required")
                if method in ("reference", "lease"):
                    # An acquisition receipt represents a live claim, not an
                    # unconditional historical acknowledgement. Never report
                    # protection after release or alias a new claim lifetime.
                    task = self._task(state, credentials)
                    item = self._item(state, params.get("artifact_id"))
                    replayed = _strict_json(old[1])
                    claim = state["claims"].get(replayed) if isinstance(replayed, str) else None
                    if (task["status"] != "active" or claim is None
                            or claim.get("acquisition_request_id") != request_id
                            or claim.get("claim_id") != replayed
                            or claim.get("kind") != method
                            or claim.get("artifact_id") != item["artifact_id"]
                            or claim.get("task_id") != credentials["task_id"]
                            or claim.get("producer_generation") != task["generation"]
                            or claim.get("expires_at") != params.get("expires_at")):
                        raise AuthorityError("claim_replay_not_live")
                    return replayed
                if method != "read":
                    return _strict_json(old[1])
                # Reads are never payload-cached. Reauthorize and observe the
                # still-live object below; the registry stores only a digest.
            task = self._task(state, credentials)
            allowed = {"start": set(), "read": {"artifact_id"}, "write": {"data", "artifact_class", "disposable"},
                       "reference": {"artifact_id", "claim_id"}, "lease": {"artifact_id", "lease_id", "expires_at"},
                       "release": {"claim_id"}, "seal_disposable": {"artifact_id"},
                       "terminal": {"status"}, "set_state": {"status"}}
            if method not in allowed or set(params) - allowed[method]:
                raise AuthorityError("producer_operation_refused")
            if task["status"] != "active" and method not in ("release",):
                raise AuthorityError("producer_not_active")
            task_id = credentials["task_id"]
            if method == "write":
                if params.get("artifact_class") not in schema.ARTIFACT_CLASSES or type(params.get("disposable")) is not bool:
                    raise AuthorityError("invalid_artifact_policy")
                try:
                    data = base64.b64decode(params["data"], validate=True)
                except (ValueError, TypeError):
                    raise AuthorityError("invalid_payload") from None
                if len(data) > MAX_BYTES or len(state["artifacts"]) >= MAX_OBJECTS:
                    raise AuthorityError("artifact_capacity")
                artifact = uuid.uuid4().hex
                item = {"artifact_id": artifact, "name": artifact + ".blob", "task_id": task_id,
                        "origin_store_id": state["store_id"],
                        "class": params["artifact_class"], "disposable": params["disposable"],
                        "origin_generation": task["generation"], "created_at": _iso(), "last_write_at": _iso(),
                        "retired": True, "pending": True}
                state["artifacts"][artifact] = item
                state["recovery_required"] = True
                state["revision"] += 1
                intent = {"kind": "producer_create", "artifact_id": artifact, "name": item["name"], "expected_identity": None}
                operation = producer_operation_id(request_id)
                self._commit(conn, state, [("INSERT INTO intents VALUES(?,?,?,?,?,NULL)", (operation, artifact, payload_hash, _json(intent), "pending"))])
                if time.monotonic() >= limit:
                    raise AuthorityError("producer_effect_deadline_recovery_required")
                fd = os.open(item["name"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=root)
                try:
                    intent["expected_identity"] = _identity(os.fstat(fd))
                    self._commit(conn, state, [("UPDATE intents SET body=? WHERE operation=? AND artifact=?", (_json(intent), operation, artifact))])
                    view = memoryview(data)
                    while view:
                        if time.monotonic() >= limit:
                            raise AuthorityError("producer_effect_deadline_recovery_required")
                        count = os.write(fd, view)
                        if count <= 0:
                            raise AuthorityError("producer_write_incomplete")
                        view = view[count:]
                    _flush(fd)
                    observed = os.fstat(fd)
                    item.update(_identity(observed))
                    item["allocated_bytes"] = getattr(observed, "st_blocks", 0) * 512
                finally:
                    os.close(fd)
                _flush(root)
                item.update(retired=False, pending=False)
                state["recovery_required"] = False
                result = artifact
                extra = [("UPDATE intents SET outcome='created',receipt=? WHERE operation=? AND artifact=?", (_json({"outcome": "created", "artifact_id": artifact}), operation, artifact))]
            elif method == "read":
                item = self._item(state, params.get("artifact_id"))
                owns = item["task_id"] == task_id or any(c["task_id"] == task_id and c["artifact_id"] == item["artifact_id"] for c in state["claims"].values())
                if not owns or (item.get("inflight_sealed_at") is not None
                                and not any(c["task_id"] == task_id and c["artifact_id"] == item["artifact_id"]
                                            for c in state["claims"].values())):
                    raise AuthorityError("read_reference_required")
                fd = os.open(item["name"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or _identity(st) != {k: item[k] for k in IDENTITY_FIELDS}:
                        raise AuthorityError("artifact_identity_changed")
                    data = os.read(fd, MAX_BYTES + 1)
                    if len(data) != item["size"]:
                        raise AuthorityError("artifact_read_incomplete")
                    result = {"status": "read", "artifact_id": item["artifact_id"],
                              "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                finally:
                    os.close(fd)
                extra = []
            elif method in ("reference", "lease"):
                item = self._item(state, params.get("artifact_id"))
                if item.get("inflight_sealed_at") is not None:
                    raise AuthorityError("sealed_artifact_new_claim_refused")
                claim = _id(params.get("claim_id") or params.get("lease_id") or uuid.uuid4().hex)
                if claim in state["claims"]:
                    raise AuthorityError("claim_exists")
                expiry = params.get("expires_at")
                if expiry is not None:
                    _seconds(expiry)
                state["claims"][claim] = {"claim_id": claim, "kind": method, "artifact_id": item["artifact_id"],
                                           "task_id": task_id, "producer_generation": task["generation"], "expires_at": expiry,
                                           "acquisition_request_id": request_id}
                result, extra = claim, []
            elif method == "seal_disposable":
                if state.get("inflight_scope_version") != 1:
                    raise AuthorityError("inflight_fresh_store_required")
                item = self._item(state, params.get("artifact_id"))
                if (item["task_id"] != task_id or item["class"] in schema.PROTECTED_CLASSES
                        or not item["disposable"] or item.get("inflight_sealed_at") is not None):
                    raise AuthorityError("seal_requires_owned_disposable_unsealed_object")
                # The entire file was durably closed by the broker's write path.
                # Seal relinquishes future producer reads and forbids new claims.
                # It is NOT cleanup authority: a reviewed owner grant is still mandatory.
                item["inflight_sealed_at"] = _iso()
                item["inflight_sealed_boot_id"] = _boot_identity()
                item["inflight_sealed_continuous"] = _continuous_time()
                result, extra = {"status": "sealed", "artifact_id": item["artifact_id"]}, []
            elif method == "release":
                claim = state["claims"].get(params.get("claim_id"))
                if claim is None or claim["task_id"] != task_id:
                    raise AuthorityError("claim_owner_refused")
                del state["claims"][params["claim_id"]]
                result, extra = {"status": "released"}, []
            elif method in ("terminal", "set_state"):
                values = ("completed", "failed") if method == "terminal" else ("paused", "resumable")
                if params.get("status") not in values:
                    raise AuthorityError("invalid_task_transition")
                task["status"] = params["status"]
                if method == "terminal":
                    task.update(terminal_at=_iso(), generation=task["generation"] + 1, token_hash=None)
                result, extra = {"status": task["status"]}, []
            else:
                result, extra = {"status": "active"}, []
            state["revision"] += 1
            if not old:
                extra.append(("INSERT INTO requests VALUES(?,?,?)", (cache_key, payload_hash, _json(result))))
            self._commit(conn, state, extra)
            return data if method == "read" else result

    def snapshot(self, task_id, *, deadline=None):
        with self._locked(deadline) as (conn, state, root, limit):
            result = self._snapshot(state, task_id)
            result["pending_operations"] = self._pending(conn, state, task_id)
            return result

    def accounting_snapshot(self, task_id):
        """Owner-only factual view. No commit, producer route or execution grant."""
        def metadata(raw):
            if not isinstance(raw, str) or len(raw) > 65536:
                return None
            try:
                value = _strict_json(raw)
            except (ValueError, TypeError, RecursionError):
                return None
            return value if isinstance(value, dict) else None

        def identity(item):
            values = {k: item.get(k) for k in IDENTITY_FIELDS}
            return values if all(type(v) is int and v >= 0 for v in values.values()) else None

        def timestamp(value):
            return value if isinstance(value, str) and schema.parse_timestamp(value) is not None else None

        with self._locked() as (conn, state, root, deadline):
            task_id = _id(task_id)
            task = state["tasks"].get(task_id)
            if task is None:
                raise AuthorityError("unknown_task")
            selected = {key: value for key, value in state["artifacts"].items() if value["task_id"] == task_id}
            if len(selected) > MAX_OBJECTS:
                raise AuthorityError("accounting_bounds_exceeded")
            rows = conn.execute("SELECT operation,artifact,substr(body,1,65537),outcome,substr(receipt,1,65537) FROM intents ORDER BY operation,artifact LIMIT ?", (2 * MAX_OBJECTS + 1,)).fetchall()
            if len(rows) > 2 * MAX_OBJECTS:
                raise AuthorityError("accounting_bounds_exceeded")
            ledger = {key: [] for key in selected}
            for operation, artifact, raw, outcome, receipt in rows:
                if artifact in ledger:
                    ledger[artifact].append((operation, metadata(raw), outcome, metadata(receipt)))
            result = {"schema": "agent-pooper-scooper/managed-accounting", "schema_version": 1,
                      "store_id": state["store_id"], "task_id": task_id, "revision": state["revision"],
                      "task_status": task["status"], "observed_at": _iso(),
                      "recovery_required": state["recovery_required"], "artifacts": [], "outcomes": [],
                      "unknowns": [], "audit": [], "complete": False}
            grants = {}
            def unknown(artifact, reason):
                if len(result["unknowns"]) >= 2 * MAX_OBJECTS:
                    raise AuthorityError("accounting_bounds_exceeded")
                result["unknowns"].append({"artifact_id": artifact, "reason": reason})

            for artifact, item in sorted(selected.items()):
                if time.monotonic() >= deadline:
                    raise AuthorityError("accounting_deadline")
                registered = (item.get("artifact_id") == artifact and item.get("origin_store_id") == state["store_id"]
                              and type(item.get("origin_generation")) is int and 0 < item["origin_generation"] <= task["generation"]
                              and isinstance(item.get("name"), str) and re.fullmatch(r"[0-9a-f]{32}\.blob", item["name"])
                              and item["name"] == artifact + ".blob")
                pre = identity(item)
                allocation = item.get("allocated_bytes")
                allocation = allocation if type(allocation) is int and allocation >= 0 else None
                creates = [row for row in ledger[artifact] if row[1] and row[1].get("kind") == "producer_create"]
                verified = False
                if registered and pre and allocation is not None and len(creates) == 1:
                    operation, body, outcome, receipt = creates[0]
                    initial = body.get("expected_identity")
                    verified = bool(re.fullmatch(r"producer:[0-9a-f]{64}", operation) and outcome == "created"
                                    and receipt and receipt.get("outcome") == "created" and receipt.get("artifact_id") == artifact
                                    and body.get("artifact_id") == artifact and body.get("name") == item["name"]
                                    and isinstance(initial, dict) and all(initial.get(k) == pre[k] for k in ("dev", "ino", "uid")))
                if not verified:
                    unknown(artifact, "creation_unverified")
                current, size, blocks = "unknown", None, None
                if registered and pre:
                    try:
                        st = os.stat(item["name"], dir_fd=root, follow_symlinks=False)
                    except FileNotFoundError:
                        current = "missing"
                    except OSError:
                        current = "unknown"
                    else:
                        if (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == state["root"]["uid"]
                                and st.st_dev == state["root"]["dev"] and _identity(st) == pre):
                            current, size, blocks = "present_verified", st.st_size, getattr(st, "st_blocks", 0) * 512
                        else:
                            current = "changed"
                elif registered:
                    try:
                        os.stat(item["name"], dir_fd=root, follow_symlinks=False)
                    except FileNotFoundError:
                        current = "missing"
                    except OSError:
                        pass
                claims = [claim for claim in state["claims"].values() if claim["artifact_id"] == artifact]
                result["artifacts"].append({"artifact_id": artifact, "class": item["class"], "disposable": item["disposable"],
                    "retired": item["retired"], "pending": item.get("pending", False), "origin_generation": item["origin_generation"],
                    "created_at": timestamp(item.get("created_at")), "identity": pre, "creation_verified": verified,
                    "created_bytes": pre["size"] if verified else None, "created_allocated_bytes": allocation if verified else None,
                    "current_status": current, "current_bytes": size, "current_allocated_bytes": blocks,
                    "reference_count": sum(c["kind"] == "reference" for c in claims), "lease_count": sum(c["kind"] == "lease" for c in claims)})
                result["audit"].append({"event": "creation", "artifact_id": artifact, "operation_id": creates[0][0] if len(creates) == 1 else None,
                                        "status": "verified" if verified else "unverified", "at": None})
                confirmed_missing = False
                for operation, body, outcome, receipt in ledger[artifact]:
                    if operation.startswith("producer:") or (body and body.get("kind") == "producer_create"):
                        continue
                    binding = False
                    if body and body.get("kind") == "retirement" and registered and pre:
                        approval_id = body.get("approval_id")
                        if isinstance(approval_id, str) and approval_id not in grants:
                            row = conn.execute("SELECT substr(body,1,65537) FROM approvals WHERE id=?", (approval_id,)).fetchone()
                            grants[approval_id] = metadata(row[0]) if row else None
                        grant = grants.get(approval_id) if isinstance(approval_id, str) else None
                        binding = bool(grant and body.get("store_id") == state["store_id"] and body.get("task_id") == task_id
                            and body.get("artifact_id") == artifact and body.get("operation_id") == operation
                            and body.get("expected_identity") == pre and grant.get("store_id") == state["store_id"]
                            and grant.get("task_id") == task_id and grant.get("approval_id") == approval_id
                            and grant.get("operation_id") == operation and grant.get("plan_digest") == body.get("plan_digest")
                            and isinstance(grant.get("artifact_ids"), list) and artifact in grant["artifact_ids"]
                            and len(grant["artifact_ids"]) <= MAX_OBJECTS and all(isinstance(x, str) for x in grant["artifact_ids"])
                            and len(set(grant["artifact_ids"])) == len(grant["artifact_ids"])
                            and all(state["artifacts"].get(x, {}).get("task_id") == task_id for x in grant["artifact_ids"])
                            and isinstance(body.get("plan_digest"), str) and re.fullmatch(r"[0-9a-f]{64}", body["plan_digest"]))
                    allowed = {"pending", "unlinked", "not_removed", "unknown", "reconciled_missing", "reconciled_present"}
                    safe_outcome = outcome if outcome in allowed else "unknown"
                    if outcome != "pending":
                        binding = bool(binding and receipt and receipt.get("outcome") == outcome
                            and all(receipt.get(k) == body.get(k) for k in ("store_id", "operation_id", "artifact_id", "plan_digest"))
                            and receipt.get("identity") == pre)
                    removed = None
                    if binding and outcome == "unlinked":
                        binding = type(receipt.get("removed_bytes")) is int and receipt["removed_bytes"] == pre["size"]
                        if binding:
                            removed = pre["size"]; confirmed_missing = True
                    elif binding and outcome == "not_removed":
                        binding = type(receipt.get("removed_bytes")) is int and receipt["removed_bytes"] == 0
                        removed = 0 if binding else None
                    if not binding or outcome in ("pending", "unknown", "reconciled_missing", "reconciled_present"):
                        unknown(artifact, "retirement_unverified" if not binding else "retirement_uncertain")
                    at = timestamp(receipt.get("at")) if receipt and binding else None
                    result["outcomes"].append({"operation_id": operation, "artifact_id": artifact, "outcome": safe_outcome,
                                               "binding_verified": binding, "removed_bytes": removed, "at": at})
                    result["audit"].append({"event": "retirement", "artifact_id": artifact, "operation_id": operation,
                                            "status": safe_outcome if binding else "unverified", "at": at})
                if current in ("changed", "unknown") or (current == "missing" and not confirmed_missing and verified):
                    unknown(artifact, "current_identity_unverified")
            if len(result["outcomes"]) > 2 * MAX_OBJECTS or len(result["audit"]) > 2 * MAX_OBJECTS:
                raise AuthorityError("accounting_bounds_exceeded")
            result["complete"] = not result["unknowns"] and not state["recovery_required"]
            return copy.deepcopy(result)

    @staticmethod
    def _pending(conn, state, task_id=None):
        if task_id is not None:
            _id(task_id)
        result = []
        for operation, artifact, body, status in conn.execute("SELECT operation,artifact,body,outcome FROM intents WHERE outcome IN ('pending','unknown') ORDER BY operation,artifact"):
            item = state["artifacts"][artifact]
            if task_id is None or item["task_id"] == task_id:
                intent = _strict_json(body)
                result.append({"operation_id": operation, "artifact_id": artifact, "task_id": item["task_id"],
                               "plan_digest": intent.get("plan_digest"), "kind": intent.get("kind", "retirement"),
                               "status": status, "outcome": status})
        return result

    def pending_operations(self, task_id=None):
        """Trusted read-only recovery discovery, including during recovery gate."""
        with self._locked() as (conn, state, root, deadline):
            return self._pending(conn, state, task_id)

    def pending_inflight_scope_reviews(self, task_id=None):
        """Owner-only discovery of grants before or after a durable unlink.

        The retired-intent listing alone does not reveal an approved grant
        whose collector was interrupted before prepare(), or a reconciled
        intent whose original approval remains unresolved. No owner tokens,
        raw paths or artifact contents are returned.
        """
        if task_id is not None:
            _id(task_id)
        with self._locked() as (conn, state, root, deadline):
            rows = []
            for scope in state.get("inflight_policies", {}).values():
                operation_id = scope.get("pending_operation_id")
                if (not operation_id or (task_id is not None
                                         and scope["task_id"] != task_id)):
                    continue
                records = conn.execute(
                    "SELECT outcome FROM intents WHERE operation=?",
                    (operation_id,)).fetchall()
                status = "NO_INTENT_REVIEW_REQUIRED" if not records else (
                    "RECOVERY_REQUIRED" if any(x[0] in ("pending", "unknown") for x in records)
                    else "OWNER_SETTLEMENT_REVIEW_REQUIRED")
                rows.append({"task_id": scope["task_id"], "scope_id": scope["scope_id"],
                             "operation_id": operation_id,
                             "status": status,
                             "intents": len(records),
                             "scope_revoked": bool(scope["revoked"]),
                             "owner_action": "inspect exact operation; reconcile, confirm or settle"})
            return sorted(rows, key=lambda x: (x["task_id"], x["scope_id"]))

    @staticmethod
    def _snapshot(state, task_id):
        task = state["tasks"].get(_id(task_id))
        if task is None:
            raise AuthorityError("unknown_task")
        artifacts = [x for x in state["artifacts"].values() if x["task_id"] == task_id]
        ids = {x["artifact_id"] for x in artifacts}
        # Acquisition provenance is internal; keep the existing exact public
        # snapshot/plan schema and all live claim protection fields unchanged.
        claims = [{k: v for k, v in x.items() if k != "acquisition_request_id"}
                  for x in state["claims"].values() if x["artifact_id"] in ids]
        return copy.deepcopy({"store_id": state["store_id"], "broker_epoch": state["broker_epoch"], "revision": state["revision"],
                              "task_id": task_id, "producer_generation": task["generation"], "task_status": task["status"],
                              "terminal_at": task["terminal_at"], "grace_seconds": task["grace_seconds"], "root": state["root"],
                              "artifacts": artifacts, "references": [x for x in claims if x["kind"] == "reference"],
                              "registered_names": sorted(x["name"] for x in state["artifacts"].values()),
                              "inventory": list(state["artifacts"].values()),
                              "leases": [x for x in claims if x["kind"] == "lease"], "recovery_required": state["recovery_required"]})

    @staticmethod
    def _reviewed_scope(state, task_id, scope_id):
        """Validate a prior exact-owner scope review; never producer authority."""
        ident = _id(scope_id)
        task = state["tasks"].get(_id(task_id))
        policy = state.get("inflight_policies", {}).get(ident)
        if (state.get("inflight_scope_version") != 1 or task is None
                or task["status"] != "active" or policy is None
                or policy["store_id"] != state["store_id"] or policy["task_id"] != task_id
                or policy["producer_generation"] != task["generation"]
                or policy["root"] != {k: state["root"][k] for k in ("dev", "ino", "uid")}
                or policy.get("boot_id") != _boot_identity()
                or policy["revoked"] or _now() >= _seconds(policy["expires_at"])
                or not isinstance(policy.get("monotonic_issued"), (float, int))
                or not isinstance(policy.get("monotonic_expires"), (float, int))
                or time.monotonic() < policy["monotonic_issued"]
                or time.monotonic() >= policy["monotonic_expires"]
                or not isinstance(policy.get("continuous_issued"), (float, int))
                or not isinstance(policy.get("continuous_expires"), (float, int))
                or not policy["continuous_issued"] <= _continuous_time() < policy["continuous_expires"]):
            raise AuthorityError("inflight_reviewed_scope_required")
        return policy

    def review_inflight_scope(self, task_id, *, review_id, max_objects=16,
                              max_bytes=4 * 1024 * 1024, ttl_seconds=900):
        """Trusted-owner approval of a *bounded* future broker-temp policy.

        This distinct operation MUST follow an independent operator review.
        A producer or skill cannot call it via the broker. Every later exact
        plan is still checked, and cumulative budget is durably charged before
        any collection effect. Unknown and legacy files are never included.
        """
        _id(review_id)
        if (type(max_objects) is not int or not 1 <= max_objects <= 32
                or type(max_bytes) is not int or not 1 <= max_bytes <= 16 * 1024 * 1024
                or type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600):
            raise AuthorityError("invalid_inflight_scope_budget")
        with self._locked() as (conn, state, root, deadline):
            self._gate(state)
            task = state["tasks"].get(_id(task_id))
            if (state.get("inflight_scope_version") != 1
                    or "inflight_policies" not in state or task is None
                    or task["status"] != "active"):
                raise AuthorityError("inflight_scope_new_store_active_task_required")
            # A lost owner response must NOT mint another budget under one
            # operator decision. Bind review IDs durably to exact payloads.
            for existing in state["inflight_policies"].values():
                if existing["review_id"] == review_id:
                    if (existing["task_id"] != task_id
                            or existing["max_objects"] != max_objects
                            or existing["max_bytes"] != max_bytes
                            or existing["requested_ttl_seconds"] != ttl_seconds):
                        raise AuthorityError("inflight_review_replay_changed")
                    return copy.deepcopy(existing)
            scope_id = uuid.uuid4().hex
            policy = {"scope_id": scope_id, "review_id": review_id,
                      "requested_ttl_seconds": ttl_seconds,
                      "boot_id": _boot_identity(),
                      "monotonic_issued": time.monotonic(),
                      "monotonic_expires": time.monotonic() + ttl_seconds,
                      "continuous_issued": _continuous_time(),
                      "continuous_expires": _continuous_time() + ttl_seconds,
                      "pending_operation_id": None,
                      "store_id": state["store_id"], "task_id": task_id,
                      "producer_generation": task["generation"],
                      "root": {k: state["root"][k] for k in ("dev", "ino", "uid")},
                      "artifact_class": "temp", "max_objects": max_objects,
                      "max_bytes": max_bytes, "used_objects": 0, "used_bytes": 0,
                      "expires_at": _iso(_now() + ttl_seconds), "revoked": False}
            state["inflight_policies"][scope_id] = policy
            state["revision"] += 1
            self._commit(conn, state)
            return copy.deepcopy(policy)

    def inspect_inflight_scope(self, task_id, scope_id):
        with self._locked() as (conn, state, root, deadline):
            self._gate(state)
            return copy.deepcopy(self._reviewed_scope(state, task_id, scope_id))

    def revoke_inflight_scope(self, task_id, scope_id):
        """Trusted owner may revoke even if the scope expired or task paused.

        Revocation is a one-way safety operation. A clock jump that makes
        consent appear expired must never prevent the owner from cancelling
        it permanently before a later time correction.
        """
        with self._locked() as (conn, state, root, deadline):
            policy = state.get("inflight_policies", {}).get(_id(scope_id))
            if (policy is None or policy.get("store_id") != state["store_id"]
                    or policy.get("task_id") != _id(task_id)
                    or policy.get("root") !=
                       {k: state["root"][k] for k in ("dev", "ino", "uid")}):
                raise AuthorityError("inflight_scope_revocation_owner_mismatch")
            if not policy["revoked"]:
                policy["revoked"] = True
                state["revision"] += 1
                self._commit(conn, state)
            return {"scope_id": scope_id, "revoked": True}

    def approve(self, task_id, plan_digest, artifact_ids, expected_revision, operation_id, ttl_seconds=30,
                *, scope_id=None, deadline=None):
        _collection_id(operation_id)
        if not isinstance(plan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", plan_digest) or not artifact_ids or len(set(artifact_ids)) != len(artifact_ids):
            raise AuthorityError("invalid_approval_payload")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 300:
            raise AuthorityError("invalid_approval_expiry")
        with self._locked(deadline) as (conn, state, root, limit):
            self._gate(state)
            snap = self._snapshot(state, task_id)
            if type(expected_revision) is not int or state["revision"] != expected_revision:
                raise AuthorityError("reviewed_revision_changed")
            for artifact in artifact_ids:
                if self._item(state, artifact)["task_id"] != task_id:
                    raise AuthorityError("approval_object_owner_mismatch")
            binding = {"store_id": state["store_id"], "task_id": task_id, "producer_generation": snap["producer_generation"],
                       "plan_digest": plan_digest, "artifact_ids": sorted(artifact_ids), "revision": expected_revision, "operation_id": operation_id}
            if scope_id is not None:
                binding["scope_id"] = _id(scope_id)
            for (body,) in conn.execute("SELECT body FROM approvals"):
                old = _strict_json(body)
                if old["operation_id"] == operation_id:
                    if any(old[k] != v for k, v in binding.items()):
                        raise AuthorityError("idempotency_payload_changed")
                    return old
            policy = None
            if scope_id is not None:
                # Durable per-task in-flight operation gate. No alternate
                # previously approved scope can bypass a missing completion
                # receipt after any crash, timeout or caught exception.
                if any(p["task_id"] == task_id and p.get("pending_operation_id")
                       for p in state.get("inflight_policies", {}).values()):
                    raise AuthorityError("inflight_prior_operation_needs_owner_reconciliation")
                policy = self._reviewed_scope(state, task_id, scope_id)
                # Multi-object failure is not an atomic batch. Automatic
                # scopes grant exactly ONE object per reviewed plan; manual
                # exact-set approvals retain the legacy multi-object path.
                if len(artifact_ids) != 1:
                    raise AuthorityError("inflight_scope_single_artifact_only")
                batch_bytes = 0
                for artifact_id in artifact_ids:
                    item = self._item(state, artifact_id)
                    if (item["origin_store_id"] != state["store_id"]
                            or item["class"] != policy["artifact_class"]
                            or not item["disposable"] or not item.get("inflight_sealed_at")
                            or item["origin_generation"] != policy["producer_generation"]
                            or any(claim["artifact_id"] == artifact_id for claim in state["claims"].values())):
                        raise AuthorityError("inflight_policy_artifact_not_eligible")
                    batch_bytes += item["size"]
                if (policy["used_objects"] + len(artifact_ids) > policy["max_objects"]
                        or policy["used_bytes"] + batch_bytes > policy["max_bytes"]):
                    raise AuthorityError("inflight_scope_quota_exhausted")
                policy["used_objects"] += len(artifact_ids)
                policy["used_bytes"] += batch_bytes
                policy["pending_operation_id"] = operation_id
            if time.monotonic() >= limit:
                raise AuthorityError("approval_deadline_expired")
            grant_expiry = _now() + ttl_seconds
            monotonic_expiry = time.monotonic() + ttl_seconds
            continuous_expiry = _continuous_time() + ttl_seconds
            if policy is not None:
                grant_expiry = min(grant_expiry, _seconds(policy["expires_at"]))
                monotonic_expiry = min(monotonic_expiry, policy["monotonic_expires"])
                continuous_expiry = min(continuous_expiry, policy["continuous_expires"])
            grant = dict(binding, approval_id=uuid.uuid4().hex,
                         boot_id=_boot_identity(),
                         expires_at=_iso(grant_expiry),
                         monotonic_issued=time.monotonic(),
                         monotonic_expires=monotonic_expiry,
                         continuous_issued=_continuous_time(),
                         continuous_expires=continuous_expiry)
            self._commit(conn, state, [("INSERT INTO approvals VALUES(?,?)", (grant["approval_id"], _json(grant)))],
                         deadline=limit if deadline is not None else None)
            if policy is not None:
                with self._auto_permits_guard:
                    self._auto_permits[grant["approval_id"]] = (
                        operation_id, task_id, expected_revision,
                        threading.current_thread(), min(limit, monotonic_expiry))
            return grant

    @staticmethod
    def _pending_inflight_policy(state, task_id, scope_id, operation_id):
        """Resolve immutable operation binding without requiring an unexpired scope.

        Post-effect ACK and recovery must work after pause/resume/expiry. They
        may only settle an earlier reviewed operation, never issue a new grant.
        """
        scope_id, operation_id = _id(scope_id), _collection_id(operation_id)
        task = state["tasks"].get(_id(task_id))
        policy = state.get("inflight_policies", {}).get(scope_id)
        if (task is None or policy is None or policy.get("task_id") != task_id
                or policy.get("store_id") != state["store_id"]
                or policy.get("pending_operation_id") != operation_id):
            raise AuthorityError("inflight_operation_ack_binding_mismatch")
        return policy

    @staticmethod
    def _verify_inflight_operation(conn, state, root, task_id, policy, operation_id):
        """Check original owner approval, intent and exact durable outcome.

        Returns one of confirmed_unlinked, reconciled_*, not_removed, no_intent.
        Never infers successful deletion from a missing file or an empty result.
        """
        approval_rows = conn.execute("SELECT body FROM approvals").fetchall()
        grants = [_strict_json(r[0]) for r in approval_rows
                  if _strict_json(r[0]).get("operation_id") == operation_id]
        if len(grants) != 1:
            raise AuthorityError("inflight_settlement_grant_missing_or_ambiguous")
        grant = grants[0]
        if (grant.get("scope_id") != policy["scope_id"]
                or grant.get("store_id") != state["store_id"]
                or grant.get("task_id") != task_id
                or grant.get("producer_generation") != policy["producer_generation"]
                or len(grant.get("artifact_ids", [])) != 1):
            raise AuthorityError("inflight_settlement_grant_mismatch")
        artifact_id = grant["artifact_ids"][0]
        item = state["artifacts"].get(artifact_id)
        if (item is None or item["task_id"] != task_id or
                item["origin_store_id"] != state["store_id"]):
            raise AuthorityError("inflight_settlement_object_mismatch")
        rows = conn.execute(
            "SELECT artifact,body,outcome,receipt FROM intents WHERE operation=?",
            (operation_id,)).fetchall()
        if not rows:
            # Every executor retirement durably writes an intent before
            # unlink, under the SAME broker mutex/flock used by settlement.
            # Owner's revision change below fences a not-yet-started executor.
            return "no_intent", artifact_id
        if len(rows) != 1 or rows[0][0] != artifact_id:
            raise AuthorityError("inflight_settlement_intent_mismatch")
        _, body_raw, outcome, receipt_raw = rows[0]
        if outcome in ("pending", "unknown"):
            raise AuthorityError("RECOVERY_REQUIRED")
        body = _strict_json(body_raw)
        if (body.get("kind") != "retirement"
                or body.get("store_id") != state["store_id"]
                or body.get("task_id") != task_id
                or body.get("operation_id") != operation_id
                or body.get("artifact_id") != artifact_id
                or body.get("plan_digest") != grant.get("plan_digest")
                or body.get("approval_id") != grant.get("approval_id")
                or any(body.get("expected_identity", {}).get(key) != item[key]
                       for key in IDENTITY_FIELDS)):
            raise AuthorityError("inflight_settlement_intent_mismatch")
        if receipt_raw is None:
            raise AuthorityError("inflight_settlement_receipt_missing")
        receipt = _strict_json(receipt_raw)
        if (not isinstance(receipt, dict) or receipt.get("outcome") != outcome
                or receipt.get("store_id") != state["store_id"]
                or receipt.get("operation_id") != operation_id
                or receipt.get("artifact_id") != artifact_id
                or receipt.get("plan_digest") != body["plan_digest"]
                or receipt.get("identity") != body["expected_identity"]
                or not item["retired"] or item["pending"]):
            raise AuthorityError("inflight_settlement_receipt_mismatch")
        try:
            found = os.stat(item["name"], dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            found = None
        if outcome == "unlinked":
            post = receipt.get("post_unlink")
            expected = body["expected_identity"]
            if (found is not None or receipt.get("namespace_absent") is not True
                    or not isinstance(post, dict)
                    or (post.get("dev"), post.get("ino"), post.get("nlink")) !=
                       (expected["dev"], expected["ino"], 0)
                    or type(receipt.get("removed_bytes")) is not int
                    or receipt["removed_bytes"] != item["size"]):
                raise AuthorityError("inflight_settlement_unlink_unverified")
            return "confirmed_unlinked", artifact_id
        if outcome in ("reconciled_missing", "reconciled_present", "not_removed"):
            if outcome == "reconciled_present":
                if (found is None or _identity(found) != body["expected_identity"]):
                    raise AuthorityError("inflight_settlement_reconciled_identity_changed")
            elif outcome == "reconciled_missing" and found is not None:
                raise AuthorityError("inflight_settlement_reconciled_identity_changed")
            elif outcome == "not_removed" and (
                found is None or _identity(found) != body["expected_identity"]):
                raise AuthorityError("inflight_settlement_not_removed_identity_changed")
            return outcome, artifact_id
        raise AuthorityError("inflight_settlement_outcome_unverified")

    def discard_auto_permit(self, operation_id):
        """No effect retry after an interrupted owner-side collector cycle."""
        with self._auto_permits_guard:
            for grant_id, proof in list(self._auto_permits.items()):
                if proof[0] == operation_id:
                    del self._auto_permits[grant_id]

    def _consume_auto_permit(self, grant, task_id, expected_revision):
        if os.getpid() != self._pid:
            raise AuthorityError("inherited_owner_auto_permit_refused")
        with self._auto_permits_guard:
            proof = self._auto_permits.pop(grant["approval_id"], None)
        if (proof is None or proof[:3] != (grant["operation_id"], task_id, expected_revision)
                or proof[3] is not threading.current_thread() or time.monotonic() >= proof[4]):
            raise AuthorityError("inflight_live_dispatch_permit_required")
        return proof[4]

    def cancel_undispatched_inflight(self, task_id, scope_id, operation_id, approval_id, *,
                                    expected_revision, plan_digest, deadline=None):
        """Cancel this live attempt's stale approval only with proof of no dispatch.

        This is not incident settlement or replay authority. The original issuing
        thread must still own its unused permit; ANY intent or uncertain state
        refuses. Keep the approval and charged quota, durably fence the old plan,
        and let a later ordinary cycle review a wholly new plan and operation.
        """
        _id(task_id); _id(scope_id); _id(approval_id); _collection_id(operation_id)
        if (type(expected_revision) is not int or expected_revision < 0
                or not isinstance(plan_digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", plan_digest)):
            raise AuthorityError("invalid_inflight_cancellation_binding")
        binding = {"task_id": task_id, "scope_id": scope_id, "operation_id": operation_id,
                   "approval_id": approval_id, "revision": expected_revision,
                   "plan_digest": plan_digest}
        # Public cache domains are owner:<request_id> and producer:<request_id>.
        # This separate domain cannot alias a caller-chosen public request ID.
        cache_key = "inflight-cancel:" + operation_id
        payload_hash = _hash(binding)
        with self._locked(deadline) as (conn, state, root, limit):
            self._gate(state)
            policy = self._pending_inflight_policy(state, task_id, scope_id, operation_id)
            self._reviewed_scope(state, task_id, scope_id)
            row = conn.execute("SELECT body FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is None:
                raise AuthorityError("inflight_cancellation_grant_missing")
            grant = _strict_json(row[0])
            if (any(grant.get(key) != value for key, value in binding.items())
                    or grant.get("store_id") != state["store_id"]
                    or grant.get("producer_generation") != policy["producer_generation"]
                    or type(grant.get("artifact_ids")) is not list
                    or len(grant["artifact_ids"]) != 1
                    or type(state["revision"]) is not int
                    or state["revision"] <= expected_revision):
                raise AuthorityError("inflight_cancellation_grant_mismatch")
            issued, expiry = grant.get("monotonic_issued"), grant.get("monotonic_expires")
            cissued, cexpiry = grant.get("continuous_issued"), grant.get("continuous_expires")
            if (grant.get("boot_id") != _boot_identity()
                    or type(issued) not in (int, float) or type(expiry) not in (int, float)
                    or not issued <= time.monotonic() < expiry
                    or type(cissued) not in (int, float) or type(cexpiry) not in (int, float)
                    or not cissued <= _continuous_time() < cexpiry
                    or _now() >= _seconds(grant["expires_at"])):
                raise AuthorityError("inflight_cancellation_grant_expired")
            if any(p["task_id"] == task_id and p.get("pending_operation_id")
                   and p["scope_id"] != scope_id
                   for p in state.get("inflight_policies", {}).values()):
                raise AuthorityError("inflight_cancellation_other_operation_pending")
            if conn.execute("SELECT 1 FROM intents WHERE operation=? LIMIT 1", (operation_id,)).fetchone():
                raise AuthorityError("inflight_cancellation_has_intent")
            artifact_id = grant["artifact_ids"][0]
            item = self._item(state, artifact_id)
            if (item["task_id"] != task_id or item["origin_store_id"] != state["store_id"]
                    or item["origin_generation"] != policy["producer_generation"]
                    or item["class"] != policy["artifact_class"] or not item["disposable"]
                    or not item.get("inflight_sealed_at")
                    or any(c["artifact_id"] == artifact_id for c in state["claims"].values())):
                raise AuthorityError("inflight_cancellation_artifact_unverified")
            observed = os.stat(item["name"], dir_fd=root, follow_symlinks=False)
            if (not stat.S_ISREG(observed.st_mode) or stat.S_IMODE(observed.st_mode) != 0o600
                    or observed.st_nlink != 1 or observed.st_dev != state["root"]["dev"]
                    or observed.st_uid != os.getuid()
                    or _identity(observed) != {key: item[key] for key in IDENTITY_FIELDS}):
                raise AuthorityError("inflight_cancellation_artifact_changed")
            if self._owner_replay(conn, cache_key, payload_hash) is not None:
                raise AuthorityError("inflight_cancellation_already_recorded")
            # Consume the exact issuing process/thread's single-use proof before
            # persistence. A failed commit NEVER restores an old dispatch permit.
            permit_deadline = self._consume_auto_permit(grant, task_id, expected_revision)
            policy["pending_operation_id"] = None
            state["revision"] += 1
            result = {"status": "CANCELLED_UNDISPATCHED", **binding,
                      "store_id": state["store_id"], "artifact_id": artifact_id,
                      "cancelled_at_revision": state["revision"],
                      "removed_objects": 0, "removed_bytes": 0, "quota_refunded": False}
            self._commit(conn, state,
                         [("INSERT INTO requests VALUES(?,?,?)", (cache_key, payload_hash, _json(result)))],
                         deadline=min(limit, permit_deadline, expiry, policy["monotonic_expires"]))
            # A commit-response failure is not success to this caller. The durable
            # record may exist, but the collector still follows its review block.
            return result

    def confirm_inflight_operation(self, task_id, scope_id, operation_id):
        """ACK a verified unlink; never extend an expired/revoked policy."""
        with self._locked() as (conn, state, root, deadline):
            self._gate(state)
            policy = self._pending_inflight_policy(state, task_id, scope_id, operation_id)
            outcome, artifact_id = self._verify_inflight_operation(
                conn, state, root, task_id, policy, operation_id)
            if outcome != "confirmed_unlinked":
                raise AuthorityError("inflight_operation_unlink_not_verified")
            policy["pending_operation_id"] = None
            state["revision"] += 1
            self._commit(conn, state)
            return {"scope_id": scope_id, "operation_id": operation_id,
                    "confirmed": True, "artifact_id": artifact_id}

    def settle_inflight_operation(self, task_id, scope_id, operation_id, *,
                                  settlement_review_id, acknowledge_uncertain=False):
        """Explicit trusted-owner recovery with an independent review receipt.

        This deliberately REVOKES all prior task scopes and increments revision
        to fence an old approved plan. No producer RPC path exposes settlement.
        Unknown physical effects are not attributed as successful removals.
        """
        _id(settlement_review_id)
        if type(acknowledge_uncertain) is not bool or not acknowledge_uncertain:
            raise AuthorityError("explicit_owner_incident_review_required")
        with self._locked() as (conn, state, root, deadline):
            self._gate(state)  # unresolved physical effect must be reconciled first
            settlements = state.setdefault("inflight_settlements", {})
            old = settlements.get(settlement_review_id)
            if old is not None:
                if (old.get("task_id"), old.get("scope_id"), old.get("operation_id")) != (
                        task_id, scope_id, operation_id):
                    raise AuthorityError("inflight_settlement_replay_changed")
                return copy.deepcopy(old)
            if len(settlements) >= 2048:
                raise AuthorityError("inflight_settlement_capacity_review_required")
            policy = self._pending_inflight_policy(state, task_id, scope_id, operation_id)
            outcome, artifact_id = self._verify_inflight_operation(
                conn, state, root, task_id, policy, operation_id)
            for prior in state.get("inflight_policies", {}).values():
                if prior["task_id"] == task_id:
                    prior["revoked"] = True
            policy["pending_operation_id"] = None
            result = {"task_id": task_id, "scope_id": scope_id,
                      "operation_id": operation_id,
                      "artifact_id": artifact_id, "observed_outcome": outcome,
                      "settlement_review_id": settlement_review_id,
                      "deleted_bytes_claimed": None,
                      "requires_new_scope_review": True}
            settlements[settlement_review_id] = result
            state["revision"] += 1
            self._commit(conn, state)
            return copy.deepcopy(result)

    @contextmanager
    def transaction(self, task_id, expected_revision=None, deadline=None):
        with self._locked(deadline) as (conn, state, root, limit):
            self._gate(state)
            if expected_revision is not None and (type(expected_revision) is not int or state["revision"] != expected_revision):
                raise AuthorityError("reviewed_revision_changed")
            fence = Fence(self, conn, state, root, limit, task_id, expected_revision)
            try:
                yield fence
            finally:
                fence.active = False

    def receipt(self, operation_id, artifact_id):
        with self._locked() as (conn, state, root, deadline):
            row = conn.execute("SELECT receipt FROM intents WHERE operation=? AND artifact=?", (_id(operation_id), _id(artifact_id))).fetchone()
            return _strict_json(row[0]) if row and row[0] else None

    def operation_receipts(self, operation_id, plan_digest, approval_id, artifact_ids, *, deadline=None):
        _collection_id(operation_id)
        with self._locked(deadline) as (conn, state, root, limit):
            row = conn.execute("SELECT body FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if row is None:
                raise AuthorityError("approval_missing")
            grant = _strict_json(row[0])
            if (grant["store_id"] != state["store_id"] or grant["approval_id"] != approval_id
                    or grant["operation_id"] != operation_id or grant["plan_digest"] != plan_digest or grant["artifact_ids"] != sorted(artifact_ids)):
                raise AuthorityError("idempotency_payload_changed")
            rows = conn.execute("SELECT artifact,body,outcome,receipt FROM intents WHERE operation=? ORDER BY artifact", (operation_id,)).fetchall()
            seen = set()
            for artifact, raw, outcome, receipt in rows:
                body = _strict_json(raw)
                if (body.get("kind") != "retirement" or body.get("store_id") != state["store_id"]
                        or body.get("task_id") != grant["task_id"] or state["artifacts"].get(artifact, {}).get("task_id") != grant["task_id"]
                        or body.get("operation_id") != operation_id or body.get("artifact_id") != artifact
                        or body.get("plan_digest") != plan_digest or body.get("approval_id") != approval_id
                        or artifact not in artifact_ids or artifact in seen):
                    raise AuthorityError("operation_receipt_binding_mismatch")
                seen.add(artifact)
            if any(outcome in ("pending", "unknown") for _, _, outcome, _ in rows):
                raise AuthorityError("RECOVERY_REQUIRED")
            receipts = [_strict_json(receipt) for _, _, _, receipt in rows]
            for (_, raw, outcome, _), receipt in zip(rows, receipts):
                body = _strict_json(raw)
                if (outcome not in ("unlinked", "not_removed", "reconciled_missing", "reconciled_present")
                        or not isinstance(receipt, dict) or receipt.get("outcome") != outcome
                        or any(receipt.get(k) != body[k] for k in ("store_id", "operation_id", "artifact_id", "plan_digest"))
                        or receipt.get("identity") != body["expected_identity"]):
                    raise AuthorityError("operation_receipt_binding_mismatch")
            if receipts and len(receipts) != len(artifact_ids):
                raise AuthorityError("partial_operation_replan", receipts=receipts)
            return receipts or None

    def reconcile(self, operation_id, artifact_id):
        with self._locked() as (conn, state, root, deadline):
            row = conn.execute("SELECT body,outcome,receipt FROM intents WHERE operation=? AND artifact=?", (_id(operation_id), _id(artifact_id))).fetchone()
            if not row:
                raise AuthorityError("intent_missing")
            if row[1] not in ("pending", "unknown"):
                return _strict_json(row[2])
            body = _strict_json(row[0])
            item = state["artifacts"][artifact_id]
            try:
                observed = os.stat(item["name"], dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                outcome = "reconciled_missing"
            else:
                expected = body.get("expected_identity")
                if not expected or not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1 or (observed.st_dev, observed.st_ino, observed.st_uid) != (expected["dev"], expected["ino"], expected["uid"]):
                    raise AuthorityError("reconciliation_identity_unknown")
                outcome = "reconciled_present"
            item.update(retired=True, pending=False)
            result = {"store_id": state["store_id"], "operation_id": operation_id, "artifact_id": artifact_id,
                      "plan_digest": body.get("plan_digest"), "identity": body.get("expected_identity"),
                      "outcome": outcome, "removed_bytes": None, "allocated_bytes": None,
                      "causality": "unknown", "at": _iso()}
            pending = conn.execute("SELECT COUNT(*) FROM intents WHERE outcome IN ('pending','unknown') AND NOT(operation=? AND artifact=?)", (operation_id, artifact_id)).fetchone()[0]
            state["recovery_required"] = bool(pending)
            # An uncertain effect voids every prior automatic authorization;
            # a new independent scope review is required even after reconcile.
            for policy in state.get("inflight_policies", {}).values():
                policy["revoked"] = True
            state["revision"] += 1
            self._commit(conn, state, [("UPDATE intents SET outcome=?,receipt=? WHERE operation=? AND artifact=?", (outcome, _json(result), operation_id, artifact_id))])
            return result


class Fence:
    def __init__(self, owner, conn, state, root, deadline, task_id, reviewed_revision):
        self.owner, self.conn, self.state = owner, conn, state
        self.root_fd, self.deadline, self.task_id = root, deadline, task_id
        self.reviewed_revision = reviewed_revision
        self.original_generation = state["tasks"][_id(task_id)]["generation"]
        self.cleanup_epoch = uuid.uuid4().hex
        self.nonce = secrets.token_hex(16)
        self.active = True

    def snapshot(self):
        self.check()
        result = self.owner._snapshot(self.state, self.task_id)
        result["pending_operations"] = self.owner._pending(self.conn, self.state, self.task_id)
        return result

    def check(self, prepared_intent=None):
        if not self.active or os.getpid() != self.owner._pid or time.monotonic() >= self.deadline:
            raise AuthorityError("fence_inactive_or_expired")
        st = os.fstat(self.root_fd)
        if (st.st_dev, st.st_ino, st.st_uid) != (self.state["root"]["dev"], self.state["root"]["ino"], self.state["root"]["uid"]):
            raise AuthorityError("managed_root_identity_changed")
        if prepared_intent is not None:
            if not isinstance(prepared_intent, PreparedIntent) or prepared_intent.fence_nonce != self.nonce or prepared_intent.cleanup_epoch != self.cleanup_epoch:
                raise AuthorityError("foreign_prepared_intent")
            row = self.conn.execute("SELECT hash,outcome FROM intents WHERE operation=? AND artifact=?", (prepared_intent.operation_id, prepared_intent.artifact_id)).fetchone()
            if not row or row != (prepared_intent.payload_hash, "pending"):
                raise AuthorityError("intent_not_pending")
            body = _strict_json(self.conn.execute("SELECT body FROM intents WHERE operation=? AND artifact=?", (prepared_intent.operation_id, prepared_intent.artifact_id)).fetchone()[0])
            if (prepared_intent.expected_identity != body["expected_identity"] or prepared_intent.store_id != body["store_id"] or prepared_intent.plan_digest != body["plan_digest"]):
                raise AuthorityError("prepared_intent_changed")
            # Last-moment effect-admission check: granting and preparing before
            # expiry do not let unlink proceed AFTER independent owner consent
            # expires or a scope becomes invalid.
            grant_row = self.conn.execute("SELECT body FROM approvals WHERE id=?",
                                          (body["approval_id"],)).fetchone()
            if grant_row is None:
                raise AuthorityError("prepared_intent_approval_missing")
            grant = _strict_json(grant_row[0])
            if grant.get("boot_id") != _boot_identity():
                raise AuthorityError("approval_boot_identity_unverified")
            if grant.get("scope_id") is not None:
                policy = self.owner._reviewed_scope(self.state, self.task_id,
                                                     grant["scope_id"])
                if policy.get("pending_operation_id") != prepared_intent.operation_id:
                    raise AuthorityError("inflight_effect_consent_expired")
            # Every final unlink (including manually approved legacy exact
            # plans) must still be inside grant expiry; enforce after slow
            # registry/approval reads, with a *second* monotonic sample after
            # reading wall time so consent expiry between samples refuses.
            if _now() >= _seconds(grant["expires_at"]):
                raise AuthorityError("inflight_effect_consent_expired")
            issued, expiry = grant.get("monotonic_issued"), grant.get("monotonic_expires")
            if (type(issued) not in (int, float) or type(expiry) not in (int, float)
                    or issued >= expiry or not issued <= time.monotonic() < expiry):
                # An approval predating the monotonic grant protocol is not
                # trusted for a new unlink. The owner must issue a new plan.
                raise AuthorityError("inflight_effect_consent_expired")
            if grant.get("scope_id") is not None:
                now = time.monotonic()
                if (now < policy["monotonic_issued"]
                        or now >= policy["monotonic_expires"]
                        or _now() >= _seconds(policy["expires_at"])):
                    raise AuthorityError("inflight_effect_consent_expired")
                # Close the last wall-clock -> monotonic scheduling gap.
                if time.monotonic() >= policy["monotonic_expires"]:
                    raise AuthorityError("inflight_effect_consent_expired")
        if time.monotonic() >= self.deadline:
            raise AuthorityError("fence_inactive_or_expired")

    def unlink_prepared(self, intent, name, observed):
        """Last verified admission and the unlink syscall in one owner method.

        A separate authorization check followed by more bookkeeping cannot
        protect against TTL expiry during that bookkeeping. All slow checks
        occur before this final, immediately adjacent admission. This is a
        bounded broker-owned file, never arbitrary user or native cache data.
        """
        self.check(intent)
        if not isinstance(observed, dict) or not isinstance(name, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
            raise AuthorityError("invalid_prepared_unlink_identity")
        st = os.stat(name, dir_fd=self.root_fd, follow_symlinks=False)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or any((getattr(st, "st_" + key) if key not in ("mtime_ns", "ctime_ns")
                        else getattr(st, "st_" + key)) != observed.get(key)
                       for key in ("dev", "ino", "uid", "size", "mtime_ns", "ctime_ns"))):
            raise AuthorityError("preunlink_file_identity_changed")
        row = self.conn.execute(
            "SELECT body FROM intents WHERE operation=? AND artifact=?",
            (intent.operation_id, intent.artifact_id)).fetchone()
        if row is None:
            raise AuthorityError("prepared_intent_missing")
        body = _strict_json(row[0])
        item = self.state["artifacts"].get(intent.artifact_id)
        if (item is None or item.get("retired") is not True or not item.get("pending")
                or item.get("task_id") != self.task_id
                or item.get("name") != name or body.get("name") != name
                or body.get("artifact_id") != intent.artifact_id
                or body.get("expected_identity") != intent.expected_identity
                or any(observed.get(key) != intent.expected_identity[key]
                       for key in IDENTITY_FIELDS)):
            raise AuthorityError("prepared_unlink_target_mismatch")
        grant_row = self.conn.execute("SELECT body FROM approvals WHERE id=?",
                                      (body["approval_id"],)).fetchone()
        if grant_row is None:
            raise AuthorityError("prepared_unlink_approval_missing")
        grant = _strict_json(grant_row[0])
        issued, expiry = grant.get("monotonic_issued"), grant.get("monotonic_expires")
        cissued, cexpiry = grant.get("continuous_issued"), grant.get("continuous_expires")
        if (grant.get("boot_id") != _boot_identity()
                or type(issued) not in (int, float)
                or type(expiry) not in (int, float) or issued >= expiry
                or type(cissued) not in (int, float)
                or type(cexpiry) not in (int, float) or cissued >= cexpiry
                or not cissued <= _continuous_time() < cexpiry):
            raise AuthorityError("prepared_unlink_legacy_approval_refused")
        max_deadline = min(self.deadline, expiry)
        continuous_deadline = cexpiry
        if grant.get("scope_id") is not None:
            policy = self.owner._reviewed_scope(self.state, self.task_id, grant["scope_id"])
            if policy.get("pending_operation_id") != intent.operation_id:
                raise AuthorityError("inflight_effect_consent_expired")
            max_deadline = min(max_deadline, policy["monotonic_expires"])
            continuous_deadline = min(continuous_deadline, policy["continuous_expires"])
        # UTC is evaluated before the final monotonic sample. The syscall is
        # the next operation; no extraneous timestamps or I/O may intervene.
        if _now() >= _seconds(grant["expires_at"]):
            raise AuthorityError("inflight_effect_consent_expired")
        if grant.get("scope_id") is not None and _now() >= _seconds(policy["expires_at"]):
            raise AuthorityError("inflight_effect_consent_expired")
        current = time.monotonic()
        if current < issued or current >= max_deadline:
            raise AuthorityError("inflight_effect_consent_expired")
        if not cissued <= _continuous_time() < continuous_deadline:
            raise AuthorityError("inflight_effect_consent_expired")
        # Suspended-time-inclusive reads themselves can consume the last
        # transaction budget. This SECOND monotonic sample is adjacent to
        # the unlink: do not dispatch on an already-expired transaction.
        if time.monotonic() >= max_deadline:
            raise AuthorityError("inflight_effect_consent_expired")
        os.unlink(name, dir_fd=self.root_fd)

    def prepare(self, operation_id, plan_digest, artifact_id, expected_identity, approval_id):
        self.check()
        _collection_id(operation_id)
        if self.reviewed_revision is None:
            raise AuthorityError("reviewed_revision_required")
        row = self.conn.execute("SELECT body FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if not row:
            raise AuthorityError("approval_missing")
        grant = _strict_json(row[0])
        now_mono = time.monotonic()
        issued, expires_mono = grant.get("monotonic_issued"), grant.get("monotonic_expires")
        cissued, cexpiry = grant.get("continuous_issued"), grant.get("continuous_expires")
        if (grant["store_id"] != self.state["store_id"] or grant["task_id"] != self.task_id or grant["plan_digest"] != plan_digest
                or grant["operation_id"] != operation_id or grant["producer_generation"] != self.original_generation
                or grant["revision"] != self.reviewed_revision or artifact_id not in grant["artifact_ids"]
                or grant.get("boot_id") != _boot_identity()
                or type(issued) not in (float, int) or type(expires_mono) not in (float, int)
                or not issued <= now_mono < expires_mono
                or type(cissued) not in (float, int)
                or type(cexpiry) not in (float, int)
                or not cissued <= _continuous_time() < cexpiry
                or _now() >= _seconds(grant["expires_at"])):
            raise AuthorityError("approval_binding_or_expiry")
        if grant.get("scope_id") is not None:
            # Scope may have expired or been revoked after the per-plan grant.
            scope = self.owner._reviewed_scope(self.state, self.task_id, grant["scope_id"])
            if len(grant["artifact_ids"]) != 1 or _seconds(grant["expires_at"]) > _seconds(scope["expires_at"]):
                raise AuthorityError("reviewed_scope_expired_or_rebound")
        body = {"kind": "retirement", "store_id": self.state["store_id"], "task_id": self.task_id, "operation_id": _id(operation_id), "artifact_id": _id(artifact_id),
                "plan_digest": plan_digest, "approval_id": approval_id, "expected_identity": expected_identity}
        payload_hash = _hash(body)
        old = self.conn.execute("SELECT hash,outcome,receipt FROM intents WHERE operation=? AND artifact=?", (operation_id, artifact_id)).fetchone()
        if old:
            if old[0] != payload_hash:
                raise AuthorityError("idempotency_payload_changed")
            if old[1] in ("pending", "unknown"):
                raise AuthorityError("RECOVERY_REQUIRED")
            return _strict_json(old[2])
        self.owner._gate(self.state)
        item = self.owner._item(self.state, artifact_id)
        task = self.state["tasks"][self.task_id]
        terminal = task["status"] in ("completed", "failed") and task["terminal_at"] is not None
        inflight = task["status"] == "active" and item.get("inflight_sealed_at") is not None
        if inflight and self.state.get("inflight_scope_version") != 1:
            raise AuthorityError("inflight_fresh_store_required")
        if (item["task_id"] != self.task_id or item["class"] in schema.PROTECTED_CLASSES
                or not item["disposable"] or not (terminal or inflight)):
            raise AuthorityError("artifact_or_task_not_eligible")
        if grant.get("scope_id") is not None:
            # Consume only the issuing attempt's in-memory permit. The
            # durable owner-reviewed grant alone is NOT future delete authority.
            self.owner._consume_auto_permit(grant, self.task_id, self.reviewed_revision)
        latest = max(_seconds(task["terminal_at"] if terminal else item["inflight_sealed_at"]),
                     _seconds(item["last_write_at"]))
        if _now() - latest < task["grace_seconds"]:
            raise AuthorityError("grace_not_elapsed")
        if inflight:
            # UTC may jump forward: the actual grace is measured by the
            # suspend-inclusive kernel clock bound to the same boot.
            sealed = item.get("inflight_sealed_continuous")
            if (item.get("inflight_sealed_boot_id") != _boot_identity()
                    or type(sealed) not in (int, float)
                    or not math.isfinite(sealed)
                    or not 0 <= sealed <= _continuous_time()
                    or _continuous_time() - sealed < task["grace_seconds"]):
                raise AuthorityError("grace_elapsed_time_unverified")
        if any(c["artifact_id"] == artifact_id for c in self.state["claims"].values()):
            raise AuthorityError("reference_or_lease_present")
        observed = os.stat(item["name"], dir_fd=self.root_fd, follow_symlinks=False)
        if (set(expected_identity) != set(IDENTITY_FIELDS) or any(type(v) is not int for v in expected_identity.values())
                or not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1
                or observed.st_dev != self.state["root"]["dev"] or observed.st_uid != self.state["root"]["uid"]
                or _identity(observed) != expected_identity or expected_identity != {k: item[k] for k in IDENTITY_FIELDS}):
            raise AuthorityError("artifact_identity_changed")
        item.update(retired=True, pending=True)
        # Terminal task retirement keeps its existing token revocation contract.
        # Active task retirement fences only this object; other work keeps running.
        if terminal:
            task.update(generation=task["generation"] + 1, token_hash=None)
        self.state["revision"] += 1
        self.state["recovery_required"] = True
        body.update(name=item["name"], cleanup_epoch=self.cleanup_epoch)
        self.owner._commit(self.conn, self.state, [("INSERT INTO intents VALUES(?,?,?,?,?,NULL)", (operation_id, artifact_id, payload_hash, _json(body), "pending"))])
        return PreparedIntent(operation_id, artifact_id, self.state["store_id"], self.cleanup_epoch,
                              self.state["revision"], plan_digest, copy.deepcopy(expected_identity), payload_hash, self.nonce)

    def finish(self, intent, outcome, receipt):
        # Recording an already performed effect remains possible after deadline.
        if not self.active or os.getpid() != self.owner._pid or not isinstance(intent, PreparedIntent) or intent.fence_nonce != self.nonce:
            raise AuthorityError("foreign_prepared_intent")
        if outcome not in ("unlinked", "not_removed", "unknown") or not isinstance(receipt, dict):
            raise AuthorityError("invalid_effect_outcome")
        row = self.conn.execute("SELECT body,hash,outcome,receipt FROM intents WHERE operation=? AND artifact=?", (intent.operation_id, intent.artifact_id)).fetchone()
        if not row or row[1] != intent.payload_hash:
            raise AuthorityError("intent_binding_mismatch")
        if row[2] not in ("pending", "unknown"):
            return _strict_json(row[3])
        body = _strict_json(row[0])
        if intent.expected_identity != body["expected_identity"] or intent.store_id != body["store_id"] or intent.plan_digest != body["plan_digest"]:
            raise AuthorityError("prepared_intent_changed")
        if receipt.get("identity") != body["expected_identity"]:
            raise AuthorityError("receipt_identity_mismatch")
        post = receipt.get("post_unlink")
        if post is not None and (not isinstance(post, dict) or post.get("dev") != body["expected_identity"]["dev"]
                                 or post.get("ino") != body["expected_identity"]["ino"] or post.get("nlink") != 0):
            raise AuthorityError("receipt_post_identity_mismatch")
        for key in ("store_id", "operation_id", "artifact_id", "plan_digest"):
            if key in receipt and receipt[key] != body[key]:
                raise AuthorityError("receipt_binding_mismatch")
        item = self.state["artifacts"][intent.artifact_id]
        try:
            current = os.stat(item["name"], dir_fd=self.root_fd, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        if outcome == "unlinked" and current is not None:
            outcome = "unknown"
        if outcome == "not_removed" and (current is None or _identity(current) != body["expected_identity"]):
            outcome = "unknown"
        safe = {}
        if post is not None:
            safe["post_unlink"] = {k: post[k] for k in ("dev", "ino", "nlink")}
        if "namespace_absent" in receipt:
            if type(receipt["namespace_absent"]) is not bool:
                raise AuthorityError("invalid_namespace_receipt")
            if receipt["namespace_absent"] != (current is None):
                outcome = "unknown"
            safe["namespace_absent"] = current is None
        result = dict(safe, store_id=self.state["store_id"], operation_id=intent.operation_id,
                      artifact_id=intent.artifact_id, plan_digest=intent.plan_digest,
                      identity=body["expected_identity"], outcome=outcome,
                      removed_bytes=item["size"] if outcome == "unlinked" else (0 if outcome == "not_removed" else None),
                      allocated_bytes=item["allocated_bytes"] if outcome == "unlinked" else None, at=_iso())
        item["pending"] = outcome == "unknown"
        self.state["recovery_required"] = outcome == "unknown"
        self.state["revision"] += 1
        self.owner._commit(self.conn, self.state, [("UPDATE intents SET outcome=?,receipt=? WHERE operation=? AND artifact=?", (outcome, _json(result), intent.operation_id, intent.artifact_id))])
        return result


class AuthorityServer:
    """Local RPC service. No producer approve, cleanup, pathname or FD route."""
    def __init__(self, authority, socket_path=None, collector=None):
        self.authority = authority
        self._pid = os.getpid()
        self._serving = threading.Event()
        self._serving_thread = None
        self._shutdown_thread = None
        self._lifecycle_guard = threading.Lock()
        self._closed = False
        self.collector = collector
        self.socket_path = os.fspath(socket_path or (Path(authority.path) / "control/broker.sock"))
        if len(os.fsencode(self.socket_path)) > 100 or os.path.lexists(self.socket_path):
            raise AuthorityError("socket_path_occupied_or_too_long")
        outer = self
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(2)
                try:
                    raw = self.rfile.readline(MAX_FRAME + 1)
                    if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                        raise AuthorityError("invalid_frame")
                    try:
                        request = _strict_json(raw.decode())
                    except (ValueError, UnicodeError, RecursionError):
                        raise AuthorityError("invalid_frame") from None
                    if not isinstance(request, dict) or set(request) != {"version", "method", "params", "credentials", "request_id", "timeout_seconds"} or type(request["version"]) is not int or request["version"] != 1:
                        raise AuthorityError("invalid_protocol")
                    budget = request["timeout_seconds"]
                    if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not 0 < budget <= 2:
                        raise AuthorityError("invalid_request_deadline")
                    method, params = request["method"], request["params"]
                    if method in ("register", "resume"):
                        if not isinstance(params, dict) or not hmac.compare_digest(_secret_hash(params.get("owner_key")), _secret_hash(outer.authority.owner_key)):
                            raise AuthorityError("owner_capability_refused")
                        if method == "register":
                            result = outer.authority.register(params.get("task_id"), params.get("producer_id"), params.get("grace_seconds", 1), deadline=time.monotonic() + budget, request_id=request["request_id"])
                        else:
                            result = outer.authority.resume(params.get("task_id"), deadline=time.monotonic() + budget, request_id=request["request_id"])
                    else:
                        result = outer.authority.producer_call(request["credentials"], method, params,
                                                               request["request_id"], time.monotonic() + budget)
                    if isinstance(result, bytes):
                        result = {"bytes": base64.b64encode(result).decode()}
                    response = {"ok": True, "result": result}
                except AuthorityError as exc:
                    response = {"ok": False, "error": exc.code}
                except Exception:
                    response = {"ok": False, "error": "producer_outcome_unknown"}
                try:
                    self.wfile.write((_json(response) + "\n").encode())
                except OSError:
                    pass  # No effect replay after a disconnected client.
                if response.get("ok") and outer.collector is not None and method in ("seal_disposable", "release"):
                    # Constant-time event hint. The collector decides later,
                    # independently under owner authority. Never block producer.
                    try:
                        outer.collector.notify()
                    except Exception:
                        pass
        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = False
            block_on_close = True
        self._server = Server(self.socket_path, Handler)
        os.chmod(self.socket_path, 0o600)
        self._socket_identity = _identity(os.lstat(self.socket_path))
        self._thread = None

    def serve_forever(self):
        if os.getpid() != self._pid:
            raise AuthorityError("inherited_server_after_fork")
        with self._lifecycle_guard:
            if self._closed or self._serving.is_set():
                raise AuthorityError("server_not_startable")
            self._serving_thread = threading.get_ident()
            self._serving.set()
        try:
            self._server.serve_forever(poll_interval=.05)
        finally:
            self._serving.clear()

    def start(self):
        if self._thread is not None:
            raise AuthorityError("server_already_started")
        self._thread = threading.Thread(target=self.serve_forever)
        self._thread.start()
        if not self._serving.wait(.5):
            raise AuthorityError("server_start_pending")
        return self

    def shutdown(self):
        if os.getpid() != self._pid:
            raise AuthorityError("inherited_server_after_fork")
        if not self._serving.is_set():
            return  # In particular: BaseServer.shutdown on an unstarted server hangs.
        if threading.get_ident() == self._serving_thread:
            raise AuthorityError("shutdown_from_serving_thread")
        with self._lifecycle_guard:
            if self._shutdown_thread is None:
                self._shutdown_thread = threading.Thread(target=self._server.shutdown, daemon=True)
                self._shutdown_thread.start()
            waiter = self._shutdown_thread
        waiter.join(.5)
        if waiter.is_alive():
            raise AuthorityError("server_shutdown_pending")

    def close(self):
        if os.getpid() != self._pid:
            raise AuthorityError("inherited_server_after_fork")
        if self._closed:
            return
        if self._thread is not None:
            self.shutdown()
            self._thread.join(3)
            if self._thread.is_alive():
                raise AuthorityError("server_shutdown_pending")
        self._server.server_close()
        if os.path.lexists(self.socket_path):
            st = os.lstat(self.socket_path)
            if (st.st_dev, st.st_ino) != (self._socket_identity["dev"], self._socket_identity["ino"]) or not stat.S_ISSOCK(st.st_mode):
                raise AuthorityError("socket_identity_changed")
            os.unlink(self.socket_path)
        self._closed = True

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.close()


# Only explicit pre-effect broker refusals are definitive. New or malformed
# reply codes cannot authorize a retry after a request may have been delivered.
_DEFINITIVE_PRODUCER_REFUSALS = frozenset({
    "RECOVERY_REQUIRED", "invalid_frame", "invalid_protocol", "invalid_request_deadline",
    "owner_capability_refused", "invalid_grace", "invalid_identifier", "invalid_capability",
    "task_exists_or_capacity", "unknown_task", "idempotency_payload_changed",
    "invalid_producer_capability", "producer_generation_revoked", "producer_not_active",
    "producer_operation_refused", "invalid_request", "artifact_capacity", "invalid_artifact_policy",
    "invalid_payload", "artifact_unavailable", "read_reference_required", "artifact_identity_changed",
    "artifact_read_incomplete", "claim_exists", "claim_owner_refused", "claim_replay_not_live",
    "invalid_timestamp", "sealed_artifact_new_claim_refused", "inflight_fresh_store_required",
    "seal_requires_owned_disposable_unsealed_object", "invalid_task_transition",
    "lock_acquisition_deadline", "deadline_expired_or_unbounded", "inherited_authority_after_fork",
    "store_identity_changed", "store_permissions_unverified", "registry_identity_unverified",
    "bootstrap_identity_changed", "bootstrap_identity_unverified", "stable_lock_identity_changed",
    "managed_root_identity_changed", "unmanaged_store_entry",
})
_UNCERTAIN_PRODUCER_REPLIES = frozenset({
    "producer_outcome_unknown", "authority_storage_unavailable",
    "producer_effect_deadline_recovery_required", "producer_write_incomplete",
})


class ProducerClient:
    def __init__(self, socket_path, credentials=None, timeout=3):
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0 < timeout <= 3:
            raise AuthorityError("invalid_client_timeout")
        self.socket_path, self.credentials, self.timeout = os.fspath(socket_path), credentials, timeout
        self.pending_request = None

    def request(self, method, params, request_id=None):
        if self.pending_request:
            raise AuthorityError("producer_outcome_unknown")
        request_id = _id(request_id or uuid.uuid4().hex)
        request = {"version": 1, "method": method, "params": params, "credentials": self.credentials,
                   "request_id": request_id, "timeout_seconds": min(2, self.timeout / 2)}
        data = (_json(request) + "\n").encode()
        if len(data) > MAX_FRAME:
            raise AuthorityError("request_too_large")
        sent = False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                sent = True
                sock.sendall(data)
                with sock.makefile("rb") as reader:
                    raw = reader.readline(MAX_FRAME + 1)
                    if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                        raise ValueError("invalid response")
                result = _strict_json(raw.decode())
                if type(result) is not dict or type(result.get("ok")) is not bool:
                    raise ValueError("invalid broker response envelope")
                if result["ok"]:
                    if set(result) != {"ok", "result"}:
                        raise ValueError("invalid broker success envelope")
                elif (set(result) != {"ok", "error"} or not isinstance(result["error"], str)
                      or result["error"] not in _DEFINITIVE_PRODUCER_REFUSALS | _UNCERTAIN_PRODUCER_REPLIES):
                    raise ValueError("unrecognized broker refusal envelope")
        except (OSError, ValueError, RecursionError):
            if sent:
                self.pending_request = request_id
            raise AuthorityError("producer_outcome_unknown" if sent else "broker_unavailable") from None
        if not result["ok"]:
            code = result["error"]
            if code in _UNCERTAIN_PRODUCER_REPLIES:
                self.pending_request = request_id
            raise AuthorityError(code)
        return result["result"]

    @classmethod
    def register(cls, socket_path, owner_key, task_id, producer_id, grace_seconds=1):
        client = cls(socket_path)
        client.credentials = client.request("register", {"owner_key": owner_key, "task_id": task_id, "producer_id": producer_id, "grace_seconds": grace_seconds})
        return client

    def resume(self, owner_key):
        credentials = self.request("resume", {"owner_key": owner_key, "task_id": self.credentials["task_id"]})
        return type(self)(self.socket_path, credentials, self.timeout)

    def start(self):
        return self.request("start", {})

    def write(self, data, artifact_class="temp", disposable=True, request_id=None):
        if not isinstance(data, bytes) or len(data) > MAX_BYTES:
            raise AuthorityError("invalid_artifact_payload")
        return self.request("write", {"data": base64.b64encode(data).decode(), "artifact_class": artifact_class, "disposable": disposable}, request_id)

    def read(self, artifact_id):
        return base64.b64decode(self.request("read", {"artifact_id": artifact_id})["bytes"])

    def reference(self, artifact_id, claim_id=None):
        return self.request("reference", {"artifact_id": artifact_id, "claim_id": claim_id})

    def lease(self, artifact_id, lease_id=None, expires_at=None):
        return self.request("lease", {"artifact_id": artifact_id, "lease_id": lease_id, "expires_at": expires_at})

    def release(self, claim_id):
        return self.request("release", {"claim_id": claim_id})

    def seal_disposable(self, artifact_id, request_id=None):
        """Release this broker-owned intermediate while the task stays active.

        Only a current producer may seal; native owner review + exact lease
        checks remain mandatory before any physical collection.
        """
        return self.request("seal_disposable", {"artifact_id": artifact_id}, request_id)

    def terminal(self, status="completed"):
        return self.request("terminal", {"status": status})

    def set_state(self, status):
        return self.request("set_state", {"status": status})
