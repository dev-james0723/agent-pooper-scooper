"""Public cooperative Artifact Registration SDK on the existing JUALM broker.

No new cleanup authority, root grants, trust bypass or deletion methods. A
producer cooperates with the existing same-UID broker and must explicitly
verify downstream checkpoints. Unknown transport results are not retried.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .jualm import JualmClient, JualmError, _check_id, _open_root_nofollow


@dataclass
class ArtifactWriter:
    task: "ManagedTask"
    artifact_id: str
    lease_id: str
    path: Path
    stream: BinaryIO
    disposable: bool

    def close_and_seal(self, *, release_event_id: str, seal_event_id: str) -> dict:
        """Explicitly close the actual writer, release its lease, then seal.

        Failure is conservative: the caller must reconcile any outstanding
        claim; a failed/partial write never implicitly becomes disposable.
        """
        _check_id(release_event_id, "event_id")
        _check_id(seal_event_id, "event_id")
        if self.stream.closed:
            raise JualmError("writer_already_closed_reconcile")
        self.stream.flush()
        os.fsync(self.stream.fileno())
        self.stream.close()
        self.task.release(self.lease_id, event_id=release_event_id)
        if not self.disposable:
            return {"artifact_id": self.artifact_id, "status": "protected"}
        return self.task._event("seal", seal_event_id, artifact_id=self.artifact_id)

    def abandon(self) -> None:
        """Close without releasing or sealing; leave evidence for review."""
        if not self.stream.closed:
            self.stream.close()

    def __enter__(self) -> "ArtifactWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.abandon()


class ManagedTask:
    """Bind a cooperative producer to an already authorized local broker.

    Generic agents use provider="aps". This interface cannot enforce raw
    filesystem behavior of non-cooperative applications.
    """

    def __init__(self, socket_path: str, *, task_id: str, session_id: str,
                 producer_id: str, provider: str = "aps", budget_bytes: int | None = None):
        self._client = JualmClient(socket_path)
        self.identity = {
            "task_id": _check_id(task_id, "task_id"),
            "session_id": _check_id(session_id, "session_id"),
            "producer_id": _check_id(producer_id, "producer_id"),
            "provider": provider,
        }
        params = dict(self.identity)
        if budget_bytes is not None:
            if type(budget_bytes) is not int or budget_bytes <= 0:
                raise JualmError("invalid_task_budget")
            params["budget_bytes"] = budget_bytes
        allocation = self._client.call("allocate_task_scratch", params)
        if allocation.get("task_id") != task_id or allocation.get("session_id") != session_id:
            raise JualmError("allocation_identity_mismatch")
        path = allocation.get("scratch_dir")
        if not isinstance(path, str) or not os.path.isabs(path) or os.path.normpath(path) != path:
            raise JualmError("allocation_path_invalid")
        self.scratch_dir = Path(path)
        fd, st = _open_root_nofollow(path)
        try:
            if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
                raise JualmError("scratch_not_private")
            self._scratch_identity = (st.st_dev, st.st_ino)
        finally:
            os.close(fd)

    def _event(self, kind: str, event_id: str, **params) -> dict:
        return self._client.call("publish_event", {
            **self.identity, "event_type": kind, "event_id": _check_id(event_id, "event_id"), **params,
        })

    def create(self, name: str, *, role: str, register_event_id: str, writer_event_id: str,
               regeneration_ref: str = "") -> ArtifactWriter:
        """Create NEW, exclusive scratch file, register, acquire writer lease.

        Does not adopt or truncate an existing path. Failed registration leaves
        evidence in place. Copy-only proof awaits verified-copy implementation.
        """
        if (not isinstance(name, str) or not name or name in (".", "..")
                or os.path.basename(name) != name or "\x00" in name or name.startswith(".")):
            raise JualmError("invalid_artifact_leaf")
        if role not in ("scratch", "derived", "canonical", "evidence"):
            raise JualmError("explicit_artifact_role_required")
        disposable = role in ("scratch", "derived")
        if disposable and (not isinstance(regeneration_ref, str) or not regeneration_ref.strip()):
            raise JualmError("disposable_recovery_proof_required")
        _check_id(register_event_id, "event_id")
        _check_id(writer_event_id, "event_id")
        dir_fd, st = _open_root_nofollow(str(self.scratch_dir))
        file_fd = None
        try:
            if (st.st_dev, st.st_ino) != self._scratch_identity:
                raise JualmError("scratch_identity_changed")
            file_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o600, dir_fd=dir_fd)
            path = self.scratch_dir / name
            reg = self._event("register", register_event_id, path=str(path), role=role,
                              regeneration_ref=regeneration_ref)
            aid = _check_id(reg.get("artifact_id"), "artifact_id")
            if reg.get("status") != "registered":
                raise JualmError("registration_not_confirmed")
            writer = self._event("write_open", writer_event_id, artifact_id=aid)
            lid = _check_id(writer.get("lease_id"), "lease_id")
            if writer.get("artifact_id") != aid or writer.get("status") != "writing":
                raise JualmError("writer_lease_not_confirmed")
            stream = os.fdopen(file_fd, "wb")
            file_fd = None
            return ArtifactWriter(self, aid, lid, path, stream, disposable)
        finally:
            if file_fd is not None:
                os.close(file_fd)
            os.close(dir_fd)

    def acquire_reader(self, artifact_id: str, *, event_id: str, ttl_seconds: int = 900) -> dict:
        return self._event("reader_acquire", event_id, artifact_id=artifact_id, ttl_seconds=ttl_seconds)

    def heartbeat(self, lease_id: str, *, event_id: str, ttl_seconds: int = 900) -> dict:
        return self._event("heartbeat", event_id, lease_id=lease_id, ttl_seconds=ttl_seconds)

    def release(self, lease_id: str, *, event_id: str) -> dict:
        return self._event("release", event_id, lease_id=lease_id)

    def future_reference(self, artifact_id: str, *, event_id: str, stage: str) -> dict:
        return self._event("future_ref_add", event_id, artifact_id=artifact_id, stage=stage)

    def release_future_reference(self, ref_id: str, *, event_id: str) -> dict:
        return self._event("future_ref_remove", event_id, ref_id=ref_id)

    def verified_checkpoint(self, artifact_id: str, *, event_id: str) -> dict:
        """Explicit caller attestation, never generated from close or process exit."""
        return self._event("checkpoint_verified", event_id, artifact_id=artifact_id)

    def interrupt(self, *, event_id: str) -> dict:
        return self._event("interrupt", event_id)

    def resume(self, *, event_id: str) -> dict:
        return self._event("resume", event_id)

    def session_end(self, *, event_id: str) -> dict:
        return self._event("session_end", event_id)

    def receipts(self) -> list[dict]:
        return self._client.call("drain_outbox", {"session_id": self.identity["session_id"],
                                                   "mark_delivered": False})
