#!/usr/bin/env python3
"""Two actual OS processes, broker-managed synthetic disposable bytes only.

No native agent, application cache, user file, worktree or historical APS
artifact can be enrolled. The experiment's only deletion is an owned temp
blob in a new TemporaryDirectory and under a fresh owner-reviewed scope.
"""
import json
import multiprocessing as mp
import os
from pathlib import Path
import sys
import tempfile
import time
import uuid

from agent_pooper_scooper.authority import ManagedAuthority, AuthorityServer, ProducerClient
from agent_pooper_scooper.inflight_gc import InflightCollector


def consumer(pipe, socket_path, credentials, target_id):
    client = ProducerClient(socket_path, credentials)
    try:
        client.start()
        claim = client.reference(target_id, "reader:" + uuid.uuid4().hex)
        payload = client.read(target_id)
        pipe.send(("CLAIMED", len(payload)))
        directive = pipe.recv()
        if directive != "RELEASE":
            raise RuntimeError("unexpected consumer step")
        client.release(claim)
        tail = client.write(b"consumer still active", disposable=False, artifact_class="session-history")
        if client.read(tail) != b"consumer still active":
            raise RuntimeError("consumer unable to continue")
        pipe.send(("RELEASED", True))
    except BaseException as exc:
        pipe.send(("ERROR", type(exc).__name__))
        raise
    finally:
        pipe.close()


def main():
    temp_parent = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="aps-multi-process-", dir=temp_parent) as td:
        root = Path(td).resolve()
        untouched = root / "user-canary-original"
        untouched.write_bytes(b"must-stay")
        owner = ManagedAuthority.create(str(root / "new-managed-store"))
        collector = InflightCollector(owner, interval_seconds=.2, max_per_cycle=4,
                                      max_bytes=512 * 1024)
        t0 = time.monotonic()
        with AuthorityServer(owner, str(root / "broker.sock"), collector=collector) as server:
            a = ProducerClient.register(server.socket_path, owner.owner_key,
                                        "task-a", "a", grace_seconds=1)
            b = ProducerClient.register(server.socket_path, owner.owner_key,
                                        "task-b", "b", grace_seconds=1)
            a.start()
            original = a.write(b"S" * (128 * 1024), artifact_class="temp", disposable=True)
            protected = a.write(b"kept", artifact_class="session-history", disposable=False)
            scope = owner.review_inflight_scope(
                "task-a", review_id="independent-synthetic-" + uuid.uuid4().hex,
                max_objects=1, max_bytes=256 * 1024, ttl_seconds=100)
            collector.enable("task-a", execute=True, scope_id=scope["scope_id"])
            parent, child = mp.get_context("spawn").Pipe()
            process = mp.get_context("spawn").Process(
                target=consumer, args=(child, server.socket_path, b.credentials, original),
                name="aps-fenced-foreign-reader", daemon=False)
            process.start()
            child.close()
            collector.start().activate()
            try:
                if not parent.poll(8):
                    raise AssertionError("consumer did not acquire in time")
                signal, length = parent.recv()
                if (signal, length) != ("CLAIMED", 128 * 1024):
                    raise AssertionError("consumer did not read correct artifact")
                a.seal_disposable(original)
                time.sleep(1.2)
                before = owner.snapshot("task-a")
                obj = next(it for it in before["artifacts"] if it["artifact_id"] == original)
                if obj["retired"]:
                    raise AssertionError("incorrect cleanup with external-reader reference")
                parent.send("RELEASE")
                if not parent.poll(8):
                    raise AssertionError("consumer did not release")
                if parent.recv() != ("RELEASED", True):
                    raise AssertionError("consumer failed after release")
                process.join(8)
                if process.exitcode != 0:
                    raise AssertionError("consumer exited unsuccessfully")
                cutoff = time.monotonic() + 6
                while time.monotonic() < cutoff:
                    snap = owner.snapshot("task-a")
                    obj = next(it for it in snap["artifacts"] if it["artifact_id"] == original)
                    if obj["retired"] and not obj["pending"]:
                        break
                    time.sleep(.08)
                else:
                    raise AssertionError("post-release cleanup did not finish")
                tail = a.write(b"producer continues", disposable=False,
                               artifact_class="session-history")
                if a.read(protected) != b"kept" or a.read(tail) != b"producer continues":
                    raise AssertionError("producer unable to continue")
                if untouched.read_bytes() != b"must-stay":
                    raise AssertionError("non-broker canary altered")
                outcomes = owner.accounting_snapshot("task-a")["outcomes"]
                matching = [e for e in outcomes if e.get("outcome") == "unlinked"
                            and e.get("removed_bytes") == 128 * 1024]
                if len(matching) != 1:
                    raise AssertionError("missing unique durable unlink receipt")
                return {
                    "result": "PASS",
                    "separate_os_processes": 2,
                    "actual_broker_unlinks": len(matching),
                    "confirmed_removed_logical_bytes": 128 * 1024,
                    "active_tasks": [owner.snapshot("task-a")["task_status"],
                                     owner.snapshot("task-b")["task_status"]],
                    "foreign_reference_protected": True,
                    "protected_user_fixture_preserved": True,
                    "collector_error_last_cycle": collector.status()["last_cycle"]["errors"],
                    "isolated_new_store_only": True,
                    "native_ac_or_codex_integration": False,
                    "wall_seconds": round(time.monotonic()-t0, 3)
                }
            finally:
                collector.close()
                if process.is_alive():
                    parent.send("RELEASE")
                    process.join(timeout=2)
                    if process.is_alive():
                        process.terminate()
                        process.join(timeout=3)
                parent.close()


if __name__ == "__main__":
    mp.freeze_support()
    print(json.dumps(main(), sort_keys=True))
