#!/usr/bin/env python3
"""Bounded synthetic two-producer live canary for APS in-flight GC.

Creates a brand-new closed broker store in a temporary directory; does not
observe, adopt, or delete any native agent/user/worktree files. All deletions
are confined to synthetic broker-owned disposable temporary bytes.
"""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import uuid

from agent_pooper_scooper.authority import AuthorityServer, ManagedAuthority, ProducerClient
from agent_pooper_scooper.inflight_gc import InflightCollector


def run():
    prefix = "/private/tmp" if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(prefix="aps-inflight-synthetic-", dir=prefix) as tmp:
        base = Path(tmp).resolve()
        user_fixture = base / "untouched-original.txt"
        user_fixture.write_text("synthetic user original - must remain")
        owner = ManagedAuthority.create(str(base / "new-store"))
        gc = InflightCollector(owner, interval_seconds=0.2, max_per_cycle=8,
                               max_bytes=512 * 1024)
        t0 = time.monotonic()
        with AuthorityServer(owner, str(base / "broker.sock"), collector=gc) as server:
            a = ProducerClient.register(server.socket_path, owner.owner_key,
                                        "producer-a", "agent-a", grace_seconds=1)
            b = ProducerClient.register(server.socket_path, owner.owner_key,
                                        "producer-b", "agent-b", grace_seconds=1)
            a.start(); b.start()
            # Trusted owner review is a distinct bounded operation; no implicit
            # global execute grant, no producer or skill grant.
            scope = owner.review_inflight_scope(
                "producer-a",
                review_id="synthetic-owner-review-" + uuid.uuid4().hex,
                max_objects=1, max_bytes=512 * 1024, ttl_seconds=180)
            gc.enable("producer-a", execute=True, scope_id=scope["scope_id"])
            gc.start().activate()
            try:
                intermediate_bytes = b"I" * (320 * 1024)
                first = a.write(intermediate_bytes, artifact_class="temp", disposable=True)
                retained = a.write(b"canonical-proof" * 50,
                                   artifact_class="session-history", disposable=False)
                unrelated = b.write(b"agent-b active output", disposable=False,
                                    artifact_class="session-history")
                claim = b.reference(first, "consumer-b")
                assert b.read(first) == intermediate_bytes
                assert hashlib.sha256(b.read(first)).digest() == hashlib.sha256(intermediate_bytes).digest()
                a.seal_disposable(first)
                time.sleep(1.15)
                before = owner.snapshot("producer-a")
                target = next(it for it in before["artifacts"] if it["artifact_id"] == first)
                if target["retired"]:
                    raise AssertionError("inflight artifact removed while another agent owns claim")
                b.release(claim)
                deadline = time.monotonic() + 5
                after = None
                while time.monotonic() < deadline:
                    after = owner.snapshot("producer-a")
                    target = next(it for it in after["artifacts"] if it["artifact_id"] == first)
                    if target["retired"] and not target["pending"]:
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError("released disposable managed artifact not retired")
                post_a = a.write(b"producer-a still working")
                post_b = b.write(b"producer-b still working")
                if (a.read(retained) != b"canonical-proof" * 50
                        or b.read(unrelated) != b"agent-b active output"
                        or a.read(post_a) != b"producer-a still working"
                        or b.read(post_b) != b"producer-b still working"):
                    raise AssertionError("active producer or retained evidence disrupted")
                if user_fixture.read_text() != "synthetic user original - must remain":
                    raise AssertionError("original fixture changed")
                accounting = owner.accounting_snapshot("producer-a")
                settled = gc.status()
                removed_receipts = [x for x in accounting.get("outcomes", [])
                                    if x.get("outcome") == "unlinked"]
                if len(removed_receipts) != 1:
                    raise AssertionError("durable unique actual unlink receipt missing")
                if removed_receipts[0].get("removed_bytes") != len(intermediate_bytes):
                    raise AssertionError("logical removed-byte accounting mismatch")
                return {
                    "result": "PASS",
                    "store": "new isolated synthetic managed fixture",
                    "tasks_still_active": [
                        owner.snapshot("producer-a")["task_status"],
                        owner.snapshot("producer-b")["task_status"]],
                    "foreign_reference_blocked": True,
                    "post_release_automatically_collected": True,
                    "durable_unlink_receipts": len(removed_receipts),
                    "logical_removed_bytes": sum(x["removed_bytes"] for x in removed_receipts),
                    "protected_inputs_preserved": True,
                    "collector_errors_last_cycle": settled.get("last_cycle", {}).get("errors", 0),
                    "duration_seconds": round(time.monotonic()-t0, 3),
                    "actual_host_free_space_change": "not causally attributable under concurrent workloads",
                    "scope": "synthetic new APS-created temp only",
                    "installed_global_cleanup": False,
                }
            finally:
                gc.close()


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
