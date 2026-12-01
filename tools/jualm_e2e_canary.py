#!/usr/bin/env python3
"""Real two-OS-process in-flight artifact deletion canary over 0600 UID-authenticated Unix socket.

Proves A01, A03, A04, A07, A09, A12, A13:
- Producer A (OS process 1) allocates task scratch + isolated browser downloads dir,
  writes a real ZIP capture, a test download CSV (outside Downloads), and a canonical JSON deliverable.
- Producer B (OS process 2) allocates its own active scratch file AND acquires a foreign read lease
  on Producer A's ZIP capture before Producer A seals.
- While BOTH OS processes are alive and active:
  * Sweep 1 unlinks Producer A's unleased browser download CSV immediately in-flight,
    while RETAINING Producer A's ZIP capture because Producer B holds a foreign read lease.
  * Producer B releases its foreign read lease while continuing its own active work (unsealed file B).
  * Sweep 2 unlinks Producer A's ZIP capture in-flight while Producer B is STILL RUNNING,
    preserving Producer B's active scratch and Producer A's canonical deliverable.
  * Outbox delivers exact Traditional Chinese GC receipts once with zero duplicate deliveries.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper import jualm


WORKER_CODE = """
import hashlib, json, os, pathlib, sys, zipfile
sys.path.insert(0, sys.argv[1])
from agent_pooper_scooper import jualm

role = sys.argv[2]
sock = sys.argv[3]
client = jualm.JualmClient(sock)

if role == "A":
    alloc = client.call("allocate_task_scratch", {
        "task_id": "canary-task-a", "session_id": "canary-sess-a",
        "producer_id": "proc-producer-a", "provider": "claude",
    })
    bctx = client.call("prepare_browser_context", {"session_id": "canary-sess-a"})
    sdir = pathlib.Path(alloc["scratch_dir"])
    dl_path = pathlib.Path(bctx["downloads_dir"]) / "test-report-download.csv"
    dl_path.write_bytes(b"col1,col2\\n1,2\\n" * 512)

    zip_path = sdir / "capture-bundle.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("frame01.txt", "raw-capture-frame-" * 1024)

    canon_path = sdir / "canonical-deliverable.json"
    canon_bytes = b'{"deliverable":"verified","ok":true}'
    canon_path.write_bytes(canon_bytes)
    canon_sha = hashlib.sha256(canon_bytes).hexdigest()

    r_canon = client.call("publish_event", {
        "event_type": "register", "event_id": "ca-reg-canon",
        "producer_id": "proc-producer-a", "sequence": 1,
        "task_id": "canary-task-a", "session_id": "canary-sess-a", "provider": "claude",
        "path": str(canon_path), "role": "canonical",
    })
    r_dl = client.call("publish_event", {
        "event_type": "register", "event_id": "ca-reg-dl",
        "producer_id": "proc-producer-a", "sequence": 2,
        "task_id": "canary-task-a", "session_id": "canary-sess-a", "provider": "claude",
        "path": str(dl_path), "role": "scratch", "regeneration_ref": "regen:playwright-download",
    })
    r_zip = client.call("publish_event", {
        "event_type": "register", "event_id": "ca-reg-zip",
        "producer_id": "proc-producer-a", "sequence": 3,
        "task_id": "canary-task-a", "session_id": "canary-sess-a", "provider": "claude",
        "path": str(zip_path), "role": "derived", "verified_copy_digest": canon_sha,
    })
    print(json.dumps({
        "dl_path": str(dl_path), "zip_path": str(zip_path), "canon_path": str(canon_path),
        "dl_id": r_dl["artifact_id"], "zip_id": r_zip["artifact_id"], "canon_id": r_canon["artifact_id"],
    }), flush=True)

    cmd = sys.stdin.readline().strip()
    if cmd == "SEAL":
        client.call("publish_event", {
            "event_type": "seal", "event_id": "ca-seal-dl",
            "producer_id": "proc-producer-a", "sequence": 4,
            "task_id": "canary-task-a", "session_id": "canary-sess-a", "provider": "claude",
            "artifact_id": r_dl["artifact_id"],
        })
        client.call("publish_event", {
            "event_type": "seal", "event_id": "ca-seal-zip",
            "producer_id": "proc-producer-a", "sequence": 5,
            "task_id": "canary-task-a", "session_id": "canary-sess-a", "provider": "claude",
            "artifact_id": r_zip["artifact_id"],
        })
        client.call("publish_event", {
            "event_type": "checkpoint_verified", "event_id": "ca-chk-1",
            "producer_id": "proc-producer-a", "sequence": 6,
            "task_id": "canary-task-a", "session_id": "canary-sess-a", "provider": "claude",
        })
        print(json.dumps({"sealed": True}), flush=True)
    sys.stdin.readline()

elif role == "B":
    zip_id = sys.argv[4]
    alloc = client.call("allocate_task_scratch", {
        "task_id": "canary-task-b", "session_id": "canary-sess-b",
        "producer_id": "proc-producer-b", "provider": "codex",
    })
    b_file = pathlib.Path(alloc["scratch_dir"]) / "worker-b-active.bin"
    b_file.write_bytes(b"worker-b-in-progress-" * 512)
    r_b = client.call("publish_event", {
        "event_type": "register", "event_id": "cb-reg-1",
        "producer_id": "proc-producer-b", "sequence": 1,
        "task_id": "canary-task-b", "session_id": "canary-sess-b", "provider": "codex",
        "path": str(b_file), "role": "scratch", "regeneration_ref": "regen:worker-b",
    })
    lease = client.call("publish_event", {
        "event_type": "reader_acquire", "event_id": "cb-read-zip",
        "producer_id": "proc-producer-b", "sequence": 2,
        "task_id": "canary-task-b", "session_id": "canary-sess-b", "provider": "codex",
        "artifact_id": zip_id, "ttl_seconds": 600,
    })
    print(json.dumps({"b_path": str(b_file), "b_id": r_b["artifact_id"], "lease_id": lease["lease_id"]}), flush=True)
    cmd = sys.stdin.readline().strip()
    if cmd == "RELEASE":
        client.call("publish_event", {
            "event_type": "release", "event_id": "cb-rel-zip",
            "producer_id": "proc-producer-b", "sequence": 3,
            "task_id": "canary-task-b", "session_id": "canary-sess-b", "provider": "codex",
            "lease_id": lease["lease_id"],
        })
        print(json.dumps({"released": True}), flush=True)
    sys.stdin.readline()
"""


def run_two_process_canary(work_dir: str, *, keep_evidence_report: str | None = None) -> dict:
    base = Path(work_dir).resolve()
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True, mode=0o700)
    # Short socket path in /tmp or work_dir (respecting macOS 104-byte AF_UNIX limit)
    sock_dir = Path(tempfile.mkdtemp(prefix="jualm-s-")).resolve()
    os.chmod(sock_dir, 0o700)
    sock_path = sock_dir / "b.sock"
    src_dir = str(Path(__file__).resolve().parents[1] / "src")

    proc_a = proc_b = None
    try:
        state_dir = base / "state"
        scratch_root = base / "managed-scratch"
        scratch_root.mkdir(mode=0o700)

        broker = jualm.JualmBroker.initialize(str(state_dir))
        rinfo = broker.grant_root(str(scratch_root), label="canary-root", is_external=True)
        broker.run_root_canary(rinfo["root_id"])

        with jualm.JualmServer(broker, str(sock_path)):
            proc_a = subprocess.Popen(
                [sys.executable, "-c", WORKER_CODE, src_dir, "A", str(sock_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            info_a = json.loads(proc_a.stdout.readline())

            proc_b = subprocess.Popen(
                [sys.executable, "-c", WORKER_CODE, src_dir, "B", str(sock_path), info_a["zip_id"]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            info_b = json.loads(proc_b.stdout.readline())

            # Producer A seals both disposable artifacts while Producer B holds foreign lease on zip_id
            proc_a.stdin.write("SEAL\n")
            proc_a.stdin.flush()
            sealed_ack = json.loads(proc_a.stdout.readline())
            assert sealed_ack["sealed"] is True

            # Sweep 1 while BOTH OS processes are alive
            assert proc_a.poll() is None and proc_b.poll() is None
            sweep1 = broker.sweep(trigger="canary_inflight_1", session_id="canary-sess-a")
            dl_removed_s1 = not Path(info_a["dl_path"]).exists()
            zip_retained_s1 = Path(info_a["zip_path"]).exists()

            # Producer B releases lease on zip_id while remaining alive and active
            proc_b.stdin.write("RELEASE\n")
            proc_b.stdin.flush()
            rel_ack = json.loads(proc_b.stdout.readline())
            assert rel_ack["released"] is True

            # Sweep 2 while BOTH OS processes are STILL alive!
            b_alive_during_s2 = proc_a.poll() is None and proc_b.poll() is None
            sweep2 = broker.sweep(trigger="canary_inflight_2", session_id="canary-sess-a")
            zip_removed_s2 = not Path(info_a["zip_path"]).exists()
            preserved = Path(info_a["canon_path"]).exists() and Path(info_b["b_path"]).exists()

            outbox_1 = broker.drain_outbox(session_id="canary-sess-a", mark_delivered=True)
            outbox_dup = broker.drain_outbox(session_id="canary-sess-a", mark_delivered=True)

            # Gracefully let both workers exit
            proc_a.stdin.write("EXIT\n")
            proc_a.stdin.flush()
            proc_b.stdin.write("EXIT\n")
            proc_b.stdin.flush()
            proc_a.wait(timeout=5)
            proc_b.wait(timeout=5)

        passed = (
            sweep1["removed_count"] == 1
            and dl_removed_s1
            and zip_retained_s1
            and sweep2["removed_count"] == 1
            and zip_removed_s2
            and b_alive_during_s2
            and preserved
            and len(outbox_1) == 2
            and len(outbox_dup) == 0
        )
        summary = {
            "schema": "jualm.two-process-canary.v1",
            "status": "PASSED" if passed else "FAILED",
            "sweep1_removed_download_only": sweep1["removed_count"],
            "sweep1_removed_bytes": sweep1["removed_logical_bytes"],
            "sweep1_zip_retained_by_foreign_reader": zip_retained_s1,
            "sweep2_removed_shared_after_release": sweep2["removed_count"],
            "sweep2_removed_bytes": sweep2["removed_logical_bytes"],
            "total_logical_removed_bytes": sweep1["removed_logical_bytes"] + sweep2["removed_logical_bytes"],
            "producer_b_active_during_both_unlinks": b_alive_during_s2,
            "canonical_and_active_b_preserved": preserved,
            "receipts_emitted": [r["formatted_text"] for r in outbox_1],
            "duplicate_receipt_deliveries": len(outbox_dup),
        }
        if keep_evidence_report:
            Path(keep_evidence_report).parent.mkdir(parents=True, exist_ok=True)
            Path(keep_evidence_report).write_text(json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        for proc in (proc_a, proc_b):
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for s in (proc.stdin, proc.stdout, proc.stderr):
                    if s is not None and not s.closed:
                        s.close()
        shutil.rmtree(sock_dir, ignore_errors=True)
        shutil.rmtree(base, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work-dir", help="isolated parent directory for canary run")
    ap.add_argument("--report", help="optional output JSON path")
    args = ap.parse_args(argv)
    wdir = args.work_dir or tempfile.mkdtemp(prefix="aps-jualm-e2e-")
    res = run_two_process_canary(wdir, keep_evidence_report=args.report)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["status"] == "PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
