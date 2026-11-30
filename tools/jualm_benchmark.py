#!/usr/bin/env python3
"""Benchmark JUALM v1.0 hook enqueue p50/p95 latency and bounded collector throughput (A15)."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import shutil
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_pooper_scooper import agent_hook, jualm


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 3)


def run_benchmark(work_dir: str, *, hook_iterations: int = 100, sweep_objects: int = 80) -> dict:
    base = Path(work_dir).resolve()
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True, mode=0o700)
    try:
        state_dir = base / "state"
        scratch_root = base / "scratch"
        scratch_root.mkdir(mode=0o700)

        broker = jualm.JualmBroker.initialize(str(state_dir))
        rinfo = broker.grant_root(str(scratch_root), label="bench-root", is_external=True)
        broker.run_root_canary(rinfo["root_id"])

        # Warm session start once
        agent_hook.handle_hook_event(
            {"hook_event_name": "SessionStart", "source": "startup", "session_id": "bench-sess"},
            provider="claude",
            state_dir=str(state_dir),
            spawn_background=False,
        )

        # 1. Measure non-blocking hook enqueue latencies
        latencies_ms = []
        for i in range(hook_iterations):
            t0 = time.perf_counter()
            agent_hook.handle_hook_event(
                {"hook_event_name": "PostToolUse", "session_id": "bench-sess"},
                provider="claude",
                state_dir=str(state_dir),
                spawn_background=False,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        latencies_ms.sort()

        # Clear benchmark queue items before sweep throughput test
        qdir = state_dir / "queue"
        for qf in qdir.glob("*.json"):
            qf.unlink()

        # 2. Populate sealed disposable intermediates (> PILOT_MAX_OBJECTS to test batch bound)
        sess = broker.get_session("bench-sess")
        sdir = Path(sess["scratch_dir"])
        payload = b"x" * 16384  # 16 KiB per object
        for idx in range(sweep_objects):
            fp = sdir / f"obj-{idx:04d}.tmp"
            fp.write_bytes(payload)
            reg = broker.publish_event(
                event_type="register",
                event_id=f"b-reg-{idx}",
                producer_id="bench-agent",
                sequence=idx * 2 + 1,
                task_id=sess["task_id"],
                session_id="bench-sess",
                provider="claude",
                path=str(fp),
                role="scratch",
                regeneration_ref="regen:bench",
            )
            broker.publish_event(
                event_type="seal",
                event_id=f"b-seal-{idx}",
                producer_id="bench-agent",
                sequence=idx * 2 + 2,
                task_id=sess["task_id"],
                session_id="bench-sess",
                provider="claude",
                artifact_id=reg["artifact_id"],
            )
        broker.publish_event(
            event_type="checkpoint_verified",
            event_id="b-chk-all",
            producer_id="bench-agent",
            task_id=sess["task_id"],
            session_id="bench-sess",
            provider="claude",
        )

        cpu0 = time.process_time()
        wall0 = time.perf_counter()
        c1 = broker.sweep(trigger="bench_cycle_1", session_id="bench-sess")
        wall1 = time.perf_counter() - wall0
        cpu1 = time.process_time() - cpu0

        total_removed = c1["removed_count"]
        total_bytes = c1["removed_logical_bytes"]
        cycles = 1
        while total_removed < sweep_objects and cycles < 10:
            cn = broker.sweep(trigger=f"bench_cycle_{cycles + 1}", session_id="bench-sess")
            total_removed += cn["removed_count"]
            total_bytes += cn["removed_logical_bytes"]
            cycles += 1

        return {
            "schema": "jualm.benchmark.v1",
            "hook_enqueue": {
                "iterations": hook_iterations,
                "p50_ms": _percentile(latencies_ms, 50),
                "p95_ms": _percentile(latencies_ms, 95),
                "p99_ms": _percentile(latencies_ms, 99),
                "max_ms": round(latencies_ms[-1], 3),
                "meets_25ms_p95_target": _percentile(latencies_ms, 95) < 25.0,
            },
            "sweep_batch": {
                "seeded_objects": sweep_objects,
                "pilot_max_objects": jualm.PILOT_MAX_OBJECTS,
                "first_cycle_removed_objects": c1["removed_count"],
                "first_cycle_wall_ms": round(wall1 * 1000.0, 3),
                "first_cycle_cpu_ms": round(cpu1 * 1000.0, 3),
                "first_cycle_objects_per_sec": round(c1["removed_count"] / max(wall1, 1e-6), 2),
                "cycles_to_clear": cycles,
                "total_removed_objects": total_removed,
                "total_removed_logical_bytes": total_bytes,
                "capacity_observation": c1["capacity"],
            },
        }
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work-dir", help="temporary benchmark directory")
    ap.add_argument("--hook-iterations", type=int, default=100)
    ap.add_argument("--sweep-objects", type=int, default=80)
    args = ap.parse_args(argv)
    wdir = args.work_dir or tempfile.mkdtemp(prefix="aps-jualm-bench-")
    res = run_benchmark(wdir, hook_iterations=args.hook_iterations, sweep_objects=args.sweep_objects)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
