"""CLI subcommands for JUALM v1.0 universal artifact lifecycle management."""
from __future__ import annotations

import json
import sys
import uuid

from . import cleanup_classifier, jualm


def _emit(data: object) -> int:
    sys.stdout.write(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
    return 0


def _run(args) -> int:
    try:
        act = args.jualm_action
        if act == "legacy-scan":
            res = cleanup_classifier.scan_legacy_candidates(
                roots=args.root,
                repos=args.repo,
                stale_days=args.stale_days,
                min_size=args.min_size_bytes,
                depth=args.depth,
            )
            return _emit(res)
        if act == "vendor-verify":
            return _emit(cleanup_classifier.verify_vendor_integrity())

        state_dir = getattr(args, "state_dir", None) or getattr(args, "parent_state_dir", None)
        if not state_dir:
            raise jualm.JualmError("state_dir_required")
        broker = jualm.JualmBroker.initialize(state_dir)
        if act == "init":
            return _emit(broker.status())
        if act == "status":
            return _emit(broker.status())
        if act == "grant-root":
            info = broker.grant_root(
                args.path,
                label=args.label,
                is_external=args.external,
                max_task_bytes=args.max_task_bytes,
            )
            if args.run_canary:
                canary = broker.run_root_canary(info["root_id"])
                info["canary_verified"] = canary["canary_verified"]
            return _emit(info)
        if act == "canary":
            return _emit(broker.run_root_canary(args.root_id))
        if act in ("pause", "unpause"):
            return _emit(broker.set_pause(act == "pause", root_id=args.root_id))
        if act == "pressure":
            if args.target_free_bytes is not None:
                broker.configure_pressure_policy(
                    target_free_bytes=args.target_free_bytes,
                    hysteresis_bytes=args.hysteresis_bytes,
                )
            return _emit(broker.evaluate_pressure(args.probe_path))
        if act == "allocate-scratch":
            return _emit(
                broker.allocate_task_scratch(
                    task_id=args.task_id,
                    session_id=args.session_id,
                    producer_id=args.producer_id,
                    provider=args.provider,
                    budget_bytes=args.budget_bytes,
                )
            )
        if act == "browser-context":
            return _emit(broker.prepare_browser_context(args.session_id))
        if act == "event":
            return _emit(
                broker.publish_event(
                    event_type=args.event_type,
                    event_id=args.event_id or ("evt_" + uuid.uuid4().hex[:16]),
                    producer_id=args.producer_id,
                    sequence=args.sequence,
                    task_id=args.task_id,
                    session_id=args.session_id,
                    provider=args.provider,
                    artifact_id=args.artifact_id,
                    path=args.path,
                    role=args.role,
                    regeneration_ref=args.regeneration_ref or "",
                    verified_copy_digest=args.verified_copy_digest or "",
                    lease_id=args.lease_id,
                    ref_id=args.ref_id,
                    stage=args.stage or "",
                    ttl_seconds=args.ttl_seconds,
                    owner_authorized=args.owner_authorized,
                )
            )
        if act == "sweep":
            return _emit(
                broker.sweep(
                    trigger=args.trigger,
                    session_id=args.session_id,
                    mode=args.mode,
                    max_objects=args.max_objects,
                    max_bytes=args.max_bytes,
                    max_seconds=args.max_seconds,
                )
            )
        if act == "reconcile":
            return _emit(broker.reconcile_incomplete_ops())
        if act == "drain-queue":
            return _emit(broker.drain_event_queue())
        if act == "wrap":
            from . import agent_hook
            argv = list(args.command_argv)
            if argv and argv[0] == "--":
                argv.pop(0)
            res = agent_hook.run_wrapped_command(
                argv,
                provider=args.provider,
                session_id=args.session_id,
                task_id=args.task_id,
                producer_id=args.producer_id,
                state_dir=state_dir,
            )
            _emit(res)
            return res["exit_code"]
        if act == "restore":
            return _emit(broker.restore_quarantined(args.artifact_id))
        if act == "outbox":
            return _emit({"items": broker.drain_outbox(session_id=args.session_id, mark_delivered=not args.peek)})
        if act == "export-pod-b":
            return _emit(jualm.export_pod_b_record(broker.get_artifact(args.artifact_id)))
        return 2
    except (jualm.JualmError, cleanup_classifier.ClassifierRefused) as exc:
        print(json.dumps({"error": getattr(exc, "code", str(exc))}), file=sys.stderr)
        return 1


def add_commands(commands) -> None:
    parser = commands.add_parser("jualm", help="Universal Artifact Lifecycle Management v1.0 broker and collector")
    parser.add_argument("--state-dir", dest="parent_state_dir", help="JUALM broker state directory")
    sub = parser.add_subparsers(dest="jualm_action", required=True)

    def add_state(p):
        p.add_argument("--state-dir", help="JUALM broker state directory")
        p.set_defaults(func=_run)
        return p

    add_state(sub.add_parser("init", help="initialize private JUALM state store"))
    add_state(sub.add_parser("status", help="inspect JUALM roots, sessions, artifacts, and pressure"))

    gr = add_state(sub.add_parser("grant-root", help="authorize a dedicated managed scratch root"))
    gr.add_argument("--path", required=True)
    gr.add_argument("--label", required=True)
    gr.add_argument("--external", action="store_true")
    gr.add_argument("--max-task-bytes", type=int, default=jualm.DEFAULT_TASK_BUDGET_BYTES)
    gr.add_argument("--run-canary", action="store_true")

    cn = add_state(sub.add_parser("canary", help="run two-step fenced unlink canary on a managed root"))
    cn.add_argument("--root-id", required=True)

    for pname in ("pause", "unpause"):
        pp = add_state(sub.add_parser(pname, help=f"{pname} automatic JUALM unlink"))
        pp.add_argument("--root-id")

    pr = add_state(sub.add_parser("pressure", help="configure or evaluate 500GB target + hysteresis policy"))
    pr.add_argument("--target-free-bytes", type=int)
    pr.add_argument("--hysteresis-bytes", type=int, default=jualm.DEFAULT_HYSTERESIS_BYTES)
    pr.add_argument("--probe-path")

    al = add_state(sub.add_parser("allocate-scratch", help="allocate bounded per-task scratch root"))
    al.add_argument("--task-id", required=True)
    al.add_argument("--session-id", required=True)
    al.add_argument("--producer-id", required=True)
    al.add_argument("--provider", choices=jualm.PROVIDERS, required=True)
    al.add_argument("--budget-bytes", type=int)

    bc = add_state(sub.add_parser("browser-context", help="prepare isolated browser profile and downloads dir"))
    bc.add_argument("--session-id", required=True)

    ev = add_state(sub.add_parser("event", help="publish idempotent artifact lifecycle event"))
    ev.add_argument("--event-type", choices=jualm.EVENT_TYPES, required=True)
    ev.add_argument("--event-id")
    ev.add_argument("--producer-id", required=True)
    ev.add_argument("--sequence", type=int)
    ev.add_argument("--task-id", required=True)
    ev.add_argument("--session-id", required=True)
    ev.add_argument("--provider", choices=jualm.PROVIDERS, required=True)
    ev.add_argument("--artifact-id")
    ev.add_argument("--path")
    ev.add_argument("--role", choices=jualm.ROLES, default="unknown")
    ev.add_argument("--regeneration-ref")
    ev.add_argument("--verified-copy-digest")
    ev.add_argument("--lease-id")
    ev.add_argument("--ref-id")
    ev.add_argument("--stage")
    ev.add_argument("--ttl-seconds", type=int, default=jualm.DEFAULT_LEASE_TTL)
    ev.add_argument("--owner-authorized", action="store_true")

    sw = add_state(sub.add_parser("sweep", help="execute bounded cooperative GC sweep"))
    sw.add_argument("--trigger", default="manual_checkpoint")
    sw.add_argument("--session-id")
    sw.add_argument("--mode", choices=("unlink", "quarantine"), default="unlink")
    sw.add_argument("--max-objects", type=int, default=jualm.PILOT_MAX_OBJECTS)
    sw.add_argument("--max-bytes", type=int, default=jualm.PILOT_MAX_BYTES)
    sw.add_argument("--max-seconds", type=float, default=jualm.PILOT_MAX_SECONDS)

    add_state(sub.add_parser("reconcile", help="reconcile incomplete ops and expired leases"))
    add_state(sub.add_parser("drain-queue", help="drain queued async hook events and run bounded sweep"))

    wr = add_state(sub.add_parser("wrap", help="run command inside JUALM managed scratch wrapper"))
    wr.add_argument("--provider", choices=jualm.PROVIDERS, required=True)
    wr.add_argument("--session-id", required=True)
    wr.add_argument("--task-id", required=True)
    wr.add_argument("--producer-id", required=True)
    wr.add_argument("command_argv", nargs="+")

    rs = add_state(sub.add_parser("restore", help="restore quarantined artifact safely"))
    rs.add_argument("--artifact-id", required=True)

    ob = add_state(sub.add_parser("outbox", help="drain deduplicated chat receipts for a session"))
    ob.add_argument("--session-id", required=True)
    ob.add_argument("--peek", action="store_true")

    pb = add_state(sub.add_parser("export-pod-b", help="export path-free POD B envelope"))
    pb.add_argument("--artifact-id", required=True)

    ls = sub.add_parser("legacy-scan", help="bounded read-only legacy scan using pinned MIT agent-cleanup")
    ls.add_argument("--root", action="append", default=[])
    ls.add_argument("--repo", action="append", default=[])
    ls.add_argument("--stale-days", type=int, default=14)
    ls.add_argument("--min-size-bytes", type=int, default=20 * 1024 * 1024)
    ls.add_argument("--depth", type=int, default=2)
    ls.set_defaults(func=_run)

    vv = sub.add_parser("vendor-verify", help="verify pinned MIT agent-cleanup vendor manifest")
    vv.set_defaults(func=_run)
