"""CLI subcommands for JUALM 2.0 universal artifact lifecycle & storage intelligence."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import uuid

from . import (
    cleanup_classifier,
    jualm,
    jualm_adapters,
    jualm_controller,
    jualm_discovery,
    jualm_intelligence,
)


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
        if act == "providers":
            from .provider_registry import discover_providers
            return _emit(discover_providers())
        if act == "scan-worktrees":
            return _emit(
                jualm_adapters.GitWorktreeAdapter.discover_worktrees(
                    args.root,
                    stale_hours=args.stale_hours,
                    max_worktrees=args.max_worktrees,
                )
            )
        if act == "scan-repos":
            return _emit(
                jualm_adapters.RedundantRepoAdapter.discover_redundant_repos(
                    args.root,
                    stale_hours=args.stale_hours,
                )
            )
        if act == "scan-colima":
            return _emit(jualm_adapters.ColimaDockerAdapter.inspect())
        if act == "scan-caches":
            return _emit(
                jualm_adapters.BuildCacheAdapter.discover_caches(
                    args.root,
                    stale_hours=args.stale_hours,
                    include_shared_global=not args.no_shared,
                )
            )
        if act == "scan-archives":
            return _emit(
                jualm_adapters.ArchiveInstallerAdapter.discover_archives(
                    args.root,
                    stale_hours=args.stale_hours,
                )
            )

        state_dir = getattr(args, "state_dir", None) or getattr(args, "parent_state_dir", None)
        if act == "visual-preview":
            from .receipt_service import generate_preview
            try:
                result = generate_preview(state_dir or "", session_id=args.session_id,
                                          receipt_id=args.receipt_id, input_json=args.input_json,
                                          format=args.format, theme=args.theme)
                _emit(result)
                return 0 if result.get("status") == "ready" else 1
            except (OSError, ValueError, sqlite3.Error) as exc:
                return _emit({"status": "error", "error": type(exc).__name__,
                              "reason": "visual_preview_unavailable", "local_files_written": 0}) or 1
        if act == "visual-report":
            from .receipt_service import generate_report
            try:
                result = generate_report(state_dir or "", session_id=args.session_id,
                                         receipt_id=args.receipt_id, input_json=args.input_json,
                                         output_dir=args.output_dir, png=not args.no_png,
                                         keep=getattr(args, "keep", False))
                _emit(result)
                return 0 if result.get("status") in ("ready", "partial") else 1
            except (OSError, ValueError, sqlite3.Error) as exc:
                return _emit({"status": "error", "error": type(exc).__name__,
                              "reason": "visual_report_unavailable"}) or 1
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
            result = broker.sweep(trigger=args.trigger, session_id=args.session_id, mode=args.mode,
                                  max_objects=args.max_objects, max_bytes=args.max_bytes,
                                  max_seconds=args.max_seconds)
            from .receipt_service import prepare_reports
            result["visual_reports"] = prepare_reports(state_dir, [result["receipt_id"]])
            return _emit(result)
        if act == "reconcile":
            return _emit(broker.reconcile_incomplete_ops())
        if act == "drain-queue":
            result = broker.drain_event_queue()
            from .receipt_service import prepare_reports
            result["visual_reports"] = prepare_reports(state_dir, result.get("receipt_ids", []),
                                                       getattr(args, "visual_session_id", None))
            return _emit(result)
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

        # ---------------- JUALM 2.0 Subcommands ----------------
        if act == "discover":
            deng = jualm_discovery.DiscoveryEngine(broker)
            registered = []
            if args.register_defaults:
                registered.extend(deng.ensure_default_roots())
            for rpath in args.root:
                rlabel = args.label or os.path.basename(os.path.normpath(rpath)) or "root"
                registered.append(deng.register_root(rpath, label=rlabel, category=args.category))
            brain_res = deng.ingest_mac_brain_index(args.mac_brain_db) if args.mac_brain_db else None
            if args.coverage:
                cov = deng.coverage_summary()
                if brain_res is not None:
                    cov["mac_brain_ingest"] = brain_res
                return _emit(cov)
            steps = []
            for _ in range(max(1, int(args.steps))):
                step = deng.step_discovery(
                    root_id=args.root_id,
                    max_entries=args.max_entries,
                    max_seconds=args.max_seconds,
                    max_dirs=args.max_dirs,
                    restart_if_completed=args.restart,
                )
                steps.append(step)
                if step.get("status") in ("completed", "no_enabled_roots", "error"):
                    break
            return _emit({"registered_roots": len(registered), "mac_brain_ingest": brain_res, "steps": steps, "coverage": deng.coverage_summary()})

        if act == "analyze":
            intel = jualm_intelligence.RedundancyAndIntelligenceEngine(broker)
            out: dict = {"schema": "jualm.intelligence-analysis.v2"}
            run_all = not (args.duplicates or args.supersession or args.small_files)
            if run_all or args.duplicates:
                out["duplicates"] = intel.find_exact_duplicates(min_size_bytes=args.min_size, root_id=args.root_id)
            if run_all or args.supersession:
                out["supersession"] = intel.find_superseded_documents(root_id=args.root_id)
            if run_all or args.small_files:
                out["small_file_clusters"] = intel.find_small_file_clusters(min_files=args.min_small_files, root_id=args.root_id)
            return _emit(out)

        if act == "scan-agents":
            return _emit(jualm_adapters.AgentArtifactAdapter.discover_agent_artifacts(broker=broker, stale_hours=args.stale_hours))

        if act == "enroll":
            eb = jualm_intelligence.LegacyEnrollmentBroker(broker)
            rec = eb.enroll_file(
                source_kind=args.source_kind,
                target_path=args.path,
                category=args.category,
                decision_class=args.decision_class,
                retained_copy_path=args.retained_copy or "",
                regeneration_ref=args.regeneration_ref or "",
            )
            if args.collect:
                col = eb.collect_enrolled_file(rec["enrollment_id"], recovery_dir=args.recovery_dir, dry_run=args.dry_run)
                return _emit({"enrollment": rec, "collection": col})
            return _emit(rec)

        if act == "restore-recovery":
            eb = jualm_intelligence.LegacyEnrollmentBroker(broker)
            return _emit(eb.restore_recovered_file(args.recovery_id))

        if act == "policy":
            ctrl = jualm_controller.StorageTargetController(broker)
            pact = args.policy_action
            if pact == "show":
                return _emit(ctrl.list_policies())
            if pact == "set-category":
                return _emit(
                    ctrl.set_category_policy(
                        args.category,
                        mode=args.mode,
                        allowed_roots=args.allowed_root if args.allowed_root is not None else None,
                        min_stale_hours=args.min_stale_hours,
                        require_recovery_copy=args.require_recovery_copy,
                        max_batch_bytes=args.max_batch_bytes,
                        collection_mode=getattr(args, "collection_mode", None),
                        policy_rev=getattr(args, "policy_rev", None),
                    )
                )
            if pact == "set-volume-target":
                return _emit(
                    ctrl.set_volume_target(
                        args.volume_key,
                        args.mount_path,
                        is_internal=not args.external,
                        target_free_bytes=args.target_free_bytes,
                        target_free_percent=args.target_free_percent,
                        hysteresis_bytes=args.hysteresis_bytes,
                    )
                )
            if pact == "set-volume-pause":
                return _emit(ctrl.set_volume_pause(args.volume_key, bool(args.paused)))
            if pact == "add-exclusion":
                return _emit(ctrl.add_protected_exclusion(args.path, reason=args.reason))
            if pact == "remove-exclusion":
                return _emit(ctrl.remove_protected_exclusion(args.path))
            return 2

        if act == "reclaim":
            ctrl = jualm_controller.StorageTargetController(broker)
            return _emit(
                ctrl.run_cycle(
                    trigger=args.trigger,
                    execute=bool(args.execute),
                    search_roots=args.root or None,
                    max_actions=args.max_actions,
                    max_bytes=args.max_bytes,
                    max_seconds=args.max_seconds,
                    recovery_dir=args.recovery_dir,
                    include_worktrees=not args.no_worktrees,
                    include_caches=not args.no_caches,
                    include_archives=not args.no_archives,
                    include_docker_cache=not args.no_docker_cache,
                    include_enrolled=not args.no_enrolled,
                )
            )

        if act == "accounting":
            ctrl = jualm_controller.StorageTargetController(broker)
            return _emit({"volumes": ctrl.evaluate_volumes(), "accounting": ctrl.compute_accounting()})

        if act == "compact":
            ctrl = jualm_controller.StorageTargetController(broker)
            return _emit(ctrl.compact_self())

        if act == "bridge-export":
            ctrl = jualm_controller.StorageTargetController(broker)
            return _emit(ctrl.export_fileroom_bridge(redact_paths=bool(args.redact_paths)))

        if act == "task-event":
            if args.evaluate_liveness:
                return _emit(broker.evaluate_task_liveness(args.task_id, stale_heartbeat_seconds=args.stale_seconds))
            return _emit(
                broker.publish_task_lifecycle_event(
                    task_id=args.task_id,
                    provider=args.provider,
                    event_kind=args.event_kind,
                    generation=args.generation,
                    event_seq=args.sequence,
                    resume_checkpoint_ref=args.resume_checkpoint_ref or "",
                    evidence_digest=args.evidence_digest or "",
                    policy_rev=args.policy_rev,
                )
            )

        if act == "reserve":
            ctrl = jualm_controller.StorageTargetController(broker)
            if args.reserve_action == "acquire":
                return _emit(
                    ctrl.reserve_storage(
                        task_id=args.task_id,
                        session_id=args.session_id or "",
                        volume_path=args.volume_path,
                        requested_bytes=args.requested_bytes,
                        margin_bytes=args.margin_bytes,
                        generation=args.generation,
                        expected_uuid=args.expected_uuid,
                        require_external=bool(args.require_external),
                    )
                )
            if args.reserve_action == "adjust":
                return _emit(
                    ctrl.adjust_reservation(
                        args.reservation_id, committed_bytes=args.committed_bytes, generation=args.generation,
                    )
                )
            if args.reserve_action == "release":
                return _emit(ctrl.release_reservation(args.reservation_id))
            if args.reserve_action == "summary":
                return _emit(ctrl.get_reservation_summary(args.volume_uuid))
            return 2

        if act == "forecast":
            ctrl = jualm_controller.StorageTargetController(broker)
            if args.record:
                ctrl.record_pressure_sample(volume_path=args.volume_path, volume_key=args.volume_key)
            return _emit(ctrl.forecast_pressure(volume_path=args.volume_path, volume_key=args.volume_key, horizon_seconds=args.horizon_seconds))

        if act == "worktree-retire":
            if args.wt_action == "bind":
                return _emit(
                    jualm_adapters.GitWorktreeAdapter.bind_worktree(
                        broker,
                        worktree_path=args.path,
                        task_id=args.task_id,
                        session_id=args.session_id or "",
                        generation=args.generation,
                        retirement_intent=not args.no_intent,
                        durable_archival_proof=args.archival_proof or "",
                        policy_rev=args.policy_rev,
                    )
                )
            opr = set(args.open_pr_branch or []) if args.open_pr_state_verified else None
            if args.wt_action == "evaluate":
                return _emit(
                    jualm_adapters.GitWorktreeAdapter.evaluate_retirement(
                        broker,
                        args.worktree_id,
                        open_pr_branches=opr,
                        durable_archival_proof=args.archival_proof or "",
                        stale_hours=args.stale_hours,
                    )
                )
            if args.wt_action == "execute":
                return _emit(
                    jualm_adapters.GitWorktreeAdapter.execute_retirement(
                        broker,
                        worktree_id=args.worktree_id,
                        open_pr_branches=opr,
                        durable_archival_proof=args.archival_proof or "",
                        stale_hours=args.stale_hours,
                    )
                )
            if args.wt_action == "restore":
                return _emit(jualm_adapters.GitWorktreeAdapter.restore_retired_worktree(manifest_path=args.manifest_path, dest_path=args.dest_path))
            return 2

        if act == "cache-lease":
            if args.cl_action == "acquire":
                return _emit(
                    jualm_adapters.BuildCacheAdapter.acquire_cache_lease(
                        broker,
                        cache_path=args.cache_path,
                        task_id=args.task_id,
                        lockfile_sha=args.lockfile_sha or "",
                        abi_key=args.abi_key or "",
                    )
                )
            if args.cl_action == "release":
                return _emit(jualm_adapters.BuildCacheAdapter.release_cache_lease(broker, args.lease_id))
            return 2

        if act == "media-optimize":
            ctrl = jualm_controller.StorageTargetController(broker)
            cov = json.loads(args.coverage_json)
            return _emit(
                ctrl.optimize_media_evidence(
                    args.path,
                    manifest_path=args.manifest_path,
                    coverage_map=cov,
                    output_dir=args.output_dir,
                    dry_run=bool(args.dry_run),
                )
            )

        return 2
    except (jualm.JualmError, cleanup_classifier.ClassifierRefused) as exc:
        print(json.dumps({"error": getattr(exc, "code", str(exc))}), file=sys.stderr)
        return 1


def add_commands(commands) -> None:
    parser = commands.add_parser("jualm", help="Universal Artifact Lifecycle Management 2.0 broker, discovery, and storage controller")
    parser.add_argument("--state-dir", dest="parent_state_dir", help="JUALM broker state directory")
    sub = parser.add_subparsers(dest="jualm_action", required=True)

    def add_state(p):
        p.add_argument("--state-dir", help="JUALM broker state directory")
        p.set_defaults(func=_run)
        return p

    add_state(sub.add_parser("init", help="initialize private JUALM state store"))
    add_state(sub.add_parser("status", help="inspect JUALM roots, sessions, artifacts, and pressure"))
    add_state(sub.add_parser("providers", help="read-only provider detection; no trust or cleanup authority"))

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
    dq = add_state(sub.add_parser("drain-queue", help="drain queued async hook events and run bounded sweep"))
    dq.add_argument("--visual-session-id", help=argparse.SUPPRESS)

    vp = add_state(sub.add_parser("visual-preview", help="return image bytes in memory; no local image files or archive"))
    preview_source = vp.add_mutually_exclusive_group(required=True)
    preview_source.add_argument("--session-id")
    preview_source.add_argument("--receipt-id")
    preview_source.add_argument("--input-json")
    vp.add_argument("--format", choices=("svg", "png"), default="svg")
    vp.add_argument("--theme", choices=("light", "dark"), default="light")

    vr = add_state(sub.add_parser("visual-report", help="memory preview by default; use --keep for an explicitly requested archive"))
    source = vr.add_mutually_exclusive_group(required=True)
    source.add_argument("--session-id")
    source.add_argument("--receipt-id")
    source.add_argument("--input-json")
    vr.add_argument("--keep", action="store_true", help="save an archive only when the user explicitly requests it")
    vr.add_argument("--output-dir", help="dedicated archive directory; requires --keep")
    vr.add_argument("--no-png", action="store_true", help="generate SVG/HTML/JSON without native conversion")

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

    # ---------------- JUALM 2.0 Subparsers ----------------
    disc = add_state(sub.add_parser("discover", help="run bounded resumable whole-machine historical discovery"))
    disc.add_argument("--register-defaults", action="store_true")
    disc.add_argument("--root", action="append", default=[])
    disc.add_argument("--label")
    disc.add_argument("--category", default="custom")
    disc.add_argument("--root-id")
    disc.add_argument("--steps", type=int, default=1)
    disc.add_argument("--max-entries", type=int, default=4000)
    disc.add_argument("--max-seconds", type=float, default=2.5)
    disc.add_argument("--max-dirs", type=int, default=500)
    disc.add_argument("--restart", action="store_true")
    disc.add_argument("--mac-brain-db")
    disc.add_argument("--coverage", action="store_true")

    anz = add_state(sub.add_parser("analyze", help="run L3/L4 duplicates, supersession, and small-file cluster analysis"))
    anz.add_argument("--duplicates", action="store_true")
    anz.add_argument("--supersession", action="store_true")
    anz.add_argument("--small-files", action="store_true")
    anz.add_argument("--root-id")
    anz.add_argument("--min-size", type=int, default=1)
    anz.add_argument("--min-small-files", type=int, default=25)

    swt = sub.add_parser("scan-worktrees", help="12-point Git worktree safety and reclamation audit")
    swt.add_argument("--root", action="append", required=True)
    swt.add_argument("--stale-hours", type=float, default=12.0)
    swt.add_argument("--max-worktrees", type=int, default=400)
    swt.set_defaults(func=_run)

    srp = sub.add_parser("scan-repos", help="redundant repository clone equivalence audit")
    srp.add_argument("--root", action="append", required=True)
    srp.add_argument("--stale-hours", type=float, default=72.0)
    srp.set_defaults(func=_run)

    scol = sub.add_parser("scan-colima", help="Colima & Docker physical vs virtual storage audit")
    scol.set_defaults(func=_run)

    scch = sub.add_parser("scan-caches", help="build & dependency cache audit with regen-cost scoring")
    scch.add_argument("--root", action="append", default=[])
    scch.add_argument("--stale-hours", type=float, default=72.0)
    scch.add_argument("--no-shared", action="store_true")
    scch.set_defaults(func=_run)

    sarc = sub.add_parser("scan-archives", help="archive & installer extraction verification audit")
    sarc.add_argument("--root", action="append", required=True)
    sarc.add_argument("--stale-hours", type=float, default=72.0)
    sarc.set_defaults(func=_run)

    sagn = add_state(sub.add_parser("scan-agents", help="historical agent artifact & abandoned-session audit"))
    sagn.add_argument("--stale-hours", type=float, default=48.0)

    enr = add_state(sub.add_parser("enroll", help="trusted Section 5 Legacy Artifact Enrollment Broker"))
    enr.add_argument("--source-kind", default="discovery_file")
    enr.add_argument("--path", required=True)
    enr.add_argument("--category", required=True)
    enr.add_argument("--decision-class", choices=jualm_intelligence.DECISION_CLASSES, required=True)
    enr.add_argument("--retained-copy")
    enr.add_argument("--regeneration-ref")
    enr.add_argument("--collect", action="store_true")
    enr.add_argument("--dry-run", action="store_true")
    enr.add_argument("--recovery-dir")

    rr = add_state(sub.add_parser("restore-recovery", help="collision-safe verified restore of recovery archive item"))
    rr.add_argument("--recovery-id", required=True)

    pol = sub.add_parser("policy", help="manage JUALM 2.0 category policies, volume targets, and exclusions")
    pol_sub = pol.add_subparsers(dest="policy_action", required=True)
    add_state(pol_sub.add_parser("show", help="show policies, targets, pause state, and exclusions"))

    pcat = add_state(pol_sub.add_parser("set-category", help="configure category cleanup policy"))
    pcat.add_argument("--category", required=True)
    pcat.add_argument("--mode", choices=("auto_eligible", "review_only", "disabled", "protected_archive_only"), required=True)
    pcat.add_argument("--allowed-root", action="append")
    pcat.add_argument("--min-stale-hours", type=float)
    pcat.add_argument("--require-recovery-copy", action=argparse.BooleanOptionalAction, default=None)
    pcat.add_argument("--max-batch-bytes", type=int)
    pcat.add_argument("--collection-mode", choices=("permanent_delete", "recovery_copy_then_delete", "review_only", "quarantine_exception", "disabled"))
    pcat.add_argument("--policy-rev", type=int)

    pvol = add_state(pol_sub.add_parser("set-volume-target", help="set per-volume free-space target"))
    pvol.add_argument("--volume-key", required=True)
    pvol.add_argument("--mount-path", required=True)
    pvol.add_argument("--external", action="store_true")
    pvol.add_argument("--target-free-bytes", type=int)
    pvol.add_argument("--target-free-percent", type=float)
    pvol.add_argument("--hysteresis-bytes", type=int, default=jualm_controller.DEFAULT_HYSTERESIS_BYTES)

    pvp = add_state(pol_sub.add_parser("set-volume-pause", help="pause or resume reclamation on one volume"))
    pvp.add_argument("--volume-key", required=True)
    pvp.add_argument("--paused", action="store_true")

    pae = add_state(pol_sub.add_parser("add-exclusion", help="add protected path exclusion"))
    pae.add_argument("--path", required=True)
    pae.add_argument("--reason", default="owner_protected")

    pre = add_state(pol_sub.add_parser("remove-exclusion", help="remove protected path exclusion"))
    pre.add_argument("--path", required=True)

    rec = add_state(sub.add_parser("reclaim", help="run L6 Autonomous Storage Target Controller cycle"))
    rec.add_argument("--execute", action="store_true", help="execute authorized auto_eligible actions (default: dry-run)")
    rec.add_argument("--root", action="append", default=[])
    rec.add_argument("--trigger", default="manual_cli")
    rec.add_argument("--max-actions", type=int, default=25)
    rec.add_argument("--max-bytes", type=int, default=64 * 1024 * 1024 * 1024)
    rec.add_argument("--max-seconds", type=float, default=45.0)
    rec.add_argument("--recovery-dir")
    rec.add_argument("--no-worktrees", action="store_true")
    rec.add_argument("--no-caches", action="store_true")
    rec.add_argument("--no-archives", action="store_true")
    rec.add_argument("--no-docker-cache", action="store_true")
    rec.add_argument("--no-enrolled", action="store_true")

    add_state(sub.add_parser("accounting", help="report 13-metric physical storage accounting & net benefit"))
    add_state(sub.add_parser("compact", help="compact JUALM SQLite DB, WAL, and historical records"))

    be = add_state(sub.add_parser("bridge-export", help="export unified JUALM 2.0/2.1 snapshot for File Room Storage Guardian"))
    be.add_argument("--redact-paths", "--redact", dest="redact_paths", action="store_true")

    te = add_state(sub.add_parser("task-event", help="publish or evaluate fenced task lifecycle event"))
    te.add_argument("--task-id", required=True)
    te.add_argument("--provider", choices=jualm.PROVIDERS, default="other")
    te.add_argument("--event-kind", default="heartbeat")
    te.add_argument("--generation", type=int, default=1)
    te.add_argument("--sequence", type=int)
    te.add_argument("--resume-checkpoint-ref")
    te.add_argument("--evidence-digest")
    te.add_argument("--policy-rev", type=int, default=1)
    te.add_argument("--evaluate-liveness", action="store_true")
    te.add_argument("--stale-seconds", type=float, default=300.0)

    rsv = sub.add_parser("reserve", help="atomic per-agent storage reservation admission & tracking")
    rsv_sub = rsv.add_subparsers(dest="reserve_action", required=True)
    ra = add_state(rsv_sub.add_parser("acquire", help="reserve capacity on verified volume"))
    ra.add_argument("--task-id", required=True)
    ra.add_argument("--session-id")
    ra.add_argument("--volume-path", required=True)
    ra.add_argument("--requested-bytes", type=int, required=True)
    ra.add_argument("--margin-bytes", type=int, default=0)
    ra.add_argument("--generation", type=int, default=1)
    ra.add_argument("--expected-uuid")
    ra.add_argument("--require-external", action="store_true", help="require a separate volume with the pinned --expected-uuid")

    rj = add_state(rsv_sub.add_parser("adjust", help="record committed bytes against active reservation"))
    rj.add_argument("--reservation-id", required=True)
    rj.add_argument("--committed-bytes", type=int, required=True)
    rj.add_argument("--generation", type=int)

    rl = add_state(rsv_sub.add_parser("release", help="release reservation after terminal state"))
    rl.add_argument("--reservation-id", required=True)

    rs_sum = add_state(rsv_sub.add_parser("summary", help="summarize active storage reservations"))
    rs_sum.add_argument("--volume-uuid")

    fc = add_state(sub.add_parser("forecast", help="sample and forecast short-term volume storage pressure"))
    fc.add_argument("--volume-path", default="/")
    fc.add_argument("--volume-key", default="internal")
    fc.add_argument("--horizon-seconds", type=int, default=1800)
    fc.add_argument("--record", action="store_true")

    wtr = sub.add_parser("worktree-retire", help="cooperative fenced git worktree retirement & deterministic restore")
    wtr_sub = wtr.add_subparsers(dest="wt_action", required=True)
    wb = add_state(wtr_sub.add_parser("bind", help="bind cooperative worktree identity & retirement intent"))
    wb.add_argument("--path", required=True)
    wb.add_argument("--task-id", required=True)
    wb.add_argument("--session-id")
    wb.add_argument("--generation", type=int, default=1)
    wb.add_argument("--no-intent", action="store_true")
    wb.add_argument("--archival-proof")
    wb.add_argument("--policy-rev", type=int, default=1)

    we = add_state(wtr_sub.add_parser("evaluate", help="evaluate cooperative worktree retirement gates"))
    we.add_argument("--worktree-id", required=True)
    we.add_argument("--open-pr-state-verified", action="store_true")
    we.add_argument("--open-pr-branch", action="append")
    we.add_argument("--archival-proof")
    we.add_argument("--stale-hours", type=float, default=0.0)

    wx = add_state(wtr_sub.add_parser("execute", help="permanently retire eligible cooperative worktree via native git"))
    wx.add_argument("--worktree-id", required=True)
    wx.add_argument("--open-pr-state-verified", action="store_true")
    wx.add_argument("--open-pr-branch", action="append")
    wx.add_argument("--archival-proof")
    wx.add_argument("--stale-hours", type=float, default=0.0)

    wrs = add_state(wtr_sub.add_parser("restore", help="restore retired clean worktree from external manifest"))
    wrs.add_argument("--manifest-path", required=True)
    wrs.add_argument("--dest-path")

    cl = sub.add_parser("cache-lease", help="manage build/dependency cache reuse leases")
    cl_sub = cl.add_subparsers(dest="cl_action", required=True)
    cla = add_state(cl_sub.add_parser("acquire", help="acquire lease protecting active cache directory"))
    cla.add_argument("--cache-path", required=True)
    cla.add_argument("--task-id", required=True)
    cla.add_argument("--lockfile-sha")
    cla.add_argument("--abi-key")

    clr = add_state(cl_sub.add_parser("release", help="release cache lease"))
    clr.add_argument("--lease-id", required=True)

    mo = add_state(sub.add_parser("media-optimize", help="losslessly archive verified disposable media with SHA-256 check"))
    mo.add_argument("--path", required=True)
    mo.add_argument("--manifest-path", required=True)
    mo.add_argument("--coverage-json", required=True)
    mo.add_argument("--output-dir", required=True)
    mo.add_argument("--dry-run", action="store_true")
