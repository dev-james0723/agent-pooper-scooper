"""Advisory SessionStart guidance AND JUALM 2.0 lifecycle hook adapter.

When invoked without ``--state-dir``, preserves exact legacy advisory behavior.
When invoked with ``--state-dir``, attempts bounded scratch allocation on SessionStart,
enqueues lifecycle events asynchronously (<25ms, zero deletion inside blocking hook),
spawns a detached queue drain, and delivers deduplicated same-thread GC receipts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import selectors
import subprocess
import sys
import time
import uuid

from . import schema

MAX_INPUT = 16384
SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")

CONTEXT = '''APS safe cleanup is available on this workstation. Native process discovery is observational: existing sessions, worktrees, source, credentials and caches are not automatically enrolled.
For NEW reproducible, disposable diagnostic stdout/stderr only, check owner policy once with:
"$HOME/.local/bin/aps" autopilot status --state-dir "$HOME/.local/share/agent-pooper-scooper/autopilot"
When enabled and the diagnostic fits a noninteractive 16 MiB/3600-second batch, use:
"$HOME/.local/bin/aps" autopilot run --state-dir "$HOME/.local/share/agent-pooper-scooper/autopilot" --stream-output --disposable-output -- COMMAND ARG...
Use literal argv, not a new shell wrapper. Do not wrap an entire agent, interactive command, primary deliverable, backup, export, model download or important output. Child-created source/build files are not captured or cleaned. APS retains failed/incomplete runs and supports hold/disable; successful disposable captured output becomes eligible after its recorded retention. Never relabel old or unknown native files as disposable. Respect all existing command approvals and sandbox boundaries. If enrollment fails, inspect whether the command started before any retry; never rerun an ambiguous command automatically. Startup guidance is not proof that a task is enrolled or any bytes were removed. Report only confirmed receipts; reclaimed SSD capacity remains unknown.'''

JUALM_GUIDE_TEMPLATE = (
    "JUALM 2.0 artifact lifecycle and storage intelligence integration is configured. "
    "Use only confirmed allocated scratch and browser directories (external SSD preferred when available); "
    "honor runtime and root pauses. Startup guidance is not proof of allocation or cleanup. "
    "Avoid redundant files, reuse canonical deliverables, write disposable outputs into allocated scratch/disposable or register via "
    "'$HOME/.local/bin/aps jualm event --state-dir \"$HOME/.local/share/agent-pooper-scooper/jualm\"', "
    "seal after write closes, verify checkpoints, and relay any emitted '🧹 GC Receipt' in this originating chat without inventing counts. "
    "Before the final response, if the client supports image bytes, run 'aps jualm visual-preview --state-dir <existing-state-dir> --session-id <actual-session-id>' "
    "and pass the complete returned image bytes to that supported image tool without writing an SVG/PNG or archive. "
    "Generation is not proof of display or human viewing. If only file paths are supported or delivery fails, relay the concise raw receipt. "
    "Use visual-report --keep only when the user explicitly requests a saved export. "
    "A report-only inventory does not run cleanup; registration does not prove creation."
)


_WRITE_TOOL_NAMES = frozenset(
    {
        "write",
        "edit",
        "multiedit",
        "notebookedit",
        "write_file",
        "edit_file",
        "create_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "apply_patch",
    }
)


def _extract_written_paths(value: dict) -> list[str]:
    """Extract candidate local file paths strictly from write-tool input payloads."""
    tool_name = str(value.get("tool_name") or value.get("toolName") or value.get("tool") or "").strip().lower()
    if tool_name and tool_name not in _WRITE_TOOL_NAMES:
        return []
    found: list[str] = []
    containers: list[dict] = []
    for key in ("tool_input", "toolInput", "input"):
        sub = value.get(key)
        if isinstance(sub, dict):
            containers.append(sub)
    if not containers and tool_name in _WRITE_TOOL_NAMES:
        containers.append(value)
    for obj in containers:
        for k in ("file_path", "filePath", "TargetFile", "target_file", "path", "Path", "output_path"):
            v = obj.get(k)
            if isinstance(v, str) and v.startswith("/") and "\x00" not in v and len(v) <= 2048:
                norm = os.path.normpath(v)
                if norm not in found:
                    found.append(norm)
    return found[:16]


def response(value, provider):
    """Pure legacy advisory SessionStart response; never echoes input fields."""
    if (
        provider not in ("codex", "claude", "gemini")
        or type(value) is not dict
        or value.get("hook_event_name") != "SessionStart"
        or value.get("source") not in ("startup", "resume", "clear", "compact", "fork")
    ):
        return {}
    output = {"additionalContext": CONTEXT}
    if provider != "gemini":
        output["hookEventName"] = "SessionStart"
    return {"hookSpecificOutput": output}


def _safe_session_id(raw_value: object, provider: str) -> str:
    if isinstance(raw_value, str) and len(raw_value) <= 123 and SAFE_SESSION_RE.fullmatch(raw_value):
        return raw_value
    if isinstance(raw_value, str) and raw_value:
        return f"{provider}-" + hashlib.sha256(raw_value.encode("utf-8")).hexdigest()[:20]
    return f"{provider}-anon"


def _spawn_detached_drain(state_dir: str, visual_session_id: str | None = None) -> None:
    argv = [sys.executable, "-I", "-B", "-m", "agent_pooper_scooper", "jualm", "drain-queue", f"--state-dir={state_dir}"]
    if visual_session_id:
        argv.extend(["--visual-session-id", visual_session_id])
    try:
        subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        pass


def handle_hook_event(
    value: object,
    *,
    provider: str,
    state_dir: str,
    event_override: str | None = None,
    spawn_background: bool = True,
) -> dict:
    """Non-blocking JUALM hook handler; never deletes files synchronously inside the hook."""
    if provider not in ("codex", "claude", "gemini", "antigravity") or type(value) is not dict:
        return {}
    from . import jualm

    event_name = (
        event_override
        or value.get("hook_event_name")
        or value.get("hookEventName")
        or value.get("event")
        or ""
    )
    raw_sid = (
        value.get("session_id")
        or value.get("sessionId")
        or value.get("conversation_id")
        or value.get("conversationId")
    )
    session_id = _safe_session_id(raw_sid, provider)
    is_anonymous = session_id.endswith("-anon")
    raw_task_id = value.get("task_id") or value.get("taskId")
    explicit_task_id = raw_task_id.strip() if isinstance(raw_task_id, str) and raw_task_id.strip() else None
    task_id = explicit_task_id or f"task-{session_id}"
    task_id_inferred = explicit_task_id is None
    producer_id = f"{provider}-agent"
    raw_agent = value.get("agent_id") or value.get("agentId")
    if isinstance(raw_agent, str) and raw_agent and len(raw_agent) <= 512:
        producer_id = provider + "-sub-" + hashlib.sha256(
            (session_id + "\0" + raw_agent).encode("utf-8")
        ).hexdigest()[:32]
    elif event_name in ("SubagentStart", "SubagentStop"):
        return {}  # No fabricated subagent identity.

    broker = (
        jualm.JualmBroker(state_dir)
        if os.path.isfile(os.path.join(state_dir, "jualm.sqlite3"))
        else jualm.JualmBroker.initialize(state_dir)
    )

    def _drain_pending_outbox() -> list[str]:
        if is_anonymous or not broker.has_pending_outbox_fast(session_id):
            return []
        try:
            pending = broker.drain_outbox(session_id=session_id, mark_delivered=True)
            return [item.get("visual_message") or item["formatted_text"] for item in pending]
        except Exception:
            return []

    def _antigravity_inject_steps(messages: list[str], *, include_guide: bool = False) -> dict:
        steps = []
        if include_guide:
            steps.append({"systemMessage": {"systemMessage": JUALM_GUIDE_TEMPLATE}})
        for msg in messages:
            steps.append({"systemMessage": {"systemMessage": msg}})
        return {"injectSteps": steps} if steps else {}

    if event_name == "SessionStart":
        source = value.get("source") or "startup"
        if source not in ("startup", "resume", "clear", "compact", "fork"):
            return {}
        outbox_msgs = _drain_pending_outbox()
        if not is_anonymous:
            try:
                broker.allocate_task_scratch(
                    task_id=task_id,
                    session_id=session_id,
                    producer_id=producer_id,
                    provider=provider,
                    allow_inferred_task_id=task_id_inferred,
                )
                broker.prepare_browser_context(session_id)
                if source == "resume":
                    broker.enqueue_hook_event(
                        {
                            "kind": "resume",
                            "session_id": session_id,
                            "task_id": task_id,
                            "task_id_inferred": task_id_inferred,
                            "producer_id": producer_id,
                            "provider": provider,
                            "event_id": "hk_res_" + uuid.uuid4().hex[:16],
                        }
                    )
                    if spawn_background:
                        _spawn_detached_drain(state_dir)
            except Exception:
                pass
        if provider == "antigravity":
            return _antigravity_inject_steps(outbox_msgs, include_guide=True)
        text = JUALM_GUIDE_TEMPLATE
        if outbox_msgs:
            text = text + "\n" + "\n".join(outbox_msgs)
        specific = {"additionalContext": text}
        if provider != "gemini":
            specific["hookEventName"] = "SessionStart"
        return {"hookSpecificOutput": specific}

    if provider == "antigravity" and event_name in ("PreInvocation", "PostInvocation"):
        if is_anonymous:
            return {}
        return _antigravity_inject_steps(_drain_pending_outbox(), include_guide=False)

    if provider == "antigravity" and event_name == "Stop" and (
        value.get("fullyIdle") is not True or value.get("terminationReason") in ("ERROR", "USER_CANCELED")
    ):
        # An execution-loop stop may leave live background commands.
        return {"decision": "allow"}

    mapped_kind = {
        "PostToolUse": "post_tool",
        "AfterTool": "post_tool",
        "SubagentStart": "subagent_start",
        "SubagentStop": "subagent_stop",
        "Interrupt": "interrupt",
        "StopFailure": "interrupt",
        "PostToolUseFailure": "interrupt",
        "Stop": "stop",
        "AfterAgent": "stop",
        "SessionEnd": "session_end",
    }.get(event_name)

    if mapped_kind is None:
        return {}

    if is_anonymous:
        if provider == "antigravity" and event_name == "Stop":
            return {"decision": "allow"}
        return {}

    # Antigravity PostToolUse/Stop expect {} / {"decision":"allow"} and push receipts via Pre/PostInvocation;
    # SessionEnd runs post-termination where stdout is not rendered in-thread.
    can_render_inline = mapped_kind not in ("session_end", "interrupt", "subagent_start") and provider != "antigravity"
    outbox_msgs = _drain_pending_outbox() if can_render_inline else []

    written_paths = _extract_written_paths(value) if mapped_kind == "post_tool" else []
    broker.enqueue_hook_event(
        {
            "kind": mapped_kind,
            "session_id": session_id,
            "task_id": task_id,
            "task_id_inferred": task_id_inferred,
            "producer_id": producer_id,
            "provider": provider,
            "event_id": f"hk_{mapped_kind}_" + uuid.uuid4().hex[:16],
            "written_paths": written_paths,
        }
    )
    if spawn_background:
        if mapped_kind in ("stop", "subagent_stop", "session_end"):
            _spawn_detached_drain(state_dir, session_id)
        else:
            _spawn_detached_drain(state_dir)

    if provider == "antigravity":
        return {"decision": "allow"} if event_name == "Stop" else {}
    if outbox_msgs:
        return {"systemMessage": "\n".join(outbox_msgs)}
    return {}


def run_wrapped_command(
    argv: list[str],
    *,
    provider: str,
    session_id: str,
    task_id: str,
    producer_id: str,
    state_dir: str,
    timeout: float = 600.0,
) -> dict:
    """Approved wrapper for providers/subagents lacking native SubagentStop/SessionEnd hooks."""
    from . import jualm

    if not argv or any(not isinstance(a, str) or not a for a in argv):
        raise jualm.JualmError("explicit_command_required")
    broker = jualm.JualmBroker.initialize(state_dir)
    alloc = broker.allocate_task_scratch(
        task_id=task_id,
        session_id=session_id,
        producer_id=producer_id,
        provider=provider,
    )
    bctx = broker.prepare_browser_context(session_id)
    env = dict(
        os.environ,
        JUALM_STATE_DIR=state_dir,
        JUALM_SESSION_ID=session_id,
        JUALM_TASK_ID=task_id,
        JUALM_SCRATCH_DIR=alloc["scratch_dir"],
        JUALM_BROWSER_DOWNLOADS_DIR=bctx["downloads_dir"],
        JUALM_BROWSER_PROFILE_DIR=bctx["profile_dir"],
    )
    try:
        proc = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, KeyboardInterrupt, OSError):
        broker.enqueue_hook_event(
            {
                "kind": "interrupt",
                "session_id": session_id,
                "task_id": task_id,
                "producer_id": producer_id,
                "provider": provider,
                "event_id": "wrap_interrupt_" + uuid.uuid4().hex[:16],
            }
        )
        broker.drain_event_queue()
        raise
    broker.enqueue_hook_event(
        {
            "kind": "session_end" if proc.returncode == 0 else "interrupt",
            "session_id": session_id,
            "task_id": task_id,
            "producer_id": producer_id,
            "provider": provider,
            "event_id": "wrap_end_" + uuid.uuid4().hex[:16],
        }
    )
    drain = broker.drain_event_queue()
    from .receipt_service import prepare_reports
    drain["visual_reports"] = prepare_reports(state_dir, drain.get("receipt_ids", []), session_id)
    receipts = broker.drain_outbox(session_id=session_id, mark_delivered=True)
    return {
        "exit_code": int(proc.returncode),
        "session_id": session_id,
        "scratch_dir": alloc["scratch_dir"],
        "drain": drain,
        "receipts": [r["formatted_text"] for r in receipts],
    }


def _input():
    raw = bytearray()
    descriptor = sys.stdin.fileno()
    was_blocking = os.get_blocking(descriptor)
    try:
        os.set_blocking(descriptor, False)
        with selectors.DefaultSelector() as watcher:
            watcher.register(descriptor, selectors.EVENT_READ)
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                for _key, _mask in watcher.select(0.05):
                    chunk = os.read(descriptor, MAX_INPUT + 1 - len(raw))
                    if not chunk:
                        return schema.parse_json(raw.decode("utf-8"))
                    raw.extend(chunk)
                    if len(raw) > MAX_INPUT:
                        return None
    finally:
        os.set_blocking(descriptor, was_blocking)
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--provider", required=True, choices=("codex", "claude", "gemini", "antigravity"))
    parser.add_argument("--state-dir", help="JUALM broker state directory; enables active JUALM lifecycle mode")
    parser.add_argument("--event", help="Explicit hook event name for plugin hosts such as Antigravity")
    args = parser.parse_args(argv)
    try:
        payload = _input()
        if args.state_dir:
            result = handle_hook_event(
                payload,
                provider=args.provider,
                state_dir=args.state_dir,
                event_override=args.event,
            )
        else:
            result = response(payload, args.provider)
    except Exception:
        result = {}  # Never block agent execution or echo untrusted input on failure.
    sys.stdout.write(json.dumps(result, ensure_ascii=True, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
