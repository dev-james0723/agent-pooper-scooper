"""Tests for T3 provider hooks, async queue, CAS hook installer, wrapper, and AC/Kynlo adapters."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_pooper_scooper import agent_hook, jualm, live_adapters
from tools import install_agent_hooks


class JualmHooksAndAdaptersTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aps-t3-hooks-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir(mode=0o700)
        for sub in (".codex", ".claude", ".gemini"):
            (self.home / sub).mkdir(mode=0o700)
        self.state_dir = self.tmp / "jualm-state"
        self.scratch_root = self.tmp / "scratch-root"
        self.scratch_root.mkdir(mode=0o700)
        self.broker = jualm.JualmBroker.initialize(str(self.state_dir))
        rinfo = self.broker.grant_root(str(self.scratch_root), label="test-scratch", is_external=True)
        self.broker.run_root_canary(rinfo["root_id"])

    def tearDown(self):
        self.broker.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_non_blocking_hook_lifecycle_for_claude_codex_and_gemini(self):
        # 1. SessionStart allocates bounded scratch without blocking deletion
        start_out = agent_hook.handle_hook_event(
            {
                "hook_event_name": "SessionStart",
                "source": "startup",
                "session_id": "claude-sess-1",
            },
            provider="claude",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )
        ctx = start_out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("JUALM 2.0", ctx)
        sess = self.broker.get_session("claude-sess-1")
        self.assertEqual(sess["generation"], 1)
        scratch_dir = Path(sess["scratch_dir"])
        self.assertTrue(scratch_dir.is_dir())

        # Producer creates and seals disposable file in scratch_dir
        disp = scratch_dir / "step1-video.mp4"
        disp.write_bytes(b"video-frame-bytes-" * 256)
        reg = self.broker.publish_event(
            event_type="register",
            event_id="c-reg-1",
            producer_id="claude-agent",
            task_id=sess["task_id"],
            session_id="claude-sess-1",
            provider="claude",
            path=str(disp),
            role="scratch",
            regeneration_ref="regen:ffmpeg-render",
        )
        self.broker.publish_event(
            event_type="seal",
            event_id="c-seal-1",
            producer_id="claude-agent",
            task_id=sess["task_id"],
            session_id="claude-sess-1",
            provider="claude",
            artifact_id=reg["artifact_id"],
        )

        # 2. Unobserved file dropped in scratch_dir is auto-classified as role='unknown' (KEEP),
        #    and a subsequent explicit maker registration + write_open + seal succeeds cleanly!
        unobs = scratch_dir / "mystery-or-late-reg.tmp"
        unobs.write_bytes(b"late-bytes")
        scan_out = self.broker.scan_session_scratch("claude-sess-1")
        self.assertEqual(scan_out["registered_new"], 1)
        # Verify mystery file stays KEEP ('unknown') unless claimed by real maker
        later_claimed = self.broker.publish_event(
            event_type="register",
            event_id="c-claim-1",
            producer_id="subagent-worker-1",
            task_id=sess["task_id"],
            session_id="claude-sess-1",
            provider="claude",
            path=str(unobs),
            role="scratch",
            regeneration_ref="regen:worker",
        )
        wlease = self.broker.publish_event(
            event_type="write_open",
            event_id="c-wopen-1",
            producer_id="subagent-worker-1",
            task_id=sess["task_id"],
            session_id="claude-sess-1",
            provider="claude",
            artifact_id=later_claimed["artifact_id"],
        )
        self.broker.publish_event(
            event_type="release",
            event_id="c-wrel-1",
            producer_id="subagent-worker-1",
            task_id=sess["task_id"],
            session_id="claude-sess-1",
            provider="claude",
            lease_id=wlease["lease_id"],
        )
        self.broker.publish_event(
            event_type="seal",
            event_id="c-wseal-1",
            producer_id="subagent-worker-1",
            task_id=sess["task_id"],
            session_id="claude-sess-1",
            provider="claude",
            artifact_id=later_claimed["artifact_id"],
        )

        # 3. Stop hook WITHOUT checkpoint_verified does NOT rubber-stamp or unlink sealed intermediates!
        agent_hook.handle_hook_event(
            {
                "hook_event_name": "Stop",
                "session_id": "claude-sess-1",
            },
            provider="claude",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )
        self.broker.drain_event_queue()
        self.assertTrue(disp.exists())
        self.assertEqual(self.broker.get_session("claude-sess-1")["status"], "stopped_checkpoint")
        # Clear the no-op/retained receipt before verifying explicit checkpoint unlink
        self.broker.drain_outbox(session_id="claude-sess-1", mark_delivered=True)

        # 4. Explicit checkpoint_verified + PostToolUse/Stop async drain unlinks disp without blocking hook!
        self.broker.publish_event(
            event_type="checkpoint_verified",
            event_id="c-chk-1",
            producer_id="claude-agent",
            task_id=sess["task_id"],
            session_id="claude-sess-1",
            provider="claude",
            artifact_id=reg["artifact_id"],
        )
        agent_hook.handle_hook_event(
            {
                "hook_event_name": "PostToolUse",
                "session_id": "claude-sess-1",
            },
            provider="claude",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )
        # File still exists BEFORE async queue drain (proving no synchronous deletion inside blocking hook!)
        self.assertTrue(disp.exists())

        # Drain async queue -> sweep unlinks disp (which has explicit checkpoint_verified=1) while keeping unobs!
        drained = self.broker.drain_event_queue()
        self.assertGreaterEqual(drained["processed_events"], 1)
        self.assertFalse(disp.exists())
        self.assertTrue(unobs.exists())

        # SessionEnd must NOT prematurely mark pending outbox receipts as delivered
        agent_hook.handle_hook_event(
            {
                "hook_event_name": "SessionEnd",
                "session_id": "claude-sess-1",
            },
            provider="claude",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )

        # 5. Next supported in-session hook event surfaces the deduplicated GC receipt!
        post_out = agent_hook.handle_hook_event(
            {
                "hook_event_name": "PostToolUse",
                "session_id": "claude-sess-1",
            },
            provider="claude",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )
        sys_msg = post_out.get("systemMessage", "")
        self.assertIn("🧹 GC Receipt", sys_msg)
        self.assertIn("verified deleted: 1", sys_msg)

        # Second call does NOT re-emit the already-delivered receipt
        post_out_2 = agent_hook.handle_hook_event(
            {
                "hook_event_name": "PostToolUse",
                "session_id": "claude-sess-1",
            },
            provider="claude",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )
        self.assertNotIn("🧹 GC Receipt", post_out_2.get("systemMessage", ""))

        # 4. Resume bumps generation
        agent_hook.handle_hook_event(
            {
                "hook_event_name": "SessionStart",
                "source": "resume",
                "session_id": "claude-sess-1",
            },
            provider="claude",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )
        self.broker.drain_event_queue()
        self.assertEqual(self.broker.get_session("claude-sess-1")["generation"], 2)

        # 5. Gemini hook format (no hookEventName inside hookSpecificOutput on SessionStart, AfterAgent supported)
        gem_start = agent_hook.handle_hook_event(
            {
                "hook_event_name": "SessionStart",
                "source": "startup",
                "session_id": "gemini-sess-1",
            },
            provider="gemini",
            state_dir=str(self.state_dir),
            spawn_background=False,
        )
        self.assertNotIn("hookEventName", gem_start["hookSpecificOutput"])
        self.assertIn("additionalContext", gem_start["hookSpecificOutput"])

        # 6. Antigravity plugin hook format: camelCase conversationId + injectSteps real-time receipt push
        ag_start = agent_hook.handle_hook_event(
            {"conversationId": "ag-live-conv-01", "hookEventName": "SessionStart"},
            provider="antigravity",
            state_dir=str(self.state_dir),
            event_override="SessionStart",
            spawn_background=False,
        )
        self.assertIn("injectSteps", ag_start)
        ag_sess = self.broker.get_session("ag-live-conv-01")
        ag_file = Path(ag_sess["scratch_dir"]) / "ag-step.tmp"
        ag_file.write_bytes(b"ag-disposable-" * 64)
        ag_reg = self.broker.publish_event(
            event_type="register",
            event_id="ag-reg-1",
            producer_id="antigravity-agent",
            task_id=ag_sess["task_id"],
            session_id="ag-live-conv-01",
            provider="antigravity",
            path=str(ag_file),
            role="scratch",
            regeneration_ref="regen:ag-step",
        )
        self.broker.publish_event(
            event_type="seal",
            event_id="ag-seal-1",
            producer_id="antigravity-agent",
            task_id=ag_sess["task_id"],
            session_id="ag-live-conv-01",
            provider="antigravity",
            artifact_id=ag_reg["artifact_id"],
        )
        self.broker.publish_event(
            event_type="checkpoint_verified",
            event_id="ag-chk-1",
            producer_id="antigravity-agent",
            task_id=ag_sess["task_id"],
            session_id="ag-live-conv-01",
            provider="antigravity",
            artifact_id=ag_reg["artifact_id"],
        )
        ag_post_tool = agent_hook.handle_hook_event(
            {"conversationId": "ag-live-conv-01", "hookEventName": "PostToolUse"},
            provider="antigravity",
            state_dir=str(self.state_dir),
            event_override="PostToolUse",
            spawn_background=False,
        )
        self.assertEqual(ag_post_tool, {})
        self.broker.drain_event_queue()
        self.assertFalse(ag_file.exists())
        ag_post_inv = agent_hook.handle_hook_event(
            {"conversationId": "ag-live-conv-01", "hookEventName": "PostInvocation"},
            provider="antigravity",
            state_dir=str(self.state_dir),
            event_override="PostInvocation",
            spawn_background=False,
        )
        injected_msg = ag_post_inv["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertNotIn("metadata", ag_post_inv["injectSteps"][0]["systemMessage"])
        self.assertIn("🧹 GC Receipt", injected_msg)
        self.assertIn("verified deleted: 1", injected_msg)
        # Subsequent PreInvocation sees zero duplicate receipts
        ag_pre_inv = agent_hook.handle_hook_event(
            {"conversationId": "ag-live-conv-01", "hookEventName": "PreInvocation"},
            provider="antigravity",
            state_dir=str(self.state_dir),
            event_override="PreInvocation",
            spawn_background=False,
        )
        self.assertEqual(ag_pre_inv, {})
        ag_stop = agent_hook.handle_hook_event(
            {"conversationId": "ag-live-conv-01", "hookEventName": "Stop"},
            provider="antigravity",
            state_dir=str(self.state_dir),
            event_override="Stop",
            spawn_background=False,
        )
        self.assertEqual(ag_stop, {"decision": "allow"})
        self.broker.drain_event_queue()
        self.assertEqual(self.broker.get_session("ag-live-conv-01")["status"], "active")
        ag_stop_idle = agent_hook.handle_hook_event(
            {"conversationId": "ag-live-conv-01", "hookEventName": "Stop", "fullyIdle": True},
            provider="antigravity",
            state_dir=str(self.state_dir),
            event_override="Stop",
            spawn_background=False,
        )
        self.assertEqual(ag_stop_idle, {"decision": "allow"})
        self.broker.drain_event_queue()
        self.assertEqual(self.broker.get_session("ag-live-conv-01")["status"], "stopped_checkpoint")

    def test_cas_hook_installer_upgrades_legacy_aps_and_preserves_unrelated_hooks(self):
        # Seed Claude settings with an unrelated hook AND a legacy 0.2.0a1 APS SessionStart hook
        claude_cfg = {
            "model": "opus",
            "hooks": {
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/bin/true"}]}],
                "SessionStart": [
                    {"hooks": [{"type": "command", "command": "/usr/bin/echo keep-me", "timeout": 5}]},
                    {
                        "matcher": "^(startup|resume|clear|compact|fork)$",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "/opt/old/python -I -B -m agent_pooper_scooper.agent_hook --provider claude",
                                "timeout": 5,
                            }
                        ],
                    },
                ],
            },
        }
        (self.home / ".claude" / "settings.json").write_text(json.dumps(claude_cfg, indent=2))
        (self.home / ".codex" / "hooks.json").write_text(json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "/usr/bin/true"}]}]}}))
        (self.home / ".gemini" / "settings.json").write_text(json.dumps({"hooks": {"BeforeTool": [{"matcher": "^run_shell_command$", "hooks": [{"type": "command", "command": "/usr/bin/true", "timeout": 5000}]}]}}))

        for prov in ("claude", "codex", "gemini", "antigravity"):
            res = install_agent_hooks.install(
                str(self.home), prov, sys.executable, state_dir=str(self.state_dir)
            )
            self.assertEqual(res["status"], "configured")
            self.assertIn("supported_hooks", res)
            self.assertIn("wrapper_required_events", res)

        ag_hooks = json.loads((self.home / ".gemini" / "config" / "plugins" / "aps-jualm-lifecycle" / "hooks.json").read_text())
        self.assertIn("aps-jualm-lifecycle", ag_hooks)
        for ev in ("SessionStart", "PreInvocation", "PostToolUse", "PostInvocation", "Stop"):
            self.assertIn(ev, ag_hooks["aps-jualm-lifecycle"])

        updated_claude = json.loads((self.home / ".claude" / "settings.json").read_text())
        self.assertEqual(updated_claude["model"], "opus")
        # Unrelated SessionStart hook preserved; old APS hook upgraded, not duplicated
        ss_cmds = [h["command"] for g in updated_claude["hooks"]["SessionStart"] for h in g["hooks"]]
        self.assertTrue(any("keep-me" in c for c in ss_cmds))
        self.assertEqual(sum(1 for c in ss_cmds if "agent_pooper_scooper.agent_hook" in c), 1)
        for ev in ("PostToolUse", "SubagentStop", "Stop", "SessionEnd"):
            self.assertIn(ev, updated_claude["hooks"])

        updated_codex = json.loads((self.home / ".codex" / "hooks.json").read_text())
        for ev in ("SessionStart", "PostToolUse", "Stop"):
            self.assertIn(ev, updated_codex["hooks"])
        for grp in updated_codex["hooks"]["PostToolUse"]:
            self.assertNotEqual(grp.get("matcher"), "*")

        updated_gemini = json.loads((self.home / ".gemini" / "settings.json").read_text())
        for ev in ("SessionStart", "AfterTool", "AfterAgent"):
            self.assertIn(ev, updated_gemini["hooks"])

    def test_wrapper_handles_unsupported_provider_events_and_ac_kynlo_adapters(self):
        # Wrapper for Antigravity/Codex subagent execution
        wrap_res = agent_hook.run_wrapped_command(
            [sys.executable, "-c", "import os, pathlib; p = pathlib.Path(os.environ['JUALM_SCRATCH_DIR']) / 'tmp.out'; p.write_text('ok')"],
            provider="antigravity",
            session_id="ag-wrap-1",
            task_id="ag-task-1",
            producer_id="ag-subagent-1",
            state_dir=str(self.state_dir),
        )
        self.assertEqual(wrap_res["exit_code"], 0)
        self.assertEqual(self.broker.get_session("ag-wrap-1")["status"], "ended")

        # AC ADR 0214 native broker receipt & root isolation bridge
        ac_adapter = live_adapters.AgentesChatBrokerAdapter(self.broker)
        ac_adapter.register_scope_root(str(self.tmp / "ac-scope-folder"))
        with self.assertRaises(jualm.JualmError):
            self.broker.grant_root(str(self.tmp / "ac-scope-folder"), label="conflict")
        ac_receipt = ac_adapter.translate_cleanup_receipt(
            {
                "receiptId": "ac_rcpt_01",
                "agentName": "Max",
                "createdCount": 3,
                "createdLogicalBytes": 1048576,
                "createdAllocatedBytes": 1048576,
                "unlinkedCount": 2,
                "unlinkedLogicalBytes": 524288,
                "retainedCount": 1,
                "retainedLogicalBytes": 524288,
                "retainedReasons": {"pinned": 1},
                "reviewCount": 0,
                "freeSpaceDeltaBytes": None,
            }
        )
        self.assertIn("🧹 GC Receipt", ac_receipt["formatted_receipt"])
        self.assertIn("verified deleted: 2", ac_receipt["formatted_receipt"])

        # Kynlo lifecycle adapter: active mission retains unsealed, sealed+verified collects and sends 1 deduplicated notice
        sent_calls = []

        def fake_kynlo_rpc(tool: str, params: dict) -> dict:
            sent_calls.append((tool, params))
            if tool == "get_mission":
                return {"structuredContent": {"id": "m_01", "deviceId": "dev_m3max", "state": "running"}}
            if tool == "notify":
                return {"content": [{"type": "text", "text": "Notification sent."}], "structuredContent": {"callId": "c_01"}}
            return {}

        kynlo = live_adapters.KynloLifecycleAdapter(
            self.broker, call=fake_kynlo_rpc, device_id="dev_m3max", mission_id="m_01"
        )
        kalloc = kynlo.start_mission_scratch(session_id="kynlo-sess-1")
        kp = Path(kalloc["scratch_dir"]) / "screen-frame.png"
        kp.write_bytes(b"png-scratch-" * 100)
        kaid = kynlo.register_and_seal_capture(
            session_id="kynlo-sess-1", path=str(kp), regeneration_ref="regen:kynlo-capture"
        )
        kres = kynlo.checkpoint_and_notify(session_id="kynlo-sess-1")
        self.assertEqual(kres["sweep"]["removed_count"], 1)
        self.assertFalse(kp.exists())
        notify_calls = [c for c in sent_calls if c[0] == "notify"]
        self.assertEqual(len(notify_calls), 1)
        self.assertIn("🧹 GC Receipt", notify_calls[0][1]["message"])
        # Re-running drain for same session sends zero duplicate notifications
        kres2 = kynlo.deliver_pending_notices(session_id="kynlo-sess-1")
        self.assertEqual(kres2["delivered_count"], 0)


if __name__ == "__main__":
    unittest.main()
