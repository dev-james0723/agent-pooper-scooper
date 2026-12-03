"""Isolated synthetic regression for native advisory lifecycle safety."""
from pathlib import Path
import hashlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_pooper_scooper import agent_hook, jualm
from tools import install_agent_hooks


class NativeLifecycleSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aps-v11-test-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.state = str(root / "state")
        self.broker = jualm.JualmBroker.initialize(self.state)
        self.addCleanup(self.broker.close)
        scratch = root / "scratch"
        scratch.mkdir(mode=0o700)
        grant = self.broker.grant_root(str(scratch), label="synthetic")
        self.broker.run_root_canary(grant["root_id"])
        self.identity = dict(provider="codex", task_id="task-synthetic", session_id="synthetic")
        self.alloc = self.broker.allocate_task_scratch(producer_id="codex-agent", **self.identity)

    def event(self, kind, eid, producer="codex-agent", **kw):
        return self.broker.publish_event(event_type=kind, event_id=eid,
                                         producer_id=producer, **self.identity, **kw)

    def hook(self, name, **kw):
        return agent_hook.handle_hook_event(
            dict(hook_event_name=name, session_id="synthetic", **kw), provider="codex",
            state_dir=self.state, spawn_background=False)

    def fixture(self, name):
        path = Path(self.alloc["scratch_dir"]) / name
        path.write_bytes(b"synthetic control")
        aid = self.event("register", "register-" + name, path=str(path), role="scratch",
                         regeneration_ref="fixture:regenerate")["artifact_id"]
        self.event("seal", "seal-" + name, artifact_id=aid)
        self.event("checkpoint_verified", "checkpoint-" + name, artifact_id=aid)
        return path, aid

    def test_session_end_never_releases_live_reader(self):
        path, aid = self.fixture("reader")
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        lease = self.event("reader_acquire", "reader-acquire", producer="reader-1", artifact_id=aid)
        self.hook("SessionEnd", reason="other")
        self.broker.drain_event_queue()
        self.assertEqual(self.broker.get_session("synthetic")["status"], "ended")
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)
        self.event("release", "reader-release", producer="reader-1", lease_id=lease["lease_id"])
        self.broker.sweep(session_id="synthetic")
        self.assertFalse(path.exists())

    def test_concurrent_subagents_are_distinct_and_stop_is_observation(self):
        path, aid = self.fixture("subagent")
        self.event("reader_acquire", "sub-read", producer="codex-agent", artifact_id=aid)
        self.hook("SubagentStart", agent_id="a")
        self.hook("SubagentStart", agent_id="b")
        self.hook("SubagentStop", agent_id="a")
        self.broker.drain_event_queue()
        self.assertTrue(path.exists())
        with self.broker._tx() as conn:
            rows = conn.execute("SELECT producer_id,event_type FROM events WHERE event_type IN ('subagent_start','subagent_stop')").fetchall()
        self.assertEqual(len(rows), 3)
        self.assertEqual(len({r["producer_id"] for r in rows}), 2)
        self.hook("SubagentStop")  # missing ID must not release or invent owner
        self.broker.drain_event_queue()
        self.assertTrue(path.exists())

    def test_interrupt_is_review_only_and_resume_fenced(self):
        path, aid = self.fixture("interrupted")
        self.hook("Interrupt", turn_id="turn-1")
        self.broker.drain_event_queue()
        self.assertEqual(self.broker.get_session("synthetic")["status"], "interrupted")
        self.assertEqual(self.broker.get_artifact(aid)["state"], "REVIEW")
        self.hook("SessionStart", source="resume")
        self.broker.drain_event_queue()
        self.assertEqual(self.broker.get_session("synthetic")["generation"], 2)
        self.broker.sweep(session_id="synthetic")
        self.assertTrue(path.exists())

    def test_resume_hook_with_omitted_task_id_preserves_custom_task_id(self):
        custom = dict(provider="claude", task_id="custom-task-42", session_id="custom-sess")
        self.broker.allocate_task_scratch(producer_id="claude-agent", **custom)
        agent_hook.handle_hook_event(
            dict(hook_event_name="Interrupt", session_id="custom-sess"),
            provider="claude",
            state_dir=self.state,
            spawn_background=False,
        )
        agent_hook.handle_hook_event(
            dict(hook_event_name="SessionStart", source="resume", session_id="custom-sess"),
            provider="claude",
            state_dir=self.state,
            spawn_background=False,
        )
        self.broker.drain_event_queue()
        sess = self.broker.get_session("custom-sess")
        self.assertEqual(sess["task_id"], "custom-task-42")
        self.assertEqual(sess["status"], "active")
        self.assertEqual(sess["generation"], 2)

    def test_cross_provider_collision_refused(self):
        with self.assertRaises(jualm.JualmError):
            self.broker.allocate_task_scratch(provider="gemini", task_id="task-synthetic",
                                              session_id="synthetic", producer_id="gemini-agent")
        with self.assertRaises(jualm.JualmError):
            self.broker.publish_event(event_type="session_end", event_id="foreign-end",
                                      provider="gemini", task_id="task-synthetic",
                                      session_id="synthetic", producer_id="gemini-agent")
        self.assertEqual(self.broker.get_session("synthetic")["status"], "active")

    def test_versioned_profiles_are_not_certifications(self):
        for provider, version, expected in (
            ("codex", "0.172.0", {"SubagentStart", "SubagentStop", "SessionEnd", "Interrupt"}),
            ("claude", "2.1.332", {"SubagentStart", "PostToolUseFailure", "StopFailure"}),
            ("gemini", "0.66.0", {"SessionEnd"}),
        ):
            caps = install_agent_hooks.capability_preview(provider, version)
            self.assertEqual(caps["profile"], "documented_candidate")
            self.assertFalse(caps["runtime_verified"])
            self.assertFalse(caps["auto_cleanup_ready"])
            self.assertTrue(expected.issubset(caps["supported_hooks"]))
            config = install_agent_hooks.merged_jualm_settings({}, provider, sys.executable, self.state, version)
            self.assertTrue(expected.issubset(config["hooks"]))
        self.assertEqual(install_agent_hooks.capability_preview("codex", "0.0.1")["profile"], "legacy_fallback")
        self.assertNotIn("SessionEnd", install_agent_hooks.event_profile("codex", "0.0.1")["supported"])


if __name__ == "__main__":
    unittest.main()
