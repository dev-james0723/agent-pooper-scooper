"""Real broker + independent stdio processes; only fresh synthetic stores."""
import base64
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from agent_pooper_scooper import authority
from agent_pooper_scooper.authority import AuthorityError, AuthorityServer, ManagedAuthority
from agent_pooper_scooper.inflight_gc import InflightCollector
from agent_pooper_scooper.native_adapter import provision_binding, NativeSession


class Client:
    def __init__(self, binding):
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        self.p = subprocess.Popen([sys.executable, "-m", "agent_pooper_scooper.native_adapter",
                                   "--binding", str(binding)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
        self.seq = 0

    def rpc(self, method, params=None):
        self.seq += 1
        msg = {"jsonrpc":"2.0","id":self.seq,"method":method,"params":params or {}}
        self.p.stdin.write((json.dumps(msg)+"\n").encode()); self.p.stdin.flush()
        if not select.select([self.p.stdout], [], [], 5)[0]:
            raise AssertionError("stdio response timed out")
        response = json.loads(self.p.stdout.readline())
        assert response["id"] == self.seq, response
        return response

    def initialize(self):
        result = self.rpc("initialize", {"protocolVersion":"2025-06-18","capabilities":{},
                                         "clientInfo":{"name":"isolated-test","version":"1"}})
        assert result["result"]["capabilities"]["tools"] == {}, result
        self.p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        self.p.stdin.flush()

    def tool(self, name, **args):
        result = self.rpc("tools/call", {"name":name,"arguments":args})["result"]
        return result.get("isError", False), json.loads(result["content"][0]["text"])

    def close(self):
        if self.p.stdin and not self.p.stdin.closed:
            self.p.stdin.close()
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.terminate(); self.p.wait(timeout=5)
        if self.p.stdout:
            self.p.stdout.close()


class NativeEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aps-native-enroll-", dir="/private/tmp" if sys.platform=="darwin" else None)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.owner = ManagedAuthority.create(str(self.root/"store"))
        self.collector = InflightCollector(self.owner, interval_seconds=.2, max_per_cycle=4, max_bytes=512*1024)
        self.server = AuthorityServer(self.owner, str(self.root/"broker.sock"), collector=self.collector).start()
        self.addCleanup(self.server.close)
        self.addCleanup(self.collector.close)
        self.a = self.root/"codex"; self.b = self.root/"claude"
        provision_binding(self.owner, str(self.a), self.server.socket_path, "codex", "task-a", "producer-a")
        provision_binding(self.owner, str(self.b), self.server.socket_path, "claude", "task-b", "producer-b")

    def client(self, binding):
        c = Client(binding); self.addCleanup(c.close); c.initialize(); return c

    def test_active_native_tools_reclaim_only_after_foreign_release(self):
        a, b = self.client(self.a), self.client(self.b)
        scope = self.owner.review_inflight_scope("task-a", review_id="native-test-scope",
                    max_objects=1,max_bytes=512*1024,ttl_seconds=90)
        self.collector.enable("task-a", execute=True, scope_id=scope["scope_id"])
        self.collector.start().activate()
        data = base64.b64encode(b"x"*(128*1024)).decode()
        error, first = a.tool("artifact_write", operation_id="write-1", data_base64=data)
        self.assertFalse(error, first); aid=first["artifact_id"]
        error, again = a.tool("artifact_write", operation_id="write-1", data_base64=data)
        self.assertFalse(error, again); self.assertEqual(again["artifact_id"],aid)
        error, changed = a.tool("artifact_write", operation_id="write-1", data_base64="YQ==")
        self.assertTrue(error); self.assertEqual(changed["error"],"idempotency_payload_changed")
        error, claim = b.tool("artifact_reference",operation_id="claim-1",artifact_id=aid)
        self.assertFalse(error,claim)
        error, read = b.tool("artifact_read",artifact_id=aid)
        self.assertFalse(error,read); self.assertEqual(read["data_base64"],data)
        error, seal = a.tool("artifact_seal",operation_id="seal-1",artifact_id=aid)
        self.assertFalse(error,seal)
        time.sleep(1.3)
        row=lambda: next(x for x in self.owner.snapshot("task-a")["artifacts"] if x["artifact_id"]==aid)
        self.assertFalse(row()["retired"])
        error, rel = b.tool("artifact_release",operation_id="release-1",claim_id=claim["claim_id"])
        self.assertFalse(error,rel)
        until=time.monotonic()+6
        while not row()["retired"] and time.monotonic()<until: time.sleep(.1)
        self.assertTrue(row()["retired"]); self.assertFalse(row()["pending"])
        self.assertEqual(self.owner.snapshot("task-a")["task_status"],"active")
        self.assertEqual(self.owner.snapshot("task-b")["task_status"],"active")
        error, follow = a.tool("artifact_write",operation_id="follow-up",data_base64="b2s=")
        self.assertFalse(error,follow)

    def test_no_owner_delete_or_path_tools_and_unapproved_scope_keeps(self):
        a=self.client(self.a)
        names={x["name"] for x in a.rpc("tools/list")["result"]["tools"]}
        self.assertEqual(names,{"artifact_write","artifact_read","artifact_reference","artifact_release","artifact_seal"})
        error, _=a.tool("delete",path="/private/tmp")
        self.assertTrue(error)
        error, _=a.tool("artifact_write",operation_id="bad",data_base64="YQ==",path="/private/tmp")
        self.assertTrue(error)
        error, _=a.tool("artifact_write",operation_id="bad2",data_base64="not base64!")
        self.assertTrue(error)
        error, created=a.tool("artifact_write",operation_id="safe",data_base64="YQ==")
        self.assertFalse(error,created)
        self.assertTrue(a.tool("artifact_seal",operation_id="seal",artifact_id=created["artifact_id"])[1]["status"]=="sealed")
        self.collector.start().activate()
        time.sleep(1.3)
        self.assertFalse(self.owner.snapshot("task-a")["artifacts"][0]["retired"])

    def test_uncertain_previous_operation_blocks_restart_and_permissions(self):
        with NativeSession(str(self.a)) as session:
            self.assertIsNotNone(session)
            with self.assertRaises(Exception):
                with NativeSession(str(self.a)): pass
        pending=self.a/"pending.json"
        pending.write_text('{"operation":"unknown"}'); pending.chmod(0o600)
        with self.assertRaises(Exception):
            with NativeSession(str(self.a)): pass
        self.assertTrue(pending.exists())
        (self.b/"binding.json").chmod(0o644)
        with self.assertRaises(Exception):
            with NativeSession(str(self.b)): pass

    def test_native_replay_after_release_does_not_report_protection(self):
        a, b = self.client(self.a), self.client(self.b)
        err, created = a.tool("artifact_write", operation_id="new-write", data_base64="YQ==")
        self.assertFalse(err, created)
        aid = created["artifact_id"]
        err, claim = b.tool("artifact_reference", operation_id="old-claim", artifact_id=aid)
        self.assertFalse(err, claim)
        self.assertEqual(b.tool("artifact_reference", operation_id="old-claim", artifact_id=aid), (False, claim))
        self.assertFalse(b.tool("artifact_release", operation_id="release-old", claim_id=claim["claim_id"])[0])
        self.assertTrue(b.tool("artifact_reference", operation_id="old-claim", artifact_id=aid)[0])
        self.assertFalse(a.tool("artifact_seal", operation_id="seal", artifact_id=aid)[0])
        self.assertTrue(b.tool("artifact_reference", operation_id="old-claim", artifact_id=aid)[0])
        self.assertEqual(self.owner.snapshot("task-a")["references"], [])

    def test_malformed_actual_wire_envelopes_keep_durable_fence(self):
        raw_replies = ('{}', '{"ok":1,"result":"not-boolean"}', '{"ok":false,"error":"unrecognized_reply"}',
                       '{"ok":false,"error":17}', '{"ok":true,"result":null,"extra":true}',
                       '{"ok":true,"ok":false,"error":"invalid_payload"}')
        original_json = authority._json
        for i, raw in enumerate(raw_replies):
            with self.subTest(raw=raw):
                task = "wire-task-" + str(i); binding = self.root/task
                provision_binding(self.owner, str(binding), self.server.socket_path, "codex", task, "fixture")
                def wire(value):
                    if isinstance(value, dict) and set(value) == {"ok", "result"} and value["ok"] is True:
                        return raw
                    return original_json(value)
                with NativeSession(str(binding)) as session:
                    with mock.patch.object(authority, "_json", side_effect=wire):
                        with self.assertRaises(AuthorityError) as caught:
                            session.call("artifact_write", {"operation_id":"wire-write", "data_base64":"YQ=="})
                    self.assertEqual(caught.exception.code, "producer_outcome_unknown")
                    self.assertIsNotNone(session.client.pending_request)
                self.assertTrue((binding/"pending.json").is_file())
                self.assertEqual(len(self.owner.snapshot(task)["artifacts"]), 1)
                with self.assertRaises(Exception):
                    with NativeSession(str(binding)):
                        pass

    def test_bad_success_shape_retains_durable_fence(self):
        with NativeSession(str(self.a)) as session:
            actual=session.client.request
            def malformed(*args,**kwargs):
                actual(*args,**kwargs)
                return {"unexpected":"shape"}
            session.client.request=malformed
            with self.assertRaises(Exception):
                session.call("artifact_write",{"operation_id":"unknown-success","data_base64":"YQ=="})
        self.assertTrue((self.a/"pending.json").exists())
        self.assertEqual(len(self.owner.snapshot("task-a")["artifacts"]),1)
        with self.assertRaises(Exception):
            with NativeSession(str(self.a)): pass

    def test_lost_response_preserves_pending_without_retry_or_payload(self):
        with NativeSession(str(self.a)) as session:
            actual=session.client.request
            def lost(*args,**kwargs):
                actual(*args,**kwargs)
                session.client.pending_request=kwargs["request_id"]
                raise AuthorityError("producer_outcome_unknown")
            session.client.request=lost
            with self.assertRaises(AuthorityError):
                session.call("artifact_write",{"operation_id":"uncertain","data_base64":"c2Vuc2l0aXZl"})
            marker=json.loads((self.a/"pending.json").read_text())
            self.assertEqual(set(marker),{"request_id","method","payload_sha256"})
            with self.assertRaises(AuthorityError):
                session.call("artifact_write",{"operation_id":"retry","data_base64":"YQ=="})
        with self.assertRaises(Exception):
            with NativeSession(str(self.a)): pass
        self.assertEqual(len(self.owner.snapshot("task-a")["artifacts"]),1)

    def test_same_inode_binding_change_blocks_active_session(self):
        with NativeSession(str(self.a)) as session:
            f=self.a/"binding.json"
            x=json.loads(f.read_text());x["provider"]="claude"
            inode=f.stat().st_ino;f.write_text(json.dumps(x))
            self.assertEqual(f.stat().st_ino,inode)
            with self.assertRaises(AuthorityError):
                session.call("artifact_write",{"operation_id":"changed","data_base64":"YQ=="})
        self.assertEqual(self.owner.snapshot("task-a")["artifacts"],[])

    def test_directory_permission_change_blocks_active_session(self):
        with NativeSession(str(self.a)) as session:
            self.a.chmod(0o755)
            try:
                with self.assertRaises(AuthorityError):
                    session.call("artifact_write",{"operation_id":"mode","data_base64":"YQ=="})
            finally:self.a.chmod(0o700)
        self.assertEqual(self.owner.snapshot("task-a")["artifacts"],[])

    def test_revoked_generation_cannot_create_new_artifact(self):
        a=self.client(self.a)
        self.owner.resume("task-a")
        error,result=a.tool("artifact_write",operation_id="stale",data_base64="YQ==")
        self.assertTrue(error); self.assertEqual(result["error"],"producer_generation_revoked")
        self.assertEqual(self.owner.snapshot("task-a")["artifacts"],[])


if __name__ == "__main__":
    unittest.main()
