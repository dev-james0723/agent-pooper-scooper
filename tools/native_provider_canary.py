"""Isolated, no-model-turn provider handshake and direct Codex MCP tool call.
Does not modify real provider settings, trust state or native sessions.
"""
import base64
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time

from agent_pooper_scooper.authority import AuthorityServer, ManagedAuthority
from agent_pooper_scooper.inflight_gc import InflightCollector
from agent_pooper_scooper.native_adapter import provision_binding

SOURCE=str(Path(__file__).resolve().parents[1]/"src")
PYTHON=sys.executable
CODEX=shutil.which("codex")
CLAUDE=shutil.which("claude")
ENTRY="import sys;sys.path.insert(0,"+repr(SOURCE)+");from agent_pooper_scooper.native_adapter import main;raise SystemExit(main())"

def args(binding):
    return [PYTHON,"-c",ENTRY,"--binding",str(binding)]

def env_for(root):
    home=root/"home";home.mkdir(mode=0o700)
    codex=root/"codex-home";codex.mkdir(mode=0o700)
    claude=root/"claude-config";claude.mkdir(mode=0o700)
    return {"HOME":str(home),"CODEX_HOME":str(codex),"CLAUDE_CONFIG_DIR":str(claude),
            "PATH":os.environ.get("PATH","/usr/bin:/bin"),"TMPDIR":str(root),
            "LANG":"en_US.UTF-8","DISABLE_AUTOUPDATER":"1","DISABLE_TELEMETRY":"1",
            "DISABLE_ERROR_REPORTING":"1"}

class AppServer:
    def __init__(self,cwd,env):
        self.p=subprocess.Popen([CODEX,"app-server"],cwd=cwd,env=env,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self.i=0
        self.buf=b""
    def request(self,m,p):
        self.i+=1; rid=self.i
        self.send({"id":rid,"method":m,"params":p})
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            if b"\n" not in self.buf:
                if not select.select([self.p.stdout],[],[],max(0,deadline-time.monotonic()))[0]:break
                chunk=os.read(self.p.stdout.fileno(),65536)
                if not chunk:break
                self.buf+=chunk
                if len(self.buf)>4*1024*1024:raise RuntimeError("oversized native response")
            while b"\n" in self.buf:
                line,self.buf=self.buf.split(b"\n",1)
                try: msg=json.loads(line)
                except ValueError: continue
                if msg.get("id")==rid and ("result" in msg or "error" in msg):return msg
                if "id" in msg and "method" in msg:
                    raise RuntimeError("native server requested approval or client action; no automatic approval")
        raise RuntimeError("native app server response unavailable")
    def send(self,msg):
        self.p.stdin.write((json.dumps(msg)+"\n").encode());self.p.stdin.flush()
    def close(self):
        self.p.stdin.close()
        try:self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:self.p.terminate();self.p.wait(timeout=5)
        self.p.stdout.close()

def result(reply):
    if "error" in reply:raise RuntimeError("native RPC refused:"+str(reply["error"].get("code")))
    return reply["result"]

def tool(app,tid,name,arguments):
    x=result(app.request("mcpServer/tool/call",{"server":"storage_guardian","threadId":tid,"tool":name,"arguments":arguments}))
    if x.get("isError"):raise RuntimeError("native MCP tool refused")
    return json.loads(x["content"][0]["text"])

def main():
    if not CODEX or not CLAUDE:raise RuntimeError("native providers not installed")
    with tempfile.TemporaryDirectory(prefix="aps-native-cli-",dir="/private/tmp" if sys.platform=="darwin" else None) as td:
        root=Path(td).resolve(); env=env_for(root); work=root/"work";work.mkdir()
        owner=ManagedAuthority.create(str(root/"store"))
        collector=InflightCollector(owner,interval_seconds=.2,max_per_cycle=4,max_bytes=512*1024)
        proof={"codex":{"state":"not_verified"},"claude":{"state":"not_verified"},"fixture_only":True,"model_turns":0}
        with AuthorityServer(owner,str(root/"broker.sock"),collector=collector) as server:
            a=root/"a";b=root/"b"
            provision_binding(owner,str(a),server.socket_path,"codex","codex-task","codex-producer")
            provision_binding(owner,str(b),server.socket_path,"claude","claude-task","claude-producer")
            scope=owner.review_inflight_scope("codex-task",review_id="native-cli-fixture",max_objects=1,max_bytes=512*1024,ttl_seconds=90)
            collector.enable("codex-task",execute=True,scope_id=scope["scope_id"])
            collector.start().activate()
            try:
                config=Path(env["CODEX_HOME"])/"config.toml"
                config.write_text('[mcp_servers.storage_guardian]\ncommand = '+json.dumps(PYTHON)+'\nargs = '+json.dumps(args(a)[1:])+'\nstartup_timeout_sec = 10\n')
                config.chmod(0o600)
                app=AppServer(str(work),env)
                try:
                    result(app.request("initialize",{"clientInfo":{"name":"aps-native-canary","version":"1"}}))
                    app.send({"method":"initialized"})
                    data=result(app.request("mcpServerStatus/list",{"serverName":"storage_guardian"}))
                    servers=[x for x in data.get("data",[]) if x.get("name")=="storage_guardian"]
                    if not servers:raise RuntimeError("native inventory has no storage_guardian")
                    raw=servers[0].get("tools",{})
                    names=set(raw) if isinstance(raw,dict) else {x["name"] for x in raw}
                    if "artifact_write" not in names:raise RuntimeError("native inventory did not expose tools")
                    proof["codex"]={"state":"native_tool_inventory_verified","tool_count":len(names)}
                    # No turn/start or model calls: use the provider's own direct MCP transport.
                    t=result(app.request("thread/start",{"cwd":str(work),"ephemeral":True}))
                    tid=t["thread"]["id"]
                    payload=base64.b64encode(b"c"*(64*1024)).decode()
                    created=tool(app,tid,"artifact_write",{"operation_id":"native-write","data_base64":payload})
                    aid=created["artifact_id"]
                    sealed=tool(app,tid,"artifact_seal",{"operation_id":"native-seal","artifact_id":aid})
                    if sealed["status"]!="sealed":raise RuntimeError("native seal not verified")
                    row=lambda:next(x for x in owner.snapshot("codex-task")["artifacts"] if x["artifact_id"]==aid)
                    until=time.monotonic()+8
                    while not row()["retired"] and time.monotonic()<until:time.sleep(.1)
                    if not row()["retired"] or row()["pending"]:raise RuntimeError("native file not confirmed retired")
                    assert owner.snapshot("codex-task")["task_status"]=="active"
                    proof["codex"]={"state":"native_direct_mcp_and_unlink_verified","tool_count":len(names),"logical_bytes":len(base64.b64decode(payload)),"task_still_active":True}
                finally:app.close()
            except Exception as exc:
                proof["codex"]["limitation"]=str(exc)[:200]
            try:
                add=subprocess.run([CLAUDE,"mcp","add","--scope","local","--transport","stdio","storage_guardian","--",*args(b)],cwd=work,env=env,capture_output=True,text=True,timeout=12)
                if add.returncode:raise RuntimeError("isolated local registration refused, exit "+str(add.returncode))
                ls=subprocess.run([CLAUDE,"mcp","list"],cwd=work,env=env,capture_output=True,text=True,timeout=15)
                relevant=[x for x in ls.stdout.splitlines() if "storage_guardian" in x]
                if ls.returncode or not relevant or not any("Connected" in line for line in relevant):
                    raise RuntimeError("Claude native connection unavailable or pending approval; exit "+str(ls.returncode))
                proof["claude"]={"state":"native_connection_verified","native_model_tool_call":False}
            except Exception as exc:
                proof["claude"]["limitation"]=str(exc)[:200]
            finally:collector.close()
        print(json.dumps(proof,sort_keys=True))

if __name__=="__main__":main()
