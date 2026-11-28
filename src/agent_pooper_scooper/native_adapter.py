"""Opt-in native MCP producer bridge to an existing trusted APS broker.

No file adoption, deletion, owner approval, task discovery or global hook.
Only a trusted host provisions a new task binding. The adapter has producer
credentials only. Unknown RPC outcomes leave a durable reconciliation fence.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
import uuid

from . import disk
from .authority import AuthorityError, ProducerClient, MAX_BYTES, MAX_FRAME, _strict_json

PROVIDERS = {"codex", "claude"}
BINDING = "binding.json"
PENDING = "pending.json"
ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
ARTIFACT = re.compile(r"[a-f0-9]{32}\Z")
PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}


def _identity(st):
    return [st.st_dev, st.st_ino]


def _private(st, mode, directory=False):
    kind = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)
    if not kind or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != mode:
        raise AuthorityError("native_binding_not_private")
    if not directory and st.st_nlink != 1:
        raise AuthorityError("native_binding_linked")


def _physical(path):
    path = os.fspath(path)
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise AuthorityError("native_binding_physical_path_required")
    return path


def _socket_identity(path):
    parent, leaf = disk._open_parent(_physical(path))
    try:
        st = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600:
            raise AuthorityError("native_broker_socket_refused")
        return _identity(st)
    finally:
        os.close(parent)


def _new_json(fd, name, value):
    raw = (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True) + "\n").encode()
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                  0o600, dir_fd=fd)
    with os.fdopen(out, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        identity = _identity(os.fstat(stream.fileno()))
    os.fsync(fd)
    return identity


def provision_binding(owner, binding_dir, socket_path, provider, task_id, producer_id):
    """Trusted-host-only enrollment; never called by MCP or an agent hook.

    Refuses an existing destination. A partial enrollment remains for owner
    reconciliation; no implicit retry or deletion. This grants no GC scope.
    """
    binding_dir, socket_path = _physical(binding_dir), _physical(socket_path)
    if provider not in PROVIDERS or not all(isinstance(x, str) and ID.fullmatch(x) for x in (task_id, producer_id)):
        raise AuthorityError("native_binding_invalid")
    socket_id = _socket_identity(socket_path)
    parent, leaf = disk._open_parent(binding_dir)
    fd = None
    try:
        os.mkdir(leaf, 0o700, dir_fd=parent)
        os.fsync(parent)
        fd = os.open(leaf, disk._DIR_FLAGS, dir_fd=parent)
        _private(os.fstat(fd), 0o700, directory=True)
        creds = owner.register(task_id, producer_id, request_id="native-enroll:" + uuid.uuid4().hex)
        data = {"version": 1, "provider": provider, "binding_id": uuid.uuid4().hex,
                "binding_identity": _identity(os.fstat(fd)), "socket": socket_path,
                "socket_identity": socket_id, "credentials": creds}
        _new_json(fd, BINDING, data)
        return {"provider": provider, "task_id": task_id, "generation": creds["generation"],
                "status": "bound", "cleanup_authority": "none"}
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def _operation(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise AuthorityError("native_operation_id_invalid")
    return value


def _artifact(value):
    if not isinstance(value, str) or not ARTIFACT.fullmatch(value):
        raise AuthorityError("native_artifact_id_invalid")
    return value


def _decode(value):
    if not isinstance(value, str) or len(value) > 4 * ((MAX_BYTES + 2) // 3):
        raise AuthorityError("native_payload_invalid")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, TypeError, binascii.Error):
        raise AuthorityError("native_payload_invalid") from None
    if len(data) > MAX_BYTES or base64.b64encode(data).decode() != value:
        raise AuthorityError("native_payload_invalid")
    return data


def _schema(properties, required):
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


def _string(description, max_length=128):
    return {"type": "string", "description": description, "maxLength": max_length, "minLength": 1}


OP = _string("Stable unique operation ID; use the same ID only for an exact retry.")
AID = _string("Opaque broker artifact ID; not a filesystem path.", 32)
TOOLS = [
    {"name":"artifact_write", "description":"Create NEW disposable diagnostic bytes in this task's broker-owned store. Never pass originals, deliverables, secrets, or existing file paths.",
     "inputSchema":_schema({"operation_id":OP,"data_base64":{"type":"string","maxLength":4*((MAX_BYTES+2)//3),"description":"Base64 of new reproducible temporary bytes, up to 512 KiB."}}, ["operation_id","data_base64"])},
    {"name":"artifact_read","description":"Read an unsealed owned artifact or one you explicitly referenced before seal.",
     "inputSchema":_schema({"artifact_id":AID},["artifact_id"])},
    {"name":"artifact_reference","description":"Acquire a reference BEFORE the producer seals; release only after last actual use.",
     "inputSchema":_schema({"operation_id":OP,"artifact_id":AID},["operation_id","artifact_id"])},
    {"name":"artifact_release","description":"Release your own reference after its last use. This does not authorize deletion.",
     "inputSchema":_schema({"operation_id":OP,"claim_id":_string("Your broker reference ID.")},["operation_id","claim_id"])},
    {"name":"artifact_seal","description":"Seal your own disposable artifact only after its downstream checkpoint is verified and you have no future need. The trusted owner collector independently decides if it can remove it.",
     "inputSchema":_schema({"operation_id":OP,"artifact_id":AID},["operation_id","artifact_id"])},
]
TOOL_MAP = {t["name"]: t for t in TOOLS}


def _verified_result(method, params, result):
    """Validate the broker response before acknowledging a completed request.

    A malformed success response is uncertain, not a confirmed outcome.
    This function performs no filesystem operations or authority mutations.
    """
    if method == "write":
        _artifact(result)
    elif method == "reference":
        if result != params["claim_id"]:
            raise AuthorityError("native_receipt_invalid")
    elif method == "read":
        if not isinstance(result, dict) or set(result) != {"bytes"}:
            raise AuthorityError("native_receipt_invalid")
        _decode(result["bytes"])
    elif method == "seal_disposable":
        if result != {"status": "sealed", "artifact_id": params["artifact_id"]}:
            raise AuthorityError("native_receipt_invalid")
    elif method == "release":
        if result != {"status": "released"}:
            raise AuthorityError("native_receipt_invalid")
    else:
        raise AuthorityError("native_receipt_invalid")
    return result


class NativeSession:
    def __init__(self, directory):
        self.directory = _physical(directory)
        self.fd = self.lock = None
        self.data = self.client = None

    def __enter__(self):
        parent, leaf = disk._open_parent(self.directory)
        try:
            self.fd = os.open(leaf, disk._DIR_FLAGS, dir_fd=parent)
            _private(os.fstat(self.fd), 0o700, directory=True)
            self.lock = os.open(BINDING, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=self.fd)
            _private(os.fstat(self.lock), 0o600)
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raw = os.read(self.lock, 8193)
            if len(raw) > 8192:
                raise AuthorityError("native_binding_invalid")
            x = _strict_json(raw.decode())
            keys = {"version","provider","binding_id","binding_identity","socket","socket_identity","credentials"}
            if not isinstance(x, dict) or set(x) != keys or type(x["version"]) is not int or x["version"] != 1 or x["provider"] not in PROVIDERS:
                raise AuthorityError("native_binding_invalid")
            _artifact(x["binding_id"])
            if x["binding_identity"] != _identity(os.fstat(self.fd)):
                raise AuthorityError("native_binding_identity_changed")
            creds = x["credentials"]
            if not isinstance(creds,dict) or set(creds)!={"task_id","producer_id","generation","token"}:
                raise AuthorityError("native_binding_invalid")
            _operation(creds["task_id"]); _operation(creds["producer_id"])
            if type(creds["generation"]) is not int or creds["generation"] < 1 or not isinstance(creds["token"],str) or not 1 <= len(creds["token"]) <= 256:
                raise AuthorityError("native_binding_invalid")
            self.data = x
            self._binding_snapshot_digest = hashlib.sha256(raw).digest()
            self._check()
            self.client = ProducerClient(x["socket"], creds)
            return self
        except BaseException:
            self.close()
            raise
        finally:
            os.close(parent)

    def close(self):
        for attr in ("lock", "fd"):
            value = getattr(self, attr)
            if value is not None:
                os.close(value)
                setattr(self, attr, None)

    def __exit__(self,*_):
        self.close()

    def _check(self):
        if self.fd is None:
            raise AuthorityError("native_session_closed")
        # Revalidate the directory's privacy and the complete binding bytes
        # before every call. Never use a cached binding after a change.
        _private(os.fstat(self.fd), 0o700, directory=True)
        current = os.pread(self.lock, 8193, 0)
        if len(current) > 8192 or hashlib.sha256(current).digest() != self._binding_snapshot_digest:
            raise AuthorityError("native_binding_content_changed")
        # Check both live descriptors and the named namespace. The broker
        # remains the authority; this is not an adversarial same-UID sandbox.
        parent, leaf = disk._open_parent(self.directory)
        try:
            if _identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) != self.data["binding_identity"]:
                raise AuthorityError("native_binding_identity_changed")
        finally:
            os.close(parent)
        if _identity(os.stat(BINDING, dir_fd=self.fd, follow_symlinks=False)) != _identity(os.fstat(self.lock)):
            raise AuthorityError("native_binding_identity_changed")
        _private(os.fstat(self.lock), 0o600)
        if _socket_identity(self.data["socket"]) != self.data["socket_identity"]:
            raise AuthorityError("native_broker_identity_changed")
        try:
            os.stat(PENDING, dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AuthorityError("native_reconciliation_required")

    def _clear_pending(self, identity):
        if _identity(os.stat(PENDING, dir_fd=self.fd, follow_symlinks=False)) != identity:
            raise AuthorityError("native_pending_identity_changed")
        # Only the adapter's exact own journal entry; never an artifact.
        os.unlink(PENDING, dir_fd=self.fd)
        os.fsync(self.fd)

    def call(self,name,args):
        spec = TOOL_MAP.get(name)
        if spec is None or not isinstance(args,dict) or set(args) != set(spec["inputSchema"]["required"]):
            raise AuthorityError("native_tool_arguments_refused")
        if name == "artifact_write":
            data = _decode(args["data_base64"])
            params = {"data":base64.b64encode(data).decode(),"artifact_class":"temp","disposable":True}
            method="write"
        elif name=="artifact_read":
            method="read";params={"artifact_id":_artifact(args["artifact_id"])}
        elif name=="artifact_reference":
            method="reference";params={"artifact_id":_artifact(args["artifact_id"])}
        elif name=="artifact_release":
            method="release";params={"claim_id":_operation(args["claim_id"])}
        else:
            method="seal_disposable";params={"artifact_id":_artifact(args["artifact_id"])}
        self._check()
        op = _operation(args["operation_id"]) if "operation_id" in args else uuid.uuid4().hex
        request_id = "native:"+hashlib.sha256((self.data["binding_id"]+":"+op).encode()).hexdigest()
        if method=="reference":
            params["claim_id"]="native-claim:"+hashlib.sha256(request_id.encode()).hexdigest()
        marker = {"request_id":request_id,"method":method,
                  "payload_sha256":hashlib.sha256(json.dumps(params,sort_keys=True).encode()).hexdigest()}
        identity = _new_json(self.fd,PENDING,marker)
        try:
            result = self.client.request(method,params,request_id=request_id)
        except AuthorityError:
            # ProducerClient explicitly marks ambiguous outcomes. Do not clear
            # a pending fence, replay, or attempt owner reconciliation here.
            if self.client.pending_request is None:
                self._clear_pending(identity)
            raise
        result = _verified_result(method, params, result)
        self._clear_pending(identity)
        if method=="write":
            return {"status":"created","artifact_id":_artifact(result),"logical_bytes":len(data)}
        if method=="reference":
            return {"status":"referenced","claim_id":_operation(result)}
        if method=="read":
            return {"status":"read","artifact_id":params["artifact_id"],"data_base64":base64.b64encode(_decode(result["bytes"])).decode()}
        return result


def _tool_result(value,error=False):
    return {"content":[{"type":"text","text":json.dumps(value,ensure_ascii=True,allow_nan=False)}],"isError":error}


def serve(session, source, out):
    ready = False
    initialized = False
    while True:
        raw = source.readline(MAX_FRAME+1)
        if not raw:
            return 0
        if len(raw)>MAX_FRAME or not raw.endswith(b"\n"):
            return 1
        try:
            msg = _strict_json(raw.decode())
        except (ValueError,UnicodeError,RecursionError):
            msg = None
        rid = msg.get("id") if isinstance(msg,dict) else None
        if not isinstance(msg,dict) or msg.get("jsonrpc")!="2.0" or not isinstance(msg.get("method"),str):
            response={"jsonrpc":"2.0","id":rid,"error":{"code":-32600,"message":"Invalid request"}}
        elif "id" not in msg:
            if msg["method"]=="notifications/initialized" and initialized:
                ready=True
            continue
        elif type(rid) not in (str,int):
            response={"jsonrpc":"2.0","id":None,"error":{"code":-32600,"message":"Invalid request id"}}
        else:
            response={"jsonrpc":"2.0","id":rid}
            method=msg["method"]; params=msg.get("params",{})
            if method=="initialize" and not initialized and isinstance(params,dict):
                version=params.get("protocolVersion")
                initialized=True
                response["result"]={"protocolVersion":version if isinstance(version,str) and version in PROTOCOLS else "2025-06-18",
                                    "capabilities":{"tools":{}},"serverInfo":{"name":"storage-guardian-native","version":"0.1.0"}}
            elif method=="ping":
                response["result"]={}
            elif not ready:
                response["error"]={"code":-32002,"message":"Server not initialized"}
            elif method=="tools/list":
                response["result"]={"tools":TOOLS}
            elif method=="tools/call":
                try:
                    if not isinstance(params,dict) or not isinstance(params.get("name"),str):
                        raise AuthorityError("native_tool_arguments_refused")
                    response["result"]=_tool_result(session.call(params["name"],params.get("arguments",{})))
                except AuthorityError as exc:
                    response["result"]=_tool_result({"error":exc.code},True)
                except Exception:
                    response["result"]=_tool_result({"error":"native_outcome_unknown_or_unavailable"},True)
            else:
                response["error"]={"code":-32601,"message":"Method not found"}
        out.write((json.dumps(response,ensure_ascii=True,allow_nan=False)+"\n").encode());out.flush()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--binding",required=True)
    args=parser.parse_args(argv)
    try:
        with NativeSession(args.binding) as session:
            return serve(session,sys.stdin.buffer,sys.stdout.buffer)
    except (Exception,KeyboardInterrupt):
        print("native adapter refused; inspect private binding or reconciliation evidence",file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
