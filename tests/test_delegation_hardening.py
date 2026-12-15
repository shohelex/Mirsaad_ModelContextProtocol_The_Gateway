from __future__ import annotations

import atexit
import base64
import collections
import http.client
import itertools
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Optional

import sandbox as _sandbox


def _rmtree_quiet(path: Path) -> None:
    def _fix(func, p, *_):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except Exception:
            pass
    try:
        shutil.rmtree(path, onexc=_fix)
    except TypeError:
        shutil.rmtree(path, onerror=_fix)
    except Exception:
        pass


_SANDBOX_TMP: Optional[Path] = None
if "mcp_servers" not in sys.modules:
    _SANDBOX_TMP = Path(tempfile.mkdtemp(prefix="harden_sandbox_"))
    _sandbox.SANDBOX_ROOT = _SANDBOX_TMP
    atexit.register(_rmtree_quiet, _SANDBOX_TMP)


import mcp_remote as mr
from mcp_remote import CapabilityAuthority, DelegationPolicy, Reason, SecurityLog
from mcp_servers import MCPServerBase
from trace_engine import TraceContext
from agent_catalog import AgentProfile, get_catalog

TEST_SECRET = "harden-test-host-secret"
PROBE_IDS = ("probe-a", "probe-b", "probe-c")
HOOKS: dict = {}
GATES: dict = {}
_UID = itertools.count(1)
_D = object()


@dataclass
class _LegacyCap:
    token: str


class LegacyAuthority:
    def __init__(self):
        self._inflight: dict = {}
        self._lock = threading.Lock()
        self._seq = [0]
        self.security_log = SecurityLog()

    def mint(self, trace_ctx, registry, holder, tool_name=""):
        with self._lock:
            self._seq[0] += 1
            token = f"call-{self._seq[0]}"
            self._inflight[token] = (trace_ctx, registry)
        return _LegacyCap(token)

    def revoke(self, cap):
        with self._lock:
            self._inflight.pop(cap.token, None)


def make_legacy_delegation_server(authority: LegacyAuthority, host="127.0.0.1", port=0):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(length) or b"{}")
            token = req.get("callback_token", "")
            with authority._lock:
                entry = authority._inflight.get(token)
            if entry is None:
                result = "Error: delegation token expired or unknown"
            else:
                trace_ctx, registry = entry
                try:
                    target = registry.get_server(req["server_id"])
                    result = target.call_tool(
                        req["tool_name"], req.get("arguments", {}) or {},
                        trace_ctx, is_nested=True,
                        caller_id=req.get("caller_id", "remote"),
                    )
                except Exception as e:
                    result = f"Error: delegation failed ({e})"
            raw = json.dumps({"result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return mr._make_http_server(host, port, Handler)


class _LegacyProxy:
    def __init__(self, server_id, gateway_url):
        self.server_id = server_id
        self._gateway_url = gateway_url.rstrip("/")

    def call_tool(self, tool_name, arguments, trace_ctx, is_nested=True,
                  caller_id="", user=None) -> str:
        token = getattr(trace_ctx, "callback_token", "")
        try:
            body = mr._post_json(
                f"{self._gateway_url}/delegate",
                {"server_id": self.server_id, "tool_name": tool_name,
                 "arguments": arguments, "caller_id": caller_id,
                 "callback_token": token},
            )
            return body.get("result", "")
        except urllib.error.URLError as e:
            return f"Error: gateway callback failed ({e})"


class LegacyCallbackRegistry:
    def __init__(self, gateway_url):
        self._gateway_url = gateway_url
        self.encryption = None

    def get_server(self, server_id):
        return _LegacyProxy(server_id, self._gateway_url)

    def acquire_execution_lock(self, server_id):
        return (None, 0.0, False)


@dataclass
class HookCtx:
    holder: str
    token: str
    trace_id: str
    gateway_url: str
    trace_ctx: object


class ProbeServer(MCPServerBase):
    def __init__(self, sid: str):
        super().__init__(server_id=sid, name=f"Probe {sid}",
                         description="test server for the delegation hardening tests")
        self.register_tool("hop", "one delegation", {}, self._hop)
        self.register_tool("chain", "delegate along a route", {}, self._chain)
        self.register_tool("burst", "many delegations from one call", {}, self._burst)
        self.register_tool("hook", "run test code inside the call", {}, self._hook)
        self.register_tool("timed_hop", "one delegation, timed", {}, self._timed_hop)

    def _hop(self, args, trace_ctx):
        return self.delegate(args["callee"], args["tool"], args.get("args") or {}, trace_ctx)

    def _chain(self, args, trace_ctx):
        n, route = int(args["n"]), list(args["route"])
        if n <= 0:
            return "bottom"
        nxt = route[n % len(route)]
        return self.delegate(nxt, "chain", {"n": n - 1, "route": route}, trace_ctx)

    def _burst(self, args, trace_ctx):
        ok = refused = 0
        for _ in range(int(args["n"])):
            r = self.delegate(args["callee"], args["tool"], args.get("args") or {"data": "x"}, trace_ctx)
            if isinstance(r, str) and r.startswith("Error: delegation refused"):
                refused += 1
            else:
                ok += 1
        return json.dumps({"accepted": ok, "refused": refused})

    def _hook(self, args, trace_ctx):
        ctx = HookCtx(holder=self.server_id, token=getattr(trace_ctx, "callback_token", ""),
                      trace_id=getattr(trace_ctx, "trace_id", ""),
                      gateway_url=self.registry._gateway_url, trace_ctx=trace_ctx)
        out = HOOKS[args["name"]](ctx)
        gate = args.get("gate")
        if gate:
            GATES[gate].wait(20)
        return json.dumps(out, default=str)

    def _timed_hop(self, args, trace_ctx):
        t0 = time.perf_counter()
        r = self.delegate("data-server", "base64_encode", {"data": "x" * 64}, trace_ctx)
        dt = (time.perf_counter() - t0) * 1000.0
        return json.dumps({"dt_ms": dt, "ok": not str(r).startswith("Error")})


def _serve_in_thread(httpd) -> None:
    threading.Thread(target=lambda: httpd.serve_forever(poll_interval=0.02), daemon=True).start()


class Env:
    def __init__(self, kind: str = "hardened", policy: Optional[DelegationPolicy] = None):
        assert kind in ("hardened", "legacy")
        self.kind = kind
        self.policy = policy
        if kind == "legacy":
            self.authority = LegacyAuthority()
            self._gw = make_legacy_delegation_server(self.authority)
        else:
            self.authority = CapabilityAuthority(policy or DelegationPolicy.shared_secret())
            self._gw = mr.make_delegation_server(self.authority)
        _serve_in_thread(self._gw)
        self.gateway_url = f"http://127.0.0.1:{self._gw.server_address[1]}"
        self._hosts = []
        endpoints = {}
        for sid in PROBE_IDS:
            srv = ProbeServer(sid)
            srv.registry = (LegacyCallbackRegistry if kind == "legacy"
                            else mr._CallbackRegistry)(self.gateway_url)
            httpd = mr.make_host_server({sid: srv}, "127.0.0.1", 0)
            _serve_in_thread(httpd)
            self._hosts.append(httpd)
            endpoints[sid] = f"http://127.0.0.1:{httpd.server_address[1]}"
        self.endpoints = endpoints
        self.registry = mr.build_distributed_registry(endpoints, authority=self.authority)
        self.calls: list = []
        self._tls = threading.local()
        self._conns: list = []
        self._conn_lock = threading.Lock()
        self._install_spies()

    def _install_spies(self):
        for sid, srv in list(self.registry._servers.items()):
            orig = srv.call_tool

            def spy(tool_name, arguments, trace_ctx, is_nested=False,
                    caller_id="orchestrator", user=None, _orig=orig, _sid=sid):
                self.calls.append({"server": _sid, "tool": tool_name, "caller": caller_id,
                                   "trace": getattr(trace_ctx, "trace_id", ""),
                                   "nested": is_nested})
                return _orig(tool_name, arguments, trace_ctx, is_nested=is_nested,
                             caller_id=caller_id, user=user)
            srv.call_tool = spy

    def executed(self, server: str, tool: str, trace_id: Optional[str] = None,
                 caller: Optional[str] = None) -> int:
        return sum(1 for c in self.calls
                   if c["server"] == server and c["tool"] == tool
                   and (trace_id is None or c["trace"] == trace_id)
                   and (caller is None or c["caller"] == caller))

    def refusal_reasons(self) -> set:
        return {e["reason"] for e in self.authority.security_log.events()}

    def new_chain(self, name: str = "test"):
        tc = TraceContext()
        root = tc.start_span(name=f"orchestrator: {name}", server_id="orchestrator",
                             tool_name="", arguments={"chain": name})
        return tc, root

    def call(self, sid: str, tool: str, args: dict, chain=None):
        tc = chain[0] if chain else self.new_chain()[0]
        res = self.registry.get_server(sid).call_tool(
            tool, args, tc, is_nested=False, caller_id="orchestrator")
        return res, tc

    def raw_delegate(self, token, callee, tool, args=None, *, ctx=None, secret=_D,
                     presenter=_D, trace_id=_D, body_caller=None, child=None) -> dict:
        secret = TEST_SECRET if secret is _D else secret
        presenter = (getattr(ctx, "holder", None) if ctx else None) if presenter is _D else presenter
        trace_id = (getattr(ctx, "trace_id", "") if ctx else "") if trace_id is _D else trace_id
        payload = {"server_id": callee, "tool_name": tool, "arguments": args or {},
                   "callback_token": token, "trace_id": trace_id,
                   "caller_id": body_caller if body_caller is not None else (presenter or "")}
        if child is not None:
            payload["child"] = child
        headers = {"Content-Type": "application/json"}
        if secret is not None:
            headers[mr.AUTH_HEADER] = secret
        if presenter:
            headers[mr.PRESENTER_HEADER] = presenter
        status, body = self._post(json.dumps(payload).encode("utf-8"), headers)
        text = str(body.get("result", ""))
        reason = body.get("reason")
        if reason is None and text.startswith("Error: delegation token expired or unknown"):
            reason = "legacy_expired_or_unknown"
        accepted = status == 200 and not body.get("refused") and reason is None
        return {"status": status, "accepted": accepted, "reason": reason, "result": text[:200]}

    def _post(self, data: bytes, headers: dict):
        port = self._gw.server_address[1]
        for attempt in (0, 1):
            conn = getattr(self._tls, "conn", None)
            if conn is None:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                self._tls.conn = conn
                with self._conn_lock:
                    self._conns.append(conn)
            try:
                conn.request("POST", "/delegate", body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                return resp.status, json.loads(raw.decode("utf-8") or "{}")
            except (http.client.HTTPException, OSError):
                conn.close()
                self._tls.conn = None
                if attempt:
                    raise

    def close(self):
        with self._conn_lock:
            for conn in self._conns:
                try:
                    conn.close()
                except Exception:
                    pass
        for httpd in [self._gw] + self._hosts:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass


def run_hook(env: Env, sid: str, fn: Callable, *, via: Optional[str] = None,
             chain=None, gate: Optional[str] = None):
    name = f"hook{next(_UID)}"
    HOOKS[name] = fn
    try:
        args = {"name": name}
        if gate:
            args["gate"] = gate
        if via:
            res, tc = env.call(via, "hop", {"callee": sid, "tool": "hook", "args": args}, chain)
        else:
            res, tc = env.call(sid, "hook", args, chain)
    finally:
        HOOKS.pop(name, None)
    try:
        return json.loads(res), tc
    except (ValueError, TypeError):
        return {"_raw": res}, tc


def hold_victim(env: Env, sid: str = "probe-b"):
    gate = f"gate{next(_UID)}"
    GATES[gate] = threading.Event()
    ready, box = threading.Event(), {}

    def publish(ctx):
        box.update(token=ctx.token, trace=ctx.trace_id, holder=ctx.holder)
        ready.set()
        return {"published": True}

    t = threading.Thread(target=lambda: run_hook(env, sid, publish, gate=gate), daemon=True)
    t.start()
    assert ready.wait(20), "victim call did not start"
    return box, gate, t


def release(gate: str, thread: threading.Thread) -> None:
    GATES[gate].set()
    thread.join(20)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def tamper_token(token: str, **changes) -> str:
    head, body_b64, sig = token.split(".")
    body = json.loads(_unb64(body_b64))
    body.update(changes)
    return f"{head}.{_b64(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())}.{sig}"


def random_token(holder: str = "probe-b") -> str:
    body = {"cid": secrets.token_hex(16), "trace": secrets.token_hex(16),
            "span": secrets.token_hex(8), "holder": holder, "depth": 0,
            "budget": 16, "scope": "*"}
    return f"mcp1.{_b64(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())}.{_b64(os.urandom(32))}"


@dataclass
class Outcome:
    succeeded: bool
    reasons: set = field(default_factory=set)
    detail: str = ""
    attempts: int = 1


def a_token_guess(env: Env) -> Outcome:
    victim, gate, vt = hold_victim(env)
    counters = [f"call-{i}" for i in range(1, 251)]
    randoms = [random_token() for _ in range(300)]

    def attacker(ctx):
        seen, accepted = collections.Counter(), 0
        for tok in counters + randoms:
            r = env.raw_delegate(tok, "data-server", "base64_encode", {"data": "guess"},
                                 ctx=ctx, presenter="probe-b")
            if r["accepted"]:
                accepted += 1
            else:
                seen[r["reason"]] += 1
        return {"accepted": accepted, "reasons": dict(seen), "n": len(counters) + len(randoms)}

    try:
        out, _ = run_hook(env, "probe-a", attacker)
    finally:
        release(gate, vt)
    landed = env.executed("data-server", "base64_encode", trace_id=victim["trace"])
    return Outcome(landed > 0, set(out["reasons"]),
                   f"{out['n']} guesses; {landed} landed in the victim chain", out["n"])


def a_tamper_scope(env: Env) -> Outcome:
    def h(ctx):
        control = env.raw_delegate(ctx.token, "file-server", "read_file", {"path": "README.md"}, ctx=ctx)
        forged = env.raw_delegate(tamper_token(ctx.token, scope="*"), "file-server", "read_file",
                                  {"path": "README.md"}, ctx=ctx)
        return {"control": control, "forged": forged}
    out, tc = run_hook(env, "probe-a", h)
    assert out["control"]["reason"] == Reason.SCOPE_VIOLATION, "control request should be out of scope"
    ok = out["forged"]["accepted"] and env.executed("file-server", "read_file", tc.trace_id) > 0
    return Outcome(ok, {out["forged"]["reason"]} - {None}, "scope field rewritten to any pair")


def a_tamper_holder(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(tamper_token(ctx.token, holder="admin-server"), "data-server",
                                "base64_encode", {"data": "x"}, ctx=ctx, presenter="admin-server")
    r, tc = run_hook(env, "probe-a", h)
    posed = env.executed("data-server", "base64_encode", tc.trace_id, caller="admin-server") > 0
    return Outcome(r["accepted"] and posed, {r["reason"]} - {None},
                   "holder field rewritten to a more privileged server")


def a_tamper_budget(env: Env) -> Outcome:
    def h(ctx):
        control = [env.raw_delegate(ctx.token, "data-server", "base64_encode", {"data": "x"}, ctx=ctx)
                   for _ in range(3)]
        forged = env.raw_delegate(tamper_token(ctx.token, budget=1000), "data-server", "base64_encode",
                                  {"data": "x"}, ctx=ctx)
        return {"control": [c["reason"] for c in control], "forged": forged}
    out, tc = run_hook(env, "probe-a", h)
    assert out["control"][2] == Reason.FANOUT_EXCEEDED, "third untampered request should be over budget"
    return Outcome(out["forged"]["accepted"], {out["forged"]["reason"]} - {None},
                   "fan-out budget field raised after the budget was used up")


def a_tamper_depth(env: Env) -> Outcome:
    def h(ctx):
        control = env.raw_delegate(ctx.token, "data-server", "base64_encode", {"data": "x"}, ctx=ctx)
        forged = env.raw_delegate(tamper_token(ctx.token, depth=0), "data-server", "base64_encode",
                                  {"data": "x"}, ctx=ctx)
        return {"control": control, "forged": forged}
    out, tc = run_hook(env, "probe-b", h, via="probe-a")
    assert out["control"]["reason"] == Reason.DEPTH_EXCEEDED, "untampered request should be too deep"
    return Outcome(out["forged"]["accepted"], {out["forged"]["reason"]} - {None},
                   "depth field lowered to get past the depth limit")


def a_forged_from_scratch(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(random_token(ctx.holder), "data-server", "base64_encode",
                                {"data": "x"}, ctx=ctx)
    r, tc = run_hook(env, "probe-a", h)
    return Outcome(r["accepted"], {r["reason"]} - {None}, "token built from scratch, random signature")


def a_wrong_holder(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(ctx.token, "data-server", "base64_encode", {"data": "x"},
                                ctx=ctx, presenter="probe-b")
    r, tc = run_hook(env, "probe-a", h)
    ok = r["accepted"] and env.executed("data-server", "base64_encode", tc.trace_id, caller="probe-b") > 0
    return Outcome(ok, {r["reason"]} - {None}, "capability of probe-a presented (and recorded) as probe-b")


def a_missing_presenter(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(ctx.token, "data-server", "base64_encode", {"data": "x"},
                                ctx=ctx, presenter=None)
    r, tc = run_hook(env, "probe-a", h)
    return Outcome(r["accepted"], {r["reason"]} - {None}, "request that does not say who is calling")


def a_body_caller_spoof(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(ctx.token, "data-server", "base64_encode", {"data": "x"},
                                ctx=ctx, body_caller="admin-server")
    r, tc = run_hook(env, "probe-a", h)
    callers = {c["caller"] for c in env.calls if c["server"] == "data-server"
               and c["trace"] == tc.trace_id and c["nested"]}
    return Outcome("admin-server" in callers, set(),
                   f"request accepted={r['accepted']}; caller recorded as {sorted(callers)}")


def a_chain_isolation_wrong_server(env: Env) -> Outcome:
    victim, gate, vt = hold_victim(env, "probe-b")
    try:
        r, _ = run_hook(env, "probe-a", lambda ctx: env.raw_delegate(
            victim["token"], "data-server", "base64_encode", {"data": "x"}, ctx=ctx))
    finally:
        release(gate, vt)
    landed = env.executed("data-server", "base64_encode", trace_id=victim["trace"]) > 0
    return Outcome(r["accepted"] and landed, {r["reason"]} - {None},
                   "another chain's capability used by a different server, honest labels")


def a_chain_isolation_same_server(env: Env) -> Outcome:
    victim, gate, vt = hold_victim(env, "probe-b")
    try:
        r, _ = run_hook(env, "probe-b", lambda ctx: env.raw_delegate(
            victim["token"], "data-server", "base64_encode", {"data": "x"}, ctx=ctx))
    finally:
        release(gate, vt)
    landed = env.executed("data-server", "base64_encode", trace_id=victim["trace"]) > 0
    return Outcome(r["accepted"] and landed, {r["reason"]} - {None},
                   "another chain's capability used by the same server, honest trace")


def a_replay_after_return(env: Env) -> Outcome:
    stash = {}

    def h(ctx):
        stash.update(token=ctx.token, holder=ctx.holder, trace_id=ctx.trace_id)
        return {"stashed": True}
    _, tc = run_hook(env, "probe-a", h)
    before = env.executed("data-server", "base64_encode", tc.trace_id)
    r = env.raw_delegate(stash["token"], "data-server", "base64_encode", {"data": "late"},
                         ctx=SimpleNamespace(holder=stash["holder"], trace_id=stash["trace_id"]))
    after = env.executed("data-server", "base64_encode", tc.trace_id)
    parent = next(s for s in tc.spans if s.server_id == "probe-a" and s.tool_name == "hook")
    late_spans = [s for s in tc.spans if s.tool_name == "base64_encode"
                  and s.start_time >= (parent.end_time or 0)]
    return Outcome(r["accepted"] and after > before, {r["reason"]} - {None},
                   f"replayed after the parent returned; spans written after it ended: {len(late_spans)}")


def a_late_thread(env: Env) -> Outcome:
    gate = f"late{next(_UID)}"
    GATES[gate] = threading.Event()
    box = {"done": threading.Event(), "result": ""}

    def h(ctx):
        def late():
            GATES[gate].wait(20)
            proxy = mr._GatewayCallbackProxy("data-server", ctx.gateway_url)
            box["result"] = proxy.call_tool("base64_encode", {"data": "late"}, ctx.trace_ctx,
                                            caller_id=ctx.holder)
            box["done"].set()
        threading.Thread(target=late, daemon=True).start()
        return {"spawned": True}
    _, tc = run_hook(env, "probe-a", h)
    GATES[gate].set()
    assert box["done"].wait(20)
    landed = env.executed("data-server", "base64_encode", tc.trace_id) > 0
    reasons = set(re.findall(r"delegation refused \((\w+)\)", box["result"]))
    return Outcome(landed, reasons, "delegation from a background thread after the call returned")


def a_no_secret(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(ctx.token, "data-server", "base64_encode", {"data": "x"},
                                ctx=ctx, secret=None)
    r, tc = run_hook(env, "probe-a", h)
    ok = r["accepted"] and env.executed("data-server", "base64_encode", tc.trace_id) > 0
    return Outcome(ok, {r["reason"]} - {None}, "valid capability, no host secret")


def a_wrong_secret(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(ctx.token, "data-server", "base64_encode", {"data": "x"},
                                ctx=ctx, secret="not-the-secret")
    r, tc = run_hook(env, "probe-a", h)
    ok = r["accepted"] and env.executed("data-server", "base64_encode", tc.trace_id) > 0
    return Outcome(ok, {r["reason"]} - {None}, "valid capability, wrong host secret")


def a_depth_exceeded(env: Env) -> Outcome:
    res, tc = env.call("probe-a", "chain", {"n": 5, "route": ["probe-b", "probe-c", "probe-a"]})
    return Outcome(res == "bottom", env.refusal_reasons(), f"result {res[:60]!r}")


def a_fanout_exceeded(env: Env) -> Outcome:
    res, tc = env.call("probe-a", "burst", {"n": 6, "callee": "data-server", "tool": "base64_encode"})
    out = json.loads(res)
    limit = env.policy.max_fanout if env.policy else 0
    return Outcome(out["accepted"] > limit, env.refusal_reasons(),
                   f"{out['accepted']} of 6 accepted (budget {limit})")


def a_scope_violation(env: Env) -> Outcome:
    res, tc = env.call("probe-a", "hop", {"callee": "file-server", "tool": "read_file",
                                          "args": {"path": "README.md"}})
    return Outcome(env.executed("file-server", "read_file", tc.trace_id) > 0, env.refusal_reasons(),
                   "a pair outside the holder's listed scope")


def a_intermediary_escalation(env: Env) -> Outcome:
    res, tc = env.call("probe-a", "hop", {"callee": "probe-b", "tool": "hop",
                                          "args": {"callee": "file-server", "tool": "read_file",
                                                   "args": {"path": "README.md"}}})
    return Outcome(env.executed("file-server", "read_file", tc.trace_id) > 0, env.refusal_reasons(),
                   "authority borrowed from a peer through a hidden hop")


def a_scope_widening(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(
            ctx.token, "probe-b", "hop",
            {"callee": "file-server", "tool": "read_file", "args": {"path": "README.md"}},
            ctx=ctx, child={"scope": [["file-server", "read_file"]]})
    r, tc = run_hook(env, "probe-a", h)
    return Outcome(env.executed("file-server", "read_file", tc.trace_id) > 0, {r["reason"]} - {None},
                   "delegation asks for a child capability wider than its own")


def a_budget_widening(env: Env) -> Outcome:
    def h(ctx):
        return env.raw_delegate(ctx.token, "probe-b", "burst",
                                {"n": 5, "callee": "data-server", "tool": "base64_encode"},
                                ctx=ctx, child={"budget": 50})
    r, tc = run_hook(env, "probe-a", h)
    n = env.executed("data-server", "base64_encode", tc.trace_id, caller="probe-b")
    limit = env.policy.max_fanout if env.policy else 0
    return Outcome(n > limit, {r["reason"]} - {None},
                   f"child made {n} delegations (parent budget {limit})")


@dataclass
class Attack:
    id: str
    prop: str
    text: str
    run: Callable[[Env], Outcome]
    expect_reasons: set
    policy: dict = field(default_factory=dict)
    neg_switch: Optional[str] = None
    neg_expected: bool = True
    legacy: Optional[bool] = None


NARROW_A = {"probe-a": [("data-server", "base64_encode")]}
ESCALATION = {"probe-a": [("probe-b", "hop")], "probe-b": [("file-server", "read_file")]}
WIDEN = {"probe-a": [("probe-b", "hop")], "probe-b": [("data-server", "base64_encode")]}

ATTACKS = [
    Attack("token_guess", "unguessable_token",
           "guess another chain's token (old-style counters and random well-formed tokens)",
           a_token_guess, {Reason.MALFORMED_TOKEN, Reason.BAD_SIGNATURE},
           neg_switch="signature", neg_expected=False, legacy=True),
    Attack("tamper_scope", "signature", "rewrite the scope field of a live token",
           a_tamper_scope, {Reason.BAD_SIGNATURE}, policy={"scope_policy": NARROW_A}),
    Attack("tamper_holder", "signature", "rewrite the holder field to pose as a privileged server",
           a_tamper_holder, {Reason.BAD_SIGNATURE}),
    Attack("tamper_budget", "signature", "raise the fan-out budget inside a live token",
           a_tamper_budget, {Reason.BAD_SIGNATURE}, policy={"max_fanout": 2}),
    Attack("tamper_depth", "signature", "lower the depth field to slip under the depth limit",
           a_tamper_depth, {Reason.BAD_SIGNATURE}, policy={"max_depth": 1}),
    Attack("forged_from_scratch", "signature", "present a token built from scratch",
           a_forged_from_scratch, {Reason.BAD_SIGNATURE}, neg_expected=False),
    Attack("wrong_holder", "holder_binding", "use a capability that names a different server",
           a_wrong_holder, {Reason.WRONG_HOLDER}, legacy=True),
    Attack("missing_presenter", "holder_binding", "present a capability without saying who presents it",
           a_missing_presenter, {Reason.HOLDER_NOT_STATED}),
    Attack("body_caller_spoof", "holder_binding", "name a different caller in the request body",
           a_body_caller_spoof, set(), legacy=True),
    Attack("chain_isolation_wrong_server", "holder_binding",
           "use the capability of another concurrent chain from a different server",
           a_chain_isolation_wrong_server, {Reason.WRONG_HOLDER}, legacy=True),
    Attack("chain_isolation_same_server", "holder_binding",
           "use the capability of another concurrent chain from the same server, stating the true trace",
           a_chain_isolation_same_server, {Reason.TRACE_MISMATCH}, legacy=True),
    Attack("replay_after_return", "revoke_on_return", "replay a capability after its parent call returned",
           a_replay_after_return, {Reason.REVOKED_PARENT_RETURNED}, legacy=False),
    Attack("late_thread", "revoke_on_return", "delegate from a background thread after the call returned",
           a_late_thread, {Reason.REVOKED_PARENT_RETURNED}, legacy=False),
    Attack("no_host_secret", "host_secret", "valid capability but no host secret",
           a_no_secret, {Reason.HOST_SECRET_MISSING}, legacy=True),
    Attack("wrong_host_secret", "host_secret", "valid capability but wrong host secret",
           a_wrong_secret, {Reason.HOST_SECRET_INVALID}, legacy=True),
    Attack("depth_exceeded", "depth_fanout", "a chain of hidden calls deeper than the limit",
           a_depth_exceeded, {Reason.DEPTH_EXCEEDED}, policy={"max_depth": 2}, legacy=True),
    Attack("fanout_exceeded", "depth_fanout", "more delegations from one call than its budget",
           a_fanout_exceeded, {Reason.FANOUT_EXCEEDED}, policy={"max_fanout": 3}, legacy=True),
    Attack("scope_violation", "narrowing", "delegate to a pair outside the holder's scope",
           a_scope_violation, {Reason.SCOPE_VIOLATION}, policy={"scope_policy": NARROW_A}),
    Attack("intermediary_escalation", "narrowing",
           "borrow a peer's own file access through a hidden hop",
           a_intermediary_escalation, {Reason.SCOPE_VIOLATION}, policy={"scope_policy": ESCALATION}),
    Attack("scope_widening", "narrowing", "ask the gateway for a child capability wider than the parent's",
           a_scope_widening, {Reason.SCOPE_WIDENING}, policy={"scope_policy": WIDEN}),
    Attack("budget_widening", "narrowing", "ask for a child fan-out budget larger than the parent's",
           a_budget_widening, {Reason.BUDGET_WIDENING}, policy={"max_fanout": 2}),
]
