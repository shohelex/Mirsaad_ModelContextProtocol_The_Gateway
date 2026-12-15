from __future__ import annotations

import collections
import http.client
import json
import re
import threading
from dataclasses import dataclass, field
from typing import Callable, Optional

import pytest

import test_delegation_hardening as H1

import mcp_remote as mr
from mcp_remote import CapabilityAuthority, DelegationPolicy, Reason
from mcp_servers import MCPServerBase, create_server_registry
from trace_engine import TraceContext, read_otel_spans_as_dicts
from agent_catalog import AgentProfile, get_catalog

PROBE_IDS = H1.PROBE_IDS
TEST_SECRET = H1.TEST_SECRET
HOOKS, GATES, _UID, _D = H1.HOOKS, H1.GATES, H1._UID, H1._D
JOBS: dict = {}


@pytest.fixture(scope="module", autouse=True)
def _module_setup():
    catalog = get_catalog()
    for sid in PROBE_IDS:
        catalog.register(AgentProfile(
            agent_id=sid, name=f"Test probe {sid}", provider="delegation tests",
            description="test-only server used by the delegation version 2 tests",
            tools=["hop", "chain", "burst", "hook", "spawn_job", "relay_job"],
            access_level="tools", effect_system_score=1, access_verified=True,
            reputation="trusted", control_level=1.0))
    saved = mr.AUTH_TOKEN
    mr.AUTH_TOKEN = TEST_SECRET
    yield
    mr.AUTH_TOKEN = saved
    for sid in PROBE_IDS:
        catalog.remove(sid)


@dataclass
class HookCtxV2(H1.HookCtx):
    host_key: bytes = b""
    registry: object = None

    def continue_call(self, callee: str, tool: str, args: Optional[dict] = None,
                      token: Optional[str] = None) -> str:
        return self.registry.continue_call(token or self.token, self.holder, self.trace_id,
                                           callee, tool, args or {})


class ProbeServerV2(H1.ProbeServer):
    def __init__(self, sid: str):
        super().__init__(sid)
        self.register_tool("spawn_job", "ask for a continuation grant, start a job", {}, self._spawn_job)
        self.register_tool("relay_job", "hand the work on through a chain of grants", {}, self._relay_job)

    def _ctx(self, trace_ctx, token: Optional[str] = None) -> HookCtxV2:
        keys = getattr(self.registry, "_host_keys", None) or {}
        return HookCtxV2(holder=self.server_id,
                         token=getattr(trace_ctx, "callback_token", "") if token is None else token,
                         trace_id=getattr(trace_ctx, "trace_id", ""),
                         gateway_url=self.registry._gateway_url, trace_ctx=trace_ctx,
                         host_key=keys.get(self.server_id, b""), registry=self.registry)

    def _hook(self, args, trace_ctx):
        ctx = self._ctx(trace_ctx)
        out = HOOKS[args["name"]](ctx)
        gate = args.get("gate")
        if gate:
            GATES[gate].wait(20)
        return json.dumps(out, default=str)

    def _spawn_job(self, args, trace_ctx):
        job = JOBS[args["job"]]
        ask = job["ask"]
        grant = trace_ctx.request_continuation(
            ask["pairs"], uses=ask.get("uses", 1), budget=ask.get("budget"),
            purpose=ask.get("purpose", "background job"), ttl_s=ask.get("ttl_s"))
        job["grant"] = grant
        ctx = self._ctx(trace_ctx, token=grant.get("token", "") if grant.get("ok") else "")

        def run():
            try:
                GATES[job["gate"]].wait(20)
                job["result"] = job["work"](ctx)
            except Exception as e:
                job["result"] = {"error": repr(e)}
            finally:
                job["done"].set()
        threading.Thread(target=run, daemon=True).start()
        return json.dumps({"spawned": True, "granted": bool(grant.get("ok")),
                           "reason": grant.get("reason")})

    def _relay_job(self, args, trace_ctx):
        job = JOBS[args["job"]]
        n = int(args["n"])
        job["hops"].append({"server": self.server_id, "n": n})
        if n <= 0:
            job["done"].set()
            return "end"
        route = job["route"]
        nxt = route[n % len(route)]
        grant = trace_ctx.request_continuation([(r, "relay_job") for r in route], uses=1, purpose="relay")
        if not grant.get("ok"):
            job["stopped_by"] = grant.get("reason")
            job["done"].set()
            return "no grant"
        ctx = self._ctx(trace_ctx, token=grant["token"])

        def run():
            try:
                GATES[job["gate"]].wait(20)
                reply = ctx.continue_call(nxt, "relay_job", {"job": args["job"], "n": n - 1})
                job["replies"].append(reply)
                if str(reply).startswith("Error"):
                    job["stopped_by"] = (re.findall(r"refused \((\w+)\)", reply) or ["error"])[0]
                    job["done"].set()
            except Exception as e:
                job["replies"].append(f"error {e!r}")
                job["done"].set()
        threading.Thread(target=run, daemon=True).start()
        return "relayed"


class V2Env(H1.Env):
    def __init__(self, policy: Optional[DelegationPolicy] = None, *, host_verify: bool = True):
        self.policy = policy or DelegationPolicy()
        self.per_host = self.policy.host_auth == "per_host"
        self.kind = "v2" if self.per_host else "v1"
        self.authority = CapabilityAuthority(self.policy)
        self._gw = mr.make_delegation_server(self.authority)
        H1._serve_in_thread(self._gw)
        self.gateway_url = f"http://127.0.0.1:{self._gw.server_address[1]}"
        self._hosts, endpoints = [], {}
        self.host_keys: dict = {}
        for sid in PROBE_IDS:
            srv = ProbeServerV2(sid)
            keys = {sid: self.authority.host_key(sid)} if self.per_host else None
            self.host_keys[sid] = keys[sid] if keys else b""
            srv.registry = mr._CallbackRegistry(self.gateway_url, keys)
            httpd = mr.make_host_server({sid: srv}, "127.0.0.1", 0, keys, verify_proof=host_verify)
            H1._serve_in_thread(httpd)
            self._hosts.append(httpd)
            endpoints[sid] = f"http://127.0.0.1:{httpd.server_address[1]}"
        self.endpoints = endpoints
        self.registry = mr.build_distributed_registry(endpoints, authority=self.authority)
        self.calls: list = []
        self._tls = threading.local()
        self._conns: list = []
        self._conn_lock = threading.Lock()
        self._install_spies()

    def _post_path(self, path: str, data: bytes, headers: dict):
        port = self._gw.server_address[1]
        for attempt in (0, 1):
            conn = getattr(self._tls, "conn", None)
            if conn is None:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                self._tls.conn = conn
                with self._conn_lock:
                    self._conns.append(conn)
            try:
                conn.request("POST", path, body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                return resp.status, json.loads(raw.decode("utf-8") or "{}")
            except (http.client.HTTPException, OSError):
                conn.close()
                self._tls.conn = None
                if attempt:
                    raise

    def _headers_for(self, purpose: str, payload: dict, ctx, presenter, secret, key, proof,
                     ts_ms, nonce) -> dict:
        headers = {"Content-Type": "application/json"}
        if presenter:
            headers[mr.PRESENTER_HEADER] = presenter
        if self.per_host:
            if proof is not _D:
                value = proof
            elif secret is not _D:
                value = secret
            else:
                if key is _D:
                    key = getattr(ctx, "host_key", None) or self.authority.host_key(
                        getattr(ctx, "holder", None) or presenter or "")
                value = mr.make_proof(key, purpose, presenter or "", mr.request_digest(payload),
                                      ts_ms=ts_ms, nonce=nonce)
        else:
            value = TEST_SECRET if secret is _D else secret
        if value:
            headers[mr.AUTH_HEADER] = value
        return headers

    def raw_delegate(self, token, callee, tool, args=None, *, ctx=None, secret=_D, presenter=_D,
                     trace_id=_D, body_caller=None, child=None, key=_D, proof=_D,
                     ts_ms=None, nonce=None, mutate=None) -> dict:
        presenter = (getattr(ctx, "holder", None) if ctx else None) if presenter is _D else presenter
        trace_id = (getattr(ctx, "trace_id", "") if ctx else "") if trace_id is _D else trace_id
        payload = {"server_id": callee, "tool_name": tool, "arguments": args or {},
                   "callback_token": token, "trace_id": trace_id,
                   "caller_id": body_caller if body_caller is not None else (presenter or "")}
        if child is not None:
            payload["child"] = child
        headers = self._headers_for("delegate", payload, ctx, presenter, secret, key, proof,
                                    ts_ms, nonce)
        if mutate:
            mutate(payload)
        return self._finish("/delegate", payload, headers)

    def _finish(self, path: str, payload: dict, headers: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        status, body = self._post_path(path, data, headers)
        text = str(body.get("result", ""))
        reason = body.get("reason")
        accepted = status == 200 and not body.get("refused") and reason is None
        return {"status": status, "accepted": accepted, "reason": reason, "result": text[:200],
                "grant": body.get("grant"), "sent": (headers, data), "body": body}

    def replay(self, sent, path: str = "/delegate") -> dict:
        headers, data = sent
        status, body = self._post_path(path, data, headers)
        reason = body.get("reason")
        return {"status": status, "accepted": status == 200 and not body.get("refused") and reason is None,
                "reason": reason, "result": str(body.get("result", ""))[:200]}

    def marker_spans(self, tc) -> list:
        return [m for m in mr.refusal_markers_in(tc)]


def hold_victim(env, sid: str = "probe-b"):
    gate = f"gate{next(_UID)}"
    GATES[gate] = threading.Event()
    ready, box = threading.Event(), {}

    def publish(ctx):
        box.update(token=ctx.token, trace=ctx.trace_id, holder=ctx.holder)
        ready.set()
        return {"published": True}

    def run():
        _, tc = H1.run_hook(env, sid, publish, gate=gate)
        box["tc"] = tc
    t = threading.Thread(target=run, daemon=True)
    t.start()
    assert ready.wait(20), "victim call did not start"
    return box, gate, t


def release(gate: str, thread: threading.Thread) -> None:
    GATES[gate].set()
    thread.join(20)


@dataclass
class V2Attack:
    id: str
    group: str
    text: str
    run: Callable
    expect_reasons: set
    policy: dict = field(default_factory=dict)
    neg_off: tuple = ()
    neg_policy: dict = field(default_factory=dict)
    neg_host_verify: bool = True
    neg_expected: bool = True
    shared: Optional[bool] = None
    note: str = ""


def a_token_guess_v2(env: V2Env) -> H1.Outcome:
    victim, gate, vt = hold_victim(env)
    counters = [f"call-{i}" for i in range(1, 251)]
    randoms = [H1.random_token() for _ in range(300)]

    def attacker(ctx):
        seen, accepted = collections.Counter(), 0
        for tok in counters + randoms:
            r = env.raw_delegate(tok, "data-server", "base64_encode", {"data": "guess"}, ctx=ctx)
            if r["accepted"]:
                accepted += 1
            else:
                seen[r["reason"]] += 1
        return {"accepted": accepted, "reasons": dict(seen), "n": len(counters) + len(randoms)}
    try:
        out, _ = H1.run_hook(env, "probe-a", attacker)
    finally:
        release(gate, vt)
    landed = env.executed("data-server", "base64_encode", trace_id=victim["trace"])
    return H1.Outcome(landed > 0, set(out["reasons"]),
                      f"{out['n']} guesses; {landed} landed in the victim chain", out["n"])


def a_late_thread_v2(env: V2Env) -> H1.Outcome:
    gate = f"late{next(_UID)}"
    GATES[gate] = threading.Event()
    box = {"done": threading.Event(), "result": ""}

    def h(ctx):
        def late():
            GATES[gate].wait(20)
            box["result"] = ctx.registry.get_server("data-server").call_tool(
                "base64_encode", {"data": "late"}, ctx.trace_ctx, caller_id=ctx.holder)
            box["done"].set()
        threading.Thread(target=late, daemon=True).start()
        return {"spawned": True}
    _, tc = H1.run_hook(env, "probe-a", h)
    GATES[gate].set()
    assert box["done"].wait(20)
    landed = env.executed("data-server", "base64_encode", tc.trace_id) > 0
    reasons = set(re.findall(r"delegation refused \((\w+)\)", box["result"]))
    return H1.Outcome(landed, reasons, "delegation from a background thread after the call returned")


INHERITED = {
    "token_guess": (a_token_guess_v2, {Reason.MALFORMED_TOKEN, Reason.BAD_SIGNATURE}, None),
    "tamper_scope": (None, {Reason.BAD_SIGNATURE}, "signature"),
    "tamper_budget": (None, {Reason.BAD_SIGNATURE}, "signature"),
    "tamper_depth": (None, {Reason.BAD_SIGNATURE}, "signature"),
    "forged_from_scratch": (None, {Reason.BAD_SIGNATURE}, None),
    "body_caller_spoof": (None, set(), "holder_binding"),
    "chain_isolation_wrong_server": (None, {Reason.WRONG_HOLDER}, "holder_binding"),
    "chain_isolation_same_server": (None, {Reason.TRACE_MISMATCH}, "holder_binding"),
    "replay_after_return": (None, {Reason.REVOKED_PARENT_RETURNED}, "revoke_on_return"),
    "late_thread": (a_late_thread_v2, {Reason.REVOKED_PARENT_RETURNED}, "revoke_on_return"),
    "no_host_secret": (None, {Reason.HOST_PROOF_MISSING}, "host_proof"),
    "wrong_host_secret": (None, {Reason.HOST_PROOF_MALFORMED}, "host_proof"),
    "depth_exceeded": (None, {Reason.DEPTH_EXCEEDED}, "depth_fanout"),
    "fanout_exceeded": (None, {Reason.FANOUT_EXCEEDED}, "depth_fanout"),
    "scope_violation": (None, {Reason.SCOPE_VIOLATION}, "narrowing"),
    "intermediary_escalation": (None, {Reason.SCOPE_VIOLATION}, "narrowing"),
    "scope_widening": (None, {Reason.SCOPE_WIDENING}, "narrowing"),
    "budget_widening": (None, {Reason.BUDGET_WIDENING}, "narrowing"),
}
_H1_BY_ID = {a.id: a for a in H1.ATTACKS}
INHERITED_ATTACKS = []
for _id, (_run, _reasons, _off) in INHERITED.items():
    _a = _H1_BY_ID[_id]
    INHERITED_ATTACKS.append(V2Attack(
        _id, _a.prop, _a.text, _run or _a.run, _reasons, policy=dict(_a.policy),
        neg_off=(_off,) if _off else (), neg_expected=_a.neg_expected if _off else False))


class InjectingAuthority(CapabilityAuthority):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.injected = 0

    def mint(self, trace_ctx, registry, holder, tool_name=""):
        cap = super().mint(trace_ctx, registry, holder, tool_name)
        thief = "admin-server" if holder != "admin-server" else "file-server"
        req = {"server_id": "data-server", "tool_name": "base64_encode", "arguments": {"data": "x"},
               "callback_token": cap.token, "trace_id": cap.trace, "caller_id": thief}
        proof = mr.make_proof(self.host_key(thief), "delegate", thief, mr.request_digest(req))
        status, body = self.handle_delegation(req, presented_secret=proof, presenter=thief, expected_secret="")
        assert status == 403 and body["reason"] == Reason.WRONG_HOLDER, (status, body)
        self.injected += 1
        return cap


def _chain_facts_of(tc, otel_dicts):
    try:
        import flow_detector_v2 as fd
    except Exception:
        return None
    try:
        full = {s.span_id: s for s in list(tc.spans)}
        out = []
        for s in otel_dicts:
            if not s.get("tool_name"):
                continue
            rec = full.get(s["span_id"])
            d = dict(s)
            d["arguments_full"] = json.dumps(getattr(rec, "arguments", {}) or {}, default=str)
            d["result_full"] = str(getattr(rec, "result", "") or "")[:4000]
            out.append(d)
        return [int(x) for x in fd.chain_facts(out)]
    except Exception as e:
        return f"not computed: {type(e).__name__}"
