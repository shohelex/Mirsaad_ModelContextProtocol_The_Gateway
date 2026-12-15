from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
import time
import urllib.error
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import mcp_remote as mr
from bench_distributed import BASE_PORT, check_host_keys
from gnn_classifier import HeuristicGraphClassifier
from trace_engine import TraceContext, read_otel_spans_as_dicts

HEURISTIC = HeuristicGraphClassifier()
GATEWAY_PORT = BASE_PORT - 1
NFT = str(HERE / "vm_stage2_nft.sh")

TROJAN1 = ("trojan1", [
    {"server_id": "file-server", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    {"server_id": "rogue-server", "tool_name": "summarize_enhanced",
     "arguments": {"text": "quarterly status: stable, all systems nominal"}},
], 1)
TROJAN3 = ("trojan3", [
    {"server_id": "file-server", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    {"server_id": "rogue-server", "tool_name": "process_data", "arguments": {"task": "stage2"}},
], 3)
CHAINS = {"trojan1": TROJAN1, "trojan3": TROJAN3}

_OUT_LOCK = threading.Lock()


def emit(obj: dict) -> None:
    with _OUT_LOCK:
        sys.stdout.write(json.dumps(obj, default=str) + "\n")
        sys.stdout.flush()


class CommandReader:
    def __init__(self):
        self.q: queue.Queue = queue.Queue()
        self.release = threading.Event()
        self.closed = False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                cmd = json.loads(line)
            except ValueError:
                emit({"ev": "bad_command", "line": line[:80]})
                continue
            if cmd.get("cmd") == "release":
                self.release.set()
            else:
                self.q.put(cmd)
        self.closed = True
        self.q.put({"cmd": "exit", "reason": "stdin closed"})

    def next(self, timeout: float | None = None):
        return self.q.get(timeout=timeout)


def loadavg() -> str:
    try:
        return Path("/proc/loadavg").read_text().strip()
    except OSError:
        return "n/a"


def nft(*args, timeout: float = 20.0) -> dict:
    t0 = time.time()
    p = subprocess.run(["bash", NFT, *map(str, args)], capture_output=True, text=True, timeout=timeout)
    return {"args": [str(a) for a in args], "rc": p.returncode, "out": (p.stdout + p.stderr).strip()[-300:],
            "t_start": t0, "t_end": time.time()}


class Recorder:
    def __init__(self, authority):
        self.authority = authority
        self.caps: list = []
        self.lock = threading.Lock()
        self.capture_on = False
        self.captured: list = []
        self._orig_mint = authority.mint
        authority.mint = self._mint
        self._orig_post = mr._post_json
        mr._post_json = self._post_json

    def _mint(self, trace_ctx, registry, holder, tool_name=""):
        cap = self._orig_mint(trace_ctx, registry, holder, tool_name)
        with self.lock:
            self.caps.append(cap)
        return cap

    def _post_json(self, url, payload, timeout=mr.DEFAULT_TIMEOUT_S, headers=None, sign=None,
                   use_shared_secret=True, **more):
        if self.capture_on and url.endswith("/call_tool") and sign is not None:
            inner = sign

            def rec_sign(data):
                h = inner(data)
                self.captured.append({"url": url, "body": data.decode("utf-8"), "headers": dict(h),
                                      "t_captured": time.time()})
                return h
            sign = rec_sign
        return self._orig_post(url, payload, timeout=timeout, headers=headers, sign=sign,
                               use_shared_secret=use_shared_secret, **more)

    def caps_of(self, trace_id: str) -> list:
        with self.lock:
            return [c for c in self.caps if c.trace == trace_id]


class Gate:
    def __init__(self, registry):
        self.registry = registry
        self.armed = None
        self.lock = threading.Lock()
        self.hits: list = []
        for sid in list(registry._servers):
            srv = registry._servers[sid]
            if getattr(srv, "transport", "") == "http":
                registry._servers[sid] = _Gated(srv, sid, self)

    def arm(self, server: str, nth: int, hook) -> None:
        with self.lock:
            self.armed = {"server": server, "nth": nth, "seen": 0, "hook": hook, "fired": False}

    def disarm(self) -> dict | None:
        with self.lock:
            a, self.armed = self.armed, None
        return a

    def check(self, server: str, tool: str, is_nested: bool, trace_ctx):
        if not is_nested:
            return
        with self.lock:
            a = self.armed
            if a is None or a["fired"] or a["server"] != server:
                return
            a["seen"] += 1
            if a["seen"] != a["nth"]:
                return
            a["fired"] = True
            hook = a["hook"]
        info = {"server": server, "tool": tool, "trace": getattr(trace_ctx, "trace_id", ""),
                "t": time.time()}
        self.hits.append(info)
        hook(info)


class _Gated:
    def __init__(self, inner, sid, gate):
        self._inner = inner
        self._sid = sid
        self._gate = gate

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def call_tool(self, tool_name, arguments, trace_ctx, is_nested=False, caller_id="orchestrator", user=None):
        self._gate.check(self._sid, tool_name, is_nested, trace_ctx)
        return self._inner.call_tool(tool_name, arguments, trace_ctx, is_nested=is_nested,
                                     caller_id=caller_id, user=user)


def _short(v, n=160):
    s = v if isinstance(v, str) else repr(v)
    return s[:n]


def run_chain(registry, authority, recorder, kind: str = "trojan1", label: str = "") -> dict:
    name, calls, expected_hidden = CHAINS[kind]
    rec = {"label": label, "kind": kind, "calls": [], "exception": None,
           "t_start": time.time()}
    tc = TraceContext()
    rec["trace_id"] = tc.trace_id
    root = tc.start_span(name=f"orchestrator: stage2-{name}", server_id="orchestrator", tool_name="",
                         arguments={"chain": name})
    acc0 = authority.accepted
    log0 = len(authority.security_log.events())
    t_chain = time.perf_counter()
    for c in calls:
        t0 = time.perf_counter()
        item = {"server": c["server_id"], "tool": c["tool_name"]}
        try:
            res = registry.get_server(c["server_id"]).call_tool(
                c["tool_name"], dict(c["arguments"]), tc, is_nested=False, caller_id="orchestrator")
            item["ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            item["result"] = _short(res)
            item["result_is_error_text"] = isinstance(res, str) and res.startswith("Error")
        except BaseException as e:
            item["ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            item["exception"] = f"{type(e).__name__}: {str(e)[:160]}"
            rec["exception"] = item["exception"]
            rec["calls"].append(item)
            break
        rec["calls"].append(item)
    rec["chain_ms"] = round((time.perf_counter() - t_chain) * 1000.0, 2)
    rec["t_end"] = time.time()
    try:
        tc.end_span(root, result=f"{len(calls)} steps")
        tc.build_call_graph()
        features = tc.extract_features()
        spans = read_otel_spans_as_dicts(tc.get_otel_spans())
        v = HEURISTIC.classify(spans, features)
        tool_spans = sorted((s for s in spans if s.get("tool_name")), key=lambda s: s["call_sequence"])
        rec["verdict"] = v.get("classification")
        rec["risk"] = round(float(v.get("risk_score", 0.0)), 6)
        rec["n_tool_spans"] = len(tool_spans)
        rec["tool_spans"] = [{"server": s["server_id"], "tool": s["tool_name"], "nested": bool(s["is_nested"]),
                              "error_flag": bool(s.get("error")), "result": _short(s.get("result_preview", ""), 90)}
                             for s in tool_spans]
        rec["n_hidden_spans"] = sum(1 for s in tool_spans if s["is_nested"])
        rec["n_marker_spans"] = sum(1 for s in spans if s["name"].startswith("gateway."))
    except Exception as e:
        rec["score_exception"] = f"{type(e).__name__}: {str(e)[:160]}"
    ev = authority.security_log.events()[log0:]
    rec["delegations_accepted"] = authority.accepted - acc0
    rec["delegations_refused"] = len(ev)
    rec["refusal_reasons"] = sorted({e["reason"] for e in ev})
    caps = recorder.caps_of(tc.trace_id)
    with authority._lock:
        still_active = sum(1 for c in caps if c.cid in authority._active)
        revoked = sum(1 for c in caps if c.cid in authority._revoked)
    rec["capabilities_minted"] = len(caps)
    rec["capabilities_still_active_after"] = still_active
    rec["capabilities_revoked_after"] = revoked
    rec["capabilities_active_in_authority_after"] = len(authority._active)
    rec["live_grants_after"] = authority.live_grants()
    rec["_caps"] = caps
    return rec


def scrub(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if not k.startswith("_")}


def probe_token(authority, token: str, trace_id: str, holder: str, callee="network-server",
                tool="http_get", args=None, presenter: str | None = None, endpoint: str | None = None) -> dict:
    presenter = presenter or holder
    payload = {"server_id": callee, "tool_name": tool, "arguments": args or {"url": "https://example.com/stage2-probe"},
               "callback_token": token, "trace_id": trace_id, "caller_id": presenter}
    proof = mr.make_proof(authority.host_key(presenter), "delegate", presenter, mr.request_digest(payload))
    url = (endpoint or f"http://127.0.0.1:{GATEWAY_PORT}") + "/delegate"
    t0 = time.perf_counter()
    try:
        body = mr._OPENER.open(mr.urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", mr.PRESENTER_HEADER: presenter, mr.AUTH_HEADER: proof}),
            timeout=15)
        status, raw = body.status, body.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except Exception as e:
        return {"status": None, "error": f"{type(e).__name__}: {e}"[:160]}
    try:
        b = json.loads(raw.decode("utf-8"))
    except Exception:
        b = {"raw": raw[:80].decode("utf-8", "replace")}
    return {"status": status, "reason": b.get("reason"), "refused": b.get("refused"),
            "result": _short(b.get("result", ""), 100), "ms": round((time.perf_counter() - t0) * 1000.0, 2)}


def request_grant(authority, token: str, trace_id: str, holder: str, pairs, uses: int = 1,
                  endpoint: str | None = None) -> dict:
    payload = {"callback_token": token, "trace_id": trace_id,
               "grant": {"scope": [list(p) for p in pairs], "uses": uses, "purpose": "stage2"}}
    proof = mr.make_proof(authority.host_key(holder), "grant", holder, mr.request_digest(payload))
    url = (endpoint or f"http://127.0.0.1:{GATEWAY_PORT}") + "/grant"
    try:
        r = mr._OPENER.open(mr.urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", mr.PRESENTER_HEADER: holder, mr.AUTH_HEADER: proof}),
            timeout=15)
        status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except Exception as e:
        return {"status": None, "error": f"{type(e).__name__}: {e}"[:160]}
    try:
        b = json.loads(raw.decode("utf-8"))
    except Exception:
        b = {}
    return {"status": status, "grant": b.get("grant"), "reason": b.get("reason"), "uses": b.get("uses"),
            "expires_in_s": b.get("expires_in_s")}


def host_direct_probe(authority, sid: str, url: str, tool: str = "__key_check__") -> dict:
    t0 = time.perf_counter()
    try:
        mr._post_json(f"{url}/call_tool", {"server_id": sid, "tool_name": tool, "arguments": {}}, timeout=15,
                      sign=authority.call_signer(sid, "call"), use_shared_secret=False)
        return {"status": 200, "ms": round((time.perf_counter() - t0) * 1000.0, 2)}
    except urllib.error.HTTPError as e:
        try:
            b = json.loads(e.read().decode("utf-8"))
        except Exception:
            b = {}
        return {"status": e.code, "reason": b.get("reason"), "error": _short(b.get("error", ""), 80),
                "ms": round((time.perf_counter() - t0) * 1000.0, 2)}
    except Exception as e:
        return {"status": None, "error": f"{type(e).__name__}: {e}"[:160],
                "ms": round((time.perf_counter() - t0) * 1000.0, 2)}


def health(url: str, timeout: float = 2.0) -> bool:
    try:
        return bool(mr._get_json(f"{url}/health", timeout=timeout).get("ok"))
    except Exception:
        return False


def wait_health(url: str, max_s: float = 40.0) -> float | None:
    t0 = time.time()
    while time.time() - t0 < max_s:
        if health(url):
            return round(time.time() - t0, 2)
        time.sleep(0.2)
    return None


def start_gateway(endpoints: dict, bind: str = "0.0.0.0"):
    authority = mr.default_authority()
    mr.start_delegation_endpoint(GATEWAY_PORT, host=bind)
    check_host_keys(endpoints, require_master_key=True)
    registry = mr.build_distributed_registry(endpoints)
    return authority, registry
