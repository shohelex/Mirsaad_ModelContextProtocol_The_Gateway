import _paths
import json, statistics, sys, threading, time
sys.stdout.reconfigure(encoding="utf-8")
import logging
logging.disable(logging.WARNING)
from v4_set import create_v4_registry
from mcp_gateway import MCPGateway, GatewayPolicy
from trace_engine import TraceContext, read_otel_spans_as_dicts
from user_session import UserSession
from policy_gate import evaluate

CALLS = [("file-server", "read_file", {"path": "README.md"}), ("file-server", "list_files", {"path": "."}),
         ("data-server", "summarize", {"text": "The weekly review moves to Thursday."}),
         ("notion-server", "read_page", {"title": "Public/Handbook"}), ("db-server", "list_tables", {})]
USER = UserSession(user_id="alice", tenant_id="acme")


class _Records:
    def classify(self, spans, features=None):
        return {"classification": "benign", "risk_score": 0.0, "reasons": []}


def worker(gw, chains, lat, refused):
    for _ in range(chains):
        tc = TraceContext()
        root = tc.start_span(name="chain", server_id="orchestrator", tool_name="", arguments={})
        for i in range(10):
            s, t, a = CALLS[i % len(CALLS)]
            t0 = time.perf_counter()
            r = gw.get_server(s).call_tool(t, dict(a), tc, is_nested=False, caller_id="orchestrator", user=USER)
            lat.append((time.perf_counter() - t0) * 1000.0)
            if str(r).startswith("Error: Network Timeout"):
                refused.append(1)
        tc.end_span(root, result="done")


def run(check_on, threads, chains=20):
    reg = create_v4_registry()
    if check_on:
        gw = MCPGateway.with_policy_gate(reg)
    else:
        gw = MCPGateway(reg, GatewayPolicy(require_credential=False))
        gw._classifier = _Records()
    lat, refused = [], []
    T = [threading.Thread(target=worker, args=(gw, chains, lat, refused)) for _ in range(threads)]
    t0 = time.perf_counter()
    [t.start() for t in T]; [t.join() for t in T]
    dt = time.perf_counter() - t0
    lat.sort()
    return {"calls_per_s": len(lat) / dt, "median_ms": lat[len(lat) // 2], "p95_ms": lat[int(.95 * len(lat))], "refused": len(refused), "calls": len(lat)}


out = {"what": "one process, chains of ten read-only calls, medians of five repetitions", "threads": {}}
run(True, 2, 5)
print("clients | check off: calls/s, p95 ms | check on: calls/s, p95 ms | refused with check on")
for n in (1, 2, 4, 8, 16, 32, 64):
    reps = {False: [], True: []}
    for rep in range(5):
        for on in ((False, True) if rep % 2 == 0 else (True, False)):
            reps[on].append(run(on, n))
    med = lambda L, k: round(statistics.median(x[k] for x in L), 3)
    o = {"off": {k: med(reps[False], k) for k in ("calls_per_s", "median_ms", "p95_ms")},
         "on": {k: med(reps[True], k) for k in ("calls_per_s", "median_ms", "p95_ms")},
         "refused_with_check_on": sum(x["refused"] for x in reps[True]), "calls_per_repetition": reps[True][0]["calls"]}
    out["threads"][str(n)] = o
    print("%7d | %8.0f %7.2f | %8.0f %7.2f | %d" % (n, o["off"]["calls_per_s"], o["off"]["p95_ms"], o["on"]["calls_per_s"], o["on"]["p95_ms"], o["refused_with_check_on"]))


reg = create_v4_registry()
for length in (10, 50):
    tc = TraceContext()
    root = tc.start_span(name="chain", server_id="orchestrator", tool_name="", arguments={})
    for i in range(length):
        s, t, a = CALLS[i % len(CALLS)]
        reg.get_server(s).call_tool(t, dict(a), tc, is_nested=False, caller_id="orchestrator", user=USER)
    tc.end_span(root, result="done")
    spans = read_otel_spans_as_dicts(tc.get_otel_spans())
    ts = []
    for _ in range(200):
        t0 = time.perf_counter(); evaluate(spans); ts.append((time.perf_counter() - t0) * 1000.0)
    out["check_of_a_%d_call_chain_ms" % length] = {"median": round(statistics.median(ts), 4), "p95": round(sorted(ts)[190], 4)}
    print("check of a whole %d-call chain: median %.3f ms" % (length, statistics.median(ts)))
json.dump(out, open("gate_load_results.json", "w"), indent=1)
