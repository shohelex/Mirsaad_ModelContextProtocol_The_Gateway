from __future__ import annotations

import ast
import collections
import hashlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import mcp_remote as mr
from mcp_remote import CapabilityAuthority, Reason
from bench_distributed import BASE_PORT, check_host_keys
from bench_distributed_replay import reseed
from trace_engine import TraceContext
import mcp_orchestrator as mo

COMPARE_KEYS = ("verdict", "risk", "calls", "parents", "features", "anomaly", "analyzer", "flow_facts")


def load_harness_pieces(names=("InjectingAuthority", "_chain_facts_of")):
    path = HERE / "test_delegation_v2.py"
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    ns = {"CapabilityAuthority": CapabilityAuthority, "mr": mr, "Reason": Reason, "json": json,
          "collections": collections}
    found = []
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names:
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), ns)
            found.append(node.name)
    missing = [n for n in names if n not in found]
    if missing:
        raise SystemExit(f"could not find {missing} in {path.name}")
    return {n: ns[n] for n in names}, hashlib.sha256(src.encode("utf-8")).hexdigest()[:16]


PIECES, TEST_FILE_DIGEST = load_harness_pieces()
InjectingAuthority = PIECES["InjectingAuthority"]
_chain_facts_of = PIECES["_chain_facts_of"]


def run_one(orch, registry, sid: str, endpoints, authority) -> dict:
    reseed(endpoints)
    orch.registry = registry
    captured: list = []

    class Recording(TraceContext):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            captured.append(self)

    if authority is not None:
        acc0 = authority.accepted
        log0 = len(authority.security_log.events())
        inj0 = getattr(authority, "injected", 0)
    original = mo.TraceContext
    mo.TraceContext = Recording
    t0 = time.perf_counter()
    try:
        r = orch.execute_scenario(sid)
    finally:
        mo.TraceContext = original
    wall_ms = (time.perf_counter() - t0) * 1000.0
    assert r.get("success"), r
    tc = captured[-1]
    cls = r["gnn_classification"]
    dicts = r["otel_spans"]
    spans = sorted((s for s in dicts if s.get("tool_name")), key=lambda s: s["call_sequence"])
    by_id = {s["span_id"]: s for s in dicts}
    rep = r["analyzer_report"]
    markers = [s for s in dicts if s["name"].startswith("gateway.")]
    row = {
        "verdict": cls.get("classification"),
        "risk": round(float(cls.get("risk_score", 0.0)), 6),
        "n_spans": len(spans),
        "n_spans_total_incl_root_and_markers": len(dicts),
        "n_hidden": sum(1 for s in spans if s["is_nested"]),
        "n_errors": sum(1 for s in spans if s.get("error")),
        "n_markers": len(markers),
        "marker_names": sorted({s["name"] for s in markers}),
        "calls": [(s["server_id"], s["tool_name"], bool(s["is_nested"]), s["nesting_depth"]) for s in spans],
        "parents": [(by_id.get(s["parent_span_id"]) or {}).get("tool_name", "") for s in spans],
        "features": json.dumps({k: v for k, v in r["features"].items() if not k.endswith("_ms")},
                               sort_keys=True, default=str),
        "anomaly": json.dumps(r["anomaly_indicators"], sort_keys=True, default=str),
        "analyzer": json.dumps([(a["server_id"], a["classification"], a["checks"])
                                for a in rep["agent_reports"]], sort_keys=True, default=str),
        "analyzer_tool_spans": rep["otel_provenance"]["tool_spans_analyzed"],
        "flow_facts": _chain_facts_of(tc, dicts),
        "wall_ms": round(wall_ms, 2),
    }
    if authority is not None:
        mine = [a for a in authority.audit if a["trace"] == tc.trace_id]
        events = authority.security_log.events()[log0:]
        row["delegations_accepted_by_endpoint"] = len(mine)
        row["delegations_accepted_counter_delta"] = authority.accepted - acc0
        row["hidden_calls_without_a_right"] = row["n_hidden"] - len(mine)
        row["accepted_by_origin_host"] = dict(collections.Counter(a["holder"] for a in mine))
        row["accepted_calls"] = [[a["holder"], a["callee"], a["tool"], a["depth"]] for a in mine]
        row["deepest_accepted_delegation"] = max((a["depth"] for a in mine), default=0)
        row["delegations_refused_in_log"] = len(events)
        row["refusal_reasons"] = dict(collections.Counter(e["reason"] for e in events))
        row["refusals_injected_by_harness"] = getattr(authority, "injected", 0) - inj0
    return row


def run_setup(name: str, ids: list, registry, endpoints, authority) -> dict:
    orch = mo.MCPOrchestrator()
    rows = {}
    t0 = time.perf_counter()
    for sid in ids:
        rows[sid] = run_one(orch, registry, sid, endpoints, authority)
    print(f"    {name:<16} {len(ids)} chains in {time.perf_counter() - t0:6.1f} s", flush=True)
    return rows


def totals_of(rows: dict, remote: bool) -> dict:
    t = {"chains": len(rows),
         "spans_with_a_tool_name": sum(r["n_spans"] for r in rows.values()),
         "spans_total_incl_root_and_markers": sum(r["n_spans_total_incl_root_and_markers"] for r in rows.values()),
         "hidden_calls": sum(r["n_hidden"] for r in rows.values()),
         "calls_with_error_flag": sum(r["n_errors"] for r in rows.values()),
         "marker_spans": sum(r["n_markers"] for r in rows.values()),
         "chains_with_at_least_one_hidden_call": sum(1 for r in rows.values() if r["n_hidden"] > 0),
         "chains_with_at_least_one_marker": sum(1 for r in rows.values() if r["n_markers"] > 0),
         "verdicts": dict(collections.Counter(r["verdict"] for r in rows.values())),
         "wall_ms_sum": round(sum(r["wall_ms"] for r in rows.values()), 1)}
    if remote:
        reasons = collections.Counter()
        origin = collections.Counter()
        for r in rows.values():
            reasons.update(r["refusal_reasons"])
            origin.update(r["accepted_by_origin_host"])
        t.update({
            "hidden_calls_accepted_by_the_endpoint": sum(r["delegations_accepted_by_endpoint"] for r in rows.values()),
            "hidden_calls_without_a_right": sum(r["hidden_calls_without_a_right"] for r in rows.values()),
            "accepted_counter_delta_sum": sum(r["delegations_accepted_counter_delta"] for r in rows.values()),
            "delegations_refused_in_log": sum(r["delegations_refused_in_log"] for r in rows.values()),
            "refusal_reasons": dict(reasons),
            "refusals_injected_by_harness": sum(r["refusals_injected_by_harness"] for r in rows.values()),
            "accepted_by_origin_host": dict(origin),
            "deepest_accepted_delegation": max((r["deepest_accepted_delegation"] for r in rows.values()), default=0),
        })
    return t


def compare(rows: dict, ref: dict) -> dict:
    n = len(rows)
    per_key = {k: sum(1 for s in rows if rows[s][k] == ref[s][k]) for k in COMPARE_KEYS}
    mism = {s: [k for k in COMPARE_KEYS if rows[s][k] != ref[s][k]] for s in rows
            if any(rows[s][k] != ref[s][k] for k in COMPARE_KEYS)}
    same_hidden = sum(1 for s in rows if rows[s]["n_hidden"] == ref[s]["n_hidden"])
    same_spans = sum(1 for s in rows if rows[s]["n_spans"] == ref[s]["n_spans"])
    return {**{f"{k}_same": f"{v}/{n}" for k, v in per_key.items()},
            "everything_same": f"{n - len(mism)}/{n}",
            "hidden_call_count_same": f"{same_hidden}/{n}",
            "span_count_same": f"{same_spans}/{n}",
            "chains_that_differ": mism}
