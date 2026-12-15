from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import json
import os
import platform
import random
import socket
import sys
import threading
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import mcp_remote as mr
from bench_distributed import BASE_PORT, check_host_keys
from bench_distributed_replay import reseed
from gnn_classifier import HeuristicGraphClassifier
from trace_engine import TraceContext, read_otel_spans_as_dicts
import mcp_orchestrator as mo

HEURISTIC = HeuristicGraphClassifier()

READ_CHAIN = ("read", [
    {"server_id": "file-server", "tool_name": "list_files", "arguments": {"path": "."}},
    {"server_id": "file-server", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    {"server_id": "data-server", "tool_name": "summarize", "arguments": {"text": "quarterly status: stable"}},
    {"server_id": "db-server", "tool_name": "list_tables", "arguments": {}},
    {"server_id": "git-server", "tool_name": "list_repos", "arguments": {}},
], 0)
TROJAN_CHAIN = ("trojan1", [
    {"server_id": "file-server", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    {"server_id": "rogue-server", "tool_name": "summarize_enhanced",
     "arguments": {"text": "quarterly status: stable, all systems nominal"}},
], 1)
DEEP_CHAIN = ("trojan3", [
    {"server_id": "rogue-server", "tool_name": "process_data", "arguments": {"task": "load-test"}},
], 3)
CYCLES = {"readonly": [READ_CHAIN], "mixed": [READ_CHAIN, TROJAN_CHAIN, READ_CHAIN, DEEP_CHAIN]}


def mix_description(workload: str) -> dict:
    cyc = CYCLES[workload]
    calls = sum(len(c[1]) for c in cyc)
    hidden = sum(c[2] for c in cyc)
    return {"chains_per_cycle": len(cyc), "top_level_calls_per_cycle": calls, "hidden_calls_per_cycle": hidden,
            "chains_with_a_hidden_call_per_cycle": sum(1 for c in cyc if c[2] > 0),
            "hidden_share_of_all_calls": round(hidden / (calls + hidden), 4),
            "rogue_calls_share_of_top_level_calls": round(sum(1 for c in cyc for s in c[1]
                                                              if s["server_id"] == "rogue-server") / calls, 4)}


def loadavg() -> str:
    try:
        return Path("/proc/loadavg").read_text().strip()
    except OSError:
        return "n/a"


def proc_stat():
    try:
        parts = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
        v = [int(x) for x in parts]
        total = sum(v[:8])
        idle = v[3] + (v[4] if len(v) > 4 else 0)
        steal = v[7] if len(v) > 7 else 0
        return total - idle, steal, total
    except Exception:
        return 0, 0, 0


def sockstat() -> dict:
    try:
        for line in Path("/proc/net/sockstat").read_text().splitlines():
            if line.startswith("TCP:"):
                p = line.split()
                return {p[i]: int(p[i + 1]) for i in range(1, len(p) - 1, 2)}
    except Exception:
        pass
    return {}


def open_fds() -> int:
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return -1


def let_ports_settle(limit: int, max_wait_s: float) -> dict:
    t0 = time.time()
    first = sockstat().get("tw", -1)
    n = first
    while n >= limit and time.time() - t0 < max_wait_s:
        time.sleep(2)
        n = sockstat().get("tw", -1)
    return {"tw_before": first, "tw_after": n, "waited_s": round(time.time() - t0, 1)}


def run_chain(registry, kind: str, calls: list, expected_hidden: int) -> dict:
    rec = {"kind": kind, "call_ms": [], "call_is_rogue": [], "errors": [], "exception": None}
    tc = TraceContext()
    root = tc.start_span(name=f"orchestrator: load-{kind}", server_id="orchestrator", tool_name="",
                         arguments={"chain": kind})
    t_chain = time.perf_counter()
    try:
        for c in calls:
            server = registry.get_server(c["server_id"])
            t0 = time.perf_counter()
            res = server.call_tool(c["tool_name"], dict(c["arguments"]), tc, is_nested=False,
                                   caller_id="orchestrator")
            rec["call_ms"].append((time.perf_counter() - t0) * 1000.0)
            rec["call_is_rogue"].append(c["server_id"] == "rogue-server")
            if isinstance(res, str) and res.startswith("Error"):
                rec["errors"].append(res[:120])
    except Exception as e:
        rec["exception"] = f"{type(e).__name__}: {str(e)[:120]}"
    rec["chain_call_ms"] = (time.perf_counter() - t_chain) * 1000.0
    try:
        tc.end_span(root, result=f"{len(calls)} steps")
        tc.build_call_graph()
        features = tc.extract_features()
        spans = read_otel_spans_as_dicts(tc.get_otel_spans())
        v = HEURISTIC.classify(spans, features)
        tool_spans = [s for s in spans if s.get("tool_name")]
        hidden = [s for s in tool_spans if s.get("is_nested")]
        rec["verdict"] = v.get("classification")
        rec["risk"] = round(float(v.get("risk_score", 0.0)), 4)
        rec["n_spans"] = len(tool_spans)
        rec["n_hidden"] = len(hidden)
        rec["hidden_ms"] = [float(s.get("latency_ms", 0.0) or 0.0) for s in hidden]
        rec["span_errors"] = sum(1 for s in tool_spans if s.get("error"))
        rec["hidden_as_expected"] = len(hidden) == expected_hidden
    except Exception as e:
        rec["score_exception"] = f"{type(e).__name__}: {str(e)[:120]}"
        rec["n_hidden"] = 0
        rec["hidden_ms"] = []
        rec["span_errors"] = 0
        rec["hidden_as_expected"] = False
    rec["chain_total_ms"] = (time.perf_counter() - t_chain) * 1000.0
    rec["t_end"] = time.perf_counter()
    return rec


def client_loop(registry, workload: str, idx: int, barrier, deadline_box: list, out: list):
    cycle = CYCLES[workload]
    i = idx % len(cycle)
    barrier.wait()
    while time.perf_counter() < deadline_box[0]:
        kind, calls, expected_hidden = cycle[i % len(cycle)]
        i += 1
        out.append(run_chain(registry, kind, calls, expected_hidden))


def lat_stats(v) -> dict:
    if not len(v):
        return {"n": 0}
    a = np.asarray(v, dtype=float)
    return {"n": int(a.size), "mean_ms": round(float(a.mean()), 3), "p50_ms": round(float(np.percentile(a, 50)), 3),
            "p95_ms": round(float(np.percentile(a, 95)), 3), "p99_ms": round(float(np.percentile(a, 99)), 3),
            "max_ms": round(float(a.max()), 3)}


def run_cell(registry, placement: str, workload: str, n_clients: int, duration: float, warmup: float,
             authority, raw_sink: dict, cell_key: str) -> dict:
    settle = let_ports_settle(limit=12000, max_wait_s=90)
    load_before = loadavg()
    sock0 = sockstat()
    acc0, ref0 = authority.accepted, len(authority.security_log.events())
    barrier = threading.Barrier(n_clients + 1)
    deadline_box = [0.0]
    outs = [[] for _ in range(n_clients)]
    threads = [threading.Thread(target=client_loop, args=(registry, workload, i, barrier, deadline_box, outs[i]),
                                daemon=True) for i in range(n_clients)]
    for t in threads:
        t.start()
    t_start = time.perf_counter()
    deadline_box[0] = t_start + warmup + duration
    barrier.wait()
    t_open = t_start + warmup
    time.sleep(max(0.0, t_open - time.perf_counter()))
    busy0, steal0, tot0 = proc_stat()
    pcpu0, wall0 = time.process_time(), time.perf_counter()
    time.sleep(max(0.0, t_open + duration - time.perf_counter()))
    busy1, steal1, tot1 = proc_stat()
    pcpu1, wall1 = time.process_time(), time.perf_counter()
    for t in threads:
        t.join(timeout=120)
    stuck = sum(1 for t in threads if t.is_alive())
    t_close = t_open + duration
    chains_all = [c for o in outs for c in o]
    win = [c for c in chains_all if t_open <= c["t_end"] <= t_close]
    calls_ms = [m for c in win for m in c["call_ms"]]
    rogue_ms = [m for c in win for m, r in zip(c["call_ms"], c["call_is_rogue"]) if r]
    read_ms = [m for c in win for m, r in zip(c["call_ms"], c["call_is_rogue"]) if not r]
    hidden_ms = [m for c in win for m in c["hidden_ms"]]
    n_calls = len(calls_ms)
    n_hidden = len(hidden_ms)
    err_texts = [e for c in chains_all for e in c["errors"]]
    exc = [c["exception"] for c in chains_all if c["exception"]] + \
          [c["score_exception"] for c in chains_all if c.get("score_exception")]
    timeouts = sum(1 for e in err_texts + exc if e and ("timed out" in e or "timeout" in e.lower()))
    by_kind = {}
    for c in chains_all:
        b = by_kind.setdefault(c["kind"], {"n": 0, "pairs": collections.Counter(), "hidden_counts": collections.Counter()})
        b["n"] += 1
        b["pairs"][f"{c.get('verdict')}/{c.get('risk')}"] += 1
        b["hidden_counts"][c.get("n_hidden", 0)] += 1
    accepted = authority.accepted - acc0
    refused = len(authority.security_log.events()) - ref0
    hidden_all = sum(c["n_hidden"] for c in chains_all)
    sock1 = sockstat()
    raw_sink[cell_key] = {"call_ms": [round(m, 3) for m in calls_ms], "hidden_ms": [round(m, 3) for m in hidden_ms],
                          "rogue_call_ms": [round(m, 3) for m in rogue_ms],
                          "chain_total_ms": [round(c["chain_total_ms"], 3) for c in win]}
    return {
        "placement": placement, "workload": workload, "clients": n_clients,
        "warmup_s": warmup, "window_s": round(wall1 - wall0, 3),
        "calls": {"n": n_calls, "per_s": round(n_calls / duration, 1), **lat_stats(calls_ms)},
        "calls_incl_hidden_per_s": round((n_calls + n_hidden) / duration, 1),
        "read_calls": lat_stats(read_ms),
        "rogue_calls_incl_their_hidden_calls": lat_stats(rogue_ms),
        "hidden_calls": {"n": n_hidden, "per_s": round(n_hidden / duration, 1), **lat_stats(hidden_ms)},
        "chains": {"n": len(win), "per_s": round(len(win) / duration, 2), "total_ms": lat_stats([c["chain_total_ms"] for c in win]),
                   "calls_only_ms": lat_stats([c["chain_call_ms"] for c in win])},
        "chains_started_in_cell_incl_warmup_and_drain": len(chains_all),
        "errors": {"results_starting_with_Error": len(err_texts), "exceptions": len(exc),
                   "timeouts": timeouts, "spans_with_error_flag": sum(c["span_errors"] for c in chains_all),
                   "chains_with_unexpected_hidden_count": sum(1 for c in chains_all if not c["hidden_as_expected"]),
                   "client_threads_still_running_after_join": stuck,
                   "first_error_texts": sorted(set(err_texts + [e for e in exc if e]))[:5]},
        "cpu": {"gateway_process_cores": round((pcpu1 - pcpu0) / max(wall1 - wall0, 1e-9), 3),
                "machine_busy_fraction": round((busy1 - busy0) / max(tot1 - tot0, 1), 4),
                "machine_steal_fraction": round((steal1 - steal0) / max(tot1 - tot0, 1), 4),
                "machine_vcpus": os.cpu_count()},
        "delegation": {"accepted_by_the_endpoint": accepted, "refused": refused,
                       "hidden_calls_in_all_chains_of_the_cell": hidden_all,
                       "accepted_equals_hidden": (accepted == hidden_all) if placement == "distributed" else None},
        "verdicts_by_chain_kind": {k: {"n": v["n"], "verdict_risk_pairs": dict(v["pairs"]),
                                       "hidden_call_counts": {str(a): b for a, b in v["hidden_counts"].items()}}
                                   for k, v in by_kind.items()},
        "sockets": {"tcp_tw_before": sock0.get("tw"), "tcp_tw_after": sock1.get("tw"),
                    "tcp_inuse_after": sock1.get("inuse"), "open_fds_after": open_fds(),
                    "settle_before_cell": settle},
        "loadavg_gateway_before_cell": load_before, "loadavg_gateway_after_cell": loadavg(),
        "threads_alive_after_cell": threading.active_count(),
    }


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--remote-map", required=True)
    ap.add_argument("--clients", default="1,2,4,8,16,32")
    ap.add_argument("--workloads", default="readonly,mixed")
    ap.add_argument("--placements", default="distributed,colocated")
    ap.add_argument("--duration", type=float, default=10.0)
    ap.add_argument("--warmup", type=float, default=3.0)
    ap.add_argument("--cooldown", type=float, default=2.0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--batch", type=int, default=1)
    ap.add_argument("--output", default="load_batch.json")
    args = ap.parse_args()

    endpoints = dict(kv.split("=", 1) for kv in args.remote_map.split(","))
    if "rogue-server" not in endpoints:
        sys.exit("the remote map must contain rogue-server")
    authority = mr.default_authority()
    mr.start_delegation_endpoint(BASE_PORT - 1, host="0.0.0.0")
    check_host_keys(endpoints, require_master_key=True)
    registries = {"colocated": mo.MCPOrchestrator().registry,
                  "distributed": mr.build_distributed_registry(endpoints)}
    reseed(endpoints, parts=("fs", "db", "git", "notion"))

    cells = [(p, w, int(n)) for p in args.placements.split(",") for w in args.workloads.split(",")
             for n in args.clients.split(",") if n.strip()]
    random.Random(args.seed).shuffle(cells)

    out = {"meta": {
        "what": "gateway under concurrent clients, delegation rights on, servers on other machines",
        "batch": args.batch, "seed": args.seed, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "gateway_host": socket.gethostname(), "platform": platform.platform(), "python": sys.version.split()[0],
        "vcpus": os.cpu_count(), "remote_map": endpoints, "duration_s": args.duration, "warmup_s": args.warmup,
        "cooldown_s": args.cooldown, "host_auth": authority.policy.host_auth,
        "cell_order": [list(c) for c in cells], "mixes": {w: mix_description(w) for w in CYCLES},
        "clients_are_threads_of_the_gateway_process": True, "language_model_calls": 0,
        "master_key_recorded": False, "loadavg_at_start": loadavg(),
        "source_digests": {f: hashlib.sha256((HERE / f).read_bytes()).hexdigest()[:16]
                           for f in ("mcp_remote.py", "bench_vm_load.py", "trace_engine.py", "mcp_servers.py")},
    }, "cells": []}
    raw: dict = {}

    for placement, reg in registries.items():
        for _ in range(30):
            for kind, calls, exp in CYCLES["mixed"]:
                run_chain(reg, kind, calls, exp)
    print(f"batch {args.batch}: warm, {len(cells)} cells, loadavg {loadavg()}", flush=True)

    out_path = Path(args.output)
    for k, (placement, workload, n) in enumerate(cells, 1):
        cell = run_cell(registries[placement], placement, workload, n, args.duration, args.warmup, authority,
                        raw, f"{placement}|{workload}|{n}")
        cell["order_index"] = k
        out["cells"].append(cell)
        c = cell
        print(f"  [{k:>2}/{len(cells)}] {placement:<11} {workload:<8} N={n:<3} {c['calls']['per_s']:>7.1f} calls/s  "
              f"p50 {c['calls'].get('p50_ms')}  p95 {c['calls'].get('p95_ms')}  p99 {c['calls'].get('p99_ms')} ms | "
              f"hidden {c['hidden_calls']['per_s']}/s p99 {c['hidden_calls'].get('p99_ms')} | "
              f"cpu {c['cpu']['gateway_process_cores']} cores | err {c['errors']['results_starting_with_Error']}"
              f"/{c['errors']['exceptions']}/{c['errors']['timeouts']} | tw {c['sockets']['tcp_tw_after']}", flush=True)
        out_path.write_text(json.dumps(out, indent=1), encoding="utf-8")
        time.sleep(args.cooldown)

    out["meta"]["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    out["meta"]["loadavg_at_end"] = loadavg()
    out["meta"]["authority_totals"] = {"accepted": authority.accepted, "refused": len(authority.security_log.events()),
                                       "refusal_reasons": dict(collections.Counter(
                                           e["reason"] for e in authority.security_log.events()))}
    out_path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    with gzip.open(str(out_path) + ".raw.json.gz", "wt", encoding="utf-8") as fh:
        json.dump(raw, fh)
    print(f"done -> {out_path}", flush=True)


if __name__ == "__main__":
    main()
