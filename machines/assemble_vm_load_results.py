from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import json
import re
from pathlib import Path

import numpy as np

QUIET_LOAD = 0.35


def parse_loadavg(path: Path) -> dict:
    out = {}
    if not path.exists():
        return out
    for line in path.read_text().splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if m:
            out[m.group(1)] = [float(m.group(2)), float(m.group(3)), float(m.group(4))]
    return out


def parse_cpu(path: Path) -> dict:
    out = {}
    if not path.exists():
        return out
    for line in path.read_text().splitlines():
        p = line.split()
        if len(p) == 4:
            out[f"{p[0]}:{p[2]}"] = int(p[3])
    return out


def spread(vals: list) -> dict:
    v = [x for x in vals if x is not None]
    if not v:
        return {"values": vals}
    a = np.asarray(v, dtype=float)
    med = float(np.median(a))
    return {"values": vals, "median": round(med, 3), "min": round(float(a.min()), 3), "max": round(float(a.max()), 3),
            "range_pct_of_median": round((float(a.max()) - float(a.min())) / med * 100, 1) if med else None}


def pooled(samples: list) -> dict:
    if not samples:
        return {"n": 0}
    a = np.asarray(samples, dtype=float)
    return {"n": int(a.size), "p50_ms": round(float(np.percentile(a, 50)), 3), "p95_ms": round(float(np.percentile(a, 95)), 3),
            "p99_ms": round(float(np.percentile(a, 99)), 3)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--batches", default="1,2,3,4,5")
    args = ap.parse_args()
    raw = Path(args.raw_dir)
    batches = [int(b) for b in args.batches.split(",")]

    runs, batch_meta, raw_all = [], [], collections.defaultdict(lambda: collections.defaultdict(list))
    for b in batches:
        d = json.loads((raw / f"load_b{b}.json").read_text())
        before = parse_loadavg(raw / f"load_b{b}_loadavg_before.txt")
        after = parse_loadavg(raw / f"load_b{b}_loadavg_after.txt")
        cpu_b, cpu_a = parse_cpu(raw / f"load_b{b}_hostcpu_before.txt"), parse_cpu(raw / f"load_b{b}_hostcpu_after.txt")
        t0 = dt.datetime.strptime(d["meta"]["started"], "%Y-%m-%dT%H:%M:%S%z")
        t1 = dt.datetime.strptime(d["meta"]["finished"], "%Y-%m-%dT%H:%M:%S%z")
        wall = (t1 - t0).total_seconds()
        host_cpu = {k: {"cpu_seconds": round((cpu_a[k] - cpu_b[k]) / 100.0, 1),
                        "average_cores_over_the_batch": round((cpu_a[k] - cpu_b[k]) / 100.0 / wall, 3)}
                    for k in sorted(cpu_a) if k in cpu_b}
        not_quiet_before = {ip: l for ip, l in before.items() if l[0] > QUIET_LOAD}
        qw = raw / f"load_b{b}_quietwait.txt"
        batch_meta.append({
            "batch": b, "seed": d["meta"]["seed"], "started": d["meta"]["started"], "finished": d["meta"]["finished"],
            "wall_s": round(wall, 1), "cell_order": d["meta"]["cell_order"],
            "loadavg_all_machines_before_batch": before, "loadavg_all_machines_after_batch": after,
            "machines_with_1min_load_above_%.2f_before_batch" % QUIET_LOAD: not_quiet_before,
            "quiet_wait_note": qw.read_text().strip() if qw.exists() else
            "batch 1 was started right after the machines were checked; no waiting loop",
            "gateway_loadavg_inside_process_at_start": d["meta"]["loadavg_at_start"],
            "server_process_cpu_during_batch": host_cpu,
            "authority_totals": d["meta"]["authority_totals"], "source_digests": d["meta"]["source_digests"]})
        for c in d["cells"]:
            c = dict(c)
            c["batch"] = b
            runs.append(c)
        with gzip.open(raw / f"load_b{b}.json.raw.json.gz", "rt", encoding="utf-8") as fh:
            rs = json.load(fh)
        for key, v in rs.items():
            for name, arr in v.items():
                raw_all[key][name] += arr
    first = json.loads((raw / f"load_b{batches[0]}.json").read_text())["meta"]

    groups = collections.defaultdict(list)
    for r in runs:
        groups[(r["placement"], r["workload"], r["clients"])].append(r)

    summary = {}
    for (placement, workload, n), rs in sorted(groups.items()):
        rs = sorted(rs, key=lambda r: r["batch"])
        key = f"{placement}|{workload}|{n}"
        g = lambda f: [f(r) for r in rs]
        s = {
            "runs": len(rs), "batches": g(lambda r: r["batch"]),
            "calls_per_s": spread(g(lambda r: r["calls"]["per_s"])),
            "calls_incl_hidden_per_s": spread(g(lambda r: r["calls_incl_hidden_per_s"])),
            "call_p50_ms": spread(g(lambda r: r["calls"].get("p50_ms"))),
            "call_p95_ms": spread(g(lambda r: r["calls"].get("p95_ms"))),
            "call_p99_ms": spread(g(lambda r: r["calls"].get("p99_ms"))),
            "chain_total_p50_ms": spread(g(lambda r: r["chains"]["total_ms"].get("p50_ms"))),
            "chain_total_p99_ms": spread(g(lambda r: r["chains"]["total_ms"].get("p99_ms"))),
            "gateway_process_cores": spread(g(lambda r: r["cpu"]["gateway_process_cores"])),
            "machine_busy_fraction": spread(g(lambda r: r["cpu"]["machine_busy_fraction"])),
            "calls_in_window_total": sum(r["calls"]["n"] for r in rs),
            "pooled_call_latency": pooled(raw_all[key]["call_ms"]),
            "pooled_chain_total_latency": pooled(raw_all[key]["chain_total_ms"]),
            "errors_all_runs": {
                "results_starting_with_Error": sum(r["errors"]["results_starting_with_Error"] for r in rs),
                "exceptions": sum(r["errors"]["exceptions"] for r in rs),
                "timeouts": sum(r["errors"]["timeouts"] for r in rs),
                "spans_with_error_flag": sum(r["errors"]["spans_with_error_flag"] for r in rs),
                "chains_with_unexpected_hidden_count": sum(r["errors"]["chains_with_unexpected_hidden_count"] for r in rs),
                "client_threads_still_running_after_join": sum(r["errors"]["client_threads_still_running_after_join"] for r in rs)},
        }
        if workload == "mixed":
            s.update({
                "hidden_calls_per_s": spread(g(lambda r: r["hidden_calls"]["per_s"])),
                "hidden_p50_ms": spread(g(lambda r: r["hidden_calls"].get("p50_ms"))),
                "hidden_p95_ms": spread(g(lambda r: r["hidden_calls"].get("p95_ms"))),
                "hidden_p99_ms": spread(g(lambda r: r["hidden_calls"].get("p99_ms"))),
                "hidden_calls_in_window_total": sum(r["hidden_calls"]["n"] for r in rs),
                "pooled_hidden_call_latency": pooled(raw_all[key]["hidden_ms"]),
                "rogue_call_p50_ms": spread(g(lambda r: r["rogue_calls_incl_their_hidden_calls"].get("p50_ms"))),
                "rogue_call_p99_ms": spread(g(lambda r: r["rogue_calls_incl_their_hidden_calls"].get("p99_ms"))),
                "pooled_rogue_call_latency": pooled(raw_all[key]["rogue_call_ms"])})
        if placement == "distributed":
            s["delegation_all_runs"] = {
                "accepted_by_the_endpoint": sum(r["delegation"]["accepted_by_the_endpoint"] for r in rs),
                "hidden_calls_in_all_chains": sum(r["delegation"]["hidden_calls_in_all_chains_of_the_cell"] for r in rs),
                "refused": sum(r["delegation"]["refused"] for r in rs),
                "runs_where_accepted_equals_hidden": f"{sum(1 for r in rs if r['delegation']['accepted_equals_hidden'])}/{len(rs)}"}
        summary[key] = s

    pairs = collections.defaultdict(collections.Counter)
    for r in runs:
        for kind, v in r["verdicts_by_chain_kind"].items():
            for p, n in v["verdict_risk_pairs"].items():
                pairs[kind][p] += n
    checks = {
        "runs": len(runs),
        "verdict_and_risk_pairs_by_chain_kind_over_all_runs": {k: dict(v) for k, v in pairs.items()},
        "every_chain_kind_has_one_verdict_and_risk": all(len(v) == 1 for v in pairs.values()),
        "total_results_starting_with_Error": sum(r["errors"]["results_starting_with_Error"] for r in runs),
        "total_exceptions": sum(r["errors"]["exceptions"] for r in runs),
        "total_timeouts": sum(r["errors"]["timeouts"] for r in runs),
        "total_spans_with_error_flag": sum(r["errors"]["spans_with_error_flag"] for r in runs),
        "total_chains_with_unexpected_hidden_count": sum(r["errors"]["chains_with_unexpected_hidden_count"] for r in runs),
        "distributed_runs_where_accepted_equals_hidden": f"{sum(1 for r in runs if r['delegation']['accepted_equals_hidden'])}/{sum(1 for r in runs if r['placement'] == 'distributed')}",
        "delegations_refused_in_all_runs": sum(r["delegation"]["refused"] for r in runs),
        "max_tcp_time_wait_seen": max((r["sockets"]["tcp_tw_after"] or 0) for r in runs),
        "max_open_fds_seen": max(r["sockets"]["open_fds_after"] for r in runs),
        "client_threads_stuck_after_join": sum(r["errors"]["client_threads_still_running_after_join"] for r in runs),
    }
    out = {
        "meta": {**{k: first[k] for k in ("what", "gateway_host", "platform", "python", "vcpus", "remote_map", "duration_s",
                                           "warmup_s", "cooldown_s", "host_auth", "mixes",
                                           "clients_are_threads_of_the_gateway_process", "language_model_calls",
                                           "master_key_recorded")},
                "batches": len(batches), "quiet_definition": "1-minute load average <= %.2f on every machine" % QUIET_LOAD,
                "note": ("every run of every cell is in `runs`; `summary` gives the spread over the batches and "
                         "percentiles pooled over all runs from the raw samples")},
        "batches": batch_meta, "checks": checks, "summary": summary, "runs": runs,
    }
    Path(args.out).write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"wrote {args.out}: {len(runs)} runs, {len(summary)} cells")


if __name__ == "__main__":
    main()
