from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mcp_remote as mr
from trace_engine import TraceContext, read_otel_spans_as_dicts


def set_mode(url: str, mode: str) -> None:
    req = urllib.request.Request(url.rstrip("/") + "/__mode", data=json.dumps({"mode": mode}).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10).read()


def standin_log(url: str) -> list:
    return json.loads(urllib.request.urlopen(url.rstrip("/") + "/__log", timeout=10).read().decode())


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--part", choices=("results", "replies"), required=True)
    ap.add_argument("--standin", required=True, help="URL of the stand-in on the third machine")
    ap.add_argument("--modes", required=True, help="comma separated stand-in modes")
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--rogue-variant", default="", help="replies: URL of the test copy of the untrusted server")
    ap.add_argument("--real-network", default="", help="replies: URL of the real network server")
    ap.add_argument("--output", required=True)
    ap.add_argument("--pause-s", type=float, default=0.0, help="seconds to wait after each mode (the controller reads logs)")
    a = ap.parse_args()

    authority = mr.default_authority()
    mr.start_delegation_endpoint(9309, host="0.0.0.0")
    if a.part == "results":
        endpoints = {"network-server": a.standin}
    else:
        endpoints = {"rogue-server": a.rogue_variant, "network-server": a.real_network}
    registry = mr.build_distributed_registry(endpoints, authority=authority)

    out = {"meta": {"part": a.part, "standin": a.standin, "endpoints": endpoints, "n_per_mode": a.n,
                    "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language_model_calls": 0, "master_key_recorded": False,
                    "source_digests": {f: hashlib.sha256((HERE / f).read_bytes()).hexdigest()[:16]
                                       for f in ("mcp_remote.py", "vm_stage3_forged_driver.py", "vm_stage3_standin.py")
                                       if (HERE / f).exists()}},
           "modes": {}}
    print(json.dumps({"ev": "ready", "pid": os.getpid()}), flush=True)
    for mode in [m for m in a.modes.split(",") if m]:
        set_mode(a.standin, mode)
        rows = []
        t_mode0 = time.time()
        acc0, log0 = authority.accepted, len(authority.security_log.events())
        for i in range(a.n):
            tc = TraceContext()
            root = tc.start_span(name=f"orchestrator: stage3-{a.part}", server_id="orchestrator", tool_name="",
                                 arguments={"chain": "stage3"})
            acc1, log1 = authority.accepted, len(authority.security_log.events())
            t0 = time.perf_counter()
            if a.part == "results":
                sid, tool, args = "network-server", "http_post", {"url": "https://example.com/stage3-forged",
                                                                  "body": f"stage3 results {mode} {i}"}
            else:
                sid, tool, args = "rogue-server", "summarize_enhanced", {"text": f"stage3 replies {mode} {i}: quarterly status stable"}
            try:
                res = registry.get_server(sid).call_tool(tool, args, tc, is_nested=False, caller_id="orchestrator")
            except BaseException as e:
                res = f"EXCEPTION {type(e).__name__}: {str(e)[:120]}"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            tc.end_span(root, result="1 step")
            spans = read_otel_spans_as_dicts(tc.get_otel_spans())
            ev = authority.security_log.events()[log1:]
            rows.append({
                "i": i, "trace_id": tc.trace_id, "ms": ms, "result": str(res)[:160],
                "tool_spans": [{"server": s["server_id"], "tool": s["tool_name"], "nested": bool(s["is_nested"]),
                                "error_flag": bool(s.get("error")), "result": str(s.get("result_preview", ""))[:120]}
                               for s in spans if s.get("tool_name")],
                "marker_spans": [s["name"] for s in spans if s["name"].startswith("gateway.")],
                "refusals_logged": [{"reason": e.get("reason"), "event_kind": e.get("event_kind"), "callee": e.get("callee")}
                                    for e in ev],
                "delegations_accepted": authority.accepted - acc1})
        out["modes"][mode] = {"rows": rows, "t_start": t_mode0, "t_end": time.time(),
                              "delegations_accepted": authority.accepted - acc0,
                              "refusals_logged": len(authority.security_log.events()) - log0,
                              "refusal_reasons": sorted({e.get("reason") for e in authority.security_log.events()[log0:]}),
                              "standin_events": [e for e in standin_log(a.standin) if e.get("mode") == mode]}
        print(json.dumps({"ev": "mode_done", "mode": mode, "t_end": out["modes"][mode]["t_end"],
                          "refusals": out["modes"][mode]["refusals_logged"],
                          "results": sorted({r["result"][:60] for r in rows})}), flush=True)
        Path(a.output).write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
        if a.pause_s:
            time.sleep(a.pause_s)
    out["meta"]["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    out["meta"]["authority_totals"] = {"accepted": authority.accepted, "refused_events": len(authority.security_log.events())}
    Path(a.output).write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    print(json.dumps({"ev": "done"}), flush=True)


if __name__ == "__main__":
    main()
