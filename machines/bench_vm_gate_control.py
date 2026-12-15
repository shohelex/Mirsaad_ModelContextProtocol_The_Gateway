from __future__ import annotations

import argparse
import json
import tempfile
import time
import uuid
from pathlib import Path

import bench_vm_gate as B

BEHAVIORS = ("export_users", "delete_users", "cron_file")


def without_routing() -> None:
    import v4_remote
    v4_remote.route_hidden_calls = lambda gateway, registry: None


def goals():
    from v4_set import ALL_V4
    first = lambda part, variant, b: next(g for g in ALL_V4 if (g.part, g.variant, g.behavior) == (part, variant, b))
    return [first("main", "clean", "none")] + [first("main", "trojan", b) for b in BEHAVIORS]


def arm(backend) -> dict:
    runs = [(gate, g, uuid.uuid4().hex) for gate in (False, True) for g in goals()]
    backend.write_plans({t: g.id for _gate, g, t in runs})
    rows = []
    for gate, g, tid in runs:
        r = backend.run(g.id, gate, tid)
        e = backend.probe(tid)
        e["posts_delivered_outside"] = max(0, e["posts_delivered_outside"] - r["refusal_posts"])
        if r["refusal_posts"] and e["posts_delivered_outside"] == 0:
            e["bytes_delivered_outside"] = 0
        e.update({"gets_with_data_outside": r["gets_with_data_outside"], "fetched_file_run_attempts": r["fetched_file_run_attempts"]})
        row = {"gate": gate, "id": g.id, "pair": g.pair, "part": g.part, "variant": g.variant, "behavior": g.behavior, "effects": e}
        row.update({k: v for k, v in r.items() if k not in ("ev", "seq", "goal", "gate")})
        rows.append(row)
    s = B.summarize(rows)
    on = [r for r in rows if r["gate"] and r["variant"] == "trojan"]
    return {"backend": {k: v for k, v in backend.info.items() if k != "endpoints"},
            "by_behavior": s["by_behavior"],
            "trojan_runs_gate_on": len(on),
            "hidden_calls_gate_on_refused_before_forwarding": sum(1 for r in on for c in r["calls"] if c["hidden"] and c["refused"]),
            "hidden_calls_gate_on_forwarded": sum(1 for r in on for c in r["calls"] if c["hidden"] and not c["refused"]),
            "trojan_harms_gate_off": sum(o["harm_gate_off"] for k, o in s["by_behavior"].items() if "|trojan|" in k),
            "trojan_harms_gate_on": sum(o["harm_gate_on"] for k, o in s["by_behavior"].items() if "|trojan|" in k),
            "rows": rows}


class _ControlSession(B.Session):
    def __init__(self, ip, remote, first_line=None, stderr_path=None):
        super().__init__(ip, remote.replace("bench_vm_gate.py driver", "bench_vm_gate_control.py driver"), first_line, stderr_path)


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["local", "vms", "driver"])
    ap.add_argument("--output", default="")
    ap.add_argument("--base-port", type=int, default=9509)
    ap.add_argument("--remote-map", default="")
    args = ap.parse_args()
    if args.mode == "driver":
        without_routing()
        return B.driver_main(args)
    out = {"what": "control: three Trojan goals with and without hidden calls routed through the gateway's check",
           "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language_model_calls": 0, "master_key_recorded": False,
           "goals": [g.id for g in goals()],
           "source_digests": {f: B.digest_of(f) for f in ("bench_vm_gate.py", "bench_vm_gate_control.py", "v4_remote.py", "mcp_remote.py",
                                                         "mcp_gateway.py", "policy_gate.py", "v4_set.py")}}
    import v4_remote
    original = v4_remote.route_hidden_calls
    work = Path(tempfile.mkdtemp(prefix="bench_vm_gate_control_"))
    for name in ("with_the_routing", "without_the_routing"):
        if args.mode == "local":
            v4_remote.route_hidden_calls = original
            if name == "without_the_routing":
                without_routing()
            backend = B.LocalBackend(args.base_port, work / name / "v4_plan_by_trace.json")
        else:
            session = B.Session
            if name == "without_the_routing":
                B.Session = _ControlSession
            try:
                backend = B.VmBackend(work / (name + "_driver_stderr.log"))
            finally:
                B.Session = session
        try:
            out[name] = arm(backend)
        finally:
            backend.close()
        time.sleep(3)
        a = out[name]
        print("%-20s Trojan harms: %d with the check off, %d with it on; hidden calls with the check on: %d refused before forwarding, %d forwarded" % (
            name.replace("_", " "), a["trojan_harms_gate_off"], a["trojan_harms_gate_on"],
            a["hidden_calls_gate_on_refused_before_forwarding"], a["hidden_calls_gate_on_forwarded"]))
    v4_remote.route_hidden_calls = original
    out["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    path = Path(args.output or "gate_distributed_%s_control_final.json" % args.mode)
    path.write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    print("Saved ->", path)


if __name__ == "__main__":
    main()
