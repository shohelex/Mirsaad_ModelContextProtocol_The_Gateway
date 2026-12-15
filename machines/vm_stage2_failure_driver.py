from __future__ import annotations

import argparse
import hashlib
import os
import threading
import time

import vm_stage2_drv as D
import mcp_remote as mr
from trace_engine import TraceContext


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--remote-map", required=True)
    ap.add_argument("--role", default="gateway")
    ap.add_argument("--lazy", action="store_true",
                    help="start only the delegation endpoint; the host key check and the registry are made on "
                         "the 'build' command (for a restarted gateway while a host is still paused)")
    args = ap.parse_args()
    endpoints = dict(kv.split("=", 1) for kv in args.remote_map.split(","))
    if args.lazy:
        authority = mr.default_authority()
        mr.start_delegation_endpoint(D.GATEWAY_PORT, host="0.0.0.0")
        registry = None
    else:
        authority, registry = D.start_gateway(endpoints)
    rec = D.Recorder(authority)
    gate = D.Gate(registry) if registry is not None else None
    cr = D.CommandReader()
    base = {}
    inflight = {"thread": None}

    D.emit({"ev": "ready", "pid": os.getpid(), "role": args.role, "loadavg": D.loadavg(),
            "t": time.time(), "hosts": sorted(endpoints), "lazy": args.lazy,
            "source_digests": {f: hashlib.sha256((D.HERE / f).read_bytes()).hexdigest()[:16]
                               for f in ("mcp_remote.py", "vm_stage2_drv.py", "vm_stage2_failure_driver.py")}})

    def probe_all_caps(r):
        out = []
        for cap in r.get("_caps", []):
            p = D.probe_token(authority, cap.token, cap.trace, cap.holder)
            p["holder"] = cap.holder
            out.append(p)
        return out

    while True:
        cmd = cr.next()
        name = cmd.get("cmd")
        try:
            if name == "exit":
                D.emit({"ev": "bye"})
                os._exit(0)

            elif name == "build":
                t0 = time.time()
                from bench_distributed import check_host_keys
                check_host_keys(endpoints, require_master_key=True)
                registry = mr.build_distributed_registry(endpoints)
                gate = D.Gate(registry)
                D.emit({"ev": "built", "id": cmd.get("id"), "s": round(time.time() - t0, 2)})

            elif name == "status":
                D.emit({"ev": "status", "accepted": authority.accepted, "refused": len(authority.security_log.events()),
                        "active_caps": len(authority._active), "live_grants": authority.live_grants(),
                        "loadavg": D.loadavg(), "pid": os.getpid()})

            elif name == "baseline":
                kind = cmd.get("kind", "trojan1")
                rows = [D.scrub(D.run_chain(registry, authority, rec, kind, f"baseline-{i}")) for i in range(cmd.get("n", 5))]
                base[kind] = {"verdict": rows[-1]["verdict"], "risk": rows[-1]["risk"],
                              "n_hidden": rows[-1]["n_hidden_spans"], "accepted": rows[-1]["delegations_accepted"]}
                same = all((r["verdict"], r["risk"], r["n_hidden_spans"], r["delegations_accepted"]) ==
                           (base[kind]["verdict"], base[kind]["risk"], base[kind]["n_hidden"], base[kind]["accepted"]) for r in rows)
                D.emit({"ev": "baseline", "kind": kind, "base": base[kind], "all_equal": same,
                        "chain_ms": [r["chain_ms"] for r in rows], "sample": rows[-1]})

            elif name == "trial":
                tid = cmd["id"]
                kind = cmd.get("kind", "trojan1")
                cr.release.clear()
                gate_info = {}
                nft_log = []
                timers = []
                pb = cmd.get("partition_before")
                g = cmd.get("gate")

                def do_unblock_later(ip, L, t_block, tag):
                    time.sleep(max(0.0, t_block + L - time.time()))
                    r = D.nft("unblock", ip)
                    gate_info[f"{tag}_t_unblocked"] = r["t_end"]
                    nft_log.append(r)

                armed_nft = bool(pb) or bool(g and g.get("action") == "partition")
                if armed_nft:
                    nft_log.append(D.nft("arm", cmd.get("nft_arm_s", 120)))
                    if nft_log[-1]["rc"] != 0:
                        D.emit({"ev": "trial_done", "id": tid, "error": "nft arm failed", "nft": nft_log})
                        continue
                if g:
                    def hook(info, g=g):
                        gate_info["hit"] = info
                        if g["action"] == "wait":
                            D.emit({"ev": "gate", "id": tid, "info": info})
                            ok = cr.release.wait(timeout=g.get("max_wait_s", 60.0))
                            gate_info["released"] = ok
                            gate_info["t_released"] = time.time()
                        else:
                            r = D.nft("block", g["ip"])
                            nft_log.append(r)
                            gate_info["t_blocked"] = r["t_end"]
                            t = threading.Thread(target=do_unblock_later, args=(g["ip"], g["L"], r["t_end"], "gate"), daemon=True)
                            t.start()
                            timers.append(t)
                    gate.arm(g["server"], g.get("nth", 1), hook)
                if pb:
                    r = D.nft("block", pb["ip"])
                    nft_log.append(r)
                    gate_info["before_t_blocked"] = r["t_end"]
                    t = threading.Thread(target=do_unblock_later, args=(pb["ip"], pb["L"], r["t_end"], "before"), daemon=True)
                    t.start()
                    timers.append(t)
                    time.sleep(pb.get("lead_s", 0.5))
                r = D.run_chain(registry, authority, rec, kind, tid)
                gate.disarm()
                for t in timers:
                    t.join(timeout=120)
                if armed_nft:
                    nft_log.append(D.nft("disarm"))
                probes = probe_all_caps(r)
                gate_info["gate_fired"] = bool(gate.hits and gate.hits[-1].get("t"))
                rep = D.scrub(r)
                rep["t_gate_fired_rel_s"] = (round(gate_info["hit"]["t"] - r["t_start"], 3) if "hit" in gate_info else None)
                D.emit({"ev": "trial_done", "id": tid, "rec": rep, "probes": probes, "gate": gate_info,
                        "nft": [{"args": x["args"], "rc": x["rc"], "out": x["out"], "t_start": x["t_start"], "t_end": x["t_end"]} for x in nft_log],
                        "active_caps_after_probes": len(authority._active), "live_grants_after_probes": authority.live_grants()})

            elif name == "recovery":
                tid = cmd["id"]
                t0 = time.time()
                waited = {u: D.wait_health(u, cmd.get("max_s", 40.0)) for u in cmd.get("urls", [])}
                r = D.run_chain(registry, authority, rec, cmd.get("kind", "trojan1"), tid)
                D.emit({"ev": "recovery", "id": tid, "health_wait_s": waited, "rec": D.scrub(r),
                        "t_total_s": round(time.time() - t0, 2)})

            elif name == "capture":
                rec.captured.clear()
                rec.capture_on = True
                items = []
                try:
                    for i in range(cmd["n"]):
                        tc = TraceContext()
                        text = f"stage2 replay capture {cmd.get('tag', '')} {i} " + "x" * 16
                        res = registry.get_server(cmd["server"]).call_tool(
                            cmd["tool"], {"url": "https://example.com/stage2-capture", "body": text}, tc,
                            is_nested=False, caller_id="orchestrator")
                        n_before = len(items)
                        items.append({"i": i, "trace_id": tc.trace_id, "result": D._short(res, 100)})
                        time.sleep(0.05)
                finally:
                    rec.capture_on = False
                cap_list = list(rec.captured)
                for it, c in zip(items, cap_list):
                    it.update(c)
                D.emit({"ev": "captured", "id": cmd.get("id"), "items": items, "n_captured": len(cap_list)})

            elif name == "probe_host":
                D.emit({"ev": "probe_host", "id": cmd.get("id"), "sid": cmd["sid"],
                        "result": D.host_direct_probe(authority, cmd["sid"], cmd["url"])})

            elif name == "inflight_start":
                kind = cmd.get("kind", "trojan1")
                n0 = len(rec.caps)

                def chain_thread():
                    r = D.run_chain(registry, authority, rec, kind, cmd.get("id", "inflight"))
                    D.emit({"ev": "inflight_done", "rec": D.scrub(r)})
                th = threading.Thread(target=chain_thread, daemon=True)
                th.start()
                inflight["thread"] = th
                t0 = time.time()
                cap = None
                while time.time() - t0 < 20 and cap is None:
                    with rec.lock:
                        cands = [c for c in rec.caps[n0:] if c.holder == "rogue-server"]
                    cap = cands[0] if cands else None
                    time.sleep(0.01)
                if cap is None:
                    D.emit({"ev": "cap", "error": "no capability for the untrusted server was minted"})
                else:
                    gr = D.request_grant(authority, cap.token, cap.trace, cap.holder,
                                         [("network-server", "http_post")])
                    D.emit({"ev": "cap", "token": cap.token, "trace": cap.trace, "holder": cap.holder,
                            "cid_fp": mr._short(cap.token), "depth": cap.depth, "budget": cap.budget,
                            "active_in_authority": len(authority._active), "grant_request": gr,
                            "live_grants": authority.live_grants(), "t": time.time()})

            elif name == "report":
                ev = authority.security_log.events()
                D.emit({"ev": "report", "id": cmd.get("id"), "accepted": authority.accepted,
                        "refused": len(ev), "active_caps": len(authority._active),
                        "live_grants": authority.live_grants(), "audit_len": len(authority.audit),
                        "events": [{k: e.get(k) for k in ("reason", "event_kind", "presenter", "holder", "callee", "tool", "cap", "peer", "trace")}
                                   for e in ev[-int(cmd.get("last", 20)):]],
                        "t": time.time()})

            elif name == "probe":
                p = D.probe_token(authority, cmd["token"], cmd["trace"], cmd["holder"],
                                  callee=cmd.get("callee", "network-server"), tool=cmd.get("tool", "http_get"))
                D.emit({"ev": "probe", "id": cmd.get("id"), "result": p})

            else:
                D.emit({"ev": "unknown_command", "cmd": name})
        except Exception as e:
            import traceback
            D.emit({"ev": "driver_error", "cmd": name, "error": f"{type(e).__name__}: {e}"[:300],
                    "tb": traceback.format_exc()[-600:]})


if __name__ == "__main__":
    main()
