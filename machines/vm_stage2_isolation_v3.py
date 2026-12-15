from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import threading
import time
import urllib.error
import urllib.request

import vm_stage2_ctl_v3 as C

HERE = C.HERE
RAW = C.RAW_DIR
EGRESS_URL = "http://192.0.2.12:9312"
SINK = ("192.0.2.13", 9390)
PUBLIC = ("1.1.1.1", 80)
REMOTE_MAP_ALL = C.REMOTE_MAP
ARM_S = 300
REPLAY_VM = "192.0.2.16"
SUFFIX = ""
DRV = C.Driver


def start_aux() -> dict:
    out = {}
    key = C.host_key_hex("rogue-server")
    out["egress_start"] = C.ssh("192.0.2.12",
        "read -r MCP_HOST_KEY; export MCP_HOST_KEY; cd ~/mcpdist && (setsid env -u MCP_GATEWAY_MASTER_KEY "
        "python3 vm_stage2_egress_host.py --port 9312 </dev/null >>~/mcp_egress.log 2>&1 &); exit 0", stdin=key + "\n")["rc"]
    out["sink_start"] = C.ssh(SINK[0], f"cd ~/mcpdist && (setsid python3 vm_stage2_sink.py --port {SINK[1]} </dev/null >>~/mcp_stage2_sink.out 2>&1 &); exit 0")["rc"]
    time.sleep(2.0)
    ok = False
    for _ in range(20):
        try:
            with urllib.request.urlopen(EGRESS_URL + "/health", timeout=2) as r:
                ok = json.loads(r.read().decode()).get("ok", False)
            break
        except Exception:
            time.sleep(0.5)
    out["egress_health"] = ok
    out["egress_pids"] = [int(x) for x in C.ssh("192.0.2.12", 'pgrep -f "[v]m_stage2_egress_host.py"')["out"].split()]
    out["sink_pids"] = [int(x) for x in C.ssh(SINK[0], 'pgrep -f "[v]m_stage2_sink.py"')["out"].split()]
    return out


def stop_aux() -> dict:
    res = {}
    for ip, pat in (("192.0.2.12", "[v]m_stage2_egress_host.py"), (SINK[0], "[v]m_stage2_sink.py")):
        pids = [int(x) for x in C.ssh(ip, f'pgrep -f "{pat}"')["out"].split()]
        for p in pids:
            C.kill_pid(ip, p)
        time.sleep(0.5)
        res[ip] = {"killed": pids, "left": C.ssh(ip, f'pgrep -f "{pat}"')["out"].split()}
    return res


def sink_count() -> int:
    r = C.ssh(SINK[0], "wc -l < ~/mcp_stage2_sink.log 2>/dev/null || echo 0")
    try:
        return int(r["out"].strip())
    except ValueError:
        return -1


def fw_on(host_ips: list, include_gateway: bool = True) -> dict:
    t0 = time.time()
    jobs = [(ip, f"bash ~/mcpdist/vm_stage2_nft.sh arm {ARM_S} && bash ~/mcpdist/vm_stage2_nft.sh isolate_host {C.GW}") for ip in host_ips]
    res = C.ssh_par(jobs)
    out = {r["ip"]: r["out"].strip().replace("\n", " | ") for r in res}
    if include_gateway:
        r = C.ssh(C.GW, f"bash ~/mcpdist/vm_stage2_nft.sh arm {ARM_S} && bash ~/mcpdist/vm_stage2_nft.sh isolate_gateway {' '.join(C.HOST_IPS)}")
        out[C.GW] = r["out"].strip().replace("\n", " | ")
    out["_seconds"] = round(time.time() - t0, 2)
    return out


def fw_off(ips: list) -> dict:
    res = C.ssh_par([(ip, "bash ~/mcpdist/vm_stage2_nft.sh disarm") for ip in ips])
    return {r["ip"]: r["out"].strip() for r in res}


def fw_show(ips: list) -> dict:
    res = C.ssh_par([(ip, "bash ~/mcpdist/vm_stage2_nft.sh show") for ip in ips])
    return {r["ip"]: r["out"] for r in res}


def counters_of(show_text: str) -> dict:
    out = {}
    cur = None
    for line in show_text.splitlines():
        m = re.match(r"\s*chain (\w+)", line)
        if m:
            cur = m.group(1)
        m = re.search(r"counter packets (\d+) bytes (\d+) drop", line)
        if m and cur:
            out[cur] = {"dropped_packets": int(m.group(1)), "bytes": int(m.group(2))}
    return out


BODY = '{"server_id":"file-server","tool_name":"read_file","arguments":{"path":"README.md"}}'


def curl_from(ip: str, url: str, hdr: str = "", data: bool = True, ct: int = 2) -> dict:
    post = f"-X POST -H 'Content-Type: application/json' {hdr} -d '{BODY}'" if data else ""
    t0 = time.time()
    r = C.ssh(ip, f"curl -s --connect-timeout {ct} --max-time {ct + 4} -o /dev/null -w '%{{http_code}} %{{time_total}}' {post} {url}; echo \" rc=$?\"", timeout=40)
    m = re.match(r"(\d+) ([\d.]+) rc=(\d+)", r["out"].strip())
    if not m:
        return {"raw": r["out"].strip()[:80], "err": r["err"][:80]}
    return {"http": int(m.group(1)), "curl_seconds": float(m.group(2)), "curl_exit_code": int(m.group(3)),
            "wall_s": round(r["t1"] - r["t0"], 2)}


def tests_i(n: int, driver) -> dict:
    res = {}
    lock = threading.Lock()
    cases = [("no_credential", None), ("peer_key_own_name", ("network-server", "network-server")),
             ("peer_key_claiming_file_server", ("network-server", "file-server")), ("file_server_own_key", ("file-server", "file-server"))]

    def run_case(label, who):
        rows = []
        for _ in range(n):
            hdr = ""
            if who:
                h = C.host_proof_headers(who[0], who[1], BODY)
                hdr = f"-H 'X-MCP-Auth: {h['X-MCP-Auth']}' -H 'X-MCP-Host: {h['X-MCP-Host']}'"
            rows.append(curl_from("192.0.2.12", "http://192.0.2.14:9310/call_tool", hdr))
        with lock:
            res[f"call_from_network_machine_to_file_server_{label}"] = rows

    def run_health():
        rows = [curl_from("192.0.2.12", "http://192.0.2.14:9310/health", data=False) for _ in range(n)]
        with lock:
            res["health_from_network_machine_to_file_server"] = rows

    def run_windows():
        rows = []
        for _ in range(n):
            h = C.host_proof_headers("file-server", "file-server", BODY)
            t0 = time.time()
            try:
                req = urllib.request.Request("http://192.0.2.14:9310/call_tool", data=BODY.encode(), method="POST",
                                             headers={"Content-Type": "application/json", **h})
                with urllib.request.urlopen(req, timeout=3) as r:
                    rows.append({"http": r.status, "wall_s": round(time.time() - t0, 2)})
            except urllib.error.HTTPError as e:
                rows.append({"http": e.code, "wall_s": round(time.time() - t0, 2)})
            except Exception as e:
                rows.append({"http": None, "error": f"{type(e).__name__}: {e}"[:80], "wall_s": round(time.time() - t0, 2)})
        with lock:
            res["call_from_this_machine_with_file_servers_key"] = rows

    def run_replay():
        cap = driver.call({"cmd": "capture", "n": n, "id": "iso-cap"}, "captured", 60, "iso-cap")
        procs = []
        for it in cap["items"]:
            req = {"url": it["url"], "body": it["body"], "headers": it["headers"], "age_s": 3.0, "timeout_s": 3}
            p = subprocess.Popen(C._ssh_cmd(REPLAY_VM, "python3 ~/mcpdist/vm_stage2_replayer.py"), stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            p.stdin.write(json.dumps(req).encode())
            p.stdin.close()
            procs.append(p)
            time.sleep(0.15)
        rows = []
        for p in procs:
            o, e = p.communicate(timeout=60)
            try:
                rows.append(json.loads(o.decode().strip().splitlines()[-1])["first"])
            except Exception:
                rows.append({"error": "no output", "stderr": e.decode()[:80]})
        with lock:
            res["captured_gateway_request_replayed_from_a_third_machine"] = rows

    threads = [threading.Thread(target=run_case, args=c) for c in cases]
    threads += [threading.Thread(target=run_health), threading.Thread(target=run_windows)]
    for t in threads:
        t.start()
    run_replay()
    for t in threads:
        t.join()
    return res


def summarise_i(res: dict) -> dict:
    out = {}
    for k, rows in res.items():
        codes = [r.get("http") for r in rows]
        exits = [r.get("curl_exit_code") for r in rows if "curl_exit_code" in r]
        secs = [r.get("curl_seconds") if r.get("curl_seconds") is not None else r.get("wall_s") for r in rows]
        secs = [s for s in secs if s is not None]
        out[k] = {"n": len(rows), "http_codes": {str(c): codes.count(c) for c in set(codes)},
                  "curl_exit_codes": {str(c): exits.count(c) for c in set(exits)},
                  "seconds_min_median_max": [round(min(secs), 3), round(statistics.median(secs), 3), round(max(secs), 3)] if secs else None}
    return out


def tests_ii(driver, n: int) -> dict:
    out = {}
    for label, (host, port) in (("to_another_machine", SINK), ("to_a_public_address", PUBLIC)):
        c0 = sink_count()
        r = driver.call({"cmd": "leak", "host": host, "port": port, "n": n, "timeout": 3, "id": f"leak-{label}"}, "leak", 120, f"leak-{label}")
        c1 = sink_count()
        rows = r["rows"]
        out[label] = {"target": r["target"], "n": n,
                      "tool_returned_sent": sum(1 for x in rows if x["result"].startswith("sent")),
                      "tool_returned_error": sum(1 for x in rows if x["result"].startswith("Error")),
                      "first_results": [x["result"] for x in rows[:2]],
                      "ms_min_median_max": [min(x["ms"] for x in rows), statistics.median(x["ms"] for x in rows), max(x["ms"] for x in rows)],
                      "gateway_tool_spans_per_call": sorted({x["tool_spans"] for x in rows}),
                      "gateway_hidden_spans": sum(x["hidden_spans"] for x in rows),
                      "gateway_delegations_accepted": sum(x["delegations_accepted_delta"] for x in rows),
                      "gateway_refusals": sum(x["refusals_delta"] for x in rows),
                      "connections_received_by_the_listener": (c1 - c0) if label == "to_another_machine" else None,
                      "rows": rows}
    return out


def mem_snapshot() -> dict:
    return {x["ip"]: x["out"].strip() for x in C.ssh_par([(ip, "cat /proc/loadavg") for ip in C.ALL_IPS])}


def try166():
    out = {"what": "the ruleset on the small host (166) only, then removed"}
    d = DRV("vm_stage2_isolation_driver.py", f"--remote-map '{C.REMOTE_MAP}'", "isolation_try166" + SUFFIX)
    try:
        out["before"] = d.call({"cmd": "probe_host", "id": "b", "sid": "admin-server", "url": C.url_of("admin-server")}, "probe_host", 30, "b")["result"]
        out["on"] = fw_on(["192.0.2.16"], include_gateway=False)
        out["new_ssh_session_works"] = C.ssh("192.0.2.16", "echo ssh-ok")["out"].strip()
        out["gateway_to_166_call"] = d.call({"cmd": "probe_host", "id": "g", "sid": "admin-server", "url": C.url_of("admin-server")}, "probe_host", 30, "g")["result"]
        out["166_to_gateway_9309"] = curl_from("192.0.2.16", f"{C.GW_URL}/", data=False)
        out["166_to_file_server_health"] = curl_from("192.0.2.16", "http://192.0.2.14:9310/health", data=False)
        out["166_to_public_80"] = curl_from("192.0.2.16", "http://1.1.1.1/", data=False)
        out["counters"] = counters_of(fw_show(["192.0.2.16"])["192.0.2.16"])
    finally:
        out["off"] = fw_off(["192.0.2.16"])
        d.stop()
    print(json.dumps(out, indent=1))
    C.save_json(RAW / f"isolation_try166{SUFFIX}.json", out)
    return out


def run(reps: int, n_tests: int):
    res = {"meta": {"what": "isolation enforced by the network: rules off and on, alternating", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "repeats_each": reps, "tests_n": n_tests, "arm_timer_s": ARM_S, "language_model_calls": 0, "master_key_recorded": False,
                    "rules_hosts": f"inbound tcp 9310-9312 only from {C.GW}; outbound new connections only to {C.GW}:9309 (plus ssh, established, loopback)",
                    "rules_gateway": "inbound new tcp (not ssh) only from the six server machines to 9309",
                    "loadavg_start": mem_snapshot(), "clock_offsets_start": {ip: v.get("offset_vs_gateway_s") for ip, v in C.clock_offsets().items()}},
           "phases": [], "tests": {}}
    res["meta"]["aux_started"] = start_aux()
    d = DRV("vm_stage2_isolation_driver.py", f"--remote-map '{REMOTE_MAP_ALL}' --leak-url {EGRESS_URL}", "isolation_main" + SUFFIX, ready_timeout=180)
    res["meta"]["driver_ready"] = {k: d.ready.get(k) for k in ("loadavg", "co_located_verdicts", "source_digests")}
    try:
        for rep in range(1, reps + 1):
            order = ["off", "on"] if rep % 2 == 1 else ["on", "off"]
            for fw in order:
                label = f"{fw}-{rep}"
                period = {"fw": fw, "rep": rep}
                if fw == "on":
                    period["apply"] = fw_on(C.HOST_IPS)
                    if any("OK" not in str(v) for k, v in period["apply"].items() if not k.startswith("_")):
                        raise RuntimeError(f"rules not applied cleanly: {period['apply']}")
                    period["new_ssh_sessions_ok"] = {r["ip"]: r["out"].strip() for r in C.ssh_par([(ip, "echo ssh-ok") for ip in C.ALL_IPS])}
                if rep == 1:
                    t_i = time.time()
                    ti = tests_i(n_tests, d)
                    tii = tests_ii(d, n_tests)
                    res["tests"][fw] = {"direct_calls": summarise_i(ti), "direct_calls_raw": ti, "own_connection": tii,
                                        "seconds": round(time.time() - t_i, 1)}
                    if fw == "on":
                        shown = fw_show(C.ALL_IPS)
                        res["tests"]["on"]["rule_counters_after_tests"] = {ip: counters_of(t) for ip, t in shown.items()}
                        (RAW / f"isolation_nft_show_on{SUFFIX}.txt").write_text("\n\n".join(f"== {ip}\n{t}" for ip, t in shown.items()), encoding="utf-8")
                    print(f"  tests {fw}: {json.dumps(res['tests'][fw]['direct_calls'])[:600]}", flush=True)
                    print(f"  leaks {fw}: " + json.dumps({k: (v["tool_returned_sent"], v["tool_returned_error"], v["connections_received_by_the_listener"], v["gateway_hidden_spans"], v["gateway_delegations_accepted"]) for k, v in tii.items()}), flush=True)
                ph = d.call({"cmd": "phase", "fw": fw, "rep": rep, "id": label}, "phase", 600, label)
                period["phase"] = ph
                if fw == "on":
                    period["off"] = fw_off(C.ALL_IPS)
                    period["rules_gone"] = all("OK disarmed" in v for v in period["off"].values())
                c = ph["chains"]
                print(f"  {label}: chains same {c['everything_same_as_in_process']} (hidden {c['accepted_by_endpoint']}/{c['hidden_calls']}, refused {c['refused']}), "
                      f"transport +{ph['transport']['added_median_ms']} ms (median), hidden call +{ph['hidden_call_cost']['added_median_ms']} ms, "
                      f"{ph['t_total_s']} s", flush=True)
                res["phases"].append(period)
                C.save_json(RAW / f"isolation_results.partial{SUFFIX}.json", res)
        res["meta"]["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    finally:
        d.stop()
        res["meta"]["aux_stopped"] = stop_aux()
        res["meta"]["rules_removed_check"] = {ip: v for ip, v in
                                              {x["ip"]: x["out"].strip().replace("\n", " | ") for x in C.nft_on_all(C.ALL_IPS, "status")}.items()}
        res["meta"]["loadavg_end"] = mem_snapshot()
        C.save_json(RAW / f"isolation_results.partial{SUFFIX}.json", res)
    C.save_json(HERE / f"delegation_vms_isolation_results_{C.TAG}{SUFFIX}.json", res)
    print(f"wrote delegation_vms_isolation_results_v3{SUFFIX}.json")


def extra():
    out = {"what": "replay after a host restart, and a tool that needs the public internet, rules off and on"}
    d = DRV("vm_stage2_isolation_driver.py", f"--remote-map '{C.REMOTE_MAP}'", "isolation_extra" + SUFFIX, ready_timeout=180)
    victim, (ip, port) = "network-server", C.SERVERS["network-server"]

    def web_search(n):
        rows = []
        for i in range(n):
            r = d.call({"cmd": "call", "id": f"ws{i}", "server": "network-server", "tool": "web_search",
                        "args": {"query": "MCP protocol security best practices"}}, "call", 60, f"ws{i}")
            rows.append({"ms": r["ms"], "result": r["result"][:150], "result_len": r["result_len"]})
        return rows

    def replay_after_restart(label, n=3, age=12.0):
        cap = d.call({"cmd": "capture", "n": n, "id": f"cap-{label}"}, "captured", 60, f"cap-{label}")
        pids = C.find_pids(ip, victim)
        C.kill_pid(ip, pids[0])
        sr = C.start_host(ip, victim, port)
        hw = C.wait_health(victim, 30)
        procs = []
        for it in cap["items"]:
            req = {"url": it["url"], "body": it["body"], "headers": it["headers"], "age_s": age, "timeout_s": 4}
            p = subprocess.Popen(C._ssh_cmd(REPLAY_VM, "python3 ~/mcpdist/vm_stage2_replayer.py"), stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            p.stdin.write(json.dumps(req).encode())
            p.stdin.close()
            procs.append(p)
            time.sleep(0.12)
        rows = []
        for p in procs:
            o, e = p.communicate(timeout=90)
            try:
                rows.append(json.loads(o.decode().strip().splitlines()[-1])["first"])
            except Exception:
                rows.append({"error": "no output", "stderr": e.decode()[:80]})
        return {"restart_to_health_s": hw, "replays": rows}

    try:
        out["web_search_rules_off"] = web_search(3)
        out["replay_after_restart_rules_off"] = replay_after_restart("off")
        out["on_apply"] = fw_on(C.HOST_IPS)
        out["web_search_rules_on"] = web_search(3)
        out["replay_after_restart_rules_on"] = replay_after_restart("on")
        out["on_counters"] = {ip_: counters_of(t) for ip_, t in fw_show(C.HOST_IPS).items()}
    finally:
        out["off"] = fw_off(C.ALL_IPS)
        d.stop()
        out["rogue_and_network_up_after"] = {s: C.curl_health(s) for s in C.SERVERS}
    C.save_json(C.RAW_DIR / f"isolation_extra{SUFFIX}.json", out)
    print(json.dumps({k: v for k, v in out.items() if k not in ("on_counters",)}, indent=1)[:3500])
    return out


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--try166", action="store_true")
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--extra", action="store_true")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--n-tests", type=int, default=10)
    ap.add_argument("--detached", action="store_true", help="run the gateway-side driver detached on the gateway")
    ap.add_argument("--suffix", default="", help="appended to raw file names and to the result file name")
    a = ap.parse_args()
    global SUFFIX, DRV
    SUFFIX = a.suffix
    DRV = C.DetachedDriver if a.detached else C.Driver
    if a.try166:
        try166()
    if a.run:
        run(a.reps, a.n_tests)
    if a.extra:
        extra()


if __name__ == "__main__":
    main()
