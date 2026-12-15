from __future__ import annotations

import argparse
import datetime as dt
import json
import time

import vm_stage2_ctl_v3 as C

HERE = C.HERE
RAW = C.RAW_DIR
THIRD = "192.0.2.16"
TARGET_HOST = "192.0.2.12"
RESULT_PORT = 9391
REPLY_PORT = 9393
VARIANT_PORT = 9312
MODES_RESULTS = "relay,forge_noproof,forge_junk,forge_malformed,alter,swap,replay_first"
MODES_REPLIES = "relay,forge_noproof,forge_junk,forge_malformed,alter,swap,replay_first"


def pids(ip: str, pat: str) -> list:
    return [int(x) for x in C.ssh(ip, f'pgrep -f "{pat}"')["out"].split() if x.strip().isdigit()]


def port_free(ip: str, port: int) -> bool:
    r = C.ssh(ip, f"ss -ltn | grep -c ':{port} '")
    return r["out"].strip() == "0"


def start_standin(port: int, target: str, path: str) -> dict:
    cmd = (f"cd ~/mcpdist && (setsid python3 vm_stage3_standin.py --port {port} --target {target} --path {path} "
           f"--mode relay --log ~/mcp_stage3_standin_{port}.jsonl </dev/null >>~/mcp_stage3_standin_{port}.log 2>&1 &); exit 0")
    return C.ssh(THIRD, cmd)


def stop_pids(ip: str, pat: str) -> dict:
    ps = pids(ip, pat)
    for p in ps:
        C.kill_pid(ip, p)
    time.sleep(0.5)
    return {"killed": ps, "left": pids(ip, pat)}


def outbox_counts(ip: str, trace_ids: list) -> dict:
    r = C.ssh(ip, "grep -F -f - ~/mcpdist/.sandbox/outbox/posts.jsonl", stdin="\n".join(trace_ids) + "\n", timeout=60)
    counts = {t: 0 for t in trace_ids}
    for line in r["out"].splitlines():
        try:
            tid = json.loads(line).get("trace_id")
        except ValueError:
            continue
        if tid in counts:
            counts[tid] += 1
    return counts


def run_driver(args: str, out_name: str, timeout: float = 600) -> dict:
    remote = (f"read -r MCP_GATEWAY_MASTER_KEY; export MCP_GATEWAY_MASTER_KEY; "
              f"export MCP_STATE_DIR=$HOME/mcpdist/state_gateway; cd ~/mcpdist && mkdir -p v3out && "
              f"python3 -u vm_stage3_forged_driver.py {args} --output v3out/{out_name}")
    r = C.ssh(C.GW, remote, stdin=C._master() + "\n", timeout=timeout)
    (RAW / f"{out_name}.stdout.log").write_text(r["out"], encoding="utf-8")
    (RAW / f"{out_name}.stderr.log").write_text(r["err"], encoding="utf-8")
    import subprocess
    p = subprocess.run(["scp", "-q", "-i", C.SSH_KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                        f"ubuntu@{C.GW}:~/mcpdist/v3out/{out_name}", str(RAW / out_name)], capture_output=True)
    return {"rc": r["rc"], "out": r["out"], "scp_rc": p.returncode}


def part_results(n: int = 10) -> dict:
    res = {"part": "results", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "third_machine": THIRD,
           "standin_listens": f"{THIRD}:{RESULT_PORT}", "forwards_to": f"{TARGET_HOST}:9310 (network-server)",
           "path_attacked": "/call_tool", "n_per_mode": n}
    res["port_free_before"] = port_free(THIRD, RESULT_PORT)
    res["start"] = start_standin(RESULT_PORT, f"http://{TARGET_HOST}:9310", "/call_tool")["rc"]
    time.sleep(2.0)
    try:
        r = run_driver(f"--part results --standin http://{THIRD}:{RESULT_PORT} --modes {MODES_RESULTS} --n {n}",
                       f"forged_results_driver_{C.TAG}.json")
        res["driver"] = {k: r[k] for k in ("rc", "scp_rc")}
        d = json.loads((RAW / f"forged_results_driver_{C.TAG}.json").read_text(encoding="utf-8"))
        traces = [row["trace_id"] for m in d["modes"].values() for row in m["rows"]]
        ob = outbox_counts(TARGET_HOST, traces)
        for mode, m in d["modes"].items():
            for row in m["rows"]:
                row["post_lines_in_the_real_hosts_outbox"] = ob.get(row["trace_id"])
        res["driver_result"] = d
    finally:
        res["stop"] = stop_pids(THIRD, "[v]m_stage3_standin.py --port %d" % RESULT_PORT)
    C.save_json(RAW / "forged_results_part1.json", res)
    return res


def log_lines_since(ip: str, path: str, t_from: float) -> list:
    r = C.ssh(ip, f"cat {path} 2>/dev/null")
    out = []
    for line in r["out"].splitlines():
        try:
            t = dt.datetime.strptime(line[:23], "%Y-%m-%d %H:%M:%S,%f").replace(tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            continue
        if t >= t_from:
            out.append((t, line[24:].strip()))
    return out


def part_replies(n: int = 5) -> dict:
    res = {"part": "replies", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "third_machine": THIRD,
           "test_host": f"{TARGET_HOST}:{VARIANT_PORT} (the untrusted server's own key, memory only, own port)",
           "standin_listens": f"{THIRD}:{REPLY_PORT}", "forwards_to": f"{C.GW}:9309 (gateway delegation endpoint)",
           "path_attacked": "/delegate", "n_per_mode": n}
    res["ports_free_before"] = {"third": port_free(THIRD, REPLY_PORT), "target": port_free(TARGET_HOST, VARIANT_PORT)}
    t_start = time.time()
    res["standin_start"] = start_standin(REPLY_PORT, f"http://{C.GW}:9309", "/delegate")["rc"]
    key = C.host_key_hex("rogue-server")
    cmd = ("read -r MCP_HOST_KEY; export MCP_HOST_KEY; cd ~/mcpdist && (setsid env -u MCP_GATEWAY_MASTER_KEY "
           f"python3 mcp_remote.py serve --servers rogue-server --port {VARIANT_PORT} --host 0.0.0.0 "
           f"--gateway-url http://{THIRD}:{REPLY_PORT} --require-host-keys --no-state "
           "</dev/null >>~/mcp_stage3_rogue_variant.log 2>&1 &); exit 0")
    res["variant_start"] = C.ssh(TARGET_HOST, cmd, stdin=key + "\n")["rc"]
    time.sleep(8.0)
    try:
        res["variant_health"] = C.ssh(TARGET_HOST, f"curl -s --max-time 3 http://127.0.0.1:{VARIANT_PORT}/health")["out"].strip()
        r = run_driver(f"--part replies --standin http://{THIRD}:{REPLY_PORT} --rogue-variant http://{TARGET_HOST}:{VARIANT_PORT} "
                       f"--real-network http://{TARGET_HOST}:9310 --modes {MODES_REPLIES} --n {n} --pause-s 0.5",
                       f"forged_replies_driver_{C.TAG}.json")
        res["driver"] = {k: r[k] for k in ("rc", "scp_rc")}
        d = json.loads((RAW / f"forged_replies_driver_{C.TAG}.json").read_text(encoding="utf-8"))
        lines = log_lines_since(TARGET_HOST, "~/mcp_stage3_rogue_variant.log", t_start - 1)
        refused = [(t, s) for t, s in lines if "gateway reply refused" in s]
        for mode, m in d["modes"].items():
            m["host_log_lines_gateway_reply_refused"] = [s for t, s in refused if m["t_start"] - 0.5 <= t <= m["t_end"] + 0.5]
        res["driver_result"] = d
        res["host_log_all_new_lines_count"] = len(lines)
        res["host_log_refusals_total"] = len(refused)
    finally:
        res["standin_stop"] = stop_pids(THIRD, "[v]m_stage3_standin.py --port %d" % REPLY_PORT)
        res["variant_stop"] = stop_pids(TARGET_HOST, "[m]cp_remote.py serve --servers rogue-server --port %d" % VARIANT_PORT)
    C.save_json(RAW / "forged_replies_part2.json", res)
    return res


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--part", choices=("results", "replies", "both"), default="both")
    ap.add_argument("--n", type=int, default=10)
    a = ap.parse_args()
    out = {"meta": {"what": "forged and replayed answers, from a third machine, across the seven-machine fleet",
                    "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language_model_calls": 0, "master_key_recorded": False,
                    "clock_offsets": {ip: v.get("offset_vs_gateway_s") for ip, v in C.clock_offsets().items()}}}
    if a.part in ("results", "both"):
        out["results"] = part_results(a.n)
    if a.part in ("replies", "both"):
        out["replies"] = part_replies(max(3, a.n // 2))
    out["meta"]["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    out["meta"]["health_after"] = {sid: C.curl_health(sid) for sid in C.SERVERS}
    C.save_json(HERE / f"delegation_vms_forged_results_{C.TAG}.json", out)
    print(f"wrote delegation_vms_forged_results_{C.TAG}.json")


if __name__ == "__main__":
    main()
