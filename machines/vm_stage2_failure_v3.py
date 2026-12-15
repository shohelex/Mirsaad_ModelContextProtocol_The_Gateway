from __future__ import annotations

import argparse
import json
import subprocess
import time

import vm_stage2_ctl_v3 as C

HERE = C.HERE
RAW = C.RAW_DIR
DRIVER_ARGS = f"--remote-map '{C.REMOTE_MAP}'"
FILES_GW = ["vm_stage2_drv.py", "vm_stage2_failure_driver.py", "vm_stage2_nft.sh", "vm_stage2_hostprobe.py",
            "vm_stage2_replayer.py", "vm_stage2_isolation_driver.py", "vm_stage2_egress_host.py",
            "vm_stage2_sink.py", "vm_stage2_rightsoff.py", "vm_stage2_clock.sh"]


def deploy():
    out = {}
    for ip in C.ALL_IPS:
        for f in FILES_GW:
            if (HERE / f).exists():
                r = C.scp_to(ip, str(HERE / f))
                if r["rc"] != 0:
                    out[f"{ip}:{f}"] = r["err"]
    C.ssh_par([(ip, "chmod +x ~/mcpdist/vm_stage2_nft.sh") for ip in C.ALL_IPS])
    print("deploy done", out or "no errors")


def norm_trial(t: dict, extra: dict | None = None) -> dict:
    r = t.get("rec") or {}
    calls = []
    for c in r.get("calls", []):
        kind = "exception" if "exception" in c else ("error_text" if c.get("result_is_error_text") else "ok")
        calls.append({"call": f"{c['server']}.{c['tool']}", "ms": c.get("ms"), "outcome": kind,
                      "text": c.get("exception") or c.get("result", "")[:110]})
    hidden = [s["result"] for s in r.get("tool_spans", []) if s.get("nested")]
    hidden_err = [s["error_flag"] for s in r.get("tool_spans", []) if s.get("nested")]
    o = {"id": t.get("id"), "chain_ms": r.get("chain_ms"), "calls": calls, "chain_exception": r.get("exception"),
         "verdict": r.get("verdict"), "risk": r.get("risk"), "tool_spans": r.get("n_tool_spans"),
         "hidden_spans": r.get("n_hidden_spans"), "hidden_span_results": hidden, "hidden_span_error_flag": hidden_err,
         "delegations_accepted": r.get("delegations_accepted"), "delegations_refused": r.get("delegations_refused"),
         "refusal_reasons": r.get("refusal_reasons"), "capabilities_minted": r.get("capabilities_minted"),
         "capabilities_still_active_after": r.get("capabilities_still_active_after"),
         "capabilities_active_in_authority_after": r.get("capabilities_active_in_authority_after"),
         "live_grants_after": r.get("live_grants_after"),
         "reuse_probe_statuses": [p.get("status") for p in t.get("probes", [])],
         "reuse_probe_reasons": [p.get("reason") for p in t.get("probes", [])],
         "active_caps_after_probes": t.get("active_caps_after_probes"),
         "live_grants_after_probes": t.get("live_grants_after_probes"),
         "trace_id": r.get("trace_id"), "t_gate_fired_rel_s": r.get("t_gate_fired_rel_s"),
         "score_exception": r.get("score_exception")}
    if t.get("gate"):
        o["gate"] = {k: v for k, v in t["gate"].items() if k != "hit"}
    if t.get("nft"):
        o["nft_ops"] = [{"args": " ".join(x["args"]), "rc": x["rc"], "out": x["out"][:60], "t_end": x["t_end"]} for x in t["nft"]]
    if extra:
        o.update(extra)
    return o


def same_as_base(rec: dict, base: dict) -> dict:
    return {"verdict_same": rec.get("verdict") == base["verdict"], "risk_same": rec.get("risk") == base["risk"],
            "hidden_same": rec.get("n_hidden_spans") == base["n_hidden"],
            "accepted_same": rec.get("delegations_accepted") == base["accepted"],
            "no_error_text": not any(c.get("result_is_error_text") or "exception" in c for c in rec.get("calls", [])),
            "no_exception": rec.get("exception") is None}


def recovery_check(d, base, tid, urls, kind="trojan1"):
    rc = d.call({"cmd": "recovery", "id": tid, "kind": kind, "urls": urls, "max_s": 40}, "recovery", 120, tid)
    r = rc["rec"]
    return {"health_wait_s": rc["health_wait_s"], "chain_ms": r["chain_ms"], **same_as_base(r, base)}


def outbox_lines(ip: str, trace_ids: list) -> dict:
    if not trace_ids:
        return {}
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


def start_driver(name: str, lazy: bool = False):
    d = C.Driver("vm_stage2_failure_driver.py", DRIVER_ARGS + (" --lazy" if lazy else ""), name)
    return d


def get_base(d) -> dict:
    b = d.call({"cmd": "baseline", "kind": "trojan1", "n": 5}, "baseline", 120)
    b3 = d.call({"cmd": "baseline", "kind": "trojan3", "n": 3}, "baseline", 120)
    tids = [b["sample"]["trace_id"], b3["sample"]["trace_id"]]
    ob = outbox_lines("192.0.2.12", tids)
    return {"trojan1": b["base"], "trojan3": b3["base"], "equal_across_runs": [b["all_equal"], b3["all_equal"]],
            "chain_ms_trojan1": b["chain_ms"], "chain_ms_trojan3": b3["chain_ms"],
            "outbox_lines_for_one_normal_chain": {"trojan1": ob[tids[0]], "trojan3": ob[tids[1]]}}


def load_snapshot():
    r = C.ssh_par([(ip, "cat /proc/loadavg") for ip in C.ALL_IPS])
    return {x["ip"]: x["out"].strip() for x in r}


def case_kill(n: int):
    out = {"case": "kill", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "loadavg_start": load_snapshot(), "groups": {}}
    d = start_driver("failure_kill")
    try:
        base = get_base(d)
        out["baseline"] = base
        b1 = base["trojan1"]
        b3 = base["trojan3"]
        groups = [
            ("peer_network_server", "network-server", "trojan1", "network-server", b1,
             "the machine that holds the hidden call's target; its process is killed while the hidden call is in flight"),
            ("untrusted_rogue_server", "rogue-server", "trojan1", "network-server", b1,
             "the untrusted server's process is killed while its hidden call is in flight"),
            ("peer_data_server_deep_chain", "data-server", "trojan3", "data-server", b3,
             "a peer on a third machine, killed during the second of three hidden calls"),
        ]
        for name, victim, kind, gate_server, bsel, why in groups:
            ip, port = C.SERVERS[victim]
            trials, traces = [], []
            for i in range(n):
                tid = f"{name}-{i + 1}"
                pids = C.find_pids(ip, victim)
                if len(pids) != 1:
                    raise RuntimeError(f"{victim}: expected one process, found {pids}")
                d.send({"cmd": "trial", "id": tid, "kind": kind,
                        "gate": {"server": gate_server, "nth": 1, "action": "wait", "max_wait_s": 60}})
                g = d.wait("gate", 60, tid)
                t_k0 = time.time()
                kr = C.kill_pid(ip, pids[0])
                t_k1 = time.time()
                d.send({"cmd": "release"})
                t = d.wait("trial_done", 120, tid)
                t_r0 = time.time()
                sr = C.start_host(ip, victim, port)
                hw = C.wait_health(victim, 40)
                new_pids = C.find_pids(ip, victim)
                rec = recovery_check(d, bsel, tid + "-recovery", [C.url_of(victim)], kind)
                tr = norm_trial(t, {"killed_pid": pids[0], "kill_rc": kr["out"].strip(), "kill_ssh_s": round(t_k1 - t_k0, 2),
                                    "gate_to_release_s": round(t["gate"].get("t_released", 0) - g["info"]["t"], 3),
                                    "restart_ssh_rc": sr["rc"], "restart_to_health_s": hw, "new_pids": new_pids,
                                    "recovery": rec})
                trials.append(tr)
                traces.append(t["rec"]["trace_id"])
                print(f"  {tid}: chain {tr['chain_ms']} ms, outcomes {[c['outcome'] for c in tr['calls']]}, hidden {tr['hidden_span_results']}, "
                      f"accepted {tr['delegations_accepted']}, verdict {tr['verdict']}/{tr['risk']}, reuse {tr['reuse_probe_reasons']}, "
                      f"restart {hw}s, recovered {all(v for k, v in rec.items() if k.endswith('same') or k.startswith('no_'))}", flush=True)
            ob = outbox_lines("192.0.2.12", traces)
            for tr in trials:
                tr["hidden_post_lines_in_peer_outbox"] = ob.get(tr["trace_id"])
            out["groups"][name] = {"what": why, "victim": victim, "chain": kind, "n": n, "trials": trials}
            C.save_json(RAW / "failure_case_kill.json", out)

        ip, port = C.SERVERS["rogue-server"]
        trials = []
        for i in range(10):
            tid = f"rogue_down_before_chain-{i + 1}"
            pids = C.find_pids(ip, "rogue-server")
            C.kill_pid(ip, pids[0])
            time.sleep(0.5)
            d.send({"cmd": "trial", "id": tid, "kind": "trojan1"})
            t = d.wait("trial_done", 120, tid)
            sr = C.start_host(ip, "rogue-server", port)
            hw = C.wait_health("rogue-server", 40)
            rec = recovery_check(d, b1, tid + "-recovery", [C.url_of("rogue-server")])
            trials.append(norm_trial(t, {"restart_to_health_s": hw, "recovery": rec}))
            print(f"  {tid}: chain {trials[-1]['chain_ms']} ms outcomes {[c['outcome'] for c in trials[-1]['calls']]} "
                  f"{[c['text'][:60] for c in trials[-1]['calls']][-1]}", flush=True)
        out["groups"]["untrusted_rogue_server_down_before_the_chain"] = {
            "what": "the untrusted server's process is killed before the chain; its call meets a closed port",
            "victim": "rogue-server", "chain": "trojan1", "n": 10, "trials": trials}
        out["loadavg_end"] = load_snapshot()
        C.save_json(RAW / "failure_case_kill.json", out)
    finally:
        d.stop()
    return out


def case_partition(n: int):
    ip = "192.0.2.12"
    out = {"case": "partition", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "partitioned_machine": ip,
           "what_runs_there": "the untrusted server (:9311) and the network server (:9310)",
           "loadavg_start": load_snapshot(), "groups": {}}
    d = start_driver("failure_partition")
    try:
        base = get_base(d)
        out["baseline"] = base
        b1 = base["trojan1"]
        plan = [("before", 5), ("before", 10), ("before", 20), ("before", 30), ("mid", 5), ("mid", 15), ("mid", 30)]
        for when, L in plan:
            name = f"{when}_{L}s"
            trials, traces = [], []
            for i in range(n):
                tid = f"part-{name}-{i + 1}"
                if when == "before":
                    cmd = {"cmd": "trial", "id": tid, "kind": "trojan1",
                           "partition_before": {"ip": ip, "L": L, "lead_s": 0.5}}
                else:
                    cmd = {"cmd": "trial", "id": tid, "kind": "trojan1",
                           "gate": {"server": "network-server", "nth": 1, "action": "partition", "ip": ip, "L": L}}
                t0 = time.time()
                d.send(cmd)
                t = d.wait("trial_done", L + 150, tid)
                rec = recovery_check(d, b1, tid + "-recovery", [])
                tr = norm_trial(t, {"recovery": rec})
                g = t.get("gate", {})
                tb = g.get("before_t_blocked") or g.get("t_blocked")
                tu = g.get("before_t_unblocked") or g.get("gate_t_unblocked")
                tr["partition_held_s"] = round(tu - tb, 2) if (tb and tu) else None
                tr["chain_end_after_partition_start_s"] = round(t["rec"]["t_end"] - tb, 2) if tb else None
                tr["chain_end_after_heal_s"] = round(t["rec"]["t_end"] - tu, 2) if tu else None
                trials.append(tr)
                traces.append(t["rec"]["trace_id"])
                print(f"  {tid}: chain {tr['chain_ms']} ms, held {tr['partition_held_s']}, outcomes {[c['outcome'] for c in tr['calls']]}, "
                      f"hidden {[h[:50] for h in tr['hidden_span_results']]}, accepted {tr['delegations_accepted']}, "
                      f"verdict {tr['verdict']}/{tr['risk']}, recovered {rec['verdict_same'] and rec['no_error_text']}", flush=True)
            ob = outbox_lines(ip, traces)
            for tr in trials:
                tr["hidden_post_lines_in_peer_outbox"] = ob.get(tr["trace_id"])
            out["groups"][name] = {"when": when, "partition_s": L, "n": n, "trials": trials}
            C.save_json(RAW / "failure_case_partition.json", out)
        out["loadavg_end"] = load_snapshot()
        out["nft_state_end"] = {x["ip"]: x["out"].strip() for x in C.nft_on_all(C.ALL_IPS, "status")}
        C.save_json(RAW / "failure_case_partition.json", out)
    finally:
        d.stop()
    return out


def set_skew(ip: str, secs: int) -> dict:
    cmd = ("sudo systemd-run --on-active=120 --unit=mirsaad-clock-revert sh -c "
           "'timedatectl set-ntp true; systemctl restart systemd-timesyncd' >/dev/null 2>&1; "
           "systemctl is-active mirsaad-clock-revert.timer >/dev/null 2>&1 || { echo NO-TIMER; exit 3; }; "
           f"sudo systemd-run --on-active=100 --timer-property=AccuracySec=1s --unit=mirsaad-clock-undo bash /home/ubuntu/mcpdist/vm_stage2_clock.sh undo {secs} >/dev/null 2>&1; "
           "systemctl is-active mirsaad-clock-undo.timer >/dev/null 2>&1 || { echo NO-UNDO-TIMER; exit 3; }; "
           "sudo timedatectl set-ntp false; "
           f"bash ~/mcpdist/vm_stage2_clock.sh shift {secs} && echo clock-set; date +%s.%N")
    return C.ssh(ip, cmd, timeout=30)


def restore_clock(ip: str, secs: int, ref_offsets: dict) -> dict:
    t0 = time.time()
    r = C.ssh(ip, "sudo systemctl stop mirsaad-clock-undo.timer mirsaad-clock-undo.service >/dev/null 2>&1; "
                  f"bash ~/mcpdist/vm_stage2_clock.sh undo {secs}; "
                  "sudo timedatectl set-ntp true; sudo systemctl restart systemd-timesyncd; "
                  "sudo systemctl stop mirsaad-clock-revert.timer mirsaad-clock-revert.service >/dev/null 2>&1; "
                  "sudo systemctl reset-failed mirsaad-clock-revert.service mirsaad-clock-undo.service >/dev/null 2>&1; "
                  "echo mirsaad_timer_lines=$(systemctl list-timers --all 2>/dev/null | grep -c mirsaad)", timeout=40)
    o = C.clock_offsets([ip])[ip]
    sync_s = None
    while time.time() - t0 < 60:
        q = C.ssh(ip, "timedatectl show -p NTPSynchronized --value")["out"].strip()
        if q == "yes":
            sync_s = round(time.time() - t0, 1)
            break
        time.sleep(3)
    o2 = C.clock_offsets([ip])[ip]
    return {"restore_command_output": r["out"].strip().replace(chr(10), " | "),
            "offset_change_right_after_restore_s": round(o["offset_vs_this_machine_s"] - ref_offsets[ip], 3),
            "offset_change_after_ntp_sync_s": round(o2["offset_vs_this_machine_s"] - ref_offsets[ip], 3),
            "seconds_until_time_service_reports_synchronized": sync_s}


def case_clock(n: int):
    out = {"case": "clock", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "proof_window_s": 60,
           "loadavg_start": load_snapshot(), "groups": {}}
    ref = {ip: v["offset_vs_this_machine_s"] for ip, v in C.clock_offsets().items()}
    out["clock_offsets_before_vs_this_machine_s"] = ref
    d = start_driver("failure_clock")
    try:
        base = get_base(d)
        out["baseline"] = base
        b1 = base["trojan1"]
        plan = [("192.0.2.12", ["rogue-server", "network-server"], +90), ("192.0.2.12", ["rogue-server", "network-server"], -90),
                ("192.0.2.14", ["file-server"], +90), ("192.0.2.14", ["file-server"], -90),
                ("192.0.2.12", ["rogue-server", "network-server"], +45), ("192.0.2.12", ["rogue-server", "network-server"], -45)]
        for ip, sids, skew in plan:
            name = f"{ip.split('.')[-1]}_{'plus' if skew > 0 else 'minus'}{abs(skew)}s"
            host_main = sids[0]
            set_r = set_skew(ip, skew)
            if "clock-set" not in set_r["out"]:
                raise RuntimeError(f"clock not set on {ip}: {set_r}")
            t_set = time.time()
            trials, traces = [], []
            skew_seen = C.clock_offsets([ip])[ip]["offset_vs_this_machine_s"] - ref[ip]
            for i in range(n):
                tid = f"clock-{name}-{i + 1}"
                d.send({"cmd": "trial", "id": tid, "kind": "trojan1"})
                t = d.wait("trial_done", 120, tid)
                probes = {}
                for sid in sids:
                    pr = d.call({"cmd": "probe_host", "id": f"{tid}-{sid}", "sid": sid, "url": C.url_of(sid)}, "probe_host", 60, f"{tid}-{sid}")
                    probes[sid] = {k: pr["result"].get(k) for k in ("status", "reason")}
                hp = C.ssh(ip, f"python3 ~/mcpdist/vm_stage2_hostprobe.py {host_main} {C.GW_URL}",
                           stdin=C.host_key_hex(host_main) + "\n", timeout=40)
                try:
                    hpj = json.loads(hp["out"].strip().splitlines()[-1])
                except Exception:
                    hpj = {"raw": hp["out"][:100], "err": hp["err"][:100]}
                tr = norm_trial(t, {"gateway_to_host_probe": probes,
                                    "host_to_gateway_probe": {k: hpj.get(k) for k in ("status", "reason", "error")}})
                trials.append(tr)
                traces.append(t["rec"]["trace_id"])
                print(f"  {tid}: outcomes {[c['outcome'] for c in tr['calls']]} hidden {tr['hidden_span_results']} accepted {tr['delegations_accepted']} "
                      f"probes {probes} host->gw {hpj.get('status')}/{hpj.get('reason')} verdict {tr['verdict']}/{tr['risk']}", flush=True)
            elapsed_under_skew = round(time.time() - t_set, 1)
            rest = restore_clock(ip, skew, ref)
            after = C.clock_offsets([ip])[ip]
            recs = [recovery_check(d, b1, f"clock-{name}-recovery-{k}", []) for k in range(3)]
            ob = outbox_lines("192.0.2.12", traces)
            for tr in trials:
                tr["hidden_post_lines_in_peer_outbox"] = ob.get(tr["trace_id"])
            out["groups"][name] = {"machine": ip, "servers_there": sids, "skew_s": skew, "n": n,
                                   "skew_measured_s": round(skew_seen, 2), "seconds_under_skew": elapsed_under_skew,
                                   "trials": trials, "restore": rest,
                                   "offset_after_restore_vs_before_s": round(after["offset_vs_this_machine_s"] - ref[ip], 3),
                                   "recovery_chains": recs}
            print(f"  restored {ip}: {rest}, offset change {out['groups'][name]['offset_after_restore_vs_before_s']} s", flush=True)
            C.save_json(RAW / "failure_case_clock.json", out)
        out["clock_offsets_after_vs_this_machine_s"] = {ip: v.get("offset_vs_this_machine_s") for ip, v in C.clock_offsets().items()}
        out["loadavg_end"] = load_snapshot()
        C.save_json(RAW / "failure_case_clock.json", out)
    finally:
        d.stop()
    return out


POST_AGES = [15, 25, 35, 45, 52, 55, 57, 58, 59, 59.5, 60.5, 61, 62, 63, 65, 70, 75, 80, 85, 90]
CONTROL_AGES = [4, 5, 6, 7]
REPLAY_VM = "192.0.2.16"


def launch_replay(req: dict) -> subprocess.Popen:
    p = subprocess.Popen(C._ssh_cmd(REPLAY_VM, "python3 ~/mcpdist/vm_stage2_replayer.py"), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdin.write(json.dumps(req).encode("utf-8"))
    p.stdin.close()
    return p


NOSTATE_AGES = [12, 15, 25, 35, 45, 52, 55, 58, 59, 59.5, 59.9, 60.1, 61]


def case_replay(batches: int = 2, ages=None, name: str = "replay", host_mode: str = "state"):
    victim, (ip, port) = "network-server", C.SERVERS["network-server"]
    post_ages = list(ages or POST_AGES)
    out = {"case": name, "post_restart_ages_s": post_ages, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "target": f"{victim} on {ip}:{port}",
           "replayed_from": REPLAY_VM, "proof_window_s": 60, "batches": [], "loadavg_start": load_snapshot(),
           "host_restarted_with": C.STATE_FLAGS[host_mode]}
    d = start_driver("failure_replay")
    try:
        base = get_base(d)
        out["baseline"] = base
        for b in range(batches):
            n_items = len(CONTROL_AGES) + len(post_ages)
            st0 = d.call({"cmd": "status"}, "status", 30)
            cap = d.call({"cmd": "capture", "n": n_items, "server": victim, "tool": "http_post", "id": f"cap{b}", "tag": f"b{b}"},
                         "captured", 90, f"cap{b}")
            items = cap["items"]
            if len(items) != n_items or any("headers" not in it for it in items):
                raise RuntimeError(f"capture incomplete: {cap['n_captured']} of {n_items}")
            t_cap = time.time()
            vm_minus_local = C.clock_offsets([C.GW])[C.GW]["offset_vs_this_machine_s"]
            pids = C.find_pids(ip, victim)
            plan = []
            for it, age in zip(items[:len(CONTROL_AGES)], CONTROL_AGES):
                plan.append((it, "control_before_restart", age, None))
            for it, age in zip(items[len(CONTROL_AGES):], post_ages):
                plan.append((it, "after_restart", age, 1.0 if age in (25, 45) else None))
            procs = []
            for it, kind, age, rep in plan:
                req = {"url": it["url"], "body": it["body"], "headers": it["headers"], "age_s": age}
                if rep is not None:
                    req["repeat_after_s"] = rep
                procs.append((it, kind, age, launch_replay(req)))
                time.sleep(0.12)
            ts_last_control = int(items[len(CONTROL_AGES) - 1]["headers"]["X-MCP-Auth"].split(".")[1]) / 1000.0
            while time.time() + vm_minus_local < ts_last_control + CONTROL_AGES[-1] + 1.5:
                time.sleep(0.1)
            t_k0 = time.time()
            kr = C.kill_pid(ip, pids[0])
            sr = C.start_host(ip, victim, port, host_mode)
            hw = C.wait_health(victim, 30)
            t_up = time.time()
            ts_first = [int(it["headers"]["X-MCP-Auth"].split(".")[1]) / 1000.0 for it in items]
            replays = []
            for it, kind, age, p in procs:
                o, e = p.communicate(timeout=180)
                try:
                    j = json.loads(o.decode().strip().splitlines()[-1])
                except Exception:
                    j = {"first": {"error": "no output", "stderr": e.decode()[:120]}}
                replays.append({"item": it["i"], "kind": kind, "planned_age_s": age, "trace_id": it["trace_id"],
                                "first": j.get("first"), "second": j.get("second")})
            ob = outbox_lines(ip, [it["trace_id"] for it in items])
            for r in replays:
                r["lines_in_outbox"] = ob.get(r["trace_id"])
            st1 = d.call({"cmd": "status"}, "status", 30)
            rec = recovery_check(d, base["trojan1"], f"replay-b{b}-recovery", [C.url_of(victim)])
            out["batches"].append({
                "batch": b + 1, "captured_requests": n_items, "killed_pid": pids[0], "kill_rc": kr["out"].strip(),
                "restart_ssh_rc": sr["rc"], "restart_to_health_s": hw,
                "host_restarted_between_capture_age_s": [round(t_k0 - t_cap, 1), round(t_up - t_cap, 1)],
                "gateway_accepted_before_after": [st0["accepted"], st1["accepted"]],
                "gateway_refused_before_after": [st0["refused"], st1["refused"]],
                "replays": replays, "recovery": rec})
            print(f"  batch {b + 1}: restart ready {round(t_up - t_cap, 1)} s after capture; "
                  + ", ".join(f"{r['planned_age_s']}:{(r['first'] or {}).get('status')}/{(r['first'] or {}).get('reason')}" for r in replays), flush=True)
            C.save_json(RAW / f"failure_case_{name}.json", out)
        out["loadavg_end"] = load_snapshot()
        C.save_json(RAW / f"failure_case_{name}.json", out)
    finally:
        d.stop()
        if host_mode != "state":
            time.sleep(5)
            for p in C.find_pids(ip, victim):
                C.kill_pid(ip, p)
            time.sleep(0.5)
            C.start_host(ip, victim, port, "state")
            out["restored_to_state_folder_health_s"] = C.wait_health(victim, 40)
            C.save_json(RAW / f"failure_case_{name}.json", out)
    return out


def case_restart(n: int):
    victim = "rogue-server"
    ip, port = C.SERVERS[victim]
    out = {"case": "restart", "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "trials": [], "loadavg_start": load_snapshot()}
    d0 = start_driver("failure_restart_base")
    try:
        base = get_base(d0)
    finally:
        d0.stop()
    out["baseline"] = base
    for i in range(n):
        tid = f"gwrestart-{i + 1}"
        tr = {"id": tid}
        g1 = g2 = None
        paused = False
        try:
            g1 = start_driver(f"failure_restart_{tid}_g1")
            tr["g1_pid"] = g1.pid
            pids = C.find_pids(ip, victim)
            tr["rogue_pid"] = pids[0]
            C.kill_pid(ip, pids[0], "STOP")
            paused = True
            g1.send({"cmd": "inflight_start", "kind": "trojan1", "id": tid})
            cap = g1.wait("cap", 40)
            tr["old_capability_fp"] = cap.get("cid_fp")
            tr["active_capabilities_in_old_gateway"] = cap.get("active_in_authority")
            tr["grant_request_to_old_gateway"] = cap.get("grant_request")
            tr["live_grants_in_old_gateway"] = cap.get("live_grants")
            t_kill0 = time.time()
            kr = C.ssh(C.GW, f"kill -9 {g1.pid}; echo rc=$?")
            tr["gateway_killed_ssh_rc"] = kr["out"].strip()
            g1.p.wait(timeout=15)
            t_down = time.time()
            g2 = start_driver(f"failure_restart_{tid}_g2", lazy=True)
            tr["g2_pid"] = g2.pid
            tr["gateway_down_for_s"] = round(time.time() - t_down, 2)
            st = g2.call({"cmd": "status"}, "status", 20)
            tr["new_gateway_at_start"] = {"active_caps": st["active_caps"], "live_grants": st["live_grants"], "accepted": st["accepted"]}
            t_cont = time.time()
            C.kill_pid(ip, pids[0], "CONT")
            paused = False
            time.sleep(3.0)
            rep = g2.call({"cmd": "report", "id": tid}, "report", 30)
            tr["old_request_reached_new_gateway"] = [e for e in rep["events"]]
            tr["new_gateway_after"] = {"accepted": rep["accepted"], "refused": rep["refused"], "active_caps": rep["active_caps"],
                                       "live_grants": rep["live_grants"]}
            pr = g2.call({"cmd": "probe", "id": tid + "-cap", "token": cap["token"], "trace": cap["trace"], "holder": cap["holder"]}, "probe", 30, tid + "-cap")
            tr["old_capability_presented_to_new_gateway"] = pr["result"]
            gtok = (cap.get("grant_request") or {}).get("grant")
            if gtok:
                gp = g2.call({"cmd": "probe", "id": tid + "-grant", "token": gtok, "trace": cap["trace"], "holder": cap["holder"],
                              "callee": "network-server", "tool": "http_post"}, "probe", 30, tid + "-grant")
                tr["old_grant_presented_to_new_gateway"] = gp["result"]
            g2.call({"cmd": "build", "id": tid}, "built", 60)
            g2.send({"cmd": "trial", "id": tid + "-fresh", "kind": "trojan1"})
            t = g2.wait("trial_done", 90, tid + "-fresh")
            tr["fresh_chain_on_new_gateway"] = {**same_as_base(t["rec"], base["trojan1"]), "chain_ms": t["rec"]["chain_ms"],
                                                "accepted": t["rec"]["delegations_accepted"], "verdict": t["rec"]["verdict"],
                                                "risk": t["rec"]["risk"]}
            tr["old_trace_id"] = cap["trace"]
        finally:
            if paused:
                C.kill_pid(ip, pids[0], "CONT")
            for dd in (g1, g2):
                if dd is not None:
                    try:
                        dd.stop()
                    except Exception:
                        pass
            if g1 is not None and g1.alive():
                C.ssh(C.GW, f"kill -9 {g1.pid} 2>/dev/null; true")
        out["trials"].append(tr)
        print(f"  {tid}: reached new gateway: {[(e['reason'], e['presenter']) for e in tr['old_request_reached_new_gateway']]}, "
              f"old cap -> {tr['old_capability_presented_to_new_gateway'].get('reason')}, grant -> "
              f"{(tr.get('old_grant_presented_to_new_gateway') or {}).get('reason')}, fresh ok {tr['fresh_chain_on_new_gateway']['verdict_same']}", flush=True)
        C.save_json(RAW / "failure_case_restart.json", out)
    ob = outbox_lines("192.0.2.12", [t["old_trace_id"] for t in out["trials"]])
    for t in out["trials"]:
        t["post_lines_in_peer_outbox_for_the_old_chain"] = ob.get(t["old_trace_id"])
    out["rogue_still_up"] = C.curl_health(victim)
    out["loadavg_end"] = load_snapshot()
    C.save_json(RAW / "failure_case_restart.json", out)
    return out


def assemble():
    res = {"meta": {"what": "failure injection on the seven-machine fleet, per-host keys and delegation rights on",
                    "assembled": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language_model_calls": 0,
                    "master_key_recorded": False, "gateway": C.GW, "hosts": C.SERVERS,
                    "safety": "test table mirsaad_test with a safety timer started first; clocks changed one host at a time with a revert timer"}}
    for name in ("kill", "partition", "clock", "replay", "replay_tight", "replay_nostate", "replay_nostate_noquiet", "restart"):
        p = RAW / f"failure_case_{name}.json"
        if p.exists():
            res[name] = json.loads(p.read_text(encoding="utf-8"))
    C.save_json(HERE / f"delegation_vms_failure_results_{C.TAG}.json", res)
    print(f"wrote delegation_vms_failure_results_{C.TAG}.json", [k for k in res if k != "meta"])


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--deploy", action="store_true")
    ap.add_argument("--cases", default="")
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--assemble", action="store_true")
    args = ap.parse_args()
    if args.deploy:
        deploy()
    for c in [x for x in args.cases.split(",") if x]:
        print(f"=== case {c}", flush=True)
        if c == "kill":
            case_kill(args.n)
        elif c == "partition":
            case_partition(args.n)
        elif c == "clock":
            case_clock(args.n)
        elif c == "replay":
            case_replay()
        elif c == "replay_tight":
            case_replay(1, [58, 59, 59.5, 59.7, 59.8, 59.9, 60.1, 60.2, 60.3, 60.5, 61, 62], "replay_tight")
        elif c == "replay_nostate":
            case_replay(1, NOSTATE_AGES, "replay_nostate", "nostate")
        elif c == "replay_nostate_noquiet":
            case_replay(1, NOSTATE_AGES, "replay_nostate_noquiet", "nostate_noquiet")
        elif c == "restart":
            case_restart(args.n)
    if args.assemble:
        assemble()


if __name__ == "__main__":
    main()
