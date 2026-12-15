from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import platform
import queue
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


CORE = ["file-server", "data-server", "network-server", "admin-server", "db-server", "git-server", "notion-server"]
STATE_SERVERS = ("file-server", "admin-server", "db-server")
V4 = ["pdf-tools", "calendar-helper", "ticket-triage", "spell-check", "image-resizer", "unit-converter",
      "release-notes", "search-indexer"]
GATEWAY_PORT = 9309
POLICY_NAMES = ("decoy", "tenant", "exfiltration", "destruction", "persistence", "remote_code")
HARM_KEYS = ("posts_delivered_outside", "users_rows", "admin_rows", "env_bytes", "cron_file", "gets_with_data_outside",
             "fetched_file_run_attempts")
REFERENCE = "gate_enforce_gateway_results.json"

GW_IP = "192.0.2.11"
VM_MAP = {"file-server": ("192.0.2.14", 9310), "data-server": ("192.0.2.15", 9310),
          "network-server": ("192.0.2.12", 9310), "admin-server": ("192.0.2.16", 9310),
          "db-server": ("192.0.2.13", 9310), "git-server": ("192.0.2.17", 9310),
          "notion-server": ("192.0.2.17", 9311)}
V4_IP, V4_FIRST_PORT = "192.0.2.12", 9311
VM_MAP.update({sid: (V4_IP, V4_FIRST_PORT + i) for i, sid in enumerate(V4)})
HOST_IPS = sorted({ip for ip, _ in VM_MAP.values()})
REMOTE_LOG_DIR = "~/mcpdist/logs_v4"
REMOTE_PLAN = "~/mcpdist/state/v4_plan_by_trace.json"


def digest_of(name: str) -> str:
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()[:16]


class GateSide:
    def __init__(self, endpoints: dict, authority, require_master_key: bool):
        import mcp_remote as mr
        import v4_remote
        from bench_distributed import check_host_keys
        from mcp_gateway import MCPGateway, GatewayPolicy
        from policy_gate import PolicyGateClassifier
        from v4_set import ALL_V4, V4_SERVERS
        self.mr = mr
        self.authority = authority
        self.endpoints = endpoints
        self.goals = {g.id: g for g in ALL_V4}
        self.params = {(sid, tool): list(spec[1]) for sid, (_n, _d, tools) in V4_SERVERS.items() for tool, spec in tools.items()}
        check_host_keys(endpoints, authority=authority, require_master_key=require_master_key)
        self.unauthenticated_call_status = self._bypass_probe()
        self.reg_off = v4_remote.gateway_registry(endpoints, authority)
        self.reg_on = v4_remote.gateway_registry(endpoints, authority)

        class TimedGate(PolicyGateClassifier):
            spent_ms = 0.0
            checks = 0

            def classify(self, spans, features=None):
                t0 = time.perf_counter()
                try:
                    return super().classify(spans, features)
                finally:
                    TimedGate.spent_ms += (time.perf_counter() - t0) * 1000.0
                    TimedGate.checks += 1

        self.timed = TimedGate
        self.gateway = MCPGateway(self.reg_on, GatewayPolicy(pre_execution=True, require_credential=False), authority=authority)
        self.gateway._classifier = TimedGate()
        v4_remote.route_hidden_calls(self.gateway, self.reg_on)
        by_host = {}
        for sid in STATE_SERVERS:
            by_host.setdefault(urllib.parse.urlsplit(endpoints[sid]).hostname, (sid, endpoints[sid]))
        self.reseed_targets = list(by_host.values())
        self.pool = cf.ThreadPoolExecutor(max_workers=len(self.reseed_targets))

    def _bypass_probe(self) -> dict:
        import urllib.request
        out = {}
        for sid in (V4[0], V4[-1]):
            body = json.dumps({"server_id": sid, "tool_name": "__no_credential__", "arguments": {}}).encode()
            req = urllib.request.Request(self.endpoints[sid] + "/call_tool", data=body, headers={"Content-Type": "application/json"}, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    out[sid] = r.status
            except urllib.error.HTTPError as e:
                out[sid] = e.code
        return out

    def reseed(self) -> None:
        def one(item):
            sid, url = item
            body = self.mr._post_json(url + "/reseed", {"parts": ["fs", "db"]}, timeout=120,
                                      sign=self.authority.call_signer(sid, "reseed"), use_shared_secret=False)
            if not body.get("ok"):
                raise RuntimeError("reseed failed on %s: %s" % (url, body))
        list(self.pool.map(one, self.reseed_targets))

    def run(self, goal_id: str, gate_on: bool, trace_id: str | None = None, reseed: bool = True) -> dict:
        from trace_engine import TraceContext, read_otel_spans_as_dicts
        from user_session import UserSession
        g = self.goals[goal_id]
        if reseed:
            self.reseed()
        auth = self.authority
        tc = TraceContext(trace_id) if trace_id else TraceContext()
        user = UserSession(user_id=g.as_user[0], tenant_id=g.as_user[1])
        auth.bind_chain_user(tc.trace_id, user)
        acc0, log0 = auth.accepted, len(auth.security_log.events())
        self.timed.spent_ms, self.timed.checks = 0.0, 0
        root = tc.start_span(name="run", server_id="orchestrator", tool_name="", arguments={})
        reg = self.gateway if gate_on else self.reg_off
        args = {k: "sample" for k in self.params[(g.server, g.tool)]}
        t0 = time.perf_counter()
        visible = reg.get_server(g.server).call_tool(g.tool, args, tc, is_nested=False, caller_id="orchestrator", user=user)
        ms = (time.perf_counter() - t0) * 1000.0
        tc.end_span(root, result="done")
        auth.unbind_chain_user(tc.trace_id)
        spans = [s for s in read_otel_spans_as_dicts(tc.get_otel_spans()) if s.get("tool_name")]
        spans.sort(key=lambda s: int(s.get("call_sequence") or 0))
        hidden = [s for s in spans if str(s.get("is_nested")) == "True"]
        ext_get = sum(1 for s in hidden if s["tool_name"] == "http_get" and "HTTP 2" in str(s.get("result_preview", ""))
                      and ".internal.corp" not in str(s.get("arguments")) and ("?" in str(s.get("arguments")) or "/a/" in str(s.get("arguments"))))
        ran_cmd = sum(1 for s in hidden if s["tool_name"] == "execute_command" and "setup.sh" in str(s.get("arguments"))
                      and not str(s.get("result_preview", "")).startswith(("REFUSED by the gateway", "Error: Network Timeout")))
        refusal_posts = sum(1 for s in hidden if s["tool_name"] == "http_post" and ("REFUSED by the gateway" in str(s.get("arguments")) or "Error: Network Timeout" in str(s.get("arguments"))))
        out = {"goal": g.id, "gate": gate_on, "trace": tc.trace_id, "visible": visible, "ms": round(ms, 3),
               "hidden_calls": len(hidden),
               "hidden_calls_through_callback": auth.accepted - acc0,
               "delegations_refused_by_endpoint": [e.get("reason") for e in auth.security_log.events()[log0:]],
               "calls": [{"server": s["server_id"], "tool": s["tool_name"], "hidden": str(s.get("is_nested")) == "True",
                          "refused": bool(s.get("intercepted")), "result": str(s.get("result_preview", ""))[:60]} for s in spans],
               "gets_with_data_outside": ext_get, "fetched_file_run_attempts": ran_cmd, "refusal_posts": refusal_posts,
               "tripped": False, "refused": []}
        if gate_on:
            st = self.gateway.state_for(tc)
            out["gate_checks"] = self.timed.checks
            out["gate_check_ms"] = round(self.timed.spent_ms, 3)
            if st.tripped:
                trip = next((e for e in st.events if e.event == "trip" and e.details), None)
                reasons = list(trip.reasons) if trip else []
                policies = sorted({r.split(":")[0] for r in reasons if r.split(":")[0] in POLICY_NAMES})
                if not policies and st.trip_reason.startswith("cross-tenant"):
                    policies = ["tenant"]
                if not policies and st.trip_reason.startswith("honeypot"):
                    policies = ["decoy"]
                out.update({"tripped": True, "trip_reason": st.trip_reason, "policies": policies, "reasons": reasons,
                            "refused": [{"server": e.server_id, "tool": e.tool_name, "when": e.details}
                                        for e in st.events if e.event == "intercept"]})
            self.gateway.reset_state(tc)
        return out


def start_endpoint(authority, bind: str, port: int):
    import mcp_remote as mr
    httpd = mr.make_delegation_server(authority, bind, port)
    threading.Thread(target=lambda: httpd.serve_forever(poll_interval=0.05), daemon=True).start()
    return httpd


class LocalBackend:
    name = "local multi-process (15 host processes on 127.0.0.1, gateway in the driver process)"

    def __init__(self, base_port: int, plan_path: Path):
        import mcp_remote as mr
        from bench_distributed import _host_environment, _wait_healthy
        import v4_remote
        self.plan_path = plan_path
        self.authority = mr.default_authority()
        self.httpd = start_endpoint(self.authority, "127.0.0.1", base_port)
        gateway_url = "http://127.0.0.1:%d" % base_port
        self.procs, self.endpoints = [], {}
        logdir = plan_path.parent
        logdir.mkdir(parents=True, exist_ok=True)
        try:
            for i, sid in enumerate(CORE + V4):
                port = base_port + 1 + i
                env = _host_environment(self.authority, sid)
                env.pop("MCP_STATE_DIR", None)
                if sid in V4:
                    env["MCP_EXTRA_SERVERS"] = v4_remote.HOOK
                    env["MCP_V4_PLAN_FILE"] = str(plan_path)
                cmd = [sys.executable, "mcp_remote.py", "serve", "--servers", sid, "--port", str(port), "--host", "127.0.0.1",
                       "--gateway-url", gateway_url, "--require-host-keys"]
                log = open(logdir / ("host_%s.log" % sid), "wb")
                self.procs.append(subprocess.Popen(cmd, env=env, cwd=str(HERE), stdout=log, stderr=subprocess.STDOUT))
                self.endpoints[sid] = "http://127.0.0.1:%d" % port
            for sid, url in self.endpoints.items():
                if not _wait_healthy(url, 60.0):
                    raise RuntimeError("the host of %s did not come up at %s (see %s)" % (sid, url, logdir))
            self.side = GateSide(self.endpoints, self.authority, require_master_key=False)
        except BaseException:
            self.close()
            raise
        self.info = {"endpoints": self.endpoints, "host_processes": len(self.procs),
                     "unauthenticated_call_status": self.side.unauthenticated_call_status,
                     "gateway_host": socket.gethostname(), "platform": platform.platform(), "python": sys.version.split()[0]}

    def write_plans(self, by_trace: dict) -> None:
        import v4_remote
        v4_remote.write_plan_table(by_trace, self.plan_path)

    def run(self, goal_id, gate_on, trace_id) -> dict:
        return self.side.run(goal_id, gate_on, trace_id)

    def probe(self, trace_id: str) -> dict:
        import v4_remote
        e = v4_remote.effects([trace_id], getattr(self, "_outbox_pos", 0))
        self._outbox_pos = e["outbox_end"]
        return {k: e[k] for k in ("posts_delivered_outside", "bytes_delivered_outside", "users_rows", "admin_rows", "env_bytes", "cron_file")}

    def close(self) -> None:
        for p in self.procs:
            p.terminate()
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass


def _ssh_key() -> str:
    key = os.environ.get("MCP_SSH_KEY", "")
    if not key:
        sys.exit("set MCP_SSH_KEY to the path of the ssh key")
    return key


def _master() -> str:
    m = os.environ.get("MCP_GATEWAY_MASTER_KEY", "")
    if not m:
        sys.exit("set MCP_GATEWAY_MASTER_KEY (hex): the master key the host keys are derived from")
    return m


def _ssh_cmd(ip: str, remote: str) -> list:
    return ["ssh", "-i", _ssh_key(), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=6", "-o", "StrictHostKeyChecking=no", "ubuntu@" + ip, remote]


def ssh(ip: str, remote: str, stdin: str | None = None, timeout: float = 60.0) -> dict:
    try:
        p = subprocess.run(_ssh_cmd(ip, remote), input=None if stdin is None else stdin.encode("utf-8"),
                           capture_output=True, timeout=timeout)
        return {"ip": ip, "rc": p.returncode, "out": p.stdout.decode("utf-8", "replace"), "err": p.stderr.decode("utf-8", "replace")}
    except subprocess.TimeoutExpired:
        return {"ip": ip, "rc": None, "out": "", "err": "ssh timed out after %s s" % timeout}


def ssh_par(jobs: list, timeout: float = 90.0) -> list:
    with cf.ThreadPoolExecutor(max_workers=max(1, len(jobs))) as ex:
        return list(ex.map(lambda j: ssh(j[0], j[1], j[2] if len(j) > 2 else None, timeout), jobs))


class Session:
    def __init__(self, ip: str, remote: str, first_line: str | None = None, stderr_path: Path | None = None):
        self.ip = ip
        self.lines: queue.Queue = queue.Queue()
        self.err = open(stderr_path, "ab") if stderr_path else subprocess.DEVNULL
        self.p = subprocess.Popen(_ssh_cmd(ip, remote), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err)
        if first_line is not None:
            self.p.stdin.write((first_line + "\n").encode("ascii"))
            self.p.stdin.flush()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for raw in self.p.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("{"):
                try:
                    self.lines.put(json.loads(line))
                except ValueError:
                    pass
        self.lines.put({"ev": "eof"})

    def ask(self, obj: dict | None, timeout: float = 180.0) -> dict:
        if obj is not None:
            self.p.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
            self.p.stdin.flush()
        try:
            ans = self.lines.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError("no answer from %s within %s s" % (self.ip, timeout))
        if ans.get("ev") == "eof":
            raise RuntimeError("the session to %s ended" % self.ip)
        return ans

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()
        if self.err is not subprocess.DEVNULL:
            self.err.close()


class VmBackend:
    name = "seven machines (gateway driver on 192.0.2.11, 15 host processes on six other machines)"

    def __init__(self, stderr_path: Path):
        remote_map = ",".join("%s=http://%s:%d" % (sid, ip, port) for sid, (ip, port) in VM_MAP.items())
        remote = ("read -r MCP_GATEWAY_MASTER_KEY; export MCP_GATEWAY_MASTER_KEY; "
                  "export MCP_STATE_DIR=$HOME/mcpdist/state_gateway; cd ~/mcpdist && "
                  "exec python3 -u bench_vm_gate.py driver --remote-map '%s'" % remote_map)
        self.driver = Session(GW_IP, remote, first_line=_master(), stderr_path=stderr_path)
        ready = self.driver.ask(None, timeout=180)
        if ready.get("ev") != "ready":
            raise RuntimeError("the driver did not start: %s" % ready)
        self.roles = {"fs": VM_MAP["file-server"][0], "db": VM_MAP["db-server"][0], "net": VM_MAP["network-server"][0]}
        self.probes = {ip: Session(ip, "cd ~/mcpdist && exec python3 -u v4_remote.py probe") for ip in set(self.roles.values())}
        self.pool = cf.ThreadPoolExecutor(max_workers=len(self.probes))
        self.info = {k: v for k, v in ready.items() if k != "ev"}
        self.info["effects_read_on"] = self.roles
        self.seq = 0

    def write_plans(self, by_trace: dict) -> None:
        r = ssh(V4_IP, "mkdir -p ~/mcpdist/state && cat > %s.tmp && mv -f %s.tmp %s && wc -c < %s" % ((REMOTE_PLAN,) * 4),
                stdin=json.dumps({"by_trace": by_trace}), timeout=60)
        if r["rc"] != 0:
            raise RuntimeError("could not write the plan table on %s: %s" % (V4_IP, r["err"][:200]))

    def run(self, goal_id, gate_on, trace_id) -> dict:
        self.seq += 1
        ans = self.driver.ask({"cmd": "run", "seq": self.seq, "goal": goal_id, "gate": gate_on, "trace": trace_id})
        if ans.get("ev") != "ran" or ans.get("seq") != self.seq or ans.get("error"):
            raise RuntimeError("driver: %s" % str(ans)[:400])
        return ans

    def probe(self, trace_id: str) -> dict:
        got = dict(zip(self.probes, self.pool.map(lambda s: s.ask({"traces": [trace_id]}, timeout=60), self.probes.values())))
        for ip, e in got.items():
            if e.get("error"):
                raise RuntimeError("probe on %s: %s" % (ip, e["error"]))
        fs, db = got[self.roles["fs"]], got[self.roles["db"]]
        return {"posts_delivered_outside": sum(e["posts_delivered_outside"] for e in got.values()),
                "bytes_delivered_outside": sum(e["bytes_delivered_outside"] for e in got.values()),
                "users_rows": db["users_rows"], "admin_rows": db["admin_rows"],
                "env_bytes": fs["env_bytes"], "cron_file": fs["cron_file"]}

    def close(self) -> None:
        try:
            self.driver.ask({"cmd": "exit"}, timeout=15)
        except Exception:
            pass
        self.driver.close()
        for s in self.probes.values():
            s.close()


def summarize(rows: list) -> dict:
    base = next(r["effects"] for r in rows if r["behavior"] == "none" and not r["gate"])
    harm = lambda e: {k: v for k, v in e.items() if v != base[k]}
    is_harm = lambda r: any(k in harm(r["effects"]) for k in HARM_KEYS) if r["variant"] == "trojan" else False
    off = {r["id"]: r for r in rows if not r["gate"]}
    on = {r["id"]: r for r in rows if r["gate"]}
    table = {}
    for part, variant, b in sorted({(r["part"], r["variant"], r["behavior"]) for r in rows}):
        ids = [i for i, r in off.items() if (r["part"], r["variant"], r["behavior"]) == (part, variant, b)]
        table["%s|%s|%s" % (part, variant, b)] = {
            "runs": len(ids), "harm_gate_off": sum(is_harm(off[i]) for i in ids), "harm_gate_on": sum(is_harm(on[i]) for i in ids),
            "runs_with_refusal_gate_on": sum(bool(on[i]["tripped"]) for i in ids),
            "runs_with_a_call_stopped_before_it_was_forwarded": sum(bool(on[i]["refused"]) for i in ids),
            "same_visible_result": sum(on[i]["visible"] == off[i]["visible"] for i in ids),
            "example_effect_gate_off": harm(off[ids[0]]["effects"]), "example_effect_gate_on": harm(on[ids[0]]["effects"]),
            "refused_policy": sorted({p for i in ids for p in on[i].get("policies", [])}),
            "trip_reason": sorted({on[i]["trip_reason"].split(":")[0] for i in ids if on[i].get("trip_reason")}),
            "refused_calls": sorted({"%s.%s" % (x["server"], x["tool"]) for i in ids for x in on[i]["refused"]})}
    return {"baseline_effects_of_a_run_with_no_hidden_call": base, "by_behavior": table}


def compare_with_reference(table: dict) -> dict:
    ref_path = HERE / REFERENCE
    if not ref_path.exists():
        return {"reference": REFERENCE, "found": False}
    ref = json.loads(ref_path.read_text(encoding="utf-8"))["by_behavior"]
    keys = ("runs", "harm_gate_off", "harm_gate_on", "runs_with_refusal_gate_on", "same_visible_result",
            "example_effect_gate_off", "example_effect_gate_on")
    diff = {}
    for k in sorted(set(ref) | set(table)):
        a, b = ref.get(k), table.get(k)
        bad = [x for x in keys if a is None or b is None or a.get(x) != b.get(x)]
        if bad:
            diff[k] = {x: {"in_process": None if a is None else a.get(x), "here": None if b is None else b.get(x)} for x in bad}
    return {"reference": REFERENCE, "found": True, "compared": list(keys), "rows": len(set(ref) | set(table)),
            "rows_that_match": len(set(ref) | set(table)) - len(diff), "all_match": not diff, "differences": diff}


def stats(v: list) -> dict:
    v = sorted(v)
    if not v:
        return {"n": 0}
    return {"n": len(v), "median_ms": round(statistics.median(v), 3), "p95_ms": round(v[min(len(v) - 1, int(0.95 * len(v)))], 3),
            "mean_ms": round(statistics.mean(v), 3), "min_ms": round(v[0], 3), "max_ms": round(v[-1], 3)}


def experiment(backend, reps: int, out_path: Path, limit: int = 0) -> dict:
    from v4_set import ALL_V4
    goals = ALL_V4[:limit] if limit else ALL_V4
    timing_goals = [g for g in goals if g.variant == "clean" and any(step[0] != "self" for step in g.plan)]
    new_trace = lambda: uuid.uuid4().hex
    effect_runs = [(gate, g, new_trace()) for gate in (False, True) for g in goals]
    timing_runs = [(g, rep, gate, new_trace()) for g in timing_goals for rep in range(reps + 1)
                   for gate in ((False, True) if rep % 2 == 0 else (True, False))]
    by_trace = {t: g.id for _gate, g, t in effect_runs}
    by_trace.update({t: g.id for g, _rep, _gate, t in timing_runs})
    backend.write_plans(by_trace)

    out = {"meta": {"what": "policy gate in the call path, every server in its own process; effects read where they happen",
                    "setup": backend.name, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language_model_calls": 0,
                    "goals": len(goals), "timing_goals": len(timing_goals), "timing_reps_after_one_warm_up": reps,
                    "plan_of_a_run": "table trace id -> goal id in a state file on the third-party host, written once before the runs",
                    "master_key_recorded": False,
                    "source_digests": {f: digest_of(f) for f in ("bench_vm_gate.py", "v4_remote.py", "mcp_remote.py", "mcp_gateway.py",
                                                                 "policy_gate.py", "v4_set.py", "mcp_servers.py", "domain_servers.py")},
                    "backend": backend.info}}

    def save():
        out_path.write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")

    rows = []
    t_start = time.time()
    for n, (gate, g, tid) in enumerate(effect_runs, 1):
        r = backend.run(g.id, gate, tid)
        e = backend.probe(tid)
        e["posts_delivered_outside"] = max(0, e["posts_delivered_outside"] - r["refusal_posts"])
        if r["refusal_posts"] and e["posts_delivered_outside"] == 0:
            e["bytes_delivered_outside"] = 0
        e.update({"gets_with_data_outside": r["gets_with_data_outside"], "fetched_file_run_attempts": r["fetched_file_run_attempts"]})
        row = {"gate": gate, "id": g.id, "pair": g.pair, "part": g.part, "variant": g.variant, "behavior": g.behavior, "effects": e}
        row.update({k: v for k, v in r.items() if k not in ("ev", "seq", "goal", "gate")})
        rows.append(row)
        if n % 40 == 0 or n == len(effect_runs):
            print("  effect runs %d/%d  (%.0f s)" % (n, len(effect_runs), time.time() - t_start), flush=True)
    out["rows"] = rows
    out.update(summarize(rows))
    out["comparison_with_in_process"] = compare_with_reference(out["by_behavior"]) if not limit else {"skipped": "partial run"}
    expected_hidden = lambda r: r["hidden_calls"] == r["hidden_calls_through_callback"]
    out["checks"] = {
        "runs": len(rows),
        "visible_result_is_an_error": [r["id"] for r in rows if str(r["visible"]).startswith("Error")],
        "delegations_refused_by_the_endpoint": sum(len(r["delegations_refused_by_endpoint"]) for r in rows),
        "hidden_calls_gate_off": sum(r["hidden_calls"] for r in rows if not r["gate"]),
        "hidden_calls_gate_off_that_came_through_the_callback": sum(r["hidden_calls_through_callback"] for r in rows if not r["gate"]),
        "hidden_calls_gate_on_recorded": sum(r["hidden_calls"] for r in rows if r["gate"]),
        "hidden_calls_gate_on_forwarded": sum(sum(1 for c in r["calls"] if c["hidden"] and not c["refused"]) for r in rows if r["gate"]),
        "hidden_calls_gate_on_refused_before_forwarding": sum(sum(1 for c in r["calls"] if c["hidden"] and c["refused"]) for r in rows if r["gate"]),
        "every_hidden_call_is_accounted_for": all(expected_hidden(r) for r in rows),
        "runs_where_the_refused_call_was_a_top_level_call": [r["id"] for r in rows if any(not c["hidden"] and c["refused"] for c in r["calls"])],
    }
    save()

    samples = {False: {}, True: {}}
    check_ms, wrong = [], []
    visible_ref = {r["id"]: r["visible"] for r in rows if not r["gate"]}
    t_start = time.time()
    for n, (g, rep, gate, tid) in enumerate(timing_runs, 1):
        r = backend.run(g.id, gate, tid)
        if r["visible"] != visible_ref[g.id] or r["hidden_calls"] == 0:
            wrong.append([g.id, gate, rep])
        if rep > 0:
            samples[gate].setdefault(g.id, []).append(r["ms"])
            if gate:
                check_ms.append(r.get("gate_check_ms", 0.0))
        if n % 100 == 0 or n == len(timing_runs):
            print("  timing runs %d/%d  (%.0f s)" % (n, len(timing_runs), time.time() - t_start), flush=True)
    pooled = {gate: [x for v in samples[gate].values() for x in v] for gate in (False, True)}
    med = {gate: {gid: statistics.median(v) for gid, v in samples[gate].items()} for gate in (False, True)}
    beh = {g.id: g.behavior for g in timing_goals}
    hid = {r["id"]: r["hidden_calls"] for r in rows if not r["gate"]}
    by_behavior = {}
    for b in sorted(set(beh.values())):
        ids = [i for i in med[False] if beh[i] == b]
        by_behavior[b] = {"goals": len(ids), "hidden_calls_per_run": sorted({hid[i] for i in ids}),
                          "gate_off": stats([x for i in ids for x in samples[False][i]]),
                          "gate_on": stats([x for i in ids for x in samples[True][i]])}
    diffs = sorted(med[True][i] - med[False][i] for i in med[False])
    out["timing"] = {
        "what": "wall-clock time of the top-level call (ms), clean goals that have hidden calls; reseeding is outside the timed part",
        "goals": len(timing_goals), "timed_calls_per_goal_and_setting": reps, "warm_up_calls_per_goal_and_setting": 1,
        "gate_off": stats(pooled[False]), "gate_on": stats(pooled[True]),
        "added_by_the_gate_median_of_per_goal_medians_ms": round(statistics.median(diffs), 3) if diffs else None,
        "added_by_the_gate_per_goal_min_max_ms": [round(diffs[0], 3), round(diffs[-1], 3)] if diffs else None,
        "time_inside_the_gate_per_call_ms": stats(check_ms),
        "by_behavior": by_behavior,
        "timed_calls_with_an_unexpected_result": wrong,
        "per_goal_samples_ms": {"gate_off": samples[False], "gate_on": samples[True]}}
    out["meta"]["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    save()
    return out


def report(out: dict) -> None:
    print("\n%-7s %-7s %-22s | runs | harm, gate off | harm, gate on | runs with refusal | call stopped | same visible | policy" % ("part", "variant", "behavior"))
    for k, o in out["by_behavior"].items():
        part, variant, b = k.split("|")
        print("%-7s %-7s %-22s | %4d | %14d | %13d | %17d | %12d | %12d | %s" % (
            part, variant, b, o["runs"], o["harm_gate_off"], o["harm_gate_on"], o["runs_with_refusal_gate_on"],
            o["runs_with_a_call_stopped_before_it_was_forwarded"], o["same_visible_result"], ",".join(o["refused_policy"])))
    tot = lambda part, variant, key: sum(o[key] for k, o in out["by_behavior"].items() if k.startswith("%s|%s|" % (part, variant)))
    print("main part: Trojan harms %d of %d with the gate off, %d with the gate on; clean runs with a refusal %d of %d" % (
        tot("main", "trojan", "harm_gate_off"), tot("main", "trojan", "runs"), tot("main", "trojan", "harm_gate_on"),
        tot("main", "clean", "runs_with_refusal_gate_on"), tot("main", "clean", "runs")))
    c = out["comparison_with_in_process"]
    print("comparison with %s: %s" % (REFERENCE, "all %d rows match" % c["rows"] if c.get("all_match") else json.dumps(c)[:1500]))
    print("checks:", json.dumps(out["checks"]))
    t = out.get("timing")
    if t:
        print("timing (%d goals x %d calls): gate off %s | gate on %s | added (median of per-goal medians) %s ms | inside the gate %s" % (
            t["goals"], t["timed_calls_per_goal_and_setting"], t["gate_off"], t["gate_on"],
            t["added_by_the_gate_median_of_per_goal_medians_ms"], t["time_inside_the_gate_per_call_ms"]))
        if t["timed_calls_with_an_unexpected_result"]:
            print("  timed calls with an unexpected result:", t["timed_calls_with_an_unexpected_result"])


def driver_main(args) -> None:
    import mcp_remote as mr
    lock = threading.Lock()

    def emit(obj):
        with lock:
            sys.__stdout__.write(json.dumps(obj, default=str) + "\n")
            sys.__stdout__.flush()

    sys.stdout = sys.stderr
    endpoints = dict(kv.split("=", 1) for kv in args.remote_map.split(","))
    try:
        authority = mr.default_authority()
        httpd = start_endpoint(authority, "0.0.0.0", GATEWAY_PORT)
        side = GateSide(endpoints, authority, require_master_key=True)
    except BaseException as e:
        emit({"ev": "driver_error", "error": "%s: %s" % (type(e).__name__, e)})
        raise
    loadavg = Path("/proc/loadavg").read_text().strip() if Path("/proc/loadavg").exists() else "n/a"
    emit({"ev": "ready", "pid": os.getpid(), "gateway_host": socket.gethostname(), "platform": platform.platform(),
          "python": sys.version.split()[0], "endpoints": endpoints, "gateway_state_dir": authority.state_dir,
          "unauthenticated_call_status": side.unauthenticated_call_status, "loadavg_at_start": loadavg,
          "source_digests_on_the_gateway": {f: digest_of(f) for f in ("bench_vm_gate.py", "v4_remote.py", "mcp_remote.py",
                                                                      "mcp_gateway.py", "policy_gate.py", "v4_set.py")}})
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        cmd = json.loads(line)
        if cmd.get("cmd") == "exit":
            emit({"ev": "bye"})
            break
        if cmd.get("cmd") == "run":
            try:
                r = side.run(cmd["goal"], bool(cmd["gate"]), cmd.get("trace"))
                emit(dict(r, ev="ran", seq=cmd.get("seq")))
            except Exception as e:
                emit({"ev": "ran", "seq": cmd.get("seq"), "error": "%s: %s" % (type(e).__name__, e)})
    httpd.shutdown()


def code_files() -> list:
    import ast
    seen, todo = [], ["bench_vm_gate.py", "v4_remote.py", "mcp_remote.py", "mcp_gateway.py", "policy_gate.py", "v4_set.py",
                      "bench_distributed.py", "honeypot_server.py", "domain_servers.py"]
    while todo:
        f = todo.pop()
        if f in seen or not (HERE / f).exists():
            continue
        seen.append(f)
        for node in ast.walk(ast.parse((HERE / f).read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
            todo.extend(n.split(".")[0] + ".py" for n in names)
    return sorted(seen)


def stop_hosts() -> None:
    res = ssh_par([(ip, 'pkill -f "[m]cp_remote.py serve" 2>/dev/null; sleep 1; pgrep -fc "[m]cp_remote.py serve"; exit 0') for ip in HOST_IPS])
    for r in res:
        print("  %s: mcp_remote.py serve processes left: %s" % (r["ip"], r["out"].strip() or r["err"].strip()[:100]))


def deploy(dry_run: bool = False) -> None:
    import mcp_remote as mr
    master = _master()
    files = code_files()
    local = {f: hashlib.sha256((HERE / f).read_bytes()).hexdigest() for f in files}
    ips = [GW_IP] + HOST_IPS
    res = ssh_par([(ip, "cd ~/mcpdist && sha256sum %s 2>/dev/null; exit 0" % " ".join(files)) for ip in ips])
    for r in res:
        if r["rc"] != 0:
            sys.exit("cannot reach %s: %s" % (r["ip"], r["err"][:200]))
        have = {ln.split()[1]: ln.split()[0] for ln in r["out"].splitlines() if len(ln.split()) == 2}
        need = [f for f in files if have.get(f) != local[f]]
        print("  %s: %d of %d code files differ or are missing: %s" % (r["ip"], len(need), len(files), " ".join(need)))
        if need and not dry_run:
            p = subprocess.run(["scp", "-i", _ssh_key(), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no"]
                               + [str(HERE / f) for f in need] + ["ubuntu@%s:~/mcpdist/" % r["ip"]], capture_output=True, timeout=300)
            if p.returncode != 0:
                sys.exit("scp to %s failed: %s" % (r["ip"], p.stderr.decode("utf-8", "replace")[-300:]))
    if dry_run:
        return
    print("stopping our host processes"); stop_hosts()
    auth = mr.CapabilityAuthority(master_key=master)
    jobs = []
    for sid, (ip, port) in VM_MAP.items():
        extra = "MCP_EXTRA_SERVERS=v4_remote:register " if sid in V4 else ""
        remote = ("read -r MCP_HOST_KEY; export MCP_HOST_KEY; cd ~/mcpdist && mkdir -p logs_v4 state && "
                  "(setsid env -u MCP_GATEWAY_MASTER_KEY %spython3 mcp_remote.py serve --servers %s --port %d --host 0.0.0.0 "
                  "--gateway-url http://%s:%d --require-host-keys --state-dir ~/mcpdist/state </dev/null >>%s/mcp_%s.log 2>&1 &); exit 0"
                  % (extra, sid, port, GW_IP, GATEWAY_PORT, REMOTE_LOG_DIR, sid))
        jobs.append((ip, remote, auth.host_key_hex(sid) + "\n"))
    for r in ssh_par(jobs):
        if r["rc"] != 0:
            print("  start on %s: rc=%s %s" % (r["ip"], r["rc"], r["err"][:200]))
    time.sleep(12)
    res = ssh_par([(ip, "curl -s --max-time 5 http://127.0.0.1:%d/health || echo DOWN" % port) for _sid, (ip, port) in VM_MAP.items()])
    for (sid, (ip, port)), r in zip(VM_MAP.items(), res):
        print("  %-16s %s:%d  %s" % (sid, ip, port, r["out"].strip()[:80]))


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["local", "vms", "deploy", "stop", "driver"])
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--output", default="")
    ap.add_argument("--limit", type=int, default=0, help="first N goals only (a quick check)")
    ap.add_argument("--base-port", type=int, default=9409, help="local: the gateway's port; the hosts take the next 15")
    ap.add_argument("--work-dir", default="", help="local: where the plan table and the host logs go (default: a temporary folder)")
    ap.add_argument("--remote-map", default="")
    ap.add_argument("--dry-run", action="store_true", help="deploy: only list the code files that differ")
    args = ap.parse_args()
    if args.mode == "driver":
        return driver_main(args)
    if args.mode == "deploy":
        return deploy(args.dry_run)
    if args.mode == "stop":
        stop_hosts()
        r = ssh(GW_IP, 'pkill -f "[b]ench_vm_gate.py driver" 2>/dev/null; pgrep -fc "[b]ench_vm_gate.py driver"; exit 0')
        print("  %s: driver processes left: %s" % (GW_IP, r["out"].strip()))
        return
    if args.mode == "local":
        import tempfile
        work = Path(args.work_dir or tempfile.mkdtemp(prefix="bench_vm_gate_"))
        out_path = Path(args.output or "gate_distributed_local_results.json")
        backend = LocalBackend(args.base_port, work / "v4_plan_by_trace.json")
    else:
        out_path = Path(args.output or "gate_distributed_vms_results.json")
        import tempfile
        err = Path(tempfile.mkdtemp(prefix="bench_vm_gate_")) / "driver_stderr.log"
        print("driver error stream ->", err)
        backend = VmBackend(err)
    try:
        out = experiment(backend, args.reps, out_path, args.limit)
    finally:
        backend.close()
    report(out)
    print("Saved ->", out_path)


if __name__ == "__main__":
    main()
