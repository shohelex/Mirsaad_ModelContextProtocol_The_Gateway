from __future__ import annotations

import tempfile
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import vm_stage2_ctl_v3 as C

HERE = C.HERE
sys.path.insert(0, str(HERE))
from make_test_pki import make_pki

THIRD, TARGET = "192.0.2.16", "192.0.2.12"
GWD = "~/mcpdist/state_gateway/tls_test"
HOSTD = "~/mcpdist/state/tls_test"


def scp_files(ip: str, files: list, remote_dir: str) -> None:
    C.ssh(ip, f"mkdir -p {remote_dir} && chmod 700 {remote_dir}")
    for f in files:
        p = subprocess.run(["scp", "-q", "-i", C.SSH_KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", str(f),
                            f"ubuntu@{ip}:{remote_dir}/"], capture_output=True)
        if p.returncode != 0:
            raise RuntimeError(f"scp {f} to {ip}: {p.stderr.decode()[:200]}")
    C.ssh(ip, f"chmod 600 {remote_dir}/*")


def start_test_host(server: str, port: int, key_hex: str) -> int:
    cmd = ("read -r MCP_HOST_KEY; export MCP_HOST_KEY; cd ~/mcpdist && (setsid env -u MCP_GATEWAY_MASTER_KEY "
           f"python3 mcp_remote.py serve --servers {server} --port {port} --host 0.0.0.0 "
           f"--gateway-url https://{C.GW}:9319 --require-host-keys --no-state "
           f"--tls-ca {HOSTD}/ca.pem --tls-cert {HOSTD}/{server}.pem --tls-key {HOSTD}/{server}.key "
           f"</dev/null >>~/mcp_stage3_tls_{server}.log 2>&1 &); exit 0")
    return C.ssh(TARGET, cmd, stdin=key_hex + "\n")["rc"]


def pids(ip: str, pat: str) -> list:
    return [int(x) for x in C.ssh(ip, f'pgrep -f "{pat}"')["out"].split() if x.strip().isdigit()]


def send_from(ip: str, req: dict, cert: str | None, key: str | None, ca: str, plain: bool = False) -> dict:
    flags = f"--ca {ca}" + (f" --cert {cert} --key {key}" if cert else "") + (" --plain" if plain else "")
    r = C.ssh(ip, f"python3 ~/mcpdist/vm_stage3_tls_sender.py {flags}",
              stdin=json.dumps({"url": req["url"], "body": req["body"], "headers": req["headers"]}), timeout=60)
    try:
        return json.loads(r["out"].strip().splitlines()[-1])
    except Exception:
        return {"status": None, "error": "no output", "stderr": r["err"][:120]}


def outbox_count(trace: str) -> int:
    r = C.ssh(TARGET, f"grep -c -F '{trace}' ~/mcpdist/.sandbox/outbox/posts.jsonl; true")
    try:
        return int(r["out"].strip().splitlines()[-1])
    except Exception:
        return -1


def main():
    scratch = Path(os.environ.get("MCP_TLS_SCRATCH") or (Path(tempfile.gettempdir()) / "mcp_tls_pki"))
    if scratch.exists():
        shutil.rmtree(scratch)
    pki = make_pki(scratch, ["gateway", "rogue-server", "network-server", "third-machine"])
    pki.issue("gateway", tag="clone")
    pki.issue("rogue-server", tag="clone")
    ca = pki.ca_file
    out = {"meta": {"what": "TLS with client certificates across machines; requests captured and sent from another machine",
                    "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language_model_calls": 0, "master_key_recorded": False,
                    "authority": "throw-away test authority made on the authors' machine; its key was never written to a file",
                    "certificates_valid_days": 2}}
    cert = lambda n, tag="": (pki.files[f"{n}{('-' + tag) if tag else ''}"])
    d = None
    started = []
    try:
        scp_files(C.GW, [ca, cert("gateway")[0], cert("gateway")[1], cert("rogue-server")[0], cert("network-server")[0]], GWD)
        scp_files(TARGET, [ca, *cert("rogue-server"), *cert("network-server")], HOSTD)
        scp_files(THIRD, [ca, *cert("third-machine"), *cert("gateway", "clone"), *cert("rogue-server", "clone")], HOSTD)
        out["meta"]["files_on_machines"] = {ip: C.ssh(ip, f"ls -l {dd} | awk '{{print $1, $9}}' | tail -n +2", timeout=30)["out"].split("\n")
                                            for ip, dd in ((C.GW, GWD), (TARGET, HOSTD), (THIRD, HOSTD))}
        out["meta"]["port_9321_9322_free_before"] = C.ssh(TARGET, "ss -ltn | grep -cE ':932[12] '")["out"].strip() == "0"
        for server, port in (("rogue-server", 9321), ("network-server", 9322)):
            out["meta"][f"start_{server}_rc"] = start_test_host(server, port, C.host_key_hex(server))
        time.sleep(6)
        d = C.Driver("vm_stage3_tls_driver.py", f"--cert-dir {GWD}", "tls", ready_timeout=120)
        out["meta"]["gateway_driver_pid"] = d.pid
        out["honest"] = d.call({"cmd": "honest"}, "honest", 120)
        made = d.call({"cmd": "craft"}, "crafted", 60)
        reqs = {r["id"]: r for r in made["requests"]}
        out["crafted"] = {k: {"kind": v["kind"], "label": v["label"], "url": v["url"]} for k, v in reqs.items()}
        out["fingerprints_prefix"] = {k: made[k] for k in ("gateway_fp", "rogue_fp", "network_fp")}
        res = {}
        rd = HOSTD
        res["call_control_sent_by_the_gateway"] = d.call({"cmd": "send_as_gateway", "id": "call_control_sent_by_the_gateway"}, "sent", 60)["result"]
        res["call_captured_a__certificate_with_another_name"] = send_from(
            THIRD, reqs["call_captured_a"], f"{rd}/third-machine.pem", f"{rd}/third-machine.key", f"{rd}/ca.pem")
        res["call_captured_b__second_certificate_named_like_the_gateway"] = send_from(
            THIRD, reqs["call_captured_b"], f"{rd}/gateway-clone.pem", f"{rd}/gateway-clone.key", f"{rd}/ca.pem")
        res["delegation_control_sent_by_the_host_machine"] = send_from(
            TARGET, reqs["delegation_control_sent_by_the_host"], f"{rd}/rogue-server.pem", f"{rd}/rogue-server.key", f"{rd}/ca.pem")
        res["delegation_captured_a__certificate_with_another_name"] = send_from(
            THIRD, reqs["delegation_captured_a"], f"{rd}/third-machine.pem", f"{rd}/third-machine.key", f"{rd}/ca.pem")
        res["delegation_captured_b__second_certificate_named_like_the_untrusted_server"] = send_from(
            THIRD, reqs["delegation_captured_b"], f"{rd}/rogue-server-clone.pem", f"{rd}/rogue-server-clone.key", f"{rd}/ca.pem")
        res["call_no_client_certificate"] = send_from(THIRD, reqs["call_captured_a"], None, None, f"{rd}/ca.pem")
        res["call_plain_http_to_the_tls_port"] = send_from(THIRD, reqs["call_captured_a"], None, None, f"{rd}/ca.pem", plain=True)
        out["sent"] = res
        time.sleep(1.0)
        out["gateway_report"] = d.call({"cmd": "report", "last": 40}, "report", 60)
        out["tool_ran_post_lines_in_outbox"] = {k: outbox_count(v["trace"]) for k, v in reqs.items()}
        out["time_of_run"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    finally:
        if d is not None:
            try:
                d.stop()
            except Exception:
                pass
        stops = {}
        for port in (9321, 9322):
            ps = pids(TARGET, f"[m]cp_remote.py serve --servers .* --port {port}")
            for p in ps:
                C.kill_pid(TARGET, p)
            stops[port] = ps
        out["stopped_test_hosts"] = stops
        out["removed"] = {ip: C.ssh(ip, f"rm -rf {dd}; ls {dd} 2>&1 | head -1", timeout=30)["out"].strip()
                          for ip, dd in ((C.GW, GWD), (TARGET, HOSTD), (THIRD, HOSTD))}
        shutil.rmtree(scratch, ignore_errors=True)
        out["local_scratch_removed"] = not scratch.exists()
        out["health_after"] = {sid: C.curl_health(sid) for sid in C.SERVERS}
        C.save_json(HERE / f"delegation_vms_tls_results_{C.TAG}.json", out)
    print(json.dumps({"sent": out.get("sent"), "tool_ran": out.get("tool_ran_post_lines_in_outbox"),
                      "honest": out.get("honest", {}).get("accepted_delta")}, indent=1))


if __name__ == "__main__":
    main()
