import json
import os
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.chdir(HERE)
os.environ.setdefault("MCP_RUN_TAG", "v3fix_20261125")

import vm_stage2_ctl_v3 as C

try:
    C.RAW_DIR.rmdir()
except OSError:
    pass
RES = Path(os.path.expanduser(os.environ["MCP_RESULTS_DIR"]))
C.HERE = RES
C.RAW_DIR = RES / "raw"
C.RAW_DIR.mkdir(parents=True, exist_ok=True)
C.SSH_KEY = os.path.expanduser(os.environ["MCP_SSH_KEY"])
C._master_cache.append(os.environ["MCP_GATEWAY_MASTER_KEY"].strip())

LOGDIR = "~/mcpdist/logs_rerun_20261125"
_orig_ssh_cmd = C._ssh_cmd


def _ssh_cmd(ip, remote, connect_timeout=10):
    cmd = _orig_ssh_cmd(ip, remote.replace("~/mcp_", LOGDIR + "/mcp_"), connect_timeout)
    return cmd[:1] + ["-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"] + cmd[1:]


C._ssh_cmd = _ssh_cmd


def hosts() -> int:
    out = {}
    for sid, (ip, port) in C.SERVERS.items():
        r = C.ssh(ip, f'pgrep -af "[m]cp_remote.py serve --servers {sid} --port {port} "')
        lines = [ln for ln in r["out"].splitlines() if ln.strip()]
        if len(lines) == 1 and "--state-dir" in lines[0] and C.curl_health(sid):
            out[sid] = "running, pid " + lines[0].split()[0]
            continue
        for ln in lines:
            C.kill_pid(ip, int(ln.split()[0]))
        s = C.start_host(ip, sid, port, "state")
        out[sid] = "started (ssh rc %s), healthy after %s s" % (s["rc"], C.wait_health(sid, 40))
    healthy = {sid: C.curl_health(sid) for sid in C.SERVERS}
    probe = C.bypass_probe()
    ok = all(healthy.values()) and list(probe.values()) == ["401", "401", "401", "200"]
    print(json.dumps({"hosts": out, "all_healthy": all(healthy.values()), "direct_call_probe": probe, "ok": ok}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.argv = sys.argv[1:]
    if sys.argv and sys.argv[0] == "hosts":
        sys.exit(hosts())
    runpy.run_path(sys.argv[0], run_name="__main__")
