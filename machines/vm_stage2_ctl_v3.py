from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


SSH_KEY = os.environ.get("MCP_SSH_KEY", os.path.expanduser("~/.ssh/mcp_key.pem"))
MASTER_FILE = os.environ.get("MCP_MASTER_KEY_FILE", "master_key.txt")
TAG = os.environ.get("MCP_RUN_TAG", "v3")
RAW_DIR = HERE / f"vm_stage{TAG[1:]}_raw"
RAW_DIR.mkdir(exist_ok=True)

GW = "192.0.2.11"
GW_URL = f"http://{GW}:9309"
SERVERS = {
    "file-server": ("192.0.2.14", 9310), "data-server": ("192.0.2.15", 9310),
    "network-server": ("192.0.2.12", 9310), "rogue-server": ("192.0.2.12", 9311),
    "admin-server": ("192.0.2.16", 9310), "db-server": ("192.0.2.13", 9310),
    "git-server": ("192.0.2.17", 9310), "notion-server": ("192.0.2.17", 9311),
}
HOST_IPS = ["192.0.2.14", "192.0.2.15", "192.0.2.12", "192.0.2.16", "192.0.2.13", "192.0.2.17"]
ALL_IPS = [GW] + HOST_IPS
REMOTE_MAP = ",".join(f"{sid}=http://{ip}:{port}" for sid, (ip, port) in SERVERS.items())


def url_of(sid: str) -> str:
    ip, port = SERVERS[sid]
    return f"http://{ip}:{port}"


_master_cache: list = []


def _master() -> str:
    if not _master_cache:
        _master_cache.append(Path(MASTER_FILE).read_text(encoding="ascii").strip())
    return _master_cache[0]


def host_key_hex(name: str) -> str:
    import mcp_remote as mr
    return mr.CapabilityAuthority(master_key=_master()).host_key_hex(name)


def host_proof_headers(owner: str, claimed: str, body: str, purpose: str = "call") -> dict:
    import mcp_remote as mr
    auth = mr.CapabilityAuthority(master_key=_master())
    proof = mr.make_proof(auth.host_key(owner), purpose, claimed, hashlib.sha256(body.encode("utf-8")).hexdigest())
    return {"X-MCP-Auth": proof, "X-MCP-Host": claimed}


def _ssh_cmd(ip: str, remote: str, connect_timeout: int = 10) -> list:
    return ["ssh", "-i", SSH_KEY, "-o", "BatchMode=yes", "-o", f"ConnectTimeout={connect_timeout}",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=6", "-o", "StrictHostKeyChecking=no", f"ubuntu@{ip}", remote]


def ssh(ip: str, remote: str, stdin: str | bytes | None = None, timeout: float = 60.0) -> dict:
    t0 = time.time()
    data = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
    try:
        p = subprocess.run(_ssh_cmd(ip, remote), input=data, capture_output=True, timeout=timeout)
        out = {"rc": p.returncode, "out": p.stdout.decode("utf-8", "replace"), "err": p.stderr.decode("utf-8", "replace")}
    except subprocess.TimeoutExpired:
        out = {"rc": None, "out": "", "err": f"ssh timed out after {timeout} s"}
    out.update({"ip": ip, "t0": t0, "t1": time.time()})
    return out


def ssh_par(jobs: list, timeout: float = 90.0) -> list:
    with cf.ThreadPoolExecutor(max_workers=max(1, len(jobs))) as ex:
        futs = [ex.submit(ssh, j[0], j[1], j[2] if len(j) > 2 else None, timeout) for j in jobs]
        return [f.result() for f in futs]


def scp_to(ip: str, local: str, remote_dir: str = "~/mcpdist/") -> dict:
    t0 = time.time()
    p = subprocess.run(["scp", "-i", SSH_KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", local,
                        f"ubuntu@{ip}:{remote_dir}"], capture_output=True, timeout=120)
    return {"rc": p.returncode, "err": p.stderr.decode("utf-8", "replace")[-200:], "ip": ip, "t": time.time() - t0}


def find_pids(ip: str, server: str) -> list:
    r = ssh(ip, f'pgrep -f "[m]cp_remote.py serve --servers {server} --port"')
    return [int(x) for x in r["out"].split() if x.strip().isdigit()]


def kill_pid(ip: str, pid: int, sig: str = "KILL") -> dict:
    return ssh(ip, f"kill -{sig} {int(pid)}; echo rc=$?")


STATE_FLAGS = {"state": "--state-dir ~/mcpdist/state",
               "nostate": "--no-state --quiet-period-s 125",
               "nostate_noquiet": "--no-state"}


def start_host(ip: str, server: str, port: int, mode: str = "state") -> dict:
    key = host_key_hex(server)
    remote = (f"read -r MCP_HOST_KEY; export MCP_HOST_KEY; cd ~/mcpdist && (setsid env -u MCP_GATEWAY_MASTER_KEY "
              f"python3 mcp_remote.py serve --servers {server} --port {port} --host 0.0.0.0 "
              f"--gateway-url {GW_URL} --require-host-keys {STATE_FLAGS[mode]} </dev/null >>~/mcp_{server}.log 2>&1 &); exit 0")
    return ssh(ip, remote, stdin=key + "\n", timeout=30)


def curl_health(sid: str, timeout: float = 2.0) -> bool:
    import urllib.request
    try:
        with urllib.request.urlopen(url_of(sid) + "/health", timeout=timeout) as r:
            return json.loads(r.read().decode()).get("ok", False)
    except Exception:
        return False


def wait_health(sid: str, max_s: float = 40.0) -> float | None:
    t0 = time.time()
    while time.time() - t0 < max_s:
        if curl_health(sid):
            return round(time.time() - t0, 2)
        time.sleep(0.2)
    return None


def nft_on_all(ips: list, *args) -> list:
    return ssh_par([(ip, "bash ~/mcpdist/vm_stage2_nft.sh " + " ".join(str(a) for a in args)) for ip in ips])


def clock_offsets(ips: list | None = None) -> dict:
    ips = ips or ALL_IPS
    res = {}
    for ip in ips:
        t0 = time.time()
        r = ssh(ip, "date +%s.%N")
        t1 = time.time()
        try:
            v = float(r["out"].strip())
            res[ip] = {"offset_vs_this_machine_s": round(v - (t0 + t1) / 2, 3), "rtt_s": round(t1 - t0, 3), "epoch": v,
                       "mid": (t0 + t1) / 2}
        except ValueError:
            res[ip] = {"error": r["err"][:100]}
    gw = res.get(GW, {}).get("offset_vs_this_machine_s")
    for ip, v in res.items():
        if gw is not None and "offset_vs_this_machine_s" in v:
            v["offset_vs_gateway_s"] = round(v["offset_vs_this_machine_s"] - gw, 3)
    return res


class Driver:
    def __init__(self, script: str, args: str, name: str, ready_timeout: float = 90.0):
        self.name = name
        self.events: queue.Queue = queue.Queue()
        self.log = open(RAW_DIR / f"{name}.events.jsonl", "a", encoding="utf-8")
        self.err = open(RAW_DIR / f"{name}.stderr.log", "ab")
        remote = (f"read -r MCP_GATEWAY_MASTER_KEY; export MCP_GATEWAY_MASTER_KEY; "
                  f"export MCP_STATE_DIR=$HOME/mcpdist/state_gateway; cd ~/mcpdist && "
                  f"exec python3 -u {script} {args}")
        self.p = subprocess.Popen(_ssh_cmd(GW, remote), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=self.err)
        self.p.stdin.write((_master() + "\n").encode("ascii"))
        self.p.stdin.flush()
        threading.Thread(target=self._read, daemon=True).start()
        self.ready = self.wait("ready", ready_timeout)
        self.pid = self.ready["pid"]

    def _read(self):
        for raw in self.p.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            self.log.write(line + "\n")
            self.log.flush()
            try:
                self.events.put(json.loads(line))
            except ValueError:
                self.events.put({"ev": "raw", "line": line[:300]})
        self.events.put({"ev": "eof"})

    def send(self, obj: dict) -> None:
        self.p.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def wait(self, ev: str, timeout: float = 120.0, id_: str | None = None) -> dict:
        end = time.time() + timeout
        stash = []
        try:
            while True:
                left = end - time.time()
                if left <= 0:
                    raise TimeoutError(f"{self.name}: no '{ev}' event within {timeout} s")
                try:
                    e = self.events.get(timeout=left)
                except queue.Empty:
                    continue
                if e.get("ev") == ev and (id_ is None or e.get("id") == id_):
                    return e
                if e.get("ev") in ("eof", "driver_error"):
                    raise RuntimeError(f"{self.name}: {e}")
                stash.append(e)
        finally:
            for s in stash:
                self.events.put(s)

    def call(self, cmd: dict, ev: str, timeout: float = 120.0, id_: str | None = None) -> dict:
        self.send(cmd)
        return self.wait(ev, timeout, id_)

    def alive(self) -> bool:
        return self.p.poll() is None

    def stop(self, kill_remote: bool = True):
        try:
            if self.alive():
                self.send({"cmd": "exit"})
                try:
                    self.p.wait(timeout=10)
                except Exception:
                    pass
        except Exception:
            pass
        if self.alive():
            self.p.kill()
        self.log.close()
        self.err.close()


class DetachedDriver(Driver):
    REMOTE_DIR = "~/mcpdist/v3out"

    def __init__(self, script: str, args: str, name: str, ready_timeout: float = 90.0, poll_s: float = 1.0):
        self.name = name
        self.events: queue.Queue = queue.Queue()
        self.log = open(RAW_DIR / f"{name}.events.jsonl", "a", encoding="utf-8")
        self.err = None
        stem = name if TAG == "v3" else f"{name}__{TAG}"
        self._cmd = f"{self.REMOTE_DIR}/{stem}.cmd"
        self._out = f"{self.REMOTE_DIR}/{stem}.out"
        self._errf = f"{self.REMOTE_DIR}/{stem}.err"
        self._off = 0
        self._buf = b""
        self._poll_s = poll_s
        self._stop_poll = False
        self.poll_failures = 0
        self.eof = False
        remote = (f"read -r MCP_GATEWAY_MASTER_KEY; export MCP_GATEWAY_MASTER_KEY; "
                  f"export MCP_STATE_DIR=$HOME/mcpdist/state_gateway; cd ~/mcpdist && mkdir -p v3out && "
                  f"rm -f {self._cmd} {self._out} && mkfifo -m 600 {self._cmd} && "
                  f"(setsid python3 -u {script} {args} 0<>{self._cmd} >>{self._out} 2>>{self._errf} &); exit 0")
        r = ssh(GW, remote, stdin=_master() + "\n", timeout=60)
        if r["rc"] != 0:
            raise RuntimeError(f"{name}: could not start the detached driver: {r['err'][:200]}")
        threading.Thread(target=self._poll, daemon=True).start()
        self.ready = self.wait("ready", ready_timeout)
        self.pid = self.ready["pid"]

    def _poll(self):
        while not self._stop_poll:
            r = ssh(GW, f"tail -c +{self._off + 1} {self._out} 2>/dev/null", timeout=30)
            if r["rc"] != 0:
                self.poll_failures += 1
            else:
                data = r["out"].encode("utf-8", "replace") if isinstance(r["out"], str) else r["out"]
                if data:
                    self._off += len(data)
                    self._buf += data
                    while b"\n" in self._buf:
                        raw, self._buf = self._buf.split(b"\n", 1)
                        line = raw.decode("utf-8", "replace").strip()
                        if not line:
                            continue
                        self.log.write(line + "\n")
                        self.log.flush()
                        try:
                            self.events.put(json.loads(line))
                        except ValueError:
                            self.events.put({"ev": "raw", "line": line[:300]})
            time.sleep(self._poll_s)

    def send(self, obj: dict) -> None:
        for attempt in range(6):
            r = ssh(GW, f"timeout 20 sh -c 'cat > {self._cmd}'", stdin=json.dumps(obj) + "\n", timeout=40)
            if r["rc"] == 0:
                return
            time.sleep(2.0)
        raise RuntimeError(f"{self.name}: could not send a command: {r['err'][:200]}")

    def alive(self) -> bool:
        r = ssh(GW, f"kill -0 {self.pid} 2>/dev/null && echo up || echo down", timeout=30)
        return r["out"].strip() == "up"

    def stop(self, kill_remote: bool = True):
        try:
            self.send({"cmd": "exit"})
            end = time.time() + 20
            while time.time() < end:
                if not self.alive():
                    break
                time.sleep(1.0)
        except Exception:
            pass
        try:
            if self.alive():
                ssh(GW, f"kill -9 {self.pid}", timeout=30)
        except Exception:
            pass
        time.sleep(self._poll_s * 2)
        self._stop_poll = True
        self.log.close()


def save_json(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=1, default=str), encoding="utf-8")


def bypass_probe() -> dict:
    body = '{"server_id":"file-server","tool_name":"read_file","arguments":{"path":"README.md"}}'
    cases = [("no credential", None), ("peer key, own name", ("network-server", "network-server")),
             ("peer key, claiming file-server", ("network-server", "file-server")),
             ("file-server's own key", ("file-server", "file-server"))]
    out = {}
    for label, who in cases:
        hdr = ""
        if who:
            h = host_proof_headers(who[0], who[1], body)
            hdr = f"-H 'X-MCP-Auth: {h['X-MCP-Auth']}' -H 'X-MCP-Host: {h['X-MCP-Host']}'"
        r = ssh("192.0.2.12", f"curl -s --max-time 5 -o /dev/null -w '%{{http_code}}' -X POST -H 'Content-Type: application/json' "
                                f"{hdr} -d '{body}' http://192.0.2.14:9310/call_tool", timeout=30)
        out[label] = r["out"].strip()
    return out
