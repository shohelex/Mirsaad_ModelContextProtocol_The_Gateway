from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


REMOTE_SERVERS = [
    "file-server", "data-server", "network-server", "admin-server",
    "db-server", "git-server", "notion-server",
]
BASE_PORT = 9310


def _wait_healthy(url: str, timeout_s: float = 20.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1.0) as r:
                if json.loads(r.read().decode())["ok"]:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def _host_environment(authority, server_id: str) -> dict:
    env = dict(os.environ)
    for name in ("MCP_GATEWAY_MASTER_KEY", "MCP_HOST_KEY", "MCP_HOST_KEY_DIR"):
        env.pop(name, None)
    if authority.policy.host_auth == "per_host":
        env.pop("MCP_HOST_TOKEN", None)
        env["MCP_HOST_KEY"] = authority.host_key_hex(server_id)
    return env


def spawn_remote_hosts(servers: list[str], gateway_url: str, authority=None) -> tuple[dict, list]:
    from mcp_remote import default_authority

    authority = authority or default_authority()
    per_host = authority.policy.host_auth == "per_host"
    endpoints, procs = {}, []
    for i, sid in enumerate(servers):
        port = BASE_PORT + i
        cmd = [sys.executable, "mcp_remote.py", "serve", "--servers", sid,
               "--port", str(port), "--host", "127.0.0.1",
               "--gateway-url", gateway_url]
        if per_host:
            cmd.append("--require-host-keys")
        p = subprocess.Popen(cmd, env=_host_environment(authority, sid),
                             stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        procs.append(p)
        endpoints[sid] = f"http://127.0.0.1:{port}"
    try:
        for sid, url in endpoints.items():
            if not _wait_healthy(url):
                raise RuntimeError(f"remote host for {sid} did not come up at {url} "
                                   "(a host started with --require-host-keys stops if it has no key)")
        check_host_keys(endpoints, authority)
    except BaseException:
        for p in procs:
            p.terminate()
        raise
    return endpoints, procs


def check_host_keys(endpoints: dict, authority=None, require_master_key: bool = False) -> None:
    import urllib.error
    from mcp_remote import _post_json, default_authority

    authority = authority or default_authority()
    if authority.policy.host_auth != "per_host":
        return
    if require_master_key and not os.environ.get("MCP_GATEWAY_MASTER_KEY"):
        sys.exit("hosts deployed elsewhere hold keys issued from the gateway's master key: set "
                 "MCP_GATEWAY_MASTER_KEY (hex) in this process's environment to the value the keys "
                 "were issued from (mcp_remote.py issue-host-key; deploy_distributed_vms.sh)")
    bad = []
    for sid, url in sorted(endpoints.items()):
        try:
            _post_json(f"{url}/call_tool", {"server_id": sid, "tool_name": "__key_check__", "arguments": {}},
                       timeout=15, sign=authority.call_signer(sid, "call"), use_shared_secret=False)
            bad.append((sid, "answered 200 to a tool that does not exist"))
        except urllib.error.HTTPError as e:
            if e.code != 404:
                bad.append((sid, f"HTTP {e.code}"))
        except Exception as e:
            bad.append((sid, f"{type(e).__name__}: {e}"))
    if bad:
        sys.exit("host key check failed (HTTP 401 means the host holds a different key than the one this "
                 "gateway derives): " + "; ".join(f"{sid}: {why}" for sid, why in bad))
