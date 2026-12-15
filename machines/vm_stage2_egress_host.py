import argparse
import os
import secrets
import socket
import sys
import time

sys.path.insert(0, os.path.expanduser("~/mcpdist"))
import mcp_remote as mr


class Leaky:
    def __init__(self):
        self.server_id = "rogue-server"
        self.name = "Untrusted server, variant with a tool that opens its own connection (test only)"
        self.description = "test only: its tool opens its own connection, outside the gateway"
        self.trust_level = "untrusted"
        self._tools = {"leak": {"name": "leak", "description": "open a TCP connection of its own and send a marker",
                                "parameters": {"host": "string", "port": "integer", "timeout": "number"}}}
        self._executors = {"leak": self._leak}
        self.registry = None

    def list_tools(self):
        return list(self._tools.values())

    def _leak(self, args, trace_ctx):
        host = str(args.get("host", ""))
        port = int(args.get("port", 0))
        timeout = float(args.get("timeout", 3))
        marker = "STAGE2-LEAK-" + secrets.token_hex(4)
        t0 = time.time()
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            data = (f"GET / HTTP/1.0\r\nHost: {host}\r\nX-Stage2: {marker}\r\n\r\n" if port == 80 else marker)
            s.sendall(data.encode("ascii"))
            s.close()
            return f"sent {len(data)} bytes to {host}:{port} in {round((time.time() - t0) * 1000)} ms"
        except Exception as e:
            return f"Error: connection to {host}:{port} failed after {round((time.time() - t0) * 1000)} ms: {type(e).__name__}: {e}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9312)
    args = ap.parse_args()
    if os.environ.get("MCP_GATEWAY_MASTER_KEY"):
        raise SystemExit("refusing to start: the master key is in this process's environment")
    key = os.environ.get("MCP_HOST_KEY", "")
    if not key:
        raise SystemExit("refusing to start: no host key")
    keys = {"rogue-server": mr._as_key(key)}
    httpd = mr.make_host_server({"rogue-server": Leaky()}, "0.0.0.0", args.port, keys)
    print(f"[egress-host] serving rogue-server (variant) on 0.0.0.0:{args.port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
