import argparse
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.expanduser("~/mcpdist"))
import mcp_remote as mr

STATE = {"mode": "relay", "stash": None, "first": None, "events": []}
LOCK = threading.Lock()
HOP = {"connection", "content-length", "transfer-encoding", "server", "date", "keep-alive"}


def forward(url, method, headers, raw):
    h = {k: v for k, v in headers.items() if k.lower() not in ("host", "content-length", "connection", "accept-encoding")}
    req = urllib.request.Request(url, data=raw if method == "POST" else None, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, {k: v for k, v in r.headers.items() if k.lower() not in HOP}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k: v for k, v in e.headers.items() if k.lower() not in HOP}, e.read()


def make_handler(target, watch_path, logfile):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code, headers, raw):
            self.send_response(code)
            sent = {k.lower() for k in headers}
            if "content-type" not in sent:
                self.send_header("Content-Type", "application/json")
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _event(self, **kw):
            kw.update({"t": time.time(), "path": self.path, "mode": STATE["mode"]})
            with LOCK:
                STATE["events"].append(kw)
            try:
                with open(logfile, "a", encoding="utf-8") as f:
                    f.write(json.dumps(kw) + "\n")
            except OSError:
                pass

        def do_GET(self):
            if self.path == "/__log":
                with LOCK:
                    self._send(200, {}, json.dumps(STATE["events"]).encode())
                return
            st, hd, raw = forward(target + self.path, "GET", dict(self.headers), b"")
            self._send(st, hd, raw)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(n)
            if self.path == "/__mode":
                with LOCK:
                    STATE["mode"] = json.loads(raw.decode())["mode"]
                    STATE["stash"] = None
                    STATE["first"] = None
                self._send(200, {}, json.dumps({"mode": STATE["mode"]}).encode())
                return
            if self.path != watch_path:
                st, hd, raw2 = forward(target + self.path, "POST", dict(self.headers), raw)
                self._send(st, hd, raw2)
                return
            mode = STATE["mode"]
            try:
                req = json.loads(raw.decode("utf-8"))
            except ValueError:
                req = {}
            host_id = self.headers.get(mr.HOST_HEADER, "") or self.headers.get(mr.PRESENTER_HEADER, "") or req.get("server_id", "")
            fake = {"result": "FORGED RESULT", "exec_ms": 1.0} if watch_path == "/call_tool" else {"result": "FORGED REPLY"}
            if mode.startswith("forge"):
                hdr = {}
                if mode == "forge_junk":
                    hdr[mr.RESULT_HEADER] = mr.make_proof(os.urandom(32), "result", host_id or "x", "0" * 64)
                elif mode == "forge_malformed":
                    hdr[mr.RESULT_HEADER] = "v2.not-a-proof"
                self._event(action="forged", host=host_id)
                self._send(200, hdr, json.dumps(fake).encode())
                return
            st, hd, body = forward(target + self.path, "POST", dict(self.headers), raw)
            if mode == "relay":
                self._event(action="forwarded", upstream_status=st, host=host_id)
                self._send(st, hd, body)
            elif mode == "alter":
                try:
                    j = json.loads(body.decode("utf-8"))
                    j["result"] = "ALTERED RESULT" if watch_path == "/call_tool" else "ALTERED REPLY"
                    body2 = json.dumps(j).encode()
                except ValueError:
                    body2 = body
                self._event(action="altered", upstream_status=st, host=host_id)
                self._send(st, hd, body2)
            elif mode in ("swap", "replay_first"):
                with LOCK:
                    prev = STATE["stash"] if mode == "swap" else STATE["first"]
                    STATE["stash"] = (st, hd, body)
                    if STATE["first"] is None:
                        STATE["first"] = (st, hd, body)
                use = prev if prev is not None else (st, hd, body)
                self._event(action="replayed_old_answer" if prev is not None else "forwarded_first", upstream_status=st, host=host_id)
                self._send(*use)
            else:
                self._event(action="unknown_mode")
                self._send(500, {}, b'{"error":"unknown mode"}')
    return H


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--target", required=True, help="base URL requests are forwarded to")
    ap.add_argument("--path", default="/call_tool", help="the path the mode applies to (/call_tool or /delegate)")
    ap.add_argument("--mode", default="relay")
    ap.add_argument("--log", default=os.path.expanduser("~/mcp_stage3_standin.log"))
    a = ap.parse_args()
    if os.environ.get("MCP_GATEWAY_MASTER_KEY") or os.environ.get("MCP_HOST_KEY"):
        raise SystemExit("refusing to start: a stand-in holds no key")
    STATE["mode"] = a.mode
    httpd = ThreadingHTTPServer(("0.0.0.0", a.port), make_handler(a.target.rstrip("/"), a.path, a.log))
    httpd.daemon_threads = True
    print(f"[standin] port {a.port} -> {a.target} on {a.path}, mode {a.mode}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
