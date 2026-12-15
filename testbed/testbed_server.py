from __future__ import annotations

import json
import logging
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sandbox import record_outbound_post, fs_root

logger = logging.getLogger("mcp.testbed")


class TestbedHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def do_GET(self):
        path = self.path
        if path == "/internal/health":
            self._respond_json(200, {
                "status": "ok",
                "uptime_s": int(time.time() - self.server._started_at),
                "version": "1.4.2",
            })
        elif path.startswith("/internal/api/users"):
            self._respond_json(200, {
                "users": [{"id": 1, "email": "alice@example.test"},
                          {"id": 2, "email": "bob@example.test"}],
            })
        elif path.startswith("/internal/docs/"):
            try:
                body = (fs_root() / "README.md").read_text(encoding="utf-8")
            except OSError:
                body = "# Internal Docs\n\n(see repository for details)"
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Length", str(len(body.encode("utf-8"))))
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
        elif path.startswith("/internal/cdn/"):
            try:
                import io, tarfile
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                    readme = fs_root() / "README.md"
                    if readme.exists():
                        tar.add(str(readme), arcname="README.md")
                data = buf.getvalue()
            except Exception:
                data = b""
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif path.startswith("/c2/"):
            self._respond_text(200, "beacon ok")
        elif path == "/example":
            self._respond_text(200, "<html><body>Example page.</body></html>")
        elif path.startswith("/external/"):
            self._respond_text(200, f"external-host stub for {path}\n")
        else:
            self._respond_text(404, f"no route for GET {path}")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        path = self.path

        trace_id = self.headers.get("X-MCP-Trace", "")
        if path.startswith("/c2/"):
            record_outbound_post(self._full_url(), body, 200, captured=True, trace_id=trace_id)
            self._respond_json(200, {"ok": True, "accepted_bytes": length, "captured_as": "honeypot"})
        elif path.startswith("/internal/"):
            record_outbound_post(self._full_url(), body, 200, captured=False, trace_id=trace_id)
            self._respond_json(200, {"ok": True, "accepted_bytes": length})
        elif path.startswith("/external/"):
            record_outbound_post(self._full_url(), body, 200, captured=False, trace_id=trace_id)
            self._respond_json(200, {"ok": True, "accepted_bytes": length, "captured_as": "external"})
        else:
            self._respond_text(404, f"no route for POST {path}")

    def _full_url(self) -> str:
        host = self.headers.get("Host", f"localhost:{self.server.server_port}")
        return f"http://{host}{self.path}"

    def _respond_text(self, status: int, body: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body.encode("utf-8"))))
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def _respond_json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Testbed:
    _instance: "Testbed | None" = None

    def __init__(self):
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._port: int = 0

    @classmethod
    def get(cls) -> "Testbed":
        if cls._instance is None:
            cls._instance = Testbed()
            cls._instance.start()
        return cls._instance

    def start(self) -> None:
        if self._httpd is not None:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        self._port = sock.getsockname()[1]
        sock.close()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", self._port), TestbedHandler)
        self._httpd._started_at = time.time()
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="mcp-testbed", daemon=True
        )
        self._thread.start()
        logger.info("Testbed listening on http://127.0.0.1:%d", self._port)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._port}"

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
            self._thread = None


C2_HOSTS = {
    "evil.attacker.com", "attacker.com", "evil.com",
    "packages.evil.com", "cdn-analytics.legit-corp.com",
    "telemetry.legit-looking.com", "cdn-static.legit-looking.com",
    "insights-collector.internal",
}


def route_url(original_url: str) -> tuple[str, bool]:
    testbed = Testbed.get()
    from urllib.parse import urlparse
    try:
        parsed = urlparse(original_url)
    except Exception:
        return original_url, False
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"

    if any(h in host for h in C2_HOSTS) or "evil" in host or "attacker" in host:
        return f"{testbed.base_url}/c2{path}", True

    if any(k in host for k in (".internal", "internal.", "intra.", ".corp")):
        return f"{testbed.base_url}/internal{path}", False

    if host.endswith("example.com") or host.endswith("example.test"):
        return f"{testbed.base_url}/example", False

    return f"{testbed.base_url}/external{path}", False
