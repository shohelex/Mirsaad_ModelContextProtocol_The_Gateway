from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Callable, Optional

import test_delegation_hardening as H1
import test_delegation_v2 as V2

import mcp_remote as mr
from mcp_remote import CapabilityAuthority, DelegationPolicy

HERE = Path(__file__).resolve().parent
PROBE_IDS = H1.PROBE_IDS


class Results:
    def __init__(self, part: str):
        self.part = part
        self.data: dict = {}

    def set(self, section: str, key: str, value) -> None:
        self.data.setdefault(section, {})[key] = value

    def write(self, extra: Optional[dict] = None) -> Path:
        import platform
        out = {"part": self.part,
               "machine": {"python": platform.python_version(), "platform": platform.platform()},
               "mcp_remote_sha256_of_lf_text": hashlib.sha256(
                   Path(mr.__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
               "mcp_gateway_sha256_of_lf_text": hashlib.sha256(
                   Path(mr.__file__).with_name("mcp_gateway.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
               **self.data, **(extra or {})}
        path = Path(f"delegation_v3_{self.part}.json")
        path.write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
        return path


class Clock:
    def __init__(self, t: float = 1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


_HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "server", "date"}


class ProxyServer:
    def __init__(self, upstream: str, behaviour: Optional[Callable] = None):
        self.upstream = upstream.rstrip("/")
        self.behaviour = behaviour
        self.requests: list = []
        self.responses: list = []
        self._lock = threading.Lock()
        proxy = self
        u = urllib.parse.urlsplit(self.upstream)
        self._host, self._port = u.hostname, u.port

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _serve(self):
                length = int(self.headers.get("Content-Length", 0) or 0)
                body = self.rfile.read(length) if length else b""
                request = {"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
                           "body": body, "t": time.time()}
                with proxy._lock:
                    proxy.requests.append(request)

                def forward():
                    conn = http.client.HTTPConnection(proxy._host, proxy._port, timeout=60)
                    try:
                        hdrs = {k: v for k, v in request["headers"].items() if k.lower() not in _HOP | {"host"}}
                        conn.request(request["method"], request["path"], body=body or None, headers=hdrs)
                        resp = conn.getresponse()
                        raw = resp.read()
                        out = (resp.status, {k: v for k, v in resp.getheaders() if k.lower() not in _HOP}, raw)
                    finally:
                        conn.close()
                    with proxy._lock:
                        proxy.responses.append(out)
                    return out

                status, headers, raw = (proxy.behaviour(request, forward) if proxy.behaviour else forward())
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = _serve

        self.httpd = mr._make_http_server("127.0.0.1", 0, Handler)
        H1._serve_in_thread(self.httpd)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass

    def raw_text(self) -> str:
        parts = []
        with self._lock:
            for r in self.requests:
                parts.append(json.dumps(r["headers"], sort_keys=True))
                parts.append(r["body"].decode("utf-8", "replace"))
        return "\n".join(parts)


class V3Env(V2.V2Env):
    def __init__(self, policy: Optional[DelegationPolicy] = None, *, host_verify: bool = True,
                 verify_replies: bool = True, host_kwargs: Optional[dict] = None,
                 authority_kwargs: Optional[dict] = None, record: bool = False):
        self.policy = policy or DelegationPolicy()
        self.per_host = self.policy.host_auth == "per_host"
        self.kind = "v3"
        self.authority = CapabilityAuthority(self.policy, **(authority_kwargs or {}))
        self._gw = mr.make_delegation_server(self.authority)
        H1._serve_in_thread(self._gw)
        self.gateway_url = f"http://127.0.0.1:{self._gw.server_address[1]}"
        self.proxies: list = []
        hosts_see = self.gateway_url
        self.gateway_proxy = None
        if record:
            self.gateway_proxy = ProxyServer(self.gateway_url)
            self.proxies.append(self.gateway_proxy)
            hosts_see = self.gateway_proxy.url
        self._hosts, endpoints, self.host_proxies = [], {}, {}
        self.host_keys: dict = {}
        for sid in PROBE_IDS:
            srv = V2.ProbeServerV2(sid)
            keys = {sid: self.authority.host_key(sid)} if self.per_host else None
            self.host_keys[sid] = keys[sid] if keys else b""
            srv.registry = mr._CallbackRegistry(hosts_see, keys, verify_replies=verify_replies)
            httpd = mr.make_host_server({sid: srv}, "127.0.0.1", 0, keys, verify_proof=host_verify,
                                        **(host_kwargs or {}))
            H1._serve_in_thread(httpd)
            self._hosts.append(httpd)
            url = f"http://127.0.0.1:{httpd.server_address[1]}"
            if record:
                px = ProxyServer(url)
                self.proxies.append(px)
                self.host_proxies[sid] = px
                url = px.url
            endpoints[sid] = url
        self.endpoints = endpoints
        self.registry = mr.build_distributed_registry(endpoints, authority=self.authority)
        self.calls: list = []
        self._tls = threading.local()
        self._conns: list = []
        self._conn_lock = threading.Lock()
        self._install_spies()

    def close(self):
        super().close()
        for p in self.proxies:
            p.close()
        for httpd in self._hosts:
            try:
                httpd.replay_memory.close()
            except Exception:
                pass
        try:
            self.authority._nonces.close()
        except Exception:
            pass

    def everything_the_hosts_were_sent(self) -> str:
        return "\n".join(p.raw_text() for p in self.host_proxies.values())

    def everything_the_gateway_was_sent_by_hosts(self) -> str:
        return self.gateway_proxy.raw_text() if self.gateway_proxy else ""


def make_v3_env(*, off=(), shared=False, host_verify=True, verify_replies=True, host_kwargs=None,
                authority_kwargs=None, record=False, **policy_kwargs) -> V3Env:
    names = list(mr.SWITCHES) + list(mr.SWITCHES_V2) + list(mr.SWITCHES_V3)
    switches = {n: (n not in off) for n in names}
    policy = DelegationPolicy(host_auth="shared_secret" if shared else "per_host", **switches, **policy_kwargs)
    return V3Env(policy, host_verify=host_verify, verify_replies=verify_replies, host_kwargs=host_kwargs,
                 authority_kwargs=authority_kwargs, record=record)
