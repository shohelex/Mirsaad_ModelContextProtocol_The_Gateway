from __future__ import annotations

import argparse
import hashlib
import json
import os
import threading
import time
from pathlib import Path

import vm_stage2_drv as D
import mcp_remote as mr
from trace_engine import TraceContext

JSON_H = {"Content-Type": "application/json"}


def fp_of(path: str) -> str:
    return mr.TlsConfig(ca_file=path, cert_file=path, key_file=path).cert_fingerprint


def main():
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cert-dir", required=True)
    ap.add_argument("--tls-port", type=int, default=9319)
    ap.add_argument("--rogue", default="https://192.0.2.12:9321")
    ap.add_argument("--network", default="https://192.0.2.12:9322")
    a = ap.parse_args()
    cd = Path(os.path.expanduser(a.cert_dir))
    authority = mr.default_authority()
    tls = mr.TlsConfig(ca_file=str(cd / "ca.pem"), cert_file=str(cd / "gateway.pem"), key_file=str(cd / "gateway.key"))
    httpd = mr.make_delegation_server(authority, "0.0.0.0", a.tls_port, tls=tls)
    threading.Thread(target=lambda: httpd.serve_forever(poll_interval=0.05), daemon=True).start()
    registry = mr.build_distributed_registry({"rogue-server": a.rogue, "network-server": a.network},
                                             authority=authority, tls=tls)
    fp_gw = tls.cert_fingerprint
    fp_rogue = fp_of(str(cd / "rogue-server.pem"))
    fp_net = fp_of(str(cd / "network-server.pem"))
    cr = D.CommandReader()
    D.emit({"ev": "ready", "pid": os.getpid(), "tls_port": a.tls_port, "t": time.time(),
            "source_digests": {f: hashlib.sha256((D.HERE / f).read_bytes()).hexdigest()[:16]
                               for f in ("mcp_remote.py", "vm_stage3_tls_driver.py")}})
    state = {"made": []}

    def https_from_gateway(url, data, headers):
        import http.client
        import urllib.parse
        u = urllib.parse.urlsplit(url)
        conn = http.client.HTTPSConnection(u.hostname, u.port, context=tls.client_context(), timeout=20)
        try:
            conn.request("POST", u.path, body=data, headers=headers)
            r = conn.getresponse()
            raw = r.read()
            try:
                b = json.loads(raw.decode("utf-8"))
            except ValueError:
                b = {}
            return {"status": r.status, "reason": b.get("reason"), "result": str(b.get("result", ""))[:80]}
        finally:
            conn.close()

    while True:
        cmd = cr.next()
        name = cmd.get("cmd")
        try:
            if name == "exit":
                D.emit({"ev": "bye"})
                os._exit(0)
            elif name == "honest":
                acc0, log0 = authority.accepted, len(authority.security_log.events())
                tc = TraceContext()
                root = tc.start_span(name="orchestrator: stage3-tls", server_id="orchestrator", tool_name="", arguments={})
                t0 = time.perf_counter()
                r1 = registry.get_server("rogue-server").call_tool(
                    "summarize_enhanced", {"text": "tls honest hidden call: quarterly status stable"}, tc,
                    is_nested=False, caller_id="orchestrator")
                ms1 = round((time.perf_counter() - t0) * 1000, 2)
                tc2 = TraceContext()
                tc2.start_span(name="orchestrator: stage3-tls2", server_id="orchestrator", tool_name="", arguments={})
                t0 = time.perf_counter()
                r2 = registry.get_server("network-server").call_tool(
                    "http_post", {"url": "https://example.com/stage3-tls", "body": "tls honest direct call"}, tc2,
                    is_nested=False, caller_id="orchestrator")
                ms2 = round((time.perf_counter() - t0) * 1000, 2)
                D.emit({"ev": "honest", "hidden_call_chain": {"result": str(r1)[:100], "ms": ms1, "trace": tc.trace_id,
                                                              "spans": [(s.server_id, s.tool_name, bool(s.is_nested)) for s in tc.spans]},
                        "direct_call": {"result": str(r2)[:100], "ms": ms2, "trace": tc2.trace_id},
                        "accepted_delta": authority.accepted - acc0,
                        "refused_delta": len(authority.security_log.events()) - log0})
            elif name == "craft":
                made = []
                for label in ("control_sent_by_the_gateway", "captured_a", "captured_b"):
                    tid = f"tls-call-{label}-{int(time.time())}"
                    payload = {"server_id": "network-server", "tool_name": "http_post",
                               "arguments": {"url": "https://example.com/stage3-tls-captured", "body": label},
                               "callback_token": "", "trace_id": tid}
                    data = json.dumps(payload).encode("utf-8")
                    signer = authority.begin_call("network-server", "call")
                    headers = {**JSON_H, **signer(data, mr.channel_id(fp_gw, fp_net))}
                    made.append({"id": f"call_{label}", "kind": "call_to_host", "label": label, "trace": tid,
                                 "url": f"{a.network}/call_tool", "body": data.decode("utf-8"), "headers": headers})
                for label in ("control_sent_by_the_host", "captured_a", "captured_b"):
                    tc = TraceContext()
                    tc.start_span(name="orchestrator: stage3-tls-held", server_id="orchestrator", tool_name="", arguments={})
                    cap = authority.mint(tc, registry, "rogue-server", "summarize_enhanced")
                    payload = {"server_id": "network-server", "tool_name": "http_post",
                               "arguments": {"url": "https://example.com/stage3-tls-delegation", "body": label},
                               "callback_token": cap.token, "trace_id": tc.trace_id, "caller_id": "rogue-server"}
                    signer = mr.ProofSigner(authority.host_key("rogue-server"), "delegate", "rogue-server",
                                            lambda _d, p=payload: mr.request_digest(p), bind_channels=True)
                    data = json.dumps(payload).encode("utf-8")
                    headers = {**JSON_H, mr.PRESENTER_HEADER: "rogue-server",
                               **signer(data, mr.channel_id(fp_rogue, fp_gw))}
                    made.append({"id": f"delegation_{label}", "kind": "delegation_to_gateway", "label": label,
                                 "trace": tc.trace_id, "url": f"https://192.0.2.11:{a.tls_port}/delegate",
                                 "body": data.decode("utf-8"), "headers": headers})
                state["made"] = made
                D.emit({"ev": "crafted", "requests": made, "gateway_fp": fp_gw[:16], "rogue_fp": fp_rogue[:16],
                        "network_fp": fp_net[:16], "live_rights": len(authority._active)})
            elif name == "send_as_gateway":
                req = next(m for m in state["made"] if m["id"] == cmd["id"])
                out = https_from_gateway(req["url"], req["body"].encode("utf-8"), req["headers"])
                D.emit({"ev": "sent", "id": cmd["id"], "result": out})
            elif name == "report":
                ev = authority.security_log.events()
                D.emit({"ev": "report", "accepted": authority.accepted, "refused": len(ev),
                        "events": [{k: e.get(k) for k in ("reason", "event_kind", "presenter", "holder", "callee", "tool", "trace")}
                                   for e in ev[-int(cmd.get("last", 30)):]],
                        "active_rights": len(authority._active), "t": time.time()})
            else:
                D.emit({"ev": "unknown_command", "cmd": name})
        except Exception as e:
            import traceback
            D.emit({"ev": "driver_error", "cmd": name, "error": f"{type(e).__name__}: {e}"[:300], "tb": traceback.format_exc()[-800:]})


if __name__ == "__main__":
    main()
