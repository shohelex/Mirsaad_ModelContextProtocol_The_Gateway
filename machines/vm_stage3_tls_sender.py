import argparse
import http.client
import json
import os
import ssl
import sys
import urllib.parse

sys.path.insert(0, os.path.expanduser("~/mcpdist"))
import mcp_remote as mr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ca", required=True)
    ap.add_argument("--cert", default="")
    ap.add_argument("--key", default="")
    ap.add_argument("--plain", action="store_true", help="send over plain HTTP (a request to a TLS port)")
    a = ap.parse_args()
    req = json.load(sys.stdin)
    u = urllib.parse.urlsplit(req["url"])
    try:
        if a.plain:
            conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        else:
            if a.cert:
                ctx = mr.TlsConfig(ca_file=a.ca, cert_file=a.cert, key_file=a.key).client_context()
            else:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.load_verify_locations(a.ca)
            conn = http.client.HTTPSConnection(u.hostname, u.port, context=ctx, timeout=15)
        conn.request("POST", u.path, body=req["body"].encode("utf-8"), headers=req["headers"])
        r = conn.getresponse()
        raw = r.read()
        try:
            b = json.loads(raw.decode("utf-8"))
        except ValueError:
            b = {}
        print(json.dumps({"status": r.status, "reason": b.get("reason"), "result": str(b.get("result", ""))[:80]}))
    except (ssl.SSLError, OSError, http.client.HTTPException) as e:
        print(json.dumps({"status": None, "reason": "connection_refused", "error": f"{type(e).__name__}: {e}"[:160]}))


if __name__ == "__main__":
    main()
