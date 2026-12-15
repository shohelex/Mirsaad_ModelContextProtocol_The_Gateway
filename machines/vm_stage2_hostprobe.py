import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.expanduser("~/mcpdist"))
import mcp_remote as mr

server, gw = sys.argv[1], sys.argv[2].rstrip("/")
key = mr._as_key(sys.stdin.readline().strip())
payload = {"server_id": "network-server", "tool_name": "http_get", "arguments": {},
           "callback_token": "stage2.not-a-capability", "trace_id": "stage2-hostprobe", "caller_id": server}
t_host = time.time()
proof = mr.make_proof(key, "delegate", server, mr.request_digest(payload))
req = urllib.request.Request(gw + "/delegate", data=json.dumps(payload).encode("utf-8"), method="POST",
                             headers={"Content-Type": "application/json", mr.PRESENTER_HEADER: server,
                                      mr.AUTH_HEADER: proof})
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        status, raw = r.status, r.read()
except urllib.error.HTTPError as e:
    status, raw = e.code, e.read()
except Exception as e:
    print(json.dumps({"status": None, "error": f"{type(e).__name__}: {e}"[:160], "host_time": t_host}))
    sys.exit(0)
try:
    b = json.loads(raw.decode("utf-8"))
except Exception:
    b = {}
print(json.dumps({"status": status, "reason": b.get("reason"), "host_time": t_host,
                  "proof_ts_ms": int(proof.split(".")[1])}))
