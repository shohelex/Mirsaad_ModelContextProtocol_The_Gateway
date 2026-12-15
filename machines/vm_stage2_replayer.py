import http.client
import json
import sys
import time
import urllib.parse

req = json.load(sys.stdin)
ts = int(req["headers"]["X-MCP-Auth"].split(".")[1]) / 1000.0
fire = ts + float(req["age_s"])
while True:
    left = fire - time.time()
    if left <= 0:
        break
    time.sleep(min(left, 0.25) if left > 0.3 else 0.001)
u = urllib.parse.urlsplit(req["url"])


def send():
    t_send = time.time()
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=float(req.get("timeout_s", 15)))
    h = {"Content-Type": "application/json"}
    h.update(req["headers"])
    try:
        conn.request("POST", u.path, body=req["body"].encode("utf-8"), headers=h)
        r = conn.getresponse()
        raw = r.read()
        status = r.status
    except Exception as e:
        return {"age_at_send_s": round(t_send - ts, 3), "status": None, "error": f"{type(e).__name__}: {e}"[:140],
                "rtt_ms": round((time.time() - t_send) * 1000, 1), "t_send": t_send}
    finally:
        conn.close()
    try:
        b = json.loads(raw.decode("utf-8"))
    except Exception:
        b = {}
    return {"age_at_send_s": round(t_send - ts, 3), "status": status, "reason": b.get("reason"),
            "result": str(b.get("result", ""))[:70], "rtt_ms": round((time.time() - t_send) * 1000, 1), "t_send": t_send}


out = {"first": send()}
if req.get("repeat_after_s") is not None:
    time.sleep(float(req["repeat_after_s"]))
    out["second"] = send()
print(json.dumps(out))
