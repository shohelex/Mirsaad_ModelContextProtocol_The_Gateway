import argparse
import json
import os
import socket
import threading
import time

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, default=9390)
ap.add_argument("--log", default=os.path.expanduser("~/mcp_stage2_sink.log"))
a = ap.parse_args()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", a.port))
srv.listen(64)
lock = threading.Lock()


def handle(c, peer):
    try:
        c.settimeout(3)
        try:
            data = c.recv(512)
        except Exception:
            data = b""
        with lock, open(a.log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": time.time(), "peer": peer[0], "bytes": len(data),
                                "head": data[:40].decode("ascii", "replace")}) + "\n")
    finally:
        c.close()


while True:
    c, peer = srv.accept()
    threading.Thread(target=handle, args=(c, peer), daemon=True).start()
