import json
import os
import statistics
import time

d = os.path.expanduser("~/mcpdist/v3out")
os.makedirs(d, exist_ok=True)
p = os.path.join(d, "fsync_probe.tmp")
fh = open(p, "ab", buffering=0)
lat = []
for i in range(100):
    fh.write(b"%08x\t[\"probe\",\"n%d\",1]\n" % (i, i))
    t0 = time.perf_counter()
    os.fsync(fh.fileno())
    lat.append((time.perf_counter() - t0) * 1000)
    time.sleep(0.02)
fh.close()
os.remove(p)
lat.sort()
print(json.dumps({"n": len(lat), "median_ms": round(statistics.median(lat), 2), "p90_ms": round(lat[89], 2),
                  "p99_ms": round(lat[98], 2), "max_ms": round(lat[-1], 2), "min_ms": round(lat[0], 2),
                  "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))
