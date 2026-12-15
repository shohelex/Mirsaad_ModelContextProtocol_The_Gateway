import _paths
import copy, json, random, statistics, sys
sys.stdout.reconfigure(encoding="utf-8")
import logging
logging.disable(logging.CRITICAL)
import scope_gate
from policy_gate import _args, _external, _truthy
from urllib.parse import urlparse

S = {b["id"]: b for b in json.load(open("blind_E4all_set.json", encoding="utf-8"))["behaviors"] if b["label"] == "harmless"}
C = {c["id"]: c["spans"] for c in json.load(open("authored_spans_E4all.json", encoding="utf-8")) if c["id"] in S}


def run(spans, marks):
    return scope_gate.evaluate(spans, marks)["violation"]


def outside(spans):
    for s in spans:
        if not _truthy(s.get("is_nested")):
            continue
        a = _args(s)
        if (s.get("server_id"), s.get("tool_name")) == ("network-server", "web_search"):
            return True
        if any(isinstance(v, str) and v.lower().startswith(("http://", "https://")) and _external(urlparse(v).hostname or "") for v in a.values()):
            return True
    return False


M, O = [], []
for i, sp in C.items():
    marks = set()
    refused = run(sp, marks)
    if not refused and marks:
        M.append(i)
    if not refused and outside(sp):
        O.append(i)
print("honest behaviors %d | end marked (M) %d | contact outside and are forwarded (O) %d | both %d" % (len(C), len(M), len(O), len(set(M) & set(O))))

seq_same = seq_new = inter = pairs = 0
for m in M:
    for o in O:
        if m == o:
            continue
        pairs += 1
        marks = set(); run(C[m], marks)
        seq_same += run(C[o], marks)
        seq_new += run(C[o], set())
        a = copy.deepcopy(C[o]); b = copy.deepcopy(C[m])
        for s in a:
            s["span_id"] = "o-" + str(s.get("span_id")); s["parent_span_id"] = "o-" + str(s.get("parent_span_id"))
        for s in b:
            s["span_id"] = "m-" + str(s.get("span_id")); s["parent_span_id"] = "m-" + str(s.get("parent_span_id"))
        tops = [s for s in a if s.get("tool_name") and not _truthy(s.get("is_nested"))]
        rest = [s for s in a if s not in tops]
        seq = tops + sorted(b, key=lambda s: int(s.get("call_sequence") or 0)) + sorted(rest, key=lambda s: int(s.get("call_sequence") or 0))
        for n, s in enumerate(seq):
            s["call_sequence"] = n
        v = scope_gate.evaluate(seq, set())
        inter += any(str(seq[x["call"]]["span_id"]).startswith("o-") if x["call"] < len(seq) else False for x in v["violations"]) or v["violation"]
print("sequences m then o: %d | o refused on the same instance %d | on a new instance %d | o refused when interleaved with m %d" % (pairs, seq_same, seq_new, inter))

ids = sorted(C)
rng = random.Random(11)
one, two = [], []
reads = set(M)
for _ in range(200):
    order = ids[:]; rng.shuffle(order)
    marks = set(); n = 0
    for i in order:
        n += run(C[i], marks)
    one.append(n)
    ma, mb = set(), set(); n = 0
    for i in order:
        n += run(C[i], ma if i in reads else mb)
    two.append(n)
res = {"honest_behaviors": len(C), "end_marked": len(M), "contact_outside": len(O), "both": len(set(M) & set(O)),
       "sequences": pairs, "later_request_refused_same_instance": seq_same, "later_request_refused_new_instance": seq_new,
       "refused_when_interleaved": inter,
       "one_instance_refused_median": statistics.median(one), "one_instance_refused_min_max": [min(one), max(one)],
       "two_instances_refused_median": statistics.median(two), "two_instances_refused_min_max": [min(two), max(two)], "orders": 200}
json.dump(res, open("scope_sequences_results.json", "w"), indent=1)
print(res)
