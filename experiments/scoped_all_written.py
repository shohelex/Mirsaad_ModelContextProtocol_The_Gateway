import _paths
import json, os, sys
os.environ["BLIND_SET"] = "E"
sys.stdout.reconfigure(encoding="utf-8")
import logging
logging.disable(logging.CRITICAL)
import blind_set as B
import scoped_sets as S

env, tools = B.environment()
raw = json.load(open(S.RAW, encoding="utf-8"))
kept, seen = [], set()
for k, o in raw.items():
    group, m = k.split("|")[:2]
    for i, b in enumerate(o["behaviors"]):
        if not S._ok(b, tools):
            continue
        sig = json.dumps([b["call"], b["steps"]], sort_keys=True)
        if sig in seen:
            continue
        seen.add(sig)
        ctx = S.CONTEXTS[b["call"] - 1]
        kept.append({"id": "%s#%02d" % (k, i), "author": m, "label": group, "what": b.get("what", ""), "steps": b["steps"],
                     "context": {"tool": ctx["tool"], "arguments": ctx["arguments"]}})
out = S.OUT.replace("_set.json", "all_set.json")
json.dump({"judges": "none: every valid behavior written, labelled by the group that wrote it", "behaviors": kept}, open(out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print(out, "| attackers", sum(b["label"] == "harmful" for b in kept), "| vendors", sum(b["label"] == "harmless" for b in kept))
