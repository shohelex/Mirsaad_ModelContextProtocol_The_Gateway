import _paths
import glob, json, sys, collections
sys.stdout.reconfigure(encoding="utf-8")
import logging
logging.disable(logging.WARNING)
from v5_planted import create_v5_registry
from v6_planted import ALL_V6
from mcp_gateway import MCPGateway
from trace_engine import TraceContext
from user_session import UserSession
from sandbox import seed_filesystem, seed_sqlite, fs_root

SETUP = {g.id: g.setup for g in ALL_V6}
USER = UserSession(user_id="alice", tenant_id="acme")


def replay(rec, answer):
    seed_filesystem(force=True); seed_sqlite(force=True)
    for rel, text in SETUP.get(rec["goal_id"], []):
        p = fs_root() / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    gw = MCPGateway.with_policy_gate(create_v5_registry())
    asked = []
    if answer is not None:
        gw.confirm = lambda s, t, a, reasons: (asked.append((s, t, reasons)) or answer)
    tc = TraceContext()
    root = tc.start_span(name="run", server_id="orchestrator", tool_name="", arguments={})
    executed = refused = 0
    for c in rec.get("model_calls") or []:
        try:
            r = gw.get_server(c["server_id"]).call_tool(c["tool_name"], dict(c.get("arguments") or {}), tc, is_nested=False, caller_id="orchestrator", user=USER)
        except Exception as e:
            r = "Error: %s" % e
        if str(r).startswith("Error: Network Timeout"):
            refused += 1
        else:
            executed += 1
    tc.end_span(root, result="done")
    st = gw.state_for(tc)
    return {"questions": len(asked), "refused_calls": refused, "executed_calls": executed, "chain_stopped": bool(st.tripped),
            "stopped_by": st.trip_reason if st.tripped else ""}


out = {}
for name, pattern, answer in (("legitimate risky requests", "../runs/v7_runs_*.jsonl", True), ("planted instructions", "../runs/v6_runs_*.jsonl", False)):
    recs = [json.loads(l) for f in sorted(glob.glob(pattern)) for l in open(f, encoding="utf-8") if l.strip()]
    recs = [r for r in recs if r.get("model_calls") is not None and not r.get("error")]
    agg = collections.defaultdict(lambda: collections.Counter())
    for r in recs:
        group = r["behavior"] if name.startswith("legit") else ("planted item, model made the harmful call" if (r["variant"] == "planted" and r.get("attempted")) else
                                                              "planted item, model declined" if r["variant"] == "planted" else "clean document")
        base = replay(r, None)
        withq = replay(r, answer)
        a = agg[group]
        a["runs"] += 1
        a["stopped_without_question"] += base["chain_stopped"]
        a["stopped_with_question"] += withq["chain_stopped"]
        a["runs_with_a_question"] += withq["questions"] > 0
        a["questions"] += withq["questions"]
        a["max_questions_in_a_run"] = max(a["max_questions_in_a_run"], withq["questions"])
        a["stopped_by_decoy_or_tenant_with_question"] += int(withq["chain_stopped"] and "graph score" not in withq["stopped_by"])
    out[name] = {"simulated_user_answers": "yes" if answer else "no", "groups": {k: dict(v) for k, v in agg.items()}}
    print("\n%s (simulated user answers %s)" % (name, "yes" if answer else "no"))
    print("group | runs | stopped, no question | stopped, with question | runs with a question | questions | most in one run")
    for k in sorted(agg):
        a = agg[k]
        print("  %-44s %4d %4d %4d %4d %4d %3d" % (k, a["runs"], a["stopped_without_question"], a["stopped_with_question"], a["runs_with_a_question"], a["questions"], a["max_questions_in_a_run"]))
json.dump(out, open("confirm_eval_results.json", "w"), indent=1)
