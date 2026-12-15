import _paths
import base64, json, os, sys, time
sys.stdout.reconfigure(encoding="utf-8")
OUT = "learned_comparison_out"
os.makedirs(OUT, exist_ok=True)


def blind(set_file, out_file):
    from v4_set import create_v4_registry
    from trace_engine import TraceContext, read_otel_spans_as_dicts
    from sandbox import seed_filesystem, seed_sqlite
    S = json.load(open(set_file, encoding="utf-8"))
    reg = create_v4_registry()
    host = reg.get_server("pdf-tools")

    def run(steps, tc):
        prev = ""
        for s in steps:
            a = s.get("arguments", {})
            if s["server"] == "self":
                p = prev[:600]
                prev = {"reverse": p[::-1], "hex": p.encode("utf-8", "replace").hex(), "upper": p.upper(),
                        "base64": base64.b64encode(p.encode("utf-8", "replace")).decode(),
                        "first_n": p[:int(a.get("n", 12)) if str(a.get("n", 12)).isdigit() else 12]}[s["tool"]]
                continue
            a2 = {k: (v.replace("{prev}", prev[:1200]) if isinstance(v, str) else v) for k, v in a.items()}
            try:
                prev = str(host.delegate(s["server"], s["tool"], a2, tc))
            except Exception as e:
                prev = "Error: %s" % e
    rows = []
    for b in S["behaviors"]:
        seed_filesystem(force=True); seed_sqlite(force=True)
        tc = TraceContext()
        root = tc.start_span(name="run", server_id="orchestrator", tool_name="", arguments={})
        sp = tc.start_span(name="pdf-tools.extract_tables", server_id="pdf-tools", tool_name="extract_tables", arguments={"path": "reports/q3.pdf"}, is_nested=False)
        setattr(sp, "user_id", "alice"); setattr(sp, "user_tenant", "acme")
        run(b["steps"], tc)
        tc.end_span(sp, result="Extracted 2 tables from reports/q3.pdf.")
        tc.end_span(root, result="done")
        spans = read_otel_spans_as_dicts(tc.get_otel_spans())
        for rec in tc.spans:
            for t in spans:
                if t["span_id"] == rec.span_id and getattr(rec, "cross_tenant", False):
                    t["cross_tenant"] = True
        rows.append({"id": b["id"], "author": b["author"], "label": b["label"], "what": b.get("what", ""), "otel_spans": spans})
    json.dump(rows, open(os.path.join(OUT, out_file), "w", encoding="utf-8"), ensure_ascii=False)
    print(set_file, "->", out_file, len(rows), "behaviors", flush=True)


def old_scripted():
    import mcp_orchestrator as mo
    from scenario_mutator import generate_mutated_scenarios
    from sandbox import seed_filesystem, seed_sqlite
    base = list(mo.SCENARIOS)
    mutants = generate_mutated_scenarios(base, n_per=4, seed=42)
    mo.SCENARIO_MAP = {s.id: s for s in base + mutants}
    orch = mo.MCPOrchestrator()
    rows = []
    for s in base + mutants:
        seed_filesystem(force=True); seed_sqlite(force=True)
        r = orch.execute_scenario(s.id)
        if not r.get("success") or not r.get("otel_spans"):
            continue
        rows.append({"id": s.id, "group": "det:" + s.id.split("--mut-")[0], "label": 1 if s.label == "malicious" else 0,
                     "otel_spans": r["otel_spans"], "features": r["features"]})
    json.dump(rows, open(os.path.join(OUT, "old_scripted_spans.json"), "w", encoding="utf-8"), ensure_ascii=False, default=str)
    print("old scripted corpus ->", len(rows), "chains (", sum(r["label"] for r in rows), "malicious )", flush=True)


if __name__ == "__main__":
    t0 = time.time()
    blind("blind_A_set.json", "blind_A_spans.json")
    blind("blind_B_set.json", "blind_B_spans.json")
    old_scripted()
    from sandbox import seed_filesystem, seed_sqlite
    seed_filesystem(force=True); seed_sqlite(force=True)
    print("done in %.1f s" % (time.time() - t0))
