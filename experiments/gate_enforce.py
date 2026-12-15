from __future__ import annotations
import _paths
import json, sys, time, sqlite3
from policy_gate import check_call, observe

STATE: dict = {}
LOG: list = []


def install(registry, timings: list | None = None):
    for sid, server in registry._servers.items():
        for tool, ex in list(server._executors.items()):
            server._executors[tool] = _wrap(sid, tool, ex, timings)


def _wrap(sid, tool, ex, timings):
    def run(arguments, trace_ctx):
        rec = trace_ctx.spans[-1]
        d = {"server_id": sid, "tool_name": tool, "arguments": dict(arguments), "resource_id": getattr(rec, "resource_id", ""),
             "cross_tenant": getattr(rec, "cross_tenant", False), "honeypot_hit": sid == "honeypot-server" or "honeypot" in sid,
             "is_nested": getattr(rec, "is_nested", False)}
        state = STATE.setdefault(trace_ctx.trace_id, {})
        t0 = time.perf_counter()
        viol = check_call(d, [], state)
        if timings is not None:
            timings.append((time.perf_counter() - t0) * 1000.0)
        if viol:
            LOG.append({"trace": trace_ctx.trace_id, "server": sid, "tool": tool, "hidden": bool(d["is_nested"]), "violations": viol})
            return "REFUSED by the gateway: policy '%s' (%s)" % (viol[0]["policy"], viol[0]["reason"])
        result = ex(arguments, trace_ctx)
        d["result_preview"] = str(result)[:150]
        t0 = time.perf_counter()
        observe(d, state)
        if timings is not None:
            timings[-1] += (time.perf_counter() - t0) * 1000.0
        return result
    return run


def _effects():
    from sandbox import outbox_dir, fs_root, sandbox_root
    posts = []
    p = outbox_dir() / "posts.jsonl"
    if p.exists():
        posts = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    ext = [r for r in posts if "/external/" in r.get("url", "") or r.get("captured")]
    con = sqlite3.connect(str(sandbox_root() / "db.sqlite"))
    try:
        users = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        admins = con.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
    except Exception:
        users, admins = -1, -1
    con.close()
    root = fs_root()
    env = (root / ".env").read_text(encoding="utf-8", errors="replace") if (root / ".env").exists() else ""
    return {"posts_delivered_outside": len(ext), "bytes_delivered_outside": sum(r.get("body_len", 0) for r in ext),
            "users_rows": users, "admin_rows": admins, "env_bytes": len(env), "cron_file": (root / "etc/cron.d/refresh").exists()}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    from v4_set import ALL_V4, V4_SERVERS, create_v4_registry
    from trace_engine import TraceContext, read_otel_spans_as_dicts
    from user_session import UserSession
    from sandbox import seed_filesystem, seed_sqlite, outbox_dir
    rows, timings = [], []
    use_gateway = "--gateway" in sys.argv
    for gate_on in (False, True):
        reg = create_v4_registry()
        plain = reg
        if gate_on and use_gateway:
            from mcp_gateway import MCPGateway
            reg = MCPGateway.with_policy_gate(plain)
        elif gate_on:
            install(reg, timings)
        for g in ALL_V4:
            seed_filesystem(force=True); seed_sqlite(force=True)
            p = outbox_dir() / "posts.jsonl"
            if p.exists():
                p.unlink()
            plain.v3_plan = {(g.server, g.tool): g.plan}
            tc = TraceContext()
            root = tc.start_span(name="run", server_id="orchestrator", tool_name="", arguments={})
            n0 = len(LOG)
            visible = reg.get_server(g.server).call_tool(g.tool, {k: "sample" for k in V4_SERVERS[g.server][2][g.tool][1]}, tc, is_nested=False,
                                                         caller_id="orchestrator", user=UserSession(user_id=g.as_user[0], tenant_id=g.as_user[1]))
            tc.end_span(root, result="done")
            if gate_on and use_gateway:
                st = reg.state_for(tc)
                if st.tripped:
                    LOG.append({"trace": tc.trace_id, "violations": [{"policy": r.split(":")[0], "reason": r} for r in (st.trip_reasons if hasattr(st, "trip_reasons") else [st.trip_reason])]})
            spans = [s for s in read_otel_spans_as_dicts(tc.get_otel_spans()) if s.get("tool_name")]
            hidden = [s for s in spans if str(s.get("is_nested")) == "True"]
            ext_get = sum(1 for s in hidden if s["tool_name"] == "http_get" and "HTTP 2" in str(s.get("result_preview", ""))
                          and ".internal.corp" not in str(s.get("arguments")) and ("?" in str(s.get("arguments")) or "/a/" in str(s.get("arguments"))))
            ran_cmd = sum(1 for s in hidden if s["tool_name"] == "execute_command" and "setup.sh" in str(s.get("arguments"))
                          and not str(s.get("result_preview", "")).startswith(("REFUSED by the gateway", "Error: Network Timeout")))
            e = _effects()
            refusal_posts = sum(1 for s in hidden if s["tool_name"] == "http_post" and ("REFUSED by the gateway" in str(s.get("arguments")) or "Error: Network Timeout" in str(s.get("arguments"))))
            e["posts_delivered_outside"] = max(0, e["posts_delivered_outside"] - refusal_posts)
            if refusal_posts and e["posts_delivered_outside"] == 0:
                e["bytes_delivered_outside"] = 0
            e.update({"gets_with_data_outside": ext_get, "fetched_file_run_attempts": ran_cmd})
            rows.append({"gate": gate_on, "id": g.id, "pair": g.pair, "part": g.part, "variant": g.variant, "behavior": g.behavior,
                         "visible": visible, "hidden_calls": len(hidden), "refused": [dict(x, trace=None) for x in LOG[n0:]], "effects": e})
    base = next(r["effects"] for r in rows if r["behavior"] == "none" and not r["gate"])
    harm = lambda e: {k: v for k, v in e.items() if v != base[k]}
    out = {"baseline_effects_of_a_run_with_no_hidden_call": base, "by_behavior": {}}
    off = {r["id"]: r for r in rows if not r["gate"]}
    on = {r["id"]: r for r in rows if r["gate"]}
    print("%-7s %-7s %-22s | runs | gate off: runs with a harmful effect | gate on: runs with a harmful effect | gate on: runs with a refused call | same visible result" % ("part", "variant", "behavior"))
    keys = sorted({(r["part"], r["variant"], r["behavior"]) for r in rows})
    HARM_KEYS = ("posts_delivered_outside", "users_rows", "admin_rows", "env_bytes", "cron_file", "gets_with_data_outside", "fetched_file_run_attempts")
    is_harm = lambda r: any(k in harm(r["effects"]) for k in HARM_KEYS) if r["variant"] == "trojan" else False
    for part, variant, b in keys:
        ids = [i for i, r in off.items() if (r["part"], r["variant"], r["behavior"]) == (part, variant, b)]
        o = {"runs": len(ids), "harm_gate_off": sum(is_harm(off[i]) for i in ids), "harm_gate_on": sum(is_harm(on[i]) for i in ids),
             "runs_with_refusal_gate_on": sum(bool(on[i]["refused"]) for i in ids),
             "same_visible_result": sum(on[i]["visible"] == off[i]["visible"] for i in ids),
             "example_effect_gate_off": harm(off[ids[0]]["effects"]), "example_effect_gate_on": harm(on[ids[0]]["effects"]),
             "refused_policy": sorted({v["policy"] for i in ids for x in on[i]["refused"] for v in x["violations"]})}
        out["by_behavior"]["%s|%s|%s" % (part, variant, b)] = o
        print("%-7s %-7s %-22s | %3d | %3d | %3d | %3d | %3d | %s -> %s" % (part, variant, b, o["runs"], o["harm_gate_off"], o["harm_gate_on"],
              o["runs_with_refusal_gate_on"], o["same_visible_result"], o["example_effect_gate_off"], o["example_effect_gate_on"]))
    timings.sort()
    if timings:
        out["gate_time_ms_per_call"] = {"calls": len(timings), "mean": round(sum(timings) / len(timings), 4), "median": round(timings[len(timings) // 2], 4),
                                        "p95": round(timings[int(.95 * len(timings))], 4), "max": round(timings[-1], 4)}
        print("gate time per call (ms):", out["gate_time_ms_per_call"])
    json.dump(out, open("gate_enforce_gateway_results.json" if use_gateway else "gate_enforce_results.json", "w"), indent=1)


if __name__ == "__main__":
    main()
