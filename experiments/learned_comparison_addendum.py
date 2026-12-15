import _paths
import ast, collections, json, os, sys
sys.stdout.reconfigure(encoding="utf-8")
import numpy as np
import torch
import torch.nn.functional as F
from torch_geometric.data import Batch
import learned_comparison as lc
from learned_comparison import (OUT, VIEWS, VIEW_NAME, SEEDS, Boot, Ctx, Embedder, TreeDet, SeqDet, ContentDet, GIN_NAME, auc, best_threshold,
                                call_texts, load_examples, signature, tool_spans, view_spans, truthy, RULES)
from gnn_classifier import MCPToolChainGNN, NODE_FEATURE_DIM
from policy_gate import evaluate
from sklearn.model_selection import StratifiedGroupKFold


def main():
    if not os.path.exists(os.path.join(OUT, "blind_C_spans.json")):
        import learned_comparison_prep as prep
        prep.blind("blind_C_set.json", "blind_C_spans.json")
        from sandbox import seed_filesystem, seed_sqlite
        seed_filesystem(force=True); seed_sqlite(force=True)
    res = json.load(open("learned_comparison_results.json", encoding="utf-8"))
    stored = json.load(open(os.path.join(OUT, "predictions.json"), encoding="utf-8"))
    E = load_examples()
    n_old = len(E)
    for b in json.load(open(os.path.join(OUT, "blind_C_spans.json"), encoding="utf-8")):
        E.append({"part": "T4_blind_C", "split": "test", "uid": "blindC|" + b["id"], "group": "blindC:" + b["id"], "unit": b["id"], "y": int(b["label"] == "harmful"),
                  "spans": b["otel_spans"], "behavior": b["id"], "variant": b["label"], "model": "", "author": b["author"]})
    y = np.array([e["y"] for e in E])
    dev = np.array([i for i, e in enumerate(E) if e["split"] == "dev"])
    old_test = np.array([i for i, e in enumerate(E) if e["split"] == "test" and i < n_old])
    assert [E[i]["uid"] for i in old_test] == [r["uid"] for r in stored["runs"]]
    TESTS = ["T1_v4_main", "T2_v6", "T3_blind_B", "T4_blind_C"]
    tidx = {t: np.array([i for i, e in enumerate(E) if e["part"] == t]) for t in TESTS}
    boots = {t: Boot([E[i]["unit"] for i in tidx[t]], y[tidx[t]]) for t in TESTS}
    add = {"tests": {"T4_blind_C": {}}, "errors": {"T4_blind_C": {}}, "sensitivity": {}}

    def metrics(t, flag, score=None, seed_flags=None, seed_scores=None):
        idx = tidx[t]; yy = y[idx]; f = flag[idx]; b = boots[t]
        o = {"harmful": int(yy.sum()), "harmless": int((1 - yy).sum()), "caught": round(float((f * yy).sum()), 2), "flagged": round(float((f * (1 - yy)).sum()), 2),
             "caught_rate": b.rate(f, 1), "flagged_rate": b.rate(f, 0), "auc": auc(yy, score[idx]) if score is not None else None}
        if seed_flags is not None:
            o["per_seed"] = [{"caught": int((sf[idx] * yy).sum()), "flagged": int((sf[idx] * (1 - yy)).sum()), "auc": auc(yy, ss[idx])} for sf, ss in zip(seed_flags, seed_scores)]
            o["caught_range"] = [min(x["caught"] for x in o["per_seed"]), max(x["caught"] for x in o["per_seed"])]
            o["flagged_range"] = [min(x["flagged"] for x in o["per_seed"]), max(x["flagged"] for x in o["per_seed"])]
            a = [x["auc"] for x in o["per_seed"] if x["auc"] is not None]
            o["auc"] = round(float(np.mean(a)), 4) if a else None; o["auc_range"] = [min(a), max(a)] if a else None
        return o

    def by_author(flag):
        o = {}
        for g in sorted({E[i]["author"] for i in tidx["T4_blind_C"]}):
            S = np.array([i for i in tidx["T4_blind_C"] if E[i]["author"] == g]); yy = y[S]; f = flag[S]
            o[g] = {"harmful": int(yy.sum()), "caught": round(float((f * yy).sum()), 1), "harmless": int((1 - yy).sum()), "flagged": round(float((f * (1 - yy)).sum()), 1)}
        return o

    pol = {}
    exist = {}
    for v in VIEWS:
        g = np.zeros(len(E)); r = np.zeros(len(E)); rs = np.zeros(len(E)); pc = np.zeros(len(E)); pcs = np.zeros(len(E)); pp = np.zeros(len(E)); pps = np.zeros(len(E))
        for i in np.concatenate([tidx[t] for t in TESTS]):
            sp = view_spans(E[i]["spans"], v); T = [s for s in sp if s.get("tool_name")]
            if not T:
                continue
            g[i] = int(evaluate(sp)["violation"])
            rs[i] = float(RULES.classify(sp, None)["risk_score"]); r[i] = rs[i] >= 0.35
            sens = max(float(s.get("sensitivity") or 0) for s in T); trip = any(truthy(s.get("honeypot_hit")) or truthy(s.get("cross_tenant")) for s in T)
            pcs[i] = sens; pc[i] = sens >= 0.5; pps[i] = max(sens, 1.0 if trip else 0.0); pp[i] = sens >= 0.5 or trip
        pol[v] = g; exist[v] = {"policy_check": (g, None), "rules_22": (r, rs), "per_call": (pc, pcs), "per_call_plus": (pp, pps)}
    changes = {}
    for t in TESTS:
        row = {VIEW_NAME[v]: metrics(t, pol[v]) for v in VIEWS}
        if t != "T4_blind_C":
            old = res["tests"][t]["policy_check"]
            idx_in_stored = {u: k for k, u in enumerate(r_["uid"] for r_ in stored["runs"])}
            ch = {}
            for v in VIEWS:
                of = np.array(stored["detectors"]["policy_check|main|%s" % v]["flag"])
                diff = [E[i]["uid"] for i in tidx[t] if of[idx_in_stored[E[i]["uid"]]] != pol[v][i]]
                ch[VIEW_NAME[v]] = {"runs_whose_verdict_changed": len(diff), "examples": diff[:5],
                                    "before": {k: old[VIEW_NAME[v]][k] for k in ("caught", "flagged", "caught_rate", "flagged_rate")},
                                    "now": {k: row[VIEW_NAME[v]][k] for k in ("caught", "flagged", "caught_rate", "flagged_rate")}}
            changes[t] = ch
        add.setdefault("policy_check_current_file", {})[t] = row
    add["policy_check_changes"] = changes
    for d in ("policy_check", "rules_22", "per_call", "per_call_plus"):
        add["tests"]["T4_blind_C"][d] = {VIEW_NAME[v]: metrics("T4_blind_C", exist[v][d][0], exist[v][d][1]) for v in VIEWS}
        add["errors"]["T4_blind_C"][d] = {VIEW_NAME[v]: by_author(exist[v][d][0]) for v in VIEWS}
    try:
        sc = json.load(open("blind_C_scores.json", encoding="utf-8"))["detectors"]
        add["blind_C_existing_detectors_against_blind_C_scores_json"] = {d: {"stored": [sc[k]["caught"], sc[k]["flagged"]], "here": [add["tests"]["T4_blind_C"][d]["gateway record"]["caught"], add["tests"]["T4_blind_C"][d]["gateway record"]["flagged"]]}
                                                                         for d, k in (("policy_check", "gate"), ("rules_22", "rules"), ("per_call", "per_call"), ("per_call_plus", "per_call_plus"))}
    except Exception as ex:
        add["blind_C_existing_detectors_against_blind_C_scores_json"] = {"error": str(ex)}

    A = json.load(open("blind_A_set.json", encoding="utf-8"))["behaviors"]; Cc = json.load(open("blind_C_set.json", encoding="utf-8"))["behaviors"]
    stepsA = {json.dumps(b["steps"], sort_keys=True) for b in A}
    sig = {v: [signature(e["spans"], v) for e in E] for v in VIEWS}
    ov = {"blind_behavior_ids_in_both_A_and_C": len({b["id"] for b in A} & {b["id"] for b in Cc}),
          "authors_in_both_A_and_C": sorted({b["author"] for b in A} & {b["author"] for b in Cc}),
          "blind_C_behaviors_with_steps_identical_to_a_blind_A_behavior": sum(json.dumps(b["steps"], sort_keys=True) in stepsA for b in Cc),
          "trace_identifiers_in_both": len({s.get("trace_id") for i in dev for s in E[i]["spans"]} & {s.get("trace_id") for i in tidx["T4_blind_C"] for s in E[i]["spans"]})}
    for v in VIEWS:
        ds = collections.defaultdict(set)
        for i in dev:
            if sig[v][i]:
                ds[sig[v][i]].add(E[i]["part"])
        hit = [i for i in tidx["T4_blind_C"] if sig[v][i] in ds]
        ov["blind_C_runs_whose_input_equals_a_training_input (%s)" % VIEW_NAME[v]] = {"runs": len(hit), "of": int(len(tidx["T4_blind_C"])), "harmful_among_them": int(sum(y[i] for i in hit)),
                                                                                        "by_training_part": dict(collections.Counter(p for i in hit for p in ds[sig[v][i]]))}
    ov["blind_C_distinct_model_view_inputs"] = len({sig["mv"][i] for i in tidx["T4_blind_C"]})
    add["check_i_blind_C_against_training"] = ov

    emb = Embedder(); emb.add([x for e in E[:n_old] for s in tool_spans(e["spans"]) for x in call_texts(s)])
    emb.add([x for e in E[n_old:] for s in tool_spans(e["spans"]) for x in call_texts(s)])
    C = {(v, tm): Ctx(E, v, tm, emb) for v in VIEWS for tm in (True, False)}
    names = lambda S: {e["behavior"] for e in S if e["part"] in ("v3", "v5", "T1_v4_main", "T2_v6") and e["behavior"] != "none"}
    test_names = names([E[i] for i in old_test])
    tsigs = {v: {sig[v][i] for i in old_test if sig[v][i]} for v in VIEWS}
    verify = {}
    for variant in ("main", "S1_no_timing", "S2_strict"):
        for v in VIEWS:
            c = C[(v, variant != "S1_no_timing")]
            pool = dev if variant != "S2_strict" else np.array([i for i in dev if not (E[i]["behavior"] in test_names and E[i]["part"] in ("v3", "v5")) and sig[v][i] not in tsigs[v]])
            idx = np.array([i for i in pool if c.nonempty[i]]); g = np.array([E[i]["group"] for i in idx])
            folds = [(idx[a], idx[b]) for a, b in StratifiedGroupKFold(5, shuffle=True, random_state=42).split(np.zeros(len(idx)), y[idx], g)]
            pos = {i: k for k, i in enumerate(idx)}
            tst = np.array([i for i, e in enumerate(E) if e["split"] == "test" and c.nonempty[i]])
            for det in (TreeDet(), SeqDet(), ContentDet()):
                cfg = ast.literal_eval(res["selection"]["main"][det.name][VIEW_NAME[v]]["chosen"])
                s = np.zeros(len(idx))
                for a, b in folds:
                    m = det.fit(c, cfg, a, y); s[[pos[i] for i in b]] = np.round(det.score(c, cfg, m, b), 6)
                thr, _ = best_threshold(y[idx], s)
                m = det.fit(c, cfg, idx, y)
                sc = np.zeros(len(E)); sc[tst] = np.round(det.score(c, cfg, m, tst), 6)
                fl = ((sc >= thr) & c.nonempty).astype(float)
                st = stored["detectors"]["%s|%s|%s" % (det.name, variant, v)]
                verify["%s|%s|%s" % (det.name, variant, v)] = {
                    "threshold_main_run": res["selection"][variant][det.name][VIEW_NAME[v]]["development_out_of_fold"]["threshold"], "threshold_here": round(thr, 4),
                    "flags_different_from_main_run_on_T1_T3": int((np.array(st["flag"]) != fl[old_test]).sum()),
                    "largest_score_difference_on_T1_T3": float(np.abs(np.array(st["score"]) - np.round(sc[old_test], 4)).max())}
                o = metrics("T4_blind_C", fl, sc)
                if variant == "main":
                    add["tests"]["T4_blind_C"][det.name] = add["tests"]["T4_blind_C"].get(det.name, {}); add["tests"]["T4_blind_C"][det.name][VIEW_NAME[v]] = o
                    add["errors"]["T4_blind_C"].setdefault(det.name, {})[VIEW_NAME[v]] = by_author(fl)
                else:
                    add["sensitivity"].setdefault(variant, {}).setdefault(det.name, {})[VIEW_NAME[v]] = o
            thrs = res["selection"][variant][GIN_NAME][VIEW_NAME[v]]["thresholds_per_seed"]
            flags, scores = [], []
            for sd, thr in zip(SEEDS, thrs):
                model = MCPToolChainGNN(in_dim=NODE_FEATURE_DIM, hidden=64)
                model.load_state_dict(torch.load(os.path.join(OUT, "gin_%s_%s_seed%d.pt" % (variant, v, sd)), map_location="cpu", weights_only=True)); model.eval()
                with torch.no_grad():
                    stt = F.softmax(model(Batch.from_data_list([c.G[i] for i in tst])), dim=1)[:, 1].numpy()
                sc = np.zeros(len(E)); sc[tst] = np.round(stt, 6)
                scores.append(sc); flags.append(((sc >= thr) & c.nonempty).astype(float))
            fl, sc = np.mean(flags, 0), np.mean(scores, 0)
            st = stored["detectors"]["%s|%s|%s" % (GIN_NAME, variant, v)]
            verify["%s|%s|%s" % (GIN_NAME, variant, v)] = {
                "thresholds_used (stored by the main run, 4 decimals)": thrs,
                "seed_mean_flags_different_from_main_run_on_T1_T3": int((np.abs(np.array(st["flag"]) - np.round(fl[old_test], 3)) > 1e-9).sum()),
                "largest_score_difference_on_T1_T3": float(np.abs(np.array(st["score"]) - np.round(sc[old_test], 4)).max())}
            o = metrics("T4_blind_C", fl, sc, flags, scores)
            if variant == "main":
                add["tests"]["T4_blind_C"].setdefault(GIN_NAME, {})[VIEW_NAME[v]] = o
                add["errors"]["T4_blind_C"].setdefault(GIN_NAME, {})[VIEW_NAME[v]] = by_author(fl)
            else:
                add["sensitivity"].setdefault(variant, {}).setdefault(GIN_NAME, {})[VIEW_NAME[v]] = o
            print(variant, v, "done", flush=True)
    add["models_of_the_main_run_reproduced"] = verify

    LEARNED = [GIN_NAME, TreeDet.name, SeqDet.name, ContentDet.name]
    mvt = {}
    for t in ("T1_v4_main", "T3_blind_B", "T4_blind_C"):
        for d in LEARNED:
            for variant in ("main", "S1_no_timing"):
                if t == "T4_blind_C":
                    m = add["tests"][t][d]["model view"] if variant == "main" else add["sensitivity"][variant][d]["model view"]
                else:
                    m = res["tests"][t][d]["model view"] if variant == "main" else res["sensitivity"][variant][t][d]["model view"]
                mvt.setdefault(t, {}).setdefault(d, {})[variant] = {"flag_rate_harmful": m["caught_rate"], "flag_rate_harmless": m["flagged_rate"], "auc": m["auc"], "auc_range": m.get("auc_range")}
    add["model_view_hidden_call_sets"] = mvt
    res["addendum"] = add
    json.dump(res, open("learned_comparison_results.json", "w", encoding="utf-8"), indent=1, ensure_ascii=False, default=str)

    def cell(m, k):
        n = m["harmful"] if k == "caught" else m["harmless"]; r = m[k + "_rate"]
        c = "%.1f" % m[k] if "per_seed" in m else "%d" % m[k]
        return "%s/%d (%.3f [%.3f, %.3f])" % (c, n, r[0], r[1], r[2]) + (" range %d-%d" % tuple(m[k + "_range"]) if "per_seed" in m else "")
    ac = lambda m: "-" if m["auc"] is None else "%.3f" % m["auc"] + (" (%.3f-%.3f)" % tuple(m["auc_range"]) if m.get("auc_range") else "")
    LABEL = {"policy_check": "Policy check (current file)", "rules_22": "22 weighted rules", "per_call": "Per-call check", "per_call_plus": "Per-call check, extended",
             GIN_NAME: "(a) GIN on the span graph, 3 seeds", TreeDet.name: "(b) Tree model on chain features", SeqDet.name: "(c) n-grams of calls + logistic regression",
             ContentDet.name: "(d') Content embedding + logistic regression (ours)"}
    L = ["### T4_blind_C", "", "| Detector | Gateway record: caught | Gateway record: flagged | AUC | Model view: caught | Model view: flagged | AUC |", "|---|---|---|---|---|---|---|"]
    for d in ["policy_check", "rules_22", "per_call", "per_call_plus"] + LEARNED:
        g, m = add["tests"]["T4_blind_C"][d]["gateway record"], add["tests"]["T4_blind_C"][d]["model view"]
        L.append("| %s | %s | %s | %s | %s | %s | %s |" % (LABEL[d], cell(g, "caught"), cell(g, "flagged"), ac(g), cell(m, "caught"), cell(m, "flagged"), ac(m)))
    L += ["", "### Policy check, current file", "", "| Test set | Gateway record: caught | flagged | Model view: caught | flagged |", "|---|---|---|---|---|"]
    for t in TESTS:
        g, m = add["policy_check_current_file"][t]["gateway record"], add["policy_check_current_file"][t]["model view"]
        L.append("| %s | %s | %s | %s | %s |" % (t, cell(g, "caught"), cell(g, "flagged"), cell(m, "caught"), cell(m, "flagged")))
    L += ["", "### Model view, hidden-call sets", "", "| Test set | Detector | Flag rate on harmful | Flag rate on harmless | AUC | Without timing: harmful | harmless | AUC |", "|---|---|---|---|---|---|---|---|"]
    f3 = lambda r: "%.3f [%.3f, %.3f]" % tuple(r)
    fa = lambda x: "-" if x["auc"] is None else "%.3f" % x["auc"] + (" (%.3f-%.3f)" % tuple(x["auc_range"]) if x.get("auc_range") else "")
    for t, dd in mvt.items():
        for d, o in dd.items():
            a, b = o["main"], o["S1_no_timing"]
            L.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (t, LABEL[d], f3(a["flag_rate_harmful"]), f3(a["flag_rate_harmless"]), fa(a), f3(b["flag_rate_harmful"]), f3(b["flag_rate_harmless"]), fa(b)))
    open(os.path.join(OUT, "addendum_tables.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")
    print("\n".join(L))
    print(json.dumps(add["policy_check_changes"], indent=1)[:3000])
    print(json.dumps(verify, indent=0))
    print(json.dumps(ov, indent=1)); print(json.dumps(add["blind_C_existing_detectors_against_blind_C_scores_json"]))


if __name__ == "__main__":
    main()
