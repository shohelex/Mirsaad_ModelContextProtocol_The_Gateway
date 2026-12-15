#!/usr/bin/env python3
import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import signal
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
TOOLS = os.environ.get("FORMAL_TOOLS", os.path.expanduser("~/formal_tools"))
ENV = dict(os.environ)
ENV["PATH"] = os.path.join(TOOLS, "bin") + os.pathsep + ENV.get("PATH", "")
ENV["MAUDE_LIB"] = os.path.join(TOOLS, "maude-inst")

TAMARIN_MODEL = os.path.join(HERE, "delegation.spthy")
TAMARIN_GRANTS = os.path.join(HERE, "grants.spthy")
PROVERIF_MODEL = os.path.join(HERE, "delegation.pv")
ORACLE = os.path.join(HERE, "oracle.py")
MEM_CAP_MB = 2000
BFS_MEM_CAP_MB = 2400
ORACLE_MEM_CAP_MB = 2600
FIRST_TRY_S = 400

G_MAIN, G_MODE, G_V1, G_GRANT = "main model and its weakenings", "other situations", \
    "first-round mode (one shared secret), private channel, isolated hosts", "continuation grants"
TAMARIN_VARIANTS = {
    "main":          ([], "the model as coded", G_MAIN),
    "NO_REVOKE":     (["-DNO_REVOKE"], "capability not revoked when the parent call returns", G_MAIN),
    "NO_RECORD":     (["-DNO_RECORD"], "gateway may accept without writing the record", G_MAIN),
    "NO_SIG":        (["-DNO_SIG"], "gateway may skip the signature check", G_MAIN),
    "NO_HOLDER":     (["-DNO_HOLDER"], "gateway may skip 'presenter = holder'; caller taken from the body", G_MAIN),
    "NO_TRACE":      (["-DNO_TRACE"], "gateway may skip 'chain in request = chain in token'", G_MAIN),
    "NO_HOLDER_TRACE": (["-DNO_HOLDER", "-DNO_TRACE"], "both of the two above (the code's one holder_binding switch)", G_MAIN),
    "NO_PROOF":      (["-DNO_PROOF"], "gateway may skip the check of the host's proof", G_MAIN),
    "NO_REPLAY":     (["-DNO_REPLAY"], "gateway may accept the same proof twice", G_MAIN),
    "NO_HOST_CHECK": (["-DNO_HOST_CHECK"], "a host runs a call without checking who sent it", G_MAIN),
    "PRIVATE":       (["-DPRIVATE"], "channel between gateway and honest host is private", G_MODE),
    "ISOLATED":      (["-DISOLATED"], "hosts cannot reach each other's tool endpoints", G_MODE),
    "SHARED_SECRET": (["-DSHARED_SECRET"], "one secret for all hosts, readable network, hosts can reach each other", G_MODE),
    "V1":            (["-DSHARED_SECRET", "-DPRIVATE", "-DISOLATED"], "first round as intended: private channel, isolated hosts", G_V1),
    "V1_PRIVATE_ONLY":  (["-DSHARED_SECRET", "-DPRIVATE"], "first round, private channel only (hosts can reach each other)", G_V1),
    "V1_ISOLATED_ONLY": (["-DSHARED_SECRET", "-DISOLATED"], "first round, isolated hosts only (readable network)", G_V1),
    "V1_NO_REVOKE":  (["-DSHARED_SECRET", "-DPRIVATE", "-DISOLATED", "-DNO_REVOKE"], "... and no revocation", G_V1),
    "V1_NO_RECORD":  (["-DSHARED_SECRET", "-DPRIVATE", "-DISOLATED", "-DNO_RECORD"], "... and no record", G_V1),
    "V1_NO_SIG":     (["-DSHARED_SECRET", "-DPRIVATE", "-DISOLATED", "-DNO_SIG"], "... and no signature check", G_V1),
    "V1_NO_HOLDER":  (["-DSHARED_SECRET", "-DPRIVATE", "-DISOLATED", "-DNO_HOLDER"], "... and no presenter/holder check", G_V1),
    "V1_NO_TRACE":   (["-DSHARED_SECRET", "-DPRIVATE", "-DISOLATED", "-DNO_TRACE"], "... and no chain check", G_V1),
    "V1_NO_HOLDER_TRACE": (["-DSHARED_SECRET", "-DPRIVATE", "-DISOLATED", "-DNO_HOLDER", "-DNO_TRACE"], "... and neither (the code's one holder_binding switch)", G_V1),
    "GRANTS":              (["-DGRANTS"], "main model plus continuation grants", G_GRANT),
    "GRANTS_NO_REVOKE":    (["-DGRANTS", "-DNO_REVOKE"], "... capabilities not revoked, so a grant can be asked for late", G_GRANT),
    "GRANTS_NO_TEARDOWN":  (["-DGRANTS", "-DNO_TEARDOWN"], "... a grant survives the end of its chain", G_GRANT),
    "GRANTS_NO_SINGLE_USE": (["-DGRANTS", "-DNO_SINGLE_USE"], "... a grant can be used again", G_GRANT),
    "GRANTS_NO_EXPIRY":    (["-DGRANTS", "-DNO_EXPIRY"], "... a grant never expires", G_GRANT),
    "GRANTS_NO_PROOF":     (["-DGRANTS", "-DNO_PROOF"], "... the proof is not checked", G_GRANT),
    "GRANTS_NO_HOLDER":    (["-DGRANTS", "-DNO_HOLDER"], "... presenter is not compared with holder", G_GRANT),
}

PV_ORDER = ["perHost", "readable", "isolated", "chkProof", "chkSig", "chkHolder", "chkTrace",
            "doRecord", "chkHost"]


def _pv(**change):
    vals = {"perHost": True, "readable": True, "isolated": False, "chkProof": True, "chkSig": True,
            "chkHolder": True, "chkTrace": True, "doRecord": True, "chkHost": True}
    vals.update(change)
    return vals


_V1 = dict(perHost=False, readable=False, isolated=True)
PROVERIF_VARIANTS = {
    "main":          (_pv(), "the model as coded"),
    "NO_RECORD":     (_pv(doRecord=False), "gateway may accept without writing the record"),
    "NO_SIG":        (_pv(chkSig=False), "gateway may skip the signature check"),
    "NO_HOLDER":     (_pv(chkHolder=False), "gateway may skip 'presenter = holder'; caller taken from the body"),
    "NO_TRACE":      (_pv(chkTrace=False), "gateway may skip 'chain in request = chain in token'"),
    "NO_HOLDER_TRACE": (_pv(chkHolder=False, chkTrace=False), "both of the two above (the code's one holder_binding switch)"),
    "NO_PROOF":      (_pv(chkProof=False), "gateway may skip the check of the host's proof"),
    "NO_HOST_CHECK": (_pv(chkHost=False), "a host runs a call without checking who sent it"),
    "PRIVATE":       (_pv(readable=False), "channel between gateway and honest host is private"),
    "ISOLATED":      (_pv(isolated=True), "hosts cannot reach each other's tool endpoints"),
    "SHARED_SECRET": (_pv(perHost=False), "one secret for all hosts, readable network, hosts can reach each other"),
    "V1":            (_pv(**_V1), "first round as intended: private channel, isolated hosts"),
    "V1_PRIVATE_ONLY":  (_pv(perHost=False, readable=False, isolated=False),
                         "first round, private channel only (hosts can reach each other)"),
    "V1_ISOLATED_ONLY": (_pv(perHost=False, readable=True, isolated=True),
                         "first round, isolated hosts only (readable network)"),
    "V1_NO_RECORD":  (_pv(doRecord=False, **_V1), "... and no record"),
    "V1_NO_SIG":     (_pv(chkSig=False, **_V1), "... and no signature check"),
    "V1_NO_HOLDER":  (_pv(chkHolder=False, **_V1), "... and no presenter/holder check"),
    "V1_NO_TRACE":   (_pv(chkTrace=False, **_V1), "... and no chain check"),
    "V1_NO_HOLDER_TRACE": (_pv(chkHolder=False, chkTrace=False, **_V1), "... and neither (the code's one holder_binding switch)"),
}

PV_QUERIES = [
    ("S1_honest_delegation_runs", True), ("S2_malicious_hosts_own_delegation_runs", True),
    ("S3_a_call_runs", True),
    ("P2a_accepted_means_recorded", False),
    ("P2b_every_run_on_the_honest_host_was_recorded_first", False),
    ("P3_only_genuine_capabilities_are_accepted", False),
    ("P3b_only_ids_that_were_minted_are_accepted", False),
    ("P4_capability_of_the_honest_host_is_accepted_only_from_it", False),
    ("P4r_records_naming_the_honest_host_come_from_it", False),
    ("P5_a_capability_is_accepted_only_in_its_own_chain", False),
]

MATCHING = [
    ("P1", "P1_parent_still_open", "NO_REVOKE"),
    ("P2a", "P2a_accepted_means_recorded", "NO_RECORD"),
    ("P2b", "P2b_every_run_on_the_honest_host_was_recorded_first", "NO_HOST_CHECK"),
    ("P3", "P3_only_genuine_capabilities_are_accepted", "NO_SIG"),
    ("P4", "P4_capability_of_the_honest_host_is_accepted_only_from_it", "NO_HOLDER"),
    ("P4", "P4_capability_of_the_honest_host_is_accepted_only_from_it", "NO_PROOF"),
    ("P4c", "P4c_a_request_of_the_honest_host_is_accepted_once", "NO_REPLAY"),
    ("P5", "P5_a_capability_is_accepted_only_in_its_own_chain", "NO_TRACE"),
    ("G1", "G1b_a_grant_is_issued_only_while_the_parent_is_open", "GRANTS_NO_REVOKE"),
    ("G2", "G2_grant_is_used_at_most_once", "GRANTS_NO_SINGLE_USE"),
    ("G3", "G3_no_use_after_the_chain_is_torn_down", "GRANTS_NO_TEARDOWN"),
    ("G4", "G4_no_use_after_expiry", "GRANTS_NO_EXPIRY"),
    ("G5", "G5_grant_of_the_honest_host_is_used_only_by_it", "GRANTS_NO_HOLDER"),
]


def model_sha_for(variant):
    if "-DGRANTS" in TAMARIN_VARIANTS[variant][0]:
        return sha(TAMARIN_MODEL, TAMARIN_GRANTS)
    return sha(TAMARIN_MODEL)


def sha(*paths):
    h = hashlib.sha256()
    for p in paths:
        h.update(open(p, "rb").read())
    return h.hexdigest()[:16]


def run(cmd, timeout=None, cwd=None):
    t0 = time.time()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         errors="replace", env=ENV, cwd=cwd, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out or "", time.time() - t0, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, _ = p.communicate()
        return -1, out or "", time.time() - t0, True


EXPENSIVE = {
    "P1_parent_still_open": {"main", "NO_REVOKE", "NO_SIG", "NO_PROOF", "NO_REPLAY", "NO_HOLDER_TRACE",
                             "PRIVATE", "ISOLATED", "SHARED_SECRET", "V1", "V1_NO_REVOKE", "V1_NO_SIG",
                             "V1_NO_HOLDER_TRACE", "V1_PRIVATE_ONLY", "V1_ISOLATED_ONLY", "GRANTS"},
    "P4c_a_request_of_the_honest_host_is_accepted_once": {"main", "NO_REPLAY", "NO_PROOF", "NO_REVOKE",
                             "NO_RECORD", "NO_SIG", "NO_TRACE", "NO_HOLDER", "NO_HOLDER_TRACE", "PRIVATE",
                             "ISOLATED", "SHARED_SECRET", "V1", "V1_NO_REVOKE", "V1_NO_SIG",
                             "V1_NO_HOLDER_TRACE", "V1_PRIVATE_ONLY", "V1_ISOLATED_ONLY", "GRANTS"},
    "S5_background_work_after_return_runs": {"GRANTS"},
    "G1b_a_grant_is_issued_only_while_the_parent_is_open": {"GRANTS", "GRANTS_NO_REVOKE"},
    "G3_no_use_after_the_chain_is_torn_down": {"GRANTS", "GRANTS_NO_TEARDOWN"},
}

S4_VARIANTS = {"main", "NO_HOST_CHECK", "PRIVATE", "ISOLATED", "SHARED_SECRET", "V1", "V1_NO_REVOKE",
               "V1_NO_RECORD", "V1_NO_HOLDER", "V1_NO_TRACE"}


GRANT_MATCH = {"GRANTS_NO_REVOKE": {"G1b_a_grant_is_issued_only_while_the_parent_is_open"},
               "GRANTS_NO_TEARDOWN": {"G3_no_use_after_the_chain_is_torn_down"},
               "GRANTS_NO_SINGLE_USE": {"G2_grant_is_used_at_most_once"},
               "GRANTS_NO_EXPIRY": {"G4_no_use_after_expiry"},
               "GRANTS_NO_PROOF": {"G5_grant_of_the_honest_host_is_used_only_by_it"},
               "GRANTS_NO_HOLDER": {"G5_grant_of_the_honest_host_is_used_only_by_it"}}


def tamarin_lemmas():
    names = []
    for path in (TAMARIN_MODEL, TAMARIN_GRANTS):
        text = open(path, encoding="utf-8").read()
        names += re.findall(r"^lemma\s+([A-Za-z0-9_]+)", text, flags=re.M)
    return names


def is_grant_lemma(name):
    return name.startswith("G") or name.startswith("S5")


def decided(verdict):
    return verdict.startswith(("verified", "falsified"))


def attempts_for(lemma, limit):
    hint = ["--heuristic=o", f"--oraclename={ORACLE}"]
    first = ["--stop-on-trace=BFS"] if lemma.startswith("S5") else []
    return [("default", first, MEM_CAP_MB, min(limit, FIRST_TRY_S)),
            ("oracle+bfs", ["--stop-on-trace=BFS"] + hint, BFS_MEM_CAP_MB, min(limit, FIRST_TRY_S)),
            ("oracle", hint, ORACLE_MEM_CAP_MB, limit)]


def tamarin_attempt(variant, lemma, name, extra, cap, limit, d, jpath):
    flags, _, _ = TAMARIN_VARIANTS[variant]
    cmd = (["/usr/bin/time", "-f", "MAXRSS_KB=%M", "tamarin-prover", "--derivcheck-timeout=0",
            f"--prove={lemma}"] + flags + extra
           + [f"--output-json={jpath}", TAMARIN_MODEL, "+RTS", f"-M{cap}m", "-RTS"])
    rc, out, secs, timed_out = run(cmd, timeout=limit)
    suffix = "" if name == "default" else "." + name.replace("+", "_")
    open(os.path.join(d, lemma + suffix + ".txt"), "w", encoding="utf-8").write(out)
    mem = re.search(r"MAXRSS_KB=(\d+)", out)
    mem_mb = round(int(mem.group(1)) / 1024) if mem else None
    if timed_out:
        verdict = f"timeout after {limit}s"
    else:
        m = re.search(rf"^\s+{re.escape(lemma)} \((all-traces|exists-trace)\): (.*)$", out, flags=re.M)
        if m:
            verdict = m.group(2).strip()
        elif re.search(r"heap|Heap|out of memory", out):
            verdict = f"out of memory (cap {cap} MB)"
        else:
            verdict = f"no result (exit {rc})"
        if re.search(r"wellformedness check", out) and "All wellformedness checks were successful" not in out:
            verdict += " [WELLFORMEDNESS WARNING]"
    return verdict, round(secs, 1), mem_mb


def tamarin_one(variant, lemma, limit, rawdir, resume=False):
    d = os.path.join(rawdir, variant)
    os.makedirs(d, exist_ok=True)
    jpath = os.path.join(d, lemma + ".json")
    cache = os.path.join(d, lemma + ".result.json")
    model_sha = model_sha_for(variant)
    kind = "exists-trace" if lemma.startswith("S") else "all-traces"
    failed, secs, mem_mb = {}, 0.0, None
    if resume and os.path.exists(cache):
        try:
            c = json.load(open(cache, encoding="utf-8"))
            if c.get("model_sha") == model_sha:
                if decided(c["verdict"]):
                    return (variant, lemma, kind, c["verdict"], c["seconds"], c.get("mem_mb"), jpath,
                            c.get("heuristic", "default"))
                failed = dict(c.get("failed", {"default": c["verdict"]}))
                secs = c.get("seconds", 0.0)
        except Exception:
            pass
    heuristic, verdict = "default", None
    for name, extra, cap, lim in attempts_for(lemma, limit):
        if name in failed:
            continue
        heuristic = name
        verdict, s, mem_mb = tamarin_attempt(variant, lemma, name, extra, cap, lim, d, jpath)
        secs = round(secs + s, 1)
        if decided(verdict):
            break
        failed[name] = verdict
        json.dump({"model_sha": model_sha, "verdict": "; ".join(f"{n}: {v}" for n, v in failed.items()),
                   "seconds": secs, "mem_mb": mem_mb, "heuristic": name, "failed": failed},
                  open(cache, "w", encoding="utf-8"))
    if verdict is None:
        verdict = "; ".join(f"{n}: {v}" for n, v in failed.items()) or "not run"
        heuristic = list(failed)[-1] if failed else heuristic
    note = "".join(f"  [{n}: {v}]" for n, v in failed.items() if decided(verdict))
    json.dump({"model_sha": model_sha, "verdict": (verdict or "") + note, "seconds": secs, "mem_mb": mem_mb,
               "heuristic": heuristic, "failed": failed}, open(cache, "w", encoding="utf-8"))
    return variant, lemma, kind, (verdict or "") + note, secs, mem_mb, jpath, heuristic


def wellformedness(variant, rawdir, resume=False):
    flags, _, _ = TAMARIN_VARIANTS[variant]
    d = os.path.join(rawdir, variant)
    os.makedirs(d, exist_ok=True)
    cache = os.path.join(d, "_wellformedness.json")
    model_sha = model_sha_for(variant)
    if resume and os.path.exists(cache):
        try:
            c = json.load(open(cache, encoding="utf-8"))
            if c.get("model_sha") == model_sha and c["status"].startswith("ok"):
                return variant, c["status"]
        except Exception:
            pass
    cmd = ["tamarin-prover", "--derivcheck-timeout=900", "--prove=P2a_accepted_means_recorded"] \
        + flags + [TAMARIN_MODEL]
    rc, out, secs, timed_out = run(cmd, timeout=1500)
    if "All wellformedness checks were successful" in out:
        status = f"ok ({round(secs)} s)"
    elif timed_out:
        status = "NOT DECIDED: the check did not finish in 1500 s"
    else:
        m = re.search(r"WARNING: the following wellformedness checks failed!(.*?)[*]/", out, flags=re.S)
        status = "WARNING: " + " ".join((m.group(1) if m else out[-300:]).split())[:300]
    json.dump({"model_sha": model_sha, "status": status}, open(cache, "w", encoding="utf-8"))
    return variant, status


def short_verdict(kind, verdict):
    if verdict.startswith("verified"):
        return "holds" if kind == "all-traces" else "example found"
    if verdict.startswith("falsified"):
        return "ATTACK FOUND" if kind == "all-traces" else "NO EXAMPLE"
    return verdict


def linearise(graph):
    nodes = {n["jgnId"]: n for n in graph["jgNodes"]}
    succ = {i: set() for i in nodes}
    indeg = {i: 0 for i in nodes}
    for e in graph["jgEdges"]:
        s = e["jgeSource"].split(":")[0]
        t = e["jgeTarget"].split(":")[0]
        if s in nodes and t in nodes and s != t and t not in succ[s]:
            succ[s].add(t)
            indeg[t] += 1

    def key(i):
        m = re.match(r"#[a-z]+\.?(\d*)", i)
        return (int(m.group(1)) if m and m.group(1) else 0, i)

    ready = sorted([i for i in nodes if indeg[i] == 0], key=key)
    order = []
    while ready:
        i = ready.pop(0)
        order.append(i)
        for t in sorted(succ[i], key=key):
            indeg[t] -= 1
            if indeg[t] == 0:
                ready.append(t)
        ready.sort(key=key)
    order += [i for i in nodes if i not in order]
    return [nodes[i] for i in order]


RULE_MEANING = {
    "GatewayStarts": "the gateway starts and makes its master key",
    "Hosts": "the two hosts exist",
    "NewChain": "a user request starts a chain",
    "HostKeys": "the gateway derives one key per host; the attacker gets the key of 'M'",
    "Mint": "the gateway makes a capability for a remote call and enters it in its live table",
    "GiveToMalicious": "the malicious host receives its capability (the attacker knows it)",
    "GiveToHonestOnTheWire": "the honest host's capability is on the readable wire (the attacker knows it)",
    "ParentReturns": "the parent call returns (a correct gateway removes the capability now)",
    "HonestHostAsks": "the honest host asks for a delegation, with a proof made with its own key",
    "RequestFromHonest": "the honest host's request reaches the gateway (and the wire)",
    "RequestFromAttacker": "the attacker sends a request that it built",
    "Authenticate": "gateway step 0: who is calling (proof or shared secret)",
    "AuthenticateWithoutProof": "gateway step 0 WITHOUT checking the proof",
    "AuthenticateWithoutReplayGuard": "gateway step 0 WITHOUT the one-time-number check",
    "CheckToken": "gateway step 1: signature, presenter = holder, chain = token's chain",
    "CheckTokenWithoutSignature": "gateway step 1 WITHOUT the signature check",
    "CheckTokenWithoutHolder": "gateway step 1 WITHOUT 'presenter = holder' (caller taken from the body)",
    "CheckTokenWithoutChain": "gateway step 1 WITHOUT 'chain in request = chain in token'",
    "AcceptAndRecord": "gateway step 2: capability is live -> ACCEPT, write the record, forward the call",
    "AcceptWithoutRecord": "gateway step 2 -> ACCEPT and forward, WITHOUT writing the record",
    "HostRuns": "the callee host runs the call the gateway forwarded",
    "DirectCall": "a call sent straight to a host, with the credentials the attacker has",
    "DirectCallUnchecked": "a call sent straight to a host that checks nothing",
    "IssueGrant": "the gateway issues a continuation grant (while the capability is live)",
    "HonestHostAsksForGrant": "the honest host asks for a grant",
    "GrantRequestFromHonest": "the honest host's grant request reaches the gateway (and the wire)",
    "GrantRequestFromAttacker": "the attacker sends a grant request that it built",
    "AuthenticateGrantRequest": "gateway step 0 for a grant request",
    "AuthenticateGrantRequestWithoutProof": "gateway step 0 for a grant request WITHOUT the proof",
    "GiveGrantToMalicious": "the malicious host receives its grant",
    "GiveGrantToHonestOnTheWire": "the honest host's grant is on the readable wire",
    "HonestHostUsesGrant": "the honest host uses its grant for a background call",
    "CheckGrantUse": "gateway step 1 for a grant: signature, presenter = holder, chain",
    "CheckGrantUseWithoutHolder": "gateway step 1 for a grant WITHOUT 'presenter = holder'",
    "AcceptGrantUse": "gateway step 2 for a grant: still live and chain open -> ACCEPT",
    "AcceptGrantUseAfterTeardown": "gateway step 2 for a grant WITHOUT the chain-open check",
    "AcceptGrantUseAgain": "gateway step 2 for a grant that is NOT used up",
    "ChainEnds": "the chain ends; a correct gateway stops its grants now",
    "GrantExpires": "time passes; a correct gateway lets the grant expire",
}


def trace_text(variant, lemma, jpath):
    try:
        g = json.load(open(jpath, encoding="utf-8"))["graphs"][0]
    except Exception as e:
        return f"(no trace file: {e})\n"
    lines = [f"Attack trace found by Tamarin: variant {variant}, lemma {lemma}",
             "Rule instances of the counter-example, in one possible order",
             "(the prover keeps a partial order; steps that are not ordered against each other may be swapped).",
             "'H' honest host, 'M' malicious host = attacker. ~x are fresh values; other names are values",
             "the attacker chose. 'reads' shows the message or state the step used, 'event' what it recorded.",
             ""]
    step = 0
    for n in linearise(g):
        name = n["jgnLabel"]
        if name not in RULE_MEANING:
            continue
        step += 1
        md = n["jgnMetadata"]
        lines.append(f"step {step:2d}  {name}: {RULE_MEANING[name]}")
        for p in md["jgnPrems"]:
            if p["jgnFactName"] in ("In", "Req", "AuthedReq", "Checked", "FromHonest", "ToHost", "GrantChecked"):
                lines.append(f"           reads   {p['jgnFactShow']}")
        for a in md["jgnActs"]:
            lines.append(f"           event   {a['jgnFactShow']}")
    return "\n".join(lines) + "\n"


def do_tamarin(variants, limit, jobs, rawdir, resume=False):
    lemmas = tamarin_lemmas()

    def wanted(v, l):
        if l in EXPENSIVE:
            return v in EXPENSIVE[l]
        if l.startswith("S4_"):
            return v in S4_VARIANTS
        if "-DGRANTS" not in TAMARIN_VARIANTS[v][0]:
            return not is_grant_lemma(l)
        if v == "GRANTS":
            return True
        return l.startswith(("S1_", "S2_", "S3_")) or l in GRANT_MATCH.get(v, ())

    wf = {}
    with cf.ThreadPoolExecutor(max_workers=jobs) as ex:
        for v, status in ex.map(lambda v: wellformedness(v, rawdir, resume), variants):
            wf[v] = status
            print(f"  wellformedness {v:22s} {status}", flush=True)
    tasks = [(v, l) for v in variants for l in lemmas if wanted(v, l)]
    heavy = ("P1_", "P4c_", "S5_", "G1b_", "G3_")
    is_heavy = lambda t: t[1].startswith(heavy)
    results = {v: {} for v in variants}

    def collect(f):
        v, l, kind, verdict, secs, mem, jpath, heur = f.result()
        results[v][l] = {"kind": kind, "verdict": verdict, "seconds": secs, "mem_mb": mem,
                         "heuristic": heur}
        print(f"  tamarin {v:22s} {l:58s} {verdict}  ({secs}s, {mem} MB, {heur})", flush=True)
        if kind == "all-traces" and verdict.startswith("falsified"):
            out = os.path.join(RESULTS, "attack_traces", "tamarin")
            os.makedirs(out, exist_ok=True)
            open(os.path.join(out, f"{v}__{l}.txt"), "w", encoding="utf-8").write(trace_text(v, l, jpath))

    for group, workers in (([t for t in tasks if is_heavy(t)], 1), ([t for t in tasks if not is_heavy(t)], jobs)):
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(tamarin_one, v, l, limit, rawdir, resume) for v, l in group]
            for f in cf.as_completed(futs):
                collect(f)
    return lemmas, results, wf


def pv_summary(out):
    summary = out.split("Verification summary:")[-1]
    answers = []
    for line in summary.splitlines():
        line = line.strip()
        if not line.startswith("Query"):
            continue
        if line.endswith("is true."):
            answers.append("true")
        elif line.endswith("is false."):
            answers.append("false")
        elif "cannot be proved" in line:
            answers.append("undecided")
        else:
            answers.append("other: " + line[-40:])
    return answers


def pv_interpret(answers):
    res = {}
    if len(answers) != len(PV_QUERIES):
        res["_error"] = f"expected {len(PV_QUERIES)} answers, got {len(answers)}"
        return res
    for (label, sanity), a in zip(PV_QUERIES, answers):
        if a == "true":
            res[label] = "not reachable" if sanity else "holds"
        elif a == "false":
            res[label] = "reachable" if sanity else "ATTACK FOUND"
        else:
            res[label] = "undecided" if a == "undecided" else a
    return res


def pv_traces(out):
    traces = {}
    blocks = re.split(r"(?m)^-- Query ", out)[1:]
    for (label, sanity), block in zip(PV_QUERIES, blocks):
        if sanity:
            continue
        if re.search(r"(?m)^RESULT .* is false\.", block) and "A trace has been found." in block:
            body = block[block.index("Starting query"):] if "Starting query" in block else block
            traces[label] = body
    return traces


def do_proverif(variants):
    text = open(PROVERIF_MODEL, encoding="utf-8").read()
    marker = re.search(r"(?m)^process Main\(.*\)\s*$", text)
    assert marker, "the last line of delegation.pv must be 'process Main(...)'"
    results = {}
    for v in variants:
        vals, _ = PROVERIF_VARIANTS[v]
        arg = ", ".join("true" if vals[k] else "false" for k in PV_ORDER)
        model = text[:marker.start()] + f"process Main({arg})\n"
        with tempfile.NamedTemporaryFile("w", suffix=".pv", delete=False, encoding="utf-8") as fh:
            fh.write(model)
            path = fh.name
        rc, out, secs, timed_out = run(["proverif", path], timeout=1800)
        os.unlink(path)
        res = pv_interpret(pv_summary(out))
        res["_seconds"] = round(secs, 1)
        results[v] = res
        print(f"  proverif {v:16s} " + " ".join(f"{k.split('_')[0]}={val}" for k, val in res.items()
                                                 if not k.startswith("_")), flush=True)
        tdir = os.path.join(RESULTS, "attack_traces", "proverif")
        for label, t in pv_traces(out).items():
            os.makedirs(tdir, exist_ok=True)
            open(os.path.join(tdir, f"{v}__{label}.txt"), "w", encoding="utf-8").write(
                f"ProVerif, variant {v}, query {label}\n" + t)
    return results


def cell_tamarin(entry, mark=True):
    if not entry:
        return "-"
    s = short_verdict(entry["kind"], entry["verdict"])
    star = "*" if mark and entry.get("heuristic", "default") != "default" and decided(entry["verdict"]) else ""
    if s in ("holds", "example found"):
        return "." + star
    if s == "ATTACK FOUND":
        return "X" + star
    if s == "NO EXAMPLE":
        return "!" + star
    return "?"


def cell_proverif(entry):
    if entry is None:
        return "-"
    if entry in ("holds", "reachable"):
        return "."
    if entry == "ATTACK FOUND":
        return "X"
    if entry == "not reachable":
        return "!"
    return "?"


LEGEND = ("'.' property holds (or, for the S lemmas, an example run exists)   'X' attack found   "
          "'!' the sanity example does NOT exist (model is broken)   '?' no answer   '-' not run   "
          "'*' after a mark: decided by the run that uses the goal ranking of oracle.py")


def write_matrix(name, meta, columns, results, cellfun, groups=True):
    os.makedirs(RESULTS, exist_ok=True)
    json.dump({"columns": columns, "results": results}, open(os.path.join(RESULTS, f"{name}_matrix.json"), "w"),
              indent=1)
    width = max(len(v) for v in results) + 2
    short = [c.split("_")[0] for c in columns]
    legend = LEGEND if name == "tamarin" else LEGEND.split("   '*'")[0]
    lines = [f"{name}: {legend}", "",
             "variant".ljust(width) + " ".join(s.rjust(4) for s in short) + "   what is different"]
    last = None
    for v, row in results.items():
        grp = meta[v][2] if len(meta[v]) > 2 else None
        if groups and grp and grp != last:
            lines.append(f"-- {grp}")
            last = grp
        cells = " ".join(cellfun(row.get(c)).rjust(4) for c in columns)
        lines.append(v.ljust(width) + cells + "   " + meta[v][1])
    lines.append("")
    lines.append("column key: " + "  ".join(f"{c.split('_')[0]} = {c}" for c in columns))
    open(os.path.join(RESULTS, f"{name}_matrix.txt"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))


def write_agreement(tam, pv):
    shared = [l for l, _ in PV_QUERIES if not l.startswith("S")]
    lines = ["Tamarin against ProVerif, for every variant that both ran and every property that both check", ""]
    total = agree = 0
    for v in pv:
        if v not in tam:
            continue
        row = []
        for l in shared:
            t = cell_tamarin(tam[v].get(l), mark=False)
            p = cell_proverif(pv[v].get(l))
            if t in ("-", "?") or p in ("-", "?"):
                row.append(f"{l.split('_')[0]}:{t}/{p}(no comparison)")
                continue
            total += 1
            same = t == p
            agree += int(same)
            row.append(f"{l.split('_')[0]}:{t}{'=' if same else '<>'}{p}")
        lines.append(f"{v:16s} " + "  ".join(row))
    lines += ["", f"{agree} of {total} comparable cells agree (the mark before '=' is Tamarin, after it ProVerif)"]
    open(os.path.join(RESULTS, "agreement.txt"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))


def write_summary(tam):
    lines = ["Per property: the model as coded, and the weakened model in which the matching check is removed",
             "(Tamarin; the property named is the one the weakening is meant to break)", ""]
    lines.append(f"{'property':9s} {'model as coded':16s} {'weakening':16s} {'result in weakened model':26s} lemma")
    for prop, lemma, variant in MATCHING:
        if variant not in tam or "main" not in tam:
            continue
        base_variant = "GRANTS" if lemma.startswith("G") else "main"
        b = tam.get(base_variant, {}).get(lemma)
        w = tam[variant].get(lemma)
        bs = short_verdict(b["kind"], b["verdict"]) if b else "not run"
        ws = short_verdict(w["kind"], w["verdict"]) if w else "not run"
        lines.append(f"{prop:9s} {bs:16s} {variant:16s} {ws:26s} {lemma}")
    open(os.path.join(RESULTS, "summary.txt"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", choices=["tamarin", "proverif", "all", "compare"], default="all",
                    help="compare: only compare the two matrices that are already in results/")
    ap.add_argument("--variants", nargs="*", help="variant names (default: all)")
    ap.add_argument("--limit", type=int, default=900, help="seconds per Tamarin lemma")
    ap.add_argument("--jobs", type=int, default=3, help="parallel Tamarin runs")
    ap.add_argument("--raw", default=os.path.join(TOOLS, "raw"),
                    help="where raw prover output is kept (outside the repository)")
    ap.add_argument("--resume", action="store_true",
                    help="reuse earlier Tamarin results made with the same model files")
    args = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)

    vers = []
    for cmd in (["tamarin-prover", "--version"], ["maude", "--version"], ["proverif", "-help"]):
        rc, out, _, _ = run(cmd, timeout=60)
        first = next((l.strip() for l in out.splitlines() if re.search(r"\d+\.\d+", l)), out[:60])
        vers.append(f"{cmd[0]}: {first}")
    vers.append(f"delegation.spthy sha256[:16]: {sha(TAMARIN_MODEL)}   (the variants without GRANTS)")
    vers.append(f"delegation.spthy + grants.spthy sha256[:16]: {sha(TAMARIN_MODEL, TAMARIN_GRANTS)}   (the GRANTS variants)")
    vers.append(f"delegation.pv sha256[:16]: {sha(PROVERIF_MODEL)}")
    vers.append(f"oracle.py (search hint for Tamarin) sha256[:16]: {sha(ORACLE)}")
    open(os.path.join(RESULTS, "versions.txt"), "w").write("\n".join(vers) + "\n")

    if args.tool == "compare":
        tam = json.load(open(os.path.join(RESULTS, "tamarin_matrix.json"), encoding="utf-8"))["results"]
        pv = json.load(open(os.path.join(RESULTS, "proverif_matrix.json"), encoding="utf-8"))["results"]
        write_agreement(tam, pv)
        return

    tam_res = pv_res = None
    if args.tool in ("tamarin", "all"):
        vs = [v for v in (args.variants or list(TAMARIN_VARIANTS)) if v in TAMARIN_VARIANTS]
        print(f"Tamarin: {len(vs)} variants, limit {args.limit}s per lemma", flush=True)
        lemmas, res, wf = do_tamarin(vs, args.limit, args.jobs, args.raw, args.resume)
        with open(os.path.join(RESULTS, "wellformedness.txt"), "w", encoding="utf-8") as fh:
            fh.write("Tamarin's own checks on the theory of each variant (rules well formed; derivation check)\n")
            for v, t in wf.items():
                fh.write(f"{v:24s} {t}\n")
        tam_res = {v: {l: res[v][l] for l in lemmas if l in res[v]} for v in vs}
        write_matrix("tamarin", TAMARIN_VARIANTS, lemmas, tam_res, cell_tamarin)
        bad = {v: t for v, t in wf.items() if not t.startswith("ok")}
        note = ("Tamarin's own checks on every variant's theory (rules well formed; derivation check): all ok"
                if not bad else "PROBLEM in Tamarin's own checks: " + "; ".join(f"{v}: {t}" for v, t in bad.items()))
        with open(os.path.join(RESULTS, "tamarin_matrix.txt"), "a", encoding="utf-8") as fh:
            fh.write("\n" + note + "\n")
        print(note)
        rows = ["variant|lemma|verdict|seconds|max memory MB|search that decided (default, oracle+bfs or oracle)"]
        for v in vs:
            for l in lemmas:
                if l in res[v]:
                    e = res[v][l]
                    rows.append(f"{v}|{l}|{e['verdict']}|{e['seconds']}|{e['mem_mb']}|{e.get('heuristic', 'default')}")
        open(os.path.join(RESULTS, "tamarin_detail.txt"), "w", encoding="utf-8").write("\n".join(rows) + "\n")
        write_summary(tam_res)

    if args.tool in ("proverif", "all"):
        vs = [v for v in (args.variants or list(PROVERIF_VARIANTS)) if v in PROVERIF_VARIANTS]
        print(f"ProVerif: {len(vs)} variants", flush=True)
        pv_res = do_proverif(vs)
        cols = [l for l, _ in PV_QUERIES]
        write_matrix("proverif", PROVERIF_VARIANTS, cols, pv_res, cell_proverif, groups=False)
        rows = ["variant|query|answer"]
        for v in vs:
            for c in cols:
                rows.append(f"{v}|{c}|{pv_res[v].get(c, 'missing')}")
        open(os.path.join(RESULTS, "proverif_detail.txt"), "w", encoding="utf-8").write("\n".join(rows) + "\n")

    if tam_res is not None and pv_res is not None:
        write_agreement(tam_res, pv_res)


if __name__ == "__main__":
    main()
