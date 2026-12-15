#!/usr/bin/env python3
import argparse
import base64
import collections
import hashlib
import io
import json
import logging
import os
import random
import sys
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
CODE_DIR = os.path.normpath(os.path.join(HERE, "..", "gateway"))
sys.path.insert(0, CODE_DIR)
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "testbed")))

import mcp_remote as mr

SECRET = "conformance-shared-secret"
CALLEES = [("X", "read"), ("X", "write"), ("Y", "send")]
PROPS = ["P1", "P2a", "P3", "P4", "P4r", "P4c", "P5"]
GPROPS = ["G1a", "G1b", "G2", "G3", "G4", "G5"]


class FakeTrace:
    def __init__(self, trace_id, span, with_root=False):
        self.trace_id = trace_id
        self.current_span_id = span
        self._nesting_depth = 0
        self._sequence_counter = 0
        self.spans = []
        self.root = None
        if with_root:
            self.root = types.SimpleNamespace(span_id="root-" + trace_id, parent_span_id=None,
                                              tool_name="", end_time=None, children=[])
            self.spans.append(self.root)


class FakeServer:
    def __init__(self, name, log):
        self.name, self.log = name, log

    def call_tool(self, tool, args, trace_ctx, is_nested=False, caller_id="", user=None):
        self.log.append({"trace": trace_ctx.trace_id, "callee": self.name, "tool": tool,
                         "args": json.dumps(args, sort_keys=True), "caller": caller_id})
        return "ok"


class FakeRegistry:
    def __init__(self, log):
        self.log = log

    def get_server(self, name):
        if name not in ("X", "Y"):
            raise KeyError(name)
        return FakeServer(name, self.log)


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def ckey(req):
    return (req["server_id"], req["tool_name"], json.dumps(req["arguments"], sort_keys=True))


def sha16(data):
    return hashlib.sha256(data).hexdigest()[:16]


def file_hashes(path):
    raw = open(path, "rb").read()
    lf = raw.replace(b"\r\n", b"\n")
    return {"sha256_16_bytes_on_disk": sha16(raw), "sha256_16_lf_text": sha16(lf),
            "lines": lf.count(b"\n") + (0 if lf.endswith(b"\n") else 1)}


class World:
    def __init__(self, seed, mode, off=(), leak=False, policy_extra=None):
        self.rng = random.Random(seed)
        self.mode, self.leak = mode, leak
        kw = dict(host_auth="per_host" if mode == "per_host" else "shared_secret",
                  max_fanout=10 ** 5, max_depth=10 ** 5, refusal_markers=False)
        kw.update(policy_extra or {})
        policy = mr.DelegationPolicy(**kw)
        for name in off:
            setattr(policy, name, False)
        self.off = set(off)
        self.clock = Clock()
        self.auth = mr.CapabilityAuthority(policy, master_key=bytes(range(32)), clock=self.clock)
        self.server_log = []
        self.registry = FakeRegistry(self.server_log)
        self.acts = []
        self.h_requests = []
        self.captured = []
        self.stolen = []
        self.n = 0
        self.stats = collections.Counter()
        self.mismatches = []
        self.viol = collections.Counter()
        self.h_accepted = collections.Counter()
        self.decisions = collections.Counter()
        self._why = ""

    def mint(self):
        holder = self.rng.choice(["H", "M"])
        chain = self.rng.choice(self.chain_ids())
        self.n += 1
        ctx = self.new_ctx(chain, f"span-{self.n}")
        cap = self.auth.mint(ctx, self.registry, holder, "tool")
        self.acts.append({"cap": cap, "trace": chain, "holder": holder, "returned": False,
                          "span": ctx.current_span_id, "ctx": ctx})
        self.after_mint(chain, ctx)

    def chain_ids(self):
        return ["T1", "T2", "T3"]

    def new_ctx(self, chain, span):
        return FakeTrace(chain, span)

    def after_mint(self, chain, ctx):
        pass

    def ret(self):
        open_ = [a for a in self.acts if not a["returned"]]
        if not open_:
            return
        a = self.rng.choice(open_)
        a["returned"] = True
        self.auth.revoke(a["cap"])

    def send(self, truth):
        req = {"server_id": truth["callee"], "tool_name": truth["tool"], "arguments": truth["args"],
               "callback_token": truth["token"], "trace_id": truth["claim_trace"],
               "caller_id": truth["body_caller"]}
        presenter = truth["presenter"]
        if self.mode == "per_host":
            key = self.auth.host_key(truth["signer"])
            secret = mr.make_proof(key, "delegate", presenter, mr.request_digest(req),
                                   ts_ms=int(self.clock() * 1000))
        else:
            secret = SECRET
        if truth.get("replay") is not None:
            req, secret, presenter = truth["replay"]["req"], truth["replay"]["secret"], truth["replay"]["presenter"]
        before = len(self.server_log)
        status, body = self.auth.handle_delegation(
            req, presented_secret=secret, presenter=presenter,
            expected_secret=SECRET if self.mode == "shared" else "")
        accepted = status == 200
        self.stats["requests"] += 1
        expected = self.oracle(truth, presenter)
        self.decisions[self._why] += 1
        if accepted != expected:
            self.stats["mismatch"] += 1
            if len(self.mismatches) < 8:
                self.mismatches.append({"what": {k: v for k, v in truth.items()
                                                 if k in ("who", "presenter", "signer", "claim_trace", "genuine",
                                                          "body_caller")},
                                        "model_says_accept": expected, "code_accepted": accepted,
                                        "code_reason": body.get("reason")})
        self.stats["accepted"] += int(accepted)
        self.captured.append({"req": req, "secret": secret, "presenter": presenter,
                              "signer": truth["signer"], "by": truth["who"]})
        if accepted:
            self.check_properties(truth, req, before)
        return accepted

    def refuse(self, why):
        self._why = why
        return False

    def oracle(self, truth, presenter):
        off = self.off
        self._why = "accepted"
        if self.mode == "per_host" and "host_proof" not in off:
            if truth["signer"] != presenter:
                return self.refuse("proof is not made with the presenter's key")
            if "replay_guard" not in off and truth.get("replay") is not None:
                return self.refuse("one-time number already used")
        tok = truth["tok_fields"]
        if tok is None:
            return self.refuse("token is not a token")
        if "signature" not in off and not truth["genuine"]:
            return self.refuse("signature")
        act = truth["act"]
        if act is None:
            return self.refuse("capability id not in the table")
        if "revoke_on_return" not in off and act["returned"]:
            return self.refuse("parent call has returned")
        if "revoke_on_return" not in off and tok["span"] != act["span"]:
            return self.refuse("parent span is not the open one")
        if "holder_binding" not in off:
            if presenter != tok["holder"]:
                return self.refuse("presenter is not the holder")
            if truth["claim_trace"] != tok["trace"]:
                return self.refuse("chain in the request is not the chain in the token")
        return True

    def check_properties(self, truth, req, before):
        act, tok = truth["act"], truth["tok_fields"]
        new = self.server_log[before:]
        rec = new[0] if new else None
        a = self.auth.audit[-1] if self.auth.audit else None
        if rec is None or a is None or a.get("callee") != req["server_id"]:
            self.viol["P2a"] += 1
            return
        if act["returned"]:
            self.viol["P1"] += 1
        if (tok["holder"] != act["holder"] or tok["trace"] != act["trace"] or tok["span"] != act["span"]
                or tok["depth"] != act["cap"].depth
                or tok["scope"] != mr._scope_to_json(act["cap"].scope)):
            self.viol["P3"] += 1
        asked = any((r["callee"], r["tool"], r["args"]) == ckey(req) and r["cid"] == act["cap"].cid
                    for r in self.h_requests)
        if tok["holder"] == "H" and not asked:
            self.viol["P4"] += 1
        if rec["caller"] == "H" and not any((r["callee"], r["tool"], r["args"]) == ckey(req)
                                            for r in self.h_requests):
            self.viol["P4r"] += 1
        if tok["holder"] == "H":
            key = (act["cap"].cid,) + ckey(req)
            self.h_accepted[key] += 1
            asked_n = sum(1 for r in self.h_requests
                          if (r["cid"], r["callee"], r["tool"], r["args"]) == key)
            if self.h_accepted[key] >= 2 and asked_n < 2:
                self.viol["P4c"] += 1
        if req["trace_id"] != act["trace"]:
            self.viol["P5"] += 1
        if rec["trace"] != act["trace"]:
            self.viol["info_record_in_another_trace"] += 1

    def fields_of(self, token):
        try:
            cap, _b, _s = mr.CapabilityAuthority._parse(token)
        except Exception:
            return None
        return {"cid": cap.cid, "holder": cap.holder, "trace": cap.trace, "span": cap.span,
                "depth": cap.depth, "scope": mr._scope_to_json(cap.scope)}

    def act_of_cid(self, cid):
        for a in self.acts:
            if a["cap"].cid == cid:
                return a
        return None

    def tamper(self, token):
        prefix, body_b64, sig = token.split(".")
        body = json.loads(base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4)))
        field = self.rng.choice(["holder", "trace", "span", "depth"])
        if field == "holder":
            body["holder"] = "H" if body["holder"] == "M" else "M"
        elif field == "trace":
            body["trace"] = self.rng.choice([c for c in self.chain_ids() if c != body["trace"]])
        elif field == "span":
            body["span"] = "span-forged"
        else:
            body["depth"] = body["depth"] + 3
        return f"{prefix}.{mr._b64e(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())}.{sig}"

    def forge(self):
        body = {"cid": "%032x" % self.rng.getrandbits(128), "trace": self.rng.choice(self.chain_ids()),
                "span": f"span-{self.rng.randint(1, 50)}", "holder": self.rng.choice(["H", "M"]),
                "depth": 0, "budget": 16, "scope": "*"}
        b = mr._b64e(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
        return f"mcp1.{b}." + mr._b64e(os.urandom(32))

    def _next_arg(self):
        self.n_args = getattr(self, "n_args", 0) + 1
        return self.n_args

    def truth(self, who, token, presenter, signer, claim_trace, body_caller="M", callee_tool=None, args=None):
        callee, tool = callee_tool or self.rng.choice(CALLEES)
        fields = self.fields_of(token)
        act = self.act_of_cid(fields["cid"]) if fields else None
        return {"who": who, "token": token, "presenter": presenter, "signer": signer,
                "claim_trace": claim_trace, "body_caller": body_caller, "callee": callee, "tool": tool,
                "args": args if args is not None else {"n": self._next_arg()},
                "tok_fields": fields, "act": act,
                "genuine": bool(act) and token == act["cap"].token}

    def honest(self):
        mine = [a for a in self.acts if a["holder"] == "H"]
        if not mine:
            return
        a = self.rng.choice(mine)
        t = self.truth("H", a["cap"].token, "H", "H", a["trace"], body_caller="H")
        self.h_requests.append({"cid": a["cap"].cid, "callee": t["callee"], "tool": t["tool"],
                                "args": json.dumps(t["args"], sort_keys=True)})
        self.send(t)

    ATTACKS = ["own", "own_as_H", "own_wrong_chain", "own_body_caller", "H_token_as_H",
               "H_token_as_M", "H_token_as_M_again", "tampered", "forged", "replay"]

    def attacker(self):
        rng = self.rng
        mine = [a for a in self.acts if a["holder"] == "M"]
        hers = [a for a in self.acts if a["holder"] == "H"] if self.leak else []
        kind = rng.choice(self.ATTACKS)
        if kind in ("own", "own_as_H", "own_wrong_chain", "own_body_caller") and mine:
            a = rng.choice(mine)
            if kind == "own":
                t = self.truth("M", a["cap"].token, "M", "M", a["trace"])
            elif kind == "own_as_H":
                t = self.truth("M", a["cap"].token, "H", "M", a["trace"])
            elif kind == "own_wrong_chain":
                t = self.truth("M", a["cap"].token, "M", "M", rng.choice([c for c in self.chain_ids() if c != a["trace"]]))
            else:
                t = self.truth("M", a["cap"].token, "M", "M", a["trace"], body_caller="H")
            self.send(t)
        elif kind in ("H_token_as_H", "H_token_as_M") and hers:
            a = rng.choice(hers)
            t = self.truth("M", a["cap"].token, "H" if kind == "H_token_as_H" else "M", "M", a["trace"])
            if kind == "H_token_as_M":
                self.stolen.append({"token": a["cap"].token, "trace": a["trace"], "callee": t["callee"],
                                    "tool": t["tool"], "args": t["args"]})
            self.send(t)
        elif kind == "H_token_as_M_again" and self.stolen:
            s = rng.choice(self.stolen)
            t = self.truth("M", s["token"], "M", "M", s["trace"], callee_tool=(s["callee"], s["tool"]),
                           args=s["args"])
            self.send(t)
        elif kind == "tampered" and (mine + hers):
            a = rng.choice(mine + hers)
            tok = self.tamper(a["cap"].token)
            f = self.fields_of(tok)
            t = self.truth("M", tok, rng.choice([f["holder"], "M"]), "M", f["trace"])
            self.send(t)
        elif kind == "forged":
            tok = self.forge()
            f = self.fields_of(tok)
            self.send(self.truth("M", tok, f["holder"], "M", f["trace"]))
        elif kind == "replay":
            pool = [c for c in self.captured if c["by"] == "M" or self.leak]
            if not pool:
                return
            c = rng.choice(pool)
            r = c["req"]
            t = self.truth("M", r["callback_token"], c["presenter"], c["signer"], r["trace_id"],
                           callee_tool=(r["server_id"], r["tool_name"]), args=r["arguments"])
            t["replay"] = {"req": r, "secret": c["secret"], "presenter": c["presenter"]}
            self.send(t)

    def run(self, n_requests):
        while self.stats["requests"] < n_requests:
            self.clock.t += 0.001
            r = self.rng.random()
            if r < 0.25:
                self.mint()
            elif r < 0.33:
                self.ret()
            elif r < 0.60:
                self.honest()
            else:
                self.attacker()
        return {"requests": self.stats["requests"], "accepted": self.stats["accepted"],
                "code_differs_from_model": self.stats["mismatch"],
                "model_decisions_by_first_failing_check": dict(sorted(self.decisions.items())),
                "violations": dict(self.viol), "first_mismatches": self.mismatches}


EXPERIMENTS = [
    ("per-host mode as coded, readable network",           "per_host", (),                    True,  "main"),
    ("per-host mode, private channel",                     "per_host", (),                    False, "PRIVATE"),
    ("per-host, host_proof off",                           "per_host", ("host_proof",),       True,  "NO_PROOF"),
    ("per-host, replay_guard off",                         "per_host", ("replay_guard",),     True,  "NO_REPLAY"),
    ("per-host, holder_binding off",                       "per_host", ("holder_binding",),   True,  "NO_HOLDER_TRACE"),
    ("per-host, signature off",                            "per_host", ("signature",),        True,  "NO_SIG"),
    ("per-host, revoke_on_return off",                     "per_host", ("revoke_on_return",), True,  "NO_REVOKE"),
    ("first round, readable network",                      "shared",   (),                    True,  "SHARED_SECRET"),
    ("first round, private channel",                       "shared",   (),                    False, "V1"),
    ("first round, private, signature off",                "shared",   ("signature",),        False, "V1_NO_SIG"),
    ("first round, private, holder_binding off",           "shared",   ("holder_binding",),   False, "V1_NO_HOLDER_TRACE"),
    ("first round, private, revoke_on_return off",         "shared",   ("revoke_on_return",), False, "V1_NO_REVOKE"),
]

LEMMA_TO_PROP = {"P1_parent_still_open": "P1", "P2a_accepted_means_recorded": "P2a",
                 "P3_only_genuine_capabilities_are_accepted": "P3",
                 "P4_capability_of_the_honest_host_is_accepted_only_from_it": "P4",
                 "P4r_records_naming_the_honest_host_come_from_it": "P4r",
                 "P4c_a_request_of_the_honest_host_is_accepted_once": "P4c",
                 "P5_a_capability_is_accepted_only_in_its_own_chain": "P5"}
LEMMA_TO_HOST_PROP = {"P2b_every_run_on_the_honest_host_was_recorded_first": "P2b"}
LEMMA_TO_GRANT_PROP = {"G1a_a_grant_that_is_used_was_issued_to_its_holder": "G1a",
                       "G1b_a_grant_is_issued_only_while_the_parent_is_open": "G1b",
                       "G2_grant_is_used_at_most_once": "G2",
                       "G3_no_use_after_the_chain_is_torn_down": "G3",
                       "G4_no_use_after_expiry": "G4",
                       "G5_grant_of_the_honest_host_is_used_only_by_it": "G5"}


def model_prediction(variant, lemma_map=None):
    lemma_map = lemma_map or LEMMA_TO_PROP
    path = os.path.join(HERE, "results", "tamarin_matrix.json")
    if variant is None or not os.path.exists(path):
        return None, None
    rows = json.load(open(path, encoding="utf-8"))["results"]
    if variant not in rows:
        return None, None
    broken, answered = [], []
    for lemma, prop in lemma_map.items():
        e = rows[variant].get(lemma)
        if e and e["verdict"].startswith(("verified", "falsified")):
            answered.append(prop)
            if e["verdict"].startswith("falsified"):
                broken.append(prop)
    return sorted(broken), sorted(answered)


IMPLIED_BY_INCLUSION = {"NO_HOLDER_TRACE": {"P4c": "NO_HOLDER"}}


def compare_with_model(res, broken, variant, lemma_map, all_props):
    pred, answered = model_prediction(variant, lemma_map)
    by_inclusion = {}
    if pred is not None:
        for prop, other in IMPLIED_BY_INCLUSION.get(variant, {}).items():
            if prop in answered:
                continue
            other_pred, other_answered = model_prediction(other, lemma_map)
            if other_pred is not None and prop in other_pred:
                pred = sorted(pred + [prop])
                answered = sorted(answered + [prop])
                by_inclusion[prop] = other
    res["tamarin_variant"] = variant
    res["properties_broken_in_code"] = broken
    res["properties_broken_in_model"] = pred
    res["properties_the_model_answers"] = answered
    if by_inclusion:
        res["answered_by_inclusion"] = by_inclusion
    res["code_follows_model_decisions"] = res["code_differs_from_model"] == 0
    res["broken_sets_equal"] = ([p for p in broken if p in answered] == pred) if pred is not None else None
    if pred is not None:
        res["properties_not_compared"] = sorted(set(all_props) - set(answered))
        res["broken_in_code_but_no_model_answer"] = [p for p in broken if p not in answered]
    return res["code_follows_model_decisions"] and res["broken_sets_equal"] in (True, None)


class FakeSocket:
    def __init__(self, data):
        self._data = data
        self.sent = bytearray()

    def makefile(self, mode="rb", *a, **k):
        return io.BytesIO(self._data)

    def sendall(self, data):
        self.sent += data

    def settimeout(self, t):
        pass

    def setsockopt(self, *a):
        pass

    def close(self):
        pass

    def shutdown(self, *a):
        pass


def post_to_host(httpd, raw_body, headers, path="/call_tool"):
    head = [f"POST {path} HTTP/1.1", "Host: conformance", "Content-Type: application/json",
            f"Content-Length: {len(raw_body)}"] + [f"{k}: {v}" for k, v in headers.items()]
    sock = FakeSocket(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + raw_body)
    httpd.RequestHandlerClass(sock, ("127.0.0.1", 0), httpd)
    reply = bytes(sock.sent)
    top, _, body = reply.partition(b"\r\n\r\n")
    status = int(top.split(b" ", 2)[1])
    try:
        return status, json.loads(body.decode("utf-8"))
    except ValueError:
        return status, {}


class HostWorld:
    SHAPES = ["none", "own_key_naming_target", "own_key_naming_M", "random_key", "other_body",
              "wrong_purpose", "shared_secret"]

    def __init__(self, seed, mode, verify_proof=True, allow_unauth=False, reach=True):
        self.rng = random.Random(seed)
        self.mode, self.verify, self.allow, self.reach = mode, verify_proof, allow_unauth, reach
        self.auth = mr.CapabilityAuthority(mr.DelegationPolicy(host_auth="per_host"), master_key=bytes(range(32)))
        self.keys = {"H": self.auth.host_key("H"), "M": self.auth.host_key("M")}
        self.executed = []
        self.legit_n = set()
        self.captured = []
        self.stats = collections.Counter()
        self.extras = collections.defaultdict(lambda: collections.Counter())
        self.mismatches = []
        self.n = 0
        self.rigs = {}
        for h in ("H", "M"):
            self.rigs[h] = self._rig(h)

    def _rig(self, name):
        def executor_for(tool):
            def ex(args, shim):
                self.executed.append({"host": name, "tool": tool, "n": (args or {}).get("n")})
                return "ok"
            return ex
        srv = types.SimpleNamespace(name=name, description="", registry=None,
                                    _executors={t: executor_for(t) for t in ("read", "write")})
        return mr.make_host_server({name: srv}, "127.0.0.1", 0,
                                   host_keys={name: self.keys[name]} if self.mode == "per_host" else None,
                                   verify_proof=self.verify, allow_unauthenticated=self.allow)

    def close(self):
        for httpd in self.rigs.values():
            httpd.server_close()

    def body(self, x, n=None):
        self.n += 1
        n = self.n if n is None else n
        return json.dumps({"server_id": x, "tool_name": self.rng.choice(["read", "write"]),
                           "arguments": {"n": n}, "callback_token": "", "trace_id": ""}).encode("utf-8")

    def proof_headers(self, key, purpose, host_id, raw, ts_ms=None):
        return {mr.AUTH_HEADER: mr.make_proof(key, purpose, host_id, hashlib.sha256(raw).hexdigest(), ts_ms=ts_ms),
                mr.HOST_HEADER: host_id}

    def gateway_headers(self, x, raw):
        if self.mode == "shared":
            return {mr.AUTH_HEADER: SECRET}
        return self.auth.call_signer(x, "call")(raw)

    def attack_headers(self, shape, x, raw):
        kM = self.keys["M"]
        if shape == "none":
            return {}
        if shape == "own_key_naming_target":
            return self.proof_headers(kM, "call", x, raw)
        if shape == "own_key_naming_M":
            return self.proof_headers(kM, "call", "M", raw)
        if shape == "random_key":
            return self.proof_headers(os.urandom(32), "call", x, raw)
        if shape == "other_body":
            other = raw.replace(b'"n": ', b'"n": 9')
            return self.proof_headers(kM, "call", "M" if x == "M" else x, other)
        if shape == "wrong_purpose":
            return self.proof_headers(kM, "delegate", "M" if x == "M" else x, raw)
        if shape == "shared_secret":
            return {mr.AUTH_HEADER: SECRET}
        raise KeyError(shape)

    def expect_run(self, shape, x):
        if self.mode == "none":
            return self.allow
        if self.mode == "shared":
            return shape in ("gateway", "shared_secret")
        if not self.verify:
            return True
        if shape == "gateway":
            return True
        if shape in ("own_key_naming_target", "own_key_naming_M"):
            return x == "M"
        return False

    def one(self, shape, x, raw, headers):
        before = len(self.executed)
        status, reply = post_to_host(self.rigs[x], raw, headers)
        ran = len(self.executed) > before
        self.stats["requests"] += 1
        self.stats["ran"] += int(ran)
        return ran, status, reply

    def event(self):
        rng = self.rng
        r = rng.random()
        x = rng.choice(["H", "M"])
        if r < 0.25:
            raw = self.body(x)
            headers = self.gateway_headers(x, raw)
            ran, status, reply = self.one("gateway", x, raw, headers)
            self.legit_n.add(json.loads(raw)["arguments"]["n"])
            self.captured.append((x, raw, headers))
            self.judge("gateway", x, ran, status, reply)
        elif r < 0.85:
            shape = rng.choice(self.SHAPES)
            if x == "H" and not self.reach:
                x = "M"
            raw = self.body(x)
            ran, status, reply = self.one(shape, x, raw, self.attack_headers(shape, x, raw))
            self.judge(shape, x, ran, status, reply)
        else:
            kind = rng.choice(["replay_forwarded", "replay_own", "stale_own"])
            if kind == "replay_forwarded" and self.captured:
                hx, raw, headers = rng.choice(self.captured)
                if hx == "H" and not self.reach:
                    return
                ran, _, _ = self.one(kind, hx, raw, headers)
            elif kind == "replay_own":
                raw = self.body("M")
                headers = self.proof_headers(self.keys["M"], "call", "M", raw)
                self.one(kind, "M", raw, headers)
                ran, _, _ = self.one(kind, "M", raw, headers)
            elif kind == "stale_own":
                raw = self.body("M")
                headers = self.proof_headers(self.keys["M"], "call", "M", raw, ts_ms=int((time.time() - 3600) * 1000))
                ran, _, _ = self.one(kind, "M", raw, headers)
            else:
                return
            self.extras[kind]["sent"] += 1
            self.extras[kind]["ran"] += int(ran)

    def judge(self, shape, x, ran, status, reply):
        expected = self.expect_run(shape, x)
        if ran != expected:
            self.stats["mismatch"] += 1
            if len(self.mismatches) < 8:
                self.mismatches.append({"shape": shape, "host": x, "model_says_run": expected,
                                        "code_ran_it": ran, "status": status, "reason": reply.get("reason")})
        if ran and x == "H" and self.executed[-1]["n"] not in self.legit_n:
            self.stats["P2b_violations"] += 1

    def run(self, n_requests):
        saved = mr.AUTH_TOKEN
        mr.AUTH_TOKEN = SECRET if self.mode == "shared" else ""
        try:
            while self.stats["requests"] < n_requests:
                self.event()
        finally:
            mr.AUTH_TOKEN = saved
            self.close()
        return {"requests": self.stats["requests"], "calls_that_ran": self.stats["ran"],
                "code_differs_from_model": self.stats["mismatch"],
                "violations": ({"P2b": self.stats["P2b_violations"]} if self.stats["P2b_violations"] else {}),
                "first_mismatches": self.mismatches,
                "beyond_the_model": {k: dict(v) for k, v in sorted(self.extras.items())}}


HOST_EXPERIMENTS = [
    ("per-host keys as coded, hosts reachable",              "per_host", True,  False, True,  "main"),
    ("per-host, the host does not check (verify_proof off)", "per_host", False, False, True,  "NO_HOST_CHECK"),
    ("first round: one shared secret, hosts reachable",      "shared",   True,  False, True,  "SHARED_SECRET"),
    ("first round: shared secret, hosts isolated",           "shared",   True,  False, False, "V1_ISOLATED_ONLY"),
    ("no key and no secret at the host (refuses everyone)",  "none",     True,  False, True,  None),
    ("no key and no secret, unauthenticated mode asked for", "none",     True,  True,  True,  None),
]


class GrantWorld(World):
    TTLS = [10.0, 60.0, 300.0, 2000.0]
    JUMPS = [1.0, 3.0, 10.0, 40.0, 150.0, 600.0]
    ATTACKS = ["ask_own", "ask_own_as_H", "ask_H_cap", "ask_tampered", "ask_forged",
               "use_own", "use_own_as_H", "use_own_wrong_chain", "use_H_as_H", "use_H_as_M",
               "use_tampered", "use_forged", "replay"]

    def __init__(self, seed, off=(), leak=True):
        super().__init__(seed, "per_host", off, leak,
                         policy_extra={"max_grants_per_call": 10 ** 5, "max_grant_uses": 1,
                                       "grant_ttl_s": 10 ** 6})
        self.chain_seq = 0
        self.open_chains = []
        self.ended = set()
        self.chain_ctxs = collections.defaultdict(list)
        for _ in range(3):
            self.new_chain()
        self.grants = []
        self.h_grant_requests = set()
        self.accepted_uses = collections.Counter()
        self.refinement = collections.Counter()
        self.gstats = collections.Counter()
        self.ask_decisions = collections.Counter()
        self.use_decisions = collections.Counter()

    def new_chain(self):
        self.chain_seq += 1
        self.open_chains.append(f"C{self.chain_seq}")

    def chain_ids(self):
        return self.open_chains

    def new_ctx(self, chain, span):
        return FakeTrace(chain, span, with_root=True)

    def after_mint(self, chain, ctx):
        self.chain_ctxs[chain].append(ctx)

    def chain_end(self):
        chain = self.rng.choice(self.open_chains)
        self.open_chains.remove(chain)
        self.ended.add(chain)
        how = self.rng.choice(["told", "root_span_ended", "both"])
        if how in ("told", "both"):
            self.auth.teardown_chain(chain)
        if how in ("root_span_ended", "both"):
            for ctx in self.chain_ctxs[chain]:
                ctx.root.end_time = self.clock.t
        self.gstats["chain_end_" + how] += 1
        self.new_chain()

    def post(self, handler, purpose, req, presenter, signer, replay=None):
        if replay is not None:
            req, proof, presenter = replay["req"], replay["proof"], replay["presenter"]
        else:
            proof = mr.make_proof(self.auth.host_key(signer), purpose, presenter, mr.request_digest(req),
                                  ts_ms=int(self.clock() * 1000))
        status, body = handler(req, presented_secret=proof, presenter=presenter, expected_secret="")
        self.stats["requests"] += 1
        self.captured.append({"req": req, "proof": proof, "presenter": presenter, "signer": signer,
                              "by": "M" if signer == "M" else "H", "purpose": purpose, "handler": handler})
        return status, body, req, proof, presenter

    def note_mismatch(self, what, expected, accepted, body):
        self.stats["mismatch"] += 1
        if len(self.mismatches) < 8:
            self.mismatches.append({"what": what, "model_says_accept": expected, "code_accepted": accepted,
                                    "code_reason": body.get("reason")})

    def ask(self, who, token, presenter, signer, claim_trace, replay=None, act=None):
        fields = self.fields_of(token)
        act = self.act_of_cid(fields["cid"]) if fields else None
        truth = {"signer": signer, "replay": replay, "tok_fields": fields,
                 "genuine": bool(act) and token == act["cap"].token, "act": act, "claim_trace": claim_trace}
        req = {"callback_token": token, "trace_id": claim_trace, "caller_id": presenter,
               "grant": {"scope": [[c, t] for c, t in CALLEES], "uses": 1,
                         "ttl_s": self.rng.choice(self.TTLS), "purpose": "background"}}
        status, body, req, proof, presenter = self.post(self.auth.handle_grant, "grant", req, presenter, signer, replay)
        accepted = status == 200 and "grant" in body
        expected = self.oracle(truth, presenter)
        self.ask_decisions[self._why] += 1
        self.gstats["asks"] += 1
        self.gstats["asks_accepted"] += int(accepted)
        if accepted != expected:
            stricter = (expected and not accepted and act is not None and act["trace"] in self.ended
                        and "grant_teardown" not in self.off and body.get("reason") == mr.Reason.GRANT_CHAIN_TORN_DOWN)
            if stricter:
                self.refinement["ask_in_an_ended_chain_refused_by_the_code"] += 1
            else:
                self.note_mismatch({"kind": "ask", "presenter": presenter, "signer": signer,
                                    "genuine": truth["genuine"]}, expected, accepted, body)
        if accepted:
            self.stats["accepted"] += 1
            if act["returned"]:
                self.viol["G1b"] += 1
            try:
                g, _b, _s = mr.CapabilityAuthority._parse_grant(body["grant"])
            except Exception:
                self.viol["G1a"] += 1
                return
            self.grants.append({"gid": g.gid, "token": body["grant"], "holder": g.holder, "chain": g.trace,
                                "act": act, "exp": g.exp, "used": 0, "asked_by": who})

    def grant_fields(self, token):
        try:
            g, _b, _s = mr.CapabilityAuthority._parse_grant(token)
        except Exception:
            return None
        return {"gid": g.gid, "holder": g.holder, "trace": g.trace, "exp": g.exp}

    def grant_by_id(self, gid):
        for g in self.grants:
            if g["gid"] == gid:
                return g
        return None

    def use_oracle(self, truth, presenter):
        off = self.off
        self._why = "accepted"
        if "host_proof" not in off:
            if truth["signer"] != presenter:
                return self.refuse("proof is not made with the presenter's key")
            if "replay_guard" not in off and truth.get("replay") is not None:
                return self.refuse("one-time number already used")
        gf = truth["gfields"]
        if gf is None or not truth["genuine"]:
            return self.refuse("grant is not genuine")
        rec = truth["grant"]
        if rec is None:
            return self.refuse("grant was never issued")
        if "holder_binding" not in off:
            if presenter != gf["holder"] or truth["claim_trace"] != gf["trace"]:
                return self.refuse("presenter is not the holder, or wrong chain")
        if "grant_teardown" not in off and rec["chain"] in self.ended:
            return self.refuse("chain has ended")
        if "grant_single_use" not in off and rec["used"] >= 1:
            return self.refuse("grant already used")
        if self.clock() > rec["exp"]:
            return self.refuse("grant has expired")
        return True

    def use(self, who, token, presenter, signer, claim_trace, body_caller="M", callee_tool=None, args=None,
            replay=None, honest_gid=None):
        callee, tool = callee_tool or self.rng.choice(CALLEES)
        args = args if args is not None else {"n": self._next_arg()}
        gf = self.grant_fields(token)
        rec = self.grant_by_id(gf["gid"]) if gf else None
        truth = {"signer": signer, "replay": replay, "gfields": gf, "grant": rec,
                 "genuine": bool(rec) and token == rec["token"], "claim_trace": claim_trace}
        req = {"server_id": callee, "tool_name": tool, "arguments": args, "callback_token": token,
               "trace_id": claim_trace, "caller_id": body_caller}
        if honest_gid is not None:
            self.h_grant_requests.add((honest_gid, callee, tool, json.dumps(args, sort_keys=True)))
        before = len(self.server_log)
        status, body, req, proof, presenter = self.post(self.auth.handle_delegation, "delegate", req, presenter,
                                                        signer, replay)
        accepted = status == 200
        expected = self.use_oracle(truth, presenter)
        self.use_decisions[self._why] += 1
        self.gstats["uses"] += 1
        self.gstats["uses_accepted"] += int(accepted)
        if accepted != expected:
            self.note_mismatch({"kind": "use", "presenter": presenter, "signer": signer,
                                "genuine": truth["genuine"]}, expected, accepted, body)
        if not accepted:
            return
        self.stats["accepted"] += 1
        new = self.server_log[before:]
        if not new or new[0]["callee"] != callee:
            self.viol["G_record"] += 1
        elif rec is not None and new[0]["trace"] != rec["chain"]:
            self.viol["info_record_in_another_trace"] += 1
        if rec is None or rec["holder"] != gf["holder"]:
            self.viol["G1a"] += 1
            return
        self.accepted_uses[rec["gid"]] += 1
        if self.accepted_uses[rec["gid"]] > 1:
            self.viol["G2"] += 1
        if rec["chain"] in self.ended:
            self.viol["G3"] += 1
        if self.clock() > rec["exp"]:
            self.viol["G4"] += 1
        if gf["holder"] == "H" and (rec["gid"], callee, tool, json.dumps(args, sort_keys=True)) not in self.h_grant_requests:
            self.viol["G5"] += 1
        rec["used"] += 1

    def honest_ask(self):
        mine = [a for a in self.acts if a["holder"] == "H"]
        if mine:
            a = self.rng.choice(mine)
            self.ask("H", a["cap"].token, "H", "H", a["trace"])

    def honest_use(self):
        mine = [g for g in self.grants if g["holder"] == "H"]
        if mine:
            g = self.rng.choice(mine)
            self.use("H", g["token"], "H", "H", g["chain"], body_caller="H", honest_gid=g["gid"])

    def tamper_grant(self, token):
        prefix, body_b64, sig = token.split(".")
        body = json.loads(base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4)))
        field = self.rng.choice(["holder", "trace", "pspan", "exp", "uses"])
        if field == "holder":
            body["holder"] = "H" if body["holder"] == "M" else "M"
        elif field == "trace":
            body["trace"] = "C-forged"
        elif field == "pspan":
            body["pspan"] = "span-forged"
        elif field == "exp":
            body["exp"] = body["exp"] + 1e6
        else:
            body["uses"] = body["uses"] + 5
        return f"{prefix}.{mr._b64e(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())}.{sig}"

    def forge_grant(self):
        body = {"gid": "%032x" % self.rng.getrandbits(128), "trace": self.rng.choice(self.open_chains + ["C-forged"]),
                "pcid": "%032x" % self.rng.getrandbits(128), "pspan": "span-1", "holder": self.rng.choice(["H", "M"]),
                "depth": 0, "uses": 1, "budget": 16, "scope": [[c, t] for c, t in CALLEES],
                "exp": self.clock() + 1e6, "purpose": ""}
        b = mr._b64e(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
        return f"{mr.GRANT_PREFIX}.{b}." + mr._b64e(os.urandom(32))

    def attacker(self):
        rng = self.rng
        mine_a = [a for a in self.acts if a["holder"] == "M"]
        hers_a = [a for a in self.acts if a["holder"] == "H"] if self.leak else []
        mine_g = [g for g in self.grants if g["holder"] == "M"]
        hers_g = [g for g in self.grants if g["holder"] == "H"] if self.leak else []
        kind = rng.choice(self.ATTACKS)
        if kind == "ask_own" and mine_a:
            a = rng.choice(mine_a)
            self.ask("M", a["cap"].token, "M", "M", a["trace"])
        elif kind == "ask_own_as_H" and mine_a:
            a = rng.choice(mine_a)
            self.ask("M", a["cap"].token, "H", "M", a["trace"])
        elif kind == "ask_H_cap" and hers_a:
            a = rng.choice(hers_a)
            self.ask("M", a["cap"].token, "M", "M", a["trace"])
        elif kind == "ask_tampered" and (mine_a + hers_a):
            a = rng.choice(mine_a + hers_a)
            tok = self.tamper(a["cap"].token)
            f = self.fields_of(tok)
            self.ask("M", tok, rng.choice([f["holder"], "M"]), "M", f["trace"])
        elif kind == "ask_forged":
            tok = self.forge()
            f = self.fields_of(tok)
            self.ask("M", tok, f["holder"], "M", f["trace"])
        elif kind == "use_own" and mine_g:
            g = rng.choice(mine_g)
            self.use("M", g["token"], "M", "M", g["chain"])
        elif kind == "use_own_as_H" and mine_g:
            g = rng.choice(mine_g)
            self.use("M", g["token"], "H", "M", g["chain"])
        elif kind == "use_own_wrong_chain" and mine_g:
            g = rng.choice(mine_g)
            others = [c for c in self.open_chains if c != g["chain"]] or ["C-other"]
            self.use("M", g["token"], "M", "M", rng.choice(others))
        elif kind in ("use_H_as_H", "use_H_as_M") and hers_g:
            g = rng.choice(hers_g)
            self.use("M", g["token"], "H" if kind == "use_H_as_H" else "M", "M", g["chain"])
        elif kind == "use_tampered" and self.grants and (mine_g + hers_g):
            g = rng.choice(mine_g + hers_g)
            tok = self.tamper_grant(g["token"])
            gf = self.grant_fields(tok)
            if gf is not None:
                self.use("M", tok, rng.choice([gf["holder"], "M"]), "M", gf["trace"])
        elif kind == "use_forged":
            tok = self.forge_grant()
            gf = self.grant_fields(tok)
            self.use("M", tok, gf["holder"], "M", gf["trace"])
        elif kind == "replay":
            pool = [c for c in self.captured if c["by"] == "M" or self.leak]
            if not pool:
                return
            c = rng.choice(pool)
            r = c["req"]
            if c["purpose"] == "grant":
                self.ask_replay(c)
            else:
                self.use("M", r["callback_token"], c["presenter"], c["signer"], r["trace_id"],
                         callee_tool=(r["server_id"], r["tool_name"]), args=r["arguments"],
                         replay={"req": r, "proof": c["proof"], "presenter": c["presenter"]})

    def ask_replay(self, c):
        r = c["req"]
        self.ask("M", r["callback_token"], c["presenter"], c["signer"], r["trace_id"],
                 replay={"req": r, "proof": c["proof"], "presenter": c["presenter"]})

    CUT_MINT, CUT_RETURN, CUT_END, CUT_JUMP, CUT_ASK, CUT_USE = 0.15, 0.25, 0.2575, 0.28, 0.45, 0.62

    def run(self, n_requests):
        rng = self.rng
        while self.stats["requests"] < n_requests:
            self.clock.t += 0.001
            r = rng.random()
            if r < self.CUT_MINT:
                self.mint()
            elif r < self.CUT_RETURN:
                self.ret()
            elif r < self.CUT_END and len(self.open_chains) > 1:
                self.chain_end()
            elif r < self.CUT_JUMP:
                self.clock.t += rng.choice(self.JUMPS)
            elif r < self.CUT_ASK:
                self.honest_ask()
            elif r < self.CUT_USE:
                self.honest_use()
            else:
                self.attacker()
        return {"requests": self.stats["requests"], "accepted": self.stats["accepted"],
                "asks": self.gstats["asks"], "asks_accepted": self.gstats["asks_accepted"],
                "uses": self.gstats["uses"], "uses_accepted": self.gstats["uses_accepted"],
                "grants_issued": len(self.grants),
                "chain_ends": {k[len("chain_end_"):]: v for k, v in self.gstats.items() if k.startswith("chain_end_")},
                "code_differs_from_model": self.stats["mismatch"],
                "model_decisions_on_asks": dict(sorted(self.ask_decisions.items())),
                "model_decisions_on_uses": dict(sorted(self.use_decisions.items())),
                "code_stricter_than_the_model": dict(self.refinement),
                "violations": dict(self.viol), "first_mismatches": self.mismatches}


GRANT_EXPERIMENTS = [
    ("grants as coded, readable network",           (),                      "GRANTS"),
    ("grants, revoke_on_return off",                ("revoke_on_return",),   "GRANTS_NO_REVOKE"),
    ("grants, grant_teardown off",                  ("grant_teardown",),     "GRANTS_NO_TEARDOWN"),
    ("grants, grant_single_use off",                ("grant_single_use",),   "GRANTS_NO_SINGLE_USE"),
    ("grants, host_proof off",                      ("host_proof",),         "GRANTS_NO_PROOF"),
    ("grants, holder_binding off",                  ("holder_binding",),     "GRANTS_NO_HOLDER"),
]


def run_delegation(seed, n):
    rows, ok = [], True
    for name, mode, off, leak, variant in EXPERIMENTS:
        w = World(seed, mode, off, leak)
        res = w.run(n)
        broken = sorted(k for k, v in res["violations"].items() if v and k in PROPS)
        res.update({"name": name, "mode": mode, "switches_off": list(off), "attacker_reads_honest_traffic": leak})
        ok = compare_with_model(res, broken, variant, LEMMA_TO_PROP, PROPS) and ok
        rows.append(res)
        print(f"[delegation seed {seed}] {name:46s} n={res['requests']:6d} accepted={res['accepted']:6d} "
              f"differs={res['code_differs_from_model']:3d} code_broken={broken} model_broken={res['properties_broken_in_model']}"
              + (f" (no model answer: {res['broken_in_code_but_no_model_answer']})"
                 if res.get("broken_in_code_but_no_model_answer") else ""), flush=True)
    return rows, ok


def run_host(seed, n):
    rows, ok = [], True
    for name, mode, verify, allow, reach, variant in HOST_EXPERIMENTS:
        w = HostWorld(seed, mode, verify, allow, reach)
        res = w.run(n)
        broken = ["P2b"] if res["violations"].get("P2b") else []
        res.update({"name": name, "mode": mode, "verify_proof": verify, "allow_unauthenticated": allow,
                    "attacker_can_reach_the_honest_host": reach})
        if variant is not None:
            ok = compare_with_model(res, broken, variant, LEMMA_TO_HOST_PROP, ["P2b"]) and ok
        else:
            res["tamarin_variant"] = None
            res["properties_broken_in_code"] = broken
            res["code_follows_model_decisions"] = res["code_differs_from_model"] == 0
            res["note"] = ("outside the model (the model gives every host a key); the expected answer is the design's: "
                           + ("every call is refused" if not allow else "every call runs"))
            ok = ok and res["code_follows_model_decisions"]
        rows.append(res)
        print(f"[host seed {seed}] {name:52s} n={res['requests']:6d} ran={res['calls_that_ran']:6d} "
              f"differs={res['code_differs_from_model']:3d} code_broken={broken} model_broken={res.get('properties_broken_in_model')}",
              flush=True)
    return rows, ok


def run_grants(seed, n):
    rows, ok = [], True
    for name, off, variant in GRANT_EXPERIMENTS:
        w = GrantWorld(seed, off, True)
        res = w.run(n)
        broken = sorted(k for k, v in res["violations"].items() if v and k in GPROPS)
        res.update({"name": name, "switches_off": list(off), "attacker_reads_honest_traffic": True})
        ok = compare_with_model(res, broken, variant, LEMMA_TO_GRANT_PROP, GPROPS) and ok
        rows.append(res)
        print(f"[grants seed {seed}] {name:40s} n={res['requests']:6d} accepted={res['accepted']:6d} "
              f"differs={res['code_differs_from_model']:3d} code_broken={broken} model_broken={res['properties_broken_in_model']}"
              + (f" (no model answer: {res['broken_in_code_but_no_model_answer']})"
                 if res.get("broken_in_code_but_no_model_answer") else "")
              + (f" stricter={res['code_stricter_than_the_model']}" if res["code_stricter_than_the_model"] else ""),
              flush=True)
    return rows, ok


class AnswerWorld:
    KINDS = ["genuine", "genuine", "genuine_again", "other_request", "other_hosts_request", "altered_body",
             "no_proof", "malformed_proof", "attackers_key_in_the_hosts_name", "attackers_key_in_its_own_name",
             "wrong_purpose", "old_proof", "near_future_proof", "far_future_proof"]

    def __init__(self, seed, direction, off=(), host_verifies=True):
        self.rng = random.Random(seed)
        self.direction = direction
        self.purpose = direction
        self.off, self.host_verifies = set(off), host_verifies
        policy = mr.DelegationPolicy(host_auth="per_host", refusal_markers=False, max_fanout=10 ** 5, max_depth=10 ** 5)
        for name in off:
            setattr(policy, name, False)
        self.auth = mr.CapabilityAuthority(policy, master_key=bytes(range(32)))
        self.keys = {"H": self.auth.host_key("H"), "M": self.auth.host_key("M")}
        self.proxies = {h: mr._GatewayCallbackProxy("X", "http://127.0.0.1:9", {h: self.keys[h]},
                                                    verify_replies=host_verifies) for h in ("H", "M")}
        self.issued = []
        self.seen = set()
        self.counter = 0
        self.stats = collections.Counter()
        self.kinds = collections.Counter()
        self.mismatches = []
        self.decisions = collections.Counter()
        self._why = ""

    def new_request(self):
        h = self.rng.choice(["H", "M"])
        self.counter += 1
        body = {"result": f"answer-{self.counter}", "exec_ms": float(self.counter % 7)}
        if self.direction == "result":
            signer = self.auth.begin_call(h, "call")
            signer(os.urandom(24))
            genuine = {mr.RESULT_HEADER: mr.make_proof(self.keys[h], "result", h,
                                                       mr.bind_digest(signer.digest, signer.nonce, body))}
            r = {"host": h, "signer": signer, "digest": signer.digest, "nonce": signer.nonce, "body": body,
                 "genuine": genuine, "n": self.counter}
        else:
            payload = {"server_id": "X", "tool_name": "read", "arguments": {"n": self.counter},
                       "callback_token": "x", "trace_id": "T1", "caller_id": h}
            sign, _ = self.proxies[h]._proof_for("delegate", h, payload)
            headers = sign(b"")
            self.auth.begin_request()
            status, reply_body = self.auth.handle_delegation(payload, presented_secret=headers[mr.AUTH_HEADER],
                                                             presenter=h, expected_secret="")
            genuine = self.auth.reply_headers(reply_body, payload)
            r = {"host": h, "signer": sign, "digest": sign.digest, "nonce": sign.nonce, "body": reply_body,
                 "genuine": genuine, "n": self.counter, "payload": payload}
        self.issued.append(r)
        return r

    def presentation(self, kind, r):
        rng = self.rng
        now = time.time()
        truth = dict(owner=r["host"], identity=r["host"], purpose=self.purpose, ts=now, well_formed=True,
                     present=True, proof_nonce=None)
        target = r
        body = r["body"]
        if kind in ("genuine", "genuine_again"):
            headers = r["genuine"]
            if not headers:
                truth["present"] = False
            else:
                truth["proof_nonce"] = mr.parse_proof(headers[mr.RESULT_HEADER])[1]
            return headers, body, target, truth
        if kind == "no_proof":
            truth["present"] = False
            return {}, body, target, truth
        if kind == "malformed_proof":
            truth["well_formed"] = False
            junk = "v2." + "".join(rng.choice("abcxyz.-_0123") for _ in range(rng.randint(1, 60)))
            return {mr.RESULT_HEADER: junk}, body, target, truth
        key_owner, identity, purpose = r["host"], r["host"], self.purpose
        cover_digest, cover_nonce, cover_body, ts = r["digest"], r["nonce"], r["body"], now
        if kind == "other_request":
            others = [x for x in self.issued if x is not r and x["host"] == r["host"]]
            if not others:
                return self.presentation("genuine_again", r)
            target = rng.choice(others)
        elif kind == "other_hosts_request":
            others = [x for x in self.issued if x["host"] != r["host"]]
            if not others:
                return self.presentation("genuine_again", r)
            target = rng.choice(others)
        elif kind == "altered_body":
            body = dict(r["body"], result="ALTERED")
        elif kind == "attackers_key_in_the_hosts_name":
            key_owner = "M"
        elif kind == "attackers_key_in_its_own_name":
            key_owner, identity = "M", "M"
        elif kind == "wrong_purpose":
            purpose = rng.choice([p for p in mr._PURPOSES if p != self.purpose])
        elif kind == "old_proof":
            ts = now - 120
        elif kind == "near_future_proof":
            ts = now + 30
        elif kind == "far_future_proof":
            ts = now + 300
        self.counter += 1
        pnonce = "%016d" % self.counter
        header = mr.make_proof(self.keys[key_owner], purpose, identity,
                               mr.bind_digest(cover_digest, cover_nonce, cover_body),
                               ts_ms=int(ts * 1000), nonce=pnonce)
        truth.update(owner=key_owner, identity=identity, purpose=purpose, ts=ts, proof_nonce=pnonce,
                     covers_digest=cover_digest, covers_nonce=cover_nonce, covers_body=cover_body)
        return {mr.RESULT_HEADER: header}, body, target, truth

    def oracle(self, headers, body, target, truth):
        self._why = "accepted"
        if self.direction == "result" and "result_proof" in self.off:
            return True
        if self.direction == "reply" and not self.host_verifies:
            return True
        if not truth["present"]:
            self._why = "no proof"
            return False
        if not truth["well_formed"]:
            self._why = "malformed"
            return False
        replay_guard = self.direction == "reply" or "replay_guard" not in self.off
        if replay_guard and abs(time.time() - truth["ts"]) > mr.PROOF_SKEW_S:
            self._why = "stale"
            return False
        if truth["owner"] != target["host"] or truth["identity"] != target["host"]:
            self._why = "not made with the answering host's own key"
            return False
        if truth["purpose"] != self.purpose:
            self._why = "made for another purpose"
            return False
        if "covers_digest" in truth:
            same_request = truth["covers_digest"] == target["digest"] and truth["covers_nonce"] == target["nonce"]
            same_body = truth["covers_body"] == body
        else:
            same_request = headers is target["genuine"] or headers == target["genuine"]
            same_body = body == target["body"]
        if not same_request:
            self._why = "made for another request"
            return False
        if not same_body:
            self._why = "body is not the body the proof covers"
            return False
        if replay_guard:
            ident = (target["host"], truth["proof_nonce"])
            if ident in self.seen:
                self._why = "one-time number already used"
                return False
            self.seen.add(ident)
        return True

    def code(self, headers, body, target):
        if self.direction == "result":
            try:
                self.auth.check_result(target["signer"], headers, body)
                return True
            except mr.AnswerRefused:
                return False
        chk = self.proxies[target["host"]]._reply_checker(target["signer"])
        if chk is None:
            return True
        try:
            chk({}, b"", headers, body)
            return True
        except mr.AnswerRefused:
            return False

    def run(self, n):
        while self.stats["requests"] < n:
            if len(self.issued) < 3 or self.rng.random() < 0.3:
                self.new_request()
                continue
            kind = self.rng.choice(self.KINDS)
            fresh = [x for x in self.issued if not x.get("presented")]
            done = [x for x in self.issued if x.get("presented")]
            if kind == "genuine_again":
                if not done:
                    kind = "genuine"
                r = self.rng.choice(done) if kind == "genuine_again" else self.rng.choice(fresh or self.issued)
            else:
                r = self.rng.choice(self.issued)
            if kind == "genuine" and r.get("presented"):
                kind = "genuine_again"
            headers, body, target, truth = self.presentation(kind, r)
            expected = self.oracle(headers, body, target, truth)
            got = self.code(headers, body, target)
            if kind == "genuine" and got:
                r["presented"] = True
            self.stats["requests"] += 1
            self.stats["accepted"] += int(got)
            self.kinds[kind] += 1
            self.decisions[self._why] += 1
            if got != expected:
                self.stats["mismatch"] += 1
                if len(self.mismatches) < 8:
                    self.mismatches.append({"kind": kind, "model_says_accept": expected, "code_accepted": got,
                                            "why": self._why})
        return {"requests": self.stats["requests"], "accepted": self.stats["accepted"],
                "code_differs_from_model": self.stats["mismatch"],
                "presentations_by_kind": dict(sorted(self.kinds.items())),
                "decisions_by_first_failing_check": dict(sorted(self.decisions.items())),
                "first_mismatches": self.mismatches}


ANSWER_EXPERIMENTS = [
    ("results (host to gateway), everything on", "result", (), True),
    ("results, result_proof off", "result", ("result_proof",), True),
    ("results, replay_guard off", "result", ("replay_guard",), True),
    ("replies (gateway to host), everything on", "reply", (), True),
    ("replies, the host does not check", "reply", (), False),
    ("replies, the gateway puts no proof on them (reply_proof off)", "reply", ("reply_proof",), True),
]


def run_results(seed, n):
    rows, ok = [], True
    for name, direction, off, host_verifies in ANSWER_EXPERIMENTS:
        w = AnswerWorld(seed, direction, off, host_verifies)
        res = w.run(n)
        res.update({"name": name, "direction": direction, "switches_off": list(off), "host_verifies_replies": host_verifies,
                    "tamarin_variant": None,
                    "note": "outside the formal models; the expected answer is the written rule (see the header of this file)"})
        res["code_follows_model_decisions"] = res["code_differs_from_model"] == 0
        ok = ok and res["code_follows_model_decisions"]
        rows.append(res)
        print(f"[results seed {seed}] {name:62s} n={res['requests']:6d} accepted={res['accepted']:6d} "
              f"differs={res['code_differs_from_model']:3d}", flush=True)
    return rows, ok


class ChannelWorld:
    MACHINES = {"mH": ("fpH", frozenset({"H"})),
                "mH2": ("fpH2", frozenset({"H"})),
                "mM": ("fpM", frozenset({"M"}))}
    SERVER_FP = "fpGateway"

    def __init__(self, seed, binding_on):
        self.rng = random.Random(seed)
        self.binding = binding_on
        policy = mr.DelegationPolicy(host_auth="per_host", channel_binding=binding_on, refusal_markers=False)
        self.auth = mr.CapabilityAuthority(policy, master_key=bytes(range(32)))
        self.keys = {"H": self.auth.host_key("H"), "M": self.auth.host_key("M")}
        self.sent = []
        self.counter = 0
        self.stats = collections.Counter()
        self.decisions = collections.Counter()
        self.mismatches = []
        self.used = set()
        self._why = ""

    def channel(self, machine):
        return mr.channel_id(self.MACHINES[machine][0], self.SERVER_FP)

    def run(self, n):
        rng = self.rng
        failures = {mr.Reason.HOST_PROOF_MISSING, mr.Reason.HOST_PROOF_MALFORMED, mr.Reason.HOST_PROOF_INVALID,
                    mr.Reason.HOST_PROOF_STALE, mr.Reason.HOST_PROOF_REPLAYED, mr.Reason.HOST_PROOF_RATE_LIMITED,
                    mr.Reason.CHANNEL_MISMATCH, mr.Reason.HOLDER_NOT_STATED}
        while self.stats["requests"] < n:
            if self.sent and rng.random() < 0.2:
                old = rng.choice(self.sent)
                req, headers, presenter, made_for, owner, nonce = (old[k] for k in
                                                                   ("req", "headers", "presenter", "made_for", "owner", "nonce"))
                replay = True
            else:
                self.counter += 1
                presenter = rng.choice(["H", "M"])
                owner = presenter if rng.random() < 0.85 else ("M" if presenter == "H" else "H")
                made_for = rng.choice(list(self.MACHINES))
                req = {"server_id": "X", "tool_name": "read", "arguments": {"n": self.counter}, "callback_token": "x",
                       "trace_id": "T1", "caller_id": presenter}
                signer = mr.ProofSigner(self.keys[owner], "delegate", presenter,
                                        lambda _d, _r=req: mr.request_digest(_r), bind_channels=self.binding)
                headers = signer(b"", self.channel(made_for))
                nonce = signer.nonce
                replay = False
            sent_from = rng.choice(list(self.MACHINES))
            fp, names = self.MACHINES[sent_from]
            actual = self.channel(sent_from)
            lie = rng.random() < 0.15
            hdrs = dict(headers)
            if lie and mr.CHANNEL_HEADER in hdrs:
                hdrs[mr.CHANNEL_HEADER] = actual
            stated = hdrs.get(mr.CHANNEL_HEADER, "")
            self.auth.begin_request(channel=actual, names=names, stated_channel=stated)
            status, body = self.auth.handle_delegation(req, presented_secret=hdrs[mr.AUTH_HEADER], presenter=presenter,
                                                       expected_secret="")
            authenticated = body.get("reason") not in failures
            if replay and (presenter, nonce) in self.used:
                expected, self._why = False, "one-time number already used"
            elif owner != presenter:
                expected, self._why = False, "proof not made with the presenter's own key"
            elif self.binding:
                if presenter not in names:
                    expected, self._why = False, "the certificate does not name the presenter"
                elif stated != actual:
                    expected, self._why = False, "the proof states another connection"
                elif self.channel(made_for) != actual:
                    expected, self._why = False, "the proof covers another connection"
                else:
                    expected, self._why = True, "authenticated"
            else:
                expected, self._why = True, "authenticated"
            if expected:
                self.used.add((presenter, nonce))
            if not replay:
                self.sent.append({"req": req, "headers": headers, "presenter": presenter, "made_for": made_for,
                                  "owner": owner, "nonce": nonce})
            self.stats["requests"] += 1
            self.stats["accepted"] += int(authenticated)
            self.decisions[self._why] += 1
            if authenticated != expected:
                self.stats["mismatch"] += 1
                if len(self.mismatches) < 8:
                    self.mismatches.append({"presenter": presenter, "owner": owner, "made_for": made_for,
                                            "sent_from": sent_from, "lie_about_the_channel": lie, "replay": replay,
                                            "model_says_authenticated": expected, "code_reason": body.get("reason")})
        return {"requests": self.stats["requests"], "accepted": self.stats["accepted"],
                "code_differs_from_model": self.stats["mismatch"],
                "decisions_by_first_failing_check": dict(sorted(self.decisions.items())),
                "first_mismatches": self.mismatches}


CHANNEL_EXPERIMENTS = [("channel binding on", True), ("channel binding off", False)]


def run_channel(seed, n):
    rows, ok = [], True
    for name, binding in CHANNEL_EXPERIMENTS:
        w = ChannelWorld(seed, binding)
        res = w.run(n)
        res.update({"name": name, "channel_binding": binding, "tamarin_variant": None,
                    "note": "outside the formal models; the expected answer is the written rule (see the header of this file)",
                    "accepted_means": "the request passed authentication (it was then refused only for its token)"})
        res["code_follows_model_decisions"] = res["code_differs_from_model"] == 0
        ok = ok and res["code_follows_model_decisions"]
        rows.append(res)
        print(f"[channel seed {seed}] {name:30s} n={res['requests']:6d} authenticated={res['accepted']:6d} "
              f"differs={res['code_differs_from_model']:3d}", flush=True)
    return rows, ok


def replay_memory_trial(fillers, per_key=True):
    clock = Clock()
    policy = mr.DelegationPolicy(host_auth="per_host", max_fanout=10 ** 5, max_depth=10 ** 5,
                                 refusal_markers=False, nonce_per_key=per_key)
    auth = mr.CapabilityAuthority(policy, master_key=bytes(range(32)), clock=clock)
    log = []
    registry = FakeRegistry(log)
    cap = auth.mint(FakeTrace("T1", "span-1"), registry, "H", "tool")
    req = {"server_id": "X", "tool_name": "read", "arguments": {"n": 1}, "callback_token": cap.token,
           "trace_id": "T1", "caller_id": "H"}
    proof = mr.make_proof(auth.host_key("H"), "delegate", "H", mr.request_digest(req),
                          ts_ms=int(clock() * 1000))
    status1, _ = auth.handle_delegation(req, presented_secret=proof, presenter="H", expected_secret="")
    status_now, body_now = auth.handle_delegation(req, presented_secret=proof, presenter="H", expected_secret="")
    keyM = auth.host_key("M")
    filler = {"server_id": "X", "tool_name": "read", "arguments": {}, "callback_token": "x", "trace_id": "T1"}
    reasons = collections.Counter()
    t0 = time.perf_counter()
    for i in range(fillers):
        clock.t += 1e-4
        filler["arguments"] = {"i": i}
        pf = mr.make_proof(keyM, "delegate", "M", mr.request_digest(filler), ts_ms=int(clock() * 1000))
        _st, fbody = auth.handle_delegation(filler, presented_secret=pf, presenter="M", expected_secret="")
        reasons[fbody.get("reason")] += 1
    secs = time.perf_counter() - t0
    remembered = len(auth._nonces._seen)
    window_used = clock.t - 1_000_000.0
    status2, body2 = auth.handle_delegation(req, presented_secret=proof, presenter="H", expected_secret="")
    return {"memory": "per key (the code as shipped)" if per_key else "one list that forgets its oldest (the old code, the control)",
            "fillers": fillers, "first_send_accepted": status1 == 200,
            "immediate_replay_refused": status_now != 200, "immediate_replay_reason": body_now.get("reason"),
            "one_time_numbers_remembered_before_the_replay": remembered,
            "numbers_of_the_flooding_key_in_memory": auth._nonces.size_of("M") if per_key else None,
            "fillers_refused_for_a_full_share": reasons.get("host_proof_rate_limited", 0),
            "seconds_between_the_honest_request_and_the_replay_on_the_code_clock": round(window_used, 3),
            "replay_after_the_fillers_accepted": status2 == 200,
            "replay_after_the_fillers_reason": body2.get("reason"),
            "records_written_for_the_one_honest_request": sum(1 for r in log if r["callee"] == "X"),
            "seconds_for_the_fillers_in_process": round(secs, 2),
            "fillers_per_second_in_process": round(fillers / secs) if secs > 0 else None}


def run_replay_memory():
    old_cap, share = mr.MAX_NONCES, mr.MAX_NONCES_PER_KEY
    trials = []
    for per_key, sizes in ((False, [old_cap - 2, old_cap - 1, old_cap]),
                           (True, [old_cap - 2, old_cap - 1, old_cap, share + 1000])):
        for k in sizes:
            t = replay_memory_trial(k, per_key)
            trials.append(t)
            print(f"[replay_memory] {t['memory'][:22]:22s} fillers={t['fillers']:7d} "
                  f"remembered={t['one_time_numbers_remembered_before_the_replay']:7d} "
                  f"replay accepted={t['replay_after_the_fillers_accepted']} (reason {t['replay_after_the_fillers_reason']}) "
                  f"records={t['records_written_for_the_one_honest_request']} "
                  f"in-process rate={t['fillers_per_second_in_process']}/s", flush=True)
    window_s = mr.PROOF_SKEW_S
    return {"old_single_list_capacity": old_cap, "per_key_share": share, "total_cap": mr.MAX_NONCES_TOTAL,
            "proof_freshness_window_s": window_s,
            "one_time_numbers_kept_for_s": 2 * window_s,
            "requests_per_second_needed_to_fill_the_old_list_inside_one_window": round(old_cap / window_s),
            "trials": trials,
            "per_key_memory_never_accepted_the_replay": all(not t["replay_after_the_fillers_accepted"]
                                                            for t in trials if t["memory"].startswith("per key")),
            "old_single_list_accepted_the_replay_when_full": any(t["replay_after_the_fillers_accepted"]
                                                                 for t in trials if not t["memory"].startswith("per key")),
            "network_path_tested": False,
            "note": ("The model has an unbounded memory of one-time numbers and cannot show this. The fillers need a "
                     "valid key of their own, so an outsider without a key cannot do it. The replay also needs the "
                     "capability to be live. The rate of this loop is that of the decision function alone, not of a "
                     "network path, which was not tried.")}


def totals(runs):
    t = collections.Counter()
    for run in runs:
        for e in run["experiments"]:
            t["experiments"] += 1
            t["requests"] += e["requests"]
            t["accepted_or_ran"] += e.get("accepted", e.get("calls_that_ran", 0))
            t["differences"] += e["code_differs_from_model"]
    return dict(t)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--requests", type=int, default=6000, help="requests per delegation experiment")
    ap.add_argument("--host-requests", type=int, default=5000, help="requests per host experiment")
    ap.add_argument("--grant-requests", type=int, default=6000, help="requests per grant experiment")
    ap.add_argument("--seeds", type=int, nargs="+", default=[1])
    ap.add_argument("--answer-requests", type=int, default=6000, help="requests per results experiment")
    ap.add_argument("--channel-requests", type=int, default=6000, help="requests per channel experiment")
    ap.add_argument("--parts", nargs="+", default=["delegation", "host", "grants", "replay_memory", "results", "channel"],
                    choices=["delegation", "host", "grants", "replay_memory", "results", "channel"])
    ap.add_argument("--out", default=os.path.join(HERE, "results", "conformance.json"))
    args = ap.parse_args()
    logging.disable(logging.CRITICAL)
    out = {"seeds": args.seeds, "mcp_remote": file_hashes(os.path.join(CODE_DIR, "mcp_remote.py")),
           "requests_per_delegation_experiment": args.requests,
           "requests_per_host_experiment": args.host_requests,
           "requests_per_grant_experiment": args.grant_requests,
           "requests_per_results_experiment": args.answer_requests,
           "requests_per_channel_experiment": args.channel_requests}
    all_ok = True
    for part, fn, n in (("delegation", run_delegation, args.requests), ("host", run_host, args.host_requests),
                        ("grants", run_grants, args.grant_requests), ("results", run_results, args.answer_requests),
                        ("channel", run_channel, args.channel_requests)):
        if part not in args.parts:
            continue
        runs = []
        for seed in args.seeds:
            rows, ok = fn(seed, n)
            runs.append({"seed": seed, "experiments": rows})
            all_ok = all_ok and ok
        out[part] = {"runs": runs, "totals": totals(runs)}
        print(f"== {part}: {out[part]['totals']}", flush=True)
    if "replay_memory" in args.parts:
        out["replay_memory"] = run_replay_memory()
        all_ok = all_ok and out["replay_memory"]["per_key_memory_never_accepted_the_replay"]
    out["code_and_model_agree_everywhere"] = all_ok
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    print("code and model agree in every experiment" if all_ok else "DISAGREEMENT: see " + args.out)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
