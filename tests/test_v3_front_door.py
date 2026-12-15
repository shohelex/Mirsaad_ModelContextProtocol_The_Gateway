from __future__ import annotations

import json
import time

import pytest

import v3_support as S
from v3_support import Clock, Results
from mcp_remote import Reason
from client_credentials import CredReason, CredentialIssuer, CredentialRefused
from mcp_gateway import GatewayPolicy, MCPGateway
from mcp_servers import create_server_registry
from trace_engine import TraceContext
from user_session import UserSession
from test_delegation_v2 import _module_setup

R = Results("front_door")
DATA = ("data-server", "base64_encode")


@pytest.fixture(autouse=True)
def _seeded_sandbox():
    from sandbox import seed_filesystem, seed_sqlite
    seed_filesystem(force=True)
    seed_sqlite(force=True)


class Door:
    def __init__(self, policy=None, *, single_use=False, **policy_kw):
        self.clock = Clock(time.time())
        self.issuer = CredentialIssuer(clock=self.clock)
        self.verifier = self.issuer.verifier(single_use=single_use)
        self.registry = create_server_registry(include_domains=True, include_honeypot=True)
        self.gateway = MCPGateway(self.registry, policy or GatewayPolicy(**policy_kw),
                                  credential_verifier=self.verifier)

    def chain(self):
        tc = TraceContext()
        tc.start_span(name="orchestrator: door", server_id="orchestrator", tool_name="", arguments={})
        return tc

    def call(self, tc, server="data-server", tool="base64_encode", args=None, user=None):
        return self.gateway.get_server(server).call_tool(tool, args or {"data": "x"}, tc, user=user)

    def events(self, kind=None):
        return [e for e in self.gateway.security_log.events() if kind is None or e["event"] == kind]


def tool_spans(tc):
    return [s for s in tc.spans if s.tool_name]


def _token(door, **kw):
    return door.issuer.issue("alice", tenant="acme", **kw)


def _forge(door, claims_over=None, header=None, key=None, drop=()):
    now = door.clock()
    claims = {"iss": door.issuer.issuer, "sub": "alice", "tenant": "acme", "roles": [], "aud": "mcp-gateway",
              "iat": int(now), "exp": int(now + 600), "jti": "A" * 24}
    claims.update(claims_over or {})
    for k in drop:
        claims.pop(k, None)
    return door.issuer.sign_claims(claims, header=header, key=key)


def _tamper(door):
    good = _token(door)
    head, body, sig = good.split(".")
    import base64
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["sub"] = "admin"
    new = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()).rstrip(b"=").decode()
    return f"{head}.{new}.{sig}"


def _jti_of(token: str) -> str:
    import base64
    return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==="))["jti"]


def _revoked(door):
    t = _token(door)
    door.issuer.revoke(_jti_of(t))
    return t


CREDENTIAL_ATTACKS = [
    ("missing", lambda d: None, CredReason.MISSING),
    ("not_a_token", lambda d: "not-a-token", CredReason.MALFORMED),
    ("too_long", lambda d: "a" * 5000, CredReason.TOO_LONG),
    ("signed_with_another_key", lambda d: _forge(d, key=b"\x01" * 32), CredReason.SIGNATURE),
    ("claims_changed_after_signing", _tamper, CredReason.SIGNATURE),
    ("alg_none", lambda d: _forge(d, header={"alg": "none", "typ": "JWT"}, key=b""), CredReason.ALGORITHM),
    ("alg_hs512", lambda d: _forge(d, header={"alg": "HS512", "typ": "JWT"}), CredReason.ALGORITHM),
    ("expired", lambda d: d.issuer.issue("alice", tenant="acme", now=d.clock() - 1000, ttl_s=10), CredReason.EXPIRED),
    ("not_yet_valid", lambda d: d.issuer.issue("alice", tenant="acme", now=d.clock() + 1000, ttl_s=600), CredReason.NOT_YET_VALID),
    ("wrong_audience", lambda d: d.issuer.issue("alice", tenant="acme", audience="some-other-service"), CredReason.AUDIENCE),
    ("wrong_issuer", lambda d: _forge(d, {"iss": "somebody-else"}), CredReason.ISSUER),
    ("lifetime_too_long", lambda d: d.issuer.issue("alice", tenant="acme", ttl_s=10 * 86400), CredReason.LIFETIME),
    ("no_unique_id", lambda d: _forge(d, drop=("jti",)), CredReason.ID_MISSING),
    ("revoked", _revoked, CredReason.REVOKED),
]


@pytest.mark.parametrize("attack_id,make,reason", CREDENTIAL_ATTACKS, ids=[a[0] for a in CREDENTIAL_ATTACKS])
def test_a_bad_credential_is_refused_and_the_reason_recorded(attack_id, make, reason):
    d = Door()
    token = make(d)
    tc = d.chain()
    with pytest.raises(CredentialRefused) as e:
        d.gateway.start_chain(token, tc)
    assert e.value.reason == reason
    out = d.call(tc)
    assert out == f"Error: request refused ({CredReason.MISSING})" and not tool_spans(tc)
    events = d.events("credential_refused")
    assert [ev["reason"] for ev in events] == [reason]
    log_text = json.dumps(d.gateway.security_log.events())
    if isinstance(token, str) and token:
        assert token not in log_text and token.split(".")[-1] not in log_text
    c = Door(require_credential=False)
    ctc = c.chain()
    assert c.gateway.start_chain(token, ctc) is None
    assert c.call(ctc) == "eA==" and tool_spans(ctc), "with the front door off the call is served"
    R.set("credential_attacks", attack_id, {
        "refused_with_everything_on": True, "reason": reason, "refusal_logged": True,
        "nothing_served_on_the_chain": True, "token_in_the_log": False,
        "works_when_only_require_credential_is_off": True})


def test_the_same_token_twice_is_refused_when_the_verifier_is_single_use():
    d = Door(single_use=True)
    t = _token(d)
    d.gateway.start_chain(t, d.chain())
    with pytest.raises(CredentialRefused) as e:
        d.gateway.start_chain(t, d.chain())
    assert e.value.reason == CredReason.REUSED
    d2 = Door(single_use=False)
    t2 = _token(d2)
    d2.gateway.start_chain(t2, d2.chain())
    d2.gateway.start_chain(t2, d2.chain())
    R.set("credential_attacks", "reused_when_single_use", {
        "refused_with_everything_on": True, "reason": CredReason.REUSED,
        "works_when_only_single_use_is_off": True,
        "note": "single_use is an option of the verifier (off by default: a session starts many chains)"})


def test_a_gateway_with_no_verifier_fails_closed():
    reg = create_server_registry(include_domains=True, include_honeypot=True)
    gw = MCPGateway(reg)
    tc = TraceContext()
    with pytest.raises(CredentialRefused) as e:
        gw.start_chain("anything", tc)
    assert e.value.reason == CredReason.NOT_CONFIGURED
    assert gw.get_server("data-server").call_tool("base64_encode", {"data": "x"}, tc) == \
        f"Error: request refused ({CredReason.MISSING})"
    R.set("credential_attacks", "no_verifier_configured", {"refused": True, "reason": CredReason.NOT_CONFIGURED})


def test_a_chain_cannot_be_bound_to_a_second_user():
    d = Door()
    tc = d.chain()
    d.gateway.start_chain(d.issuer.issue("alice", tenant="acme"), tc)
    with pytest.raises(CredentialRefused) as e:
        d.gateway.start_chain(d.issuer.issue("mallory", tenant="acme"), tc)
    assert e.value.reason == CredReason.CHAIN_BOUND
    d.call(tc)
    assert [s.user_id for s in tool_spans(tc)] == ["alice"]
    R.set("credential_attacks", "second_user_on_a_bound_chain", {"refused": True, "reason": CredReason.CHAIN_BOUND})


def test_a_good_credential_starts_a_chain_and_the_trace_names_the_verified_user():
    d = Door()
    token = d.issuer.issue("alice", tenant="acme", roles=["analyst"])
    tc = d.chain()
    user = d.gateway.start_chain(token, tc)
    assert (user.user_id, user.tenant_id, user.roles) == ("alice", "acme", ["analyst"])
    assert d.call(tc) == "eA=="
    sp = tool_spans(tc)[0]
    assert (sp.user_id, sp.user_tenant) == ("alice", "acme")
    spans = [s for s in tc.get_otel_spans() if s.name.endswith("base64_encode")]
    assert dict(spans[0].attributes)["mcp.user.id"] == "alice"
    cred = d.gateway.principal_of(tc)
    assert cred.jti and cred.expires_at > cred.issued_at and not hasattr(cred, "token")
    assert d.events() == []
    R.set("good_credential", "chain", {"user_in_the_trace": "alice", "tenant": "acme", "refusals": 0})


def test_the_scan_for_a_credential_takes_time_in_proportion_to_the_arguments():
    d = Door()
    token = d.issuer.issue("alice", tenant="acme")
    cases = {"100_kB_of_one_letter": {"data": "x" * 100_000},
             "header_prefix_repeated": {"data": "eyJ" * 40_000},
             "many_dotted_header_like_runs": {"d": ("eyJ" + "a" * 30 + ".") * 5_000},
             "dots_only": {"d": "a." * 50_000}}
    times = {}
    for name, args in cases.items():
        t0 = time.perf_counter()
        assert d.verifier.find_in(args) is False
        times[name] = round(time.perf_counter() - t0, 4)
        assert times[name] < 2.0, (name, times[name])
    for hidden in ({"data": token}, {"x": "prefix." + token + ".suffix"}, "see " + token, {"nested": [{"k": ["a", token]}]}):
        assert d.verifier.find_in(hidden) is True
    R.set("credential_and_hosts", "scan_time", {"seconds_for_100_kB_arguments_by_shape": times,
                                                "finds_a_token_inside_text_and_nested_values": True})


def test_the_gateway_keeps_no_token():
    d = Door()
    token = d.issuer.issue("alice", tenant="acme")
    tc = d.chain()
    d.gateway.start_chain(token, tc)
    d.call(tc)

    def holds(obj, needle, depth=0, seen=None):
        seen = set() if seen is None else seen
        if id(obj) in seen or depth > 7:
            return False
        seen.add(id(obj))
        if isinstance(obj, str):
            return needle in obj
        if isinstance(obj, bytes):
            return needle.encode() in obj
        if isinstance(obj, dict):
            return any(holds(k, needle, depth + 1, seen) or holds(v, needle, depth + 1, seen) for k, v in obj.items())
        if isinstance(obj, (list, tuple, set, frozenset)) or hasattr(obj, "__iter__") and not hasattr(obj, "__dict__"):
            try:
                return any(holds(x, needle, depth + 1, seen) for x in list(obj))
            except TypeError:
                return False
        if hasattr(obj, "__dict__"):
            return holds(vars(obj), needle, depth + 1, seen)
        return False
    parts = token.split(".")
    for needle in (token, parts[1], parts[2]):
        assert not holds(d.gateway._principals, needle)
        assert not holds(d.gateway.security_log.events(), needle)
        assert not holds(d.gateway._states, needle)
        assert not holds([(sp.name, sp.arguments, sp.result) for sp in tc.spans], needle)
    R.set("good_credential", "token_kept_by_the_gateway", {"in_principals": False, "in_log": False, "in_chain_state": False, "in_spans": False})


def test_a_label_naming_another_user_is_ignored_and_noted():
    d = Door()
    tc = d.chain()
    d.gateway.start_chain(d.issuer.issue("bob", tenant="globex"), tc)
    d.call(tc, user=UserSession(user_id="alice", tenant_id="acme"))
    sp = tool_spans(tc)[0]
    assert (sp.user_id, sp.user_tenant) == ("bob", "globex")
    notes = d.events("user_label_ignored")
    assert len(notes) == 1 and notes[0]["claimed"] == "alice" and notes[0]["verified"] == "bob"
    c = Door(bind_user=False)
    ctc = c.chain()
    c.gateway.start_chain(c.issuer.issue("bob", tenant="globex"), ctc)
    c.call(ctc, user=UserSession(user_id="alice", tenant_id="acme"))
    assert (tool_spans(ctc)[0].user_id, tool_spans(ctc)[0].user_tenant) == ("alice", "acme")
    R.set("user_binding", "label_naming_another_user", {
        "refused_with_everything_on": True, "trace_names": "bob (verified)", "label_ignored_and_noted": True,
        "works_when_only_bind_user_is_off": True, "trace_names_in_the_control": "alice (the label)"})


def test_a_chain_cannot_pass_as_the_owner_of_what_it_reads_by_naming_the_owner():
    def run(**kw):
        d = Door(**kw)
        tc = d.chain()
        d.gateway.start_chain(d.issuer.issue("chris", tenant="globex"), tc)
        d.call(tc, "file-server", "read_file", {"path": ".env"}, user=UserSession(user_id="alice", tenant_id="acme"))
        return d, tc
    d, tc = run()
    sp = tool_spans(tc)[0]
    assert sp.user_id == "chris" and sp.cross_tenant is True and d.gateway.summary(tc)["tripped"] is True
    c, ctc = run(bind_user=False)
    csp = tool_spans(ctc)[0]
    assert csp.user_id == "alice" and csp.cross_tenant is False and c.gateway.summary(ctc)["tripped"] is False
    R.set("user_binding", "cross_tenant_read_under_a_borrowed_name", {
        "refused_with_everything_on": True,
        "with_everything_on": "the span names chris/globex, flagged cross-tenant, breaker tripped",
        "works_when_only_bind_user_is_off": "the span names alice/acme, not flagged, no trip"})


def test_a_credential_revoked_or_expired_in_the_middle_of_a_chain_stops_the_chain():
    for how in ("revoked", "expired"):
        def run(**kw):
            d = Door(**kw)
            token = d.issuer.issue("alice", tenant="acme", ttl_s=600)
            tc = d.chain()
            d.gateway.start_chain(token, tc)
            assert d.call(tc) == "eA=="
            if how == "revoked":
                d.issuer.revoke(d.gateway.principal_of(tc).jti)
            else:
                d.clock.t += 700
            return d, tc, d.call(tc)
        d, tc, out = run()
        want = CredReason.REVOKED if how == "revoked" else CredReason.EXPIRED
        assert out == f"Error: request refused ({want})" and len(tool_spans(tc)) == 1
        assert [e["reason"] for e in d.events("call_refused")] == [want]
        c, ctc, cout = run(credential_recheck=False)
        assert cout == "eA==" and len(tool_spans(ctc)) == 2
        R.set("recheck", f"{how}_in_the_middle_of_a_chain", {
            "second_call_refused": True, "reason": want, "works_when_only_credential_recheck_is_off": True})


def _hosted_door(record=True, **policy_kw):
    env = S.make_v3_env(record=record)
    issuer = CredentialIssuer()
    verifier = issuer.verifier()
    gw = MCPGateway(env.registry, GatewayPolicy(**policy_kw), authority=env.authority,
                    credential_verifier=verifier)
    return env, issuer, gw


def _new_chain():
    tc = TraceContext()
    tc.start_span(name="orchestrator: v3", server_id="orchestrator", tool_name="", arguments={})
    return tc


def _scan_needles(token: str, jti: str) -> list:
    head, body, sig = token.split(".")
    return [token, head, body, sig, jti]


def test_nothing_a_host_is_sent_or_sends_the_gateway_contains_the_credential():
    env, issuer, gw = _hosted_door()
    users = [("alice", "acme"), ("bob", "acme"), ("chris", "globex"), ("dana", "initech")]
    tokens = []
    try:
        n_chains = 12
        for i in range(n_chains):
            user, tenant = users[i % len(users)]
            token = issuer.issue(user, tenant=tenant)
            tokens.append(token)
            tc = _new_chain()
            gw.start_chain(token, tc)
            r1 = gw.get_server("probe-a").call_tool("hop", {"callee": DATA[0], "tool": DATA[1], "args": {"data": f"c{i}"}}, tc)
            r2 = gw.get_server("probe-b").call_tool("chain", {"n": 2, "route": ["probe-a", "probe-b", "probe-c"]}, tc)
            assert "refused" not in str(r1), r1
            assert not str(r2).startswith("Error: request refused"), r2
        to_hosts = env.everything_the_hosts_were_sent()
        from_hosts = env.everything_the_gateway_was_sent_by_hosts()
        n_to = sum(len(p.requests) for p in env.host_proxies.values())
        n_from = len(env.gateway_proxy.requests)
        assert n_to >= 2 * n_chains and n_from >= n_chains, (n_to, n_from)
        found = {"to_hosts": 0, "from_hosts": 0}
        for token in tokens:
            for needle in _scan_needles(token, _jti_of(token)):
                found["to_hosts"] += to_hosts.count(needle)
                found["from_hosts"] += from_hosts.count(needle)
        assert found == {"to_hosts": 0, "from_hosts": 0}, found
        R.set("credential_and_hosts", "scan", {
            "chains": n_chains, "requests_sent_to_hosts": n_to, "requests_sent_to_the_gateway_by_hosts": n_from,
            "needles_per_credential": ["whole token", "header", "claims", "signature", "unique id"],
            "matches_in_what_hosts_were_sent": found["to_hosts"], "matches_in_what_hosts_sent_the_gateway": found["from_hosts"]})
    finally:
        env.close()


def test_a_client_that_puts_its_token_in_a_call_is_refused_before_any_host_sees_it():
    def run(**kw):
        env, issuer, gw = _hosted_door(**kw)
        token = issuer.issue("alice", tenant="acme")
        tc = _new_chain()
        gw.start_chain(token, tc)
        out = gw.get_server("probe-a").call_tool("hop", {"callee": DATA[0], "tool": DATA[1], "args": {"data": token}}, tc)
        return env, token, out, gw
    env, token, out, gw = run()
    try:
        assert out == f"Error: request refused ({Reason.CREDENTIAL_IN_ARGUMENTS})"
        assert env.everything_the_hosts_were_sent().count(token) == 0
        assert all(r["method"] == "GET" for p in env.host_proxies.values() for r in p.requests)
        assert [e["reason"] for e in gw.security_log.events(Reason.CREDENTIAL_IN_ARGUMENTS)] == [Reason.CREDENTIAL_IN_ARGUMENTS]
    finally:
        env.close()
    cenv, ctoken, cout, _ = run(credential_egress_guard=False)
    try:
        assert cenv.everything_the_hosts_were_sent().count(ctoken) >= 1
    finally:
        cenv.close()
    R.set("credential_and_hosts", "token_in_a_calls_arguments", {
        "refused_with_everything_on": True, "reason": Reason.CREDENTIAL_IN_ARGUMENTS, "hosts_called_for_the_call": 0,
        "works_when_only_credential_egress_guard_is_off": True,
        "note": "the control also shows the scan above can see a token when one is there"})


def test_a_compromised_host_cannot_pass_a_credential_on_in_a_delegation():
    def run(**kw):
        env, issuer, gw = _hosted_door(record=False, **kw)
        token = issuer.issue("alice", tenant="acme")
        out = {}

        def hook(ctx):
            out["reply"] = ctx.registry.get_server(DATA[0]).call_tool(
                DATA[1], {"data": token}, ctx.trace_ctx, caller_id=ctx.holder)
            return {}
        S.H1.run_hook(env, "probe-a", hook)
        return env, out["reply"], env.executed(*DATA)
    env, reply, ran = run()
    try:
        assert reply == f"Error: delegation refused ({Reason.CREDENTIAL_IN_ARGUMENTS})" and ran == 0
    finally:
        env.close()
    cenv, creply, cran = run(credential_egress_guard=False)
    try:
        assert cran == 1 and creply != reply
    finally:
        cenv.close()
    R.set("credential_and_hosts", "token_in_a_delegation", {
        "refused_with_everything_on": True, "reason": Reason.CREDENTIAL_IN_ARGUMENTS, "peer_executed": 0,
        "works_when_only_credential_egress_guard_is_off": True})


def test_a_hidden_call_is_tagged_with_the_verified_user_of_its_chain():
    def run(**kw):
        env, issuer, gw = _hosted_door(record=False, **kw)
        tc = _new_chain()
        gw.start_chain(issuer.issue("bob", tenant="globex"), tc) if kw.get("require_credential", True) else None
        gw.get_server("probe-a").call_tool("hop", {"callee": DATA[0], "tool": DATA[1], "args": {"data": "x"}}, tc,
                                           user=None if kw.get("require_credential", True) else UserSession("bob", "globex"))
        return env, [(s.server_id, s.is_nested, s.user_id, s.user_tenant) for s in tool_spans(tc)]
    env, rows = run()
    try:
        assert rows == [("probe-a", False, "bob", "globex"), ("data-server", True, "bob", "globex")], rows
    finally:
        env.close()
    cenv, crows = run(require_credential=False)
    try:
        assert crows[0][2] == "bob" and crows[1][2] == "anonymous", crows
    finally:
        cenv.close()
    R.set("hidden_calls", "user_of_a_hidden_call", {
        "with_everything_on": rows, "control_front_door_off": crows})


def test_the_orchestrator_starts_its_chains_through_the_front_door():
    import mcp_orchestrator as mo
    d = Door()
    orch = mo.MCPOrchestrator()
    orch.registry = d.gateway
    ok = orch.execute_scenario("benign-user-report", credential=d.issuer.issue("alice", tenant="acme"))
    assert ok["success"] is True
    users = {s["user_id"] for s in ok["otel_spans"] if s.get("tool_name")}
    assert users == {"alice"}, users
    refused = orch.execute_scenario("benign-user-report")
    assert refused["success"] is False and refused["refused"] == CredReason.MISSING
    bad = orch.execute_scenario("benign-user-report", credential="x.y.z" + "a" * 20)
    assert bad["success"] is False and bad["refused"] in (CredReason.MALFORMED, CredReason.ALGORITHM, CredReason.SIGNATURE)
    R.set("orchestrator", "chains", {"with_a_credential": "served, every span names alice", "without": "refused credential_missing",
                                      "with_a_bad_one": "refused"})


def test_zz_write_results():
    path = R.write({"switches": ["require_credential", "bind_user", "credential_recheck", "credential_egress_guard"],
                    "credential_attacks_run": len(CREDENTIAL_ATTACKS) + 1})
    assert path.exists()
