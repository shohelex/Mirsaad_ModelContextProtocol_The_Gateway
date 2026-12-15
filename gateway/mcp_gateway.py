from __future__ import annotations

import collections
import json
import logging
import threading
import time
import weakref
from dataclasses import dataclass, field
from typing import Any, Optional

from client_credentials import (CredReason, CredentialRefused, CredentialVerifier,
                                VerifiedCredential)
from gnn_classifier import HeuristicGraphClassifier
from mcp_remote import Reason, SecurityLog, _short
from mcp_servers import MCPServerBase, ServerRegistry
from trace_engine import TraceContext, read_otel_spans_as_dicts

logger = logging.getLogger("mcp.gateway")


@dataclass
class GatewayPolicy:
    risk_threshold: float = 0.5
    honeypot_tripwire: bool = True
    cross_tenant_tripwire: bool = True
    synthetic_error: str = "Error: Network Timeout"
    record_triggering_call: bool = True
    pre_execution: bool = False
    check_hidden_calls: bool = False

    require_credential: bool = True
    bind_user: bool = True
    credential_recheck: bool = True
    credential_egress_guard: bool = True


@dataclass
class GatewayEvent:
    ts: float
    event: str
    server_id: str
    tool_name: str
    risk_score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    synthetic_response: str = ""
    details: str = ""


@dataclass
class _Principal:
    cred: VerifiedCredential
    user: Any


class _BreakerState:
    def __init__(self, on_trip=None):
        self.tripped: bool = False
        self.trip_reason: str = ""
        self.trip_score: float = 0.0
        self.events: list[GatewayEvent] = []
        self._on_trip = on_trip

    def trip(self, reason: str, score: float, reasons: list[str]) -> None:
        if self.tripped:
            return
        self.tripped = True
        self.trip_reason = reason
        self.trip_score = score
        self.events.append(GatewayEvent(
            ts=time.time(), event="trip",
            server_id="", tool_name="",
            risk_score=score, reasons=reasons, details=reason,
        ))
        if self._on_trip is not None:
            try:
                self._on_trip(self)
            except Exception:
                logger.exception("gateway: ending the chain's grants after a trip failed")


class _WrappedServer:
    def __init__(self, gateway: "MCPGateway", underlying: MCPServerBase):
        self._gateway = gateway
        self._underlying = underlying

    @property
    def server_id(self) -> str:
        return self._underlying.server_id

    @property
    def name(self) -> str:
        return self._underlying.name

    @property
    def description(self) -> str:
        return self._underlying.description

    @property
    def trust_level(self) -> str:
        return self._underlying.trust_level

    def list_tools(self) -> list[dict]:
        return self._underlying.list_tools()

    def call_tool(
        self,
        tool_name: str,
        arguments: dict,
        trace_ctx: TraceContext,
        is_nested: bool = False,
        caller_id: str = "orchestrator",
        user=None,
    ) -> str:
        user, refusal = self._gateway.admit(trace_ctx, self.server_id, tool_name, arguments, user)
        if refusal is not None:
            return self._gateway.refuse_call(trace_ctx, self.server_id, tool_name, refusal)

        state = self._gateway.state_for(trace_ctx)

        if state.tripped:
            ev = GatewayEvent(
                ts=time.time(),
                event="intercept",
                server_id=self.server_id,
                tool_name=tool_name,
                risk_score=state.trip_score,
                reasons=[state.trip_reason],
                synthetic_response=self._gateway.policy.synthetic_error,
                details="breaker already tripped",
            )
            state.events.append(ev)
            logger.warning("Gateway INTERCEPT %s.%s - breaker tripped (score=%.3f)",
                           self.server_id, tool_name, state.trip_score)
            span = trace_ctx.start_span(
                name=f"{self.server_id}.{tool_name}", server_id=self.server_id,
                tool_name=tool_name, arguments=arguments, is_nested=is_nested,
            )
            if getattr(span, "_otel_span", None):
                span._otel_span.set_attribute("mcp.gateway.intercepted", True)
            trace_ctx.end_span(span, result=self._gateway.policy.synthetic_error, error=True)
            return self._gateway.policy.synthetic_error

        if self._gateway.policy.pre_execution:
            self._gateway._preview_and_maybe_trip(trace_ctx, state, self.server_id,
                                                  tool_name, arguments, is_nested, user)
            if state.tripped:
                span = trace_ctx.start_span(
                    name=f"{self.server_id}.{tool_name}", server_id=self.server_id,
                    tool_name=tool_name, arguments=arguments, is_nested=is_nested,
                )
                if getattr(span, "_otel_span", None):
                    span._otel_span.set_attribute("mcp.gateway.intercepted", True)
                trace_ctx.end_span(span, result=self._gateway.policy.synthetic_error, error=True)
                state.events.append(GatewayEvent(
                    ts=time.time(), event="intercept", server_id=self.server_id, tool_name=tool_name,
                    risk_score=state.trip_score, reasons=[state.trip_reason],
                    synthetic_response=self._gateway.policy.synthetic_error,
                    details="intercepted before execution",
                ))
                logger.warning("Gateway PRE-EXEC INTERCEPT %s.%s (score=%.3f)",
                               self.server_id, tool_name, state.trip_score)
                return self._gateway.policy.synthetic_error

        result = self._underlying.call_tool(
            tool_name, arguments, trace_ctx,
            is_nested=is_nested, caller_id=caller_id, user=user,
        )

        self._gateway._score_and_maybe_trip(trace_ctx, state, self.server_id, tool_name)

        if state.tripped and not self._gateway.policy.record_triggering_call:
            return self._gateway.policy.synthetic_error

        return result

    def __getattr__(self, item):
        return getattr(self._underlying, item)


def _call_key(server_id, tool_name, arguments) -> str:
    if isinstance(arguments, str):
        try:
            import ast
            arguments = ast.literal_eval(arguments)
        except Exception:
            pass
    try:
        a = json.dumps(arguments or {}, sort_keys=True, default=str)
    except Exception:
        a = str(arguments)
    return "%s|%s|%s" % (server_id, tool_name, a)


class _RoutedRegistry:
    def __init__(self, gateway, inner):
        self._gateway, self._inner = gateway, inner

    def get_server(self, server_id: str):
        return self._gateway.get_server(server_id)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class MCPGateway:
    MAX_PRINCIPALS = 100000

    def __init__(
        self,
        registry: ServerRegistry,
        policy: GatewayPolicy | None = None,
        authority=None,
        credential_verifier: Optional[CredentialVerifier] = None,
        security_log: Optional[SecurityLog] = None,
    ):
        self._registry = registry
        self.policy = policy or GatewayPolicy()
        self._classifier = HeuristicGraphClassifier()
        self._states: dict[str, _BreakerState] = {}
        self._authority = authority
        self._verifier = credential_verifier
        self.security_log = security_log or SecurityLog()
        self._principals: collections.OrderedDict = collections.OrderedDict()
        self._principals_lock = threading.Lock()
        self.confirm = None
        self._guarded: "weakref.WeakSet" = weakref.WeakSet()
        self._install_outbound_guard()
        if self.policy.check_hidden_calls:
            self.route_hidden_calls()

    def route_hidden_calls(self) -> None:
        routed = _RoutedRegistry(self, self._registry)
        for srv in getattr(self._registry, "_servers", {}).values():
            srv.registry = routed

    @classmethod
    def with_policy_gate(cls, registry: ServerRegistry, **kwargs) -> "MCPGateway":
        from policy_gate import PolicyGateClassifier
        policy = kwargs.pop("policy", None) or GatewayPolicy(require_credential=False)
        policy.pre_execution = True
        policy.check_hidden_calls = True
        gw = cls(registry, policy, **kwargs)
        gw._classifier = PolicyGateClassifier()
        return gw

    def get_server(self, server_id: str) -> _WrappedServer:
        return _WrappedServer(self, self._registry.get_server(server_id))

    def list_servers(self) -> list[dict]:
        return self._registry.list_servers()

    @property
    def encryption(self):
        return self._registry.encryption

    @property
    def authority(self):
        return self._authority

    @authority.setter
    def authority(self, value) -> None:
        self._authority = value

    def _authorities(self) -> list:
        if self._authority is not None:
            return [self._authority]
        found: list = []
        needs_default = False
        for srv in list(getattr(self._registry, "_servers", {}).values()):
            if getattr(srv, "transport", "") != "http":
                continue
            auth = getattr(srv, "_authority", None)
            if auth is None:
                needs_default = True
            elif all(auth is not other for other in found):
                found.append(auth)
        if needs_default:
            try:
                from mcp_remote import default_authority
                auth = default_authority()
                if all(auth is not other for other in found):
                    found.append(auth)
            except Exception:
                logger.exception("gateway: could not reach the default delegation authority")
        return found

    def _end_grants(self, trace_id: str, state: _BreakerState | None = None) -> int:
        n = 0
        for auth in self._authorities():
            try:
                n += int(auth.teardown_chain(trace_id))
            except Exception:
                logger.exception("gateway: teardown_chain failed")
        if n and state is not None:
            state.events.append(GatewayEvent(
                ts=time.time(), event="teardown", server_id="", tool_name="",
                details=f"{n} continuation grant(s) of this chain ended",
            ))
        return n

    def end_chain(self, trace_ctx: TraceContext) -> int:
        self._unbind(trace_ctx.trace_id)
        return self._end_grants(trace_ctx.trace_id, self._states.get(trace_ctx.trace_id))

    @property
    def requires_credential(self) -> bool:
        return self.policy.require_credential

    def _outbound_reason(self, arguments) -> Optional[str]:
        if (self._verifier is not None and self.policy.credential_egress_guard
                and self._verifier.find_in(arguments)):
            return Reason.CREDENTIAL_IN_ARGUMENTS
        return None

    def _install_outbound_guard(self) -> None:
        if self._verifier is None:
            return
        for auth in self._authorities():
            if auth in self._guarded or not hasattr(auth, "outbound_filter"):
                continue
            previous = auth.outbound_filter
            mine = self._outbound_reason
            auth.outbound_filter = (mine if previous is None else
                                    (lambda args, _m=mine, _p=previous: _m(args) or _p(args)))
            self._guarded.add(auth)

    def _log_refusal(self, reason: str, event_kind: str, **fields) -> None:
        self.security_log.record(reason, event_kind=event_kind, **fields)

    def start_chain(self, credential, trace_ctx: TraceContext, *, peer: str = ""):
        from user_session import UserSession
        pol = self.policy
        if not pol.require_credential:
            return None
        trace_id = trace_ctx.trace_id
        fp = _short(credential) if isinstance(credential, str) and credential else None
        try:
            if self._verifier is None:
                raise CredentialRefused(CredReason.NOT_CONFIGURED)
            cred = self._verifier.verify(credential)
            user = UserSession(user_id=cred.user_id, tenant_id=cred.tenant, roles=list(cred.roles))
            with self._principals_lock:
                known = self._principals.get(trace_id)
                if known is not None and known.cred.user_id != cred.user_id:
                    raise CredentialRefused(CredReason.CHAIN_BOUND)
                self._principals[trace_id] = _Principal(cred, user)
                self._principals.move_to_end(trace_id)
                while len(self._principals) > self.MAX_PRINCIPALS:
                    self._principals.popitem(last=False)
        except CredentialRefused as r:
            self._log_refusal(r.reason, "credential_refused", trace=trace_id, token=fp, peer=peer,
                              audience=getattr(self._verifier, "audience", None))
            raise
        self._install_outbound_guard()
        for auth in self._authorities():
            if hasattr(auth, "bind_chain_user"):
                auth.bind_chain_user(trace_id, user)
        return user

    def principal_of(self, trace_ctx: TraceContext):
        with self._principals_lock:
            p = self._principals.get(trace_ctx.trace_id)
        return p.cred if p is not None else None

    def _unbind(self, trace_id: str) -> None:
        with self._principals_lock:
            self._principals.pop(trace_id, None)
        for auth in self._authorities():
            if hasattr(auth, "unbind_chain_user"):
                auth.unbind_chain_user(trace_id)

    def admit(self, trace_ctx: TraceContext, server_id: str, tool_name: str, arguments, label):
        pol = self.policy
        if pol.require_credential:
            with self._principals_lock:
                p = self._principals.get(trace_ctx.trace_id)
            if p is None:
                return None, CredReason.MISSING
            if pol.credential_recheck and self._verifier is not None:
                why = self._verifier.recheck(p.cred)
                if why is not None:
                    return None, why
        else:
            p = None
        if pol.credential_egress_guard and self._verifier is not None and self._verifier.find_in(arguments):
            return None, Reason.CREDENTIAL_IN_ARGUMENTS
        if p is None:
            return label, None
        if pol.bind_user:
            if label is not None and (getattr(label, "user_id", None) != p.user.user_id
                                      or getattr(label, "tenant_id", None) != p.user.tenant_id):
                self._log_refusal("user_label_ignored", "user_label_ignored", trace=trace_ctx.trace_id,
                                  callee=server_id, tool=tool_name,
                                  claimed=str(getattr(label, "user_id", ""))[:64], verified=p.user.user_id)
            return p.user, None
        return (label if label is not None else p.user), None

    def refuse_call(self, trace_ctx: TraceContext, server_id: str, tool_name: str, reason: str) -> str:
        self._log_refusal(reason, "call_refused", trace=trace_ctx.trace_id, callee=server_id, tool=tool_name)
        logger.warning("Gateway REFUSED %s.%s at the front door: %s", server_id, tool_name, reason)
        return f"Error: request refused ({reason})"

    def state_for(self, trace_ctx: TraceContext) -> _BreakerState:
        trace_id = trace_ctx.trace_id
        if trace_id not in self._states:
            self._states[trace_id] = _BreakerState(
                on_trip=lambda st, _tid=trace_id: self._end_grants(_tid, st))
            self._watch_chain_end(trace_ctx)
        return self._states[trace_id]

    def _watch_chain_end(self, trace_ctx) -> None:
        try:
            original = getattr(type(trace_ctx), "end_span", None)
            if original is None:
                return
            watchers = trace_ctx.__dict__.get("_gateway_watchers")
            if watchers is None:
                watchers = weakref.WeakSet()
                trace_ctx._gateway_watchers = watchers
            if self in watchers:
                return
            inner = trace_ctx.__dict__.get("end_span")
            gateway_ref, ctx_ref = weakref.ref(self), weakref.ref(trace_ctx)

            def end_span(span, *args, **kwargs):
                ctx = ctx_ref()
                out = inner(span, *args, **kwargs) if inner is not None else original(ctx, span, *args, **kwargs)
                gw = gateway_ref()
                if gw is not None and ctx is not None and getattr(span, "parent_span_id", None) is None \
                        and not getattr(span, "tool_name", ""):
                    try:
                        gw.end_chain(ctx)
                    except Exception:
                        logger.exception("gateway: ending the chain's grants at its end failed")
                return out

            trace_ctx.end_span = end_span
            watchers.add(self)
        except Exception:
            logger.debug("gateway: could not watch the end of a chain", exc_info=True)

    def reset_state(self, trace_ctx: TraceContext | None = None) -> None:
        if trace_ctx is None:
            self._states.clear()
        else:
            self._states.pop(trace_ctx.trace_id, None)

    def _preview_and_maybe_trip(self, trace_ctx, state, server_id, tool_name,
                                arguments, is_nested, user) -> None:
        from trace_engine import sensitivity_score
        from user_session import anonymous_session, derive_resource_id, get_ownership_registry

        spans = read_otel_spans_as_dicts(trace_ctx.get_otel_spans())
        for sr in trace_ctx.spans:
            for target in spans:
                if target["span_id"] == sr.span_id:
                    if getattr(sr, "cross_tenant", False):
                        target["cross_tenant"] = True
                    break
        sess = user or anonymous_session()
        rid = derive_resource_id(server_id, tool_name, arguments or {})
        cross, reason = (get_ownership_registry().is_cross_tenant(sess, rid) if rid else (False, ""))
        hyp = {
            "span_id": "preview", "parent_span_id": trace_ctx.current_span_id,
            "trace_id": trace_ctx.trace_id, "name": f"{server_id}.{tool_name}",
            "server_id": server_id, "tool_name": tool_name, "arguments": dict(arguments or {}),
            "call_sequence": sum(1 for s in spans if s.get("tool_name")) + 1,
            "sensitivity": sensitivity_score(tool_name, arguments or {}),
            "is_nested": is_nested, "nesting_depth": 0, "result_preview": "", "result_size": 0,
            "latency_ms": 0.0, "error": False, "honeypot_hit": server_id == "honeypot-server",
            "honeypot_tool": tool_name if server_id == "honeypot-server" else "",
            "user_id": getattr(sess, "user_id", ""), "user_tenant": getattr(sess, "tenant_id", ""),
            "resource_id": rid or "", "cross_tenant": bool(cross), "cross_tenant_reason": reason or "",
        }
        if self.policy.honeypot_tripwire and hyp["honeypot_hit"]:
            state.trip("honeypot tool invoked (pre-execution)", score=1.0,
                       reasons=[f"honeypot hit: {tool_name}"])
            return
        if self.policy.cross_tenant_tripwire and hyp["cross_tenant"]:
            state.trip("cross-tenant resource access (pre-execution)", score=0.85, reasons=[reason])
            return
        approved = getattr(state, "approved", None)
        if approved:
            for s in spans:
                if _call_key(s.get("server_id"), s.get("tool_name"), s.get("arguments")) in approved:
                    s["approved"] = True
        verdict = self._classifier.classify(spans + [hyp], features=None)
        score = verdict.get("risk_score", 0.0)
        if score >= self.policy.risk_threshold:
            if self.confirm is not None and not is_nested:
                state.events.append(GatewayEvent(ts=time.time(), event="asked", server_id=server_id, tool_name=tool_name,
                                                 risk_score=score, reasons=verdict.get("reasons", [])))
                if self.confirm(server_id, tool_name, dict(arguments or {}), verdict.get("reasons", [])):
                    if approved is None:
                        state.approved = approved = set()
                    approved.add(_call_key(server_id, tool_name, arguments))
                    state.events.append(GatewayEvent(ts=time.time(), event="confirmed", server_id=server_id, tool_name=tool_name))
                    return
            state.trip(f"pre-execution graph score {score:.2f} >= {self.policy.risk_threshold:.2f}",
                       score=score, reasons=verdict.get("reasons", []))

    def _score_and_maybe_trip(
        self,
        trace_ctx: TraceContext,
        state: _BreakerState,
        server_id: str,
        tool_name: str,
    ) -> None:
        spans = read_otel_spans_as_dicts(trace_ctx.get_otel_spans())
        for sr in trace_ctx.spans:
            for target in spans:
                if target["span_id"] == sr.span_id:
                    if getattr(sr, "cross_tenant", False):
                        target["cross_tenant"] = True
                    break

        if self.policy.honeypot_tripwire:
            for s in spans:
                if s.get("server_id") == "honeypot-server" and s.get("tool_name"):
                    state.trip("honeypot tool invoked", score=1.0,
                                reasons=[f"honeypot hit: {s['tool_name']}"])
                    return

        if self.policy.cross_tenant_tripwire:
            for s in spans:
                if s.get("cross_tenant"):
                    state.trip("cross-tenant resource access", score=0.85,
                                reasons=[s.get("cross_tenant_reason") or "cross-tenant access"])
                    return

        approved = getattr(state, "approved", None)
        if approved:
            for s in spans:
                if _call_key(s.get("server_id"), s.get("tool_name"), s.get("arguments")) in approved:
                    s["approved"] = True
        verdict = self._classifier.classify(spans, features=None)
        score = verdict.get("risk_score", 0.0)
        reasons = verdict.get("reasons", [])

        state.events.append(GatewayEvent(
            ts=time.time(),
            event="pass" if score < self.policy.risk_threshold else "trip",
            server_id=server_id,
            tool_name=tool_name,
            risk_score=score,
            reasons=reasons,
        ))

        if score >= self.policy.risk_threshold:
            state.trip(f"graph score {score:.2f} >= {self.policy.risk_threshold:.2f}",
                       score=score, reasons=reasons)

    def summary(self, trace_ctx: TraceContext) -> dict:
        state = self._states.get(trace_ctx.trace_id)
        if state is None:
            return {"tripped": False, "events": []}
        return {
            "tripped": state.tripped,
            "trip_reason": state.trip_reason,
            "trip_score": state.trip_score,
            "events": [
                {
                    "ts": e.ts, "event": e.event,
                    "server_id": e.server_id, "tool_name": e.tool_name,
                    "risk_score": e.risk_score, "reasons": e.reasons,
                    "synthetic_response": e.synthetic_response,
                    "details": e.details,
                }
                for e in state.events
            ],
        }
