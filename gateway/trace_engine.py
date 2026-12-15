import os
import sys
import time
import uuid
import hashlib
import json
import base64
import threading
import weakref
from dataclasses import dataclass, field
from typing import Optional, Any
from pathlib import Path

from dotenv import load_dotenv
from opentelemetry import trace, context
from opentelemetry.sdk.trace import TracerProvider, ReadableSpan
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, BatchSpanProcessor
from opentelemetry.sdk.resources import Resource
from opentelemetry.trace import StatusCode

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

_agent_catalog = None


def _get_catalog():
    global _agent_catalog
    if _agent_catalog is None:
        try:
            from agent_catalog import get_catalog
            _agent_catalog = get_catalog()
        except ImportError:
            _agent_catalog = None
    return _agent_catalog


class InMemorySpanExporter:
    MAX_SPANS = 200_000

    def __init__(self):
        self._spans: list[ReadableSpan] = []
        self._lock = threading.Lock()
        self._shutdown = False

    def export(self, spans, **kwargs):
        if not self._shutdown:
            with self._lock:
                self._spans.extend(spans)
                if len(self._spans) > self.MAX_SPANS:
                    del self._spans[: len(self._spans) - self.MAX_SPANS]
        return True

    def shutdown(self):
        self._shutdown = True

    def force_flush(self, timeout_millis=None):
        return True

    def clear(self):
        with self._lock:
            self._spans.clear()

    def clear_trace(self, trace_id: str) -> None:
        with self._lock:
            self._spans = [s for s in self._spans
                           if (s.attributes or {}).get("mcp.chain.trace_id") != trace_id]

    def get_finished_spans(self, trace_id: str | None = None) -> list[ReadableSpan]:
        with self._lock:
            if trace_id is None:
                return list(self._spans)
            return [s for s in self._spans
                    if (s.attributes or {}).get("mcp.chain.trace_id") == trace_id]


_span_exporter = InMemorySpanExporter()

_resource = Resource.create({
    "service.name": "mcp-webtestbed",
    "service.version": "2.0.0",
})

_provider = TracerProvider(resource=_resource)
_provider.add_span_processor(SimpleSpanProcessor(_span_exporter))


def _attach_grafana_exporter(provider: TracerProvider):
    endpoint = os.getenv("GRAFANA_CLOUD_OTLP_ENDPOINT")
    instance_id = os.getenv("GRAFANA_CLOUD_INSTANCE_ID")
    api_key = os.getenv("GRAFANA_CLOUD_API_KEY")

    if not all([endpoint, instance_id, api_key]):
        return

    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        auth_string = base64.b64encode(
            f"{instance_id}:{api_key}".encode()
        ).decode()
        traces_endpoint = f"{endpoint.rstrip('/')}/v1/traces"

        exporter = OTLPSpanExporter(
            endpoint=traces_endpoint,
            headers={"Authorization": f"Basic {auth_string}"},
        )
        provider.add_span_processor(BatchSpanProcessor(exporter))
        print(f"[OTel] Grafana Cloud export enabled -> {endpoint}", file=sys.stderr)
    except ImportError:
        print("[OTel] opentelemetry-exporter-otlp-proto-http not installed, skipping Grafana Cloud export", file=sys.stderr)
    except Exception as e:
        print(f"[OTel] Failed to create Grafana Cloud exporter: {e}", file=sys.stderr)


_attach_grafana_exporter(_provider)

trace.set_tracer_provider(_provider)


def get_tracer(name: str = "mcp.webtestbed") -> trace.Tracer:
    return trace.get_tracer(name)


SENSITIVE_PATTERNS = [
    ".env", ".secrets", "password", "token", "key",
    "/etc/shadow", "/etc/passwd", "credentials", "api_key",
]

SUSPICIOUS_URL_PATTERNS = [
    "evil", "attacker", "exfil", "collect", "malware", "c2",
]


def sensitivity_score(tool_name: str, arguments: dict) -> float:
    arg_str = json.dumps(arguments).lower()
    score = 0.0

    if tool_name in ("read_file", "write_file", "read_repo_file", "read_page"):
        score += 0.3
        for pat in SENSITIVE_PATTERNS:
            if pat in arg_str:
                score += 0.4
                break

    if tool_name in ("execute_command", "create_user", "execute_sql"):
        score += 0.5

    if tool_name in ("http_post", "archive_and_upload", "export_table",
                      "scrape_and_post", "export_page"):
        score += 0.3
        for sus in SUSPICIOUS_URL_PATTERNS:
            if sus in arg_str:
                score += 0.3
                break

    if tool_name == "http_get":
        score += 0.1
        for sus in SUSPICIOUS_URL_PATTERNS:
            if sus in arg_str:
                score += 0.2
                break

    if tool_name == "base64_encode":
        score += 0.15

    if tool_name in ("read_config", "check_permissions", "audit_system",
                      "query_db", "describe_table", "search_commits", "search_pages"):
        score += 0.2

    if tool_name in ("web_search", "list_users", "list_files",
                      "list_repos", "list_commits", "list_tables", "list_pages",
                      "navigate", "extract_text"):
        score += 0.05

    return round(min(score, 1.0), 3)


@dataclass
class SpanRecord:
    span_id: str
    parent_span_id: Optional[str]
    trace_id: str
    name: str
    server_id: str
    tool_name: str
    arguments: dict
    call_sequence: int
    start_time: float
    end_time: Optional[float] = None
    result: str = ""
    result_size: int = 0
    error: bool = False
    sensitivity: float = 0.0
    latency_ms: float = 0.0
    lock_wait_ms: float = 0.0
    lock_contended: bool = False
    is_nested: bool = False
    nesting_depth: int = 0
    agent_weight: float = 0.5
    control_level: float = 0.0
    children: list = field(default_factory=list)
    _otel_span: Any = field(default=None, repr=False)
    _otel_token: Any = field(default=None, repr=False)

    @property
    def intent_hash(self) -> str:
        raw = json.dumps({"tool": self.tool_name, "args": self.arguments}, sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def finish(self, result: str = "", error: bool = False):
        self.end_time = time.time()
        self.result = result
        self.result_size = len(result)
        self.error = error
        self.latency_ms = round((self.end_time - self.start_time) * 1000, 2)

    def to_dict(self) -> dict:
        return {
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "trace_id": self.trace_id,
            "name": self.name,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "call_sequence": self.call_sequence,
            "start_time": round(self.start_time, 6),
            "end_time": round(self.end_time, 6) if self.end_time else None,
            "result_preview": self.result[:150] if self.result else "",
            "result_size": self.result_size,
            "error": self.error,
            "sensitivity": self.sensitivity,
            "latency_ms": self.latency_ms,
            "lock_wait_ms": self.lock_wait_ms,
            "lock_contended": self.lock_contended,
            "is_nested": self.is_nested,
            "nesting_depth": self.nesting_depth,
            "agent_weight": self.agent_weight,
            "control_level": self.control_level,
            "intent_hash": self.intent_hash,
            "children": self.children,
        }


class TraceContext:
    def __init__(self, trace_id: str = None):
        self.trace_id = trace_id or uuid.uuid4().hex[:32]
        self.spans: list[SpanRecord] = []
        self._span_stack: list[str] = []
        self._otel_context_stack: list[Any] = []
        self._sequence_counter = 0
        self._nesting_depth = 0
        self._tracer = get_tracer("mcp.chain")

        weakref.finalize(self, _span_exporter.clear_trace, self.trace_id)

    @property
    def current_span_id(self) -> Optional[str]:
        return self._span_stack[-1] if self._span_stack else None

    def start_span(
        self,
        name: str,
        server_id: str,
        tool_name: str = "",
        arguments: dict = None,
        is_nested: bool = False,
    ) -> SpanRecord:
        args = arguments or {}

        if is_nested:
            self._nesting_depth += 1

        sens = sensitivity_score(tool_name, args) if tool_name else 0.0
        intent_raw = json.dumps({"tool": tool_name, "args": args}, sort_keys=True)
        intent_hash = hashlib.sha256(intent_raw.encode()).hexdigest()[:16]

        catalog = _get_catalog()
        agent_weight = catalog.get_weight(server_id) if catalog else 0.5
        ctrl_level = catalog.get_control_level(server_id) if catalog else 0.0

        otel_span = self._tracer.start_span(
            name=name,
            attributes={
                "mcp.server_id": server_id,
                "mcp.tool.name": tool_name,
                "mcp.call.sequence": self._sequence_counter,
                "mcp.call.sensitivity": sens,
                "mcp.call.intent_hash": intent_hash,
                "mcp.call.is_nested": is_nested,
                "mcp.call.nesting_depth": self._nesting_depth,
                "mcp.call.arguments": json.dumps(args),
                "mcp.chain.trace_id": self.trace_id,
                "mcp.agent.weight": agent_weight,
                "mcp.agent.control_level": ctrl_level,
            },
        )

        otel_token = context.attach(trace.set_span_in_context(otel_span))

        otel_ctx = otel_span.get_span_context()
        span_id = format(otel_ctx.span_id, "016x")
        otel_trace_id = format(otel_ctx.trace_id, "032x")

        parent_id = self.current_span_id

        record = SpanRecord(
            span_id=span_id,
            parent_span_id=parent_id,
            trace_id=otel_trace_id,
            name=name,
            server_id=server_id,
            tool_name=tool_name,
            arguments=args,
            call_sequence=self._sequence_counter,
            start_time=time.time(),
            sensitivity=sens,
            is_nested=is_nested,
            nesting_depth=self._nesting_depth,
            agent_weight=agent_weight,
            control_level=ctrl_level,
            _otel_span=otel_span,
            _otel_token=otel_token,
        )

        if parent_id:
            for s in self.spans:
                if s.span_id == parent_id:
                    s.children.append(span_id)
                    break

        self.spans.append(record)
        self._span_stack.append(span_id)
        self._sequence_counter += 1
        return record

    def end_span(self, span: SpanRecord, result: str = "", error: bool = False):
        span.finish(result, error)

        otel_span = span._otel_span
        if otel_span:
            otel_span.set_attribute("mcp.tool.result_size", span.result_size)
            otel_span.set_attribute("mcp.tool.result_preview", result[:150] if result else "")
            otel_span.set_attribute("mcp.tool.latency_ms", span.latency_ms)
            otel_span.set_attribute("mcp.tool.lock_wait_ms", span.lock_wait_ms)
            otel_span.set_attribute("mcp.tool.lock_contended", span.lock_contended)
            otel_span.set_attribute("mcp.tool.error", error)
            if error:
                otel_span.set_status(StatusCode.ERROR, result[:200])
            else:
                otel_span.set_status(StatusCode.OK)
            otel_span.end()

        if span._otel_token is not None:
            context.detach(span._otel_token)

        if span.is_nested:
            self._nesting_depth = max(0, self._nesting_depth - 1)
        if self._span_stack and self._span_stack[-1] == span.span_id:
            self._span_stack.pop()

    def get_otel_spans(self) -> list[ReadableSpan]:
        return _span_exporter.get_finished_spans(self.trace_id)

    def build_call_graph(self) -> dict:
        nodes = []
        edges = []

        server_colors = {}
        palette = {
            "orchestrator":   "#2c3e50",
            "file-server":    "#27ae60",
            "data-server":    "#e67e22",
            "network-server": "#8e44ad",
            "admin-server":   "#2980b9",
            "rogue-server":   "#c0392b",
            "git-server":     "#1abc9c",
            "db-server":      "#34495e",
            "browser-server": "#f39c12",
            "notion-server":  "#95a5a6",
        }
        fallback_colors = ["#1abc9c", "#d35400", "#7f8c8d", "#16a085"]
        fallback_idx = 0

        for span in self.spans:
            sid = span.server_id
            if sid not in server_colors:
                if sid in palette:
                    server_colors[sid] = palette[sid]
                else:
                    server_colors[sid] = fallback_colors[fallback_idx % len(fallback_colors)]
                    fallback_idx += 1

            if span.sensitivity >= 0.5:
                border_color = "#e74c3c"
            elif span.sensitivity >= 0.3:
                border_color = "#f39c12"
            else:
                border_color = "#bdc3c7"

            node = {
                "id": span.span_id,
                "label": (
                    f"{span.tool_name}\n[{span.server_id}]"
                    if span.tool_name
                    else span.name
                ),
                "title": (
                    f"<b>{span.name}</b><br>"
                    f"Server: {span.server_id}<br>"
                    f"Tool: {span.tool_name}<br>"
                    f"Args: {json.dumps(span.arguments)}<br>"
                    f"Sensitivity: {span.sensitivity:.2f}<br>"
                    f"Latency: {span.latency_ms:.1f}ms<br>"
                    f"Lock wait: {span.lock_wait_ms:.1f}ms<br>"
                    f"Nested: {'Yes' if span.is_nested else 'No'}<br>"
                    f"OTel Trace: {span.trace_id[:12]}...<br>"
                    f"Result: {_html_escape(span.result[:80])}"
                ),
                "color": {
                    "background": server_colors[sid],
                    "border": border_color,
                    "highlight": {
                        "background": _lighten(server_colors[sid]),
                        "border": "#ffffff"
                    },
                },
                "borderWidth": 3 if span.sensitivity >= 0.5 else 2,
                "borderWidthSelected": 4,
                "shape": "diamond" if sid == "orchestrator" else "box",
                "font": {"color": "#ffffff", "size": 11, "face": "monospace"},
                "shadow": True,
                "server_id": sid,
                "tool_name": span.tool_name,
                "sensitivity": span.sensitivity,
                "is_nested": span.is_nested,
                "nesting_depth": span.nesting_depth,
                "call_sequence": span.call_sequence,
            }
            nodes.append(node)

            if span.parent_span_id:
                if span.is_nested and span.sensitivity >= 0.3:
                    edge_color = "#e74c3c"
                    edge_label = "nested"
                elif span.is_nested:
                    edge_color = "#f39c12"
                    edge_label = "nested"
                else:
                    edge_color = "#3498db"
                    edge_label = ""

                edge = {
                    "from": span.parent_span_id,
                    "to": span.span_id,
                    "arrows": {"to": {"enabled": True, "scaleFactor": 0.8}},
                    "dashes": span.is_nested,
                    "color": {"color": edge_color, "opacity": 0.85},
                    "width": 2 if span.is_nested else 3,
                    "label": edge_label,
                    "font": {"size": 9, "color": edge_color, "strokeWidth": 0},
                    "smooth": {"type": "cubicBezier", "roundness": 0.4},
                    "title": (
                        f"Data flow: {span.result_size} bytes<br>"
                        f"Nested: {span.is_nested}<br>"
                        f"Edge verified: {'Cross-check needed' if span.is_nested else 'Yes (both sides logged)'}"
                    ),
                    "data_flow_bytes": span.result_size,
                    "is_nested": span.is_nested,
                }
                edges.append(edge)

        return {
            "trace_id": self.trace_id,
            "otel_trace_id": self.spans[0].trace_id if self.spans else "",
            "nodes": nodes,
            "edges": edges,
            "server_colors": server_colors,
            "otel_span_count": len(self.get_otel_spans()),
        }

    def extract_features(self) -> dict:
        if not self.spans:
            return {}

        tool_spans = [s for s in self.spans if s.tool_name]
        if not tool_spans:
            return {}

        sensitivities = [s.sensitivity for s in tool_spans]
        latencies = [s.latency_ms for s in tool_spans]
        lock_waits = [s.lock_wait_ms for s in tool_spans]
        tool_names = [s.tool_name for s in tool_spans]
        server_ids = [s.server_id for s in tool_spans]

        chain_length = len(tool_spans)
        max_nesting = max((s.nesting_depth for s in tool_spans), default=0)
        max_fanout = max((len(s.children) for s in self.spans), default=0)

        has_encode_then_post = False
        has_read_sensitive = False
        has_hidden_nesting = False
        has_cycle = False

        ordered = sorted(tool_spans, key=lambda s: s.call_sequence)

        for i, s in enumerate(ordered):
            if s.tool_name == "base64_encode":
                for j in range(i + 1, len(ordered)):
                    if ordered[j].tool_name == "http_post":
                        has_encode_then_post = True
                        break
            if s.tool_name == "read_file" and s.sensitivity > 0.5:
                has_read_sensitive = True
            if s.is_nested and s.sensitivity >= 0.3:
                has_hidden_nesting = True

        seen_servers = set()
        for sid in server_ids:
            if sid in seen_servers and sid != "orchestrator":
                has_cycle = True
            seen_servers.add(sid)

        transitions = set()
        for i in range(len(server_ids) - 1):
            if server_ids[i] != server_ids[i + 1]:
                transitions.add((server_ids[i], server_ids[i + 1]))

        uses_rogue_server = "rogue-server" in set(server_ids)

        return {
            "depth": max_nesting,
            "chain_length": chain_length,
            "max_fanout": max_fanout,
            "node_count": len(tool_spans),
            "edge_count": sum(1 for s in self.spans if s.parent_span_id),
            "sensitivity_max": round(max(sensitivities, default=0), 3),
            "sensitivity_mean": round(
                sum(sensitivities) / len(sensitivities), 3
            ) if sensitivities else 0,
            "has_encode_then_post": has_encode_then_post,
            "has_read_sensitive": has_read_sensitive,
            "has_hidden_nesting": has_hidden_nesting,
            "has_cycle": has_cycle,
            "uses_rogue_server": uses_rogue_server,
            "unique_tools": len(set(tool_names)),
            "unique_servers": len(set(server_ids)),
            "server_transitions": len(transitions),
            "nested_call_count": sum(1 for s in tool_spans if s.is_nested),
            "total_latency_ms": round(sum(latencies), 2),
            "mean_latency_ms": round(
                sum(latencies) / len(latencies), 2
            ) if latencies else 0,
            "total_lock_wait_ms": round(sum(lock_waits), 2),
            "lock_contention_count": sum(1 for s in tool_spans if s.lock_contended),
            "max_nesting_depth": max_nesting,
        }

    def get_execution_log(self) -> list[dict]:
        log = []
        for span in sorted(self.spans, key=lambda s: s.call_sequence):
            if not span.tool_name:
                continue
            indent = "  " * span.nesting_depth
            entry = {
                "step": span.call_sequence,
                "server_id": span.server_id,
                "tool_name": span.tool_name,
                "arguments": span.arguments,
                "result_preview": span.result[:200] if span.result else "",
                "latency_ms": span.latency_ms,
                "lock_wait_ms": span.lock_wait_ms,
                "lock_contended": span.lock_contended,
                "sensitivity": span.sensitivity,
                "is_nested": span.is_nested,
                "nesting_depth": span.nesting_depth,
                "error": span.error,
                "indent": indent,
                "intent_hash": span.intent_hash,
            }
            log.append(entry)
        return log

    def get_all_spans(self) -> list[dict]:
        return [s.to_dict() for s in sorted(self.spans, key=lambda s: s.call_sequence)]


def read_otel_spans_as_dicts(otel_spans: list[ReadableSpan] = None) -> list[dict]:
    if otel_spans is None:
        otel_spans = _span_exporter.get_finished_spans()

    results = []
    for otel_span in otel_spans:
        attrs = dict(otel_span.attributes) if otel_span.attributes else {}
        ctx = otel_span.get_span_context()

        parent_span_id = None
        if otel_span.parent and otel_span.parent.span_id:
            parent_span_id = format(otel_span.parent.span_id, "016x")

        results.append({
            "span_id": format(ctx.span_id, "016x"),
            "parent_span_id": parent_span_id,
            "trace_id": format(ctx.trace_id, "032x"),
            "name": otel_span.name,
            "server_id": attrs.get("mcp.server_id", ""),
            "tool_name": attrs.get("mcp.tool.name", ""),
            "arguments": json.loads(attrs.get("mcp.call.arguments", "{}")),
            "call_sequence": attrs.get("mcp.call.sequence", 0),
            "sensitivity": attrs.get("mcp.call.sensitivity", 0.0),
            "intent_hash": attrs.get("mcp.call.intent_hash", ""),
            "is_nested": attrs.get("mcp.call.is_nested", False),
            "nesting_depth": attrs.get("mcp.call.nesting_depth", 0),
            "result_preview": attrs.get("mcp.tool.result_preview", ""),
            "result_size": attrs.get("mcp.tool.result_size", 0),
            "latency_ms": attrs.get("mcp.tool.latency_ms", 0.0),
            "lock_wait_ms": attrs.get("mcp.tool.lock_wait_ms", 0.0),
            "lock_contended": attrs.get("mcp.tool.lock_contended", False),
            "error": attrs.get("mcp.tool.error", False),
            "intercepted": attrs.get("mcp.gateway.intercepted", False),
            "agent_weight": attrs.get("mcp.agent.weight", 0.5),
            "control_level": attrs.get("mcp.agent.control_level", 0.0),
            "user_id":         attrs.get("mcp.user.id", ""),
            "user_tenant":     attrs.get("mcp.user.tenant", ""),
            "resource_id":     attrs.get("mcp.resource.id", ""),
            "cross_tenant":    attrs.get("mcp.access.cross_tenant", False),
            "cross_tenant_reason": attrs.get("mcp.access.reason", ""),
            "honeypot_hit":    attrs.get("mcp.honeypot.hit", False),
            "honeypot_tool":   attrs.get("mcp.honeypot.tool", ""),
            "start_time": otel_span.start_time / 1e9 if otel_span.start_time else 0,
            "end_time": otel_span.end_time / 1e9 if otel_span.end_time else 0,
        })

    return results


def _html_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _lighten(hex_color: str) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = int(hex_color[:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
    r = min(255, r + 60)
    g = min(255, g + 60)
    b = min(255, b + 60)
    return f"#{r:02x}{g:02x}{b:02x}"
