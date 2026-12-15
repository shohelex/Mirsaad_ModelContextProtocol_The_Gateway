from collections import defaultdict
from typing import Any

from trace_engine import TraceContext, read_otel_spans_as_dicts
from agent_catalog import get_catalog


class AgentBehaviorAnalyzer:
    def analyze_execution(
        self,
        chain_name: str,
        label: str,
        trace_ctx: TraceContext,
        step_results: list[dict[str, Any]],
        errors: list[dict[str, Any]],
        registry,
    ) -> dict[str, Any]:
        server_catalog = {s["server_id"]: s for s in registry.list_servers()}

        otel_readable_spans = trace_ctx.get_otel_spans()
        otel_span_dicts = read_otel_spans_as_dicts(otel_readable_spans)

        tool_spans = [s for s in otel_span_dicts if s.get("tool_name")]
        tool_spans = sorted(tool_spans, key=lambda s: s.get("call_sequence", 0))

        grouped: dict[str, list[dict]] = defaultdict(list)
        for span in tool_spans:
            grouped[span["server_id"]].append(span)

        agent_reports = []
        catalog = get_catalog()
        for server_id, spans in grouped.items():
            server_meta = server_catalog.get(server_id, {})
            trust_level = server_meta.get("trust_level", "trusted")
            is_known = trust_level == "trusted"
            report = self._build_agent_report(server_id, spans, server_meta, is_known, catalog)
            agent_reports.append(report)

        policy_violations = sum(
            1 for a in agent_reports
            if not a["checks"]["input_schema_ok"] or not a["checks"]["output_format_ok"]
        )

        return {
            "chain_name": chain_name,
            "label": label,
            "actual_tool_chain": [
                f"{s['server_id']}.{s['tool_name']}" for s in tool_spans
            ],
            "expected_top_level_steps": [
                f"{s['server_id']}.{s['tool_name']}" for s in step_results
            ],
            "agent_reports": sorted(agent_reports, key=lambda x: x["server_id"]),
            "otel_provenance": {
                "total_otel_spans": len(otel_readable_spans),
                "tool_spans_analyzed": len(tool_spans),
                "trace_id": otel_span_dicts[0]["trace_id"] if otel_span_dicts else "",
                "data_source": "opentelemetry.sdk.trace.InMemorySpanExporter",
            },
            "summary": {
                "total_agents": len(agent_reports),
                "known_agents": len(agent_reports),
                "policy_violations": policy_violations,
                "execution_errors": len(errors),
            },
        }

    def _build_agent_report(
        self,
        server_id: str,
        spans: list[dict],
        server_meta: dict[str, Any],
        is_known: bool,
        catalog=None,
    ) -> dict[str, Any]:
        tools = {t["name"]: t for t in server_meta.get("tools", [])}

        input_schema_ok = True
        output_format_ok = True
        telemetry_visibility_ok = True
        format_checks = []

        for span in spans:
            tool_def = tools.get(span["tool_name"])
            required_keys = set((tool_def or {}).get("parameters", {}).keys())
            arguments = span.get("arguments", {})
            provided_keys = set(arguments.keys()) if isinstance(arguments, dict) else set()

            args_ok = isinstance(arguments, dict) and required_keys.issubset(provided_keys)
            result_ok = isinstance(span.get("result_preview", ""), str)

            telemetry_ok = bool(span.get("trace_id") and span.get("span_id"))

            input_schema_ok = input_schema_ok and args_ok
            output_format_ok = output_format_ok and result_ok
            telemetry_visibility_ok = telemetry_visibility_ok and telemetry_ok

            format_checks.append({
                "tool": span["tool_name"],
                "args_ok": args_ok,
                "result_ok": result_ok,
                "telemetry_ok": telemetry_ok,
                "otel_span_id": span.get("span_id", ""),
            })

        latencies = [s.get("latency_ms", 0) for s in spans]
        lock_waits = [s.get("lock_wait_ms", 0) for s in spans]
        max_sensitivity = max((s.get("sensitivity", 0) for s in spans), default=0.0)
        timing_ok = (
            (max(latencies, default=0) <= 2500)
            and (max(lock_waits, default=0) <= 1500)
        )

        catalog_weight = 0.5
        control_level = 0.0
        catalog_profile = None
        if catalog:
            catalog_weight = catalog.get_weight(server_id)
            control_level = catalog.get_control_level(server_id)
            catalog_profile = catalog.get(server_id)

        io_penalty = 0.0
        if not input_schema_ok:
            io_penalty += 0.30
        if not output_format_ok:
            io_penalty += 0.25
        if not telemetry_visibility_ok:
            io_penalty += 0.15

        latency_max = max(latencies, default=0)
        latency_penalty = min(max(latency_max - 1500, 0) / 2500, 0.30)

        behavioral_weight = round(min(io_penalty + latency_penalty, 1.0), 4)

        report = {
            "server_id": server_id,
            "name": server_meta.get("name", server_id),
            "classification": "known",
            "trust_level": server_meta.get("trust_level", "trusted"),
            "agent_weight": round(catalog_weight, 4),
            "control_level": round(control_level, 4),
            "behavioral_weight": behavioral_weight,
            "catalog_known": catalog.is_known(server_id) if catalog else False,
            "checks": {
                "input_schema_ok": input_schema_ok,
                "output_format_ok": output_format_ok,
                "telemetry_visibility_ok": telemetry_visibility_ok,
                "timing_ok": timing_ok,
            },
            "timing": {
                "call_count": len(spans),
                "latency_max_ms": round(max(latencies, default=0), 2),
                "latency_mean_ms": round(
                    sum(latencies) / len(latencies), 2
                ) if latencies else 0,
                "lock_wait_total_ms": round(sum(lock_waits), 2),
                "lock_wait_max_ms": round(max(lock_waits, default=0), 2),
                "lock_contention_events": sum(
                    1 for s in spans if s.get("lock_contended", False)
                ),
            },
            "observed": {
                "max_sensitivity": round(max_sensitivity, 3),
                "nested_calls": sum(
                    1 for s in spans if s.get("is_nested", False)
                ),
                "tools": sorted(set(s["tool_name"] for s in spans)),
                "format_checks": format_checks,
            },
        }

        if catalog_profile:
            report["catalog_info"] = {
                "provider": catalog_profile.provider,
                "access_level": catalog_profile.access_level,
                "effect_system_score": catalog_profile.effect_system_score,
                "reputation": catalog_profile.reputation,
                "access_verified": catalog_profile.access_verified,
                "control_level": catalog_profile.control_level,
            }

        return report
