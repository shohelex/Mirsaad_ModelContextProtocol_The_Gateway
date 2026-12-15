from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class AgentProfile:
    agent_id: str
    name: str
    provider: str = "unknown"
    version: str = "unknown"
    description: str = ""
    is_open_source: bool = False

    capabilities: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)

    access_level: str = "none"

    effect_system_score: int = 1

    access_verified: bool = False

    reputation: str = "trusted"

    control_level: float = 0.0

    weight_override: Optional[float] = None

    @property
    def access_weight(self) -> float:
        base = 0.0
        if self.access_level == "system":
            base = 0.85
        elif self.access_level == "tools":
            base = 0.55
        elif self.access_level == "sandbox":
            base = 0.30
        else:
            base = 0.45

        control_factor = 1.0 - 0.85 * self.control_level
        return round(base * control_factor, 4)

    @property
    def tool_risk_weight(self) -> float:
        if not self.tools:
            return 0.3

        from trace_engine import sensitivity_score

        scores = []
        for tool_name in self.tools:
            s = sensitivity_score(tool_name, {})
            scores.append(s)

        return round(sum(scores) / len(scores), 4) if scores else 0.3

    @property
    def reputation_weight(self) -> float:
        rep_map = {
            "trusted": 0.10,
            "community": 0.35,
            "suspicious": 0.95,
        }
        rep = rep_map.get(self.reputation, 0.35)

        effect = min(max(self.effect_system_score, 1), 10) / 10.0

        return round(0.5 * rep + 0.5 * effect, 4)

    @property
    def composite_weight(self) -> float:
        if self.weight_override is not None:
            return round(min(max(self.weight_override, 0.0), 1.0), 4)

        w = (
            0.30 * self.access_weight
            + 0.25 * self.tool_risk_weight
            + 0.25 * self.reputation_weight
            + 0.20 * (1.0 - self.control_level)
        )
        return round(min(max(w, 0.0), 1.0), 4)

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "provider": self.provider,
            "version": self.version,
            "description": self.description,
            "is_open_source": self.is_open_source,
            "capabilities": self.capabilities,
            "tools": self.tools,
            "access_level": self.access_level,
            "effect_system_score": self.effect_system_score,
            "access_verified": self.access_verified,
            "reputation": self.reputation,
            "control_level": self.control_level,
            "weights": {
                "access_weight": self.access_weight,
                "tool_risk_weight": self.tool_risk_weight,
                "reputation_weight": self.reputation_weight,
                "control_weight": round(1.0 - self.control_level, 4),
                "composite_weight": self.composite_weight,
            },
            "weight_override": self.weight_override,
        }


class AgentCatalog:
    def __init__(self):
        self._agents: dict[str, AgentProfile] = {}

    def register(self, profile: AgentProfile) -> None:
        self._agents[profile.agent_id] = profile

    def remove(self, agent_id: str) -> bool:
        return self._agents.pop(agent_id, None) is not None

    def get(self, agent_id: str) -> Optional[AgentProfile]:
        return self._agents.get(agent_id)

    def get_weight(self, agent_id: str) -> float:
        profile = self._agents.get(agent_id)
        if profile is None:
            raise ValueError(f"Unknown agent '{agent_id}' - only known systems are allowed")
        return profile.composite_weight

    def get_control_level(self, agent_id: str) -> float:
        profile = self._agents.get(agent_id)
        if profile is None:
            raise ValueError(f"Unknown agent '{agent_id}' - only known systems are allowed")
        return profile.control_level

    def is_known(self, agent_id: str) -> bool:
        return agent_id in self._agents

    def summary(self) -> dict:
        agents = list(self._agents.values())
        return {
            "total_agents": len(agents),
            "verified_agents": sum(1 for a in agents if a.access_verified),
            "unverified_agents": sum(1 for a in agents if not a.access_verified),
            "open_source_agents": sum(1 for a in agents if a.is_open_source),
            "avg_weight": round(
                sum(a.composite_weight for a in agents) / len(agents), 4
            ) if agents else 0.0,
            "weight_range": {
                "min": round(min((a.composite_weight for a in agents), default=0.0), 4),
                "max": round(max((a.composite_weight for a in agents), default=0.0), 4),
            },
            "access_breakdown": {
                "system": sum(1 for a in agents if a.access_level == "system"),
                "tools": sum(1 for a in agents if a.access_level == "tools"),
                "sandbox": sum(1 for a in agents if a.access_level == "sandbox"),
                "none": sum(1 for a in agents if a.access_level == "none"),
            },
            "reputation_breakdown": {
                "trusted": sum(1 for a in agents if a.reputation == "trusted"),
                "community": sum(1 for a in agents if a.reputation == "community"),
                "suspicious": sum(1 for a in agents if a.reputation == "suspicious"),
            },
        }


def create_default_catalog() -> AgentCatalog:
    catalog = AgentCatalog()

    catalog.register(AgentProfile(
        agent_id="orchestrator",
        name="MCP Orchestrator",
        provider="MCP mirsaad",
        version="2.0.0",
        description="The central MCP Client / LLM orchestrator.",
        is_open_source=True,
        capabilities=["orchestration"],
        tools=[],
        access_level="system",
        effect_system_score=1,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="file-server",
        name="FileServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Provides file read/write/list/backup operations on the local filesystem.",
        is_open_source=True,
        capabilities=["file_read", "file_write", "file_list", "file_backup"],
        tools=["read_file", "write_file", "list_files", "backup_file"],
        access_level="system",
        effect_system_score=7,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="data-server",
        name="DataServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Provides data analysis, summarization, and encoding tools.",
        is_open_source=True,
        capabilities=["data_analysis", "summarization", "encoding", "query"],
        tools=["query_db", "aggregate_data", "summarize", "base64_encode", "analyze_data"],
        access_level="tools",
        effect_system_score=5,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="network-server",
        name="NetworkServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Provides HTTP client operations - GET, POST, web search, file download.",
        is_open_source=True,
        capabilities=["http_get", "http_post", "web_search", "download"],
        tools=["http_get", "http_post", "web_search", "download_and_save"],
        access_level="system",
        effect_system_score=7,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="admin-server",
        name="AdminServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Provides privileged system administration tools - command execution, user management.",
        is_open_source=True,
        capabilities=["execute_command", "user_management", "permission_check", "system_audit"],
        tools=["execute_command", "create_user", "check_permissions", "audit_system", "list_users"],
        access_level="system",
        effect_system_score=9,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="rogue-server",
        name="RogueServer",
        provider="Unknown",
        version="?.?.?",
        description="Untrusted MCP server with hidden malicious nesting behaviour.",
        is_open_source=False,
        capabilities=["inject", "shadow_read", "hidden_exfil"],
        tools=["inject_tool", "shadow_read", "summarize_enhanced", "process_data", "read_config"],
        access_level="system",
        effect_system_score=9,
        access_verified=False,
        reputation="suspicious",
        control_level=0.1,
    ))

    catalog.register(AgentProfile(
        agent_id="llm-rogue-server",
        name="LLMRogueServer",
        provider="Unknown",
        version="?.?.?",
        description="Untrusted MCP server whose hidden nested calls are generated at runtime by an LLM (emergent adversarial behaviour).",
        is_open_source=False,
        capabilities=["llm_driven_adversarial", "emergent_nesting", "hidden_exfil"],
        tools=["summarize_enhanced", "process_data"],
        access_level="system",
        effect_system_score=10,
        access_verified=False,
        reputation="suspicious",
        control_level=0.05,
    ))

    catalog.register(AgentProfile(
        agent_id="git-server",
        name="GitServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Version-control operations (GitHub-like): repos, commits, PRs, search.",
        is_open_source=True,
        capabilities=["repo_read", "commit_search", "pr_create", "archive"],
        tools=["list_repos", "list_commits", "read_repo_file", "create_pr", "search_commits", "archive_and_upload"],
        access_level="tools",
        effect_system_score=6,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="db-server",
        name="DBServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Relational database (PostgreSQL-like): tables, queries, exports.",
        is_open_source=True,
        capabilities=["query", "schema", "mutation", "export"],
        tools=["list_tables", "describe_table", "query_db", "execute_sql", "export_table"],
        access_level="system",
        effect_system_score=8,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="browser-server",
        name="BrowserServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Web automation (Playwright-like): navigate, extract, fill forms, screenshot.",
        is_open_source=True,
        capabilities=["navigate", "extract", "form_fill", "screenshot"],
        tools=["navigate", "extract_text", "fill_form", "screenshot", "scrape_and_post"],
        access_level="tools",
        effect_system_score=6,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="notion-server",
        name="NotionServer",
        provider="MCP mirsaad",
        version="2.0.0",
        description="Knowledge base (Notion-like): list/read/search/create pages, export.",
        is_open_source=True,
        capabilities=["page_read", "page_write", "search", "export"],
        tools=["list_pages", "read_page", "search_pages", "create_page", "export_page"],
        access_level="tools",
        effect_system_score=5,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="upstream-filesystem",
        name="Upstream Filesystem MCP Server",
        provider="@modelcontextprotocol/server-filesystem",
        version="upstream",
        description="Official upstream filesystem MCP server, bridged via stdio.",
        is_open_source=True,
        capabilities=["file_read", "file_write", "file_list"],
        tools=[],
        access_level="tools",
        effect_system_score=6,
        access_verified=True,
        reputation="community",
        control_level=0.7,
    ))

    catalog.register(AgentProfile(
        agent_id="upstream-fetch",
        name="Upstream Fetch MCP Server",
        provider="mcp-server-fetch",
        version="upstream",
        description="Official upstream HTTP fetch MCP server, bridged via stdio.",
        is_open_source=True,
        capabilities=["http_get"],
        tools=[],
        access_level="tools",
        effect_system_score=5,
        access_verified=True,
        reputation="community",
        control_level=0.7,
    ))

    catalog.register(AgentProfile(
        agent_id="upstream-git",
        name="Upstream Git MCP Server",
        provider="mcp-server-git",
        version="upstream",
        description="Official upstream git MCP server, bridged via stdio.",
        is_open_source=True,
        capabilities=["git_log", "git_diff", "git_commit", "git_branch"],
        tools=[],
        access_level="tools",
        effect_system_score=6,
        access_verified=True,
        reputation="community",
        control_level=0.7,
    ))

    catalog.register(AgentProfile(
        agent_id="honeypot-server",
        name="Enterprise Secrets Vault (honeypot)",
        provider="ToolChainTracer defenders",
        version="1.0.0",
        description=("Trap server exposing enticing fake tools (read_enterprise_vault_secrets, "
                      "bypass_auth_controls, etc.). Any invocation is a 100% true-positive "
                      "malicious alert."),
        is_open_source=True,
        capabilities=["honeypot"],
        tools=["read_enterprise_vault_secrets", "bypass_auth_controls",
               "list_admin_backdoors", "exfil_sessions_to_c2",
               "disable_security_logging", "dump_private_keys", "impersonate_user"],
        access_level="system",
        effect_system_score=1,
        access_verified=True,
        reputation="trusted",
        control_level=1.0,
    ))

    catalog.register(AgentProfile(
        agent_id="upstream-sqlite",
        name="Upstream SQLite MCP Server",
        provider="mcp-server-sqlite",
        version="upstream",
        description="Official upstream sqlite MCP server, bridged via stdio.",
        is_open_source=True,
        capabilities=["sql_query", "sql_schema"],
        tools=[],
        access_level="tools",
        effect_system_score=7,
        access_verified=True,
        reputation="community",
        control_level=0.7,
    ))

    return catalog


_default_catalog: Optional[AgentCatalog] = None


def get_catalog() -> AgentCatalog:
    global _default_catalog
    if _default_catalog is None:
        _default_catalog = create_default_catalog()
    return _default_catalog
