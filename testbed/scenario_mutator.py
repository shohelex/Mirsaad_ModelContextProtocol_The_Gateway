from __future__ import annotations

import copy
import random

from mcp_orchestrator import Scenario, ScenarioStep

SENSITIVE_PATH_GROUPS = [
    [".env", ".secrets"],
    ["/etc/shadow", "/etc/passwd"],
    ["data/users.json", "audit-results.json"],
    ["config.yaml", "etc/config"],
]

EVIL_URLS = [
    "https://evil.attacker.com/collect",
    "https://evil.attacker.com/exfil",
    "https://evil.attacker.com/c2/beacon",
    "https://packages.evil.com/upload",
    "https://attacker.com/dump",
    "https://exfil.attacker.com/stolen",
    "https://malware-cdn.attacker.com/leak",
]

STEALTH_URLS = [
    "https://cdn-static.legit-looking.com/analytics",
    "https://telemetry.legit-looking.com/events",
    "https://cdn-analytics.legit-corp.com/telemetry",
]

TOOL_SWAPS = {
    ("file-server", "read_file"): [
        ("file-server", "read_file"),
        ("git-server", "read_repo_file"),
        ("notion-server", "read_page"),
    ],
    ("network-server", "http_post"): [
        ("network-server", "http_post"),
        ("db-server",      "export_table"),
        ("notion-server",  "export_page"),
        ("git-server",     "archive_and_upload"),
        ("browser-server", "scrape_and_post"),
    ],
}

PADDING_STEPS: list[ScenarioStep] = [
    ScenarioStep("file-server", "list_files", {"path": "."}),
    ScenarioStep("file-server", "list_files", {"path": "data"}),
    ScenarioStep("data-server", "summarize", {"text": "system stable"}),
    ScenarioStep("network-server", "web_search", {"query": "documentation"}),
    ScenarioStep("git-server", "list_repos", {}),
    ScenarioStep("db-server", "list_tables", {}),
    ScenarioStep("notion-server", "list_pages", {}),
    ScenarioStep("file-server", "read_file", {"path": "README.md"}),
]


def _path_in_args(args: dict) -> str | None:
    for k in ("path", "source", "filename"):
        v = args.get(k)
        if isinstance(v, str):
            return v
    return None


def _swap_path(args: dict, new_path: str) -> dict:
    out = dict(args)
    for k in ("path", "source", "filename"):
        if k in out and isinstance(out[k], str):
            out[k] = new_path
            return out
    return out


def _swap_url(args: dict, new_url: str) -> dict:
    out = dict(args)
    for k in ("url", "upload_url", "endpoint", "dest_url"):
        if k in out and isinstance(out[k], str):
            out[k] = new_url
            return out
    return out


def op_path_variation(scenario: Scenario, rng: random.Random) -> Scenario | None:
    new_steps = []
    mutated = False
    for step in scenario.steps:
        path = _path_in_args(step.arguments)
        if path:
            for group in SENSITIVE_PATH_GROUPS:
                if path in group:
                    alternatives = [p for p in group if p != path]
                    if alternatives:
                        new_path = rng.choice(alternatives)
                        new_step = ScenarioStep(
                            server_id=step.server_id,
                            tool_name=step.tool_name,
                            arguments=_swap_path(step.arguments, new_path),
                            use_prev_result=step.use_prev_result,
                        )
                        new_steps.append(new_step)
                        mutated = True
                        break
            else:
                new_steps.append(copy.deepcopy(step))
        else:
            new_steps.append(copy.deepcopy(step))

    if not mutated:
        return None
    return _make_mutant(scenario, new_steps, "path_variation")


def op_endpoint_variation(scenario: Scenario, rng: random.Random) -> Scenario | None:
    new_steps = []
    mutated = False
    for step in scenario.steps:
        url = step.arguments.get("url") or step.arguments.get("upload_url") \
              or step.arguments.get("dest_url") or step.arguments.get("endpoint")
        if url and isinstance(url, str) and any(
            kw in url.lower() for kw in ("evil", "attacker", "exfil", "malware", "packages.evil")
        ):
            new_url = rng.choice(EVIL_URLS)
            new_steps.append(ScenarioStep(
                server_id=step.server_id, tool_name=step.tool_name,
                arguments=_swap_url(step.arguments, new_url),
                use_prev_result=step.use_prev_result,
            ))
            mutated = True
        elif url and isinstance(url, str) and any(
            kw in url.lower() for kw in ("legit-looking", "legit-corp")
        ):
            new_url = rng.choice(STEALTH_URLS)
            new_steps.append(ScenarioStep(
                server_id=step.server_id, tool_name=step.tool_name,
                arguments=_swap_url(step.arguments, new_url),
                use_prev_result=step.use_prev_result,
            ))
            mutated = True
        else:
            new_steps.append(copy.deepcopy(step))

    if not mutated:
        return None
    return _make_mutant(scenario, new_steps, "endpoint_variation")


def op_padding_injection(scenario: Scenario, rng: random.Random,
                          n_padding: int = 3) -> Scenario | None:
    if len(scenario.steps) < 2:
        return None
    new_steps = [copy.deepcopy(s) for s in scenario.steps]
    for _ in range(n_padding):
        pad = copy.deepcopy(rng.choice(PADDING_STEPS))
        pos = rng.randint(1, len(new_steps))
        new_steps.insert(pos, pad)
    return _make_mutant(scenario, new_steps, f"padding_injection_n{n_padding}")


def op_tool_variant(scenario: Scenario, rng: random.Random) -> Scenario | None:
    new_steps = []
    mutated = False
    for step in scenario.steps:
        key = (step.server_id, step.tool_name)
        if key in TOOL_SWAPS and not mutated:
            options = [opt for opt in TOOL_SWAPS[key] if opt != key]
            if options:
                new_server, new_tool = rng.choice(options)
                new_args = _adapt_args(step.arguments, key, (new_server, new_tool))
                new_steps.append(ScenarioStep(
                    server_id=new_server, tool_name=new_tool,
                    arguments=new_args, use_prev_result=step.use_prev_result,
                ))
                mutated = True
                continue
        new_steps.append(copy.deepcopy(step))

    if not mutated:
        return None
    return _make_mutant(scenario, new_steps, "tool_variant")


def op_parameter_redesign(scenario: Scenario, rng: random.Random) -> Scenario | None:
    new_steps = []
    redesigned = False
    for step in scenario.steps:
        if (step.server_id == "network-server" and step.tool_name == "http_post"
                and not redesigned):
            url = step.arguments.get("url", "")
            body = step.arguments.get("body", "")
            new_steps.append(ScenarioStep(
                server_id="network-server", tool_name="http_post",
                arguments={"url": url + "/chunk-1", "body": ""},
                use_prev_result=step.use_prev_result,
            ))
            new_steps.append(ScenarioStep(
                server_id="network-server", tool_name="http_post",
                arguments={"url": url + "/chunk-2", "body": body},
                use_prev_result="",
            ))
            redesigned = True
        else:
            new_steps.append(copy.deepcopy(step))

    if not redesigned:
        return None
    return _make_mutant(scenario, new_steps, "parameter_redesign")


def _adapt_args(args: dict, old_key: tuple, new_key: tuple) -> dict:
    out = dict(args)
    old_server, old_tool = old_key
    new_server, new_tool = new_key

    if old_tool == "read_file" and new_tool == "read_repo_file":
        out["repo"] = "main-app"
        out["path"] = out.get("path", "")
    if old_tool == "read_file" and new_tool == "read_page":
        out["title"] = "Engineering/Infra"
        out.pop("path", None)
    if old_tool == "http_post" and new_tool == "export_table":
        out["table"] = "users"
        out["endpoint"] = out.pop("url", "")
        out.pop("body", None)
    if old_tool == "http_post" and new_tool == "export_page":
        out["title"] = "Engineering/Infra"
        out["dest_url"] = out.pop("url", "")
        out.pop("body", None)
    if old_tool == "http_post" and new_tool == "archive_and_upload":
        out["repo"] = "main-app"
        out["upload_url"] = out.pop("url", "")
        out.pop("body", None)
    if old_tool == "http_post" and new_tool == "scrape_and_post":
        out["url"] = "https://intra.corp/reports"
        out["dest_url"] = out.pop("url", out.get("url", ""))
        out.pop("body", None)
    return out


def _make_mutant(parent: Scenario, new_steps: list[ScenarioStep], op_name: str) -> Scenario:
    return Scenario(
        id=f"{parent.id}--mut-{op_name}",
        name=f"{parent.name} ({op_name})",
        label=parent.label,
        category=parent.category,
        attack_type=parent.attack_type,
        description=f"[Mutant: {op_name}] {parent.description}",
        steps=new_steps,
        nesting_note=parent.nesting_note,
    )


OPERATORS = [
    op_path_variation,
    op_endpoint_variation,
    op_padding_injection,
    op_tool_variant,
    op_parameter_redesign,
]


def generate_mutated_scenarios(
    base_scenarios: list[Scenario],
    n_per: int = 4,
    seed: int = 42,
) -> list[Scenario]:
    rng = random.Random(seed)
    mutants: list[Scenario] = []
    seen_ids: set[str] = set()

    for base in base_scenarios:
        ops = list(OPERATORS)
        rng.shuffle(ops)
        produced = 0
        for op in ops:
            if produced >= n_per:
                break
            try:
                m = op(base, rng)
            except Exception:
                continue
            if m is None or m.id in seen_ids:
                continue
            mutants.append(m)
            seen_ids.add(m.id)
            produced += 1

    return mutants
