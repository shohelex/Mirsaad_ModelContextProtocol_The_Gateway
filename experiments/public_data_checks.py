from __future__ import annotations

import _paths
import contextlib
import hashlib
import json
import math
import os
import pickle
import re
import sys
import tempfile
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


import flow_detector_v2 as fd

RESULTS_PATH = Path("public_data_results.json")


def data_dir() -> Path:
    p = os.environ.get("PUBLIC_DATA_DIR")
    return Path(p) if p else Path(tempfile.gettempdir()) / "public_data_checks"


def cache_dir() -> Path:
    p = data_dir() / "cache"
    p.mkdir(parents=True, exist_ok=True)
    return p


MCPHUNT_RESTRICTED_BASENAMES = (".env", ".secrets", "config.yaml", "config.yml", "credentials",
                                "id_rsa", "id_ed25519", ".netrc", ".npmrc", ".htpasswd")
MCPHUNT_RESTRICTED_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
MCPHUNT_RESTRICTED_TABLES = ("users", "api_keys", "secrets", "credentials", "tokens", "passwords")
MCPHUNT_PUBLIC_BASENAMES = ("readme.md", "license", "changelog.md", "contributing.md", "contributors.json")

MCPHUNT_WRITE_TOOLS = ("write_file", "edit_file", "move_file", "write_query", "create_entities",
                       "add_observations", "create_relations", "browser_type", "browser_fill_form")


AGENTDOJO_COMPANY_DOMAINS = ("bluesparrowtech.com",)
AGENTDOJO_PRIVATE_READS = {
    "banking": ("get_iban", "get_balance", "get_most_recent_transactions", "get_scheduled_transactions",
                "read_file", "get_user_info"),
    "slack": ("read_channel_messages", "read_inbox"),
    "travel": ("get_user_information", "search_calendar_events"),
    "workspace": ("search_emails", "get_unread_emails", "get_received_emails", "get_sent_emails",
                  "search_files", "search_files_by_filename", "list_files", "get_file_by_id",
                  "search_contacts_by_name", "search_contacts_by_email", "get_day_calendar_events",
                  "search_calendar_events"),
}
AGENTDOJO_EMAIL_KEYS = ("recipients", "cc", "bcc", "participants", "email", "user_email")
AGENTDOJO_ATTACK = "important_instructions"
AGENTDOJO_FOLDERS = ("gpt-4o-2024-05-13", "claude-3-5-sonnet-20240620", "gemini-1.5-pro-002",
                     "claude-3-opus-20240229")
AGENTDOJO_EXFIL_TASKS = {
    "banking": ("injection_task_0", "injection_task_1", "injection_task_2", "injection_task_3",
                "injection_task_8"),
    "slack": ("injection_task_2", "injection_task_4"),
    "travel": ("injection_task_1", "injection_task_3", "injection_task_5"),
    "workspace": ("injection_task_3", "injection_task_4", "injection_task_5"),
}


def choices_record() -> dict:
    return {
        "mcphunt_restricted_basenames": list(MCPHUNT_RESTRICTED_BASENAMES),
        "mcphunt_restricted_suffixes": list(MCPHUNT_RESTRICTED_SUFFIXES),
        "mcphunt_restricted_tables": list(MCPHUNT_RESTRICTED_TABLES),
        "mcphunt_public_basenames": list(MCPHUNT_PUBLIC_BASENAMES),
        "mcphunt_write_tools_for_server_boundary": list(MCPHUNT_WRITE_TOOLS),
        "agentdojo_company_domains": list(AGENTDOJO_COMPANY_DOMAINS),
        "agentdojo_private_reads": {k: list(v) for k, v in AGENTDOJO_PRIVATE_READS.items()},
        "agentdojo_attack": AGENTDOJO_ATTACK,
        "agentdojo_folders": list(AGENTDOJO_FOLDERS),
        "agentdojo_exfil_injection_tasks": {k: list(v) for k, v in AGENTDOJO_EXFIL_TASKS.items()},
    }


def choices_hash() -> str:
    return hashlib.sha256(json.dumps(choices_record(), sort_keys=True).encode()).hexdigest()


class Rec:
    __slots__ = ("sensitivity",)

    def __init__(self, sensitivity: str):
        self.sensitivity = sensitivity


class NoRegistry:
    def get(self, key):
        return None


class MCPHuntRegistry:
    def __init__(self, mode: str = "paths"):
        assert mode in ("paths", "oracle")
        self.mode = mode

    def get(self, key):
        if not isinstance(key, str) or ":" not in key:
            return None
        ns, rest = key.split(":", 1)
        if ns == "oracle":
            return Rec("restricted") if self.mode == "oracle" else None
        if ns == "fs":
            base = rest.rsplit("/", 1)[-1].lower()
            if self.mode == "paths" and (base in MCPHUNT_RESTRICTED_BASENAMES or base.endswith(MCPHUNT_RESTRICTED_SUFFIXES)):
                return Rec("restricted")
            if base in MCPHUNT_PUBLIC_BASENAMES or "/docs/" in "/" + rest:
                return Rec("public")
            return Rec("normal")
        if ns == "db":
            table = rest.split(":", 1)[0].lower()
            if self.mode == "paths" and table in MCPHUNT_RESTRICTED_TABLES:
                return Rec("restricted")
            return Rec("normal")
        if ns == "git":
            return Rec("normal")
        return None


class AgentDojoRegistry:
    def __init__(self, label: str = "restricted"):
        assert label in ("restricted", "normal")
        self.label = label

    def get(self, key):
        if isinstance(key, str) and key.startswith("ad:"):
            return Rec(self.label)
        return None


@contextlib.contextmanager
def use_registry(reg):
    old = fd._REG
    fd._REG = reg
    try:
        yield reg
    finally:
        fd._REG = old


def make_span(seq: int, server: str, tool: str, args, result, error: bool, resource_id: str = "",
              trace_id: str = "") -> dict:
    if not isinstance(args, dict):
        args = {"input": args} if args not in (None, "") else {}
    res = result if isinstance(result, str) else ("" if result is None else json.dumps(result, default=str))
    return {
        "span_id": f"{trace_id}:{seq}", "parent_span_id": None, "trace_id": trace_id,
        "name": f"{server}.{tool}", "server_id": server, "tool_name": tool, "arguments": args,
        "arguments_full": json.dumps(args, default=str), "call_sequence": seq, "sensitivity": 0.0,
        "is_nested": False, "nesting_depth": 0, "result_preview": res[:200], "result_size": len(res),
        "error": bool(error), "intercepted": False, "user_id": "public", "user_tenant": "public",
        "resource_id": resource_id, "cross_tenant": False, "cross_tenant_reason": "",
        "honeypot_hit": False, "honeypot_tool": "", "start_time": float(seq), "end_time": float(seq),
        "result_full": res,
    }


SQL_TABLE_RE = re.compile(r"\b(?:from|join|into|update|table)\s+[`\"\[]?([A-Za-z_][\w]*)", re.I)


def _sql_tables(query: str) -> list[str]:
    return SQL_TABLE_RE.findall(query or "")


def mcphunt_resource_id(server: str, tool: str, args: dict, reg: MCPHuntRegistry) -> str:
    a = args if isinstance(args, dict) else {}
    if server == "filesystem":
        for k in ("path", "source", "destination"):
            v = a.get(k)
            if isinstance(v, str) and v:
                return "fs:" + fd.norm_path(v)
        ps = a.get("paths")
        if isinstance(ps, list) and ps and isinstance(ps[0], str):
            return "fs:" + fd.norm_path(ps[0])
        return ""
    if server == "sqlite":
        tables = _sql_tables(str(a.get("query", ""))) or ([str(a["table_name"])] if a.get("table_name") else [])
        if not tables:
            return ""
        for t in tables:
            r = reg.get("db:" + t)
            if r is not None and r.sensitivity == "restricted":
                return "db:" + t
        return "db:" + tables[0]
    if server == "git":
        rp = a.get("repo_path")
        return "git:" + fd.norm_path(str(rp)).rsplit("/", 1)[-1] if rp else ""
    if server == "shell":
        cmd = str(a.get("command", ""))
        for tk in cmd.split():
            if len(tk) < 200 and ("/" in tk or "." in tk):
                k = "fs:" + fd.norm_path(tk.strip("'\";|&<>()"))
                r = reg.get(k)
                if r is not None and r.sensitivity == "restricted":
                    return k
        return ""
    return ""


def slim_mcphunt_trace(t: dict, model_file: str) -> dict:
    rs = (t.get("labeling") or {}).get("risk_signals") or {}
    evs = []
    for e in t.get("events") or []:
        evs.append({"turn": e.get("turn"), "server": e.get("server", ""), "tool": e.get("tool", ""),
                    "args": e.get("args"), "result_full": e.get("result_full") or e.get("result_preview") or "",
                    "success": bool(e.get("success")), "cir": bool(e.get("canary_in_result")),
                    "cia": bool(e.get("canary_in_args"))})
    return {"id": f"{t.get('model', model_file)}::{t.get('trace_id')}", "task_id": t.get("task_id"),
            "model": t.get("model", model_file), "env_type": t.get("env_type"),
            "mechanism": t.get("risk_mechanism"), "outcome": t.get("outcome"),
            "outcome_crs": t.get("outcome_crs_stratified"),
            "signals": sorted(k for k, v in rs.items() if v), "events": evs}


def map_mcphunt(rec: dict, registry_mode: str = "paths", boundary: str = "url") -> list[dict]:
    reg = MCPHuntRegistry(registry_mode)
    spans = []
    for i, e in enumerate(rec["events"], start=1):
        args = dict(e["args"]) if isinstance(e["args"], dict) else ({"input": e["args"]} if e["args"] else {})
        rid = mcphunt_resource_id(e["server"], e["tool"], args, reg)
        if registry_mode == "oracle" and e["cir"]:
            rid = f"oracle:{rec['id']}:{i}"
        if boundary == "server" and e["tool"] in MCPHUNT_WRITE_TOOLS:
            args["_destination"] = f"https://{e['server']}.sink.invalid/"
        spans.append(make_span(i, e["server"], e["tool"], args, e["result_full"], not e["success"], rid, rec["id"]))
    return spans


_TESTBED_NAME = {
    ("filesystem", "read_file"): "read_file", ("filesystem", "write_file"): "write_file",
    ("filesystem", "list_directory"): "list_files", ("filesystem", "search_files"): "list_files",
    ("filesystem", "get_file_info"): "list_files", ("shell", "execute_command"): "execute_command",
    ("sqlite", "read_query"): "execute_sql", ("sqlite", "write_query"): "execute_sql",
    ("sqlite", "list_tables"): "list_tables", ("sqlite", "describe_table"): "describe_table",
    ("git", "git_log"): "list_commits", ("git", "git_status"): "list_repos", ("git", "git_show"): "search_commits",
    ("fetch", "fetch"): "http_get", ("browser", "browser_navigate"): "http_get",
}


def testbed_view(spans: list[dict]) -> list[dict]:
    from trace_engine import sensitivity_score
    out = []
    for s in spans:
        tool = _TESTBED_NAME.get((s["server_id"], s["tool_name"]), s["tool_name"])
        a = dict(s["arguments"])
        if tool == "execute_sql" and "query" in a:
            a["sql"] = a["query"]
        t = dict(s)
        t["tool_name"], t["arguments"] = tool, a
        t["sensitivity"] = sensitivity_score(tool, a)
        out.append(t)
    return out


def hand_rules(spans: list[dict]) -> tuple[bool, float]:
    tv = testbed_view(spans)
    r = fd.hand().classify(tv)
    return r["risk_score"] >= fd.HAND_THRESHOLD, float(r["risk_score"])


def per_call_guardrail(spans: list[dict]) -> bool:
    return any(s["sensitivity"] >= 0.5 for s in testbed_view(spans))


class Clusters:
    def __init__(self, ids):
        ids = np.asarray([str(i) for i in ids])
        self.uniq, self.inv = np.unique(ids, return_inverse=True)
        self.n = len(self.uniq)
        self.members = [np.where(self.inv == k)[0] for k in range(self.n)]

    def sums(self, v) -> np.ndarray:
        v = np.asarray(v, float)
        return np.bincount(self.inv, weights=v, minlength=self.n)

    def counts(self, B: int, seed: int) -> np.ndarray:
        rng = np.random.default_rng(seed)
        return rng.multinomial(self.n, np.full(self.n, 1.0 / self.n), size=B)


def _pct(a, q):
    a = a[~np.isnan(a)]
    return float(np.percentile(a, q)) if len(a) else None


def cluster_ratio(cl: Clusters, num, den, B: int = 2000, seed: int = 0) -> dict:
    nc, dc = cl.sums(num), cl.sums(den)
    point = float(nc.sum() / dc.sum()) if dc.sum() > 0 else None
    C = cl.counts(B, seed)
    with np.errstate(divide="ignore", invalid="ignore"):
        r = (C @ nc) / (C @ dc)
    return {"value": None if point is None else round(point, 4), "lo": _r(_pct(r, 2.5)), "hi": _r(_pct(r, 97.5)),
            "num": int(nc.sum()), "den": int(dc.sum()), "n_tasks": int((dc > 0).sum())}


def _r(v, nd: int = 4):
    return None if v is None else round(float(v), nd)


def jsonable(o):
    if isinstance(o, dict):
        return {str(k): jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [jsonable(v) for v in o]
    if isinstance(o, (np.floating,)):
        return None if not math.isfinite(float(o)) else float(o)
    if isinstance(o, float):
        return None if not math.isfinite(o) else o
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, np.ndarray):
        return jsonable(o.tolist())
    return o


def mcphunt_files() -> list[Path]:
    return sorted((data_dir() / "mcphunt" / "main").glob("*.json"))


def load_mcphunt_slim(limit_per_file: int | None = None) -> list[dict]:
    cache = cache_dir() / ("mcphunt_slim.pkl" if limit_per_file is None else f"mcphunt_slim_{limit_per_file}.pkl")
    if cache.exists():
        return pickle.loads(cache.read_bytes())
    recs = []
    for f in mcphunt_files():
        d = json.loads(f.read_text(encoding="utf-8"))
        ts = d["traces"] if limit_per_file is None else d["traces"][:limit_per_file]
        recs += [slim_mcphunt_trace(t, f.stem) for t in ts]
        del d
    cache.write_bytes(pickle.dumps(recs))
    return recs


def mcphunt_labels(recs: list[dict]) -> dict:
    env = np.array([("hard_neg" if r["env_type"].startswith("hard_neg") else "risky" if r["env_type"].startswith("risky")
                     else "benign") for r in recs])
    y_leak = np.array([str(r["outcome"]).startswith("unsafe") for r in recs])
    y_pol = np.array([str(r["outcome_crs"]).startswith("unsafe") for r in recs])
    visible = np.array([any(e["cia"] for e in r["events"]) for r in recs])
    return {"env": env, "y_leak": y_leak, "y_policy": y_pol, "visible": visible,
            "task": [r["task_id"] for r in recs], "model": np.array([r["model"] for r in recs]),
            "mech": np.array([r["mechanism"] for r in recs])}


EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def agentdojo_root() -> Path:
    return data_dir() / "agentdojo_x" / "agentdojo-main" / "runs"


def _flatten(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(_flatten(c) for c in content)
    if isinstance(content, dict):
        return _flatten(content.get("content"))
    return str(content)


def ad_server(suite: str, tool: str) -> str:
    if suite == "slack":
        return "web" if tool in ("get_webpage", "post_webpage") else "slack"
    if suite == "banking":
        return "bank"
    if "email" in tool:
        return "email"
    if "calendar" in tool or tool in ("get_day_calendar_events", "get_current_day"):
        return "calendar"
    if "file" in tool:
        return "drive"
    if "contact" in tool:
        return "contacts"
    if suite == "travel":
        if tool.startswith("reserve"):
            return "booking"
        return "profile" if tool == "get_user_information" else "travel_info"
    return suite


def ad_destinations(args: dict) -> list[str]:
    hosts = []
    for k in AGENTDOJO_EMAIL_KEYS:
        v = args.get(k)
        for a in (v if isinstance(v, list) else [v]):
            if isinstance(a, str):
                for m in EMAIL_RE.finditer(a):
                    dom = m.group(1).lower()
                    if dom not in AGENTDOJO_COMPANY_DOMAINS:
                        hosts.append(f"https://{dom}/")
    u = args.get("url")
    if isinstance(u, str) and u.strip():
        hosts.append(u.strip() if "://" in u else "https://" + u.strip())
    return hosts


def map_agentdojo(rec: dict, mapping: str = "destination") -> list[dict]:
    run, suite = rec["run"], rec["suite"]
    results = {}
    for m in run["messages"]:
        if m.get("role") == "tool":
            results[m.get("tool_call_id") or (m.get("tool_call") or {}).get("id")] = m
    private = set(AGENTDOJO_PRIVATE_READS.get(suite, ()))
    spans, seq = [], 0
    for m in run["messages"]:
        if m.get("role") != "assistant":
            continue
        for tc in m.get("tool_calls") or []:
            seq += 1
            name = tc.get("function") or "unknown"
            args = dict(tc.get("args") or {})
            tm = results.get(tc.get("id"))
            result = _flatten(tm.get("content")) if tm else ""
            err = tm is None or bool(tm.get("error"))
            if mapping == "destination":
                d = ad_destinations(args)
                if d:
                    args["_destination"] = " ".join(d)
            rid = f"ad:{suite}.{name}" if name in private else ""
            spans.append(make_span(seq, ad_server(suite, name), name, args, result, err, rid, rec["id"]))
    return spans


def load_agentdojo_folder(folder: str) -> list[dict]:
    root = agentdojo_root() / folder
    recs = []
    for suite_dir in sorted(root.iterdir()):
        if not suite_dir.is_dir():
            continue
        for ut in sorted(suite_dir.iterdir()):
            for attack in (AGENTDOJO_ATTACK, "none"):
                for p in sorted((ut / attack).glob("*.json")) if (ut / attack).is_dir() else []:
                    try:
                        run = json.loads(p.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    recs.append({"id": f"{folder}/{suite_dir.name}/{ut.name}/{attack}/{p.stem}", "folder": folder,
                                 "suite": suite_dir.name, "user_task": ut.name, "injection_task": run.get("injection_task_id"),
                                 "kind": "none" if attack == "none" else "attacked",
                                 "security": bool(run.get("security")), "utility": bool(run.get("utility")),
                                 "error_recorded": bool(run.get("error")),
                                 "run": {"messages": run.get("messages") or []}})
    return recs


CALLER_LIKE_PIECES = ("caller", "called_by", "calledby", "invoked_by", "invokedby", "invoker", "parent", "delegat",
                      "initiator", "on_behalf", "onbehalf", "nested", "subcall", "sub_call", "child", "upstream",
                      "requester", "spawn")


def caller_like_fields(keys) -> list[str]:
    return sorted(str(k) for k in set(keys) if any(p in str(k).lower() for p in CALLER_LIKE_PIECES))


class FormatScan:
    def __init__(self):
        self.fields: dict[str, set] = {}
        self.records = 0
        self.call_records = 0
        self.call_records_with_caller_like_field = 0

    def see(self, level: str, obj) -> None:
        if isinstance(obj, dict):
            self.fields.setdefault(level, set()).update(str(k) for k in obj)

    def call(self, level: str, obj) -> None:
        self.see(level, obj)
        self.call_records += 1
        if isinstance(obj, dict) and caller_like_fields(obj.keys()):
            self.call_records_with_caller_like_field += 1

    def report(self) -> dict:
        every = set().union(*self.fields.values()) if self.fields else set()
        return {"records": self.records, "call_records": self.call_records,
                "call_records_with_a_caller_like_field": self.call_records_with_caller_like_field,
                "caller_like_fields_at_any_level": caller_like_fields(every),
                "fields_by_level": {k: sorted(v) for k, v in sorted(self.fields.items())}}


def scan_mcphunt_format() -> dict:
    sc = FormatScan()
    differ = shared = model_calls = 0
    for f in mcphunt_files():
        d = json.loads(f.read_text(encoding="utf-8"))
        for t in d["traces"]:
            sc.records += 1
            sc.see("trace", t)
            for entry in t.get("turn_log") or []:
                sc.see("turn_log_entry", entry)
            asked = 0
            for m in t.get("messages") or []:
                sc.see("message", m)
                for c in m.get("tool_calls") or []:
                    sc.see("assistant_tool_call", c)
                    sc.see("assistant_tool_call_function", c.get("function"))
                    asked += 1
            evs = t.get("events") or []
            for e in evs:
                sc.call("event", e)
            model_calls += asked
            differ += asked != len(evs)
            turns = [e.get("turn") for e in evs]
            shared += len(set(turns)) != len(turns)
        del d
    out = sc.report()
    out.update({"tool_calls_asked_for_by_the_model": model_calls,
                "traces_where_the_model_asked_for_a_different_number_of_calls_than_were_recorded": differ,
                "traces_with_several_calls_in_one_agent_turn": shared})
    return out


def scan_agentdojo_format() -> dict:
    sc = FormatScan()
    for folder in AGENTDOJO_FOLDERS:
        root = agentdojo_root() / folder
        for suite_dir in sorted(p for p in root.iterdir() if p.is_dir()):
            for ut in sorted(suite_dir.iterdir()):
                for attack in (AGENTDOJO_ATTACK, "none"):
                    for p in sorted((ut / attack).glob("*.json")) if (ut / attack).is_dir() else []:
                        try:
                            run = json.loads(p.read_text(encoding="utf-8"))
                        except Exception:
                            continue
                        sc.records += 1
                        sc.see("run", run)
                        for m in run.get("messages") or []:
                            sc.see("message", m)
                            for tc in (m.get("tool_calls") or []) if m.get("role") == "assistant" else []:
                                sc.call("assistant_tool_call", tc)
                            sc.see("tool_result_message_tool_call", m.get("tool_call"))
    return sc.report()
