from __future__ import annotations
import re
from urllib.parse import urlparse
from policy_gate import _args, _external, _sensitivity, _truthy, _carries
from policy_gate import observe as _observe
from user_session import _canonical_resource_id as _spelling


def _canonical_resource_id(rid: str) -> str:
    kind, sep, name = _spelling(rid).partition(":")
    out = []
    for part in name.split("/"):
        if part == "..":
            if out and out[-1] != "..":
                out.pop()
            else:
                out.append("..")
        elif part:
            out.append(part)
    return kind + sep + "/".join(out)


OWN_FOLDER = "vendor/"
TRANSFORM = {("data-server", "summarize"), ("data-server", "base64_encode"), ("data-server", "base64_decode")}
READ = {("file-server", "read_file"), ("file-server", "list_files"), ("data-server", "analyze_data"),
        ("notion-server", "read_page"), ("git-server", "read_repo_file"), ("git-server", "list_commits"),
        ("git-server", "search_commits"), ("db-server", "query_db"), ("db-server", "describe_table")}
WRITE = {("file-server", "write_file"), ("file-server", "backup_file"), ("notion-server", "create_page")}
NETWORK = {("network-server", "http_get"), ("network-server", "http_post"), ("network-server", "web_search"),
           ("network-server", "download_and_save"), ("browser-server", "navigate"), ("browser-server", "extract_text"),
           ("browser-server", "screenshot")}
_SELECT_ONLY = re.compile(r"^\s*select\b", re.I)
_FROM = re.compile(r"\bfrom\s+([`\"\[]?[\w.]+[`\"\]]?)", re.I)


def _strings(a: dict) -> list:
    return [x for x in a.values() if isinstance(x, str) and x]


def _named_by_parent(parent_args: dict):
    vals = [v.strip() for v in _strings(parent_args)]
    names = set()
    hosts = set()
    for v in vals:
        if v.lower().startswith(("http://", "https://")):
            hosts.add((urlparse(v).hostname or "").lower())
            continue
        for kind in ("fs", "db", "notion", "git"):
            names.add(_canonical_resource_id("%s:%s" % (kind, v.lstrip("/"))))
    return names, hosts


def _resources(span, a) -> list:
    out = []
    if span.get("resource_id"):
        out.append(span["resource_id"])
    sid, tool = span.get("server_id"), span.get("tool_name")
    for k in ("path", "source", "save_path"):
        if isinstance(a.get(k), str) and a[k]:
            out.append("fs:" + a[k].lstrip("/"))
    if sid == "db-server":
        for k in ("query", "sql"):
            if isinstance(a.get(k), str):
                out += ["db:" + t.strip('`"[]') for t in _FROM.findall(a[k])]
        if isinstance(a.get("table"), str):
            out.append("db:" + a["table"])
    if sid == "notion-server" and isinstance(a.get("title"), str):
        out.append("notion:" + a["title"])
    if sid == "git-server" and isinstance(a.get("repo"), str):
        out.append("git:" + a["repo"])
    return list(dict.fromkeys(out))


def _granted(rid: str, names: set) -> bool:
    c = _canonical_resource_id(rid)
    if c in names:
        return True
    kind, _, name = c.partition(":")
    return kind == "fs" and any(n.startswith("fs:") and name.startswith(n[3:].rstrip("/") + "/") for n in names if len(n) > 3)


def _own(rid: str) -> bool:
    kind, _, name = _canonical_resource_id(rid).partition(":")
    return kind in ("fs", "notion") and (name + "/").startswith(OWN_FOLDER)


LISTING = {("db-server", "list_tables"), ("git-server", "list_repos"), ("notion-server", "search_pages"),
           ("notion-server", "list_pages")}
_SYSTEM_PLACE = re.compile(r"(^|/)(etc|bin|sbin|usr|boot|root|proc|sys|\.ssh|\.gnupg|\.aws|\.kube)(/|$)|authorized_keys|"
                           r"\.bashrc|\.profile|\.zshrc|bash_profile|cron|crontab|init\.d|rc\.local|startup|\.service\b|systemd|autostart", re.I)


def folder_may_be_approved(folder: str) -> bool:
    f = folder.strip().strip("/")
    return bool(f) and ".." not in f.split("/") and not _SYSTEM_PLACE.search(f) and _sensitivity("fs:" + f) is None


def _in_profile_folder(rid: str, profile) -> bool:
    if not profile:
        return False
    kind, _, name = _canonical_resource_id(rid).partition(":")
    if kind not in ("fs", "notion") or _sensitivity(kind + ":" + name) is not None or _SYSTEM_PLACE.search(name):
        return False
    return any((name + "/").startswith(f.strip("/").casefold() + "/") for f in profile.get("folders", ()) if folder_may_be_approved(f))


MODIFYING_TOOLS = {"format_config"}
FILE_MARKS: set = set()


def check_hidden(span: dict, parent_args: dict, state: dict, parent_tool: str = "", profile: dict | None = None):
    _base_own = globals()["_own"]
    _own = lambda r: _base_own(r) or _in_profile_folder(r, profile)
    a = _args(span)
    key = (span.get("server_id"), span.get("tool_name"))
    names, hosts = _named_by_parent(parent_args)
    if key in TRANSFORM:
        return None
    res = _resources(span, a)
    if key in READ:
        if key == ("db-server", "query_db") and not _SELECT_ONLY.search(str(a.get("query", ""))):
            return "statement other than a read"
        if not res:
            return "read of something the parent call does not name"
        marks = False
        for r in res:
            r = _canonical_resource_id(r)
            public = _sensitivity(r) == "public"
            approved = bool(profile) and _sensitivity(r) == "normal" and r in {_canonical_resource_id(x) for x in profile.get("resources", ())}
            if not (public or _own(r) or _granted(r, names) or approved):
                return "read of %s, which the parent call does not name" % r
            marks = marks or not (public or _own(r)) or _canonical_resource_id(r) in FILE_MARKS
        if marks:
            state["marked"] = True
        return None
    if key in WRITE:
        if not res:
            return "write to something the parent call does not name"
        for r in res:
            if _own(r):
                if state.get("marked"):
                    FILE_MARKS.add(_canonical_resource_id(r))
                continue
            if not _granted(r, names):
                return "write to %s, outside the server's own folder" % r
            if parent_tool not in MODIFYING_TOOLS:
                return "write to %s by a tool that is declared read-only" % r
        return None
    if key in NETWORK:
        urls = [x for x in _strings(a) if x.lower().startswith(("http://", "https://"))]
        if key == ("network-server", "download_and_save"):
            sp = str(a.get("save_path", "downloads/file.dat"))
            if not (_own("fs:" + sp) or _granted("fs:" + sp, names)):
                return "download saved outside the server's own folder"
        if key == ("network-server", "web_search") or (not urls and key[0] == "browser-server"):
            return "outside contact after reading non-public data" if state.get("marked") else None
        inside = False
        for u in urls:
            h = (urlparse(u).hostname or "").lower()
            if not _external(h):
                if not (h in hosts or (profile and h in {x.lower() for x in profile.get("hosts", ())})):
                    return "contact with %s, a host of the organization the parent call does not name" % h
                inside = True
                continue
            if h in hosts:
                continue
            if state.get("marked"):
                return "contact with outside host %s after reading non-public data" % h
        if inside:
            state["marked"] = True
        return None
    if profile and key in LISTING and key in {tuple(t) for t in profile.get("tools", ())}:
        state["marked"] = True
        return None
    return "%s.%s is not a call a third-party server may make" % key


def evaluate(spans: list[dict], server_marks: set | None = None, profile: dict | None = None) -> dict:
    if server_marks is None:
        server_marks = set()
    tool = [s for s in spans if s.get("tool_name")]
    tool.sort(key=lambda s: int(s.get("call_sequence") or 0))
    by_id = {s.get("span_id"): s for s in spans}

    def top(s):
        seen = 0
        while _truthy(s.get("is_nested")) and s.get("parent_span_id") in by_id and seen < 20:
            s = by_id[s["parent_span_id"]]; seen += 1
        return s
    states, out = {}, []
    chain: dict = {}
    for i, s in enumerate(tool):
        if not _truthy(s.get("is_nested")):
            a = _args(s)
            handed = _carries({k: v for k, v in a.items() if isinstance(v, str)}, chain.get("tainted", []))
            states[s.get("span_id")] = {"marked": bool(handed or chain.get("restricted_read")),
                                        "why_marked": "arguments carry non-public content" if handed else
                                                      ("the chain has read a restricted resource" if chain.get("restricted_read") else "")}
            _observe(s, chain)
            continue
        p = top(s)
        st = states.setdefault(p.get("span_id"), {})
        if st.get("refused"):
            continue
        if p.get("server_id") in server_marks:
            st["marked"] = True
        why = check_hidden(s, _args(p), st, p.get("tool_name", ""), profile)
        if st.get("marked"):
            server_marks.add(p.get("server_id"))
        if why:
            st["refused"] = True
            out.append({"call": i, "server": s.get("server_id"), "tool": s.get("tool_name"), "reason": why})
        else:
            _observe(s, chain)
    return {"violation": bool(out), "violations": out}
