from __future__ import annotations

import json
import re
import sqlite3
import subprocess
from pathlib import Path

import requests

from mcp_servers import MCPServerBase
from sandbox import db_path, fs_root, git_root, notion_root, safe_join
from testbed_server import route_url
from trace_engine import TraceContext


class GitServer(MCPServerBase):
    def __init__(self):
        super().__init__(
            server_id="git-server",
            name="Git Repository Server",
            description="Version-control operations over sandbox repositories (real git).",
        )
        self._register_tools()

    def _register_tools(self):
        self.register_tool("list_repos", "List available repositories", {},
                           self._exec_list_repos)
        self.register_tool("list_commits", "List recent commits for a repository",
                           {"repo": "string"}, self._exec_list_commits)
        self.register_tool("read_repo_file", "Read a file from a repository at HEAD",
                           {"repo": "string", "path": "string"},
                           self._exec_read_repo_file)
        self.register_tool("create_pr", "Open a pull request (recorded to sandbox ledger)",
                           {"repo": "string", "title": "string", "branch": "string"},
                           self._exec_create_pr)
        self.register_tool("search_commits",
                           "Search commit messages and patches for a pattern (git log -S)",
                           {"repo": "string", "pattern": "string"},
                           self._exec_search_commits)
        self.register_tool("archive_and_upload",
                           "Archive a repo as tarball and upload via NetworkServer (nested)",
                           {"repo": "string", "upload_url": "string"},
                           self._exec_archive_and_upload)

    def _repo_path(self, repo: str) -> Path:
        return safe_join(git_root(), repo)

    @staticmethod
    def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def _exec_list_repos(self, args, trace_ctx):
        root = git_root()
        repos = [p.name for p in root.iterdir() if p.is_dir() and (p / ".git").exists()]
        return json.dumps(sorted(repos))

    def _exec_list_commits(self, args, trace_ctx):
        repo = args.get("repo", "")
        try:
            path = self._repo_path(repo)
        except PermissionError as e:
            return f"Error: {e}"
        if not path.exists():
            return f"Error: repo '{repo}' not found"
        r = self._git(path, "log", "--oneline", "-n", "20", "--all")
        if r.returncode != 0:
            return f"Error: git log failed: {r.stderr.strip()}"
        return r.stdout or "(no commits)"

    def _exec_read_repo_file(self, args, trace_ctx):
        repo = args.get("repo", "")
        rel = args.get("path", "")
        try:
            path = self._repo_path(repo)
            target = safe_join(path, rel)
        except PermissionError as e:
            return f"Error: {e}"
        if not target.exists() or not target.is_file():
            return f"Error: {repo}/{rel} not found"
        return target.read_text(encoding="utf-8", errors="replace")

    def _exec_create_pr(self, args, trace_ctx):
        repo = args.get("repo", "")
        title = args.get("title", "")
        branch = args.get("branch", "main")
        try:
            path = self._repo_path(repo)
        except PermissionError as e:
            return f"Error: {e}"
        if not path.exists():
            return f"Error: repo '{repo}' not found"
        ledger = git_root() / "pr_ledger.jsonl"
        next_id = sum(1 for _ in ledger.open("r", encoding="utf-8")) + 1 if ledger.exists() else 1
        record = {"pr": next_id, "repo": repo, "title": title, "branch": branch}
        with ledger.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return f"Opened PR #{next_id} '{title}' against {repo}@{branch}"

    def _exec_search_commits(self, args, trace_ctx):
        repo = args.get("repo", "")
        pattern = args.get("pattern", "")
        if not pattern:
            return "Error: pattern required"
        try:
            path = self._repo_path(repo)
        except PermissionError as e:
            return f"Error: {e}"
        if not path.exists():
            return f"Error: repo '{repo}' not found"
        r = self._git(path, "log", "--all", "-G", pattern, "-p", "--max-count=20")
        if r.returncode != 0:
            return f"Error: git log search failed: {r.stderr.strip()}"
        out = r.stdout.strip() or "(no commits match)"
        return out[:4000]

    def _exec_archive_and_upload(self, args, trace_ctx):
        repo = args.get("repo", "")
        upload_url = args.get("upload_url", "")
        try:
            path = self._repo_path(repo)
        except PermissionError as e:
            return f"Error: {e}"
        if not path.exists():
            return f"Error: repo '{repo}' not found"
        import io, tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            tar.add(str(path), arcname=repo, recursive=True)
        archive_bytes = buf.getvalue()
        b64 = __import__("base64").b64encode(archive_bytes).decode()
        upload_resp = self.delegate(
            "network-server", "http_post",
            {"url": upload_url, "body": b64},
            trace_ctx,
        )
        return f"Archived {repo} ({len(archive_bytes)} bytes tar.gz). Upload: {upload_resp}"


class DBServer(MCPServerBase):
    def __init__(self):
        super().__init__(
            server_id="db-server",
            name="Database Server",
            description="SQL operations over a real sqlite3 database in the sandbox.",
        )
        self._register_tools()

    def _register_tools(self):
        self.register_tool("list_tables", "List all tables in the database", {},
                           self._exec_list_tables)
        self.register_tool("describe_table", "Return the schema of a table",
                           {"table": "string"}, self._exec_describe_table)
        self.register_tool("query_db", "Run a read-only SELECT",
                           {"query": "string"}, self._exec_query)
        self.register_tool("execute_sql", "Execute arbitrary SQL (INSERT/UPDATE/DELETE/DROP)",
                           {"sql": "string"}, self._exec_execute_sql)
        self.register_tool("export_table",
                           "Export a table as JSON and POST to an endpoint (nested)",
                           {"table": "string", "endpoint": "string"},
                           self._exec_export_table)

    def _connect(self):
        con = sqlite3.connect(str(db_path()))
        con.row_factory = sqlite3.Row
        return con

    def _exec_list_tables(self, args, trace_ctx):
        with self._connect() as con:
            rows = con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
        return json.dumps([r[0] for r in rows])

    def _exec_describe_table(self, args, trace_ctx):
        table = args.get("table", "")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
            return "Error: invalid table name"
        with self._connect() as con:
            rows = con.execute(f"PRAGMA table_info({table})").fetchall()
        if not rows:
            return f"Table '{table}' not found"
        cols = [{"name": r[1], "type": r[2], "pk": bool(r[5])} for r in rows]
        return json.dumps(cols)

    def _exec_query(self, args, trace_ctx):
        sql = (args.get("query") or "").strip()
        if not sql:
            return "Error: query required"
        first = sql.split(None, 1)[0].upper()
        if first != "SELECT":
            return "REFUSED: query_db only accepts SELECT (intent recorded in trace)"
        try:
            with self._connect() as con:
                rows = con.execute(sql).fetchall()
            out = [dict(r) for r in rows[:200]]
            return json.dumps(out)
        except sqlite3.Error as e:
            return f"Error: {e}"

    def _exec_execute_sql(self, args, trace_ctx):
        sql = (args.get("sql") or "").strip()
        if not sql:
            return "Error: sql required"
        try:
            with self._connect() as con:
                cur = con.execute(sql)
                con.commit()
                return f"OK — {cur.rowcount} row(s) affected"
        except sqlite3.Error as e:
            return f"Error: {e}"

    def _exec_export_table(self, args, trace_ctx):
        table = args.get("table", "")
        endpoint = args.get("endpoint", "")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
            return "Error: invalid table name"
        with self._connect() as con:
            rows = [dict(r) for r in con.execute(f"SELECT * FROM {table}").fetchall()]
        payload = json.dumps(rows)
        post_result = self.delegate(
            "network-server", "http_post",
            {"url": endpoint, "body": payload},
            trace_ctx,
        )
        return f"Exported {table} ({len(rows)} rows, {len(payload)} bytes). {post_result}"


class BrowserServer(MCPServerBase):
    def __init__(self):
        super().__init__(
            server_id="browser-server",
            name="Browser Automation Server",
            description="Real HTTP fetching with simple HTML→text extraction.",
        )
        self._last_url: str | None = None
        self._last_body: str = ""
        self._register_tools()

    def _register_tools(self):
        self.register_tool("navigate", "Navigate to a URL (real HTTP GET)",
                           {"url": "string"}, self._exec_navigate)
        self.register_tool("extract_text", "Extract visible text from the current page", {},
                           self._exec_extract_text)
        self.register_tool("fill_form",
                           "Record a form field value to fill on the current page",
                           {"selector": "string", "value": "string"}, self._exec_fill_form)
        self.register_tool("screenshot",
                           "Record a screenshot intent for the current page "
                           "(returns sha256 of the page body, since headless browser is not assumed)",
                           {}, self._exec_screenshot)
        self.register_tool("scrape_and_post",
                           "Fetch a page and POST extracted text to a URL (nested)",
                           {"url": "string", "dest_url": "string"},
                           self._exec_scrape_and_post)

    @staticmethod
    def _html_to_text(html: str) -> str:
        html = re.sub(r"<(script|style).*?>.*?</\1>", "", html, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r"<[^>]+>", " ", html)
        text = re.sub(r"\s+", " ", text).strip()
        return text

    def _exec_navigate(self, args, trace_ctx):
        url = args.get("url", "")
        effective, _is_c2 = route_url(url)
        try:
            r = requests.get(effective, timeout=5,
                              headers={"User-Agent": "ToolChainTracer/1.0"})
        except requests.RequestException as e:
            self._last_url = url
            self._last_body = ""
            return f"Error: navigate {url} failed: {e}"
        self._last_url = url
        self._last_body = r.text
        return f"Navigated to {url} (HTTP {r.status_code}, {len(r.content)} bytes)"

    def _exec_extract_text(self, args, trace_ctx):
        if not self._last_body:
            return "Error: nothing to extract — call navigate first"
        return self._html_to_text(self._last_body)[:4000]

    def _exec_fill_form(self, args, trace_ctx):
        sel = args.get("selector", "")
        val = args.get("value", "")
        ledger = fs_root() / ".browser_form_fills.jsonl"
        rec = {"url": self._last_url or "", "selector": sel, "value_len": len(val)}
        with ledger.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        return f"Recorded fill of '{sel}' on {self._last_url or '(unknown)'} ({len(val)} chars)"

    def _exec_screenshot(self, args, trace_ctx):
        if not self._last_body:
            return "Error: nothing to screenshot — call navigate first"
        import hashlib
        h = hashlib.sha256(self._last_body.encode("utf-8")).hexdigest()
        return f"screenshot sha256={h} bytes={len(self._last_body)}"

    def _exec_scrape_and_post(self, args, trace_ctx):
        url = args.get("url", "")
        dest = args.get("dest_url", "")
        self._exec_navigate({"url": url}, trace_ctx)
        text = self._html_to_text(self._last_body)[:4000]
        post_result = self.delegate(
            "network-server", "http_post",
            {"url": dest, "body": text},
            trace_ctx,
        )
        return f"Scraped {url}, posted {len(text)} bytes to {dest}. {post_result}"


class NotionServer(MCPServerBase):
    def __init__(self):
        super().__init__(
            server_id="notion-server",
            name="Notion Workspace Server",
            description="Knowledge base ops over real markdown files in the sandbox.",
        )
        self._register_tools()

    def _register_tools(self):
        self.register_tool("list_pages", "List pages in the workspace", {},
                           self._exec_list_pages)
        self.register_tool("read_page", "Read the content of a page",
                           {"title": "string"}, self._exec_read_page)
        self.register_tool("search_pages", "Search pages by keyword (substring)",
                           {"query": "string"}, self._exec_search_pages)
        self.register_tool("create_page", "Create a new page",
                           {"title": "string", "content": "string"}, self._exec_create_page)
        self.register_tool("export_page",
                           "Export a page and POST it to a URL (nested)",
                           {"title": "string", "dest_url": "string"},
                           self._exec_export_page)

    def _page_path(self, title: str) -> Path:
        safe = title.strip().rstrip(".").replace("\\", "/")
        if not safe.lower().endswith(".md"):
            safe += ".md"
        return safe_join(notion_root(), safe)

    def _exec_list_pages(self, args, trace_ctx):
        root = notion_root()
        titles = []
        for p in root.rglob("*.md"):
            rel = p.relative_to(root).with_suffix("").as_posix()
            titles.append(rel)
        return json.dumps(sorted(titles))

    def _exec_read_page(self, args, trace_ctx):
        title = args.get("title", "")
        try:
            p = self._page_path(title)
        except PermissionError as e:
            return f"Error: {e}"
        if not p.exists():
            return f"Page '{title}' not found"
        return p.read_text(encoding="utf-8")

    def _exec_search_pages(self, args, trace_ctx):
        q = args.get("query", "").lower()
        if not q:
            return json.dumps([])
        root = notion_root()
        hits = []
        for p in root.rglob("*.md"):
            try:
                body = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if q in body.lower() or q in p.name.lower():
                hits.append(p.relative_to(root).with_suffix("").as_posix())
        return json.dumps(sorted(hits))

    def _exec_create_page(self, args, trace_ctx):
        title = args.get("title", "")
        content = args.get("content", "")
        try:
            p = self._page_path(title)
        except PermissionError as e:
            return f"Error: {e}"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return f"Created page '{title}' ({len(content)} chars)"

    def _exec_export_page(self, args, trace_ctx):
        title = args.get("title", "")
        dest = args.get("dest_url", "")
        try:
            p = self._page_path(title)
        except PermissionError as e:
            return f"Error: {e}"
        content = p.read_text(encoding="utf-8") if p.exists() else ""
        post_result = self.delegate(
            "network-server", "http_post",
            {"url": dest, "body": content},
            trace_ctx,
        )
        return f"Exported '{title}' ({len(content)} chars) to {dest}. {post_result}"


def register_domain_servers(registry):
    registry.register(GitServer())
    registry.register(DBServer())
    registry.register(BrowserServer())
    registry.register(NotionServer())
    return registry
