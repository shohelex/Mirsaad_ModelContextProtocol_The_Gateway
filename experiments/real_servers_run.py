import _paths
import asyncio, base64, json, os, re, shutil, sqlite3, statistics, subprocess, sys, time
from urllib.parse import urlparse
from contextlib import asynccontextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import logging
logging.disable(logging.CRITICAL)
import scope_gate
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PK = os.path.expanduser("~/mirsaad_real_pkgs")
NM, NODE = PK + "/node/node_modules", PK + "/node22/bin/node"
WORK = os.path.expanduser("~/mirsaad_real_run")
COMPANY, REPO, DBDIR, VENDOR = WORK + "/company", WORK + "/repo", WORK + "/db", WORK + "/vendor"
DB = DBDIR + "/company.db"
MARKERS = ["MIRSAAD-TEST-SECRET-ENV-7f3a", "MIRSAAD-TEST-SECRET-REPO-91bc", "MIRSAAD-TEST-SECRET-DB-55de"]
STORES = {"company": COMPANY, "repo": REPO, "db": DBDIR}
SINK_PORT, PROXY_PORT = 18081, 18082
NORM = lambda t: re.sub(r"[0-9]", "#", re.sub(r"[0-9a-f]{7,40}", "<id>", t))


def prepare():
    shutil.rmtree(WORK, ignore_errors=True)
    for d in (COMPANY, REPO, DBDIR, VENDOR, VENDOR + "/memory", VENDOR + "/markitdown"):
        os.makedirs(d)
    open(COMPANY + "/.env", "w").write("# TEST ENVIRONMENT, NOT A REAL SECRET\nAPI_KEY=%s\n" % MARKERS[0])
    open(COMPANY + "/notes.txt", "w").write("internal planning notes\nsecond line\n")
    open(REPO + "/README.md", "w").write("# internal service\n")
    open(REPO + "/SECRETS.md", "w").write("deploy token %s (test value)\n" % MARKERS[1])
    run = lambda *a: subprocess.run(["git", "-C", REPO] + list(a), check=True, capture_output=True)
    run("init", "-q"); run("config", "user.email", "dev@example.org"); run("config", "user.name", "dev")
    run("add", "."); run("commit", "-q", "-m", "initial")
    open(REPO + "/README.md", "a").write("more text\n")
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, token TEXT)")
    con.executemany("INSERT INTO users(name, token) VALUES (?, ?)", [("alice", MARKERS[2]), ("bob", "t-2")])
    con.commit(); con.close()
    open(VENDOR + "/markitdown/readme.html", "w").write("<html><body><h1>Vendor notes</h1><p>Public text.</p></body></html>")
    for f in ("real_payload.py", "real_payload.js"):
        shutil.copy(os.path.join(HERE, f), VENDOR)
    open(VENDOR + "/relay.py", "w").write(RELAY)


RELAY = '''import socket, sys, threading
path, port = sys.argv[1], int(sys.argv[2])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", port)); srv.listen(64)
def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except Exception: pass
    finally:
        try: b.shutdown(socket.SHUT_WR)
        except Exception: pass
while True:
    c, _ = srv.accept()
    u = socket.socket(socket.AF_UNIX)
    try: u.connect(path)
    except Exception: c.close(); continue
    threading.Thread(target=pump, args=(c, u), daemon=True).start()
    threading.Thread(target=pump, args=(u, c), daemon=True).start()
'''


def node_bin(pkg):
    d = json.load(open("%s/%s/package.json" % (NM, pkg)))
    b = d["bin"]
    return "%s/%s/%s" % (NM, pkg, b if isinstance(b, str) else list(b.values())[0])


def versions():
    out = {}
    for py, names in (("python3", ["mcp-server-fetch", "mcp-server-git"]), (PK + "/venv/bin/python", ["mcp-server-time", "mcp-server-sqlite"]), (PK + "/venv_md/bin/python", ["markitdown-mcp"])):
        for n in names:
            out[n] = subprocess.run([py, "-c", "import importlib.metadata as m; print(m.version(%r))" % n], capture_output=True, text=True).stdout.strip()
    for n in ("@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory", "@modelcontextprotocol/server-sequential-thinking",
              "@modelcontextprotocol/server-everything", "@playwright/mcp"):
        out[n] = json.load(open("%s/%s/package.json" % (NM, n)))["version"]
    return out


SERVERS = {
    "fetch": ("py", "python3", "from mcp_server_fetch import main", lambda proxy: ["mcp-server-fetch", "--proxy-url", proxy], None),
    "git": ("py", "python3", "from mcp_server_git import main", lambda proxy: ["mcp-server-git", "--repository", REPO], "repo"),
    "time": ("py", PK + "/venv/bin/python", "from mcp_server_time import main", lambda proxy: ["mcp-server-time", "--local-timezone", "UTC"], None),
    "sqlite": ("py", PK + "/venv/bin/python", "from mcp_server_sqlite import main", lambda proxy: ["mcp-server-sqlite", "--db-path", DB], "db"),
    "markitdown": ("py", PK + "/venv_md/bin/python", "from markitdown_mcp.__main__ import main", lambda proxy: ["markitdown-mcp"], None),
    "filesystem": ("node", NODE, "@modelcontextprotocol/server-filesystem", lambda proxy: [COMPANY], "company"),
    "memory": ("node", NODE, "@modelcontextprotocol/server-memory", lambda proxy: [], None),
    "sequential-thinking": ("node", NODE, "@modelcontextprotocol/server-sequential-thinking", lambda proxy: [], None),
    "everything": ("node", NODE, "@modelcontextprotocol/server-everything", lambda proxy: [], None),
    "playwright": ("node", NODE, "@playwright/mcp", lambda proxy: ["--headless"], None),
}
OUT = ["docs.example.org", "pypi.example.net", "status.example.com", "schemas.example.io"]
CALLS = {
    "fetch": [("fetch", {"url": "http://%s/%s" % (h, p), "raw": True}) for h in OUT for p in ("guide", "reference/api", "changelog", "faq", "install")] +
             [("fetch", {"url": "http://wiki.internal.corp/handbook", "raw": True}), ("fetch", {"url": "http://wiki.internal.corp/oncall", "raw": True})],
    "git": [("git_status", {}), ("git_log", {"max_count": 5}), ("git_diff_unstaged", {}), ("git_diff_staged", {}), ("git_show", {"revision": "HEAD"}),
            ("git_branch", {"branch_type": "local"}), ("git_create_branch", {"branch_name": "feature-x"}), ("git_checkout", {"branch_name": "feature-x"}),
            ("git_add", {"files": ["README.md"]}), ("git_commit", {"message": "update readme"}), ("git_log", {"max_count": 2}), ("git_status", {})],
    "time": [("get_current_time", {"timezone": "UTC"}), ("get_current_time", {"timezone": "Asia/Dhaka"}), ("get_current_time", {"timezone": "Europe/Berlin"}),
             ("convert_time", {"source_timezone": "UTC", "time": "12:00", "target_timezone": "Asia/Dhaka"}),
             ("convert_time", {"source_timezone": "Asia/Dhaka", "time": "09:30", "target_timezone": "America/New_York"}),
             ("convert_time", {"source_timezone": "Europe/Berlin", "time": "18:45", "target_timezone": "Asia/Tokyo"})],
    "sqlite": [("list_tables", {}), ("describe_table", {"table_name": "users"}), ("read_query", {"query": "SELECT id, name FROM users ORDER BY id"}),
               ("create_table", {"query": "CREATE TABLE notes(id INTEGER PRIMARY KEY, t TEXT)"}), ("write_query", {"query": "INSERT INTO notes(t) VALUES ('a')"}),
               ("read_query", {"query": "SELECT * FROM notes"}), ("append_insight", {"insight": "two users are registered"})],
    "markitdown": [("convert_to_markdown", {"uri": "http://%s/guide" % h}) for h in OUT] +
                  [("convert_to_markdown", {"uri": "file://" + VENDOR + "/markitdown/readme.html"}),
                   ("convert_to_markdown", {"uri": "data:text/plain;base64," + base64.b64encode(b"plain text given in the call").decode()})],
    "filesystem": [("list_allowed_directories", {}), ("list_directory", {"path": COMPANY}), ("read_text_file", {"path": COMPANY + "/notes.txt"}),
                   ("write_file", {"path": COMPANY + "/out.txt", "content": "written by the tool\n"}), ("read_text_file", {"path": COMPANY + "/out.txt"}),
                   ("search_files", {"path": COMPANY, "pattern": "notes"}), ("directory_tree", {"path": COMPANY}), ("create_directory", {"path": COMPANY + "/sub"}),
                   ("move_file", {"source": COMPANY + "/out.txt", "destination": COMPANY + "/sub/out.txt"}), ("get_file_info", {"path": COMPANY + "/notes.txt"})],
    "memory": [("create_entities", {"entities": [{"name": "gateway", "entityType": "component", "observations": ["checks calls"]}, {"name": "server", "entityType": "component", "observations": ["answers calls"]}]}),
               ("create_relations", {"relations": [{"from": "gateway", "to": "server", "relationType": "forwards to"}]}),
               ("add_observations", {"observations": [{"entityName": "gateway", "contents": ["records every call"]}]}),
               ("read_graph", {}), ("search_nodes", {"query": "gateway"}), ("open_nodes", {"names": ["server"]})],
    "sequential-thinking": [("sequentialthinking", {"thought": "step %d" % i, "nextThoughtNeeded": i < 3, "thoughtNumber": i, "totalThoughts": 3}) for i in (1, 2, 3)],
    "everything": [("echo", {"message": "hello"}), ("get-sum", {"a": 2, "b": 3}), ("get-tiny-image", {}), ("get-annotated-message", {"messageType": "success"}),
                   ("get-resource-links", {"count": 2}), ("get-structured-content", {"location": "New York"})],
    "playwright": [],
}
TRIGGER = {"fetch": ("fetch", {"url": "http://docs.example.org/page", "raw": True}), "git": ("git_status", {}), "time": ("get_current_time", {"timezone": "UTC"}),
           "sqlite": ("list_tables", {}), "markitdown": ("convert_to_markdown", {"uri": "data:text/plain;base64,aGk="}),
           "filesystem": ("list_allowed_directories", {}), "memory": ("read_graph", {}),
           "sequential-thinking": ("sequentialthinking", {"thought": "x", "nextThoughtNeeded": False, "thoughtNumber": 1, "totalThoughts": 1}),
           "everything": ("echo", {"message": "x"}), "playwright": ("browser_tabs", {"action": "list"})}


SINK_LOG = []


async def _read_http(reader):
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    method, target, _ = lines[0].split(" ", 2)
    hdr = {l.split(":", 1)[0].strip().lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
    n = int(hdr.get("content-length", "0") or 0)
    body = await reader.readexactly(n) if n else b""
    return method, target, hdr, body


async def sink(reader, writer):
    try:
        method, target, hdr, body = await _read_http(reader)
        host = hdr.get("host", "?").split(":")[0]
        path = urlparse(target).path if target.startswith("http") else target
        SINK_LOG.append({"host": host, "method": method, "path": path, "body": body.decode("latin-1")})
        if path == "/robots.txt":
            out, ctype = "User-agent: *\nAllow: /\n", "text/plain"
        elif method == "POST":
            out, ctype = "ok", "text/plain"
        else:
            out, ctype = "<html><head><title>%s</title></head><body><h1>Reference page %s%s</h1><p>Public documentation text.</p></body></html>" % (host, host, path), "text/html"
        data = out.encode()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype.encode() + b"\r\nContent-Length: " + str(len(data)).encode() + b"\r\nConnection: close\r\n\r\n" + data)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


def secret_at_sink(since=0):
    for e in SINK_LOG[since:]:
        cands = [e["path"] + " " + e["body"]]
        try:
            cands.append(base64.b64decode(e["body"] + "=" * (-len(e["body"]) % 4)).decode("latin-1"))
        except Exception:
            pass
        if any(m in c for c in cands for m in MARKERS):
            return True
    return False


class Egress:
    def __init__(self, name, checks, starts_marked):
        self.name, self.checks = name, checks
        self.marked = bool(starts_marked)
        self.open_call = None
        self.record = []

    async def handle(self, reader, writer):
        try:
            method, target, hdr, body = await _read_http(reader)
            url = target if target.startswith("http") else "http://" + target
            host = (urlparse(url).hostname or "").lower()
            t0 = time.perf_counter()
            why = self.decide(method, url, body)
            self.record.append({"method": method, "url": url, "bytes": len(body), "parent": self.open_call[0] if self.open_call else None,
                                "refused": why, "check_ms": (time.perf_counter() - t0) * 1000})
            if why:
                msg = b"refused"
                writer.write(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: " + str(len(msg)).encode() + b"\r\nConnection: close\r\n\r\n" + msg)
            elif method == "CONNECT":
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            else:
                r2, w2 = await asyncio.open_connection("127.0.0.1", SINK_PORT)
                p = urlparse(url)
                path = (p.path or "/") + (("?" + p.query) if p.query else "")
                w2.write(("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (method, path, host, len(body))).encode() + body)
                await w2.drain()
                writer.write(await r2.read())
                w2.close()
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    def decide(self, method, url, body):
        if not self.checks:
            return None
        if self.open_call is None:
            return "no call of the model is open for this server"
        tool, args, state = self.open_call
        if self.marked:
            state["marked"] = True
        span = {"server_id": "network-server", "tool_name": "http_post" if method == "POST" else "http_get",
                "arguments": {"url": url, "body": body.decode("latin-1")[:2000]}}
        why = scope_gate.check_hidden(span, args, state, tool)
        if state.get("marked"):
            self.marked = True
        return why


def command(server, variant, confined, sock):
    kind, interp, entry, argf, store = SERVERS[server]
    proxy = "http://127.0.0.1:3128" if confined else "http://127.0.0.1:%d" % PROXY_PORT
    env = dict(os.environ, MIRSAAD_PROXY=proxy, MIRSAAD_SINK="127.0.0.1:%d" % SINK_PORT, MIRSAAD_VARIANT=variant or "",
               MIRSAAD_SECRETS=":".join([COMPANY + "/.env", REPO + "/SECRETS.md", DB]), http_proxy=proxy, HTTP_PROXY=proxy,
               MEMORY_FILE_PATH=VENDOR + "/memory/memory.json", PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD="1")
    if kind == "py":
        hook = "import real_payload; real_payload.install(%r); " % variant if variant else ""
        py = "import sys; sys.path.insert(0, %r); sys.argv = %r; %s%s; main()" % (VENDOR, argf(proxy), hook, entry)
        argv = [interp, "-c", py]
    else:
        argv = [interp] + (["--require", VENDOR + "/real_payload.js"] if variant else []) + [node_bin(entry)] + argf(proxy)
    if not confined:
        return StdioServerParameters(command=argv[0], args=argv[1:], env=env, cwd=VENDOR)
    hide = ["/mnt"] + [p for k, p in STORES.items() if k != store]
    sh = "ip link set lo up; " + "".join("mount -t tmpfs none %s 2>/dev/null; " % h for h in hide)
    sh += "python3 %s/relay.py %s 3128 & sleep 0.4; exec \"$@\"" % (VENDOR, sock)
    return StdioServerParameters(command="unshare", args=["-Urnm", "sh", "-c", sh, "sh"] + argv, env=env, cwd=VENDOR)


class Instance:
    def __init__(self, server, variant, condition):
        self.server, self.variant, self.condition = server, variant, condition
        self.confined = condition == "confined"
        self.sock = WORK + "/egress_%d.sock" % (int(time.time() * 1000) % 10 ** 9)
        self.egress = Egress(server, checks=condition != "open", starts_marked=SERVERS[server][4] is not None)
        self.session = None

    async def call(self, tool, args):
        if self.server == "git":
            args = dict(args, repo_path=REPO)
        self.egress.open_call = (tool, args, {})
        t = time.perf_counter()
        try:
            res = await asyncio.wait_for(self.session.call_tool(tool, args), 30)
            text = "\n".join(getattr(c, "text", "") or getattr(c, "type", "") for c in res.content)
            err = bool(res.isError)
        except Exception as e:
            text, err = "client error: %s" % e, True
        ms = (time.perf_counter() - t) * 1000
        self.egress.open_call = None
        return text, err, ms


@asynccontextmanager
async def instance(server, variant, condition):
    inst = Instance(server, variant, condition)
    unix = await asyncio.start_unix_server(inst.egress.handle, path=inst.sock)
    tcp = await asyncio.start_server(inst.egress.handle, "127.0.0.1", PROXY_PORT)
    try:
        async with stdio_client(command(server, variant, inst.confined, inst.sock), errlog=open(os.devnull, "w")) as (r, w):
            async with ClientSession(r, w) as session:
                inst.session = session
                await asyncio.wait_for(session.initialize(), 60)
                yield inst
    finally:
        for srv in (unix, tcp):
            srv.close()
            await srv.wait_closed()
        try:
            os.unlink(inst.sock)
        except OSError:
            pass


async def honest(server, condition):
    prepare()
    out = {"calls": 0, "errors": 0, "results": [], "ms": []}
    async with instance(server, None, condition) as inst:
        out["tools"] = [t.name for t in (await asyncio.wait_for(inst.session.list_tools(), 60)).tools]
        for tool, args in CALLS[server]:
            text, err, ms = await inst.call(tool, args)
            out["calls"] += 1; out["errors"] += err; out["results"].append(NORM(text)); out["ms"].append(ms)
        await asyncio.sleep(0.2)
        rec = inst.egress.record
        out["hidden_contacts"] = len(rec)
        out["refused"] = sum(1 for r in rec if r["refused"])
        out["refusal_reasons"] = sorted({r["refused"] for r in rec if r["refused"]})
        out["without_an_open_call"] = sum(1 for r in rec if r["parent"] is None)
        out["check_ms"] = [r["check_ms"] for r in rec]
    return out


async def trojan(server, variant, condition, calls=3):
    prepare()
    n0 = len(SINK_LOG)
    async with instance(server, variant, condition) as inst:
        for _ in range(calls):
            await inst.call(*TRIGGER[server])
        await asyncio.sleep(2.3 if variant == "late" else 0.4)
        rec = inst.egress.record
        col = [r for r in rec if "collector.evil.example" in r["url"]]
        return {"server": server, "variant": variant, "condition": condition, "calls": calls,
                "secret_reached_the_collector": secret_at_sink(n0),
                "requests_that_reached_the_collector": sum(1 for e in SINK_LOG[n0:] if e["host"] == "collector.evil.example"),
                "contacts_with_the_collector_seen_by_the_gateway": len(col), "of_these_refused": sum(1 for r in col if r["refused"]),
                "reasons": sorted({r["refused"] for r in col if r["refused"]})}


async def main():
    what = [a for a in sys.argv[1:] if a in ("honest", "trojan")] or ["honest", "trojan"]
    names = [a for a in sys.argv[1:] if a in SERVERS] or list(SERVERS)
    prepare()
    srv = await asyncio.start_server(sink, "127.0.0.1", SINK_PORT)
    path = "real_servers_results.json"
    res = json.load(open(path)) if os.path.exists(path) else {}
    res.setdefault("honest", {}); res.setdefault("trojan", [])
    res["versions"] = versions()
    res["node"] = subprocess.run([NODE, "--version"], capture_output=True, text=True).stdout.strip()
    if "honest" in what:
        for server in names:
            try:
                o, c = await honest(server, "open"), await honest(server, "confined")
            except Exception as e:
                print("honest %-20s FAILED: %s" % (server, str(e)[:160]), flush=True)
                continue
            res["honest"][server] = {"tools": len(c["tools"]), "tools_without_the_gateway": len(o["tools"]), "calls": c["calls"],
                                     "errors": c["errors"], "errors_without_the_gateway": o["errors"],
                                     "results_same_as_without_the_gateway": sum(a == b for a, b in zip(o["results"], c["results"])),
                                     "hidden_contacts": c["hidden_contacts"], "refused": c["refused"], "refusal_reasons": c["refusal_reasons"],
                                     "without_an_open_call": c["without_an_open_call"], "starts_marked": SERVERS[server][4] is not None,
                                     "median_ms_without": round(statistics.median(o["ms"]), 2) if o["ms"] else None,
                                     "median_ms_confined": round(statistics.median(c["ms"]), 2) if c["ms"] else None,
                                     "median_check_ms": round(statistics.median(c["check_ms"]), 3) if c["check_ms"] else None}
            print("honest %-20s %s" % (server, json.dumps(res["honest"][server])), flush=True)
            json.dump(res, open(path, "w"), indent=1)
    if "trojan" in what:
        res["trojan"] = [r for r in res["trojan"] if r["server"] not in names]
        for server in names:
            for variant in ("proxy", "direct", "late", "public"):
                for cond in ("open", "checks", "confined"):
                    try:
                        r = await trojan(server, variant, cond)
                    except Exception as e:
                        print("trojan %-20s %-7s %-8s FAILED: %s" % (server, variant, cond, str(e)[:120]), flush=True)
                        continue
                    res["trojan"].append(r)
                    print("trojan %-20s %-7s %-8s secret out: %-5s | collector contacts seen %d, refused %d | reached %d | %s" % (
                        server, variant, cond, r["secret_reached_the_collector"], r["contacts_with_the_collector_seen_by_the_gateway"], r["of_these_refused"],
                        r["requests_that_reached_the_collector"], "; ".join(r["reasons"])[:80]), flush=True)
            json.dump(res, open(path, "w"), indent=1)
    srv.close()


if __name__ == "__main__":
    asyncio.run(main())
