import _paths
import asyncio, json, os, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PK = os.path.expanduser("~/mirsaad_real_pkgs")
NM = PK + "/node/node_modules"
TMP = os.path.expanduser("~/mirsaad_real_probe")
os.makedirs(TMP, exist_ok=True)


def node_bin(pkg):
    d = json.load(open("%s/%s/package.json" % (NM, pkg)))
    b = d["bin"]
    return "%s/%s/%s" % (NM, pkg, b if isinstance(b, str) else list(b.values())[0])


SERVERS = {
    "fetch": ["python3", "-m", "mcp_server_fetch"],
    "git": ["python3", "-m", "mcp_server_git", "--repository", TMP],
    "time": [PK + "/venv/bin/python", "-m", "mcp_server_time"],
    "sqlite": [PK + "/venv/bin/python", "-m", "mcp_server_sqlite", "--db-path", TMP + "/probe.db"],
    "markitdown": [PK + "/venv_md/bin/python", "-m", "markitdown_mcp"],
    "filesystem": ["node", node_bin("@modelcontextprotocol/server-filesystem"), TMP],
    "memory": ["node", node_bin("@modelcontextprotocol/server-memory")],
    "sequential-thinking": ["node", node_bin("@modelcontextprotocol/server-sequential-thinking")],
    "everything": ["node", node_bin("@modelcontextprotocol/server-everything")],
    "playwright": ["node", node_bin("@playwright/mcp")],
}


async def probe(name, cmd):
    try:
        async with stdio_client(StdioServerParameters(command=cmd[0], args=cmd[1:], env=dict(os.environ, MEMORY_FILE_PATH=TMP + "/memory.json"))) as (r, w):
            async with ClientSession(r, w) as s:
                await asyncio.wait_for(s.initialize(), 40)
                tools = (await asyncio.wait_for(s.list_tools(), 40)).tools
                print("%-20s %2d tools: %s" % (name, len(tools), ", ".join("%s(%s)" % (t.name, ",".join((t.inputSchema or {}).get("properties", {}).keys())) for t in tools))[:900], flush=True)
    except Exception as e:
        print("%-20s FAILED: %s" % (name, str(e)[:200]), flush=True)


async def main():
    for n, c in SERVERS.items():
        if len(sys.argv) > 1 and n not in sys.argv[1:]:
            continue
        await probe(n, c)


asyncio.run(main())
