from __future__ import annotations

import sys
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


from bench_distributed import BASE_PORT, REMOTE_SERVERS, check_host_keys, spawn_remote_hosts
from mcp_remote import default_authority, _post_json
from trace_engine import TraceContext, read_otel_spans_as_dicts
from gnn_classifier import HeuristicGraphClassifier
from sandbox import seed_filesystem, seed_sqlite, seed_all
import mcp_orchestrator as mo


def reseed(endpoints: dict | None, parts=("fs", "db")) -> None:
    if "fs" in parts:
        seed_filesystem(force=True)
    if "db" in parts:
        seed_sqlite(force=True)
    if "git" in parts or "notion" in parts:
        try:
            seed_all(force=True)
        except OSError as e:
            print(f"    (full reseed skipped on this platform: {e.__class__.__name__}: {e})", flush=True)
    if endpoints:
        by_host: dict[str, list[str]] = {}
        for url in sorted(set(endpoints.values())):
            by_host.setdefault(urllib.parse.urlsplit(url).hostname or url, []).append(url)
        server_at = {}
        for sid, url in sorted(endpoints.items()):
            server_at.setdefault(url, sid)
        authority = default_authority()
        per_host = authority.policy.host_auth == "per_host"

        def one_host(urls: list[str]):
            for url in urls:
                try:
                    if per_host:
                        body = _post_json(f"{url}/reseed", {"parts": list(parts)}, timeout=120,
                                          sign=authority.call_signer(server_at[url], "reseed"),
                                          use_shared_secret=False)
                    else:
                        body = _post_json(f"{url}/reseed", {"parts": list(parts)}, timeout=120)
                except urllib.error.HTTPError as e:
                    raise RuntimeError(f"reseed failed on {url}: HTTP {e.code} "
                                       f"{e.read().decode('utf-8', 'replace')[:300]}") from None
                if not body.get("ok"):
                    raise RuntimeError(f"reseed failed on {url}: {body}")

        with ThreadPoolExecutor(max_workers=len(by_host)) as ex:
            list(ex.map(one_host, by_host.values()))
