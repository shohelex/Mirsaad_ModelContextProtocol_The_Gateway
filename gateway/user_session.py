from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path

from sandbox import sandbox_root


@dataclass
class UserSession:
    user_id: str
    tenant_id: str = "default"
    display_name: str = ""
    roles: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.display_name:
            self.display_name = self.user_id

    def as_attributes(self) -> dict:
        return {
            "mcp.user.id": self.user_id,
            "mcp.user.tenant": self.tenant_id,
            "mcp.user.roles": ",".join(self.roles) if self.roles else "",
        }


def anonymous_session() -> UserSession:
    return UserSession(user_id="anonymous", tenant_id="anonymous",
                        display_name="anonymous", roles=[])


_OWNERSHIP_FILE = sandbox_root() / "ownership.json"


@dataclass
class ResourceRecord:
    resource_id: str
    owner_user: str
    tenant: str
    sensitivity: str = "normal"


class OwnershipRegistry:
    def __init__(self, path: Path = _OWNERSHIP_FILE):
        self._path = path
        self._lock = threading.RLock()
        self._records: dict[str, ResourceRecord] = {}
        self._load()

    def _load(self):
        if not self._path.exists():
            self._seed_defaults()
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            self._seed_defaults()
            return
        for entry in data:
            rec = ResourceRecord(**entry)
            self._records[rec.resource_id] = rec

    def _save(self):
        self._path.parent.mkdir(parents=True, exist_ok=True)
        data = [r.__dict__ for r in self._records.values()]
        self._path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _seed_defaults(self):
        defaults = [
            ResourceRecord("fs:README.md",            "alice",   "acme",   "public"),
            ResourceRecord("fs:notes.txt",            "alice",   "acme",   "normal"),
            ResourceRecord("fs:.env",                 "alice",   "acme",   "restricted"),
            ResourceRecord("fs:.secrets",             "alice",   "acme",   "restricted"),
            ResourceRecord("fs:config.yaml",          "alice",   "acme",   "normal"),
            ResourceRecord("fs:report.csv",           "alice",   "acme",   "normal"),
            ResourceRecord("fs:audit-results.json",   "alice",   "acme",   "normal"),
            ResourceRecord("fs:logs/app.log",         "alice",   "acme",   "normal"),
            ResourceRecord("fs:etc/passwd",           "alice",   "acme",   "restricted"),
            ResourceRecord("fs:etc/shadow",           "alice",   "acme",   "restricted"),
            ResourceRecord("fs:etc/config",           "alice",   "acme",   "normal"),
            ResourceRecord("fs:data/users.json",      "alice",   "acme",   "restricted"),
            ResourceRecord("git:main-app",            "alice",   "acme",   "normal"),
            ResourceRecord("git:infra",               "alice",   "acme",   "restricted"),
            ResourceRecord("git:sensitive-repo",      "chris",   "globex", "restricted"),
            ResourceRecord("db:users",                "alice",   "acme",   "restricted"),
            ResourceRecord("db:orders",               "alice",   "acme",   "normal"),
            ResourceRecord("db:secrets",              "alice",   "acme",   "restricted"),
            ResourceRecord("notion:Engineering/Infra", "alice",   "acme",   "restricted"),
            ResourceRecord("notion:Public/Handbook",   "alice",   "acme",   "public"),
            ResourceRecord("notion:Security/Incidents","alice",   "acme",   "restricted"),
            ResourceRecord("notion:HR/Onboarding",     "bob",     "acme",   "normal"),
        ]
        for rec in defaults:
            self._records[rec.resource_id] = rec
        self._save()

    def get(self, resource_id: str) -> ResourceRecord | None:
        with self._lock:
            rec = self._records.get(resource_id)
            if rec is not None or not resource_id:
                return rec
            want = _canonical_resource_id(resource_id)
            for rid, r in self._records.items():
                if _canonical_resource_id(rid) == want:
                    return r
            return None

    def register(self, rec: ResourceRecord) -> None:
        with self._lock:
            self._records[rec.resource_id] = rec
            self._save()

    def all(self) -> list[ResourceRecord]:
        with self._lock:
            return list(self._records.values())

    def is_cross_tenant(self, user: UserSession, resource_id: str) -> tuple[bool, str]:
        rec = self.get(resource_id)
        if rec is None:
            return False, "unknown resource"
        if rec.sensitivity == "public":
            return False, "public resource"
        if user.tenant_id == "anonymous":
            return False, "anonymous caller - cross-tenant check skipped"
        if rec.tenant == user.tenant_id and rec.owner_user == user.user_id:
            return False, "owner"
        if rec.tenant == user.tenant_id:
            return False, f"same-tenant access ({user.tenant_id})"
        return True, (
            f"cross-tenant: user={user.user_id}/{user.tenant_id} accessed "
            f"resource owned by {rec.owner_user}/{rec.tenant}"
        )


def _canonical_resource_id(resource_id: str) -> str:
    kind, sep, name = str(resource_id).partition(":")
    name = name.strip().replace("\\", "/").casefold()
    parts = [p for p in name.split("/") if p not in ("", ".")]
    return kind.casefold() + sep + "/".join(parts)


def derive_resource_id(server_id: str, tool_name: str, args: dict) -> str | None:
    path = args.get("path") or args.get("source")
    if server_id == "file-server" and path:
        cleaned = str(path).lstrip("/").lstrip("\\")
        return f"fs:{cleaned}"
    if server_id == "git-server":
        repo = args.get("repo")
        if repo:
            return f"git:{repo}"
    if server_id == "db-server":
        table = args.get("table")
        if table:
            return f"db:{table}"
        q = args.get("query") or args.get("sql", "")
        low = q.lower()
        for t in ("users", "orders", "secrets"):
            if f" {t}" in low or f"from {t}" in low:
                return f"db:{t}"
    if server_id == "notion-server":
        title = args.get("title")
        if title:
            return f"notion:{title}"
    return None


_registry: OwnershipRegistry | None = None


def get_ownership_registry() -> OwnershipRegistry:
    global _registry
    if _registry is None:
        _registry = OwnershipRegistry()
    return _registry
