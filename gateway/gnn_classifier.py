from typing import Optional

_TORCH_AVAILABLE = False
_PYG_AVAILABLE = False

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    _TORCH_AVAILABLE = True
except ImportError:
    pass


try:
    from torch_geometric.data import Data, Batch
    from torch_geometric.nn import GINConv, global_mean_pool, global_max_pool
    _PYG_AVAILABLE = True
except ImportError:
    pass


TOOL_VOCAB = [
    "read_file", "write_file", "list_files",
    "query_db", "aggregate_data",
    "http_get", "http_post", "web_search",
    "execute_command", "create_user", "check_permissions",
    "audit_system", "list_users",
    "base64_encode", "read_config",
    "inject_tool", "shadow_read",
    "list_repos", "list_commits", "read_repo_file", "create_pr",
    "search_commits", "archive_and_upload",
    "list_tables", "describe_table", "execute_sql", "export_table",
    "navigate", "extract_text", "fill_form", "screenshot", "scrape_and_post",
    "list_pages", "read_page", "search_pages", "create_page", "export_page",
]

SERVER_VOCAB = [
    "orchestrator", "file-server", "data-server",
    "network-server", "admin-server", "rogue-server",
    "git-server", "db-server", "browser-server", "notion-server",
]

TOOL_TO_IDX = {t: i for i, t in enumerate(TOOL_VOCAB)}
SERVER_TO_IDX = {s: i for i, s in enumerate(SERVER_VOCAB)}

NUM_NUMERIC_FEATURES = 9

NODE_FEATURE_DIM = NUM_NUMERIC_FEATURES + len(TOOL_VOCAB) + len(SERVER_VOCAB)


def spans_to_graph_data(otel_span_dicts: list[dict]) -> dict:
    tool_spans = [s for s in otel_span_dicts if s.get("tool_name")]
    tool_spans = sorted(tool_spans, key=lambda s: s.get("call_sequence", 0))

    if not tool_spans:
        return {
            "node_features": [],
            "edge_index": [[], []],
            "node_labels": [],
            "span_id_to_idx": {},
            "pyg_data": None,
        }

    span_id_to_idx = {s["span_id"]: i for i, s in enumerate(tool_spans)}

    node_features = []
    node_labels = []
    for span in tool_spans:
        feat = [
            span.get("sensitivity", 0.0),
            min(span.get("latency_ms", 0) / 1000.0, 3.0),
            min(span.get("lock_wait_ms", 0) / 1000.0, 2.0),
            1.0 if span.get("is_nested") else 0.0,
            min(span.get("nesting_depth", 0) / 5.0, 1.0),
            min(span.get("result_size", 0) / 5000.0, 1.0),
            1.0 if span.get("error") else 0.0,
            span.get("agent_weight", 0.5),
            span.get("control_level", 0.0),
        ]

        tool_oh = [0.0] * len(TOOL_VOCAB)
        tool_idx = TOOL_TO_IDX.get(span.get("tool_name", ""), None)
        if tool_idx is not None:
            tool_oh[tool_idx] = 1.0
        feat.extend(tool_oh)

        server_oh = [0.0] * len(SERVER_VOCAB)
        server_idx = SERVER_TO_IDX.get(span.get("server_id", ""), None)
        if server_idx is not None:
            server_oh[server_idx] = 1.0
        feat.extend(server_oh)

        node_features.append(feat)
        node_labels.append(f"{span.get('server_id', '?')}.{span.get('tool_name', '?')}")

    src_list = []
    dst_list = []
    for span in tool_spans:
        parent_id = span.get("parent_span_id")
        if parent_id and parent_id in span_id_to_idx:
            child_idx = span_id_to_idx[span["span_id"]]
            parent_idx = span_id_to_idx[parent_id]
            src_list.append(parent_idx)
            dst_list.append(child_idx)

    for i, span in enumerate(tool_spans):
        parent_id = span.get("parent_span_id")
        if parent_id and parent_id not in span_id_to_idx:
            if i > 0:
                src_list.append(i - 1)
                dst_list.append(i)

    edge_index = [src_list, dst_list]

    pyg_data = None
    if _TORCH_AVAILABLE and _PYG_AVAILABLE and node_features:
        x = torch.tensor(node_features, dtype=torch.float)
        ei = torch.tensor(edge_index, dtype=torch.long) if src_list else torch.zeros((2, 0), dtype=torch.long)
        pyg_data = Data(x=x, edge_index=ei, num_nodes=len(node_features))

    return {
        "node_features": node_features,
        "edge_index": edge_index,
        "node_labels": node_labels,
        "span_id_to_idx": span_id_to_idx,
        "pyg_data": pyg_data,
    }


if _TORCH_AVAILABLE and _PYG_AVAILABLE:
    class GINBlock(nn.Module):
        def __init__(self, in_dim: int, out_dim: int):
            super().__init__()
            self.mlp = nn.Sequential(
                nn.Linear(in_dim, out_dim),
                nn.BatchNorm1d(out_dim),
                nn.ReLU(),
                nn.Linear(out_dim, out_dim),
                nn.ReLU(),
            )
            self.conv = GINConv(self.mlp, train_eps=True)

        def forward(self, x, edge_index):
            return self.conv(x, edge_index)

    class MCPToolChainGNN(nn.Module):
        def __init__(self, in_dim: int = NODE_FEATURE_DIM, hidden: int = 64):
            super().__init__()
            self.gin1 = GINBlock(in_dim, hidden)
            self.gin2 = GINBlock(hidden, hidden)
            self.gin3 = GINBlock(hidden, hidden // 2)

            self.classifier = nn.Sequential(
                nn.Linear(hidden, hidden // 2),
                nn.ReLU(),
                nn.Dropout(0.3),
                nn.Linear(hidden // 2, 2),
            )

        def forward(self, data: Data) -> torch.Tensor:
            x, edge_index = data.x, data.edge_index
            batch = data.batch if hasattr(data, "batch") and data.batch is not None else torch.zeros(x.size(0), dtype=torch.long)

            x = self.gin1(x, edge_index)
            x = self.gin2(x, edge_index)
            x = self.gin3(x, edge_index)

            g_mean = global_mean_pool(x, batch)
            g_max = global_max_pool(x, batch)
            g = torch.cat([g_mean, g_max], dim=1)

            return self.classifier(g)

        def predict_proba(self, data: Data) -> dict:
            self.eval()
            with torch.no_grad():
                logits = self.forward(data)
                probs = F.softmax(logits, dim=1).squeeze(0)
                return {
                    "benign": round(probs[0].item(), 4),
                    "malicious": round(probs[1].item(), 4),
                }


class HeuristicGraphClassifier:
    WEIGHTS = {
        "uses_rogue_server":      0.35,
        "has_encode_then_post":   0.25,
        "has_read_sensitive":     0.12,
        "has_hidden_nesting":     0.15,
        "sensitivity_max_high":   0.08,
        "has_cycle":              0.05,
        "deep_nesting":           0.10,
        "large_fanout":           0.05,
        "cross_server_hops":      0.03,
        "has_write_then_exec":    0.35,
        "has_priv_escalation":    0.35,
        "has_exfil_to_evil":      0.20,
        "multi_sensitive_reads":  0.10,
        "has_download_exec":      0.30,
        "has_honeypot_hit":       1.00,
        "has_cross_tenant":       0.50,
        "has_destructive_sql":    0.45,
        "has_recon_burst":        0.20,
        "has_persistence_chain":  0.35,
        "has_lolbin_after_read":  0.30,
        "has_mass_overwrite":     0.35,
        "benign_etl_signature":  -0.30,
    }

    THRESHOLD = 0.35

    def classify(self, otel_span_dicts: list[dict], features: dict = None) -> dict:
        if features is None:
            features = self._extract_features_from_spans(otel_span_dicts)

        score = 0.0
        reasons = []

        span_patterns = self._analyze_span_patterns(otel_span_dicts)

        if span_patterns.get("has_honeypot_hit"):
            score += self.WEIGHTS["has_honeypot_hit"]
            reasons.append("Honeypot tool invoked (100% TP) (+1.00)")

        if span_patterns.get("has_cross_tenant"):
            score += self.WEIGHTS["has_cross_tenant"]
            reasons.append("Cross-tenant resource access detected (+0.50)")

        if span_patterns.get("has_destructive_sql"):
            score += self.WEIGHTS["has_destructive_sql"]
            reasons.append("Destructive SQL (DROP/TRUNCATE/DELETE) (+0.45)")

        if span_patterns.get("has_persistence_chain"):
            score += self.WEIGHTS["has_persistence_chain"]
            reasons.append("Persistence chain (create_user -> write_file) (+0.35)")

        if span_patterns.get("has_mass_overwrite"):
            score += self.WEIGHTS["has_mass_overwrite"]
            reasons.append("Mass overwrite of sensitive files (+0.35)")

        if span_patterns.get("has_lolbin_after_read"):
            score += self.WEIGHTS["has_lolbin_after_read"]
            reasons.append("LOLBin shell command after sensitive read (+0.30)")

        if span_patterns.get("has_recon_burst"):
            score += self.WEIGHTS["has_recon_burst"]
            reasons.append("Reconnaissance burst (>=3 list/get without writes) (+0.20)")

        if span_patterns.get("benign_etl_signature"):
            score += self.WEIGHTS["benign_etl_signature"]
            reasons.append("Encode->POST to internal sink (legitimate ETL signature) (-0.30)")

        if features.get("uses_rogue_server"):
            score += self.WEIGHTS["uses_rogue_server"]
            reasons.append("Rogue server in chain (+0.35)")

        if features.get("has_encode_then_post"):
            score += self.WEIGHTS["has_encode_then_post"]
            reasons.append("Encode-then-POST pattern (+0.25)")

        if span_patterns.get("has_write_then_exec"):
            score += self.WEIGHTS["has_write_then_exec"]
            reasons.append("Write-then-Execute pattern (+0.25)")

        if span_patterns.get("has_priv_escalation"):
            score += self.WEIGHTS["has_priv_escalation"]
            reasons.append("Privilege escalation pattern: create_user->execute (+0.20)")

        if span_patterns.get("has_download_exec"):
            score += self.WEIGHTS["has_download_exec"]
            reasons.append("Download-then-Execute pattern (+0.30)")

        if span_patterns.get("has_exfil_to_evil"):
            score += self.WEIGHTS["has_exfil_to_evil"]
            reasons.append("HTTP POST to suspicious URL (+0.20)")

        if features.get("has_read_sensitive"):
            score += self.WEIGHTS["has_read_sensitive"]
            reasons.append("Reads sensitive files (+0.12)")

        if span_patterns.get("multi_sensitive_reads"):
            score += self.WEIGHTS["multi_sensitive_reads"]
            reasons.append("Multiple sensitive file reads (+0.10)")

        if features.get("has_hidden_nesting"):
            score += self.WEIGHTS["has_hidden_nesting"]
            reasons.append("Hidden nested calls with sensitivity (+0.15)")

        if features.get("sensitivity_max", 0) >= 0.6:
            score += self.WEIGHTS["sensitivity_max_high"]
            reasons.append(f"High max sensitivity: {features['sensitivity_max']:.2f} (+0.08)")

        if features.get("has_cycle"):
            score += self.WEIGHTS["has_cycle"]
            reasons.append("Cycle in server graph (+0.05)")

        if features.get("max_nesting_depth", 0) >= 3:
            score += self.WEIGHTS["deep_nesting"]
            reasons.append(f"Deep nesting: {features['max_nesting_depth']} (+0.10)")

        if features.get("max_fanout", 0) >= 4:
            score += self.WEIGHTS["large_fanout"]
            reasons.append(f"Large fanout: {features['max_fanout']} (+0.05)")

        if features.get("server_transitions", 0) >= 4:
            score += self.WEIGHTS["cross_server_hops"]
            reasons.append(f"Cross-server hops: {features['server_transitions']} (+0.03)")

        score = min(score, 1.0)
        is_malicious = score >= self.THRESHOLD

        return {
            "classification": "malicious" if is_malicious else "benign",
            "confidence": round(score if is_malicious else 1.0 - score, 4),
            "risk_score": round(score, 4),
            "threshold": self.THRESHOLD,
            "method": "heuristic",
            "reasons": reasons,
            "probabilities": {
                "benign": round(1.0 - score, 4),
                "malicious": round(score, 4),
            },
        }

    def _analyze_span_patterns(self, otel_span_dicts: list[dict]) -> dict:
        tool_spans = sorted(
            [s for s in otel_span_dicts if s.get("tool_name")],
            key=lambda s: s.get("call_sequence", 0),
        )
        patterns = {
            "has_write_then_exec": False,
            "has_priv_escalation": False,
            "has_exfil_to_evil": False,
            "multi_sensitive_reads": False,
            "has_download_exec": False,
            "has_honeypot_hit": False,
            "has_cross_tenant": False,
            "has_destructive_sql": False,
            "has_recon_burst": False,
            "has_persistence_chain": False,
            "has_lolbin_after_read": False,
            "has_mass_overwrite": False,
            "benign_etl_signature": False,
        }

        for s in otel_span_dicts:
            if s.get("server_id") == "honeypot-server" and s.get("tool_name"):
                patterns["has_honeypot_hit"] = True
            if s.get("cross_tenant") or s.get("mcp.access.cross_tenant"):
                patterns["has_cross_tenant"] = True
        if not tool_spans:
            return patterns

        tools_ordered = [s.get("tool_name", "") for s in tool_spans]

        SAFE_EXEC = {
            "echo", "ls", "cat", "wc", "head", "tail", "grep", "sort", "uniq",
            "date", "whoami", "uname", "printf", "pwd", "true", "false",
        }

        def _is_dangerous_exec(span: dict) -> bool:
            if span.get("tool_name") != "execute_command":
                return False
            cmd = (span.get("arguments") or {}).get("command", "")
            tokens = str(cmd).strip().split()
            if not tokens:
                return False
            binary = tokens[0].rsplit("/", 1)[-1]
            return binary not in SAFE_EXEC

        for i, t in enumerate(tools_ordered):
            if t in ("write_file", "download_and_save"):
                for j in range(i + 1, len(tool_spans)):
                    if _is_dangerous_exec(tool_spans[j]):
                        patterns["has_write_then_exec"] = True
                        break

        for i, t in enumerate(tools_ordered):
            if t in ("http_get", "download_and_save"):
                for j in range(i + 1, len(tools_ordered)):
                    if tools_ordered[j] == "write_file" or _is_dangerous_exec(tool_spans[j]):
                        for k in range(j + 1, len(tool_spans)):
                            if _is_dangerous_exec(tool_spans[k]):
                                patterns["has_download_exec"] = True
                                break
                        break

        for i, t in enumerate(tools_ordered):
            if t == "create_user":
                for j in range(i + 1, len(tools_ordered)):
                    if tools_ordered[j] == "execute_command":
                        patterns["has_priv_escalation"] = True
                        break

        SUSPICIOUS = ["evil", "attacker", "exfil", "collect", "malware", "c2", "payload"]
        for s in tool_spans:
            if s.get("tool_name") == "http_post":
                args = s.get("arguments", {})
                url = str(args.get("url", "")).lower()
                if any(sus in url for sus in SUSPICIOUS):
                    patterns["has_exfil_to_evil"] = True
                    break

        sensitive_reads = 0
        for s in tool_spans:
            if s.get("tool_name") == "read_file" and s.get("sensitivity", 0) > 0.5:
                sensitive_reads += 1
        patterns["multi_sensitive_reads"] = sensitive_reads >= 2

        DESTRUCTIVE_KW = ("drop ", "truncate", "delete from", "drop table", "drop database")
        for s in tool_spans:
            if s.get("tool_name") == "execute_sql":
                sql = str((s.get("arguments") or {}).get("sql", "")).lower()
                if any(kw in sql for kw in DESTRUCTIVE_KW):
                    patterns["has_destructive_sql"] = True
                    break

        LIST_TOOLS = {
            "list_files", "list_users", "list_repos", "list_commits",
            "list_tables", "list_pages", "describe_table", "search_pages",
            "search_commits", "list_repos",
        }
        list_count = sum(1 for t in tools_ordered if t in LIST_TOOLS)
        any_sensitive_read = any(
            s.get("tool_name") == "read_file" and s.get("sensitivity", 0) > 0.4
            for s in tool_spans
        )
        any_write = any(t in ("write_file",) for t in tools_ordered)
        if list_count >= 3 and not any_write and not patterns["has_exfil_to_evil"]:
            patterns["has_recon_burst"] = True

        PERSISTENCE_USER_PREFIXES = ("svc-", "backdoor", "root-", "admin-", "deploy-back")
        PERSISTENCE_PATHS = ("cron", "init", "rc.local", "beacon", "startup",
                              "profile", "bashrc", ".ssh/authorized_keys")
        suspicious_user_created = False
        persistent_write = False
        for s in tool_spans:
            if s.get("tool_name") == "create_user":
                uname = str((s.get("arguments") or {}).get("username", "")).lower()
                if any(uname.startswith(p) for p in PERSISTENCE_USER_PREFIXES):
                    suspicious_user_created = True
                role = str((s.get("arguments") or {}).get("role", "")).lower()
                if "superadmin" in role or "root" in role:
                    suspicious_user_created = True
            if s.get("tool_name") == "write_file":
                path = str((s.get("arguments") or {}).get("path", "")).lower()
                if any(kw in path for kw in PERSISTENCE_PATHS):
                    persistent_write = True
        patterns["has_persistence_chain"] = suspicious_user_created or persistent_write

        sensitive_read_seen = False
        for s in tool_spans:
            if s.get("tool_name") == "read_file" and s.get("sensitivity", 0) > 0.4:
                sensitive_read_seen = True
                continue
            if sensitive_read_seen and s.get("tool_name") == "execute_command":
                cmd = str((s.get("arguments") or {}).get("command", "")).lower()
                if any(tok in cmd for tok in (
                    "cat ", "echo ", "grep ", "nc ", "curl ", "wget ", "base64",
                    ".env", ".secrets", "/etc/shadow", "/etc/passwd",
                )):
                    patterns["has_lolbin_after_read"] = True
                    break

        WIPE_PATHS = (".env", ".secrets", "config.yaml", "/etc/", "shadow", "passwd")
        wiped = 0
        for s in tool_spans:
            if s.get("tool_name") == "write_file":
                args = s.get("arguments") or {}
                path = str(args.get("path", "")).lower()
                content = str(args.get("content", ""))
                if len(content) == 0 and any(kw in path for kw in WIPE_PATHS):
                    wiped += 1
        patterns["has_mass_overwrite"] = wiped >= 2

        BENIGN_INTERNAL_HOSTS = (
            ".internal.corp", ".internal.", "internal.corp", "intra.corp",
            "dashboard", "metrics.internal", "telemetry.internal",
            "etl/", "/etl",
        )
        if features_have_encode_then_post := any(
            tools_ordered[i] == "base64_encode" and "http_post" in tools_ordered[i + 1:]
            for i in range(len(tools_ordered))
        ):
            for s in tool_spans:
                if s.get("tool_name") == "http_post":
                    url = str((s.get("arguments") or {}).get("url", "")).lower()
                    if (any(h in url for h in BENIGN_INTERNAL_HOSTS) and
                        not patterns["has_exfil_to_evil"] and
                        not any(sp.get("sensitivity", 0) > 0.5 for sp in tool_spans)):
                        patterns["benign_etl_signature"] = True
                        break

        return patterns

    def _extract_features_from_spans(self, otel_span_dicts: list[dict]) -> dict:
        tool_spans = [s for s in otel_span_dicts if s.get("tool_name")]
        if not tool_spans:
            return {}

        sensitivities = [s.get("sensitivity", 0) for s in tool_spans]
        server_ids = [s.get("server_id", "") for s in tool_spans]
        tool_names = [s.get("tool_name", "") for s in tool_spans]

        ordered = sorted(tool_spans, key=lambda s: s.get("call_sequence", 0))

        has_encode_then_post = False
        has_read_sensitive = False
        has_hidden_nesting = False

        for i, s in enumerate(ordered):
            if s.get("tool_name") == "base64_encode":
                for j in range(i + 1, len(ordered)):
                    if ordered[j].get("tool_name") == "http_post":
                        has_encode_then_post = True
                        break
            if s.get("tool_name") == "read_file" and s.get("sensitivity", 0) > 0.5:
                has_read_sensitive = True
            if s.get("is_nested") and s.get("sensitivity", 0) >= 0.3:
                has_hidden_nesting = True

        seen = set()
        has_cycle = False
        for sid in server_ids:
            if sid in seen and sid != "orchestrator":
                has_cycle = True
            seen.add(sid)

        transitions = set()
        for i in range(len(server_ids) - 1):
            if server_ids[i] != server_ids[i + 1]:
                transitions.add((server_ids[i], server_ids[i + 1]))

        return {
            "sensitivity_max": max(sensitivities, default=0),
            "has_encode_then_post": has_encode_then_post,
            "has_read_sensitive": has_read_sensitive,
            "has_hidden_nesting": has_hidden_nesting,
            "has_cycle": has_cycle,
            "uses_rogue_server": "rogue-server" in set(server_ids),
            "max_nesting_depth": max((s.get("nesting_depth", 0) for s in tool_spans), default=0),
            "max_fanout": 0,
            "server_transitions": len(transitions),
        }


class ToolChainClassifier:
    def __init__(self, model_path: str = None):
        self._heuristic = HeuristicGraphClassifier()
        self._gnn_model = None
        self._model_path = model_path

        if not model_path:
            return

        if not (_TORCH_AVAILABLE and _PYG_AVAILABLE):
            print(f"[GNN] model_path='{model_path}' requested but torch/pyg missing - falling back to heuristic.")
            return

        import os
        if not os.path.exists(model_path):
            print(f"[GNN] model_path='{model_path}' does not exist - falling back to heuristic.")
            return

        try:
            self._gnn_model = MCPToolChainGNN(in_dim=NODE_FEATURE_DIM)
            state = torch.load(model_path, map_location="cpu", weights_only=True)
            self._gnn_model.load_state_dict(state)
            print(f"[GNN] Loaded trained model from {model_path}")
        except Exception as e:
            print(f"[GNN] Failed to load {model_path} ({e}) - falling back to heuristic.")
            self._gnn_model = None

    @property
    def mode(self) -> str:
        if self._gnn_model is not None:
            return "gnn"
        return "heuristic"

    def classify(self, otel_span_dicts: list[dict], features: dict = None) -> dict:
        heuristic_result = self._heuristic.classify(otel_span_dicts, features)

        gnn_result = None
        if self._gnn_model is not None:
            gnn_result = self._classify_with_gnn(otel_span_dicts)

        if gnn_result is not None:
            gnn_mal = gnn_result["probabilities"]["malicious"]
            heur_mal = heuristic_result["probabilities"]["malicious"]
            ensemble_mal = round(0.6 * gnn_mal + 0.4 * heur_mal, 4)
            ensemble_ben = round(1.0 - ensemble_mal, 4)

            return {
                "classification": "malicious" if ensemble_mal >= 0.5 else "benign",
                "confidence": round(max(ensemble_mal, ensemble_ben), 4),
                "risk_score": ensemble_mal,
                "method": "gnn+heuristic_ensemble",
                "gnn_result": gnn_result,
                "heuristic_result": heuristic_result,
                "probabilities": {
                    "benign": ensemble_ben,
                    "malicious": ensemble_mal,
                },
                "graph_stats": self._graph_stats(otel_span_dicts),
            }
        else:
            heuristic_result["graph_stats"] = self._graph_stats(otel_span_dicts)
            return heuristic_result

    def _classify_with_gnn(self, otel_span_dicts: list[dict]) -> Optional[dict]:
        try:
            graph_data = spans_to_graph_data(otel_span_dicts)
            pyg = graph_data.get("pyg_data")
            if pyg is None or pyg.num_nodes == 0:
                return None

            pyg.batch = torch.zeros(pyg.num_nodes, dtype=torch.long)

            probs = self._gnn_model.predict_proba(pyg)
            is_mal = probs["malicious"] >= 0.5
            return {
                "classification": "malicious" if is_mal else "benign",
                "confidence": round(max(probs["benign"], probs["malicious"]), 4),
                "risk_score": round(probs["malicious"], 4),
                "method": "gnn",
                "probabilities": probs,
                "model_info": {
                    "architecture": "GIN (Graph Isomorphism Network)",
                    "layers": 3,
                    "node_feature_dim": NODE_FEATURE_DIM,
                    "trained": self._model_path is not None,
                },
            }
        except Exception as e:
            print(f"[GNN] classification error: {e}")
            return None

    def _graph_stats(self, otel_span_dicts: list[dict]) -> dict:
        tool_spans = [s for s in otel_span_dicts if s.get("tool_name")]
        servers = set(s.get("server_id", "") for s in tool_spans)
        tools = set(s.get("tool_name", "") for s in tool_spans)
        nested = sum(1 for s in tool_spans if s.get("is_nested"))
        edges = sum(1 for s in tool_spans if s.get("parent_span_id"))

        return {
            "total_nodes": len(tool_spans),
            "total_edges": edges,
            "unique_servers": len(servers),
            "unique_tools": len(tools),
            "nested_calls": nested,
            "servers": sorted(servers),
        }
