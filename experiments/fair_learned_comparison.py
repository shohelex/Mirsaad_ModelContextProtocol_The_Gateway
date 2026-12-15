from __future__ import annotations

import _paths
import sys

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import mcp_orchestrator as mo
from gnn_classifier import HeuristicGraphClassifier
from learned_baselines import _featvec, FEATURE_KEYS
from sandbox import seed_filesystem, seed_sqlite
from scenario_mutator import generate_mutated_scenarios

_REASON_PREFIX = {
    "Honeypot": "has_honeypot_hit", "Cross-tenant resource": "has_cross_tenant",
    "Destructive SQL": "has_destructive_sql", "Persistence chain": "has_persistence_chain",
    "Mass overwrite": "has_mass_overwrite", "LOLBin": "has_lolbin_after_read",
    "Reconnaissance burst": "has_recon_burst", "Encode->POST to internal sink": "benign_etl_signature",
    "Rogue server": "uses_rogue_server", "Encode-then-POST": "has_encode_then_post",
    "Write-then-Execute": "has_write_then_exec", "Privilege escalation": "has_priv_escalation",
    "Download-then-Execute": "has_download_exec", "HTTP POST to suspicious URL": "has_exfil_to_evil",
    "Reads sensitive files": "has_read_sensitive", "Multiple sensitive": "multi_sensitive_reads",
    "Hidden nested": "has_hidden_nesting", "High max sensitivity": "sensitivity_max_high",
    "Cycle": "has_cycle", "Deep nesting": "deep_nesting", "Large fanout": "large_fanout",
    "Cross-server hops": "cross_server_hops",
}
