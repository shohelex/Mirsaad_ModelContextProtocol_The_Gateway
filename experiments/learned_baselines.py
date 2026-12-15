from __future__ import annotations

import _paths
import logging

import numpy as np

from mcp_orchestrator import SCENARIOS as BASE_SCENARIOS
from scenario_mutator import generate_mutated_scenarios

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

FEATURE_KEYS = [
    "depth", "chain_length", "max_fanout", "node_count", "edge_count",
    "sensitivity_max", "sensitivity_mean", "has_encode_then_post",
    "has_read_sensitive", "has_hidden_nesting", "has_cycle", "uses_rogue_server",
    "unique_tools", "unique_servers", "server_transitions", "nested_call_count",
    "total_latency_ms", "mean_latency_ms", "total_lock_wait_ms",
    "lock_contention_count", "max_nesting_depth",
]


def _featvec(features: dict) -> np.ndarray:
    return np.array([float(features.get(k, 0) or 0) for k in FEATURE_KEYS], dtype=float)
