"""Inferred logical topology & seralis-netgraph attack-path / N-1 engine."""

from __future__ import annotations

from seralis.topology.extractor import (
    INFERRED_TOPOLOGY_DISCLAIMER,
    TopologyEdge,
    TopologyGraph,
    TopologyNode,
    extract_logical_topology,
)
from seralis.topology.graph_algo import (
    compute_betweenness_centrality,
    find_articulation_points,
)
from seralis.topology.netgraph import (
    STATIC_GRAPH_DISCLAIMER,
    AttackPath,
    AttackPathHop,
    NetGraphAnalysisResult,
    SpofNodeAnalysis,
    SpofStatus,
    WhatIfFailureResult,
    analyze_netgraph,
    simulate_node_failure,
)

__all__ = [
    "INFERRED_TOPOLOGY_DISCLAIMER",
    "STATIC_GRAPH_DISCLAIMER",
    "AttackPath",
    "AttackPathHop",
    "NetGraphAnalysisResult",
    "SpofNodeAnalysis",
    "SpofStatus",
    "TopologyEdge",
    "TopologyGraph",
    "TopologyNode",
    "WhatIfFailureResult",
    "analyze_netgraph",
    "compute_betweenness_centrality",
    "extract_logical_topology",
    "find_articulation_points",
    "simulate_node_failure",
]
