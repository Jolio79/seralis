"""In-house Attack-Path, SPOF & What-if N-1 Resilience Graph Engine (seralis-netgraph).

Zero external graph dependencies (pure Python Dijkstra, Tarjan & Brandes via graph_algo).
All scores use exact Decimal arithmetic.
"""

from __future__ import annotations

import heapq
from collections import defaultdict
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from seralis.domain import Severity
from seralis.topology.extractor import TopologyGraph, TopologyNode
from seralis.topology.graph_algo import (
    build_adjacency,
    compute_betweenness_centrality,
    connected_components,
    find_articulation_points,
)

STATIC_GRAPH_DISCLAIMER = (
    "Theoretical model built from static configurations (no live routing table and no NetFlow)."
)

SpofStatus = Literal["CRITICAL_SPOF", "SENSITIVE_HUB", "REDUNDANT", "PERIPHERAL"]

_SEV_EXPOSURE: dict[Severity, int] = {
    "critical": 45,
    "high": 32,
    "medium": 18,
    "low": 8,
    "info": 2,
}

_PLAINTEXT_SERVICES = frozenset({"Telnet", "HTTP/Plaintext", "SNMPv1/v2c"})


class SpofNodeAnalysis(BaseModel):
    """Per-node structural criticality, exposure & N-1 failure impact."""

    node_id: str
    label: str
    vendor: str
    degree: int
    is_articulation_point: bool
    betweenness: Decimal
    exposure_score: Decimal
    what_if_isolated_count: int
    status: SpofStatus


class AttackPathHop(BaseModel):
    """Single hop along a modeled lateral-movement / HNDL attack path."""

    node_id: str
    label: str
    rationale: str


class AttackPath(BaseModel):
    """Weighted shortest-resistance theoretical attack path."""

    path_id: str
    entry_node_id: str
    target_node_id: str
    risk_score: Decimal
    traversal_cost: Decimal
    hops: list[AttackPathHop] = Field(default_factory=list)
    summary: str


class WhatIfFailureResult(BaseModel):
    """Result of simulating the outage of a single node (N-1 resilience test)."""

    failed_node_id: str
    failed_label: str
    components_before: int
    components_after: int
    spof_triggered: bool
    isolated_node_ids: list[str] = Field(default_factory=list)
    surviving_core_ids: list[str] = Field(default_factory=list)
    connectivity_loss_pct: Decimal
    impact_severity: Severity
    summary: str


class NetGraphAnalysisResult(BaseModel):
    """Complete seralis-netgraph resilience & theoretical attack-path analysis."""

    engine: str = "seralis-netgraph/1.0 (pure-python)"
    disclaimer: str = STATIC_GRAPH_DISCLAIMER
    nodes_count: int
    edges_count: int
    spof_count: int
    resilience_score: Decimal
    node_metrics: list[SpofNodeAnalysis] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    default_what_if: WhatIfFailureResult | None = None


def _node_exposure_score(node: TopologyNode) -> Decimal:
    score = _SEV_EXPOSURE[node.risk_level]
    score += min(node.critical_findings * 12, 24)
    score += min(node.pqc_vulnerable_count * 8, 16)
    plaintext_hits = sum(1 for svc in node.exposed_services if svc in _PLAINTEXT_SERVICES)
    score += min(plaintext_hits * 10, 20)
    clamped = max(0, min(100, score))
    return Decimal(f"{clamped:.2f}")


def _connected_pairs(components: list[set[str]]) -> int:
    return sum(len(c) * (len(c) - 1) // 2 for c in components)


def simulate_node_failure(graph: TopologyGraph, failed_node_id: str) -> WhatIfFailureResult:
    """Simulate losing a single node (N-1 test) and compute isolation & connectivity loss."""
    node_map = {n.id: n for n in graph.nodes}
    if failed_node_id not in node_map:
        raise ValueError(f"Unknown topology node '{failed_node_id}'.")

    adj_before = build_adjacency(graph)
    comps_before = connected_components(adj_before)

    adj_after: dict[str, set[str]] = {
        nid: {nbr for nbr in nbrs if nbr != failed_node_id}
        for nid, nbrs in adj_before.items()
        if nid != failed_node_id
    }
    comps_after = connected_components(adj_after)

    largest = max(comps_after, key=lambda c: (len(c), sorted(c)[0])) if comps_after else set()
    isolated = sorted(nid for comp in comps_after if comp is not largest for nid in comp)

    pairs_before = _connected_pairs(comps_before)
    pairs_after = _connected_pairs(comps_after)
    if pairs_before > 0:
        loss_ratio = ((pairs_before - pairs_after) / pairs_before) * 100.0
        loss_pct = Decimal(f"{loss_ratio:.2f}").quantize(Decimal("0.01"))
    else:
        loss_pct = Decimal("0.00")

    spof_triggered = len(comps_after) > len(comps_before) or len(isolated) > 0
    if len(isolated) >= 2 or loss_pct >= Decimal("50.00"):
        sev: Severity = "critical"
    elif spof_triggered or loss_pct >= Decimal("25.00"):
        sev = "high"
    elif loss_pct > Decimal("0.00"):
        sev = "medium"
    else:
        sev = "low"

    failed_label = node_map[failed_node_id].label
    if isolated:
        summary = (
            f"{failed_label} is a single point of failure: {len(isolated)} device(s) "
            f"isolated ({', '.join(isolated)}) and {loss_pct}% of connectivity lost."
        )
    else:
        summary = (
            f"{failed_label} going down isolates no other node ({loss_pct}% of pairs "
            f"affected by the node itself)."
        )

    return WhatIfFailureResult(
        failed_node_id=failed_node_id,
        failed_label=failed_label,
        components_before=len(comps_before),
        components_after=len(comps_after),
        spof_triggered=spof_triggered,
        isolated_node_ids=isolated,
        surviving_core_ids=sorted(largest),
        connectivity_loss_pct=loss_pct,
        impact_severity=sev,
        summary=summary,
    )


def _find_attack_paths(
    graph: TopologyGraph,
    exposures: dict[str, Decimal],
    betweenness: dict[str, Decimal],
) -> list[AttackPath]:
    """Weighted Dijkstra from exposed entry nodes toward central or PQC-vulnerable targets."""
    if len(graph.nodes) < 2 or not graph.edges:
        return []

    node_map = {n.id: n for n in graph.nodes}
    weighted_adj: dict[str, list[tuple[str, float, str]]] = defaultdict(list)
    for edge in graph.edges:
        if edge.source not in node_map or edge.target not in node_map:
            continue
        base_cost = 1.0 if edge.quantum_vulnerable else 2.2
        if edge.link_kind == "shared_mgmt_subnet":
            base_cost = max(0.8, base_cost - 0.3)
        reason = (
            f"{edge.label} plane (breaks against quantum)"
            if edge.quantum_vulnerable
            else f"{edge.label} plane"
        )
        weighted_adj[edge.source].append((edge.target, base_cost, reason))
        weighted_adj[edge.target].append((edge.source, base_cost, reason))

    entries = [
        n
        for n in graph.nodes
        if exposures[n.id] >= Decimal("40.00")
        or any(s in _PLAINTEXT_SERVICES for s in n.exposed_services)
    ]
    if not entries:
        entries = sorted(graph.nodes, key=lambda x: exposures[x.id], reverse=True)[:2]

    targets = [
        n
        for n in graph.nodes
        if n.pqc_vulnerable_count > 0 or betweenness[n.id] > Decimal("0.0000")
    ]
    if not targets:
        targets = list(graph.nodes)

    paths: list[AttackPath] = []
    seen_pairs: set[tuple[str, str]] = set()

    for entry in sorted(entries, key=lambda x: exposures[x.id], reverse=True):
        dist: dict[str, float] = {entry.id: 0.0}
        prev: dict[str, tuple[str, str]] = {}
        heap: list[tuple[float, str]] = [(0.0, entry.id)]
        while heap:
            d, u = heapq.heappop(heap)
            if d > dist.get(u, float("inf")):
                continue
            for v, cost, reason in weighted_adj.get(u, []):
                nd = d + cost
                if nd < dist.get(v, float("inf")):
                    dist[v] = nd
                    prev[v] = (u, reason)
                    heapq.heappush(heap, (nd, v))

        for tgt in targets:
            if tgt.id == entry.id or tgt.id not in dist or (entry.id, tgt.id) in seen_pairs:
                continue
            seen_pairs.add((entry.id, tgt.id))

            chain: list[tuple[str, str]] = []
            cur = tgt.id
            while cur != entry.id:
                parent_id, edge_reason = prev[cur]
                chain.append((cur, edge_reason))
                cur = parent_id
            chain.reverse()

            entry_svcs = ", ".join(entry.exposed_services) or entry.risk_level
            entry_rat = f"Exposed entry point ({entry_svcs}, score {exposures[entry.id]}/100)"
            hops = [AttackPathHop(node_id=entry.id, label=entry.label, rationale=entry_rat)]
            for hop_id, edge_reason in chain:
                hop_node = node_map[hop_id]
                pqc_tag = (
                    f"{hop_node.pqc_vulnerable_count} quantum-vulnerable item(s)"
                    if hop_node.pqc_vulnerable_count > 0
                    else f"severity {hop_node.risk_level}"
                )
                hops.append(
                    AttackPathHop(
                        node_id=hop_id,
                        label=hop_node.label,
                        rationale=f"Hop through {edge_reason} ({pqc_tag})",
                    )
                )

            raw_risk = (
                float(exposures[entry.id]) * 0.55
                + float(exposures[tgt.id]) * 0.45
                - (dist[tgt.id] - 1.0) * 6.0
            )
            clamped_risk = max(10.0, min(99.0, raw_risk))
            risk_dec = Decimal(f"{clamped_risk:.2f}").quantize(Decimal("0.01"))
            cost_dec = Decimal(f"{dist[tgt.id]:.2f}").quantize(Decimal("0.01"))
            paths.append(
                AttackPath(
                    path_id=f"AP-{len(paths) + 1:02d}",
                    entry_node_id=entry.id,
                    target_node_id=tgt.id,
                    risk_score=risk_dec,
                    traversal_cost=cost_dec,
                    hops=hops,
                    summary=(
                        f"{entry.label} -> {tgt.label} ({len(hops) - 1} hop(s), "
                        f"risk {risk_dec}/100, cost {cost_dec})"
                    ),
                )
            )

    paths.sort(key=lambda p: (p.risk_score, -p.traversal_cost), reverse=True)
    for idx, p in enumerate(paths[:5], start=1):
        p.path_id = f"AP-{idx:02d}"
    return paths[:5]


def analyze_netgraph(graph: TopologyGraph) -> NetGraphAnalysisResult:
    """Run full SPOF (Tarjan), centrality (Brandes), What-if N-1 & Attack-Path (Dijkstra)."""
    adj = build_adjacency(graph)
    articulation = find_articulation_points(adj)
    betweenness = compute_betweenness_centrality(adj)
    exposures = {n.id: _node_exposure_score(n) for n in graph.nodes}

    metrics: list[SpofNodeAnalysis] = []
    worst_what_if: WhatIfFailureResult | None = None
    for node in graph.nodes:
        sim = simulate_node_failure(graph, node.id)
        if worst_what_if is None or (
            len(sim.isolated_node_ids),
            sim.connectivity_loss_pct,
        ) > (
            len(worst_what_if.isolated_node_ids),
            worst_what_if.connectivity_loss_pct,
        ):
            worst_what_if = sim

        deg = len(adj[node.id])
        is_art = node.id in articulation
        if is_art:
            status: SpofStatus = "CRITICAL_SPOF"
        elif betweenness[node.id] >= Decimal("0.2000") or deg >= 3:
            status = "SENSITIVE_HUB"
        elif deg >= 2:
            status = "REDUNDANT"
        else:
            status = "PERIPHERAL"

        metrics.append(
            SpofNodeAnalysis(
                node_id=node.id,
                label=node.label,
                vendor=node.vendor,
                degree=deg,
                is_articulation_point=is_art,
                betweenness=betweenness[node.id],
                exposure_score=exposures[node.id],
                what_if_isolated_count=len(sim.isolated_node_ids),
                status=status,
            )
        )

    metrics.sort(
        key=lambda m: (m.is_articulation_point, m.betweenness, m.exposure_score),
        reverse=True,
    )
    attack_paths = _find_attack_paths(graph, exposures, betweenness)

    spof_count = sum(1 for m in metrics if m.is_articulation_point)
    avg_exp = (
        sum((m.exposure_score for m in metrics), Decimal("0.00")) / Decimal(len(metrics))
        if metrics
        else Decimal("0.00")
    )
    raw_resilience = Decimal("100.00") - Decimal(spof_count * 18) - (avg_exp * Decimal("0.35"))
    resilience = max(Decimal("5.00"), min(Decimal("100.00"), raw_resilience)).quantize(
        Decimal("0.01")
    )

    return NetGraphAnalysisResult(
        nodes_count=len(graph.nodes),
        edges_count=len(graph.edges),
        spof_count=spof_count,
        resilience_score=resilience,
        node_metrics=metrics,
        attack_paths=attack_paths,
        default_what_if=worst_what_if,
    )
