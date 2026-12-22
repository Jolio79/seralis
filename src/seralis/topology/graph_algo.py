"""Pure-Python graph algorithms for seralis-netgraph (Tarjan, Brandes & connected components).

Zero external graph dependencies.
"""

from __future__ import annotations

from collections import deque
from decimal import Decimal

from seralis.topology.extractor import TopologyGraph


def build_adjacency(graph: TopologyGraph) -> dict[str, set[str]]:
    """Build an undirected simple adjacency map from a TopologyGraph."""
    adj: dict[str, set[str]] = {n.id: set() for n in graph.nodes}
    for edge in graph.edges:
        if edge.source in adj and edge.target in adj and edge.source != edge.target:
            adj[edge.source].add(edge.target)
            adj[edge.target].add(edge.source)
    return adj


def connected_components(adj: dict[str, set[str]]) -> list[set[str]]:
    """Return sorted connected components of an undirected adjacency map."""
    visited: set[str] = set()
    components: list[set[str]] = []
    for node_id in sorted(adj):
        if node_id in visited:
            continue
        comp: set[str] = set()
        queue: deque[str] = deque([node_id])
        visited.add(node_id)
        while queue:
            cur = queue.popleft()
            comp.add(cur)
            for nxt in sorted(adj[cur]):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        components.append(comp)
    return components


def find_articulation_points(adj: dict[str, set[str]]) -> set[str]:
    """Tarjan's linear-time algorithm for articulation points (structural SPOFs)."""
    disc: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    articulation: set[str] = set()
    timer = 0

    def dfs(u: str) -> None:
        nonlocal timer
        timer += 1
        disc[u] = timer
        low[u] = timer
        children = 0
        for v in sorted(adj[u]):
            if v not in disc:
                children += 1
                parent[v] = u
                dfs(v)
                low[u] = min(low[u], low[v])
                if parent.get(u) is None and children > 1:
                    articulation.add(u)
                if parent.get(u) is not None and low[v] >= disc[u]:
                    articulation.add(u)
            elif v != parent.get(u):
                low[u] = min(low[u], disc[v])

    for node_id in sorted(adj):
        if node_id not in disc:
            parent[node_id] = None
            dfs(node_id)
    return articulation


def compute_betweenness_centrality(adj: dict[str, set[str]]) -> dict[str, Decimal]:
    """Brandes' unweighted betweenness centrality normalized to [0.0000, 1.0000]."""
    nodes = sorted(adj)
    n = len(nodes)
    cb: dict[str, float] = {v: 0.0 for v in nodes}
    if n <= 2:
        return {v: Decimal("0.0000") for v in nodes}

    for s in nodes:
        stack: list[str] = []
        preds: dict[str, list[str]] = {v: [] for v in nodes}
        sigma: dict[str, int] = {v: 0 for v in nodes}
        sigma[s] = 1
        dist: dict[str, int] = {v: -1 for v in nodes}
        dist[s] = 0
        q: deque[str] = deque([s])

        while q:
            v = q.popleft()
            stack.append(v)
            for w in sorted(adj[v]):
                if dist[w] < 0:
                    q.append(w)
                    dist[w] = dist[v] + 1
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    preds[w].append(v)

        delta: dict[str, float] = {v: 0.0 for v in nodes}
        while stack:
            w = stack.pop()
            for v in preds[w]:
                if sigma[w] > 0:
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                cb[w] += delta[w]

    norm = float((n - 1) * (n - 2))
    return {v: Decimal(f"{(cb[v] / norm):.4f}").quantize(Decimal("0.0001")) for v in nodes}
