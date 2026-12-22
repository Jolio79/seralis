"""End-to-end Latency, Jitter, ITU-T G.107 E-Model VoIP MOS & Mathis TCP throughput."""

from __future__ import annotations

import heapq
import math
from decimal import ROUND_HALF_UP, Decimal

from seralis.discover.models import (
    AppSuitabilityVerdict,
    EndToEndLatencyReport,
    HopLatencyBreakdown,
    LinkMedium,
    MappedLink,
    NetworkMapSnapshot,
)


def _q2(val: float) -> Decimal:
    return Decimal(str(val)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _q4(val: float) -> Decimal:
    return Decimal(str(val)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)


def _propagation_one_way_ms(link: MappedLink) -> float:
    dist = float(link.distance_km)
    medium: LinkMedium = link.medium
    if medium == "vsat_geo":
        return 252.0
    if medium == "vsat_leo":
        return 18.5
    if medium == "fh":
        return max(0.05, dist * 0.00334)
    if medium == "fiber":
        return max(0.05, dist * 0.005)
    if medium == "bgp_wan":
        return max(1.5, dist * 0.0065)
    return max(0.02, dist * 0.005)


def _g107_voip_mos(one_way_ms: float, jitter_ms: float, loss_pct: float) -> float:
    """Simplified ITU-T G.107 E-model R-factor -> MOS (1.0 .. 4.5)."""
    eff_delay = one_way_ms + 1.5 * jitter_ms + 10.0  # codec + dejitter buffer
    id_impairment = 0.024 * eff_delay + (0.11 * (eff_delay - 177.3) if eff_delay > 177.3 else 0.0)
    ie_eff = 7.0 + 30.0 * math.log(1.0 + 15.0 * max(0.0, loss_pct / 100.0))
    r_factor = max(0.0, min(100.0, 93.2 - id_impairment - ie_eff))
    if r_factor <= 0.0:
        return 1.0
    if r_factor >= 100.0:
        return 4.5
    mos = 1.0 + 0.035 * r_factor + 7e-6 * r_factor * (r_factor - 60.0) * (100.0 - r_factor)
    return max(1.0, min(4.5, mos))


def compute_end_to_end_latency(
    snapshot: NetworkMapSnapshot,
    source_node: str,
    target_node: str,
) -> EndToEndLatencyReport:
    """Compute shortest-delay E2E path from Access to Core/Edge with MOS and Mathis TCP cap."""
    nodes_by_id = {n.node_id: n for n in snapshot.nodes}
    if source_node not in nodes_by_id:
        raise ValueError(f"Unknown source node: {source_node}")
    if target_node not in nodes_by_id:
        raise ValueError(f"Unknown target node: {target_node}")

    adj: dict[str, list[tuple[str, MappedLink]]] = {nid: [] for nid in nodes_by_id}
    for link in snapshot.links:
        if link.source in adj and link.target in adj:
            adj[link.source].append((link.target, link))
            adj[link.target].append((link.source, link))

    # Dijkstra weighted by one-way delay (penalize critical/down links heavily)
    dist_map: dict[str, float] = {source_node: 0.0}
    prev_map: dict[str, tuple[str, MappedLink]] = {}
    pq: list[tuple[float, str]] = [(0.0, source_node)]

    while pq:
        cur_d, cur = heapq.heappop(pq)
        if cur == target_node:
            break
        if cur_d > dist_map.get(cur, 1e18):
            continue
        for nxt, lk in adj[cur]:
            penalty = 1500.0 if lk.health == "critical" else (15.0 if lk.health == "warn" else 0.0)
            w = _propagation_one_way_ms(lk) + float(nodes_by_id[nxt].processing_ms) + penalty
            cand = cur_d + w
            if cand < dist_map.get(nxt, 1e18):
                dist_map[nxt] = cand
                prev_map[nxt] = (cur, lk)
                heapq.heappush(pq, (cand, nxt))

    if target_node != source_node and target_node not in prev_map:
        raise ValueError(f"No path found between {source_node} and {target_node}")

    path_links: list[tuple[str, str, MappedLink]] = []
    cur = target_node
    while cur != source_node:
        p_node, lk = prev_map[cur]
        path_links.append((p_node, cur, lk))
        cur = p_node
    path_links.reverse()

    path_ids = [source_node, *[dst for _, dst, _ in path_links]]
    hops: list[HopLatencyBreakdown] = []
    one_way = float(nodes_by_id[source_node].processing_ms)
    jitter = 0.0
    survive_prob = 1.0
    bottleneck_cap = 100000.0

    for idx, (src, dst, lk) in enumerate(path_links, start=1):
        prop_ms = _propagation_one_way_ms(lk)
        proc_ms = float(nodes_by_id[dst].processing_ms)
        j_ms = float(lk.jitter_ms)
        l_pct = float(lk.packet_loss_pct)
        one_way += prop_ms + proc_ms
        jitter += j_ms
        survive_prob *= max(0.0, 1.0 - l_pct / 100.0)
        bottleneck_cap = min(bottleneck_cap, float(lk.capacity_mbps))
        hops.append(
            HopLatencyBreakdown(
                hop_index=idx,
                from_node=src,
                to_node=dst,
                medium=lk.medium,
                propagation_ms=_q2(prop_ms),
                node_processing_ms=_q2(proc_ms),
                jitter_ms=_q2(j_ms),
                loss_pct=_q4(l_pct),
            )
        )

    rtt_ms = one_way * 2.0
    cum_loss_pct = (1.0 - survive_prob) * 100.0
    mos = _g107_voip_mos(one_way, jitter, cum_loss_pct)

    # Mathis TCP single-stream ceiling: (MSS * 0.93) / (RTT_s * sqrt(loss))
    eff_loss = max(1e-5, cum_loss_pct / 100.0)
    rtt_sec = max(0.001, rtt_ms / 1000.0)
    mathis_bps = (1460.0 * 8.0 * 0.93) / (rtt_sec * math.sqrt(eff_loss))
    mathis_mbps = min(bottleneck_cap, mathis_bps / 1_000_000.0)

    verdicts: list[AppSuitabilityVerdict] = [
        AppSuitabilityVerdict(
            application="VoIP",
            verdict="COMPATIBLE" if mos >= 3.8 else ("DEGRADED" if mos >= 3.1 else "INCOMPATIBLE"),
            reason=f"MOS={mos:.2f}/4.5 · RTT={rtt_ms:.1f} ms · Jitter={jitter:.1f} ms",
        ),
        AppSuitabilityVerdict(
            application="Payments / SWIFT",
            verdict=(
                "COMPATIBLE"
                if rtt_ms <= 250.0 and cum_loss_pct <= 0.2
                else ("DEGRADED" if cum_loss_pct <= 1.0 else "INCOMPATIBLE")
            ),
            reason=f"RTT={rtt_ms:.1f} ms · Loss={cum_loss_pct:.3f}%",
        ),
        AppSuitabilityVerdict(
            application="Video calls / 5G backhaul",
            verdict=(
                "COMPATIBLE"
                if rtt_ms <= 80.0 and jitter <= 15.0 and cum_loss_pct <= 0.5
                else ("DEGRADED" if rtt_ms <= 180.0 else "INCOMPATIBLE")
            ),
            reason=(
                f"RTT={rtt_ms:.1f} ms · Jitter={jitter:.1f} ms · TCP Mathis={mathis_mbps:.1f} Mbps"
            ),
        ),
    ]

    return EndToEndLatencyReport(
        source_node=source_node,
        target_node=target_node,
        path_node_ids=path_ids,
        one_way_delay_ms=_q2(one_way),
        rtt_ms=_q2(rtt_ms),
        cumulative_jitter_ms=_q2(jitter),
        cumulative_loss_pct=_q4(cum_loss_pct),
        voip_mos_score=_q2(mos),
        mathis_tcp_max_mbps=_q2(mathis_mbps),
        hops=hops,
        verdicts=verdicts,
    )
