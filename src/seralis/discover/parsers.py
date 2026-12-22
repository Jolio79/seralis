"""Offline read-only multi-vendor parsers for LLDP, CDP, STP, ARP/MAC, OSPF, BGP & VRF."""

from __future__ import annotations

import re
from decimal import Decimal

from seralis.discover.models import (
    DiscoveryProtocol,
    HealthStatus,
    LinkMedium,
    MappedLink,
    MappedNode,
    NetworkTier,
)

_LLDP_RE = re.compile(
    r"(?P<local>[A-Za-z0-9._-]+)\s+(?P<lport>(?:Gi|Fa|Te|Eth|ge-|xe-|XGigabit|Gigabit)\S+)\s+"
    r"(?P<remote>[A-Za-z0-9._-]+)\s+(?P<rport>(?:Gi|Fa|Te|Eth|ge-|xe-|XGigabit|Gigabit)\S+)",
    re.IGNORECASE,
)
_OSPF_RE = re.compile(
    r"ospf\s+neighbor\s+(?P<local>[A-Za-z0-9._-]+)\s+->\s+(?P<remote>[A-Za-z0-9._-]+)"
    r"(?:\s+cost=(?P<cost>\d+))?(?:\s+state=(?P<state>\w+))?",
    re.IGNORECASE,
)
_BGP_RE = re.compile(
    r"bgp\s+peer\s+(?P<local>[A-Za-z0-9._-]+)\s+->\s+(?P<remote>[A-Za-z0-9._-]+)"
    r"\s+as=(?P<asn>\d+)\s+state=(?P<state>\w+)",
    re.IGNORECASE,
)
_STP_BLOCK_RE = re.compile(
    r"stp\s+(?:blocked|blocking|alt)\s+(?P<node>[A-Za-z0-9._-]+)\s+(?P<port>\S+)",
    re.IGNORECASE,
)
_VRF_RE = re.compile(
    r"vrf\s+(?P<vrf>[A-Za-z0-9_-]+)\s+on\s+(?P<node>[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_MAC_MULTI_RE = re.compile(
    r"mac-count\s+(?P<node>[A-Za-z0-9._-]+)\s+(?P<port>\S+)\s+count=(?P<count>\d+)",
    re.IGNORECASE,
)


def _infer_tier(name: str) -> tuple[NetworkTier, str]:
    low = name.lower()
    if any(k in low for k in ("isp", "ixp", "gw-sat", "internet", "transit", "ext")):
        return "edge", "Transit / Interconnect"
    if any(k in low for k in ("core", "cr-", "bng", "cgnat", "fw-", "upf", "swift", "pe-core")):
        return "core", "Core router / security"
    if any(k in low for k in ("agg", "pe-", "dwdm", "fh-", "mw-", "vsat-hub", "trans", "ring")):
        return "transport", "Transport / aggregation"
    return "access", "Access device"


def _infer_medium(src: str, dst: str) -> LinkMedium:
    both = f"{src} {dst}".lower()
    if "vsat" in both or "sat" in both:
        return "vsat_leo" if "leo" in both else "vsat_geo"
    if "fh-" in both or "mw-" in both or "radio" in both:
        return "fh"
    if any(k in both for k in ("isp", "ixp", "transit", "bgp")):
        return "bgp_wan"
    if any(k in both for k in ("dwdm", "olt", "core", "agg", "pe-")):
        return "fiber"
    return "ethernet"


def parse_discovery_cli_bundle(
    raw_text: str,
) -> tuple[list[MappedNode], list[MappedLink], list[DiscoveryProtocol], int]:
    """Parse read-only CLI outputs (LLDP/CDP, OSPF, BGP, STP, VRF, MAC) into a layered graph."""
    nodes_by_id: dict[str, MappedNode] = {}
    links_by_key: dict[tuple[str, str], MappedLink] = {}
    protocols: set[DiscoveryProtocol] = set()
    unmanaged_hops = 0

    def ensure_node(name: str, proto: DiscoveryProtocol) -> MappedNode:
        nid = name.strip()
        if nid not in nodes_by_id:
            tier, role = _infer_tier(nid)
            idx = len(nodes_by_id) + 1
            nodes_by_id[nid] = MappedNode(
                node_id=nid,
                label=nid,
                tier=tier,
                role=role,
                mgmt_ip=f"192.0.2.{min(254, 10 + idx)}",
                protocols=[proto],
            )
        elif proto not in nodes_by_id[nid].protocols:
            nodes_by_id[nid].protocols.append(proto)
        return nodes_by_id[nid]

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        m_bgp = _BGP_RE.search(line)
        if m_bgp:
            protocols.add("bgp")
            src, dst = m_bgp.group("local"), m_bgp.group("remote")
            asn, state = m_bgp.group("asn"), m_bgp.group("state")
            ensure_node(src, "bgp")
            n_dst = ensure_node(dst, "bgp")
            ok = state.lower() == "established"
            health: HealthStatus = "ok" if ok else "critical"
            if not ok:
                n_dst.health = "critical"
                n_dst.issue_summary = f"BGP session AS{asn} is {state}"
            key = (min(src, dst), max(src, dst))
            links_by_key[key] = MappedLink(
                link_id=f"bgp-{src}-{dst}",
                source=src,
                target=dst,
                medium="bgp_wan",
                label=f"BGP AS{asn} ({state})",
                distance_km=Decimal("45.00"),
                capacity_mbps=Decimal("10000.00"),
                utilization_pct=Decimal("42.00") if ok else Decimal("0.00"),
                packet_loss_pct=Decimal("0.0000") if ok else Decimal("100.0000"),
                health=health,
                discovered_via="bgp",
                issue_summary=None if ok else f"BGP peer AS{asn} down ({state})",
            )
            continue

        m_ospf = _OSPF_RE.search(line)
        if m_ospf:
            protocols.add("ospf")
            src, dst = m_ospf.group("local"), m_ospf.group("remote")
            state = m_ospf.group("state") or "FULL"
            cost = m_ospf.group("cost") or "10"
            ensure_node(src, "ospf")
            ensure_node(dst, "ospf")
            ok = state.upper() == "FULL"
            key = (min(src, dst), max(src, dst))
            if key not in links_by_key:
                links_by_key[key] = MappedLink(
                    link_id=f"ospf-{src}-{dst}",
                    source=src,
                    target=dst,
                    medium=_infer_medium(src, dst),
                    label=f"OSPF cost={cost} ({state})",
                    distance_km=Decimal("12.00"),
                    capacity_mbps=Decimal("1000.00"),
                    utilization_pct=Decimal("48.00"),
                    health="ok" if ok else "warn",
                    discovered_via="ospf",
                    issue_summary=None if ok else f"OSPF adjacency degraded ({state})",
                )
            continue

        m_stp = _STP_BLOCK_RE.search(line)
        if m_stp:
            protocols.add("stp")
            node = ensure_node(m_stp.group("node"), "stp")
            if node.health == "ok":
                node.health = "warn"
            node.issue_summary = f"STP blocks port {m_stp.group('port')}"
            continue

        m_vrf = _VRF_RE.search(line)
        if m_vrf:
            protocols.add("vrf")
            node = ensure_node(m_vrf.group("node"), "vrf")
            vrf_name = m_vrf.group("vrf")
            if vrf_name not in node.vrf_names:
                node.vrf_names.append(vrf_name)
            continue

        m_mac = _MAC_MULTI_RE.search(line)
        if m_mac:
            protocols.add("mac")
            node = ensure_node(m_mac.group("node"), "mac")
            if int(m_mac.group("count")) >= 5:
                unmanaged_hops += 1
                if node.health == "ok":
                    node.health = "warn"
                node.issue_summary = (
                    f"Probable unmanaged L2 switch on {m_mac.group('port')} "
                    f"({m_mac.group('count')} MAC)"
                )
            continue

        m_lldp = _LLDP_RE.search(line)
        if m_lldp:
            proto: DiscoveryProtocol = "cdp" if "cdp" in line.lower() else "lldp"
            protocols.add(proto)
            src, dst = m_lldp.group("local"), m_lldp.group("remote")
            lport, rport = m_lldp.group("lport"), m_lldp.group("rport")
            ensure_node(src, proto)
            ensure_node(dst, proto)
            key = (min(src, dst), max(src, dst))
            if key not in links_by_key:
                medium = _infer_medium(src, dst)
                links_by_key[key] = MappedLink(
                    link_id=f"{proto}-{src}-{dst}",
                    source=src,
                    target=dst,
                    medium=medium,
                    label=f"{lport} ↔ {rport} ({proto.upper()})",
                    distance_km=Decimal("18.00") if medium == "fh" else Decimal("5.00"),
                    capacity_mbps=Decimal("10000.00") if medium == "fiber" else Decimal("1000.00"),
                    utilization_pct=Decimal("35.00"),
                    health="ok",
                    discovered_via=proto,
                )

    return (
        list(nodes_by_id.values()),
        list(links_by_key.values()),
        sorted(protocols),
        unmanaged_hops,
    )
