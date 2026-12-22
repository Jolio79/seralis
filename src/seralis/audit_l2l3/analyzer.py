"""Static L2/L3 architectural analyzer (MTU/MSS IPsec-VSAT, OSPF, BGP, FHRP, STP)."""

from __future__ import annotations

import re

from seralis.domain import AuditFinding
from seralis.remediation import build_remediation_plan


def analyze_l2l3_architecture(
    raw_content: str,
    *,
    asset_external_id: str,
    vendor: str,
) -> list[AuditFinding]:
    """Detect L2/L3 transport, routing and redundancy architectural weaknesses offline."""
    findings: list[AuditFinding] = []
    lower = raw_content.lower()

    # SER-L23-001: IPsec / GRE tunnel without TCP-MSS clamping (silent VSAT/FH fragmentation)
    has_tunnel = bool(
        re.search(
            r"(?:interface\s+tunnel\d+|tunnel-protocol\s+gre|set\s+interfaces\s+st0|"
            r"/interface\s+gre|crypto\s+ipsec\s+profile)",
            lower,
        )
    )
    has_mss_clamp = bool(
        re.search(
            r"(?:tcp\s+adjust-mss|tcp\s+max-segment-size|tcp-mss|change-mss)",
            lower,
        )
    )
    if has_tunnel and not has_mss_clamp:
        findings.append(
            AuditFinding(
                rule_id="SER-L23-001",
                asset_external_id=asset_external_id,
                category="l2l3_architecture",
                severity="medium",
                title="IPsec / GRE tunnel configured without TCP-MSS clamping (VSAT/FH risk)",
                description=(
                    "Encapsulated tunnels without TCP-MSS clamping (<= 1360 bytes) trigger silent "
                    "PMTUD blackholes and throughput collapse on VSAT and microwave links."
                ),
                remediation="Enforce TCP-MSS clamping (1360 bytes) and tunnel MTU <= 1400.",
                evidence_level="observed",
                remediation_plan=build_remediation_plan(
                    vendor=vendor,
                    category="l2l3_architecture",
                    risk="MAINTENANCE_WINDOW",
                    commands=["interface Tunnel0", " ip mtu 1400", " ip tcp adjust-mss 1360"],
                    rollback=["interface Tunnel0", " no ip tcp adjust-mss"],
                ),
            )
        )

    # SER-L23-002: OSPF enabled without cryptographic authentication
    has_ospf = bool(
        re.search(r"(?:^\s*router\s+ospf\b|^\s*ospf\b|set\s+protocols\s+ospf)", lower, re.M)
    )
    has_ospf_auth = bool(
        re.search(
            r"(?:ip\s+ospf\s+authentication|area\s+\S+\s+authentication|authentication-mode\s+md5|"
            r"authentication\s+md5|hmac-sha)",
            lower,
        )
    )
    if has_ospf and not has_ospf_auth:
        findings.append(
            AuditFinding(
                rule_id="SER-L23-002",
                asset_external_id=asset_external_id,
                category="routing_security",
                severity="high",
                title="OSPF routing domain configured without cryptographic authentication",
                description=(
                    "Unauthenticated OSPF adjacencies allow rogue route injection on broadcast "
                    "and backhaul segments."
                ),
                remediation="Enable OSPF HMAC-SHA / MD5 authentication on all active interfaces.",
                evidence_level="observed",
                remediation_plan=build_remediation_plan(
                    vendor=vendor,
                    category="routing_security",
                    risk="MAINTENANCE_WINDOW",
                    commands=["Enable OSPF area/interface cryptographic authentication (SHA/MD5)."],
                    rollback=["Revert OSPF authentication during planned maintenance window."],
                ),
            )
        )

    # SER-L23-003: BGP configured without maximum-prefix / prefix-limit safeguard
    has_bgp = bool(
        re.search(r"(?:^\s*router\s+bgp\b|^\s*bgp\s+\d+|set\s+protocols\s+bgp)", lower, re.M)
    )
    has_prefix_limit = bool(
        re.search(r"(?:maximum-prefix|route-limit|prefix-limit|max-prefix)", lower)
    )
    if has_bgp and not has_prefix_limit:
        findings.append(
            AuditFinding(
                rule_id="SER-L23-003",
                asset_external_id=asset_external_id,
                category="routing_security",
                severity="medium",
                title="BGP session configured without maximum-prefix safeguard",
                description=(
                    "Without a prefix limit, a misconfigured peer route leak can exhaust router "
                    "RIB/FIB memory and collapse core routing."
                ),
                remediation=(
                    "Configure per-peer maximum-prefix / prefix-limit with warning threshold."
                ),
                evidence_level="observed",
                remediation_plan=build_remediation_plan(
                    vendor=vendor,
                    category="routing_security",
                    risk="SAFE_LIVE",
                    commands=["Configure neighbor maximum-prefix / prefix-limit (e.g. 5000 80%)."],
                    rollback=["Remove maximum-prefix limit if peer baseline exceeds cap."],
                ),
            )
        )

    # SER-L23-004: FHRP (HSRP/VRRP) without authentication or BFD
    has_fhrp = bool(re.search(r"(?:\bstandby\s+\d+\s+ip\b|\bvrrp\s+vrid\b|\bvrrp-group\b)", lower))
    has_fhrp_auth = bool(
        re.search(r"(?:standby\s+\d+\s+authentication|vrrp[^\n]*authentication)", lower)
    )
    if has_fhrp and not has_fhrp_auth:
        findings.append(
            AuditFinding(
                rule_id="SER-L23-004",
                asset_external_id=asset_external_id,
                category="l2l3_architecture",
                severity="medium",
                title="First-Hop Redundancy (HSRP/VRRP) configured without authentication",
                description=(
                    "Unauthenticated HSRP/VRRP enables default-gateway hijacking and MITM on LANs."
                ),
                remediation="Enable MD5/key-chain authentication and BFD tracking on HSRP/VRRP.",
                evidence_level="observed",
                remediation_plan=build_remediation_plan(
                    vendor=vendor,
                    category="l2l3_architecture",
                    risk="MAINTENANCE_WINDOW",
                    commands=["Configure HSRP/VRRP MD5 authentication key-chain on both peers."],
                    rollback=["Remove HSRP/VRRP authentication key-chain."],
                ),
            )
        )

    # SER-L23-005: Spanning Tree enabled without BPDU Guard
    has_stp = bool(re.search(r"(?:spanning-tree\s+mode|\bstp\s+mode\b|protocols\s+rstp)", lower))
    has_bpdu_guard = bool(
        re.search(r"(?:bpduguard|bpdu-protection|bpdu-block-on-edge|edged-port)", lower)
    )
    if has_stp and not has_bpdu_guard:
        findings.append(
            AuditFinding(
                rule_id="SER-L23-005",
                asset_external_id=asset_external_id,
                category="l2l3_architecture",
                severity="low",
                title="Spanning Tree active without BPDU Guard / edge protection",
                description=(
                    "Access ports without BPDU Guard allow rogue switches to trigger STP root "
                    "re-elections and L2 outages."
                ),
                remediation=(
                    "Enable BPDU Guard / bpdu-protection globally on all access/edge ports."
                ),
                evidence_level="observed",
                remediation_plan=build_remediation_plan(
                    vendor=vendor,
                    category="l2l3_architecture",
                    risk="SAFE_LIVE",
                    commands=[
                        "Enable spanning-tree portfast bpduguard default / stp bpdu-protection."
                    ],
                    rollback=["Disable global BPDU Guard default."],
                ),
            )
        )

    return findings
