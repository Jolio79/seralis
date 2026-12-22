"""Inferred logical topology & cryptographic exposure graph extractor."""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from pydantic import BaseModel, Field

from seralis.domain import Severity
from seralis.reporting.executive import SEVERITY_ORDER, AuditRunReport

INFERRED_TOPOLOGY_DISCLAIMER = (
    "Logical topology inferred from static configurations (no live LLDP/CDP collection)."
)


class TopologyNode(BaseModel):
    id: str
    label: str
    vendor: str
    os_version: str
    mgmt_ip: str | None = None
    risk_level: Severity
    findings_count: int
    critical_findings: int
    pqc_vulnerable_count: int
    exposed_services: list[str] = Field(default_factory=list)


class TopologyEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    link_kind: str
    quantum_vulnerable: bool = False


class TopologyGraph(BaseModel):
    disclaimer: str = INFERRED_TOPOLOGY_DISCLAIMER
    nodes: list[TopologyNode] = Field(default_factory=list)
    edges: list[TopologyEdge] = Field(default_factory=list)


def _worst_severity(severities: list[Severity]) -> Severity:
    if not severities:
        return "low"
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
    return min(severities, key=lambda s: rank[s])


def _subnet_24(ip_str: str | None) -> str | None:
    if not ip_str:
        return None
    try:
        net = ipaddress.ip_network(f"{ip_str}/24", strict=False)
        return str(net)
    except ValueError:
        return None


def extract_logical_topology(report: AuditRunReport) -> TopologyGraph:
    """Infer logical nodes, exposed services, and shared-subnet links from static audit results."""
    nodes: list[TopologyNode] = []
    subnet_buckets: dict[str, list[TopologyNode]] = defaultdict(list)

    for res in report.results:
        for asset in res.assets:
            asset_findings = [
                f for f in res.audit_findings if f.asset_external_id == asset.external_id
            ]
            asset_crypto = [
                c for c in res.crypto_findings if c.asset_external_id == asset.external_id
            ]
            pqc_vuln = sum(1 for c in asset_crypto if c.pqc_status == "quantum_vulnerable")
            crit_count = sum(1 for f in asset_findings if f.severity == "critical")

            exposed: list[str] = []
            for f in asset_findings:
                if f.rule_id == "SER-NET-001" and "Telnet" not in exposed:
                    exposed.append("Telnet")
                elif f.rule_id == "SER-NET-002" and "HTTP/Plaintext" not in exposed:
                    exposed.append("HTTP/Plaintext")
                elif f.rule_id == "SER-NET-003" and "SNMPv1/v2c" not in exposed:
                    exposed.append("SNMPv1/v2c")
            for c in asset_crypto:
                if c.protocol not in exposed:
                    exposed.append(c.protocol)

            sevs = [f.severity for f in asset_findings] + [c.severity for c in asset_crypto]
            node = TopologyNode(
                id=asset.external_id,
                label=asset.name,
                vendor=asset.vendor or "Unknown",
                os_version=asset.os_version or "Unknown",
                mgmt_ip=asset.mgmt_ip,
                risk_level=_worst_severity(sevs),
                findings_count=len(asset_findings),
                critical_findings=crit_count,
                pqc_vulnerable_count=pqc_vuln,
                exposed_services=exposed,
            )
            nodes.append(node)

            sub = _subnet_24(asset.mgmt_ip)
            if sub is not None:
                subnet_buckets[sub].append(node)

    edges: list[TopologyEdge] = []
    edge_idx = 0
    for subnet, members in sorted(subnet_buckets.items()):
        if len(members) < 2:
            continue
        hub = members[0]
        for peer in members[1:]:
            edge_idx += 1
            q_vuln = hub.pqc_vulnerable_count > 0 or peer.pqc_vulnerable_count > 0
            edges.append(
                TopologyEdge(
                    id=f"edge-{edge_idx}",
                    source=hub.id,
                    target=peer.id,
                    label=f"Mgmt {subnet}",
                    link_kind="shared_mgmt_subnet",
                    quantum_vulnerable=q_vuln,
                )
            )

    return TopologyGraph(nodes=nodes, edges=edges)
