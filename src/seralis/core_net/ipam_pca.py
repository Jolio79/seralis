"""IPAM CIDR Conflict/Saturation Auditor & PCA/PRA Disaster Recovery Simulator."""

from __future__ import annotations

import ipaddress
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from seralis.core.errors import ParameterError
from seralis.core.numbers import q2

DisasterScenario = Literal[
    "PRIMARY_DC_OUTAGE", "SUBSEA_CABLE_CUT", "CORE_UPF_BNG_FAILURE", "RANSOMWARE_CORE_LOCK"
]


class IpamSubnetEntry(BaseModel):
    """One CIDR allocation row inside an enterprise or operator IPAM table."""

    name: str = Field(min_length=1, max_length=80)
    cidr: str = Field(min_length=4, max_length=64)
    used_hosts: int = Field(default=0, ge=0)
    vrf: str = Field(default="GLOBAL", max_length=48)


class IpamAuditRequest(BaseModel):
    """IPAM CIDR audit request (defaults to RFC 5737 / RFC 1918 synthetic allocations)."""

    entries: list[IpamSubnetEntry] = Field(
        default_factory=lambda: [
            IpamSubnetEntry(name="Core-Loopbacks", cidr="10.10.0.0/24", used_hosts=228, vrf="CORE"),
            IpamSubnetEntry(
                name="Branch-Overlap-Bug", cidr="10.10.0.128/25", used_hosts=40, vrf="CORE"
            ),
            IpamSubnetEntry(
                name="CGNAT-Pool-A", cidr="198.51.100.0/24", used_hosts=230, vrf="INET"
            ),
            IpamSubnetEntry(
                name="IPv6-Subscribers", cidr="2001:db8:10::/48", used_hosts=512, vrf="INET"
            ),
        ]
    )


class IpamAuditResult(BaseModel):
    """Detected CIDR overlaps, >85% saturated subnets & IPv6 readiness."""

    total_prefixes: int
    overlap_conflicts: list[str]
    saturated_subnets: list[str]
    ipv6_prefixes_count: int
    ipv6_dual_stack_ready: bool
    verdict: Literal["CLEAN", "SATURATION_WARNING", "CONFLICT_CRITICAL"]


class PcaSimRequest(BaseModel):
    """Business Continuity / Disaster Recovery (PCA/PRA) simulation parameters."""

    organization: str = Field(default="Banque-Telecom-Core", min_length=1, max_length=120)
    scenario: DisasterScenario = "PRIMARY_DC_OUTAGE"
    target_rto_minutes: float = Field(default=30.0, ge=1.0, le=1440.0)
    target_rpo_minutes: float = Field(default=5.0, ge=0.0, le=1440.0)
    has_geo_redundant_dc: bool = True
    has_automated_bgp_failover: bool = True
    has_offline_immutable_backups: bool = True
    hourly_downtime_cost_usd: float = Field(default=18_500.0, ge=100.0, le=5_000_000.0)


class PcaSimResult(BaseModel):
    """Simulated real RTO/RPO vs COBAC/DORA/ISO 22301 SLA & financial impact."""

    standard_reference: str = "ISO 22301 / EU DORA business continuity"
    scenario: DisasterScenario
    simulated_rto_minutes: Decimal
    simulated_rpo_minutes: Decimal
    rto_compliant: bool
    rpo_compliant: bool
    estimated_outage_financial_loss_usd: Decimal
    verdict: Literal["SLA_COMPLIANT", "PARTIAL_BREACH", "CRITICAL_BREACH"]
    priority_recovery_steps: list[str]


def audit_ipam_plan(req: IpamAuditRequest) -> IpamAuditResult:
    """Detect CIDR overlaps per VRF, >85% saturated pools & IPv6 dual-stack status."""
    parsed: list[tuple[IpamSubnetEntry, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for entry in req.entries:
        try:
            net = ipaddress.ip_network(entry.cidr, strict=False)
        except ValueError as exc:
            raise ParameterError(f"Invalid CIDR '{entry.cidr}': {exc}") from exc
        parsed.append((entry, net))

    overlaps: list[str] = []
    for i in range(len(parsed)):
        e1, n1 = parsed[i]
        for j in range(i + 1, len(parsed)):
            e2, n2 = parsed[j]
            if e1.vrf == e2.vrf and n1.version == n2.version and n1.overlaps(n2):
                overlaps.append(f"[{e1.vrf}] {e1.name} ({n1}) overlaps {e2.name} ({n2})")

    saturated: list[str] = []
    ipv6_cnt = 0
    for entry, net in parsed:
        if net.version == 6:
            ipv6_cnt += 1
        else:
            usable = max(1, net.num_addresses - (2 if net.prefixlen < 31 else 0))
            pct = (entry.used_hosts / usable) * 100.0
            if pct >= 85.0:
                saturated.append(
                    f"{entry.name} ({net}) : {pct:.1f}% used ({entry.used_hosts}/{usable})"
                )

    verdict: Literal["CLEAN", "SATURATION_WARNING", "CONFLICT_CRITICAL"] = (
        "CONFLICT_CRITICAL" if overlaps else "SATURATION_WARNING" if saturated else "CLEAN"
    )
    return IpamAuditResult(
        total_prefixes=len(parsed),
        overlap_conflicts=overlaps,
        saturated_subnets=saturated,
        ipv6_prefixes_count=ipv6_cnt,
        ipv6_dual_stack_ready=ipv6_cnt > 0,
        verdict=verdict,
    )


def simulate_pca_pra(req: PcaSimRequest) -> PcaSimResult:
    """Compute realistic RTO/RPO under major telecom/bank outage scenarios & financial impact."""
    base_rto = {
        "PRIMARY_DC_OUTAGE": 22.0 if req.has_geo_redundant_dc else 240.0,
        "SUBSEA_CABLE_CUT": 8.0 if req.has_automated_bgp_failover else 95.0,
        "CORE_UPF_BNG_FAILURE": 15.0 if req.has_geo_redundant_dc else 130.0,
        "RANSOMWARE_CORE_LOCK": 90.0 if req.has_offline_immutable_backups else 720.0,
    }[req.scenario]
    if not req.has_automated_bgp_failover and req.scenario == "PRIMARY_DC_OUTAGE":
        base_rto += 35.0

    base_rpo = {
        "PRIMARY_DC_OUTAGE": 2.0 if req.has_geo_redundant_dc else 60.0,
        "SUBSEA_CABLE_CUT": 0.0,
        "CORE_UPF_BNG_FAILURE": 1.0 if req.has_geo_redundant_dc else 15.0,
        "RANSOMWARE_CORE_LOCK": 15.0 if req.has_offline_immutable_backups else 1440.0,
    }[req.scenario]

    rto_ok = base_rto <= req.target_rto_minutes
    rpo_ok = base_rpo <= req.target_rpo_minutes
    loss_usd = (base_rto / 60.0) * req.hourly_downtime_cost_usd
    verdict: Literal["SLA_COMPLIANT", "PARTIAL_BREACH", "CRITICAL_BREACH"] = (
        "SLA_COMPLIANT"
        if (rto_ok and rpo_ok)
        else "PARTIAL_BREACH"
        if (rto_ok or rpo_ok)
        else "CRITICAL_BREACH"
    )
    steps = [
        "1. Move BGP and TI-LFA to the backup site and check RPKI ROV.",
        "2. Check PTP/SyncE timing and CGNAT/UPF capacity at the backup site.",
        "3. Check the offline immutable backups before you reopen traffic.",
    ]
    return PcaSimResult(
        scenario=req.scenario,
        simulated_rto_minutes=q2(base_rto),
        simulated_rpo_minutes=q2(base_rpo),
        rto_compliant=rto_ok,
        rpo_compliant=rpo_ok,
        estimated_outage_financial_loss_usd=q2(loss_usd),
        verdict=verdict,
        priority_recovery_steps=steps,
    )
