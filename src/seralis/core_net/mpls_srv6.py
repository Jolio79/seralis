"""MPLS / L3VPN / EVPN / SRv6 Transport Auditor (RT leaks, SID collisions, MTU, FRR)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

TransportMode = Literal["MPLS_LDP", "SR_MPLS", "SRV6"]


class MplsVrfSpec(BaseModel):
    """One L3VPN / EVPN VRF definition for isolation & RT-leak checking."""

    name: str = Field(min_length=1, max_length=64)
    rd: str = Field(min_length=3, max_length=32)
    import_rts: list[str] = Field(default_factory=list)
    export_rts: list[str] = Field(default_factory=list)
    criticality: Literal["CRITICAL_CORE", "ENTERPRISE", "GUEST_DMZ"] = "ENTERPRISE"
    sid_or_label: int | None = None


class MplsAuditFinding(BaseModel):
    """Actionable MPLS / SRv6 audit finding."""

    code: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    title: str
    detail: str
    remediation: str


class MplsAuditRequest(BaseModel):
    """MPLS / SR-MPLS / SRv6 transport design & VRF isolation audit input."""

    network_name: str = Field(default="Backbone-Core-MPLS-01", min_length=1, max_length=120)
    transport_mode: TransportMode = "SR_MPLS"
    interface_mtu_bytes: int = Field(default=1526, ge=1500, le=9600)
    max_label_or_sid_depth: int = Field(default=5, ge=1, le=12)
    ti_lfa_frr_enabled: bool = True
    vrfs: list[MplsVrfSpec] = Field(
        default_factory=lambda: [
            MplsVrfSpec(
                name="VRF_CORE_BANKING",
                rd="65100:10",
                import_rts=["65100:10", "65100:99"],
                export_rts=["65100:10"],
                criticality="CRITICAL_CORE",
                sid_or_label=16010,
            ),
            MplsVrfSpec(
                name="VRF_GUEST_ATM_EXT",
                rd="65100:99",
                import_rts=["65100:99"],
                export_rts=["65100:99"],
                criticality="GUEST_DMZ",
                sid_or_label=16099,
            ),
        ]
    )


class MplsAuditResult(BaseModel):
    """MPLS / SRv6 transport isolation, MTU & fast-reroute verdict."""

    network_name: str
    transport_mode: TransportMode
    required_mtu_bytes: int
    mtu_compliant: bool
    rt_leak_count: int
    sid_collision_count: int
    score: int
    verdict: Literal["COMPLIANT", "MODERATE_RISK", "CRITICAL_ISOLATION_OR_MTU"]
    findings: list[MplsAuditFinding]


def audit_mpls_srv6_transport(req: MplsAuditRequest) -> MplsAuditResult:
    """Audit MPLS/SR-MPLS/SRv6 VRF Route-Target leaks, SID collisions, MTU & TI-LFA FRR."""
    findings: list[MplsAuditFinding] = []
    # Overhead calculation: Ethernet payload 1500 + L2/VLAN 18 + MPLS (4B/label) or SRv6 (40+8+16n)
    if req.transport_mode == "SRV6":
        overhead = 40 + 8 + 16 * req.max_label_or_sid_depth
    else:
        overhead = 4 * req.max_label_or_sid_depth + 4  # +4B Ethernet/PW control word
    required_mtu = 1500 + overhead
    mtu_ok = req.interface_mtu_bytes >= required_mtu
    if not mtu_ok:
        findings.append(
            MplsAuditFinding(
                code="SER-MPLS-001",
                severity="HIGH",
                title="Interface MTU too small for the MPLS/SRv6 stack",
                detail=(
                    f"MTU is {req.interface_mtu_bytes} B, required {required_mtu} B "
                    f"({req.transport_mode}, depth {req.max_label_or_sid_depth})."
                ),
                remediation=f"Raise the L2/IP MTU of core links to >= {max(1600, required_mtu)} B.",
            )
        )

    # Route-Target leak check: CRITICAL_CORE importing a RT exported by GUEST_DMZ (or vice versa)
    guest_exports = {rt for v in req.vrfs if v.criticality == "GUEST_DMZ" for rt in v.export_rts}
    core_exports = {rt for v in req.vrfs if v.criticality == "CRITICAL_CORE" for rt in v.export_rts}
    rt_leaks = 0
    for v in req.vrfs:
        if v.criticality == "CRITICAL_CORE":
            leaked = sorted(set(v.import_rts) & guest_exports)
            if leaked:
                rt_leaks += len(leaked)
                findings.append(
                    MplsAuditFinding(
                        code="SER-MPLS-002",
                        severity="CRITICAL",
                        title=f"Route-target leak in {v.name}",
                        detail=(
                            f"Critical VRF '{v.name}' imports RT {', '.join(leaked)} "
                            "exported by a GUEST_DMZ VRF."
                        ),
                        remediation="Remove these RT imports and filter with BGP RT-Constrain.",
                    )
                )
        elif v.criticality == "GUEST_DMZ":
            leaked = sorted(set(v.import_rts) & core_exports)
            if leaked:
                rt_leaks += len(leaked)
                findings.append(
                    MplsAuditFinding(
                        code="SER-MPLS-002",
                        severity="CRITICAL",
                        title=f"Critical VRF exposed to {v.name}",
                        detail=(
                            f"Exposed VRF '{v.name}' imports RT {', '.join(leaked)} "
                            "from a CRITICAL_CORE VRF."
                        ),
                        remediation="Remove this RT import on the PE routers now.",
                    )
                )

    # SID / Label collision check
    seen_sids: dict[int, str] = {}
    sid_collisions = 0
    for v in req.vrfs:
        if v.sid_or_label is not None:
            if v.sid_or_label in seen_sids:
                sid_collisions += 1
                findings.append(
                    MplsAuditFinding(
                        code="SER-MPLS-003",
                        severity="CRITICAL",
                        title=f"Collision SID/Label {v.sid_or_label}",
                        detail=f"Shared by '{seen_sids[v.sid_or_label]}' and '{v.name}'.",
                        remediation="Give each service its own SRGB/SID block in the address plan.",
                    )
                )
            else:
                seen_sids[v.sid_or_label] = v.name

    if not req.ti_lfa_frr_enabled:
        findings.append(
            MplsAuditFinding(
                code="SER-MPLS-004",
                severity="MEDIUM",
                title="TI-LFA / FRR protection (< 50 ms) disabled",
                detail="IGP convergence alone exposes VoIP and 5G to cuts over 300 ms.",
                remediation="Enable TI-LFA (SR-MPLS/SRv6) or RSVP-TE FRR on every P/PE link.",
            )
        )

    score = max(
        0,
        100
        - rt_leaks * 35
        - sid_collisions * 30
        - (0 if mtu_ok else 20)
        - (0 if req.ti_lfa_frr_enabled else 10),
    )
    verdict: Literal["COMPLIANT", "MODERATE_RISK", "CRITICAL_ISOLATION_OR_MTU"] = (
        "CRITICAL_ISOLATION_OR_MTU"
        if (rt_leaks > 0 or sid_collisions > 0 or not mtu_ok)
        else "MODERATE_RISK"
        if findings
        else "COMPLIANT"
    )
    return MplsAuditResult(
        network_name=req.network_name,
        transport_mode=req.transport_mode,
        required_mtu_bytes=required_mtu,
        mtu_compliant=mtu_ok,
        rt_leak_count=rt_leaks,
        sid_collision_count=sid_collisions,
        score=score,
        verdict=verdict,
        findings=findings,
    )
