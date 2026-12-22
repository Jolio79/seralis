"""Data models for Seralis E2E Network Discovery, Access-Transport-Core Mapping & Diff."""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

NetworkTier = Literal["access", "transport", "core", "edge"]
LinkMedium = Literal["fiber", "fh", "vsat_geo", "vsat_leo", "ethernet", "bgp_wan"]
HealthStatus = Literal["ok", "warn", "critical"]
DiscoveryProtocol = Literal["lldp", "cdp", "stp", "arp", "mac", "ospf", "bgp", "vrf", "preset"]


class MappedNode(BaseModel):
    """One network element located in Access, Transport, Core or Edge tier."""

    node_id: str = Field(min_length=1, max_length=80)
    label: str = Field(min_length=1, max_length=120)
    tier: NetworkTier
    role: str = Field(min_length=1, max_length=60)
    vendor: str = Field(default="Generic", max_length=60)
    mgmt_ip: str = Field(default="192.0.2.1", max_length=64)
    site: str = Field(default="POP-Central", max_length=80)
    health: HealthStatus = "ok"
    cpu_pct: Decimal = Decimal("25.00")
    processing_ms: Decimal = Decimal("0.80")
    protocols: list[DiscoveryProtocol] = Field(default_factory=list)
    vrf_names: list[str] = Field(default_factory=list)
    issue_summary: str | None = None


class MappedLink(BaseModel):
    """One directed/undirected physical or logical link between two mapped nodes."""

    link_id: str = Field(min_length=1, max_length=80)
    source: str = Field(min_length=1, max_length=80)
    target: str = Field(min_length=1, max_length=80)
    medium: LinkMedium
    label: str = Field(min_length=1, max_length=120)
    distance_km: Decimal = Decimal("1.00")
    capacity_mbps: Decimal = Decimal("1000.00")
    utilization_pct: Decimal = Decimal("30.00")
    packet_loss_pct: Decimal = Decimal("0.0000")
    jitter_ms: Decimal = Decimal("0.40")
    health: HealthStatus = "ok"
    discovered_via: DiscoveryProtocol = "lldp"
    issue_summary: str | None = None


class ServiceFlow(BaseModel):
    """Named business/telecom traffic flow traversing Access -> Transport -> Core."""

    flow_id: str
    name: str
    service_class: Literal["voip", "banking", "video", "scada", "mobile_5g", "internet"]
    path_node_ids: list[str]
    health: HealthStatus = "ok"
    summary: str


class HealthDiagnosticItem(BaseModel):
    """Structured 'Healthy / Problem' diagnostic item."""

    item_id: str
    status: HealthStatus
    tier: NetworkTier
    target_ref: str
    title: str
    impact: str
    recommended_action: str


class NetworkMapSnapshot(BaseModel):
    """Complete E2E Access-Transport-Core topology snapshot with SHA-256 chain hash."""

    snapshot_id: str
    profile_name: str
    captured_at_utc: str
    read_only_guard: str = "SG-04 READ-ONLY DISCOVERY"
    protocols_parsed: list[DiscoveryProtocol] = Field(default_factory=list)
    unmanaged_l2_hops: int = 0
    nodes: list[MappedNode]
    links: list[MappedLink]
    flows: list[ServiceFlow] = Field(default_factory=list)
    whats_working: list[HealthDiagnosticItem] = Field(default_factory=list)
    whats_wrong: list[HealthDiagnosticItem] = Field(default_factory=list)
    global_health_score: Decimal
    snapshot_sha256: str


class MapDiffReport(BaseModel):
    """Temporal diff comparing Snapshot J-30 vs Snapshot J0."""

    before_snapshot_id: str
    after_snapshot_id: str
    before_sha256: str
    after_sha256: str
    diff_sha256: str
    added_nodes: list[str]
    removed_nodes: list[str]
    added_links: list[str]
    removed_links: list[str]
    health_regressions: list[str]
    health_improvements: list[str]
    score_before: Decimal
    score_after: Decimal
    score_delta: Decimal


class HopLatencyBreakdown(BaseModel):
    """Per-hop latency & jitter contribution along an end-to-end path."""

    hop_index: int
    from_node: str
    to_node: str
    medium: LinkMedium
    propagation_ms: Decimal
    node_processing_ms: Decimal
    jitter_ms: Decimal
    loss_pct: Decimal


class AppSuitabilityVerdict(BaseModel):
    """Application SLA verdict based on cumulative RTT, jitter, loss and MOS."""

    application: str
    verdict: Literal["COMPATIBLE", "DEGRADED", "INCOMPATIBLE"]
    reason: str


class EndToEndLatencyReport(BaseModel):
    """End-to-end RTT, jitter, ITU-T G.107 E-model MOS & Mathis TCP throughput."""

    standard_reference: str = "ITU-T G.107 (E-Model) / RFC Mathis TCP"
    source_node: str
    target_node: str
    path_node_ids: list[str]
    one_way_delay_ms: Decimal
    rtt_ms: Decimal
    cumulative_jitter_ms: Decimal
    cumulative_loss_pct: Decimal
    voip_mos_score: Decimal
    mathis_tcp_max_mbps: Decimal
    hops: list[HopLatencyBreakdown]
    verdicts: list[AppSuitabilityVerdict]
