"""EPC/5GC Mobile Core, BNG & CGNAT Sizing (Stateful vs Deterministic RFC 7422)."""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from seralis.core.numbers import q2

CoreGeneration = Literal["4G_EPC", "5G_SA_5GC", "FIXED_BNG_FTTH"]


class CoreSizingRequest(BaseModel):
    """Operator core (EPC/5GC/BNG) and CGNAT IPv4/logging sizing input."""

    operator_name: str = Field(default="Core-Operator-Zone-01", min_length=1, max_length=120)
    core_type: CoreGeneration = "5G_SA_5GC"
    active_subscribers: int = Field(default=120_000, ge=500, le=50_000_000)
    busy_hour_mbps_per_sub: float = Field(default=0.85, ge=0.05, le=50.0)
    signaling_tx_per_sub_hour: float = Field(default=12.0, ge=1.0, le=200.0)
    cgnat_sharing_ratio: Literal[16, 32, 64, 128] = 32
    ipv4_slash24_market_usd: float = Field(default=9200.0, ge=1000.0, le=30000.0)
    log_retention_months: int = Field(default=12, ge=1, le=36)


class CoreSizingResult(BaseModel):
    """EPC/5GC/BNG capacity, CGNAT IPv4 pool & RFC 7422 deterministic vs stateful SIEM savings."""

    standard_reference: str = "3GPP TS 23.501 (5GC) / RFC 7422 (Deterministic CGNAT)"
    operator_name: str
    core_type: CoreGeneration
    upf_or_bng_throughput_gbps: Decimal
    control_plane_tps: Decimal
    recommended_redundancy: str
    cgnat_public_ipv4_needed: int
    cgnat_slash24_blocks_needed: int
    ipv4_acquisition_value_usd: Decimal
    ports_per_subscriber: int
    stateful_logs_tb_per_year: Decimal
    deterministic_rfc7422_logs_gb_per_year: Decimal
    annual_siem_storage_savings_usd: Decimal
    rfc7422_tradeoff_verdict: str
    engineering_notes: list[str]


def compute_core_and_cgnat_sizing(req: CoreSizingRequest) -> CoreSizingResult:
    """Size UPF/PGW/BNG data plane, AMF/MME control plane & Stateful vs RFC 7422 CGNAT."""
    # Busy-hour throughput with 1.35x burst/N+1 headroom
    upf_gbps = (req.active_subscribers * req.busy_hour_mbps_per_sub / 1000.0) * 1.35
    cp_tps = (req.active_subscribers * req.signaling_tx_per_sub_hour / 3600.0) * 1.40
    redundancy = (
        "Active-active geo-redundancy (2× DC + N+1 UPF/BNG)"
        if req.active_subscribers >= 100_000
        else "Local N+1 cluster with a backup site"
    )

    # CGNAT IPv4 calculation (~64,512 usable ephemeral ports per public IPv4)
    ports_per_sub = int(64_512 // req.cgnat_sharing_ratio)
    pub_ips = max(4, math.ceil(req.active_subscribers / req.cgnat_sharing_ratio))
    slash24 = max(1, math.ceil(pub_ips / 254))
    ipv4_val = slash24 * req.ipv4_slash24_market_usd

    # Proactive RFC 7422 comparison:
    # Stateful NAT logs (~350 flows/sub/day * 180 bytes compressed ~ 63 KB/sub/day)
    stateful_gb_day = (req.active_subscribers * 63.0) / (1024.0 * 1024.0)
    stateful_tb_year = (stateful_gb_day * 30.4 * req.log_retention_months) / 1024.0
    # Deterministic CGNAT RFC 7422 only logs subscriber-to-IP mapping changes (~0.02% volume)
    det_gb_year = max(1.5, stateful_tb_year * 1024.0 * 0.008)
    # Typical SIEM/cold-storage cost ~$220 / TB / year
    siem_savings = max(0.0, (stateful_tb_year - det_gb_year / 1024.0) * 220.0)

    if req.cgnat_sharing_ratio <= 32:
        tradeoff = (
            f"RFC 7422 RECOMMENDED: 1:{req.cgnat_sharing_ratio} ({ports_per_sub} ports per user) "
            "works for games, VPN and banking, with about 99% fewer logs."
        )
    else:
        tradeoff = (
            f"USE PBA: 1:{req.cgnat_sharing_ratio} ({ports_per_sub} ports per user) "
            "is too tight for fixed RFC 7422. Use dynamic PBA and IPv6 dual stack."
        )

    notes = [
        f"Data plane {req.core_type}: {upf_gbps:.1f} Gbps (with a ×1.35 margin) · "
        f"Signalling {cp_tps:.0f} tx/s.",
        f"CGNAT 1:{req.cgnat_sharing_ratio} → {pub_ips} public IPv4 ({slash24}× /24, "
        f"market value ~${ipv4_val:,.0f}).",
        f"Retained logs ({req.log_retention_months} months): stateful {stateful_tb_year:.2f} TB vs "
        f"RFC 7422 {det_gb_year:.1f} GB (SIEM saving ~${siem_savings:,.0f}/year).",
    ]
    return CoreSizingResult(
        operator_name=req.operator_name,
        core_type=req.core_type,
        upf_or_bng_throughput_gbps=q2(upf_gbps),
        control_plane_tps=q2(cp_tps),
        recommended_redundancy=redundancy,
        cgnat_public_ipv4_needed=pub_ips,
        cgnat_slash24_blocks_needed=slash24,
        ipv4_acquisition_value_usd=q2(ipv4_val),
        ports_per_subscriber=ports_per_sub,
        stateful_logs_tb_per_year=q2(stateful_tb_year),
        deterministic_rfc7422_logs_gb_per_year=q2(det_gb_year),
        annual_siem_storage_savings_usd=q2(siem_savings),
        rfc7422_tradeoff_verdict=tradeoff,
        engineering_notes=notes,
    )
