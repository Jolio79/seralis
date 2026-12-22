"""FastAPI routes for E2E Network Discovery, Temporal Diff & Latency/MOS (CLI == API)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from seralis.discover import (
    EndToEndLatencyReport,
    MapDiffReport,
    NetworkMapSnapshot,
    PresetProfile,
    build_preset_network_map,
    compute_end_to_end_latency,
    diff_network_maps,
    discover_map_from_cli,
    export_snapshot_drawio_xml,
)

router = APIRouter(prefix="/api/v1/discover", tags=["discover"])


class DiscoverPresetsResponse(BaseModel):
    """Prebuilt RFC 5737 synthetic E2E maps for telecom operator & multi-branch bank."""

    telecom_operator: NetworkMapSnapshot
    multi_branch_bank: NetworkMapSnapshot


class DiscoverCliRequest(BaseModel):
    """Read-only CLI bundle (LLDP/CDP/OSPF/BGP/STP/VRF/MAC) for offline mapping."""

    raw_cli: str = Field(min_length=5, max_length=300_000)
    profile_name: str = Field(default="Read-only CLI discovery", max_length=120)


class DiscoverMapResponse(BaseModel):
    """Discovered E2E network map + Draw.io XML export."""

    snapshot: NetworkMapSnapshot
    drawio_xml: str


class DiscoverDiffRequest(BaseModel):
    """Two temporal snapshots (J-30 vs J0) to compare."""

    before: NetworkMapSnapshot
    after: NetworkMapSnapshot


class LatencyPathRequest(BaseModel):
    """Request to compute E2E latency, jitter, MOS & Mathis TCP cap."""

    preset: PresetProfile = "telecom_operator"
    snapshot: NetworkMapSnapshot | None = None
    source_node: str = Field(min_length=1, max_length=80)
    target_node: str = Field(min_length=1, max_length=80)


@router.get("/presets", response_model=DiscoverPresetsResponse)
def discover_presets_endpoint() -> DiscoverPresetsResponse:
    """Return synthetic Telecom Operator & Multi-Branch Bank E2E network maps."""
    return DiscoverPresetsResponse(
        telecom_operator=build_preset_network_map("telecom_operator"),
        multi_branch_bank=build_preset_network_map("multi_branch_bank"),
    )


@router.post("/map", response_model=DiscoverMapResponse)
def discover_map_endpoint(payload: DiscoverCliRequest) -> DiscoverMapResponse:
    """Parse read-only LLDP/CDP/OSPF/BGP/STP/VRF outputs into an Access-Transport-Core map."""
    try:
        snap = discover_map_from_cli(payload.raw_cli, profile_name=payload.profile_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return DiscoverMapResponse(snapshot=snap, drawio_xml=export_snapshot_drawio_xml(snap))


@router.post("/diff", response_model=MapDiffReport)
def discover_diff_endpoint(payload: DiscoverDiffRequest) -> MapDiffReport:
    """Compare two temporal network map snapshots (J-30 vs J0) with SHA-256 chain."""
    return diff_network_maps(payload.before, payload.after)


@router.post("/latency-path", response_model=EndToEndLatencyReport)
def discover_latency_endpoint(payload: LatencyPathRequest) -> EndToEndLatencyReport:
    """Compute E2E RTT, jitter, ITU-T G.107 VoIP MOS & Mathis TCP cap between two nodes."""
    snap = payload.snapshot or build_preset_network_map(payload.preset)
    try:
        return compute_end_to_end_latency(snap, payload.source_node, payload.target_node)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
