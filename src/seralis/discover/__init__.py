"""Seralis E2E Network Discovery, Access-Transport-Core Mapping & Latency/MOS Engine."""

from seralis.discover.engine import (
    PresetProfile,
    build_preset_network_map,
    diff_network_maps,
    discover_map_from_cli,
    export_snapshot_drawio_xml,
)
from seralis.discover.latency import compute_end_to_end_latency
from seralis.discover.models import (
    AppSuitabilityVerdict,
    DiscoveryProtocol,
    EndToEndLatencyReport,
    HealthDiagnosticItem,
    HealthStatus,
    HopLatencyBreakdown,
    LinkMedium,
    MapDiffReport,
    MappedLink,
    MappedNode,
    NetworkMapSnapshot,
    NetworkTier,
    ServiceFlow,
)

__all__ = [
    "AppSuitabilityVerdict",
    "DiscoveryProtocol",
    "EndToEndLatencyReport",
    "HealthDiagnosticItem",
    "HealthStatus",
    "HopLatencyBreakdown",
    "LinkMedium",
    "MapDiffReport",
    "MappedLink",
    "MappedNode",
    "NetworkMapSnapshot",
    "NetworkTier",
    "PresetProfile",
    "ServiceFlow",
    "build_preset_network_map",
    "compute_end_to_end_latency",
    "diff_network_maps",
    "discover_map_from_cli",
    "export_snapshot_drawio_xml",
]
