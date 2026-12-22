"""Seralis read-only telemetry collector agent (`seralis-agent`, SG-04 enforced)."""

from seralis.agent.collector import (
    AgentCollectionResult,
    AgentTransport,
    CollectionPlanRequest,
    CollectionPlanValidation,
    CommandCheckResult,
    SnmpObservation,
    collect_readonly_snapshot,
    enforce_readonly_command,
    validate_collection_plan,
)
from seralis.agent.snmp_codec import (
    LocalSnmpSimulator,
    SnmpPacket,
    build_snmp_get_packet,
    build_snmp_response_packet,
    parse_snmp_packet,
    snmp_get_udp,
)

__all__ = [
    "AgentCollectionResult",
    "AgentTransport",
    "CollectionPlanRequest",
    "CollectionPlanValidation",
    "CommandCheckResult",
    "LocalSnmpSimulator",
    "SnmpObservation",
    "SnmpPacket",
    "build_snmp_get_packet",
    "build_snmp_response_packet",
    "collect_readonly_snapshot",
    "enforce_readonly_command",
    "parse_snmp_packet",
    "snmp_get_udp",
    "validate_collection_plan",
]
