"""Seralis pure domain models and adapter SDK contracts."""

from __future__ import annotations

from seralis.core.errors import AdapterNotFoundError, AdapterRegistrationError
from seralis.domain.models import (
    DRY_RUN_WARNING,
    AdapterResult,
    AssetRecord,
    AuditFinding,
    Capability,
    CryptoFinding,
    EvidenceLevel,
    IpoeEvent,
    IpoeOutcome,
    LinkRecord,
    OrganizationRecord,
    OrganizationRole,
    PqcStatus,
    RemediationPlan,
    RemediationRisk,
    Severity,
    UnparsedLine,
    compute_sha256,
)
from seralis.domain.sdk import (
    ENTRYPOINT_GROUP,
    AdapterMetadata,
    AdapterRegistry,
    BaseAdapter,
    ParseContext,
)

__all__ = [
    "DRY_RUN_WARNING",
    "ENTRYPOINT_GROUP",
    "AdapterMetadata",
    "AdapterNotFoundError",
    "AdapterRegistrationError",
    "AdapterRegistry",
    "AdapterResult",
    "AssetRecord",
    "AuditFinding",
    "BaseAdapter",
    "Capability",
    "CryptoFinding",
    "EvidenceLevel",
    "IpoeEvent",
    "IpoeOutcome",
    "LinkRecord",
    "OrganizationRecord",
    "OrganizationRole",
    "ParseContext",
    "PqcStatus",
    "RemediationPlan",
    "RemediationRisk",
    "Severity",
    "UnparsedLine",
    "compute_sha256",
]
