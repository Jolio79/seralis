"""Unit tests for the Seralis Plugin SDK and ReferenceManifestAdapter."""

from __future__ import annotations

import pytest

from seralis.domain import (
    AdapterNotFoundError,
    AdapterRegistrationError,
    AdapterRegistry,
    ParseContext,
)
from seralis.parsers import ReferenceManifestAdapter


def test_reference_manifest_adapter_parses_pqc_and_telnet() -> None:
    manifest = "\n".join(
        [
            "# SERALIS-MANIFEST",
            "external_id=REF-RTR-01",
            "hostname=Ref-Edge-01",
            "mgmt_ip=198.51.100.10",
            "ssh_algo=RSA-2048",
            "telnet_enabled=true",
        ]
    )
    registry = AdapterRegistry()
    registry.register(ReferenceManifestAdapter)

    result = registry.parse_auto(manifest, context=ParseContext(filename="ref.manifest"))
    assert result.adapter_name == "reference-manifest"
    assert result.assets[0].external_id == "REF-RTR-01"
    assert result.crypto_findings[0].pqc_status == "quantum_vulnerable"
    assert result.audit_findings[0].rule_id == "SER-NET-001"


def test_duplicate_registration_fails_unless_replace() -> None:
    registry = AdapterRegistry()
    registry.register(ReferenceManifestAdapter)
    with pytest.raises(AdapterRegistrationError):
        registry.register(ReferenceManifestAdapter)
    registry.register(ReferenceManifestAdapter, replace=True)
    assert registry.get("reference-manifest").metadata.name == "reference-manifest"


def test_unknown_adapter_raises_typed_error() -> None:
    registry = AdapterRegistry()
    with pytest.raises(AdapterNotFoundError):
        registry.get("nonexistent-vendor")
