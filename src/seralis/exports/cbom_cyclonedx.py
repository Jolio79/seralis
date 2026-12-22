"""CycloneDX 1.7 CBOM exporter (Ecma-424 2nd Edition) with offline JSON Schema validation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import jsonschema

from seralis import __version__
from seralis.core.clock import utc_iso
from seralis.core.ids import new_uuid7
from seralis.core.resources import resource_path
from seralis.domain import CryptoFinding
from seralis.pqc import PqcProfile, classify_algorithm, compute_pqc_score
from seralis.reporting import AuditRunReport

CYCLONEDX_SCHEMA_PATH = resource_path("schemas", "cyclonedx-1.7.schema.json")


def _infer_primitive(algorithm: str) -> str:
    upper = algorithm.upper()
    if "ML-KEM" in upper or "MLKEM" in upper or "KYBER" in upper:
        return "kem"
    if "ML-DSA" in upper or "SLH-DSA" in upper or "DILITHIUM" in upper:
        return "signature"
    if "AES" in upper or "DES" in upper or "MACSEC" in upper:
        return "block-cipher"
    if "CHACHA" in upper or "RC4" in upper:
        return "stream-cipher"
    if "SHA" in upper or "MD5" in upper:
        return "hash"
    entry = classify_algorithm(algorithm)
    if entry is not None:
        return entry.cbom_primitive
    return "unknown"


def _infer_curve(algorithm: str) -> str | None:
    upper = algorithm.upper()
    if "P256" in upper or "P-256" in upper:
        return "secp256r1"
    if "P384" in upper or "P-384" in upper:
        return "secp384r1"
    if "P521" in upper or "P-521" in upper:
        return "secp521r1"
    if "ED25519" in upper or "X25519" in upper:
        return "curve25519"
    if "ED448" in upper or "X448" in upper:
        return "curve448"
    return None


def _nist_quantum_level(cf: CryptoFinding) -> int:
    if cf.pqc_status == "pqc_ready":
        if re.search(r"(1024|87|512)", cf.algorithm):
            return 5
        if re.search(r"(768|65|384|256)", cf.algorithm):
            return 3
        return 1
    if cf.pqc_status == "hybrid_transition":
        return 1
    return 0


def build_cyclonedx_cbom(
    report: AuditRunReport,
    *,
    profile: PqcProfile = "standard",
) -> dict[str, Any]:
    """Build a CycloneDX 1.7 CBOM JSON document from an AuditRunReport."""
    all_crypto = [cf for res in report.results for cf in res.crypto_findings]
    pqc_summary = compute_pqc_score(all_crypto, profile=profile)

    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    device_refs: dict[str, list[str]] = {}

    for res in report.results:
        for asset in res.assets:
            ref = f"device:{asset.external_id}"
            device_refs[asset.external_id] = []
            components.append(
                {
                    "type": "device",
                    "bom-ref": ref,
                    "name": asset.name,
                    "version": asset.os_version or "unknown",
                    "properties": [
                        {"name": "seralis:external_id", "value": asset.external_id},
                        {"name": "seralis:vendor", "value": asset.vendor or "unknown"},
                        {"name": "seralis:adapter", "value": res.adapter_name},
                    ],
                }
            )

    for idx, cf in enumerate(all_crypto, start=1):
        crypto_ref = f"crypto:{idx}:{cf.asset_external_id}"
        device_refs.setdefault(cf.asset_external_id, []).append(crypto_ref)

        algo_props: dict[str, Any] = {
            "primitive": _infer_primitive(cf.algorithm),
            "nistQuantumSecurityLevel": _nist_quantum_level(cf),
        }
        if cf.key_size_bits is not None:
            algo_props["parameterSetIdentifier"] = str(cf.key_size_bits)
        curve = _infer_curve(cf.algorithm)
        if curve is not None:
            algo_props["curve"] = curve

        props = [
            {"name": "seralis:protocol", "value": cf.protocol},
            {"name": "seralis:pqc_status", "value": cf.pqc_status},
            {"name": "seralis:severity", "value": cf.severity},
            {"name": "seralis:evidence_level", "value": cf.evidence_level},
        ]
        if cf.pqc_deprecated_after is not None:
            props.append(
                {"name": "seralis:deprecated_after", "value": cf.pqc_deprecated_after.isoformat()}
            )
        if cf.pqc_disallowed_after is not None:
            props.append(
                {"name": "seralis:disallowed_after", "value": cf.pqc_disallowed_after.isoformat()}
            )

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": crypto_ref,
                "name": cf.algorithm,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": algo_props,
                },
                "properties": props,
            }
        )

    for ext_id, crypto_ids in sorted(device_refs.items()):
        dependencies.append({"ref": f"device:{ext_id}", "dependsOn": crypto_ids})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{new_uuid7()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_iso(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "seralis",
                        "version": __version__,
                    }
                ]
            },
            "properties": [
                {"name": "seralis:policy_reference", "value": pqc_summary.policy_reference},
                {
                    "name": "seralis:policy_published_date",
                    "value": pqc_summary.policy_published_date,
                },
                {"name": "seralis:pqc_profile", "value": pqc_summary.profile},
                {"name": "seralis:pqc_readiness_score", "value": str(pqc_summary.score)},
                {"name": "seralis:pqc_critical_count", "value": str(pqc_summary.critical_count)},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def validate_cyclonedx_cbom(document: dict[str, Any]) -> None:
    """Validate a CycloneDX 1.7 CBOM dict offline against the vendored JSON Schema."""
    schema = json.loads(CYCLONEDX_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=document, schema=schema)


def write_cyclonedx_cbom(
    report: AuditRunReport,
    output_path: Path,
    *,
    profile: PqcProfile = "standard",
) -> dict[str, Any]:
    """Generate, offline-validate, and write a CycloneDX 1.7 CBOM JSON file."""
    doc = build_cyclonedx_cbom(report, profile=profile)
    validate_cyclonedx_cbom(doc)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc
