"""SARIF 2.1.0 exporter for GitHub Code Scanning / GitLab CI integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema

from seralis import __version__
from seralis.core.resources import resource_path
from seralis.domain import Severity
from seralis.reporting import AuditRunReport

SARIF_SCHEMA_PATH = resource_path("schemas", "sarif-2.1.0.schema.json")

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def build_sarif_report(report: AuditRunReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 report covering both configuration findings and PQC findings."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for res in report.results:
        source_uri = "unknown.cfg"
        if res.assets and res.assets[0].metadata.get("source_file"):
            source_uri = str(res.assets[0].metadata["source_file"])

        for finding in res.audit_findings:
            if finding.rule_id not in rules_by_id:
                rules_by_id[finding.rule_id] = {
                    "id": finding.rule_id,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "help": {"text": finding.remediation},
                    "properties": {
                        "tags": ["security", "network", finding.category],
                        "seralisSeverity": finding.severity,
                    },
                }

            result_props: dict[str, Any] = {
                "assetExternalId": finding.asset_external_id,
                "severity": finding.severity,
                "category": finding.category,
            }
            if finding.remediation_plan is not None:
                result_props["remediationRisk"] = finding.remediation_plan.risk
                result_props["remediationCommands"] = finding.remediation_plan.commands

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": _SEVERITY_TO_SARIF_LEVEL[finding.severity],
                    "message": {
                        "text": (
                            f"[{finding.asset_external_id}] {finding.title} — {finding.remediation}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": source_uri},
                            }
                        }
                    ],
                    "properties": result_props,
                }
            )

        for cf in res.crypto_findings:
            if cf.pqc_status == "pqc_ready":
                continue
            pqc_rule_id = f"SER-PQC-{cf.pqc_status.upper()}"
            if pqc_rule_id not in rules_by_id:
                rules_by_id[pqc_rule_id] = {
                    "id": pqc_rule_id,
                    "shortDescription": {
                        "text": f"Post-Quantum Cryptography finding ({cf.pqc_status})"
                    },
                    "fullDescription": {
                        "text": "Cryptographic asset requiring PQC transition per NIST IR 8547."
                    },
                    "help": {"text": cf.remediation},
                    "properties": {
                        "tags": ["security", "pqc", "cryptography", "nist-ir-8547"],
                    },
                }
            results.append(
                {
                    "ruleId": pqc_rule_id,
                    "level": _SEVERITY_TO_SARIF_LEVEL[cf.severity],
                    "message": {
                        "text": (
                            f"[{cf.asset_external_id}] {cf.protocol} uses {cf.algorithm} "
                            f"({cf.pqc_status}, evidence={cf.evidence_level}). {cf.remediation}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": source_uri},
                            }
                        }
                    ],
                    "properties": {
                        "assetExternalId": cf.asset_external_id,
                        "protocol": cf.protocol,
                        "algorithm": cf.algorithm,
                        "pqcStatus": cf.pqc_status,
                        "evidenceLevel": cf.evidence_level,
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Seralis",
                        "version": __version__,
                        "informationUri": "https://github.com/Jolio79/seralis",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }


def validate_sarif_report(document: dict[str, Any]) -> None:
    """Validate a SARIF 2.1.0 dict offline against the vendored JSON Schema."""
    schema = json.loads(SARIF_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=document, schema=schema)


def write_sarif_report(report: AuditRunReport, output_path: Path) -> dict[str, Any]:
    """Generate, offline-validate, and write a SARIF 2.1.0 JSON file."""
    doc = build_sarif_report(report)
    validate_sarif_report(doc)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc
