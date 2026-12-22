"""Declarative YAML multi-vendor parser engine.

Enables unlimited vendor extensibility by dropping a validated YAML profile under
config/vendors/<vendor>.yaml without modifying Python parser code.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, ClassVar

import yaml
from pydantic import BaseModel, Field

from seralis.core.resources import resource_path
from seralis.domain.models import (
    AdapterResult,
    AssetRecord,
    CryptoFinding,
    EvidenceLevel,
)
from seralis.domain.sdk import AdapterMetadata, BaseAdapter, ParseContext
from seralis.parsers.facts import base_device_facts, detect_unparsed_lines
from seralis.pqc import quantum_vulnerable_finding
from seralis.rules import get_default_rule_engine

DEFAULT_VENDORS_DIR = resource_path("config", "vendors")


class FactPatternRule(BaseModel):
    """Regex rule computing a boolean device fact (present_regex and optional negate_regex)."""

    present_regex: str
    negate_regex: str | None = None
    invert: bool = False


class CryptoPatternRule(BaseModel):
    """Regex rule extracting a PQC-relevant cryptographic asset from a vendor config."""

    protocol: str
    regex: str
    algorithm_template: str
    default_bits: int | None = None
    evidence_level: str = "observed"


class DeclarativeVendorSpec(BaseModel):
    """Validated YAML schema describing an offline network vendor parser."""

    schema_version: str = "1.0"
    name: str
    version: str = "0.1.0"
    vendor: str
    model: str = "Network Device"
    asset_type: str = "router"
    supported_os: list[str]
    detect_markers: list[str] = Field(min_length=2)
    min_markers: int = 2
    exclude_markers: list[str] = Field(default_factory=list)
    known_prefixes: list[str] = Field(default_factory=list)
    hostname_regex: str
    os_version_regex: str | None = None
    mgmt_ip_regex: str | None = None
    facts: dict[str, FactPatternRule] = Field(default_factory=dict)
    crypto_rules: list[CryptoPatternRule] = Field(default_factory=list)
    readonly_commands: list[str] = Field(default_factory=list)


def _eval_fact(rule: FactPatternRule, raw_content: str) -> bool:
    matched = bool(re.search(rule.present_regex, raw_content, re.I | re.M))
    if rule.negate_regex and re.search(rule.negate_regex, raw_content, re.I | re.M):
        matched = False
    return (not matched) if rule.invert else matched


def build_declarative_adapter(spec: DeclarativeVendorSpec) -> type[BaseAdapter]:
    """Dynamically build a first-class BaseAdapter subclass from a DeclarativeVendorSpec."""
    meta = AdapterMetadata(
        name=spec.name,
        version=spec.version,
        vendor=spec.vendor,
        supported_os=tuple(spec.supported_os),
        capabilities=("offline_config_parse", "cbom_extract", "declarative_yaml"),
    )

    class _YamlVendorAdapter(BaseAdapter):
        metadata: ClassVar[AdapterMetadata] = meta
        vendor_spec: ClassVar[DeclarativeVendorSpec] = spec

        def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
            lower = raw_content.lower()
            if any(ex.lower() in lower for ex in self.vendor_spec.exclude_markers):
                return False
            hits = sum(1 for m in self.vendor_spec.detect_markers if m.lower() in lower)
            return hits >= self.vendor_spec.min_markers

        def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
            s = self.vendor_spec
            unparsed = (
                detect_unparsed_lines(raw_content, known_prefixes=tuple(s.known_prefixes))
                if s.known_prefixes
                else []
            )
            host_m = re.search(s.hostname_regex, raw_content, re.I | re.M)
            hostname = host_m.group(1).strip('";') if host_m else f"{s.vendor.lower()}-unknown"

            os_ver = s.supported_os[0]
            if s.os_version_regex:
                ver_m = re.search(s.os_version_regex, raw_content, re.I | re.M)
                if ver_m:
                    os_ver = f"{s.supported_os[0]} {ver_m.group(1).strip('"')}"

            mgmt_ip: str | None = None
            if s.mgmt_ip_regex:
                ip_m = re.search(s.mgmt_ip_regex, raw_content, re.I | re.M)
                if ip_m:
                    mgmt_ip = ip_m.group(1)

            ext_id = f"{s.vendor.upper()}-{hostname.upper()}"
            asset = AssetRecord(
                external_id=ext_id,
                name=hostname,
                asset_type=s.asset_type,
                vendor=s.vendor,
                model=s.model,
                os_version=os_ver,
                mgmt_ip=mgmt_ip,
                metadata={"source_file": context.filename, "parser": s.name, "declarative": True},
            )

            facts: dict[str, Any] = base_device_facts(
                vendor=s.vendor,
                adapter_name=s.name,
                hostname=hostname,
                os_version=os_ver,
                mgmt_ip=mgmt_ip,
                unparsed_count=len(unparsed),
            )
            for fact_key, rule in s.facts.items():
                facts[fact_key] = _eval_fact(rule, raw_content)

            audit_findings = get_default_rule_engine().evaluate(
                adapter_name=s.name,
                asset_external_id=ext_id,
                facts=facts,
            )

            crypto_findings: list[CryptoFinding] = []
            for crule in s.crypto_rules:
                for m in re.finditer(crule.regex, raw_content, re.I | re.M):
                    groups = m.groups()
                    alg = crule.algorithm_template
                    bits = crule.default_bits
                    if groups and "{1}" in alg:
                        alg = alg.replace("{1}", groups[0])
                        if groups[0].isdigit():
                            bits = int(groups[0])
                    ev_level: EvidenceLevel = (
                        "inferred"
                        if crule.evidence_level == "inferred"
                        else ("unknown" if crule.evidence_level == "unknown" else "observed")
                    )
                    crypto_findings.append(
                        quantum_vulnerable_finding(
                            asset_external_id=ext_id,
                            protocol=crule.protocol,
                            algorithm=alg,
                            key_size_bits=bits,
                            evidence_level=ev_level,
                            raw_evidence={"vendor": s.vendor, "line": m.group(0)[:120]},
                        )
                    )

            return AdapterResult(
                adapter_name=s.name,
                adapter_version=s.version,
                assets=[asset],
                crypto_findings=crypto_findings,
                audit_findings=audit_findings,
                unparsed_lines=unparsed,
                parsed_facts=facts,
            )

    _YamlVendorAdapter.__name__ = f"Declarative_{spec.name.replace('-', '_')}_Adapter"
    return _YamlVendorAdapter


def load_declarative_vendor_specs(vendors_dir: Path | None = None) -> list[DeclarativeVendorSpec]:
    """Load and validate all YAML vendor specs from config/vendors/*.yaml."""
    root = vendors_dir or DEFAULT_VENDORS_DIR
    if not root.exists():
        return []
    specs: list[DeclarativeVendorSpec] = []
    for path in sorted(root.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            specs.append(DeclarativeVendorSpec.model_validate(raw))
    return specs


def load_declarative_vendor_adapters(vendors_dir: Path | None = None) -> list[type[BaseAdapter]]:
    """Build BaseAdapter subclasses for every declarative YAML vendor profile."""
    return [build_declarative_adapter(spec) for spec in load_declarative_vendor_specs(vendors_dir)]
