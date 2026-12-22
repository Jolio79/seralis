"""Offline configuration parser and security/PQC auditor for Huawei VRP."""

from __future__ import annotations

import re
from typing import ClassVar

from seralis.domain import (
    AdapterMetadata,
    AdapterResult,
    AssetRecord,
    BaseAdapter,
    CryptoFinding,
    EvidenceLevel,
    ParseContext,
)
from seralis.parsers.facts import base_device_facts, detect_unparsed_lines
from seralis.pqc import quantum_vulnerable_finding
from seralis.rules import get_default_rule_engine

_HUAWEI_PREFIXES: tuple[str, ...] = (
    "sysname",
    "undo ",
    "telnet",
    "http",
    "ftp",
    "stelnet",
    "ssh",
    "rsa",
    "ecc",
    "netconf",
    "snmp-agent",
    "interface",
    "user-interface",
    "aaa",
    "acl",
    "info-center",
    "ntp-service",
    "bgp",
    "ospf",
    "ip ",
    "vlan",
    "return",
)


class HuaweiVrpAdapter(BaseAdapter):
    """Parses Huawei VRP display current-configuration exports offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="huawei-vrp",
        version="0.2.0",
        vendor="Huawei",
        supported_os=("VRP 5", "VRP 8"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        has_sysname = re.search(r"^\s*sysname\s+\S+", raw_content, re.MULTILINE) is not None
        vrp_markers = ("VRP", "Huawei", "stelnet server", "snmp-agent", "user-interface vty")
        return has_sysname and any(m in raw_content for m in vrp_markers)

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        unparsed = detect_unparsed_lines(raw_content, known_prefixes=_HUAWEI_PREFIXES)
        host_m = re.search(r"^\s*sysname\s+(\S+)", raw_content, re.MULTILINE)
        hostname = host_m.group(1) if host_m else "huawei-unknown"
        ver_m = re.search(r"Software Version\s+([^\r\n]+)", raw_content, re.IGNORECASE)
        os_ver = ver_m.group(1).strip() if ver_m else "VRP 8"
        ip_m = re.search(
            r"interface\s+(?:MEth\S*|LoopBack0)\s*\n(?:[^\n]*\n){0,5}?"
            r"\s+ip address\s+(\d+\.\d+\.\d+\.\d+)",
            raw_content,
            re.IGNORECASE,
        )
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"HUAWEI-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="Huawei",
            model="VRP Network Node",
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        bgp_block = re.search(r"^bgp\s+\d+\s*\n((?:[ \t]+[^\n]*\n?)*)", raw_content, re.MULTILINE)
        facts = base_device_facts(
            vendor="Huawei",
            adapter_name=self.metadata.name,
            hostname=hostname,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            unparsed_count=len(unparsed),
        )
        facts["telnet_enabled"] = bool(
            re.search(r"^\s*telnet server enable\b", raw_content, re.MULTILINE)
            or re.search(r"protocol inbound\s+(?:telnet|all)\b", raw_content, re.IGNORECASE)
        )
        facts["http_enabled"] = bool(
            re.search(r"^\s*http server enable\b", raw_content, re.MULTILINE)
        )
        facts["snmp_legacy_enabled"] = bool(
            re.search(
                r"snmp-agent sys-info version\s+[^\n]*(?:\bv1\b|\bv2c\b|\ball\b)",
                raw_content,
                re.IGNORECASE,
            )
            or re.search(r"snmp-agent community\s+", raw_content, re.IGNORECASE)
        )
        facts["snmp_default_community"] = bool(
            re.search(
                r"snmp-agent community\s+(?:read|write)\s+(?:public|private)\b",
                raw_content,
                re.IGNORECASE,
            )
        )
        facts["snmp_rw_enabled"] = bool(
            re.search(r"snmp-agent community\s+write\b", raw_content, re.IGNORECASE)
        )
        facts["ssh_v1_enabled"] = bool(
            re.search(
                r"^\s*ssh server compatible-ssh1x enable\b",
                raw_content,
                re.IGNORECASE | re.MULTILINE,
            )
        )
        facts["aaa_configured"] = bool(re.search(r"^aaa\b", raw_content, re.MULTILINE))
        facts["ntp_configured"] = bool(
            re.search(r"^ntp-service\s+unicast-server\s+\S+", raw_content, re.MULTILINE)
        )
        facts["syslog_configured"] = bool(
            re.search(r"^info-center\s+loghost\s+\S+", raw_content, re.MULTILINE)
        )
        facts["vty_acl_configured"] = bool(
            re.search(r"^\s+acl\s+\S+\s+inbound\b", raw_content, re.MULTILINE)
        )
        facts["bgp_configured"] = bgp_block is not None
        facts["bgp_auth_configured"] = (
            bool(re.search(r"peer\s+\S+\s+(?:password|keychain)\b", bgp_block.group(1)))
            if bgp_block is not None
            else True
        )

        audit_findings = get_default_rule_engine().evaluate(
            adapter_name=self.metadata.name,
            asset_external_id=ext_id,
            facts=facts,
        )

        crypto_findings: list[CryptoFinding] = []
        if "stelnet server enable" in raw_content or "rsa local-key-pair" in raw_content:
            bits_m = re.search(r"rsa local-key-pair[^\n]*\b(1024|2048|3072|4096)\b", raw_content)
            if bits_m:
                bits: int | None = int(bits_m.group(1))
                algorithm = f"RSA-{bits}"
                level: EvidenceLevel = "observed"
            else:
                bits, algorithm, level = None, "RSA", "inferred"
            crypto_findings.append(
                quantum_vulnerable_finding(
                    asset_external_id=ext_id,
                    protocol="SSH/STelnet",
                    algorithm=algorithm,
                    key_size_bits=bits,
                    evidence_level=level,
                    raw_evidence={
                        "vendor": "Huawei",
                        "line": bits_m.group(0) if bits_m else None,
                        "basis": None if bits_m else "STelnet enabled; key size not in export",
                    },
                )
            )

        if re.search(r"^\s*netconf\b", raw_content, re.MULTILINE | re.IGNORECASE):
            crypto_findings.append(
                CryptoFinding(
                    asset_external_id=ext_id,
                    protocol="NETCONF/SSH",
                    algorithm="SSH host key (not in export)",
                    key_size_bits=None,
                    pqc_status="unknown",
                    severity="info",
                    remediation="Read the host key algorithm on the device "
                    "('display ssh server status') and classify it.",
                    evidence_level="unknown",
                    raw_evidence={"vendor": "Huawei", "service": "netconf"},
                )
            )

        return AdapterResult(
            adapter_name=self.metadata.name,
            adapter_version=self.metadata.version,
            assets=[asset],
            crypto_findings=crypto_findings,
            audit_findings=audit_findings,
            unparsed_lines=unparsed,
            parsed_facts=facts,
        )
