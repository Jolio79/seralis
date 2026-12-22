"""Offline configuration parser and security/PQC auditor for ZTE ZXROS."""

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

_ZTE_PREFIXES: tuple[str, ...] = (
    "hostname",
    "no ",
    "telnet-server",
    "http-server",
    "ftp-server",
    "ssh ",
    "crypto",
    "snmp-server",
    "interface",
    "router",
    "ipv4-access-list",
    "aaa",
    "logging",
    "ntp",
    "system-user",
    "end",
)


class ZteZxrosAdapter(BaseAdapter):
    """Parses ZTE ZXR10 / ZXROS running-configuration exports offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="zte-zxros",
        version="0.2.0",
        vendor="ZTE",
        supported_os=("ZXROS V5", "ZXROS V6"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        if any(tok in raw_content for tok in ("TiMOS-", "exit all", "configure system")):
            return False
        zte_markers = ("ZXR10", "ZXROS", "interface gei-", "interface xgei-", "telnet-server")
        return any(m in raw_content for m in zte_markers)

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        unparsed = detect_unparsed_lines(raw_content, known_prefixes=_ZTE_PREFIXES)
        host_m = re.search(r"^\s*hostname\s+(\S+)", raw_content, re.MULTILINE)
        hostname = host_m.group(1) if host_m else "zte-unknown"
        model_m = re.search(r"(ZXR10\s+[A-Za-z0-9\-]+)", raw_content)
        model = model_m.group(1).strip() if model_m else "ZXR10 Node"
        ver_m = re.search(r"(ZXROS\s+V[0-9.]+)", raw_content)
        os_ver = ver_m.group(1).strip() if ver_m else "ZXROS"
        ip_m = re.search(
            r"interface\s+(?:loopback\d+|mng\d+)\s*\n(?:[^\n]*\n){0,5}?"
            r"\s+ip address\s+(\d+\.\d+\.\d+\.\d+)",
            raw_content,
            re.IGNORECASE,
        )
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"ZTE-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="ZTE",
            model=model,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        bgp_block = re.search(r"^router bgp\s+\d+\s*\n((?:[ \t]+[^\n]*\n?)*)", raw_content, re.M)
        facts = base_device_facts(
            vendor="ZTE",
            adapter_name=self.metadata.name,
            hostname=hostname,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            unparsed_count=len(unparsed),
        )
        facts["telnet_enabled"] = bool(
            re.search(r"^\s*telnet-server enable\b", raw_content, re.MULTILINE)
            or re.search(r"^\s*no telnet-server disable\b", raw_content, re.MULTILINE)
        )
        facts["http_enabled"] = bool(
            re.search(r"^\s*http-server enable\b", raw_content, re.MULTILINE)
        )
        facts["ftp_enabled"] = bool(
            re.search(r"^\s*ftp-server enable\b", raw_content, re.MULTILINE)
        )
        facts["snmp_legacy_enabled"] = bool(
            re.search(r"^\s*snmp-server community\s+\S+", raw_content, re.MULTILINE)
        )
        facts["snmp_default_community"] = bool(
            re.search(r"snmp-server community\s+(?:public|private)\b", raw_content, re.IGNORECASE)
        )
        facts["snmp_rw_enabled"] = bool(
            re.search(r"snmp-server community\s+\S+\s+rw\b", raw_content, re.IGNORECASE)
        )
        facts["ssh_v1_enabled"] = bool(
            re.search(r"ssh server version\s+1\b", raw_content, re.IGNORECASE)
        )
        facts["aaa_configured"] = bool(
            re.search(r"^aaa-authentication-template\b", raw_content, re.MULTILINE)
        )
        facts["ntp_configured"] = bool(re.search(r"^ntp server\s+\S+", raw_content, re.MULTILINE))
        facts["syslog_configured"] = bool(
            re.search(r"^logging\s+syslog-server\s+\S+", raw_content, re.MULTILINE)
        )
        facts["vty_acl_configured"] = bool(
            re.search(r"^ssh server ipv4-access-class\s+\S+", raw_content, re.MULTILINE)
        )
        facts["bgp_configured"] = bgp_block is not None
        facts["bgp_auth_configured"] = (
            bool(re.search(r"neighbor\s+\S+\s+password\b", bgp_block.group(1)))
            if bgp_block is not None
            else True
        )

        audit_findings = get_default_rule_engine().evaluate(
            adapter_name=self.metadata.name,
            asset_external_id=ext_id,
            facts=facts,
        )

        crypto_findings: list[CryptoFinding] = []
        if "ssh server" in raw_content:
            bits_m = re.search(
                r"^[^\n]*\brsa\b[^\n]*\b(1024|2048|3072|4096)\b",
                raw_content,
                re.IGNORECASE | re.MULTILINE,
            )
            if bits_m:
                bits: int | None = int(bits_m.group(1))
                algorithm = f"RSA-{bits}"
                level: EvidenceLevel = "observed"
            else:
                bits, algorithm, level = None, "RSA", "inferred"
            crypto_findings.append(
                quantum_vulnerable_finding(
                    asset_external_id=ext_id,
                    protocol="SSH",
                    algorithm=algorithm,
                    key_size_bits=bits,
                    evidence_level=level,
                    raw_evidence={
                        "vendor": "ZTE",
                        "line": bits_m.group(0).strip() if bits_m else None,
                        "basis": None if bits_m else "SSH server enabled; key size not in export",
                    },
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
