"""Offline configuration parser and security/PQC auditor for Juniper Junos."""

from __future__ import annotations

import re
from typing import ClassVar

from seralis.domain import (
    AdapterMetadata,
    AdapterResult,
    AssetRecord,
    BaseAdapter,
    CryptoFinding,
    ParseContext,
)
from seralis.parsers.facts import base_device_facts, detect_unparsed_lines
from seralis.pqc import quantum_vulnerable_finding
from seralis.rules import get_default_rule_engine

_JUNOS_PREFIXES: tuple[str, ...] = (
    "set ",
    "delete ",
    "version ",
    "system",
    "interfaces",
    "routing-options",
    "protocols",
    "security",
    "policy-options",
    "firewall",
    "snmp",
    "chassis",
    "vlans",
    "routing-instances",
    "{",
    "}",
)

_JUNOS_DH_GROUPS: dict[str, tuple[str, int]] = {
    "group1": ("DH-MODP-768", 768),
    "group2": ("DH-MODP-1024", 1024),
    "group5": ("DH-MODP-1536", 1536),
    "group14": ("DH-MODP-2048", 2048),
    "group15": ("DH-MODP-3072", 3072),
    "group16": ("DH-MODP-4096", 4096),
    "group19": ("ECDH-P256", 256),
    "group20": ("ECDH-P384", 384),
    "group21": ("ECDH-P521", 521),
    "group24": ("DH-MODP-2048-256", 2048),
}


class JuniperJunosAdapter(BaseAdapter):
    """Parses Juniper Junos (set-style and hierarchical brace-style) exports offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="juniper-junos",
        version="0.2.0",
        vendor="Juniper",
        supported_os=("Junos", "Junos Evolved"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        markers = (
            "set system host-name",
            "set system services",
            "set interfaces ",
            "host-name ",
            "junos",
            "system {",
            "protocols {",
            "set security ike",
        )
        lower = raw_content.lower()
        return sum(1 for m in markers if m in lower) >= 2

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        unparsed = detect_unparsed_lines(raw_content, known_prefixes=_JUNOS_PREFIXES)
        host_m = re.search(r"(?:set\s+system\s+host-name|host-name)\s+([^\s;]+)", raw_content, re.I)
        hostname = host_m.group(1).strip('";') if host_m else "juniper-unknown"

        ver_m = re.search(r"(?:set\s+version|version)\s+([^\s;]+)", raw_content, re.I)
        os_ver = f"Junos {ver_m.group(1).strip('"')}" if ver_m else "Junos"

        ip_m = re.search(
            r"(?:lo0|fxp0|me0|em0)[^\n]*?(?:address\s+)(\d+\.\d+\.\d+\.\d+)",
            raw_content,
            re.I,
        )
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"JUNIPER-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="Juniper",
            model="Junos MX/SRX Node",
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        snmp_comms = re.findall(r"(?:set\s+snmp\s+community|community)\s+(\S+)", raw_content, re.I)
        snmp_rw = bool(re.search(r"authorization\s+read-write", raw_content, re.I))
        ssh_v1 = bool(re.search(r"protocol-version\s+v1\b", raw_content, re.I))
        bgp_present = bool(re.search(r"(?:set\s+protocols\s+bgp\b|\bbgp\s*\{)", raw_content, re.I))
        bgp_auth = bool(re.search(r"authentication-(?:key|algorithm)\s+\S+", raw_content, re.I))

        facts = base_device_facts(
            vendor="Juniper",
            adapter_name=self.metadata.name,
            hostname=hostname,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            unparsed_count=len(unparsed),
        )
        facts["telnet_enabled"] = bool(
            re.search(
                r"(?:set\s+system\s+services\s+telnet\b|^\s*telnet\s*;)",
                raw_content,
                re.I | re.M,
            )
        )
        facts["http_enabled"] = bool(
            re.search(
                r"(?:web-management\s+http\b|set\s+system\s+services\s+ftp\b|^\s*ftp\s*;)",
                raw_content,
                re.I | re.M,
            )
        )
        facts["snmp_legacy_enabled"] = bool(snmp_comms)
        facts["snmp_default_community"] = any(
            c.strip('";').lower() in ("public", "private") for c in snmp_comms
        )
        facts["snmp_rw_enabled"] = snmp_rw
        facts["ssh_v1_enabled"] = ssh_v1
        facts["ssh_strong_crypto"] = not ssh_v1
        facts["vty_acl_configured"] = bool(
            re.search(
                r"(?:lo0[^\n]*filter\s+input|firewall\s+family\s+inet\s+filter)",
                raw_content,
                re.I,
            )
        )
        facts["aaa_configured"] = bool(
            re.search(r"(?:tacplus-server|radius-server)", raw_content, re.I)
        )
        facts["ntp_configured"] = bool(
            re.search(r"(?:set\s+system\s+ntp\s+server|ntp\s*\{)", raw_content, re.I)
        )
        facts["syslog_configured"] = bool(
            re.search(
                r"(?:set\s+system\s+syslog\s+host|syslog\s+host)\s+\d+\.\d+\.\d+\.\d+",
                raw_content,
                re.I,
            )
        )
        facts["bgp_configured"] = bgp_present
        facts["bgp_auth_configured"] = bgp_auth if bgp_present else True

        audit_findings = get_default_rule_engine().evaluate(
            adapter_name=self.metadata.name,
            asset_external_id=ext_id,
            facts=facts,
        )

        crypto_findings: list[CryptoFinding] = []
        if re.search(r"services\s+ssh|^\s*ssh\s*[;{]", raw_content, re.I | re.M):
            rsa_m = re.search(r"ssh[^\n]*rsa[^\n]*?(1024|2048|3072|4096)", raw_content, re.I)
            if rsa_m:
                bits = int(rsa_m.group(1))
                crypto_findings.append(
                    quantum_vulnerable_finding(
                        asset_external_id=ext_id,
                        protocol="SSH",
                        algorithm=f"RSA-{bits}",
                        key_size_bits=bits,
                        evidence_level="observed",
                        raw_evidence={"vendor": "Juniper", "line": rsa_m.group(0)},
                    )
                )
            else:
                crypto_findings.append(
                    quantum_vulnerable_finding(
                        asset_external_id=ext_id,
                        protocol="SSH",
                        algorithm="RSA",
                        key_size_bits=None,
                        evidence_level="inferred",
                        raw_evidence={
                            "vendor": "Juniper",
                            "basis": "Junos SSH enabled; host key size not explicit in export.",
                        },
                    )
                )

        for dh_m in re.finditer(r"dh-group\s+(group\d+)", raw_content, re.I):
            grp_key = dh_m.group(1).lower()
            alg, dh_bits = _JUNOS_DH_GROUPS.get(grp_key, (f"DH-{grp_key}", None))
            crypto_findings.append(
                quantum_vulnerable_finding(
                    asset_external_id=ext_id,
                    protocol="IPsec IKEv2",
                    algorithm=alg,
                    key_size_bits=dh_bits,
                    evidence_level="observed",
                    raw_evidence={"vendor": "Juniper", "dh_group": grp_key},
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
