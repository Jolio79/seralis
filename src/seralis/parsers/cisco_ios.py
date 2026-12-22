"""Offline configuration parser and security/PQC auditor for Cisco IOS / IOS-XE."""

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

_IKE_GROUPS: dict[int, tuple[str, int]] = {
    1: ("DH-MODP-768", 768),
    2: ("DH-MODP-1024", 1024),
    5: ("DH-MODP-1536", 1536),
    14: ("DH-MODP-2048", 2048),
    15: ("DH-MODP-3072", 3072),
    16: ("DH-MODP-4096", 4096),
    19: ("ECDH-P256", 256),
    20: ("ECDH-P384", 384),
    21: ("ECDH-P521", 521),
    24: ("DH-MODP-2048-256", 2048),
}

_CISCO_PREFIXES: tuple[str, ...] = (
    "version",
    "service",
    "no ",
    "hostname",
    "boot",
    "enable",
    "aaa",
    "username",
    "clock",
    "vrf",
    "ip ",
    "ipv6 ",
    "crypto",
    "interface",
    "router",
    "snmp-server",
    "logging",
    "ntp",
    "tacacs",
    "radius",
    "access-list",
    "banner",
    "line",
    "control-plane",
    "end",
)


def _ike_group_algorithm(group: int | None) -> tuple[str, int | None]:
    if group is None:
        return "DH (group not set in the export)", None
    return _IKE_GROUPS.get(group, (f"DH-Group{group}", None))


class CiscoIosAdapter(BaseAdapter):
    """Parses Cisco IOS / IOS-XE running-config exports offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="cisco-ios",
        version="0.2.0",
        vendor="Cisco",
        supported_os=("IOS", "IOS-XE"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        if any(tok in raw_content for tok in ("ZXR10", "ZXROS", "sysname ", "/system identity")):
            return False
        markers = (
            "service timestamps",
            "service password-encryption",
            "ip ssh version",
            "transport input",
            "interface GigabitEthernet",
            "interface Loopback",
            "Cisco IOS",
        )
        return sum(1 for m in markers if m in raw_content) >= 2

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        unparsed = detect_unparsed_lines(raw_content, known_prefixes=_CISCO_PREFIXES)
        host_m = re.search(r"^hostname\s+(\S+)", raw_content, re.MULTILINE)
        hostname = host_m.group(1) if host_m else "cisco-unknown"
        ver_m = re.search(r"^version\s+(\S+)", raw_content, re.MULTILINE)
        os_ver = f"IOS/IOS-XE {ver_m.group(1)}" if ver_m else "IOS/IOS-XE"
        ip_m = re.search(
            r"interface\s+(?:Loopback0|Management\S*|Vlan1)\s*\n(?:[^\n]*\n){0,5}?"
            r"\s+ip address\s+(\d+\.\d+\.\d+\.\d+)",
            raw_content,
            re.IGNORECASE,
        )
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"CISCO-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="Cisco",
            model="IOS/IOS-XE Node",
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        snmp_matches = re.findall(
            r"^snmp-server community\s+(\S+)\s+(RO|RW)", raw_content, re.MULTILINE
        )
        ssh_m = re.search(r"^ip ssh version\s+(\d+)", raw_content, re.MULTILINE)
        bgp_block = re.search(r"^router bgp\s+\d+\s*\n((?:[ \t]+[^\n]*\n?)*)", raw_content, re.M)

        facts = base_device_facts(
            vendor="Cisco",
            adapter_name=self.metadata.name,
            hostname=hostname,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            unparsed_count=len(unparsed),
        )
        facts["telnet_enabled"] = bool(
            re.search(r"transport input[^\n]*\b(telnet|all)\b", raw_content, re.IGNORECASE)
        )
        facts["http_enabled"] = bool(
            re.search(r"^ip http server\b", raw_content, re.MULTILINE)
            and not re.search(r"^no ip http server\b", raw_content, re.MULTILINE)
        )
        facts["snmp_legacy_enabled"] = bool(snmp_matches)
        facts["snmp_default_community"] = any(
            c.lower() in ("public", "private") for c, _ in snmp_matches
        )
        facts["snmp_rw_enabled"] = any(mode == "RW" for _, mode in snmp_matches)
        facts["ssh_v1_enabled"] = bool(ssh_m and ssh_m.group(1) == "1")
        facts["password_encryption_enabled"] = "service password-encryption" in raw_content
        facts["aaa_configured"] = bool(re.search(r"^aaa new-model\b", raw_content, re.MULTILINE))
        facts["ntp_configured"] = bool(re.search(r"^ntp server\s+\S+", raw_content, re.MULTILINE))
        facts["syslog_configured"] = bool(
            re.search(r"^logging\s+(?:host\s+)?\d+\.\d+\.\d+\.\d+", raw_content, re.MULTILINE)
        )
        facts["vty_acl_configured"] = bool(
            re.search(r"^\s+access-class\s+\S+\s+in\b", raw_content, re.MULTILINE)
        )
        facts["bgp_configured"] = bgp_block is not None
        facts["bgp_auth_configured"] = (
            bool(re.search(r"neighbor\s+\S+\s+(?:password|ao)\b", bgp_block.group(1)))
            if bgp_block is not None
            else True
        )

        audit_findings = get_default_rule_engine().evaluate(
            adapter_name=self.metadata.name,
            asset_external_id=ext_id,
            facts=facts,
        )

        crypto_findings: list[CryptoFinding] = []
        if ssh_m or "crypto key" in raw_content:
            rsa_m = re.search(r"crypto key generate rsa[^\n]*modulus\s+(\d+)", raw_content)
            ec_m = re.search(r"crypto key generate ec keysize\s+(\d+)", raw_content)
            if rsa_m:
                bits = int(rsa_m.group(1))
                crypto_findings.append(
                    quantum_vulnerable_finding(
                        asset_external_id=ext_id,
                        protocol="SSH",
                        algorithm=f"RSA-{bits}",
                        key_size_bits=bits,
                        evidence_level="observed",
                        raw_evidence={"vendor": "Cisco", "line": rsa_m.group(0)},
                    )
                )
            elif ec_m:
                bits = int(ec_m.group(1))
                crypto_findings.append(
                    quantum_vulnerable_finding(
                        asset_external_id=ext_id,
                        protocol="SSH",
                        algorithm=f"ECDSA-P{bits}",
                        key_size_bits=bits,
                        evidence_level="observed",
                        raw_evidence={"vendor": "Cisco", "line": ec_m.group(0)},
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
                            "vendor": "Cisco",
                            "basis": "SSH enabled; host key type and size not in the export "
                            "(IOS default host key is RSA)",
                        },
                    )
                )

        for policy_m in re.finditer(
            r"^crypto isakmp policy\s+\S+\s*\n((?:[ \t]+[^\n]*\n?)*)", raw_content, re.MULTILINE
        ):
            body = policy_m.group(1)
            group_m = re.search(r"^\s+group\s+(\d+)", body, re.MULTILINE)
            auth_m = re.search(r"^\s+authentication\s+(\S+)", body, re.MULTILINE)
            group = int(group_m.group(1)) if group_m else None
            algorithm, ike_bits = _ike_group_algorithm(group)
            crypto_findings.append(
                quantum_vulnerable_finding(
                    asset_external_id=ext_id,
                    protocol="IPsec IKEv1",
                    algorithm=algorithm,
                    key_size_bits=ike_bits,
                    evidence_level="observed" if group_m else "unknown",
                    raw_evidence={
                        "vendor": "Cisco",
                        "dh_group": group,
                        "authentication": auth_m.group(1) if auth_m else None,
                    },
                )
            )

        for prop_m in re.finditer(
            r"^crypto ikev2 proposal\s+\S+\s*\n((?:[ \t]+[^\n]*\n?)*)", raw_content, re.MULTILINE
        ):
            groups = re.findall(r"^\s+group\s+([\d ]+)", prop_m.group(1), re.MULTILINE)
            numbers: list[int | None] = [int(g) for line in groups for g in line.split()]
            for group in numbers or [None]:
                algorithm, ike_bits = _ike_group_algorithm(group)
                crypto_findings.append(
                    quantum_vulnerable_finding(
                        asset_external_id=ext_id,
                        protocol="IPsec IKEv2",
                        algorithm=algorithm,
                        key_size_bits=ike_bits,
                        evidence_level="observed" if group is not None else "unknown",
                        raw_evidence={"vendor": "Cisco", "dh_group": group},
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
