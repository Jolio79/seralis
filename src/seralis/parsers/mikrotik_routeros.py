"""Offline configuration parser and security/PQC auditor for MikroTik RouterOS."""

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

_MIKROTIK_PREFIXES: tuple[str, ...] = (
    "/",
    "add ",
    "set ",
    "remove ",
    "enable ",
    "disable ",
)


class MikroTikRouterOsAdapter(BaseAdapter):
    """Parses MikroTik RouterOS /export (.rsc) configuration files offline."""

    metadata: ClassVar[AdapterMetadata] = AdapterMetadata(
        name="mikrotik-routeros",
        version="0.2.0",
        vendor="MikroTik",
        supported_os=("RouterOS 6", "RouterOS 7"),
        capabilities=("offline_config_parse", "cbom_extract"),
    )

    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        markers = ("by RouterOS", "/system identity", "/ip service", "/interface bridge")
        return any(m in raw_content for m in markers)

    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        unparsed = detect_unparsed_lines(
            raw_content, known_prefixes=_MIKROTIK_PREFIXES, comment_chars=("#",)
        )
        id_m = re.search(r'/system identity\s*\n\s*set\s+name="?([^"\r\n]+)"?', raw_content)
        hostname = id_m.group(1).strip() if id_m else "mikrotik-unknown"
        ver_m = re.search(r"by RouterOS\s+(\S+)", raw_content)
        os_ver = f"RouterOS {ver_m.group(1)}" if ver_m else "RouterOS"
        model_m = re.search(r"#\s*model\s*=\s*([^\r\n]+)", raw_content)
        model = model_m.group(1).strip() if model_m else "RouterBOARD / CCR"
        ip_m = re.search(r"add\s+address=(\d+\.\d+\.\d+\.\d+)/\d+", raw_content)
        mgmt_ip = ip_m.group(1) if ip_m else None
        ext_id = f"MIKROTIK-{hostname.upper()}"

        asset = AssetRecord(
            external_id=ext_id,
            name=hostname,
            asset_type="router",
            vendor="MikroTik",
            model=model,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            metadata={"source_file": context.filename, "parser": self.metadata.name},
        )

        svc_block_m = re.search(r"/ip service\s*\n((?:[^\n/][^\n]*\n?)*)", raw_content)
        svc_block = svc_block_m.group(1) if svc_block_m else ""
        strong_crypto = re.search(r"/ip ssh\s*\n[^\n]*strong-crypto=yes", raw_content) is not None
        bgp_block = re.search(r"/routing bgp connection\s*\n((?:[^\n/][^\n]*\n?)*)", raw_content)

        facts = base_device_facts(
            vendor="MikroTik",
            adapter_name=self.metadata.name,
            hostname=hostname,
            os_version=os_ver,
            mgmt_ip=mgmt_ip,
            unparsed_count=len(unparsed),
        )
        facts["telnet_enabled"] = bool(
            re.search(r"set\s+telnet\b(?![^\n]*disabled=yes)", svc_block)
        )
        facts["ftp_enabled"] = bool(re.search(r"set\s+ftp\b(?![^\n]*disabled=yes)", svc_block))
        facts["http_enabled"] = bool(re.search(r"set\s+www\b(?![^\n]*disabled=yes)", svc_block))
        facts["cleartext_api_enabled"] = bool(
            re.search(r"set\s+api\b(?![^\n]*disabled=yes)", svc_block)
        )
        facts["snmp_legacy_enabled"] = bool(
            re.search(r"/snmp\s*\n[^\n]*enabled=yes", raw_content)
            and "security=private" not in raw_content
        )
        facts["snmp_default_community"] = bool(
            re.search(r"name=(?:public|private)\b", raw_content, re.IGNORECASE)
        )
        facts["snmp_rw_enabled"] = bool(re.search(r"write-access=yes", raw_content))
        facts["ssh_strong_crypto"] = strong_crypto
        facts["aaa_configured"] = bool(
            re.search(r"/user aaa\s*\n[^\n]*use-radius=yes", raw_content)
        )
        facts["ntp_configured"] = bool(
            re.search(r"/system ntp client\s*\n[^\n]*enabled=yes", raw_content)
        )
        facts["syslog_configured"] = bool(
            re.search(r"/system logging action\s*\n[^\n]*remote=\d+\.\d+\.\d+\.\d+", raw_content)
        )
        facts["vty_acl_configured"] = bool(re.search(r"set\s+ssh\b[^\n]*address=", svc_block))
        facts["bgp_configured"] = bgp_block is not None
        facts["bgp_auth_configured"] = (
            bool("tcp-md5-key=" in bgp_block.group(1)) if bgp_block is not None else True
        )

        audit_findings = get_default_rule_engine().evaluate(
            adapter_name=self.metadata.name,
            asset_external_id=ext_id,
            facts=facts,
        )

        ssh_block = re.search(r"^/ip ssh\s*\n((?:(?!/)[^\n]*\n?)*)", raw_content, re.MULTILINE)
        ssh_text = ssh_block.group(1) if ssh_block else ""
        type_m = re.search(r"host-key-type=(\S+)", ssh_text)
        size_m = re.search(r"host-key-size=(\d+)", ssh_text)
        key_type = type_m.group(1).lower() if type_m else "rsa"
        bits: int | None
        if key_type == "ed25519":
            algorithm, bits = "Ed25519", 255
        else:
            bits = int(size_m.group(1)) if size_m else None
            algorithm = f"RSA-{bits}" if bits else "RSA"

        crypto_findings: list[CryptoFinding] = [
            quantum_vulnerable_finding(
                asset_external_id=ext_id,
                protocol="SSH",
                algorithm=algorithm,
                key_size_bits=bits,
                evidence_level="observed"
                if type_m and (size_m or key_type == "ed25519")
                else "inferred",
                raw_evidence={
                    "vendor": "MikroTik",
                    "strong_crypto": strong_crypto,
                    "host_key_type": type_m.group(1) if type_m else None,
                    "host_key_size": size_m.group(1) if size_m else None,
                },
            )
        ]

        return AdapterResult(
            adapter_name=self.metadata.name,
            adapter_version=self.metadata.version,
            assets=[asset],
            crypto_findings=crypto_findings,
            audit_findings=audit_findings,
            unparsed_lines=unparsed,
            parsed_facts=facts,
        )
