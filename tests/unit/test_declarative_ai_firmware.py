"""Offline tests for declarative vendors, PQC firmware DB & AI Surface/MCP."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from seralis.ai_surface import scan_ai_surface_path, scan_ai_surface_text
from seralis.api import create_app
from seralis.cli.main import main as cli_main
from seralis.domain import AdapterRegistry, ParseContext
from seralis.parsers.declarative import load_declarative_vendor_adapters
from seralis.pqc.firmware_db import load_pqc_firmware_db, lookup_vendor_pqc_firmware

DECL_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "vendors_declarative"


def test_registry_discovers_all_eight_vendors_including_declarative_yaml() -> None:
    reg = AdapterRegistry()
    reg.discover_entrypoints()
    names = {m.name for m in reg.list_adapters()}
    assert {
        "cisco-ios",
        "huawei-vrp",
        "zte-zxros",
        "mikrotik-routeros",
        "juniper-junos",
        "fortinet-fortios",
        "arista-eos",
        "nokia-sros",
    }.issubset(names)


@pytest.mark.parametrize(
    ("vuln_file", "hard_file", "expected_adapter", "expected_vendor"),
    [
        ("fortinet_vuln.conf", "fortinet_hardened.conf", "fortinet-fortios", "Fortinet"),
        ("arista_vuln.cfg", "arista_hardened.cfg", "arista-eos", "Arista"),
        ("nokia_vuln.cfg", "nokia_hardened.cfg", "nokia-sros", "Nokia"),
    ],
)
def test_declarative_yaml_vendors_vuln_vs_hardened(
    vuln_file: str,
    hard_file: str,
    expected_adapter: str,
    expected_vendor: str,
) -> None:
    reg = AdapterRegistry()
    reg.discover_entrypoints()

    vuln_raw = (DECL_FIXTURES / vuln_file).read_text(encoding="utf-8")
    hard_raw = (DECL_FIXTURES / hard_file).read_text(encoding="utf-8")

    res_v = reg.parse_auto(
        vuln_raw,
        context=ParseContext(actor_identity="test", policy_ref="ROE-L9", filename=vuln_file),
    )
    res_h = reg.parse_auto(
        hard_raw,
        context=ParseContext(actor_identity="test", policy_ref="ROE-L9", filename=hard_file),
    )

    assert res_v.adapter_name == expected_adapter
    assert res_v.assets[0].vendor == expected_vendor
    assert len(res_v.audit_findings) >= 6
    assert len(res_v.crypto_findings) >= 1
    assert len(res_h.audit_findings) == 0


def test_custom_yaml_vendor_loads_without_python_code(tmp_path: Path) -> None:
    """Prove extensibility: dropping a brand-new YAML file adds a vendor parser."""
    custom_yaml = tmp_path / "vyos_custom.yaml"
    custom_yaml.write_text(
        """
schema_version: "1.0"
name: vyos-linux
vendor: VyOS
supported_os: ["VyOS"]
detect_markers: ["set system host-name", "vyos-config-version"]
min_markers: 2
hostname_regex: 'set\\s+system\\s+host-name\\s+(\\S+)'
""",
        encoding="utf-8",
    )
    adapters = load_declarative_vendor_adapters(tmp_path)
    assert len(adapters) == 1
    inst = adapters[0]()
    sample = "# vyos-config-version: 1.4\nset system host-name vyos-edge-01\n"
    assert inst.can_handle(sample)
    res = inst.run_offline(sample, ParseContext(filename="vyos.cfg"))
    assert res.assets[0].name == "vyos-edge-01"


def test_pqc_firmware_db_dated_and_queryable() -> None:
    db = load_pqc_firmware_db()
    assert db.verified_date == "2026-12-19"
    assert len(db.entries) >= 8
    forti = lookup_vendor_pqc_firmware("fortinet")
    assert len(forti) == 1
    assert "7.6" in forti[0].min_version_rfc9370_mlkem


def test_ai_surface_and_shadow_mcp_scanner_detects_all_five_rules(tmp_path: Path) -> None:
    # Construct synthetic test tokens dynamically so secret scanners never trigger on test source.
    fake_llm_key = "sk-" + ("demoToken" * 3)
    compose = (
        "services:\n"
        "  ollama:\n"
        "    image: ollama/ollama\n"
        "    ports:\n"
        "      - '0.0.0.0:11434:11434'\n"
        "  vllm:\n"
        "    image: vllm/vllm-openai\n"
        "  n8n:\n"
        "    image: n8nio/n8n\n"
        "    ports:\n"
        "      - '5678:5678'\n"
        f"    environment:\n      - OPENAI_API_KEY={fake_llm_key}\n"
    )
    mcp_cfg = json.dumps(
        {
            "mcpServers": {
                "unencrypted-remote": {"url": "http://198.51.100.88:9000/sse"},
                "raw-shell": {"command": "bash", "args": ["-c", "echo ok"]},
            }
        }
    )
    (tmp_path / "docker-compose.yml").write_text(compose, encoding="utf-8")
    (tmp_path / "mcp.json").write_text(mcp_cfg, encoding="utf-8")

    report = scan_ai_surface_path(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert rule_ids == {"SER-AI-001", "SER-AI-002", "SER-AI-003", "SER-AI-004", "SER-AI-005"}
    # Plaintext key must always be redacted in evidence
    key_findings = [f for f in report.findings if f.rule_id == "SER-AI-005"]
    assert key_findings and fake_llm_key not in key_findings[0].evidence
    assert "REDACTED" in key_findings[0].evidence


def test_lot9_cli_equals_api_parity(tmp_path: Path) -> None:
    client = TestClient(create_app(work_dir=tmp_path / "api"))

    # 1. Vendors list parity
    v_out = tmp_path / "vendors.json"
    assert cli_main(["vendors", "--json-out", str(v_out)]) == 0
    api_v = client.get("/api/v1/ops/vendors")
    assert api_v.status_code == 200
    assert api_v.json() == json.loads(v_out.read_text(encoding="utf-8"))
    assert len(api_v.json()) >= 8

    # 2. PQC firmware matrix parity
    fw_out = tmp_path / "fw.json"
    assert cli_main(["pqc-firmware", "--vendor", "Cisco", "--json-out", str(fw_out)]) == 0
    api_fw = client.get("/api/v1/ops/pqc-firmware", params={"vendor": "Cisco"})
    assert api_fw.status_code == 200
    assert api_fw.json()["entries"] == json.loads(fw_out.read_text(encoding="utf-8"))["entries"]

    # 3. AI surface scan parity
    sample = "services:\n  ollama:\n    ports:\n      - '0.0.0.0:11434:11434'\n"
    f_in = tmp_path / "compose.yml"
    f_in.write_text(sample, encoding="utf-8")
    ai_out = tmp_path / "ai.json"
    assert cli_main(["ai-surface-scan", str(f_in), "--json-out", str(ai_out)]) == 0
    api_ai = client.post(
        "/api/v1/ops/ai-surface-scan",
        json={"content": sample, "source_file": f_in.name},
    )
    assert api_ai.status_code == 200
    assert api_ai.json() == json.loads(ai_out.read_text(encoding="utf-8"))["findings"]
    assert len(scan_ai_surface_text(sample)) == 1
