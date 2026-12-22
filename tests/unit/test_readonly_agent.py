"""Read-only collector: SNMP codec on loopback, refusal of any write, mandatory mandate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from seralis.agent import (
    CollectionPlanRequest,
    LocalSnmpSimulator,
    build_snmp_get_packet,
    build_snmp_response_packet,
    collect_readonly_snapshot,
    enforce_readonly_command,
    parse_snmp_packet,
    validate_collection_plan,
)
from seralis.api.app import create_app
from seralis.cli.main import main as cli_main
from seralis.core.errors import GuardViolationError
from seralis.security import AuditChain


def _oid(*arcs: int) -> str:
    return ".".join(str(a) for a in arcs)


def test_snmp_ber_codec_and_live_loopback_udp_collection() -> None:
    sys_descr_oid = _oid(1, 3, 6, 1, 2, 1, 1, 1, 0)
    req_pkt = build_snmp_get_packet("seralis-ro", 42, sys_descr_oid)
    decoded_req = parse_snmp_packet(req_pkt)
    assert decoded_req.oid == sys_descr_oid
    assert decoded_req.request_id == 42

    resp_pkt = build_snmp_response_packet("seralis-ro", 42, sys_descr_oid, -251)
    decoded_resp = parse_snmp_packet(resp_pkt)
    assert decoded_resp.value == -251

    oid_rx = _oid(1, 3, 6, 1, 4, 1, 9, 9, 91, 1, 1, 1, 1, 4)
    oid_bgp = _oid(1, 3, 6, 1, 2, 1, 15, 3, 1, 2)
    with LocalSnmpSimulator({oid_rx: -251, oid_bgp: 6}) as sim:
        chain = AuditChain()
        res = collect_readonly_snapshot(
            CollectionPlanRequest(
                roe_reference="ROE-LAB-2026-001",
                target_host="127.0.0.1",
                allowed_hosts=["127.0.0.1"],
                profile_id="cisco_ios_xe_optical_core",
                transport="snmp-udp",
                snmp_port=sim.port,
                oids=[oid_rx, oid_bgp],
            ),
            chain=chain,
        )
        assert len(res.observations) == 2
        assert res.observations[0].value == -251
        assert res.observations[1].value == 6
        ok, _ = chain.verify()
        assert ok is True


def test_sg04_blocks_write_commands_injection_and_missing_roe() -> None:
    enforce_readonly_command("show interfaces transceiver detail")
    enforce_readonly_command("display transceiver verbose")
    enforce_readonly_command("radio show status")

    for bad in (
        "configure terminal",
        "reload",
        "system-view",
        "show version; reboot",
        "write memory",
        "delete flash:config",
        "ping 198.51.100.1",
    ):
        with pytest.raises(GuardViolationError) as exc_info:
            enforce_readonly_command(bad)
        assert exc_info.value.guard_id == "SG-04"

    with pytest.raises(GuardViolationError):
        validate_collection_plan(
            CollectionPlanRequest(roe_reference="", target_host="198.51.100.10")
        )

    with pytest.raises(GuardViolationError):
        validate_collection_plan(
            CollectionPlanRequest(
                roe_reference="ROE-1",
                target_host="198.51.100.99",
                allowed_hosts=["198.51.100.10"],
            )
        )


def test_agent_cli_and_api_parity(tmp_path: Path) -> None:
    out_json = tmp_path / "agent.json"
    chain_json = tmp_path / "agent_chain.json"
    rc_bad = cli_main(["agent-collect", "--target", "198.51.100.10", "--cmd", "configure terminal"])
    assert rc_bad == 3

    rc_ok = cli_main(
        [
            "agent-collect",
            "--target",
            "198.51.100.10",
            "--allow-host",
            "198.51.100.10",
            "--roe",
            "ROE-CLI-TEST",
            "--json-out",
            str(out_json),
            "--chain-out",
            str(chain_json),
        ]
    )
    assert rc_ok == 0
    assert json.loads(out_json.read_text(encoding="utf-8"))["roe_reference"] == "ROE-CLI-TEST"

    app = create_app(work_dir=tmp_path / "api_data")
    client = TestClient(app)

    ok_resp = client.post(
        "/api/v1/telemetry/agent/validate-plan",
        json={
            "roe_reference": "ROE-API-TEST",
            "target_host": "198.51.100.10",
            "allowed_hosts": ["198.51.100.10"],
            "profile_id": "cisco_ios_xe_optical_core",
            "commands": ["show interfaces transceiver detail"],
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["approved"] is True

    bad_resp = client.post(
        "/api/v1/telemetry/agent/validate-plan",
        json={
            "roe_reference": "ROE-API-TEST",
            "target_host": "198.51.100.10",
            "commands": ["configure terminal"],
        },
    )
    assert bad_resp.status_code == 400
    assert bad_resp.json()["guard_id"] == "SG-04"
