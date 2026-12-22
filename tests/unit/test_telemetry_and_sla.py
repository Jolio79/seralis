"""Telemetry: optical parsers, cross-layer root cause, drift forecast and signed SLA PDF."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

from fastapi.testclient import TestClient

from seralis.api.app import create_app
from seralis.cli.main import main as cli_main
from seralis.reporting import render_sla_telemetry_pdf
from seralis.security import generate_local_signing_identity, verify_pdf_pades
from seralis.telemetry import (
    CoreTelemetry,
    MetricSeriesInput,
    MicrowaveTelemetry,
    OpticalTelemetry,
    TelemetryAnalysisRequest,
    TimeSeriesPoint,
    VsatTelemetry,
    analyze_telemetry,
    load_telemetry_profiles,
    parse_optical_dom_cli,
)


def _sample_batch() -> TelemetryAnalysisRequest:
    return TelemetryAnalysisRequest(
        site_name="POP-Backbone-Equatorial",
        contract_sla_pct=Decimal("99.90"),
        observation_window_hours=Decimal("720.00"),
        measured_downtime_minutes=Decimal("68.50"),
        optical=[
            OpticalTelemetry(
                device_id="CORE-RTR-01",
                port="Te1/0/1",
                timestamp_utc="2026-12-19T10:00:00Z",
                tx_power_dbm=-2.1,
                rx_power_dbm=-25.1,
                rx_sensitivity_dbm=-24.0,
                laser_bias_ma=78.5,
                crc_errors=412,
            )
        ],
        microwave=[
            MicrowaveTelemetry(
                device_id="ODU-FH-02",
                link_id="FH-ALPHA-BETA",
                timestamp_utc="2026-12-19T10:00:00Z",
                rsl_dbm=-71.5,
                rx_threshold_dbm=-74.0,
                acm_modulation="16QAM",
                g826_ses=14,
            )
        ],
        vsat=[
            VsatTelemetry(
                device_id="VSAT-MODEM-03",
                terminal_id="TERM-BACKUP-C",
                timestamp_utc="2026-12-19T10:00:00Z",
                esno_db=11.4,
                buc_temp_c=52.0,
            )
        ],
        core=[
            CoreTelemetry(
                device_id="CORE-RTR-01",
                timestamp_utc="2026-12-19T10:00:00Z",
                ospf_flaps=6,
                bgp_flaps=3,
                ipsec_drops=1280,
                upstream_link_ref="Te1/0/1",
            )
        ],
        drift_series=[
            MetricSeriesInput(
                device_id="CORE-RTR-01/SFP-0/2",
                layer="optical",
                metric_name="laser_bias_ma",
                unit="mA",
                threshold_value=85.0,
                direction="above",
                points=[
                    TimeSeriesPoint(day_index=0, value=55.0),
                    TimeSeriesPoint(day_index=5, value=61.0),
                    TimeSeriesPoint(day_index=10, value=67.0),
                    TimeSeriesPoint(day_index=15, value=73.0),
                ],
            ),
            MetricSeriesInput(
                device_id="ODU-FH-02",
                layer="microwave",
                metric_name="clear_sky_rsl_dbm",
                unit="dBm",
                threshold_value=-74.0,
                direction="below",
                points=[
                    TimeSeriesPoint(day_index=0, value=-52.0),
                    TimeSeriesPoint(day_index=10, value=-57.0),
                    TimeSeriesPoint(day_index=20, value=-62.0),
                    TimeSeriesPoint(day_index=30, value=-67.0),
                ],
            ),
        ],
    )


def test_anti_lockin_profiles_and_optical_cli_parsers() -> None:
    catalog = load_telemetry_profiles()
    assert len(catalog.profiles) >= 6
    vendors = {p.vendor for p in catalog.profiles}
    assert {"Cisco", "Huawei", "Ceragon", "Ericsson", "Nokia"}.issubset(vendors)

    cisco_cli = (
        "Port         Temp(C)  Volt(V)  Current(mA)  TxPower(dBm)  RxPower(dBm)\n"
        "Te1/0/1      45.1     3.28     78.4         -2.2          -25.3\n"
        "Te1/0/2      39.8     3.30     34.1         -1.8          -9.4\n"
    )
    parsed_cisco = parse_optical_dom_cli(cisco_cli, device_id="CISCO-CORE")
    assert len(parsed_cisco) == 2
    assert parsed_cisco[0].port == "Te1/0/1"
    assert parsed_cisco[0].rx_power_dbm == -25.3

    huawei_cli = (
        "XGigabitEthernet0/0/1 transceiver information:\n"
        "  Temperature(C) : 47.0\n"
        "  Bias Current(mA) : 64.5\n"
        "  TX Power(dBm) : -1.9\n"
        "  RX Power(dBm) : -24.8\n"
    )
    parsed_huawei = parse_optical_dom_cli(huawei_cli, device_id="HUAWEI-NE40E")
    assert len(parsed_huawei) == 1
    assert parsed_huawei[0].laser_bias_ma == 64.5
    assert parsed_huawei[0].rx_power_dbm == -24.8


def test_cross_layer_root_cause_rul_and_sla_audit() -> None:
    report = analyze_telemetry(_sample_batch())
    assert len(report.correlated_incidents) == 2
    opt_inc = next(i for i in report.correlated_incidents if i.root_layer == "optical")
    assert opt_inc.suppressed_alarms_count == 3
    assert any("OSPF" in e for e in opt_inc.downstream_effects)
    assert any("IPsec" in e for e in opt_inc.downstream_effects)

    assert len(report.predictive_drifts) == 2
    # laser_bias: 55 -> 73 over 15 days (+1.2 mA/day) => 12 mA to 85 => 10.00 days
    laser_rul = next(d for d in report.predictive_drifts if d.metric_name == "laser_bias_ma")
    assert laser_rul.estimated_days_to_failure == Decimal("10.00")
    assert laser_rul.severity == "high"

    # SLA: 720h = 43200 min, 99.90% allows 43.20 min; measured 68.50 => excess +25.30 min
    assert report.sla_verdict.compliant is False
    assert report.sla_verdict.penalty_credit_eligible is True
    assert report.sla_verdict.excess_downtime_minutes == Decimal("25.30")
    assert "seralis_optical_rx_power_dbm" in report.openmetrics_text


def test_sla_pdf_pades_signed_and_cli_api_parity(tmp_path: Path) -> None:
    report = analyze_telemetry(_sample_batch())
    ident = generate_local_signing_identity(tmp_path / "pki", common_name="Seralis SLA Test")
    pdf_out = tmp_path / "sla_signed.pdf"
    pdf_path, sha = render_sla_telemetry_pdf(
        report,
        pdf_out,
        sign_key=Path(ident.key_pem_path),
        sign_cert=Path(ident.cert_pem_path),
    )
    assert pdf_path.read_bytes().startswith(b"%PDF-")
    assert sha.startswith("sha256:")
    ver = verify_pdf_pades(pdf_path, trusted_cert_pem=Path(ident.cert_pem_path))
    assert ver.intact is True
    assert ver.trusted is True

    batch_file = tmp_path / "batch.json"
    batch_file.write_text(_sample_batch().model_dump_json(indent=2), encoding="utf-8")
    prom_out = tmp_path / "metrics.prom"
    assert cli_main(["telemetry-profiles"]) == 0
    assert cli_main(["telemetry-analyze", str(batch_file), "--prom-out", str(prom_out)]) == 0
    assert "seralis_microwave_rsl_dbm" in prom_out.read_text(encoding="utf-8")
    cli_pdf = tmp_path / "cli_sla.pdf"
    assert cli_main(["sla-pdf", str(batch_file), "--pdf-out", str(cli_pdf)]) == 0
    assert cli_pdf.read_bytes().startswith(b"%PDF-")

    app = create_app(work_dir=tmp_path / "api_data")
    client = TestClient(app)
    assert client.get("/api/v1/telemetry/profiles").status_code == 200
    ana = client.post("/api/v1/telemetry/analyze", json=_sample_batch().model_dump(mode="json"))
    assert ana.status_code == 200
    assert ana.json()["sla_verdict"]["penalty_credit_eligible"] is True

    sla_resp = client.post(
        "/api/v1/telemetry/sla-pdf",
        json={"batch": _sample_batch().model_dump(mode="json")},
    )
    assert sla_resp.status_code == 200
    assert sla_resp.headers["content-type"] == "application/pdf"
    assert sla_resp.content.startswith(b"%PDF-")
    assert json.loads(ana.text)["samples_ingested"] == 4
