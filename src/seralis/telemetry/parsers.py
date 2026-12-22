"""Offline read-only CLI optical DOM/DDM parsers & native OpenMetrics exporter."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from seralis.telemetry.models import (
    CoreTelemetry,
    MicrowaveTelemetry,
    OpticalTelemetry,
    VsatTelemetry,
)

# Cisco IOS-XE `show interfaces transceiver detail` tabular line:
# Te1/0/1      44.2       3.29       72.4     -2.1     -25.2
_CISCO_DOM_RE = re.compile(
    r"^(?P<port>(?:Gi|Te|Hu|Fo|Tw|Eth)[\w/.-]+)\s+"
    r"(?P<temp>-?\d+(?:\.\d+)?)\s+"
    r"(?P<volt>\d+(?:\.\d+)?)\s+"
    r"(?P<bias>\d+(?:\.\d+)?)\s+"
    r"(?P<tx>-?\d+(?:\.\d+)?)\s+"
    r"(?P<rx>-?\d+(?:\.\d+)?)",
    re.MULTILINE,
)

# Huawei VRP `display transceiver verbose` key/value blocks
_HUAWEI_PORT_RE = re.compile(
    r"^((?:XGigabitEthernet|GigabitEthernet|100GE|40GE)[\w/.-]+)\s+transceiver", re.MULTILINE
)
_HUAWEI_TEMP_RE = re.compile(r"Temperature\s*\(\s*C\s*\)\s*:\s*(-?\d+(?:\.\d+)?)", re.IGNORECASE)
_HUAWEI_BIAS_RE = re.compile(r"Bias Current\s*\(\s*mA\s*\)\s*:\s*(\d+(?:\.\d+)?)", re.IGNORECASE)
_HUAWEI_TX_RE = re.compile(r"TX Power\s*\(\s*dBm\s*\)\s*:\s*(-?\d+(?:\.\d+)?)", re.IGNORECASE)
_HUAWEI_RX_RE = re.compile(r"RX Power\s*\(\s*dBm\s*\)\s*:\s*(-?\d+(?:\.\d+)?)", re.IGNORECASE)


def parse_optical_dom_cli(
    raw_output: str,
    *,
    device_id: str = "CORE-OPTICAL-01",
    rx_sensitivity_dbm: float = -24.0,
) -> list[OpticalTelemetry]:
    """Parse Cisco IOS-XE or Huawei VRP read-only optical transceiver DOM/DDM CLI output."""
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    results: list[OpticalTelemetry] = []

    for m in _CISCO_DOM_RE.finditer(raw_output):
        results.append(
            OpticalTelemetry(
                device_id=device_id,
                port=m.group("port"),
                timestamp_utc=now_iso,
                temperature_c=float(m.group("temp")),
                laser_bias_ma=float(m.group("bias")),
                tx_power_dbm=float(m.group("tx")),
                rx_power_dbm=float(m.group("rx")),
                rx_sensitivity_dbm=rx_sensitivity_dbm,
            )
        )
    if results:
        return results

    # Fallback: Huawei VRP block format
    blocks = _HUAWEI_PORT_RE.split(raw_output)
    if len(blocks) >= 3:
        for idx in range(1, len(blocks) - 1, 2):
            port = blocks[idx].strip()
            body = blocks[idx + 1]
            m_tx = _HUAWEI_TX_RE.search(body)
            m_rx = _HUAWEI_RX_RE.search(body)
            if not m_tx or not m_rx:
                continue
            m_temp = _HUAWEI_TEMP_RE.search(body)
            m_bias = _HUAWEI_BIAS_RE.search(body)
            results.append(
                OpticalTelemetry(
                    device_id=device_id,
                    port=port,
                    timestamp_utc=now_iso,
                    temperature_c=float(m_temp.group(1)) if m_temp else 42.0,
                    laser_bias_ma=float(m_bias.group(1)) if m_bias else 30.0,
                    tx_power_dbm=float(m_tx.group(1)),
                    rx_power_dbm=float(m_rx.group(1)),
                    rx_sensitivity_dbm=rx_sensitivity_dbm,
                )
            )
    return results


def export_openmetrics(
    *,
    optical: list[OpticalTelemetry],
    microwave: list[MicrowaveTelemetry],
    vsat: list[VsatTelemetry],
    core: list[CoreTelemetry],
) -> str:
    """Render native Prometheus/OpenMetrics text exposition format (0 external dependencies)."""
    lines: list[str] = [
        "# HELP seralis_optical_rx_power_dbm Optical transceiver DOM received power in dBm",
        "# TYPE seralis_optical_rx_power_dbm gauge",
    ]
    for o in optical:
        labels = f'device="{o.device_id}",port="{o.port}"'
        lines.append(f"seralis_optical_rx_power_dbm{{{labels}}} {o.rx_power_dbm}")
        lines.append(f"seralis_optical_laser_bias_ma{{{labels}}} {o.laser_bias_ma}")

    lines.extend(
        [
            "# HELP seralis_microwave_rsl_dbm Microwave radio link RSL in dBm (RFC 8561)",
            "# TYPE seralis_microwave_rsl_dbm gauge",
        ]
    )
    for mw in microwave:
        labels = f'device="{mw.device_id}",link="{mw.link_id}",acm="{mw.acm_modulation}"'
        lines.append(f"seralis_microwave_rsl_dbm{{{labels}}} {mw.rsl_dbm}")

    lines.extend(
        [
            "# HELP seralis_vsat_esno_db VSAT demodulator Es/N0 in dB (DVB-S2X)",
            "# TYPE seralis_vsat_esno_db gauge",
        ]
    )
    for v in vsat:
        labels = f'device="{v.device_id}",terminal="{v.terminal_id}",modcod="{v.modcod}"'
        lines.append(f"seralis_vsat_esno_db{{{labels}}} {v.esno_db}")

    lines.extend(
        [
            "# HELP seralis_core_routing_flaps Core BGP+OSPF routing flaps observed",
            "# TYPE seralis_core_routing_flaps counter",
        ]
    )
    for c in core:
        flaps = c.bgp_flaps + c.ospf_flaps
        lines.append(f'seralis_core_routing_flaps{{device="{c.device_id}"}} {flaps}')

    lines.append("# EOF")
    return "\n".join(lines) + "\n"
