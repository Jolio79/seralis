"""Canonical 4-layer physical telemetry & anti-lock-in profile models (seralis-telemetry)."""

from __future__ import annotations

from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from seralis.core.resources import resource_path
from seralis.domain import Severity

TELEMETRY_CONFIG_DIR = resource_path("config", "telemetry")

TelemetryLayer = Literal["optical", "microwave", "vsat", "core"]


class AntiLockInProfile(BaseModel):
    """4-tier read-only vendor telemetry extraction profile (gNMI, SNMPv3, CLI, Air-Gap)."""

    id: str
    vendor: str
    platform: str
    layers: list[TelemetryLayer]
    standards: list[str]
    gnmi_paths: list[str]
    snmpv3_oids: list[str]
    readonly_cli: list[str]
    nms_bypass_notes: str


class TelemetryProfileCatalog(BaseModel):
    """Dated catalog of vendor-neutral telemetry extraction profiles."""

    verified_date: str
    profiles: list[AntiLockInProfile]


class OpticalTelemetry(BaseModel):
    """SFF-8472 / CMIS optical transceiver DOM/DDM sample."""

    device_id: str
    port: str
    timestamp_utc: str
    tx_power_dbm: float
    rx_power_dbm: float
    rx_sensitivity_dbm: float = -24.0
    laser_bias_ma: float
    laser_bias_max_ma: float = 85.0
    temperature_c: float = 42.0
    pre_fec_ber: float = 0.0
    crc_errors: int = 0


class MicrowaveTelemetry(BaseModel):
    """IETF RFC 8561 / ITU-T G.826 microwave radio link telemetry sample."""

    device_id: str
    link_id: str
    timestamp_utc: str
    rsl_dbm: float
    rx_threshold_dbm: float = -74.0
    tx_power_dbm: float = 20.0
    snr_mse_db: float = 28.0
    acm_modulation: str = "1024QAM"
    xpi_db: float = 30.0
    g826_es: int = 0
    g826_ses: int = 0
    g826_uas: int = 0
    clear_sky: bool = True


class VsatTelemetry(BaseModel):
    """DVB-S2X VSAT modem / BUC physical telemetry sample."""

    device_id: str
    terminal_id: str
    timestamp_utc: str
    esno_db: float
    min_esno_db: float = 4.5
    modcod: str = "8PSK 3/4"
    buc_tx_dbm: float = 36.0
    buc_temp_c: float = 48.0
    buc_temp_max_c: float = 75.0
    rtt_ms: float = 520.0
    packet_loss_pct: float = 0.0


class CoreTelemetry(BaseModel):
    """Core router & security plane telemetry sample."""

    device_id: str
    timestamp_utc: str
    cpu_pct: float = 25.0
    mem_pct: float = 40.0
    temp_c: float = 45.0
    bgp_flaps: int = 0
    ospf_flaps: int = 0
    ipsec_drops: int = 0
    qos_drops: int = 0
    upstream_link_ref: str | None = None


class TimeSeriesPoint(BaseModel):
    """One timestamped scalar point for predictive linear drift / RUL estimation."""

    day_index: float = Field(ge=0.0)
    value: float


class MetricSeriesInput(BaseModel):
    """Named historical metric series monitored for silent degradation."""

    device_id: str
    layer: TelemetryLayer
    metric_name: str
    unit: str
    threshold_value: float
    direction: Literal["above", "below"]
    points: list[TimeSeriesPoint] = Field(min_length=3)


class TelemetryAnalysisRequest(BaseModel):
    """Complete multi-layer telemetry batch + optional SLA target & drift series."""

    site_name: str = Field(default="POP-Core-MultiTech", min_length=1, max_length=120)
    contract_sla_pct: Decimal = Field(
        default=Decimal("99.90"), ge=Decimal("90.00"), le=Decimal("99.999")
    )
    observation_window_hours: Decimal = Field(default=Decimal("720.00"), gt=Decimal("0"))
    measured_downtime_minutes: Decimal = Field(default=Decimal("0.00"), ge=Decimal("0"))
    optical: list[OpticalTelemetry] = Field(default_factory=list)
    microwave: list[MicrowaveTelemetry] = Field(default_factory=list)
    vsat: list[VsatTelemetry] = Field(default_factory=list)
    core: list[CoreTelemetry] = Field(default_factory=list)
    drift_series: list[MetricSeriesInput] = Field(default_factory=list)


class CorrelatedIncident(BaseModel):
    """Cross-layer causal incident grouping multiple alarms under one physical root cause."""

    incident_id: str
    severity: Severity
    root_layer: TelemetryLayer
    root_device_id: str
    root_cause: str
    downstream_effects: list[str] = Field(default_factory=list)
    suppressed_alarms_count: int
    confidence_pct: Decimal
    recommended_action: str


class PredictiveDriftAlert(BaseModel):
    """Remaining Useful Life (RUL) linear-regression degradation forecast."""

    alert_id: str
    device_id: str
    layer: TelemetryLayer
    metric_name: str
    unit: str
    current_value: Decimal
    threshold_value: Decimal
    slope_per_day: Decimal
    estimated_days_to_failure: Decimal | None
    severity: Severity
    summary: str


class SlaAuditVerdict(BaseModel):
    """Measured availability vs contractual SLA with provider penalty qualification."""

    contract_sla_pct: Decimal
    measured_availability_pct: Decimal
    observation_window_hours: Decimal
    allowed_downtime_minutes: Decimal
    measured_downtime_minutes: Decimal
    excess_downtime_minutes: Decimal
    compliant: bool
    penalty_credit_eligible: bool
    verdict_summary: str


class TelemetryAnalysisReport(BaseModel):
    """Unified output of seralis-telemetry (4-layer health, root-cause, RUL & SLA)."""

    engine: str = "seralis-telemetry/1.0 (pure-python anti-lock-in)"
    site_name: str
    health_score: Decimal
    samples_ingested: int
    raw_anomalies_count: int
    correlated_incidents: list[CorrelatedIncident] = Field(default_factory=list)
    predictive_drifts: list[PredictiveDriftAlert] = Field(default_factory=list)
    sla_verdict: SlaAuditVerdict
    openmetrics_text: str


@lru_cache(maxsize=2)
def load_telemetry_profiles(path: Path | None = None) -> TelemetryProfileCatalog:
    """Load the dated anti-lock-in YAML telemetry extraction profiles."""
    target = path or (TELEMETRY_CONFIG_DIR / "profiles.yaml")
    raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    return TelemetryProfileCatalog.model_validate(raw)
