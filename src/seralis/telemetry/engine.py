"""In-house Cross-Layer Causal Correlation, Predictive RUL Drift & SLA Audit Engine.

Zero external ML or monitoring dependencies (pure Python OLS linear regression +
exact Decimal SLA accounting + cross-layer optical/FH/VSAT/Core root-cause fusion).
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

from seralis.domain import Severity
from seralis.telemetry.models import (
    CoreTelemetry,
    CorrelatedIncident,
    MetricSeriesInput,
    PredictiveDriftAlert,
    SlaAuditVerdict,
    TelemetryAnalysisReport,
    TelemetryAnalysisRequest,
)
from seralis.telemetry.parsers import export_openmetrics


def _q2(val: float | Decimal) -> Decimal:
    return Decimal(str(val)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _q4(val: float | Decimal) -> Decimal:
    return Decimal(str(val)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)


def evaluate_sla(req: TelemetryAnalysisRequest) -> SlaAuditVerdict:
    """Compute exact Decimal observed availability vs contractual SLA & penalty eligibility."""
    total_min = req.observation_window_hours * Decimal("60.00")
    allowed_min = (
        total_min * (Decimal("100.000") - req.contract_sla_pct) / Decimal("100")
    ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    measured_down = req.measured_downtime_minutes.quantize(Decimal("0.01"))
    avail_ratio = max(Decimal("0"), (total_min - measured_down) / total_min)
    measured_avail = (avail_ratio * Decimal("100")).quantize(
        Decimal("0.0001"), rounding=ROUND_HALF_UP
    )
    excess = max(Decimal("0.00"), measured_down - allowed_min).quantize(Decimal("0.01"))
    compliant = measured_avail >= req.contract_sla_pct

    if compliant:
        summary = (
            f"SLA MET: measured availability {measured_avail}% >= target "
            f"{req.contract_sla_pct}% ({measured_down} min / {allowed_min} min allowed)."
        )
    else:
        summary = (
            f"SLA BREACHED: measured availability {measured_avail}% < target "
            f"{req.contract_sla_pct}% (+{excess} min over, a penalty or credit is due)."
        )

    return SlaAuditVerdict(
        contract_sla_pct=req.contract_sla_pct,
        measured_availability_pct=measured_avail,
        observation_window_hours=req.observation_window_hours,
        allowed_downtime_minutes=allowed_min,
        measured_downtime_minutes=measured_down,
        excess_downtime_minutes=excess,
        compliant=compliant,
        penalty_credit_eligible=not compliant,
        verdict_summary=summary,
    )


def predict_drift_rul(series: MetricSeriesInput, alert_idx: int) -> PredictiveDriftAlert | None:
    """Ordinary Least Squares (OLS) linear drift estimation to forecast Remaining Useful Life."""
    pts = sorted(series.points, key=lambda p: p.day_index)
    n = len(pts)
    if n < 3:
        return None

    mean_x = sum(p.day_index for p in pts) / n
    mean_y = sum(p.value for p in pts) / n
    var_x = sum((p.day_index - mean_x) ** 2 for p in pts)
    if var_x <= 1e-9:
        return None
    cov_xy = sum((p.day_index - mean_x) * (p.value - mean_y) for p in pts)
    slope = cov_xy / var_x

    current = pts[-1].value
    threshold = series.threshold_value
    degrading = (series.direction == "above" and slope > 1e-4) or (
        series.direction == "below" and slope < -1e-4
    )
    already_breached = (series.direction == "above" and current >= threshold) or (
        series.direction == "below" and current <= threshold
    )
    if not degrading and not already_breached:
        return None

    if already_breached:
        days_left = Decimal("0.00")
        sev: Severity = "critical"
        summary = (
            f"{series.device_id} ({series.metric_name}) is already past the critical threshold "
            f"({current:.2f} vs {threshold:.2f} {series.unit})."
        )
    else:
        raw_days = (threshold - current) / slope
        if raw_days < 0 or raw_days > 180.0:
            return None
        days_left = _q2(raw_days)
        if days_left <= Decimal("7.00"):
            sev = "critical"
        elif days_left <= Decimal("21.00"):
            sev = "high"
        elif days_left <= Decimal("45.00"):
            sev = "medium"
        else:
            sev = "low"
        summary = (
            f"Silent drift on {series.device_id} ({series.metric_name}): "
            f"{current:.2f} {series.unit} (slope {slope:+.2f} per day) -> failure expected in "
            f"~{days_left} day(s) (threshold {threshold:.2f} {series.unit})."
        )

    return PredictiveDriftAlert(
        alert_id=f"RUL-{alert_idx:02d}",
        device_id=series.device_id,
        layer=series.layer,
        metric_name=series.metric_name,
        unit=series.unit,
        current_value=_q2(current),
        threshold_value=_q2(threshold),
        slope_per_day=_q2(slope),
        estimated_days_to_failure=days_left,
        severity=sev,
        summary=summary,
    )


def _match_core_effects(
    core_list: list[CoreTelemetry],
    device_id: str,
    link_ref: str,
) -> tuple[list[str], int]:
    effects: list[str] = []
    suppressed = 0
    for c in core_list:
        linked = c.device_id == device_id or c.upstream_link_ref in (device_id, link_ref)
        if not linked:
            continue
        if c.ospf_flaps > 0:
            effects.append(f"{c.device_id}: {c.ospf_flaps} OSPF flap(s)")
            suppressed += 1
        if c.bgp_flaps > 0:
            effects.append(f"{c.device_id}: {c.bgp_flaps} BGP flap(s)")
            suppressed += 1
        if c.ipsec_drops > 0:
            effects.append(f"{c.device_id}: {c.ipsec_drops} IPsec/IKEv2 packets lost")
            suppressed += 1
    return effects, suppressed


def _correlate_incidents(req: TelemetryAnalysisRequest) -> tuple[list[CorrelatedIncident], int]:
    incidents: list[CorrelatedIncident] = []
    raw_anomalies = 0

    for o in req.optical:
        low_rx = o.rx_power_dbm <= o.rx_sensitivity_dbm + 1.5
        high_bias = o.laser_bias_ma >= o.laser_bias_max_ma * 0.9
        ber_crc = o.crc_errors > 50 or o.pre_fec_ber > 1e-4
        if not (low_rx or high_bias or ber_crc):
            continue
        raw_anomalies += 1
        effects, sup = _match_core_effects(req.core, o.device_id, o.port)
        raw_anomalies += sup
        sev: Severity = "critical" if low_rx or ber_crc else "high"
        cause = (
            f"Optical degradation on {o.device_id} ({o.port}): Rx={o.rx_power_dbm} dBm "
            f"(threshold {o.rx_sensitivity_dbm} dBm), bias={o.laser_bias_ma} mA, CRC={o.crc_errors}"
        )
        incidents.append(
            CorrelatedIncident(
                incident_id=f"INC-{len(incidents) + 1:02d}",
                severity=sev,
                root_layer="optical",
                root_device_id=o.device_id,
                root_cause=cause,
                downstream_effects=effects,
                suppressed_alarms_count=sup,
                confidence_pct=Decimal("94.00") if effects else Decimal("88.00"),
                recommended_action=("Clean and check the patch cord, then replace the SFP/SFP+."),
            )
        )

    for mw in req.microwave:
        low_rsl = mw.rsl_dbm <= mw.rx_threshold_dbm + 4.0
        bad_g826 = mw.g826_ses > 0 or mw.g826_uas > 0
        acm_drop = mw.acm_modulation.upper() in ("QPSK", "4QAM", "16QAM")
        if not (low_rsl or bad_g826 or acm_drop):
            continue
        raw_anomalies += 1
        effects, sup = _match_core_effects(req.core, mw.device_id, mw.link_id)
        raw_anomalies += sup
        sev = "critical" if low_rsl or mw.g826_uas > 0 else "high"
        incidents.append(
            CorrelatedIncident(
                incident_id=f"INC-{len(incidents) + 1:02d}",
                severity=sev,
                root_layer="microwave",
                root_device_id=mw.device_id,
                root_cause=(
                    f"Microwave degradation (RFC 8561) on {mw.link_id}: RSL={mw.rsl_dbm} dBm "
                    f"(ACM={mw.acm_modulation}, SES={mw.g826_ses}, UAS={mw.g826_uas})."
                ),
                downstream_effects=effects,
                suppressed_alarms_count=sup,
                confidence_pct=Decimal("92.00") if effects else Decimal("86.00"),
                recommended_action=(
                    "Check antenna alignment, waveguide and ODU sealing, and space diversity."
                ),
            )
        )

    for v in req.vsat:
        low_esno = v.esno_db <= v.min_esno_db + 1.5
        hot_buc = v.buc_temp_c >= v.buc_temp_max_c - 5.0
        high_loss = v.packet_loss_pct >= 2.0
        if not (low_esno or hot_buc or high_loss):
            continue
        raw_anomalies += 1
        effects, sup = _match_core_effects(req.core, v.device_id, v.terminal_id)
        raw_anomalies += sup
        sev = "critical" if low_esno or high_loss else "high"
        incidents.append(
            CorrelatedIncident(
                incident_id=f"INC-{len(incidents) + 1:02d}",
                severity=sev,
                root_layer="vsat",
                root_device_id=v.device_id,
                root_cause=(
                    f"Satellite fault on {v.terminal_id}: Es/N0={v.esno_db} dB ({v.modcod}), "
                    f"BUC={v.buc_temp_c}°C, loss={v.packet_loss_pct}%."
                ),
                downstream_effects=effects,
                suppressed_alarms_count=sup,
                confidence_pct=Decimal("91.00") if effects else Decimal("85.00"),
                recommended_action=("Check dish alignment, BUC power and the switch to C band."),
            )
        )

    return incidents, raw_anomalies


def analyze_telemetry(req: TelemetryAnalysisRequest) -> TelemetryAnalysisReport:
    """Run full 4-layer anti-lock-in telemetry analysis: Root-Cause + RUL Drift + SLA."""
    incidents, raw_anomalies = _correlate_incidents(req)

    drifts: list[PredictiveDriftAlert] = []
    for series in req.drift_series:
        alert = predict_drift_rul(series, len(drifts) + 1)
        if alert is not None:
            drifts.append(alert)
    drifts.sort(
        key=lambda d: (
            d.estimated_days_to_failure
            if d.estimated_days_to_failure is not None
            else Decimal("999.00")
        )
    )

    sla = evaluate_sla(req)
    samples_total = len(req.optical) + len(req.microwave) + len(req.vsat) + len(req.core)

    penalty = Decimal("0.00")
    for inc in incidents:
        penalty += Decimal("18.00") if inc.severity == "critical" else Decimal("10.00")
    for dr in drifts:
        penalty += Decimal("10.00") if dr.severity in ("critical", "high") else Decimal("5.00")
    if not sla.compliant:
        penalty += Decimal("12.00")

    health = max(Decimal("5.00"), min(Decimal("100.00"), Decimal("100.00") - penalty)).quantize(
        Decimal("0.01")
    )

    prom_text = export_openmetrics(
        optical=req.optical,
        microwave=req.microwave,
        vsat=req.vsat,
        core=req.core,
    )

    return TelemetryAnalysisReport(
        site_name=req.site_name,
        health_score=health,
        samples_ingested=samples_total,
        raw_anomalies_count=raw_anomalies,
        correlated_incidents=incidents,
        predictive_drifts=drifts,
        sla_verdict=sla,
        openmetrics_text=prom_text,
    )
