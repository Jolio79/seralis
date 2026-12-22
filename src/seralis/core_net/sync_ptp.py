"""SyncE / PTP IEEE 1588v2 5G TDD Timing Budget Calculator (ITU-T G.8271.1 / G.8273.2)."""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from seralis.core.numbers import q2

PrtcClass = Literal["PRTC_A", "PRTC_B", "E_PRTC"]
TbcClass = Literal["CLASS_A", "CLASS_B", "CLASS_C"]
HoldoverOsc = Literal["TCXO", "OCXO", "RUBIDIUM"]

# Verified ITU-T G.8272 / G.8273.2 values (ns)
_PRTC_NS: dict[PrtcClass, float] = {"PRTC_A": 100.0, "PRTC_B": 40.0, "E_PRTC": 30.0}
# (cTE_ns_per_hop, dTE_rms_ns_per_hop)
_TBC_NS: dict[TbcClass, tuple[float, float]] = {
    "CLASS_A": (50.0, 28.0),
    "CLASS_B": (20.0, 18.0),
    "CLASS_C": (10.0, 10.0),
}
# Holdover drift rate (ns/hour) after GNSS loss
_OSC_DRIFT_NS_H: dict[HoldoverOsc, float] = {"TCXO": 900.0, "OCXO": 95.0, "RUBIDIUM": 8.0}


class PtpBudgetRequest(BaseModel):
    """End-to-end SyncE + PTP IEEE 1588v2 timing chain parameters (ITU-T G.8271.1)."""

    chain_name: str = Field(default="Backhaul-5G-TDD-Sync-01", min_length=1, max_length=120)
    prtc_class: PrtcClass = "PRTC_B"
    tbc_class: TbcClass = "CLASS_B"
    tbc_hops: int = Field(default=10, ge=1, le=30)
    synce_enabled: bool = True
    fiber_asymmetry_m: float = Field(default=35.0, ge=0.0, le=500.0)
    end_application_noise_ns: float = Field(default=150.0, ge=20.0, le=500.0)
    holdover_oscillator: HoldoverOsc = "OCXO"


class PtpBudgetResult(BaseModel):
    """End-to-end 5G TDD timing error decomposition vs +/- 1500 ns ITU-T G.8271.1 limit."""

    standard_reference: str = "ITU-T G.8271.1 / G.8272 / G.8273.2 (5G TDD +/- 1500 ns)"
    chain_name: str
    prtc_error_ns: Decimal
    tbc_cte_total_ns: Decimal
    tbc_dte_rss_ns: Decimal
    fiber_asymmetry_ns: Decimal
    end_app_noise_ns: Decimal
    total_max_te_ns: Decimal
    budget_limit_ns: Decimal
    remaining_margin_ns: Decimal
    holdover_autonomy_hours: Decimal
    verdict: Literal["5G_TDD_PASS", "MARGIN_TIGHT", "5G_TDD_FAIL"]
    engineering_notes: list[str]


def compute_ptp_sync_budget(req: PtpBudgetRequest) -> PtpBudgetResult:
    """Compute cumulative max|TE| in ns against ITU-T G.8271.1 (+/- 1500 ns) & holdover hours."""
    prtc_ns = _PRTC_NS[req.prtc_class]
    cte_hop, dte_hop = _TBC_NS[req.tbc_class]
    # Without SyncE physical-layer frequency support, dynamic wander multiplies ~2.8x
    synce_mult = 1.0 if req.synce_enabled else 2.8
    cte_total = req.tbc_hops * cte_hop
    dte_rss = math.sqrt(req.tbc_hops) * dte_hop * synce_mult
    # Optical fiber TX/RX length mismatch: delta_t = (delta_L * n) / (2 * c) ~= 2.45 ns/m
    asym_ns = req.fiber_asymmetry_m * 2.45
    total_te = prtc_ns + cte_total + dte_rss + asym_ns + req.end_application_noise_ns
    limit_ns = 1500.0
    margin_ns = limit_ns - total_te

    drift = _OSC_DRIFT_NS_H[req.holdover_oscillator]
    holdover_h = max(0.0, margin_ns / drift)

    if margin_ns < 0.0:
        verdict: Literal["5G_TDD_PASS", "MARGIN_TIGHT", "5G_TDD_FAIL"] = "5G_TDD_FAIL"
    elif margin_ns < 200.0:
        verdict = "MARGIN_TIGHT"
    else:
        verdict = "5G_TDD_PASS"

    notes = [
        f"Chain {req.prtc_class} + {req.tbc_hops}× T-BC {req.tbc_class} "
        f"({'with SyncE' if req.synce_enabled else 'WITHOUT SyncE (drift ×2.8)'}).",
        f"Total error max|TE| = {total_te:.1f} ns, limit 1,500 ns (margin {margin_ns:.1f} ns).",
        f"GNSS loss holdover ({req.holdover_oscillator}): {holdover_h:.1f} h before 5G fails.",
    ]
    if not req.synce_enabled:
        notes.append("WARNING: enable SyncE (ITU-T G.8262) to steady PTP jitter.")

    return PtpBudgetResult(
        chain_name=req.chain_name,
        prtc_error_ns=q2(prtc_ns),
        tbc_cte_total_ns=q2(cte_total),
        tbc_dte_rss_ns=q2(dte_rss),
        fiber_asymmetry_ns=q2(asym_ns),
        end_app_noise_ns=q2(req.end_application_noise_ns),
        total_max_te_ns=q2(total_te),
        budget_limit_ns=q2(limit_ns),
        remaining_margin_ns=q2(margin_ns),
        holdover_autonomy_hours=q2(holdover_h),
        verdict=verdict,
        engineering_notes=notes,
    )
