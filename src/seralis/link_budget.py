"""Clear-sky, free-space link budget: a textbook example of the telecom side of Seralis.

Rain, gas absorption, diffraction and multipath are deliberately out of this model.
"""

from __future__ import annotations

import math

from pydantic import BaseModel, Field


class LinkBudgetRequest(BaseModel):
    distance_km: float = Field(gt=0, le=1000)
    frequency_ghz: float = Field(ge=0.1, le=100)
    tx_power_dbm: float = Field(ge=-30, le=60)
    tx_gain_dbi: float = Field(ge=0, le=70)
    rx_gain_dbi: float = Field(ge=0, le=70)
    fixed_losses_db: float = Field(default=0, ge=0, le=60)
    rx_threshold_dbm: float = Field(ge=-130, le=0)


class LinkBudgetResult(BaseModel):
    free_space_loss_db: float
    received_power_dbm: float
    clear_sky_margin_db: float
    first_fresnel_radius_m: float = Field(description="Radius at mid-path.")
    feasible: bool


def compute_link_budget(req: LinkBudgetRequest) -> LinkBudgetResult:
    """Friis transmission equation in dB, plus the first Fresnel zone at mid-path."""
    loss = 92.45 + 20 * math.log10(req.frequency_ghz) + 20 * math.log10(req.distance_km)
    received = req.tx_power_dbm + req.tx_gain_dbi + req.rx_gain_dbi - req.fixed_losses_db - loss
    margin = received - req.rx_threshold_dbm
    return LinkBudgetResult(
        free_space_loss_db=round(loss, 2),
        received_power_dbm=round(received, 2),
        clear_sky_margin_db=round(margin, 2),
        first_fresnel_radius_m=round(
            17.32 * math.sqrt(req.distance_km / (4 * req.frequency_ghz)), 2
        ),
        feasible=margin > 0,
    )
