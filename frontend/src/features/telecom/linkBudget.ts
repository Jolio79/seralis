export interface LinkBudgetRequest {
  distance_km: number;
  frequency_ghz: number;
  tx_power_dbm: number;
  tx_gain_dbi: number;
  rx_gain_dbi: number;
  fixed_losses_db: number;
  rx_threshold_dbm: number;
}

export interface LinkBudgetResult {
  free_space_loss_db: number;
  received_power_dbm: number;
  clear_sky_margin_db: number;
  first_fresnel_radius_m: number;
  feasible: boolean;
}

const round2 = (value: number) => Math.round(value * 100) / 100;

/** Same free-space model as `seralis/link_budget.py`; one reference file checks both. */
export function computeLinkBudget(req: LinkBudgetRequest): LinkBudgetResult | null {
  if (!Object.values(req).every(Number.isFinite) || req.distance_km <= 0 || req.frequency_ghz <= 0) return null;
  const loss = 92.45 + 20 * Math.log10(req.frequency_ghz) + 20 * Math.log10(req.distance_km);
  const received = req.tx_power_dbm + req.tx_gain_dbi + req.rx_gain_dbi - req.fixed_losses_db - loss;
  const margin = received - req.rx_threshold_dbm;
  return {
    free_space_loss_db: round2(loss),
    received_power_dbm: round2(received),
    clear_sky_margin_db: round2(margin),
    first_fresnel_radius_m: round2(17.32 * Math.sqrt(req.distance_km / (4 * req.frequency_ghz))),
    feasible: margin > 0,
  };
}
