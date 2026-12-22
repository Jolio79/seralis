import { useState } from "react";
import { DataRows } from "../../components/DataRows";
import { computeLinkBudget, type LinkBudgetRequest } from "./linkBudget";

const FIELDS: ReadonlyArray<{ key: keyof LinkBudgetRequest; label: string; unit: string }> = [
  { key: "distance_km", label: "Distance", unit: "km" },
  { key: "frequency_ghz", label: "Frequency", unit: "GHz" },
  { key: "tx_power_dbm", label: "Transmit power", unit: "dBm" },
  { key: "tx_gain_dbi", label: "Transmit antenna gain", unit: "dBi" },
  { key: "rx_gain_dbi", label: "Receive antenna gain", unit: "dBi" },
  { key: "fixed_losses_db", label: "Fixed losses (cables, connectors)", unit: "dB" },
  { key: "rx_threshold_dbm", label: "Receiver threshold", unit: "dBm" },
];

const EXAMPLE: Record<keyof LinkBudgetRequest, string> = {
  distance_km: "10",
  frequency_ghz: "10",
  tx_power_dbm: "20",
  tx_gain_dbi: "35",
  rx_gain_dbi: "35",
  fixed_losses_db: "2",
  rx_threshold_dbm: "-70",
};

const toNumber = (text: string) => (text.trim() === "" ? Number.NaN : Number(text.replace(",", ".")));

export function LinkBudgetScreen() {
  const [values, setValues] = useState(EXAMPLE);
  const request = Object.fromEntries(FIELDS.map(({ key }) => [key, toNumber(values[key])])) as unknown as LinkBudgetRequest;
  const result = computeLinkBudget(request);

  return (
    <div data-testid="link-budget-screen" className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <section className="rounded-xl border border-line bg-panel p-6">
        <h2 className="text-base font-semibold text-ink">The link</h2>
        <div className="mt-4 space-y-3">
          {FIELDS.map(({ key, label, unit }) => (
            <label key={key} className="flex items-center justify-between gap-4 text-xs text-body">
              {label}
              <span className="flex items-center gap-2">
                <input
                  inputMode="decimal"
                  value={values[key]}
                  onChange={(e) => setValues((v) => ({ ...v, [key]: e.target.value }))}
                  className="h-9 w-24 rounded-md border border-line bg-field px-2 text-right font-mono text-ink"
                />
                <span className="w-8 font-mono text-soft">{unit}</span>
              </span>
            </label>
          ))}
        </div>
      </section>

      <section className="rounded-xl border border-line bg-panel p-6" aria-live="polite">
        <h2 className="text-base font-semibold text-ink">The result</h2>
        {result ? (
          <div className="mt-4">
            <p className={`text-3xl font-semibold ${result.feasible ? "text-ok" : "text-alert"}`}>
              {result.clear_sky_margin_db} dB
            </p>
            <p className="mt-1 mb-4 text-xs text-body">
              {result.feasible
                ? "of clear-sky margin: the signal arrives above the threshold."
                : "of margin: the signal arrives below the threshold, so the link fails."}
            </p>
            <DataRows
              rows={[
                { name: "Free-space loss", value: `${result.free_space_loss_db} dB` },
                { name: "Received level", value: `${result.received_power_dbm} dBm` },
                { name: "Fresnel radius at mid-path", value: `${result.first_fresnel_radius_m} m` },
              ]}
            />
          </div>
        ) : (
          <p className="mt-4 text-xs text-alert">Enter a number in each box, with a positive distance and frequency.</p>
        )}
        <p className="mt-5 text-xs text-soft">
          This ignores rain, gases, terrain and multipath. Do not size a real link with it.
        </p>
      </section>
    </div>
  );
}
