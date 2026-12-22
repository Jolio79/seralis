/** Outage per year computed by the private edition for one synthetic link; only the results are published. */
const CLIMATES = [
  { name: "Light rain", rain: 20, minutes: 7 },
  { name: "Heavy rain", rain: 60, minutes: 42 },
  { name: "Equatorial rain", rain: 95, minutes: 113 },
] as const;

/** A 99.99 % commitment allows 0.01 % of a year: 52.6 minutes. */
const ALLOWED_MINUTES = 53;
const SCALE = 120;

const LINK = [
  ["Distance", "18 km"],
  ["Frequency", "15 GHz"],
  ["Transmitter", "24 dBm, 42 dBi antennas"],
  ["Receiver threshold", "-72 dBm"],
  ["Clear-sky margin", "about 36 dB"],
] as const;

export function CaseStudyScreen() {
  return (
    <div data-testid="case-study-screen" className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[2fr_3fr]">
        <section className="rounded-xl border border-line bg-panel p-6">
          <h2 className="text-base font-semibold text-ink">The link</h2>
          <p className="mt-1.5 text-xs text-soft">An invented example between two towers. No real site.</p>
          <dl className="mt-4 text-xs">
            {LINK.map(([name, value]) => (
              <div key={name} className="flex justify-between gap-4 border-t border-line py-2">
                <dt className="text-soft">{name}</dt>
                <dd className="text-right font-mono text-ink">{value}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section className="rounded-xl border border-line bg-panel p-6">
          <h2 className="text-base font-semibold text-ink">Expected outage per year</h2>
          <p className="mt-1.5 text-xs text-soft">
            The line marks what a 99.99% commitment allows: {ALLOWED_MINUTES} minutes per year.
          </p>
          <ul className="mt-5 space-y-5">
            {CLIMATES.map(({ name, rain, minutes }) => {
              const kept = minutes <= ALLOWED_MINUTES;
              return (
                <li key={name}>
                  <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                    <span className="text-body">
                      {name} <span className="font-mono text-soft">({rain} mm/h)</span>
                    </span>
                    <span className={`font-mono ${kept ? "text-ok" : "text-alert"}`}>
                      {minutes} min, {kept ? "within" : "over"} the commitment
                    </span>
                  </div>
                  <div className="relative mt-2 h-3 rounded bg-raised" aria-hidden="true">
                    <div
                      className={`h-full rounded ${kept ? "bg-ok" : "bg-alert"}`}
                      style={{ width: `${(minutes / SCALE) * 100}%` }}
                    />
                    <div className="absolute -inset-y-1 w-0.5 bg-ink" style={{ left: `${(ALLOWED_MINUTES / SCALE) * 100}%` }} />
                  </div>
                </li>
              );
            })}
          </ul>
          <p className="mt-5 text-2xs text-soft">
            The value in brackets is the rain rate exceeded for 0.01% of the year.
          </p>
        </section>
      </div>

      <section className="max-w-[72ch] space-y-3 text-sm text-body">
        <h2 className="text-base font-semibold text-ink">What this means for a project</h2>
        <p>
          With the same equipment and the same clear-sky margin, the link meets its commitment in light rain and
          misses it in equatorial rain. A quote that only gives the clear-sky margin hides
          that.
        </p>
        <p>
          The usual answers are a shorter hop, a lower frequency, larger antennas or
          adaptive modulation. The choice depends on terrain, licences and budget.
        </p>
        <p className="text-xs text-soft">
          Rounded results, computed by the private edition from ITU-R P.530 and P.838. The detailed model
          is not published.
        </p>
      </section>
    </div>
  );
}
