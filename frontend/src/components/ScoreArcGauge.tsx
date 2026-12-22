/** Custom zero-dependency SVG semi-circular Arc-Score Gauge. */

interface ScoreArcGaugeProps {
  label: string;
  score: number;
  subtitle?: string;
  size?: "sm" | "md";
}

export function ScoreArcGauge({
  label,
  score,
  subtitle,
  size = "md",
}: ScoreArcGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(score) ? score : 0));
  const radius = 44;
  const cx = 56;
  const cy = 54;
  const semiCircumference = Math.PI * radius;
  const dashOffset = semiCircumference * (1 - clamped / 100);

  const toneStroke =
    clamped >= 80
      ? "stroke-accent"
      : clamped >= 50
        ? "stroke-warn"
        : "stroke-alert";

  const toneText =
    clamped >= 80
      ? "text-ok"
      : clamped >= 50
        ? "text-warn"
        : "text-alert";

  const widthClass = size === "sm" ? "w-28" : "w-36";

  return (
    <div className="seralis-panel relative flex flex-col items-center justify-center rounded-xl px-4 py-3">
      <svg
        viewBox="0 0 112 64"
        className={`${widthClass} overflow-visible`}
        role="img"
        aria-label={`${label}: ${clamped.toFixed(0)} out of 100`}
      >
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          strokeWidth="8"
          strokeLinecap="round"
          className="stroke-soft"
        />
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={semiCircumference}
          strokeDashoffset={dashOffset}
          className={`transition-all duration-500 ${toneStroke}`}
        />
        <text
          x={cx}
          y={cy - 10}
          textAnchor="middle"
          className={`fill-current font-mono text-[17px] font-bold ${toneText}`}
        >
          {clamped.toFixed(0)}
        </text>
        <text
          x={cx}
          y={cy + 3}
          textAnchor="middle"
          className="fill-soft font-mono text-2xs uppercase tracking-widest"
        >
          / 100
        </text>
      </svg>
      <p className="mt-1 text-center text-2xs font-semibold uppercase tracking-wider text-body">
        {label}
      </p>
      {subtitle ? (
        <p className="mt-0.5 text-center text-2xs text-soft">
          {subtitle}
        </p>
      ) : null}
    </div>
  );
}
