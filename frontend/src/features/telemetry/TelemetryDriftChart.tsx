import type { DriftForecast } from "./telemetryEngine";

interface TelemetryDriftChartProps {
  forecast: DriftForecast;
  expanded?: boolean;
  timeProgress?: number;
}

export function TelemetryDriftChart({
  forecast,
  expanded = false,
  timeProgress = 0,
}: TelemetryDriftChartProps) {
  const { series, daysToFailure } = forecast;
  const lastDay = series.points[series.points.length - 1].day;
  const maxDay = Math.max(lastDay + Math.min(daysToFailure, 30), lastDay + 10);

  const allVals = [...series.points.map((p) => p.value), series.threshold];
  const minVal = Math.min(...allVals) - 4;
  const maxVal = Math.max(...allVals) + 4;
  const spanVal = Math.max(1, maxVal - minVal);

  const W = 540;
  const H = 200;
  const padL = 48;
  const padR = 20;
  const padT = 18;
  const padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const xOf = (d: number) => padL + (d / maxDay) * plotW;
  const yOf = (v: number) => padT + (1 - (v - minVal) / spanVal) * plotH;

  const polyPts = series.points
    .map((p) => `${xOf(p.day).toFixed(1)},${yOf(p.value).toFixed(1)}`)
    .join(" ");
  const lastPt = series.points[series.points.length - 1];
  const projDay = Math.min(maxDay, lastPt.day + daysToFailure);
  const projVal = lastPt.value + forecast.slopePerDay * (projDay - lastPt.day);
  const threshY = yOf(series.threshold);

  const cursorDay = timeProgress > 0 ? timeProgress * projDay : null;
  const cursorVal =
    cursorDay !== null
      ? series.points[0].value + forecast.slopePerDay * (cursorDay - series.points[0].day)
      : null;

  return (
    <div className="space-y-2">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        data-testid="telemetry-drift-svg"
        aria-label={`Predicted drift of ${series.deviceId} (${series.metricName}): failure expected in ${daysToFailure} days`}
        className={`${expanded ? "h-[58vh] min-h-[340px]" : "h-[200px]"} w-full rounded-lg border border-line bg-field`}
      >
        {[0, 0.25, 0.5, 0.75, 1].map((f) => {
          const y = padT + f * plotH;
          const val = maxVal - f * spanVal;
          return (
            <g key={f}>
              <line x1={padL} y1={y} x2={W - padR} y2={y} stroke="var(--s-line)" strokeWidth="1" />
              <text x={padL - 6} y={y + 3} textAnchor="end" fill="var(--s-soft)" fontSize="9">
                {val.toFixed(0)}
              </text>
            </g>
          );
        })}

        <line
          x1={padL}
          y1={threshY}
          x2={W - padR}
          y2={threshY}
          stroke="var(--s-alert)"
          strokeWidth="1.5"
          strokeDasharray="5 4"
        />
        <text x={W - padR - 4} y={threshY - 5} textAnchor="end" fill="var(--s-alert)" fontSize="9">
          Critical threshold ({series.threshold} {series.unit})
        </text>

        <polyline fill="none" stroke="var(--s-ok)" strokeWidth="2.4" points={polyPts} />

        <line
          x1={xOf(lastPt.day)}
          y1={yOf(lastPt.value)}
          x2={xOf(projDay)}
          y2={yOf(projVal)}
          stroke="var(--s-accent)"
          strokeWidth="2"
          strokeDasharray="6 3"
        />

        {series.points.map((p) => (
          <circle
            key={p.day}
            cx={xOf(p.day)}
            cy={yOf(p.value)}
            r="4"
            fill="var(--s-ok)"
            stroke="var(--s-panel)"
            strokeWidth="1.5"
          />
        ))}

        {cursorDay !== null && cursorVal !== null && (
          <g>
            <line
              x1={xOf(cursorDay)}
              y1={padT}
              x2={xOf(cursorDay)}
              y2={H - padB}
              stroke="var(--s-body)"
              strokeWidth="1.5"
              strokeDasharray="3 3"
            />
            <circle
              cx={xOf(cursorDay)}
              cy={yOf(Math.max(minVal, Math.min(maxVal, cursorVal)))}
              r="5.5"
              fill={cursorDay >= projDay * 0.92 ? "var(--s-alert)" : "var(--s-body)"}
              stroke="var(--s-panel)"
              strokeWidth="1.5"
            />
          </g>
        )}

        <circle cx={xOf(projDay)} cy={yOf(projVal)} r="5" fill="var(--s-alert)" stroke="var(--s-panel)" strokeWidth="1.2" />
        <text x={padL} y={H - 8} fill="var(--s-soft)" fontSize="9">
          Today (measured until here)
        </text>
        <text x={W - padR} y={H - 8} textAnchor="end" fill="var(--s-accent)" fontSize="9">
          Day {Math.round(maxDay)} (linear projection · about {daysToFailure} days left)
        </text>
      </svg>
      <p className="text-xs text-soft">{forecast.summary}</p>
    </div>
  );
}
