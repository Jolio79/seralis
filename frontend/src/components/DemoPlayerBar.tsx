import { Pause, Play, RotateCcw, Sparkles } from "lucide-react";

export interface DemoScenarioOption {
  id: string;
  label: string;
}

interface DemoPlayerBarProps {
  playing: boolean;
  progress: number;
  speed: number;
  scenarios: DemoScenarioOption[];
  activeScenario: string;
  statusLabel: string;
  testIdPrefix: string;
  onTogglePlay: () => void;
  onReset: () => void;
  onSpeedChange: (speed: number) => void;
  onSeek: (progress: number) => void;
  onScenarioChange: (scenarioId: string) => void;
}

/**
 * Unified Live Simulation Player bar driving real-time 2D & 3D animations
 * with Play/Pause, 1x/2x/4x speed, interactive timeline scrubbing, and scenario selector.
 */
export function DemoPlayerBar({
  playing,
  progress,
  speed,
  scenarios,
  activeScenario,
  statusLabel,
  testIdPrefix,
  onTogglePlay,
  onReset,
  onSpeedChange,
  onSeek,
  onScenarioChange,
}: DemoPlayerBarProps) {
  const pct = Math.round(Math.max(0, Math.min(1, progress)) * 100);

  return (
    <div
      data-testid={`${testIdPrefix}-player`}
      className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-line bg-field px-2.5 py-2 text-xs"
    >
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          data-testid={`${testIdPrefix}-play-btn`}
          onClick={onTogglePlay}
          className="inline-flex items-center gap-1.5 rounded-md bg-accent px-2.5 py-1 text-xs font-semibold text-on-accent hover:bg-accent-strong"
        >
          {playing ? (
            <>
              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
              Pause
            </>
          ) : (
            <>
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              Play simulation
            </>
          )}
        </button>

        <button
          type="button"
          data-testid={`${testIdPrefix}-reset-btn`}
          onClick={onReset}
          aria-label="Reset the simulation"
          title="Reset"
          className="rounded-md border border-line bg-field p-1 text-body hover:bg-raised"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>

      {scenarios.length > 1 && (
        <label className="flex items-center gap-1.5">
          <Sparkles className="h-3.5 w-3.5 text-soft" aria-hidden="true" />
          <span className="sr-only">Simulation scenario</span>
          <select
            aria-label="Simulation scenario"
            data-testid={`${testIdPrefix}-scenario`}
            value={activeScenario}
            onChange={(e) => onScenarioChange(e.target.value)}
            className="rounded-md border border-line bg-field px-2 py-1 text-xs font-medium text-ink"
          >
            {scenarios.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}
              </option>
            ))}
          </select>
        </label>
      )}

      <div className="flex min-w-[130px] flex-1 items-center gap-2">
        <input
          type="range"
          min={0}
          max={100}
          value={pct}
          aria-label="Simulation progress"
          data-testid={`${testIdPrefix}-timeline`}
          onChange={(e) => onSeek(Number(e.target.value) / 100)}
          className="h-1.5 w-full cursor-pointer accent-accent"
        />
        <span className="w-9 text-right font-mono text-2xs font-semibold text-body">
          {pct}%
        </span>
      </div>

      <div className="flex items-center gap-1" role="group" aria-label="Animation speed">
        {[1, 2, 4].map((v) => (
          <button
            key={v}
            type="button"
            onClick={() => onSpeedChange(v)}
            className={`rounded-md px-1.5 py-0.5 font-mono text-2xs font-semibold ${
              speed === v
                ? "seralis-signal-pill"
                : "border border-line bg-field text-body"
            }`}
          >
            {v}×
          </button>
        ))}
      </div>

      <span
        data-testid={`${testIdPrefix}-status`}
        className="w-full font-mono text-2xs text-ok xl:w-auto"
      >
        {statusLabel}
      </span>
    </div>
  );
}
