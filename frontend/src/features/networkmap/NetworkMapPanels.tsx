import { AlertTriangle, CheckCircle2, Terminal, Zap } from "lucide-react";
import type { ScreenKey } from "../../components/navigation";
import type { E2ELatencyResult, MappedNode, NetworkMapModel } from "./networkMapEngine";

interface NetworkMapPanelsProps {
  model: NetworkMapModel;
  whatsWrong: Array<{ id: string; ref: string; detail: string; level: "warn" | "critical" }>;
  whatsWorking: MappedNode[];
  effectiveSrc: string;
  effectiveDst: string;
  latency: E2ELatencyResult | null;
  cliInput: string;
  onSelectSrc: (id: string) => void;
  onSelectDst: (id: string) => void;
  onCliChange: (val: string) => void;
  onNavigate?: (screen: ScreenKey) => void;
}

export function NetworkMapPanels({
  model,
  whatsWrong,
  whatsWorking,
  effectiveSrc,
  effectiveDst,
  latency,
  cliInput,
  onSelectSrc,
  onSelectDst,
  onCliChange,
  onNavigate,
}: NetworkMapPanelsProps) {
  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
      <div className="seralis-card space-y-3 p-4">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold">
          <AlertTriangle className="h-4 w-4 text-alert" aria-hidden="true" />
          Problems ({whatsWrong.length}) and healthy items ({whatsWorking.length})
        </h3>
        <div className="space-y-2 text-xs">
          {whatsWrong.map((w) => (
            <div
              key={w.id}
              className={`rounded-lg border p-2.5 ${
                w.level === "critical"
                  ? "border-alert/40 bg-alert/10 text-alert"
                  : "border-warn/40 bg-warn/10 text-warn"
              }`}
            >
              <div className="font-mono font-bold">{w.ref}</div>
              <p>{w.detail}</p>
            </div>
          ))}
          <div className="flex flex-wrap gap-1.5 pt-1">
            {whatsWorking.map((n) => (
              <span
                key={n.id}
                className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-raised px-2 py-0.5 font-mono text-2xs text-ok"
              >
                <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                {n.label}
              </span>
            ))}
          </div>
        </div>
        {onNavigate && (
          <div className="flex flex-wrap gap-2 border-t border-line pt-2.5 text-xs">
            <button
              type="button"
              onClick={() => onNavigate("link")}
              className="rounded-md border border-line px-2.5 py-1 font-semibold hover:border-accent"
            >
              Open the link budget →
            </button>
            <button
              type="button"
              onClick={() => onNavigate("dashboard")}
              className="rounded-md border border-line px-2.5 py-1 font-semibold hover:border-accent"
            >
              Open Audit &amp; diff →
            </button>
          </div>
        )}
      </div>

      <div className="seralis-card space-y-3 p-4">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold">
          <Zap className="h-4 w-4 text-soft" aria-hidden="true" />
          End-to-end latency, jitter and VoIP quality (MOS)
        </h3>
        <div className="grid grid-cols-2 gap-2 text-xs">
          <label className="space-y-1">
            <span className="font-medium">Source (access)</span>
            <select
              aria-label="Source node"
              value={effectiveSrc}
              onChange={(e) => onSelectSrc(e.target.value)}
              className="w-full rounded-md border border-line bg-field px-2 py-1"
            >
              {model.nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.label} ({n.tier})
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="font-medium">Destination (core or edge)</span>
            <select
              aria-label="Destination node"
              value={effectiveDst}
              onChange={(e) => onSelectDst(e.target.value)}
              className="w-full rounded-md border border-line bg-field px-2 py-1"
            >
              {model.nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.label} ({n.tier})
                </option>
              ))}
            </select>
          </label>
        </div>
        {latency && (
          <div className="space-y-2 text-xs" data-testid="e2e-latency-summary">
            <p className="font-mono text-2xs text-soft">
              Path: {latency.pathNodeIds.join(" → ")} · RTT <strong>{latency.rttMs} ms</strong> ·
              MOS <strong>{latency.mosScore}/4.5</strong>
            </p>
            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
              {latency.verdicts.map((v) => (
                <div
                  key={v.app}
                  className="rounded-md border border-line p-2"
                >
                  <div className="font-semibold">{v.app}</div>
                  <div
                    className={`font-mono text-2xs font-bold ${
                      v.status === "COMPATIBLE"
                        ? "text-ok"
                        : v.status === "DEGRADED"
                          ? "text-warn"
                          : "text-alert"
                    }`}
                  >
                    {v.status}
                  </div>
                  <div className="text-2xs text-soft">{v.detail}</div>
                </div>
              ))}
            </div>
          </div>
        )}
        <div className="border-t border-line pt-2.5">
          <label className="flex items-center gap-1.5 text-xs font-semibold">
            <Terminal className="h-3.5 w-3.5 text-soft" aria-hidden="true" />
            <span>Build the map from read-only outputs (paste show lldp / ospf / bgp / stp)</span>
          </label>
          <textarea
            aria-label="Read-only CLI outputs, LLDP OSPF BGP"
            rows={3}
            value={cliInput}
            onChange={(e) => onCliChange(e.target.value)}
            className="mt-1.5 w-full rounded-md border border-line bg-field p-2 font-mono text-2xs text-ok"
          />
        </div>
      </div>
    </div>
  );
}
