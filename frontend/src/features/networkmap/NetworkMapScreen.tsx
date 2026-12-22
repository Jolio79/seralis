import { Box, Download, Network, RotateCcw } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { DemoPlayerBar } from "../../components/DemoPlayerBar";
import { ExpandablePanel } from "../../components/ExpandablePanel";
import { ScoreArcGauge } from "../../components/ScoreArcGauge";
import { KpiCard } from "../../components/UiPrimitives";
import type { ScreenKey } from "../../components/navigation";
import { useDemoTimeline } from "../../hooks/useDemoTimeline";
import {
  buildDrawioXmlClient,
  buildPresetMapClient,
  computeE2ELatencyClient,
  type MapPresetId,
  type MapScopeFilter,
  parseDiscoveryCliClient,
  SAMPLE_DISCOVERY_CLI,
} from "./networkMapEngine";
import { NetworkMapPanels } from "./NetworkMapPanels";
import {
  type MapCamera3D,
  renderNetworkMap2D,
  renderNetworkMap3D,
} from "./networkMapRenderer";

interface NetworkMapScreenProps {
  onNavigate?: (screen: ScreenKey) => void;
}

const DEFAULT_CAM: MapCamera3D = { yaw: -0.35, pitch: 0.36, zoom: 1.02 };
const DEMO_SCENARIOS = [
  { id: "flow", label: "Traffic from access to core" },
  { id: "incident", label: "Transport failure and switch to backup" },
];

export function NetworkMapScreen({ onNavigate }: NetworkMapScreenProps) {
  const [preset, setPreset] = useState<MapPresetId>("telecom_operator");
  const [scope, setScope] = useState<MapScopeFilter>("global");
  const [viewMode, setViewMode] = useState<"2d" | "3d">("2d");
  const [scenario, setScenario] = useState<string>("flow");
  const [cliInput, setCliInput] = useState<string>(SAMPLE_DISCOVERY_CLI);
  const [cam, setCam] = useState<MapCamera3D>(DEFAULT_CAM);
  const [sizeTick, setSizeTick] = useState(0);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const dragRef = useRef<{ x: number; y: number } | null>(null);
  const demo = useDemoTimeline({ durationSec: 10, loop: true });

  const baseModel = useMemo(
    () =>
      preset === "custom_cli"
        ? parseDiscoveryCliClient(cliInput)
        : buildPresetMapClient(preset === "multi_branch_bank" ? preset : "telecom_operator"),
    [preset, cliInput],
  );

  const demoActive = demo.playing || demo.progress > 0;
  const incidentTriggered = demoActive && scenario === "incident" && demo.progress >= 0.4;

  const model = useMemo(() => {
    if (!incidentTriggered) return baseModel;
    const links = baseModel.links.map((lk, idx) =>
      idx === 1
        ? { ...lk, health: "critical" as const, utilizationPct: 98, issueSummary: "Simulated cut in progress" }
        : lk,
    );
    return { ...baseModel, links, healthScore: Math.max(20, baseModel.healthScore - 22) };
  }, [baseModel, incidentTriggered]);

  const accessNodes = useMemo(
    () => model.nodes.filter((n) => n.tier === "access" || n.tier === "transport"),
    [model.nodes],
  );
  const coreNodes = useMemo(
    () => model.nodes.filter((n) => n.tier === "core" || n.tier === "edge"),
    [model.nodes],
  );

  const [srcNode, setSrcNode] = useState<string>("olt-centre");
  const [dstNode, setDstNode] = useState<string>("ixp-edge");

  const effectiveSrc = model.nodes.some((n) => n.id === srcNode)
    ? srcNode
    : (accessNodes[0]?.id ?? model.nodes[0]?.id ?? "");
  const effectiveDst = model.nodes.some((n) => n.id === dstNode)
    ? dstNode
    : (coreNodes[coreNodes.length - 1]?.id ?? model.nodes[model.nodes.length - 1]?.id ?? "");

  const latency = useMemo(
    () => (effectiveSrc && effectiveDst ? computeE2ELatencyClient(model, effectiveSrc, effectiveDst) : null),
    [model, effectiveSrc, effectiveDst],
  );

  const whatsWrong = useMemo(() => {
    const items: Array<{ id: string; ref: string; detail: string; level: "warn" | "critical" }> = [];
    for (const n of model.nodes) {
      if (n.health !== "ok") {
        items.push({ id: n.id, ref: n.label, detail: n.issueSummary ?? `Fault in ${n.tier}`, level: n.health });
      }
    }
    for (const lk of model.links) {
      if (lk.health !== "ok") {
        items.push({ id: lk.id, ref: lk.label, detail: lk.issueSummary ?? `Load ${lk.utilizationPct}%`, level: lk.health });
      }
    }
    return items;
  }, [model]);

  const whatsWorking = useMemo(() => model.nodes.filter((n) => n.health === "ok"), [model.nodes]);

  useEffect(() => {
    const el = canvasRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setSizeTick((t) => t + 1));
    ro.observe(el);
    return () => ro.disconnect();
  }, [viewMode]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(360, Math.floor(rect.width || 860));
    const h = Math.max(320, Math.floor(rect.height || 380));
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (viewMode === "3d") {
      renderNetworkMap3D(ctx, w, h, model, scope, cam, demoActive ? demo.progress : 0);
    } else {
      renderNetworkMap2D(
        ctx,
        w,
        h,
        model,
        scope,
        latency?.pathNodeIds ?? [],
        demoActive ? demo.progress : 0,
      );
    }
  }, [model, scope, viewMode, cam, latency, sizeTick, demoActive, demo.progress]);

  const handleDownloadDrawio = () => {
    const xml = buildDrawioXmlClient(model);
    const blob = new Blob([xml], { type: "application/xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `seralis_${model.id}.drawio`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="seralis-panel flex flex-wrap items-center justify-between gap-3 rounded-xl p-5">
        <div>
          <h2 className="text-base font-bold">
            Access, transport and core on one map
          </h2>
          <p className="text-xs text-soft">
            Built from read-only LLDP, OSPF, BGP, STP and VRF outputs. Latency and voice quality follow ITU-T G.107.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Mapped network"
            data-testid="e2e-preset-select"
            value={preset}
            onChange={(e) => setPreset(e.target.value as MapPresetId)}
            className="rounded-md border border-line bg-field px-2.5 py-1.5 text-xs font-semibold"
          >
            <option value="telecom_operator">Telecom operator (5G, FTTH, microwave, satellite)</option>
            <option value="multi_branch_bank">Multi-branch bank (WAN, satellite, SWIFT)</option>
            <option value="custom_cli">From pasted CLI outputs (LLDP, BGP)</option>
          </select>
          <button
            type="button"
            data-testid="e2e-export-drawio-btn"
            onClick={handleDownloadDrawio}
            className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-raised px-3 py-1.5 text-xs font-semibold text-ok hover:bg-accent/10"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export .drawio
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <ScoreArcGauge
          label="Overall health"
          score={model.healthScore}
          subtitle={`${model.nodes.length} nodes · ${model.links.length} links`}
        />
        <KpiCard
          label="Problems"
          value={whatsWrong.length}
          subtitle="Active faults and bottlenecks"
          tone={whatsWrong.length > 0 ? "danger" : "success"}
        />
        <KpiCard
          label="Round trip & VoIP MOS"
          value={latency ? `${latency.rttMs} ms` : "n/a"}
          subtitle={latency ? `MOS ${latency.mosScore}/4.5 · TCP ${latency.mathisTcpMbps} Mbps` : "Select a path"}
          tone={latency && latency.mosScore < 3.6 ? "danger" : "accent"}
        />
        <KpiCard
          label="Healthy items"
          value={`${whatsWorking.length} / ${model.nodes.length}`}
          subtitle={model.unmanagedL2Hops > 0 ? `${model.unmanagedL2Hops} unmanaged L2 hop` : "no hidden L2 hop"}
          tone="success"
        />
      </div>

      <ExpandablePanel
        title="Network layers, in 2D or stacked in 3D"
        subtitle="Filter by layer. Play the simulation to watch traffic flow."
        testId="e2e-map-viewport"
        headerRight={
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ["global", "All"],
                ["access", "Access"],
                ["transport", "Transport"],
                ["core", "Core"],
                ["issues_only", "Problems"],
              ] as Array<[MapScopeFilter, string]>
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                data-testid={`e2e-scope-${k}`}
                onClick={() => setScope(k)}
                className={`rounded-md px-2 py-1 text-2xs font-semibold ${
                  scope === k
                    ? "seralis-signal-pill"
                    : "border border-line"
                }`}
              >
                {lbl}
              </button>
            ))}
            <button
              type="button"
              data-testid="e2e-view-2d-btn"
              onClick={() => setViewMode("2d")}
              className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-2xs font-semibold ${
                viewMode === "2d" ? "seralis-signal-pill" : "border border-line"
              }`}
            >
              <Network className="h-3 w-3" aria-hidden="true" />
              2D
            </button>
            <button
              type="button"
              data-testid="e2e-view-3d-btn"
              onClick={() => setViewMode("3d")}
              className={`inline-flex items-center gap-1 rounded-md px-2 py-1 text-2xs font-semibold ${
                viewMode === "3d" ? "seralis-signal-pill" : "border border-line"
              }`}
            >
              <Box className="h-3 w-3" aria-hidden="true" />
              Stacked 3D
            </button>
            {viewMode === "3d" && (
              <button
                type="button"
                aria-label="Reset the 3D map camera"
                onClick={() => setCam(DEFAULT_CAM)}
                className="rounded-md border border-line p-1"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        }
      >
        {(isExpanded) => (
          <div>
            <DemoPlayerBar
              playing={demo.playing}
              progress={demo.progress}
              speed={demo.speed}
              scenarios={DEMO_SCENARIOS}
              activeScenario={scenario}
              statusLabel={
                incidentTriggered
                  ? "TRANSPORT FAILURE — traffic rerouted, alerts raised"
                  : `Live traffic · Scope ${scope.toUpperCase()} · Score ${model.healthScore}/100`
              }
              testIdPrefix="e2e-demo"
              onTogglePlay={demo.togglePlay}
              onReset={demo.reset}
              onSpeedChange={demo.setSpeed}
              onSeek={demo.seek}
              onScenarioChange={setScenario}
            />
            <canvas
              ref={canvasRef}
              role="img"
              data-testid="e2e-network-canvas"
              aria-label={`Network map ${viewMode.toUpperCase()} (${model.nodes.length} nodes, score ${model.healthScore}/100)`}
              onPointerDown={(e) => {
                if (viewMode === "3d") dragRef.current = { x: e.clientX, y: e.clientY };
              }}
              onPointerMove={(e) => {
                if (!dragRef.current || viewMode !== "3d") return;
                const dx = e.clientX - dragRef.current.x;
                const dy = e.clientY - dragRef.current.y;
                dragRef.current = { x: e.clientX, y: e.clientY };
                setCam((c) => ({
                  ...c,
                  yaw: c.yaw + dx * 0.01,
                  pitch: Math.max(-0.5, Math.min(1.0, c.pitch + dy * 0.008)),
                }));
              }}
              onPointerUp={() => {
                dragRef.current = null;
              }}
              onPointerLeave={() => {
                dragRef.current = null;
              }}
              className={`${isExpanded ? "h-[64vh] min-h-[440px]" : "h-[380px]"} w-full rounded-lg border border-line ${viewMode === "3d" ? "cursor-grab active:cursor-grabbing" : ""}`}
            />
          </div>
        )}
      </ExpandablePanel>

      <NetworkMapPanels
        model={model}
        whatsWrong={whatsWrong}
        whatsWorking={whatsWorking}
        effectiveSrc={effectiveSrc}
        effectiveDst={effectiveDst}
        latency={latency}
        cliInput={cliInput}
        onSelectSrc={setSrcNode}
        onSelectDst={setDstNode}
        onCliChange={(v) => {
          setCliInput(v);
          setPreset("custom_cli");
        }}
        onNavigate={onNavigate}
      />
    </div>
  );
}
