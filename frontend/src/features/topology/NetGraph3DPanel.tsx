import { RotateCcw, ShieldAlert, ZoomIn, ZoomOut } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { TopologyGraph } from "../../api/client";
import { DemoPlayerBar } from "../../components/DemoPlayerBar";
import { ExpandablePanel } from "../../components/ExpandablePanel";
import { useDemoTimeline } from "../../hooks/useDemoTimeline";
import { type NetGraphCamera3D, renderTopology3D } from "./netgraph3dRenderer";
import { analyzeTopologyClient, simulateNodeFailureClient } from "./netgraphEngine";

interface NetGraph3DPanelProps {
  topology: TopologyGraph;
}

const DEFAULT_CAM: NetGraphCamera3D = { yaw: 0.45, pitch: 0.38, zoom: 1.05 };
const NETGRAPH_SCENARIOS = [
  { id: "attack", label: "Follow the attack paths" },
  { id: "cascade_n1", label: "Fail the single point of failure" },
];

export function NetGraph3DPanel({ topology }: NetGraph3DPanelProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [cam, setCam] = useState<NetGraphCamera3D>(DEFAULT_CAM);
  const dragRef = useRef<{ x: number; y: number } | null>(null);
  const [failedNodeId, setFailedNodeId] = useState<string | null>(null);
  const [scenario, setScenario] = useState<string>("attack");
  const [sizeTick, setSizeTick] = useState(0);
  const demo = useDemoTimeline({ durationSec: 10, loop: true });

  const summary = useMemo(() => analyzeTopologyClient(topology), [topology]);
  const demoActive = demo.playing || demo.progress > 0;
  const spofNode = summary.metrics.find((m) => m.isSpof)?.nodeId ?? summary.metrics[0]?.nodeId ?? null;
  const effectiveFailedId =
    demoActive && scenario === "cascade_n1"
      ? demo.progress >= 0.35 && demo.progress <= 0.85
        ? spofNode
        : null
      : failedNodeId;

  const whatIf = useMemo(
    () => (effectiveFailedId ? simulateNodeFailureClient(topology, effectiveFailedId) : null),
    [topology, effectiveFailedId],
  );
  const isolatedSet = useMemo(() => new Set(whatIf?.isolatedNodeIds ?? []), [whatIf]);

  useEffect(() => {
    const el = canvasRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setSizeTick((t) => t + 1));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = canvas.clientWidth || 720;
    const h = canvas.clientHeight || 340;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    renderTopology3D(
      ctx,
      w,
      h,
      topology,
      summary,
      cam,
      effectiveFailedId,
      isolatedSet,
      demoActive ? demo.progress : 0,
    );
  }, [topology, summary, cam, effectiveFailedId, isolatedSet, sizeTick, demoActive, demo.progress]);

  const demoStatus =
    scenario === "cascade_n1"
      ? effectiveFailedId
        ? `NODE DOWN: ${isolatedSet.size} device(s) isolated`
        : "Healthy network, before the failure"
      : `Following ${summary.attackPaths.length} critical attack path(s)`;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="seralis-card p-3">
          <p className="text-2xs uppercase text-soft">
            Resilience score
          </p>
          <p className="mt-1 font-mono text-xl font-bold text-ok">
            {summary.resilienceScore} / 100
          </p>
        </div>
        <div className="seralis-card p-3">
          <p className="text-2xs uppercase text-soft">
            Single points of failure
          </p>
          <p className="mt-1 font-mono text-xl font-bold text-alert">
            {summary.spofCount} critical
          </p>
        </div>
        <div className="seralis-card p-3">
          <p className="text-2xs uppercase text-soft">
            Theoretical attack paths
          </p>
          <p className="mt-1 font-mono text-xl font-bold text-warn">
            {summary.attackPaths.length} modelled
          </p>
        </div>
      </div>

      <ExpandablePanel
        title="3D topology and node failure simulator"
        subtitle="Drag to rotate. Click a device, or play the simulation."
        testId="netgraph-3d-viewport"
        headerRight={
          <div className="flex items-center gap-1">
            <button
              type="button"
              aria-label="Zoom into the 3D topology"
              onClick={() => setCam((c) => ({ ...c, zoom: Math.min(1.8, c.zoom + 0.15) }))}
              className="rounded-md border border-line p-1 hover:bg-raised"
            >
              <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              aria-label="Zoom out of the 3D topology"
              onClick={() => setCam((c) => ({ ...c, zoom: Math.max(0.65, c.zoom - 0.15) }))}
              className="rounded-md border border-line p-1 hover:bg-raised"
            >
              <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              aria-label="Reset the 3D topology camera"
              onClick={() => setCam(DEFAULT_CAM)}
              className="rounded-md border border-line p-1 hover:bg-raised"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        }
      >
        {(isExpanded) => (
          <div>
            <DemoPlayerBar
              playing={demo.playing}
              progress={demo.progress}
              speed={demo.speed}
              scenarios={NETGRAPH_SCENARIOS}
              activeScenario={scenario}
              statusLabel={demoStatus}
              testIdPrefix="netgraph-demo"
              onTogglePlay={demo.togglePlay}
              onReset={demo.reset}
              onSpeedChange={demo.setSpeed}
              onSeek={demo.seek}
              onScenarioChange={setScenario}
            />

            <div className="mb-3 flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-soft">
                Take a device down:
              </span>
              <button
                type="button"
                onClick={() => setFailedNodeId(null)}
                className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
                  effectiveFailedId === null
                    ? "seralis-signal-pill"
                    : "border border-line text-body"
                }`}
              >
                All up
              </button>
              {summary.metrics.map((m) => (
                <button
                  key={m.nodeId}
                  type="button"
                  onClick={() => setFailedNodeId(m.nodeId)}
                  className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
                    effectiveFailedId === m.nodeId
                      ? "bg-alert text-on-alert"
                      : m.isSpof
                        ? "border border-alert/40 bg-alert/10 text-alert"
                        : "border border-line text-body"
                  }`}
                >
                  Stop {m.label} {m.isSpof ? "(SPOF)" : ""}
                </button>
              ))}
            </div>

            {whatIf ? (
              <div
                role="status"
                data-testid="what-if-status-banner"
                className={`mb-3 flex items-start gap-2 rounded-md border p-3 text-xs ${
                  whatIf.spofTriggered
                    ? "border-alert/40 bg-alert/10 text-alert"
                    : "border-line-strong bg-raised text-ok"
                }`}
              >
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{whatIf.summary}</span>
              </div>
            ) : null}

            <canvas
              ref={canvasRef}
              role="img"
              data-testid="netgraph-3d-canvas"
              aria-label={`Interactive 3D topology: ${topology.nodes.length} devices, ${summary.spofCount} SPOF, resilience score ${summary.resilienceScore} out of 100`}
              onMouseDown={(e) => {
                dragRef.current = { x: e.clientX, y: e.clientY };
              }}
              onMouseMove={(e) => {
                if (!dragRef.current) return;
                const dx = e.clientX - dragRef.current.x;
                const dy = e.clientY - dragRef.current.y;
                dragRef.current = { x: e.clientX, y: e.clientY };
                setCam((c) => ({
                  ...c,
                  yaw: c.yaw + dx * 0.008,
                  pitch: Math.max(-0.3, Math.min(1.15, c.pitch + dy * 0.008)),
                }));
              }}
              onMouseUp={() => {
                dragRef.current = null;
              }}
              onMouseLeave={() => {
                dragRef.current = null;
              }}
              className={`${isExpanded ? "h-[60vh] min-h-[400px]" : "h-[340px]"} w-full cursor-grab rounded-lg border border-line active:cursor-grabbing`}
            />
          </div>
        )}
      </ExpandablePanel>

      {summary.attackPaths.length > 0 ? (
        <div className="seralis-card p-4">
          <h3 className="mb-2 text-sm font-semibold">
            Theoretical attack paths, most likely first (from static configs)
          </h3>
          <ul className="space-y-1.5 text-xs">
            {summary.attackPaths.map((p) => (
              <li
                key={p.pathId}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-2"
              >
                <span className="font-mono font-semibold text-alert">
                  {p.pathId} · {p.summary}
                </span>
                <span className="text-soft">
                  Hops: {p.nodeIds.join(" → ")}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
