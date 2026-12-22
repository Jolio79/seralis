import {
  Background,
  Controls,
  type Edge,
  MarkerType,
  type Node,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Box, Info, Network } from "lucide-react";
import { useMemo, useState } from "react";
import type { Severity, TopologyGraph } from "../../api/client";
import { ExpandablePanel } from "../../components/ExpandablePanel";
import { NetGraph3DPanel } from "./NetGraph3DPanel";

interface TopologyGraphViewProps {
  topology: TopologyGraph;
}

const RISK_BORDER: Record<Severity, string> = {
  critical: "var(--s-alert)",
  high: "var(--s-alert)",
  medium: "var(--s-accent)",
  low: "var(--s-ok)",
  info: "var(--s-body)",
};

export function TopologyGraphView({ topology }: TopologyGraphViewProps) {
  const [viewMode, setViewMode] = useState<"2d" | "3d">("2d");

  const nodes: Node[] = useMemo(
    () =>
      topology.nodes.map((item, idx) => {
        const col = idx % 2;
        const row = Math.floor(idx / 2);
        return {
          id: item.id,
          position: { x: 40 + col * 430, y: 30 + row * 190 },
          data: {
            label: (
              <div className="space-y-1 text-left text-xs">
                <div className="flex items-center justify-between gap-2">
                  <strong className="font-mono text-ink">{item.label}</strong>
                  <span
                    className="rounded-md px-1.5 py-0.5 text-2xs font-bold uppercase text-ink"
                    style={{ backgroundColor: RISK_BORDER[item.risk_level] }}
                  >
                    {item.risk_level}
                  </span>
                </div>
                <p className="text-2xs text-soft">
                  {item.vendor} · {item.mgmt_ip ?? "n/a"}
                </p>
                <p className="font-mono text-2xs text-body">
                  Findings: {item.findings_count} · PQC vuln: {item.pqc_vulnerable_count}
                </p>
                <p className="truncate text-2xs text-body">
                  {item.exposed_services.join(", ")}
                </p>
              </div>
            ),
          },
          style: {
            border: `2px solid ${RISK_BORDER[item.risk_level]}`,
            borderRadius: "8px",
            background: "var(--s-panel)",
            padding: "8px",
            width: 250,
          },
        };
      }),
    [topology.nodes],
  );

  const edges: Edge[] = useMemo(
    () =>
      topology.edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
        animated: e.quantum_vulnerable,
        markerEnd: { type: MarkerType.ArrowClosed },
        style: {
          stroke: e.quantum_vulnerable ? "var(--s-alert)" : "var(--s-soft)",
          strokeWidth: 2,
        },
      })),
    [topology.edges],
  );

  return (
    <section aria-label="Inferred logical topology graph" className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="note"
          className="flex flex-1 items-start gap-2 rounded-md border border-line-strong bg-raised p-3 text-xs text-ok"
        >
          <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            <strong>Inferred from configurations:</strong>{" "}
            {topology.disclaimer} Animated red links mark a management plane that is exposed or breaks against
            a quantum computer (NIST IR 8547).
          </span>
        </div>

        <div className="flex items-center gap-1.5 rounded-lg border border-line bg-field p-1">
          <button
            type="button"
            onClick={() => setViewMode("2d")}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-semibold ${
              viewMode === "2d"
                ? "seralis-signal-pill"
                : "text-soft hover:bg-raised"
            }`}
          >
            <Network className="h-3.5 w-3.5" aria-hidden="true" />
            2D view
          </button>
          <button
            type="button"
            onClick={() => setViewMode("3d")}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-semibold ${
              viewMode === "3d"
                ? "seralis-signal-pill"
                : "text-soft hover:bg-raised"
            }`}
          >
            <Box className="h-3.5 w-3.5" aria-hidden="true" />
            3D view &amp; node failure
          </button>
        </div>
      </div>

      {viewMode === "3d" ? (
        <NetGraph3DPanel topology={topology} />
      ) : (
        <ExpandablePanel
          title="Logical topology"
          subtitle="Drag the nodes. Expand for full screen."
          testId="topology-2d-viewport"
        >
          {(isExpanded) => (
            <div
              data-testid="topology-graph-container"
              className={`${isExpanded ? "h-[72vh] min-h-[480px]" : "h-[420px]"} w-full rounded-xl border border-line bg-raised`}
            >
              <ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable nodesConnectable={false}>
                <Background />
                <Controls />
              </ReactFlow>
            </div>
          )}
        </ExpandablePanel>
      )}
    </section>
  );
}
