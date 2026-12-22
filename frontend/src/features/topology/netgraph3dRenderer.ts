/**
 * Custom zero-dependency HTML5 Canvas 3D renderer for seralis-netgraph topology & What-if N-1.
 */

import { PAL, veil } from "../../theme/palette";
import type { TopologyGraph } from "../../api/client";
import type { ClientNetGraphSummary } from "./netgraphEngine";

export interface NetGraphCamera3D {
  yaw: number;
  pitch: number;
  zoom: number;
}

interface Projected3D {
  x: number;
  y: number;
  z: number;
}

function project3D(
  px: number,
  py: number,
  pz: number,
  cam: NetGraphCamera3D,
  w: number,
  h: number,
): Projected3D {
  const cy = Math.cos(cam.yaw);
  const sy = Math.sin(cam.yaw);
  const cx = Math.cos(cam.pitch);
  const sx = Math.sin(cam.pitch);
  const rx = px * cy + pz * sy;
  const rz1 = -px * sy + pz * cy;
  const ry = py * cx - rz1 * sx;
  const rz = py * sx + rz1 * cx;
  const fov = 5.4;
  const scale = (Math.min(w, h) * 0.44 * cam.zoom * fov) / Math.max(0.8, fov - rz);
  return { x: w * 0.5 + rx * scale, y: h * 0.56 - ry * scale, z: rz };
}

export function renderTopology3D(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  graph: TopologyGraph,
  summary: ClientNetGraphSummary,
  cam: NetGraphCamera3D,
  failedNodeId: string | null,
  isolatedIds: Set<string>,
  attackPhase = 0,
) {
  ctx.clearRect(0, 0, w, h);
  const bg = ctx.createLinearGradient(0, 0, 0, h);
  bg.addColorStop(0, PAL.night);
  bg.addColorStop(1, PAL.dusk);
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  // Subtle 3D floor perspective grid
  ctx.strokeStyle = veil(PAL.ink, 0.14);
  ctx.lineWidth = 1;
  for (let i = -2; i <= 2; i += 1) {
    const p1 = project3D(-1.35, -0.48, i * 0.48, cam, w, h);
    const p2 = project3D(1.35, -0.48, i * 0.48, cam, w, h);
    ctx.beginPath();
    ctx.moveTo(p1.x, p1.y);
    ctx.lineTo(p2.x, p2.y);
    ctx.stroke();

    const p3 = project3D(i * 0.58, -0.48, -1.05, cam, w, h);
    const p4 = project3D(i * 0.58, -0.48, 1.05, cam, w, h);
    ctx.beginPath();
    ctx.moveTo(p3.x, p3.y);
    ctx.lineTo(p4.x, p4.y);
    ctx.stroke();
  }

  // Position hubs cleanly above center and outer nodes on staggered corners (zero label overlap)
  const spofSet = new Set(summary.metrics.filter((m) => m.isSpof).map((m) => m.nodeId));
  const pos3d = new Map<string, [number, number, number]>();
  const hubs = graph.nodes.filter((n) => spofSet.has(n.id));
  const others = graph.nodes.filter((n) => !spofSet.has(n.id));

  hubs.forEach((n, idx) => {
    const spread = hubs.length > 1 ? (idx - (hubs.length - 1) / 2) * 0.55 : 0;
    pos3d.set(n.id, [spread, 0.52, 0]);
  });
  others.forEach((n, idx) => {
    const ang = (idx / Math.max(1, others.length)) * Math.PI * 2 + 0.85;
    const elev = n.risk_level === "critical" ? 0.02 : -0.14;
    pos3d.set(n.id, [Math.cos(ang) * 1.15, elev, Math.sin(ang) * 0.92]);
  });

  const topAttackEdges = new Set<string>();
  const topPath = summary.attackPaths[0];
  if (topPath) {
    for (let i = 0; i < topPath.nodeIds.length - 1; i += 1) {
      topAttackEdges.add(`${topPath.nodeIds[i]}|${topPath.nodeIds[i + 1]}`);
      topAttackEdges.add(`${topPath.nodeIds[i + 1]}|${topPath.nodeIds[i]}`);
    }
  }

  // Draw links
  for (const e of graph.edges) {
    const a3 = pos3d.get(e.source);
    const b3 = pos3d.get(e.target);
    if (!a3 || !b3) continue;
    const a = project3D(a3[0], a3[1], a3[2], cam, w, h);
    const b = project3D(b3[0], b3[1], b3[2], cam, w, h);
    const broken = e.source === failedNodeId || e.target === failedNodeId;
    const isAttack = !broken && topAttackEdges.has(`${e.source}|${e.target}`);

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    if (broken) {
      ctx.strokeStyle = veil(PAL.soft, 0.28);
      ctx.setLineDash([4, 6]);
      ctx.lineWidth = 1.2;
    } else if (isAttack) {
      ctx.strokeStyle = PAL.alert;
      ctx.setLineDash([7, 4]);
      ctx.lineWidth = 2.6;
    } else if (e.quantum_vulnerable) {
      ctx.strokeStyle = PAL.accent;
      ctx.lineWidth = 1.8;
    } else {
      ctx.strokeStyle = PAL.ink;
      ctx.lineWidth = 1.5;
    }
    ctx.stroke();
    ctx.restore();

    if (attackPhase > 0 && !broken && (isAttack || e.quantum_vulnerable)) {
      const pT = (attackPhase * 4) % 1;
      const px = a.x + (b.x - a.x) * pT;
      const py = a.y + (b.y - a.y) * pT;
      ctx.beginPath();
      ctx.arc(px, py, 4.5, 0, Math.PI * 2);
      ctx.fillStyle = isAttack ? PAL.alert : PAL.accent;
      ctx.fill();
      ctx.strokeStyle = PAL.ink;
      ctx.lineWidth = 1.2;
      ctx.stroke();
    }
  }

  // Depth-sorted nodes
  const projectedNodes = graph.nodes
    .map((n) => {
      const p3 = pos3d.get(n.id) ?? [0, 0, 0];
      return {
        node: n,
        p: project3D(p3[0], p3[1], p3[2], cam, w, h),
        floor: project3D(p3[0], -0.48, p3[2], cam, w, h),
      };
    })
    .sort((a, b) => a.p.z - b.p.z);

  for (const { node, p, floor } of projectedNodes) {
    const isDown = node.id === failedNodeId;
    const isIsolated = isolatedIds.has(node.id);
    const isSpof = spofSet.has(node.id);

    ctx.strokeStyle = veil(PAL.soft, 0.22);
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(p.x, p.y);
    ctx.lineTo(floor.x, floor.y);
    ctx.stroke();

    const radius = isSpof ? 13 : 9.5;
    const fill = isDown
      ? PAL.stone
      : isIsolated
        ? PAL.stone
        : isSpof
          ? PAL.alert
          : node.risk_level === "critical"
            ? PAL.accent
            : PAL.body;

    if (isSpof && !isDown) {
      ctx.beginPath();
      ctx.arc(p.x, p.y, radius + 6, 0, Math.PI * 2);
      ctx.strokeStyle = veil(PAL.alert, 0.55);
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    ctx.beginPath();
    ctx.arc(p.x, p.y, radius, 0, Math.PI * 2);
    ctx.fillStyle = fill;
    ctx.fill();
    ctx.strokeStyle = isDown ? PAL.alert : PAL.ink;
    ctx.lineWidth = isDown ? 2.4 : 1.4;
    ctx.stroke();

    if (isDown) {
      ctx.strokeStyle = PAL.alert;
      ctx.lineWidth = 2.4;
      ctx.beginPath();
      ctx.moveTo(p.x - 6, p.y - 6);
      ctx.lineTo(p.x + 6, p.y + 6);
      ctx.moveTo(p.x + 6, p.y - 6);
      ctx.lineTo(p.x - 6, p.y + 6);
      ctx.stroke();
    }

    ctx.font = "600 11px ui-monospace, SFMono-Regular, monospace";
    ctx.fillStyle = isIsolated || isDown ? PAL.body : PAL.ink;
    ctx.textAlign = "center";
    const tag = isDown ? " [DOWN]" : isIsolated ? " [ISOLATED]" : isSpof ? " [SPOF]" : "";
    ctx.fillText(`${node.label}${tag}`, p.x, p.y - radius - 9);
  }

  ctx.textAlign = "left";
  ctx.font = "600 11px ui-monospace, SFMono-Regular, monospace";
  ctx.fillStyle = PAL.ink;
  const hudMode = failedNodeId
    ? `NODE FAILURE SIMULATION · ${isolatedIds.size} ISOLATED`
    : `SERALIS-NETGRAPH 3D · SPOF=${summary.spofCount} · RESILIENCE=${summary.resilienceScore}/100`;
  ctx.fillText(hudMode, 14, 22);
}
