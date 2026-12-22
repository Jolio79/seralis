/**
 * Zero-dependency HTML5 Canvas 2D (Swimlane Tiers) & 3D (Stacked Planes) E2E Network Map renderer.
 * Displays Access -> Transport -> Core -> Edge with animated information flow packets & health rings.
 */

import { PAL, veil } from "../../theme/palette";
import type {
  HealthStatus,
  MapScopeFilter,
  MappedNode,
  NetworkMapModel,
  NetworkTier,
} from "./networkMapEngine";

export interface MapCamera3D {
  yaw: number;
  pitch: number;
  zoom: number;
}

const TIER_ORDER: NetworkTier[] = ["edge", "core", "transport", "access"];
const TIER_LABEL: Record<NetworkTier, string> = {
  edge: "EDGE / INTERNET / INTERCO",
  core: "CORE (MPLS · 5GC · SWIFT)",
  transport: "TRANSPORT (MICROWAVE · DWDM · SATELLITE)",
  access: "ACCESS (5G · FTTH · CPE · SATELLITE)",
};

function healthColor(h: HealthStatus): string {
  if (h === "critical") return PAL.alert;
  if (h === "warn") return PAL.accent;
  return PAL.ink;
}

function isNodeVisible(node: MappedNode, scope: MapScopeFilter, badNodeIds: Set<string>): boolean {
  if (scope === "global") return true;
  if (scope === "issues_only") return badNodeIds.has(node.id);
  if (scope === "core") return node.tier === "core" || node.tier === "edge";
  return node.tier === scope;
}

export function renderNetworkMap2D(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  model: NetworkMapModel,
  scope: MapScopeFilter,
  highlightPath: string[],
  animPhase: number,
) {
  ctx.clearRect(0, 0, w, h);
  const bg = ctx.createLinearGradient(0, 0, 0, h);
  bg.addColorStop(0, PAL.night);
  bg.addColorStop(1, PAL.dusk);
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  const badIds = new Set<string>();
  for (const n of model.nodes) if (n.health !== "ok") badIds.add(n.id);
  for (const lk of model.links) {
    if (lk.health !== "ok") {
      badIds.add(lk.source);
      badIds.add(lk.target);
    }
  }

  const visibleNodes = model.nodes.filter((n) => isNodeVisible(n, scope, badIds));
  const visSet = new Set(visibleNodes.map((n) => n.id));
  const activeTiers = TIER_ORDER.filter((t) => visibleNodes.some((n) => n.tier === t));
  const tiersToDraw = activeTiers.length > 0 ? activeTiers : TIER_ORDER;
  const bandH = (h - 44) / tiersToDraw.length;
  const pos = new Map<string, { x: number; y: number }>();

  tiersToDraw.forEach((tier, tIdx) => {
    const yTop = 26 + tIdx * bandH;
    ctx.fillStyle = tIdx % 2 === 0 ? veil(PAL.dusk, 0.62) : veil(PAL.night, 0.45);
    ctx.fillRect(10, yTop + 2, w - 20, bandH - 6);
    ctx.strokeStyle = veil(PAL.line, 0.55);
    ctx.lineWidth = 1;
    ctx.strokeRect(10, yTop + 2, w - 20, bandH - 6);

    ctx.fillStyle = PAL.soft;
    ctx.font = "600 10px ui-monospace, monospace";
    ctx.fillText(TIER_LABEL[tier], 20, yTop + 16);

    const rowNodes = visibleNodes.filter((n) => n.tier === tier);
    const stepX = (w - 100) / Math.max(1, rowNodes.length);
    rowNodes.forEach((n, idx) => {
      pos.set(n.id, { x: 50 + stepX * (idx + 0.5), y: yTop + bandH * 0.58 });
    });
  });

  const pathEdges = new Set<string>();
  for (let i = 0; i < highlightPath.length - 1; i++) {
    pathEdges.add(`${highlightPath[i]}|${highlightPath[i + 1]}`);
    pathEdges.add(`${highlightPath[i + 1]}|${highlightPath[i]}`);
  }

  for (const lk of model.links) {
    if (!visSet.has(lk.source) || !visSet.has(lk.target)) continue;
    const a = pos.get(lk.source);
    const b = pos.get(lk.target);
    if (!a || !b) continue;
    const onPath = pathEdges.has(`${lk.source}|${lk.target}`);
    ctx.save();
    ctx.strokeStyle = onPath ? PAL.ink : healthColor(lk.health);
    ctx.lineWidth = onPath ? 3.2 : lk.health === "critical" ? 2.6 : 1.8;
    if (lk.medium === "vsat_geo" || lk.medium === "vsat_leo") ctx.setLineDash([6, 4]);
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
    ctx.restore();

    const mx = (a.x + b.x) * 0.5;
    const my = (a.y + b.y) * 0.5;
    ctx.fillStyle = PAL.body;
    ctx.font = "9px ui-monospace, monospace";
    ctx.textAlign = "center";
    ctx.fillText(`${lk.label} (${lk.utilizationPct}%)`, mx, my - 4);

    if (animPhase > 0) {
      const t = (animPhase * 3 + (lk.health === "critical" ? 0.4 : 0)) % 1;
      const px = a.x + (b.x - a.x) * t;
      const py = a.y + (b.y - a.y) * t;
      ctx.beginPath();
      ctx.arc(px, py, onPath ? 4.5 : 3.4, 0, Math.PI * 2);
      ctx.fillStyle = lk.health === "critical" ? PAL.alert : PAL.ink;
      ctx.fill();
    }
  }

  ctx.textAlign = "center";
  for (const n of visibleNodes) {
    const p = pos.get(n.id);
    if (!p) continue;
    const col = healthColor(n.health);
    const boxW = Math.min(150, Math.max(106, n.label.length * 7.2));
    const boxH = 38;
    ctx.fillStyle = PAL.night;
    ctx.strokeStyle = col;
    ctx.lineWidth = n.health === "critical" ? 2.4 : 1.6;
    ctx.beginPath();
    ctx.roundRect(p.x - boxW / 2, p.y - boxH / 2, boxW, boxH, 7);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = PAL.ink;
    ctx.font = "600 10px ui-monospace, monospace";
    ctx.fillText(n.label, p.x, p.y - 2);
    ctx.fillStyle = col;
    ctx.font = "9px ui-monospace, monospace";
    ctx.fillText(`${n.role} · ${n.health.toUpperCase()}`, p.x, p.y + 11);
  }

  ctx.textAlign = "left";
  ctx.fillStyle = PAL.ink;
  ctx.font = "600 11px ui-monospace, monospace";
  ctx.fillText(
    `2D MAP · SCOPE: ${scope.toUpperCase()} · ${visibleNodes.length} NODES · SCORE ${model.healthScore}/100`,
    14,
    17,
  );
}

export function renderNetworkMap3D(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  model: NetworkMapModel,
  scope: MapScopeFilter,
  cam: MapCamera3D,
  animPhase: number,
) {
  ctx.clearRect(0, 0, w, h);
  const bg = ctx.createLinearGradient(0, 0, 0, h);
  bg.addColorStop(0, PAL.night);
  bg.addColorStop(1, PAL.dusk);
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  const proj = (x: number, y: number, z: number) => {
    const cy = Math.cos(cam.yaw);
    const sy = Math.sin(cam.yaw);
    const cx = Math.cos(cam.pitch);
    const sx = Math.sin(cam.pitch);
    const rx = x * cy + z * sy;
    const rz1 = -x * sy + z * cy;
    const ry = y * cx - rz1 * sx;
    const rz = y * sx + rz1 * cx;
    const fov = 5.4;
    const s = (Math.min(w, h) * 0.42 * cam.zoom * fov) / Math.max(0.8, fov - rz);
    return { x: w * 0.5 + rx * s, y: h * 0.54 - ry * s, z: rz };
  };

  const tierY3: Record<NetworkTier, number> = {
    access: -0.62,
    transport: -0.05,
    core: 0.48,
    edge: 0.85,
  };
  const tierFill: Record<NetworkTier, string> = {
    access: veil(PAL.soft, 0.12),
    transport: veil(PAL.accent, 0.12),
    core: veil(PAL.ink, 0.12),
    edge: veil(PAL.copper, 0.12),
  };

  const badIds = new Set<string>();
  for (const n of model.nodes) if (n.health !== "ok") badIds.add(n.id);
  for (const lk of model.links) {
    if (lk.health !== "ok") {
      badIds.add(lk.source);
      badIds.add(lk.target);
    }
  }
  const visibleNodes = model.nodes.filter((n) => isNodeVisible(n, scope, badIds));
  const visSet = new Set(visibleNodes.map((n) => n.id));

  // Draw 3D stacked glass tier planes bottom-to-top
  for (const tier of ["access", "transport", "core", "edge"] as NetworkTier[]) {
    if (!visibleNodes.some((n) => n.tier === tier)) continue;
    const y = tierY3[tier];
    const p0 = proj(-1.25, y, -0.58);
    const p1 = proj(1.25, y, -0.58);
    const p2 = proj(1.25, y, 0.58);
    const p3 = proj(-1.25, y, 0.58);
    ctx.beginPath();
    ctx.moveTo(p0.x, p0.y);
    ctx.lineTo(p1.x, p1.y);
    ctx.lineTo(p2.x, p2.y);
    ctx.lineTo(p3.x, p3.y);
    ctx.closePath();
    ctx.fillStyle = tierFill[tier];
    ctx.fill();
    ctx.strokeStyle = veil(PAL.soft, 0.38);
    ctx.lineWidth = 1;
    ctx.stroke();

    ctx.fillStyle = PAL.soft;
    ctx.font = "600 10px ui-monospace, monospace";
    ctx.fillText(tier.toUpperCase(), p0.x + 6, p0.y - 4);
  }

  const pos3 = new Map<string, [number, number, number]>();
  for (const tier of ["access", "transport", "core", "edge"] as NetworkTier[]) {
    const grp = visibleNodes.filter((n) => n.tier === tier);
    grp.forEach((n, idx) => {
      const frac = grp.length === 1 ? 0 : (idx / (grp.length - 1)) * 2 - 1;
      pos3.set(n.id, [frac * 0.92, tierY3[tier], idx % 2 === 0 ? -0.18 : 0.2]);
    });
  }

  for (const lk of model.links) {
    if (!visSet.has(lk.source) || !visSet.has(lk.target)) continue;
    const a3 = pos3.get(lk.source);
    const b3 = pos3.get(lk.target);
    if (!a3 || !b3) continue;
    const a = proj(a3[0], a3[1], a3[2]);
    const b = proj(b3[0], b3[1], b3[2]);
    ctx.strokeStyle = healthColor(lk.health);
    ctx.lineWidth = lk.health === "critical" ? 2.6 : 1.8;
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();

    if (animPhase > 0) {
      const t = (animPhase * 3) % 1;
      const px = a.x + (b.x - a.x) * t;
      const py = a.y + (b.y - a.y) * t;
      ctx.beginPath();
      ctx.arc(px, py, 4, 0, Math.PI * 2);
      ctx.fillStyle = PAL.ink;
      ctx.fill();
    }
  }

  ctx.textAlign = "center";
  for (const n of visibleNodes) {
    const c = pos3.get(n.id);
    if (!c) continue;
    const p = proj(c[0], c[1], c[2]);
    const col = healthColor(n.health);
    ctx.beginPath();
    ctx.arc(p.x, p.y, n.health === "critical" ? 11 : 8.5, 0, Math.PI * 2);
    ctx.fillStyle = col;
    ctx.fill();
    ctx.strokeStyle = PAL.ink;
    ctx.lineWidth = 1.5;
    ctx.stroke();
    ctx.fillStyle = PAL.ink;
    ctx.font = "600 10px ui-monospace, monospace";
    ctx.fillText(n.label, p.x, p.y - 14);
  }

  ctx.textAlign = "left";
  ctx.fillStyle = PAL.ink;
  ctx.font = "600 11px ui-monospace, monospace";
  ctx.fillText(
    `STACKED 3D (ACCESS · TRANSPORT · CORE) · ${visibleNodes.length} NODES · DRAG TO ROTATE`,
    14,
    18,
  );
}
