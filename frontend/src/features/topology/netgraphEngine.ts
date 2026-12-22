/**
 * seralis-netgraph (TypeScript client graph engine, 0 external deps).
 * Runs Tarjan articulation points (SPOF), What-if N-1 failure simulation and
 * theoretical attack paths strictly client-side (matching the Python engine).
 */

import type { Severity, TopologyGraph, TopologyNode } from "../../api/client";

export interface ClientSpofMetric {
  nodeId: string;
  label: string;
  vendor: string;
  degree: number;
  isSpof: boolean;
  exposure: number;
  isolatedIfDown: number;
  status: "CRITICAL_SPOF" | "SENSITIVE_HUB" | "REDUNDANT" | "PERIPHERAL";
}

export interface ClientWhatIfResult {
  failedNodeId: string;
  failedLabel: string;
  spofTriggered: boolean;
  isolatedNodeIds: string[];
  connectivityLossPct: number;
  summary: string;
}

export interface ClientAttackPath {
  pathId: string;
  entryId: string;
  targetId: string;
  nodeIds: string[];
  riskScore: number;
  summary: string;
}

export interface ClientNetGraphSummary {
  spofCount: number;
  resilienceScore: number;
  metrics: ClientSpofMetric[];
  attackPaths: ClientAttackPath[];
}

const SEV_EXPOSURE: Record<Severity, number> = {
  critical: 45,
  high: 32,
  medium: 18,
  low: 8,
  info: 2,
};

const PLAINTEXT_SVCS = new Set(["Telnet", "HTTP/Plaintext", "SNMPv1/v2c"]);

function buildAdj(graph: TopologyGraph): Map<string, Set<string>> {
  const adj = new Map<string, Set<string>>();
  for (const n of graph.nodes) adj.set(n.id, new Set());
  for (const e of graph.edges) {
    if (adj.has(e.source) && adj.has(e.target) && e.source !== e.target) {
      adj.get(e.source)?.add(e.target);
      adj.get(e.target)?.add(e.source);
    }
  }
  return adj;
}

function connectedComponents(adj: Map<string, Set<string>>): Set<string>[] {
  const visited = new Set<string>();
  const comps: Set<string>[] = [];
  for (const id of [...adj.keys()].sort()) {
    if (visited.has(id)) continue;
    const comp = new Set<string>();
    const q = [id];
    visited.add(id);
    while (q.length > 0) {
      const cur = q.shift()!;
      comp.add(cur);
      for (const nxt of adj.get(cur) ?? []) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          q.push(nxt);
        }
      }
    }
    comps.push(comp);
  }
  return comps;
}

export function findArticulationPoints(adj: Map<string, Set<string>>): Set<string> {
  const disc = new Map<string, number>();
  const low = new Map<string, number>();
  const parent = new Map<string, string | null>();
  const art = new Set<string>();
  let timer = 0;

  const dfs = (u: string) => {
    timer += 1;
    disc.set(u, timer);
    low.set(u, timer);
    let children = 0;
    for (const v of [...(adj.get(u) ?? [])].sort()) {
      if (!disc.has(v)) {
        children += 1;
        parent.set(v, u);
        dfs(v);
        low.set(u, Math.min(low.get(u)!, low.get(v)!));
        if (parent.get(u) === null && children > 1) art.add(u);
        if (parent.get(u) !== null && low.get(v)! >= disc.get(u)!) art.add(u);
      } else if (v !== parent.get(u)) {
        low.set(u, Math.min(low.get(u)!, disc.get(v)!));
      }
    }
  };

  for (const id of [...adj.keys()].sort()) {
    if (!disc.has(id)) {
      parent.set(id, null);
      dfs(id);
    }
  }
  return art;
}

function nodeExposure(n: TopologyNode): number {
  let score = SEV_EXPOSURE[n.risk_level];
  score += Math.min(n.critical_findings * 12, 24);
  score += Math.min(n.pqc_vulnerable_count * 8, 16);
  const plain = n.exposed_services.filter((s) => PLAINTEXT_SVCS.has(s)).length;
  score += Math.min(plain * 10, 20);
  return Math.max(0, Math.min(100, score));
}

function pairsCount(comps: Set<string>[]): number {
  return comps.reduce((acc, c) => acc + (c.size * (c.size - 1)) / 2, 0);
}

export function simulateNodeFailureClient(
  graph: TopologyGraph,
  failedNodeId: string,
): ClientWhatIfResult {
  const node = graph.nodes.find((n) => n.id === failedNodeId);
  const adjBefore = buildAdj(graph);
  const compsBefore = connectedComponents(adjBefore);
  const adjAfter = new Map<string, Set<string>>();
  for (const [id, nbrs] of adjBefore.entries()) {
    if (id === failedNodeId) continue;
    adjAfter.set(id, new Set([...nbrs].filter((x) => x !== failedNodeId)));
  }
  const compsAfter = connectedComponents(adjAfter);
  const largest =
    compsAfter.length > 0
      ? compsAfter.reduce((best, cur) => (cur.size > best.size ? cur : best), compsAfter[0])
      : new Set<string>();
  const isolated = compsAfter
    .filter((c) => c !== largest)
    .flatMap((c) => [...c])
    .sort();
  const pBefore = pairsCount(compsBefore);
  const pAfter = pairsCount(compsAfter);
  const lossPct = pBefore > 0 ? Math.round(((pBefore - pAfter) / pBefore) * 10000) / 100 : 0;
  const spofTriggered = compsAfter.length > compsBefore.length || isolated.length > 0;
  const label = node?.label ?? failedNodeId;

  return {
    failedNodeId,
    failedLabel: label,
    spofTriggered,
    isolatedNodeIds: isolated,
    connectivityLossPct: lossPct,
    summary:
      isolated.length > 0
        ? `${label} down: single point of failure, ${isolated.length} device(s) isolated, ${lossPct}% of connectivity lost.`
        : `${label} down: no other node isolated (${lossPct}% of pairs affected).`,
  };
}

export function analyzeTopologyClient(graph: TopologyGraph): ClientNetGraphSummary {
  const adj = buildAdj(graph);
  const art = findArticulationPoints(adj);
  const expMap = new Map<string, number>();
  for (const n of graph.nodes) expMap.set(n.id, nodeExposure(n));

  const metrics: ClientSpofMetric[] = graph.nodes.map((n) => {
    const deg = adj.get(n.id)?.size ?? 0;
    const isSpof = art.has(n.id);
    const sim = simulateNodeFailureClient(graph, n.id);
    const status = isSpof
      ? "CRITICAL_SPOF"
      : deg >= 3
        ? "SENSITIVE_HUB"
        : deg >= 2
          ? "REDUNDANT"
          : "PERIPHERAL";
    return {
      nodeId: n.id,
      label: n.label,
      vendor: n.vendor,
      degree: deg,
      isSpof,
      exposure: expMap.get(n.id) ?? 0,
      isolatedIfDown: sim.isolatedNodeIds.length,
      status,
    };
  });
  metrics.sort((a, b) => Number(b.isSpof) - Number(a.isSpof) || b.exposure - a.exposure);

  const attackPaths: ClientAttackPath[] = [];
  const entries = graph.nodes.filter((n) => (expMap.get(n.id) ?? 0) >= 40);
  const targets = graph.nodes.filter((n) => n.pqc_vulnerable_count > 0 || art.has(n.id));

  for (const entry of entries.slice(0, 3)) {
    const parent = new Map<string, string | null>([[entry.id, null]]);
    const q = [entry.id];
    while (q.length > 0) {
      const cur = q.shift()!;
      for (const nxt of adj.get(cur) ?? []) {
        if (!parent.has(nxt)) {
          parent.set(nxt, cur);
          q.push(nxt);
        }
      }
    }
    for (const tgt of targets) {
      if (tgt.id === entry.id || !parent.has(tgt.id)) continue;
      const chain: string[] = [];
      let cur: string | null = tgt.id;
      while (cur !== null) {
        chain.push(cur);
        cur = parent.get(cur) ?? null;
      }
      chain.reverse();
      const risk = Math.min(
        99,
        Math.round(
          (expMap.get(entry.id) ?? 0) * 0.55 +
            (expMap.get(tgt.id) ?? 0) * 0.45 -
            (chain.length - 2) * 5,
        ),
      );
      attackPaths.push({
        pathId: `AP-0${attackPaths.length + 1}`,
        entryId: entry.id,
        targetId: tgt.id,
        nodeIds: chain,
        riskScore: Math.max(15, risk),
        summary: `${entry.label} -> ${tgt.label} (${chain.length - 1} hop(s), risk ${Math.max(15, risk)}/100)`,
      });
    }
  }
  attackPaths.sort((a, b) => b.riskScore - a.riskScore);
  const topPaths = attackPaths.slice(0, 4).map((p, idx) => ({ ...p, pathId: `AP-0${idx + 1}` }));

  const spofCount = metrics.filter((m) => m.isSpof).length;
  const avgExp =
    metrics.length > 0 ? metrics.reduce((a, m) => a + m.exposure, 0) / metrics.length : 0;
  const resilienceScore = Math.max(
    5,
    Math.min(100, Math.round((100 - spofCount * 18 - avgExp * 0.35) * 100) / 100),
  );

  return { spofCount, resilienceScore, metrics, attackPaths: topPaths };
}
