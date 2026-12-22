/**
 * Client-side E2E Access-Transport-Core Discovery, Latency/MOS (ITU-T G.107) & Draw.io engine.
 */

export type NetworkTier = "access" | "transport" | "core" | "edge";
export type LinkMedium = "fiber" | "fh" | "vsat_geo" | "vsat_leo" | "ethernet" | "bgp_wan";
export type HealthStatus = "ok" | "warn" | "critical";
export type MapScopeFilter = "global" | "access" | "transport" | "core" | "issues_only";
export type MapPresetId = "telecom_operator" | "multi_branch_bank" | "custom_cli";

export interface MappedNode {
  id: string;
  label: string;
  tier: NetworkTier;
  role: string;
  vendor: string;
  mgmtIp: string;
  health: HealthStatus;
  processingMs: number;
  issueSummary?: string;
}

export interface MappedLink {
  id: string;
  source: string;
  target: string;
  medium: LinkMedium;
  label: string;
  distanceKm: number;
  capacityMbps: number;
  utilizationPct: number;
  packetLossPct: number;
  jitterMs: number;
  /** Delay already computed for this link; otherwise the distance gives it. */
  oneWayMs?: number;
  health: HealthStatus;
  issueSummary?: string;
}

export interface ServiceFlow {
  id: string;
  name: string;
  pathNodeIds: string[];
  health: HealthStatus;
  summary: string;
}

export interface NetworkMapModel {
  id: string;
  profileName: string;
  nodes: MappedNode[];
  links: MappedLink[];
  flows: ServiceFlow[];
  unmanagedL2Hops: number;
  healthScore: number;
}

export interface E2ELatencyResult {
  pathNodeIds: string[];
  oneWayMs: number;
  rttMs: number;
  jitterMs: number;
  lossPct: number;
  mosScore: number;
  mathisTcpMbps: number;
  hops: Array<{ from: string; to: string; medium: LinkMedium; propMs: number; procMs: number }>;
  verdicts: Array<{ app: string; status: "COMPATIBLE" | "DEGRADED" | "INCOMPATIBLE"; detail: string }>;
}

export const SAMPLE_DISCOVERY_CLI = `# Read-only outputs: LLDP/OSPF/BGP/STP/VRF/MAC (RFC 5737)
OLT-Access-01 Gi0/1 PE-Agg-Ring-01 Te0/0/1
gNodeB-5G-Nord Gi0/2 FH-Backhaul-01 Eth1/1
FH-Backhaul-01 Eth1/2 Core-MPLS-01 Te1/0/2
PE-Agg-Ring-01 Te0/0/2 Core-MPLS-01 Te1/0/1
ospf neighbor PE-Agg-Ring-01 -> Core-MPLS-01 cost=10 state=FULL
bgp peer Core-MPLS-01 -> ISP-Transit-IXP as=64512 state=Idle
stp blocked OLT-Access-01 Gi0/24
mac-count OLT-Access-01 Gi0/12 count=9`;

export function calcHealthScore(nodes: MappedNode[], links: MappedLink[], unmanaged: number): number {
  let pen = unmanaged * 5;
  for (const n of nodes) pen += n.health === "critical" ? 18 : n.health === "warn" ? 8 : 0;
  for (const l of links) pen += l.health === "critical" ? 15 : l.health === "warn" ? 7 : 0;
  return Math.max(0, Math.round(100 - pen));
}

export function buildPresetMapClient(preset: "telecom_operator" | "multi_branch_bank"): NetworkMapModel {
  if (preset === "multi_branch_bank") {
    const nodes: MappedNode[] = [
      { id: "ag-nord", label: "North-Branch-CPE", tier: "access", role: "Branch CPE", vendor: "Cisco", mgmtIp: "192.0.2.11", health: "ok", processingMs: 1.1 },
      { id: "ag-sud", label: "South-Branch-CPE", tier: "access", role: "CPE and cash machine", vendor: "Fortinet", mgmtIp: "192.0.2.12", health: "warn", processingMs: 1.4, issueSummary: "IKEv2 tunnel without a post-quantum PPK" },
      { id: "wan-fiber", label: "PE-MPLS-Main", tier: "transport", role: "Operator MPLS", vendor: "Huawei", mgmtIp: "198.51.100.10", health: "ok", processingMs: 0.9 },
      { id: "wan-vsat", label: "Hub-VSAT-Backup", tier: "transport", role: "Backup VSAT Ku", vendor: "Newtec", mgmtIp: "198.51.100.20", health: "warn", processingMs: 6.5, issueSummary: "Equatorial rain, modulation reduced to 8PSK" },
      { id: "fw-core", label: "FW-Core-Banking", tier: "core", role: "PCI/SWIFT firewall", vendor: "Fortinet", mgmtIp: "203.0.113.10", health: "ok", processingMs: 1.8 },
      { id: "core-swift", label: "Core-Banking-SWIFT", tier: "core", role: "Card payments & SWIFT", vendor: "Linux", mgmtIp: "203.0.113.20", health: "ok", processingMs: 0.6 },
      { id: "isp-gw", label: "Passerelle-SWIFTNet", tier: "edge", role: "Interbancaire", vendor: "Juniper", mgmtIp: "203.0.113.254", health: "ok", processingMs: 1.2 },
    ];
    const links: MappedLink[] = [
      { id: "l1", source: "ag-nord", target: "wan-fiber", medium: "fiber", label: "L2VPN fibre 1G", distanceKm: 14, capacityMbps: 1000, utilizationPct: 32, packetLossPct: 0, jitterMs: 0.4, health: "ok" },
      { id: "l2", source: "ag-sud", target: "wan-vsat", medium: "vsat_geo", label: "GEO satellite backup", distanceKm: 35786, capacityMbps: 25, utilizationPct: 78, packetLossPct: 0.35, jitterMs: 14, health: "warn", issueSummary: "GEO latency 505 ms + pluie 4.6 dB" },
      { id: "l3", source: "wan-fiber", target: "fw-core", medium: "fiber", label: "Tronc MPLS 10G", distanceKm: 8, capacityMbps: 10000, utilizationPct: 29, packetLossPct: 0, jitterMs: 0.3, health: "ok" },
      { id: "l4", source: "wan-vsat", target: "fw-core", medium: "fiber", label: "Backhaul Teleport", distanceKm: 22, capacityMbps: 1000, utilizationPct: 41, packetLossPct: 0, jitterMs: 0.6, health: "ok" },
      { id: "l5", source: "fw-core", target: "core-swift", medium: "ethernet", label: "Zone PCI 10G", distanceKm: 0.2, capacityMbps: 10000, utilizationPct: 22, packetLossPct: 0, jitterMs: 0.1, health: "ok" },
      { id: "l6", source: "fw-core", target: "isp-gw", medium: "bgp_wan", label: "eBGP SWIFTNet", distanceKm: 35, capacityMbps: 2000, utilizationPct: 38, packetLossPct: 0, jitterMs: 0.8, health: "ok" },
    ];
    return {
      id: "preset-bank-j0",
      profileName: "Multi-branch bank (access · WAN and satellite · core banking)",
      nodes,
      links,
      flows: [
        { id: "f1", name: "Card payments, north branch → SWIFT", pathNodeIds: ["ag-nord", "wan-fiber", "fw-core", "core-swift"], health: "ok", summary: "Healthy on MPLS fibre" },
        { id: "f2", name: "South branch → SWIFT (satellite backup)", pathNodeIds: ["ag-sud", "wan-vsat", "fw-core", "core-swift"], health: "warn", summary: "Degraded, GEO backup active" },
      ],
      unmanagedL2Hops: 0,
      healthScore: calcHealthScore(nodes, links, 0),
    };
  }

  const nodes: MappedNode[] = [
    { id: "gnb-est", label: "gNodeB-5G-East", tier: "access", role: "4G/5G site", vendor: "Ericsson", mgmtIp: "192.0.2.21", health: "ok", processingMs: 1.2 },
    { id: "olt-centre", label: "OLT-XGS-PON", tier: "access", role: "FTTH and business access", vendor: "Huawei", mgmtIp: "192.0.2.22", health: "ok", processingMs: 0.9 },
    { id: "vsat-rural", label: "VSAT-Rural", tier: "access", role: "Satellite site", vendor: "Newtec", mgmtIp: "192.0.2.23", health: "warn", processingMs: 4.2, issueSummary: "Rain margin down to 4.6 dB" },
    { id: "fh-relais", label: "FH-Backhaul-15GHz", tier: "transport", role: "18 km microwave hop", vendor: "Ceragon", mgmtIp: "198.51.100.31", health: "critical", processingMs: 1.5, issueSummary: "Rain and multipath fading, SFP laser may fail in 13 days" },
    { id: "agg-ring", label: "PE-Agg-DWDM-01", tier: "transport", role: "Anneau DWDM 100G", vendor: "Nokia", mgmtIp: "198.51.100.32", health: "ok", processingMs: 0.7 },
    { id: "core-pe", label: "Core-MPLS-SRv6", tier: "core", role: "IP/MPLS core", vendor: "Cisco", mgmtIp: "203.0.113.11", health: "warn", processingMs: 0.8, issueSummary: "2 IPsec tunnels exposed to harvest-now-decrypt-later (RSA-2048)" },
    { id: "core-5gc", label: "5GC-UPF-CGNAT", tier: "core", role: "5G core / BNG", vendor: "Juniper", mgmtIp: "203.0.113.12", health: "ok", processingMs: 1.6 },
    { id: "ixp-edge", label: "Edge-BGP-IXP", tier: "edge", role: "Peering & Transit", vendor: "Arista", mgmtIp: "203.0.113.250", health: "ok", processingMs: 1.1 },
  ];
  const links: MappedLink[] = [
    { id: "t1", source: "gnb-est", target: "fh-relais", medium: "fh", label: "Microwave 15 GHz · 18 km", distanceKm: 18, capacityMbps: 680, utilizationPct: 88, packetLossPct: 0.45, jitterMs: 6.2, health: "critical", issueSummary: "Rain lowers the modulation, link congested" },
    { id: "t2", source: "olt-centre", target: "agg-ring", medium: "fiber", label: "DWDM fibre 10G", distanceKm: 12.5, capacityMbps: 10000, utilizationPct: 44, packetLossPct: 0, jitterMs: 0.3, health: "ok" },
    { id: "t3", source: "vsat-rural", target: "agg-ring", medium: "vsat_geo", label: "VSAT Ku GEO", distanceKm: 35786, capacityMbps: 44.5, utilizationPct: 65, packetLossPct: 0.15, jitterMs: 12, health: "warn", issueSummary: "GEO latency 502 ms" },
    { id: "t4", source: "fh-relais", target: "core-pe", medium: "fiber", label: "10G aggregation fibre", distanceKm: 9, capacityMbps: 10000, utilizationPct: 52, packetLossPct: 0, jitterMs: 0.4, health: "ok" },
    { id: "t5", source: "agg-ring", target: "core-pe", medium: "fiber", label: "Tronc DWDM 100G", distanceKm: 16, capacityMbps: 100000, utilizationPct: 38, packetLossPct: 0, jitterMs: 0.2, health: "ok" },
    { id: "t6", source: "core-pe", target: "core-5gc", medium: "fiber", label: "40G core interconnect", distanceKm: 0.5, capacityMbps: 40000, utilizationPct: 41, packetLossPct: 0, jitterMs: 0.2, health: "ok" },
    { id: "t7", source: "core-5gc", target: "ixp-edge", medium: "bgp_wan", label: "eBGP RPKI-ROV", distanceKm: 25, capacityMbps: 40000, utilizationPct: 49, packetLossPct: 0, jitterMs: 0.7, health: "ok" },
  ];
  return {
    id: "preset-telecom-j0",
    profileName: "Telecom operator (5G, FTTH and satellite access · microwave and DWDM · 5G core)",
    nodes,
    links,
    flows: [
      { id: "f-op-1", name: "FTTH B2B → Internet IXP", pathNodeIds: ["olt-centre", "agg-ring", "core-pe", "core-5gc", "ixp-edge"], health: "ok", summary: "Healthy all-fibre path" },
      { id: "f-op-2", name: "East 5G backhaul → 5G core", pathNodeIds: ["gnb-est", "fh-relais", "core-pe", "core-5gc"], health: "critical", summary: "Bottleneck on the 15 GHz microwave link" },
      { id: "f-op-3", name: "Rural satellite site → core & IXP", pathNodeIds: ["vsat-rural", "agg-ring", "core-pe", "core-5gc", "ixp-edge"], health: "warn", summary: "High GEO latency" },
    ],
    unmanagedL2Hops: 0,
    healthScore: calcHealthScore(nodes, links, 0),
  };
}

function inferTier(name: string): NetworkTier {
  const low = name.toLowerCase();
  if (/isp|ixp|transit|swiftnet|ext/.test(low)) return "edge";
  if (/core|bng|cgnat|fw-|upf|swift/.test(low)) return "core";
  if (/agg|pe-|dwdm|fh-|mw-|vsat-hub|ring/.test(low)) return "transport";
  return "access";
}

export function parseDiscoveryCliClient(raw: string): NetworkMapModel {
  const nodesMap = new Map<string, MappedNode>();
  const linksMap = new Map<string, MappedLink>();
  let unmanaged = 0;

  const ensure = (name: string): MappedNode => {
    const exist = nodesMap.get(name);
    if (exist) return exist;
    const tier = inferTier(name);
    const n: MappedNode = {
      id: name,
      label: name,
      tier,
      role: tier === "core" ? "Core router" : tier === "transport" ? "Transport" : tier === "edge" ? "Transit edge" : "Access",
      vendor: "Multi-Vendor",
      mgmtIp: `192.0.2.${Math.min(254, 20 + nodesMap.size)}`,
      health: "ok",
      processingMs: 1.0,
    };
    nodesMap.set(name, n);
    return n;
  };

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const bgp = line.match(/bgp\s+peer\s+(\S+)\s+->\s+(\S+)\s+as=(\d+)\s+state=(\w+)/i);
    if (bgp) {
      const [, src, dst, asn, st] = bgp;
      ensure(src);
      const nd = ensure(dst);
      const ok = st.toLowerCase() === "established";
      if (!ok) {
        nd.health = "critical";
        nd.issueSummary = `BGP session AS${asn} is ${st}`;
      }
      linksMap.set(`${src}|${dst}`, {
        id: `bgp-${src}-${dst}`,
        source: src,
        target: dst,
        medium: "bgp_wan",
        label: `BGP AS${asn} (${st})`,
        distanceKm: 40,
        capacityMbps: 10000,
        utilizationPct: ok ? 42 : 0,
        packetLossPct: ok ? 0 : 100,
        jitterMs: 1.2,
        health: ok ? "ok" : "critical",
        issueSummary: ok ? undefined : `BGP peer AS${asn} down (${st})`,
      });
      continue;
    }
    const stp = line.match(/stp\s+(?:blocked|blocking)\s+(\S+)\s+(\S+)/i);
    if (stp) {
      const n = ensure(stp[1]);
      if (n.health === "ok") n.health = "warn";
      n.issueSummary = `STP blocks port ${stp[2]}`;
      continue;
    }
    const mac = line.match(/mac-count\s+(\S+)\s+(\S+)\s+count=(\d+)/i);
    if (mac && Number(mac[3]) >= 5) {
      unmanaged += 1;
      const n = ensure(mac[1]);
      if (n.health === "ok") n.health = "warn";
      n.issueSummary = `Probable unmanaged L2 switch on ${mac[2]} (${mac[3]} MAC)`;
      continue;
    }
    const lldp = line.match(/([A-Za-z0-9._-]+)\s+(?:Gi|Fa|Te|Eth|ge-|xe-)\S+\s+([A-Za-z0-9._-]+)\s+(?:Gi|Fa|Te|Eth|ge-|xe-)\S+/i);
    if (lldp) {
      const [, src, dst] = lldp;
      ensure(src);
      ensure(dst);
      const key = src < dst ? `${src}|${dst}` : `${dst}|${src}`;
      if (!linksMap.has(key)) {
        const isFh = /fh-|mw-/i.test(`${src} ${dst}`);
        linksMap.set(key, {
          id: `lldp-${src}-${dst}`,
          source: src,
          target: dst,
          medium: isFh ? "fh" : "fiber",
          label: isFh ? "Microwave (LLDP)" : "Fibre (LLDP)",
          distanceKm: isFh ? 18 : 6,
          capacityMbps: isFh ? 1000 : 10000,
          utilizationPct: 36,
          packetLossPct: 0,
          jitterMs: 0.4,
          health: "ok",
        });
      }
    }
  }

  const nodes = Array.from(nodesMap.values());
  const links = Array.from(linksMap.values());
  return {
    id: "discovered-cli-j0",
    profileName: `Discovered from CLI outputs (${nodes.length} nodes)`,
    nodes,
    links,
    flows: [],
    unmanagedL2Hops: unmanaged,
    healthScore: calcHealthScore(nodes, links, unmanaged),
  };
}

export function computeE2ELatencyClient(
  model: NetworkMapModel,
  sourceId: string,
  targetId: string,
): E2ELatencyResult | null {
  const byId = new Map(model.nodes.map((n) => [n.id, n]));
  if (!byId.has(sourceId) || !byId.has(targetId)) return null;
  const adj = new Map<string, Array<{ to: string; link: MappedLink }>>();
  for (const n of model.nodes) adj.set(n.id, []);
  for (const lk of model.links) {
    if (lk.capacityMbps <= 0) continue; // A link that carries nothing is not a way.
    adj.get(lk.source)?.push({ to: lk.target, link: lk });
    adj.get(lk.target)?.push({ to: lk.source, link: lk });
  }

  const propMsOf = (lk: MappedLink) =>
    lk.oneWayMs ??
    (lk.medium === "vsat_geo"
      ? 252
      : lk.medium === "vsat_leo"
        ? 18.5
        : lk.medium === "fh"
          ? Math.max(0.05, lk.distanceKm * 0.00334)
          : Math.max(0.05, lk.distanceKm * 0.005));

  const dist = new Map<string, number>([[sourceId, 0]]);
  const prev = new Map<string, { from: string; link: MappedLink }>();
  const visited = new Set<string>();
  while (visited.size < model.nodes.length) {
    let best: string | null = null;
    let bestD = Infinity;
    for (const [k, d] of dist.entries()) {
      if (!visited.has(k) && d < bestD) {
        best = k;
        bestD = d;
      }
    }
    if (!best || best === targetId) break;
    visited.add(best);
    for (const edge of adj.get(best) ?? []) {
      // A link with a known delay is chosen on that delay alone.
      const known = edge.link.oneWayMs !== undefined;
      const pen = known ? 0 : edge.link.health === "critical" ? 1500 : edge.link.health === "warn" ? 15 : 0;
      const cand = bestD + propMsOf(edge.link) + (byId.get(edge.to)?.processingMs ?? 1) + pen;
      if (cand < (dist.get(edge.to) ?? Infinity)) {
        dist.set(edge.to, cand);
        prev.set(edge.to, { from: best, link: edge.link });
      }
    }
  }
  if (sourceId !== targetId && !prev.has(targetId)) return null;

  const hops: E2ELatencyResult["hops"] = [];
  const pathNodeIds: string[] = [targetId];
  let cur = targetId;
  let oneWay = byId.get(sourceId)?.processingMs ?? 1;
  let jitter = 0;
  let survive = 1;
  let minCap = 100000;
  while (cur !== sourceId) {
    const step = prev.get(cur);
    if (!step) break;
    const pMs = propMsOf(step.link);
    const procMs = byId.get(cur)?.processingMs ?? 1;
    oneWay += pMs + procMs;
    jitter += step.link.jitterMs;
    survive *= Math.max(0, 1 - step.link.packetLossPct / 100);
    minCap = Math.min(minCap, step.link.capacityMbps);
    hops.unshift({ from: step.from, to: cur, medium: step.link.medium, propMs: Number(pMs.toFixed(2)), procMs });
    pathNodeIds.unshift(step.from);
    cur = step.from;
  }

  const rttMs = Number((oneWay * 2).toFixed(2));
  const lossPct = Number(((1 - survive) * 100).toFixed(3));
  const effDelay = oneWay + 1.5 * jitter + 10;
  const idImp = 0.024 * effDelay + (effDelay > 177.3 ? 0.11 * (effDelay - 177.3) : 0);
  const ieEff = 7 + 30 * Math.log(1 + 15 * (lossPct / 100));
  const rFac = Math.max(0, Math.min(100, 93.2 - idImp - ieEff));
  const mos = Number(
    Math.max(1, Math.min(4.5, 1 + 0.035 * rFac + 7e-6 * rFac * (rFac - 60) * (100 - rFac))).toFixed(2),
  );
  const mathis = Number(
    Math.min(minCap, (1460 * 8 * 0.93) / (Math.max(0.001, rttMs / 1000) * Math.sqrt(Math.max(1e-5, lossPct / 100)) * 1e6)).toFixed(2),
  );

  return {
    pathNodeIds,
    oneWayMs: Number(oneWay.toFixed(2)),
    rttMs,
    jitterMs: Number(jitter.toFixed(2)),
    lossPct,
    mosScore: mos,
    mathisTcpMbps: mathis,
    hops,
    verdicts: [
      { app: "VoIP", status: mos >= 3.8 ? "COMPATIBLE" : mos >= 3.1 ? "DEGRADED" : "INCOMPATIBLE", detail: `MOS ${mos}/4.5` },
      { app: "Payments / SWIFT", status: rttMs <= 250 && lossPct <= 0.2 ? "COMPATIBLE" : "DEGRADED", detail: `RTT ${rttMs} ms` },
      { app: "5G backhaul / video calls", status: rttMs <= 80 && jitter <= 15 ? "COMPATIBLE" : rttMs <= 180 ? "DEGRADED" : "INCOMPATIBLE", detail: `TCP ${mathis} Mbps` },
    ],
  };
}

export function buildDrawioXmlClient(model: NetworkMapModel): string {
  const tierY: Record<NetworkTier, number> = { edge: 40, core: 170, transport: 310, access: 450 };
  const counts: Record<NetworkTier, number> = { access: 0, transport: 0, core: 0, edge: 0 };
  const ids = new Map<string, string>();
  const cells = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>'];
  model.nodes.forEach((n, idx) => {
    const cid = `n${idx + 2}`;
    ids.set(n.id, cid);
    const x = 60 + counts[n.tier] * 220;
    counts[n.tier] += 1;
    const fill = n.health === "critical" ? "#f7e0d6" : n.health === "warn" ? "#f6ecd0" : "#ebe6da";
    cells.push(
      `<mxCell id="${cid}" value="${n.label} [${n.tier.toUpperCase()}]" style="rounded=1;fillColor=${fill};" vertex="1" parent="1"><mxGeometry x="${x}" y="${tierY[n.tier]}" width="170" height="54" as="geometry"/></mxCell>`,
    );
  });
  model.links.forEach((lk, idx) => {
    const s = ids.get(lk.source);
    const t = ids.get(lk.target);
    if (!s || !t) return;
    const stroke = lk.health === "critical" ? "#9d3413" : lk.health === "warn" ? "#b07400" : "#5a5446";
    cells.push(
      `<mxCell id="e${idx + 100}" value="${lk.label}" style="endArrow=none;strokeColor=${stroke};strokeWidth=2;" edge="1" parent="1" source="${s}" target="${t}"><mxGeometry relative="1" as="geometry"/></mxCell>`,
    );
  });
  return `<?xml version="1.0" encoding="UTF-8"?><mxfile host="seralis"><diagram name="${model.id}"><mxGraphModel><root>${cells.join("")}</root></mxGraphModel></diagram></mxfile>`;
}
