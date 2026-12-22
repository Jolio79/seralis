export type TransportMode = "MPLS_LDP" | "SR_MPLS" | "SRV6";
export type PrtcClass = "PRTC_A" | "PRTC_B" | "E_PRTC";
export type TbcClass = "CLASS_A" | "CLASS_B" | "CLASS_C";
export type HoldoverOsc = "TCXO" | "OCXO" | "RUBIDIUM";
export type CoreGen = "4G_EPC" | "5G_SA_5GC" | "FIXED_BNG_FTTH";
export type DisasterScenario =
  | "PRIMARY_DC_OUTAGE"
  | "SUBSEA_CABLE_CUT"
  | "CORE_UPF_BNG_FAILURE"
  | "RANSOMWARE_CORE_LOCK";

export interface MplsOutput {
  requiredMtu: number;
  mtuOk: boolean;
  rtLeaks: number;
  score: number;
  verdict: "COMPLIANT" | "MODERATE_RISK" | "CRITICAL_ISOLATION_OR_MTU";
  findings: Array<{ code: string; severity: "CRITICAL" | "HIGH" | "MEDIUM"; title: string; detail: string }>;
}

export interface PtpOutput {
  prtcNs: number;
  cteNs: number;
  dteNs: number;
  asymNs: number;
  appNs: number;
  totalTeNs: number;
  marginNs: number;
  holdoverHours: number;
  verdict: "5G_TDD_PASS" | "MARGIN_TIGHT" | "5G_TDD_FAIL";
}

export interface CoreCgnatOutput {
  upfGbps: number;
  cpTps: number;
  redundancy: string;
  pubIps: number;
  slash24Count: number;
  ipv4MarketUsd: number;
  portsPerSub: number;
  statefulLogsTbYear: number;
  rfc7422LogsGbYear: number;
  siemSavingsUsdYear: number;
  tradeoffVerdict: string;
}

export interface IpamOutput {
  totalPrefixes: number;
  overlaps: string[];
  saturated: string[];
  ipv6Count: number;
  verdict: "CLEAN" | "SATURATION_WARNING" | "CONFLICT_CRITICAL";
}

export interface PcaOutput {
  simRtoMin: number;
  simRpoMin: number;
  rtoOk: boolean;
  rpoOk: boolean;
  lossUsd: number;
  verdict: "SLA_COMPLIANT" | "PARTIAL_BREACH" | "CRITICAL_BREACH";
  steps: string[];
}

const r2 = (v: number) => Math.round(v * 100) / 100;

export function computeMplsClient(
  mode: TransportMode,
  mtu: number,
  depth: number,
  tiLfa: boolean,
  hasRtLeak: boolean,
): MplsOutput {
  const overhead = mode === "SRV6" ? 48 + 16 * depth : 4 * depth + 4;
  const requiredMtu = 1500 + overhead;
  const mtuOk = mtu >= requiredMtu;
  const findings: MplsOutput["findings"] = [];
  if (!mtuOk) {
    findings.push({
      code: "SER-MPLS-001",
      severity: "HIGH",
      title: "Interface MTU too small for the MPLS/SRv6 stack",
      detail: `MTU ${mtu} B, required ${requiredMtu} B (${mode}, ${depth} labels/SID).`,
    });
  }
  if (hasRtLeak) {
    findings.push({
      code: "SER-MPLS-002",
      severity: "CRITICAL",
      title: "Route-target leak VRF_CORE_BANKING ↔ VRF_GUEST_ATM_EXT",
      detail: "RT 65100:99 imported into a critical VRF, which breaks L3VPN isolation.",
    });
  }
  if (!tiLfa) {
    findings.push({
      code: "SER-MPLS-004",
      severity: "MEDIUM",
      title: "TI-LFA / FRR (< 50 ms) disabled",
      detail: "IGP convergence alone takes over 300 ms, which VoIP and 5G TDD notice.",
    });
  }
  const rtLeaks = hasRtLeak ? 1 : 0;
  const score = Math.max(0, 100 - rtLeaks * 35 - (mtuOk ? 0 : 20) - (tiLfa ? 0 : 10));
  const verdict =
    rtLeaks > 0 || !mtuOk ? "CRITICAL_ISOLATION_OR_MTU" : findings.length > 0 ? "MODERATE_RISK" : "COMPLIANT";
  return { requiredMtu, mtuOk, rtLeaks, score, verdict, findings };
}

export function computePtpClient(
  prtc: PrtcClass,
  tbc: TbcClass,
  hops: number,
  synce: boolean,
  asymM: number,
  osc: HoldoverOsc,
): PtpOutput {
  const prtcNs = prtc === "PRTC_A" ? 100 : prtc === "PRTC_B" ? 40 : 30;
  const [cteHop, dteHop] = tbc === "CLASS_A" ? [50, 28] : tbc === "CLASS_B" ? [20, 18] : [10, 10];
  const cteNs = hops * cteHop;
  const dteNs = Math.sqrt(hops) * dteHop * (synce ? 1 : 2.8);
  const asymNs = asymM * 2.45;
  const appNs = 150;
  const totalTeNs = prtcNs + cteNs + dteNs + asymNs + appNs;
  const marginNs = 1500 - totalTeNs;
  const drift = osc === "TCXO" ? 900 : osc === "OCXO" ? 95 : 8;
  const verdict = marginNs < 0 ? "5G_TDD_FAIL" : marginNs < 200 ? "MARGIN_TIGHT" : "5G_TDD_PASS";
  return {
    prtcNs,
    cteNs: r2(cteNs),
    dteNs: r2(dteNs),
    asymNs: r2(asymNs),
    appNs,
    totalTeNs: r2(totalTeNs),
    marginNs: r2(marginNs),
    holdoverHours: r2(Math.max(0, marginNs / drift)),
    verdict,
  };
}

export function computeCoreCgnatClient(
  coreType: CoreGen,
  subs: number,
  mbpsPerSub: number,
  ratio: 16 | 32 | 64 | 128,
  retentionMo: number,
): CoreCgnatOutput {
  const upfGbps = ((subs * mbpsPerSub) / 1000) * 1.35;
  const cpTps = ((subs * 12) / 3600) * 1.4;
  const pubIps = Math.max(4, Math.ceil(subs / ratio));
  const slash24Count = Math.max(1, Math.ceil(pubIps / 254));
  const portsPerSub = Math.floor(64512 / ratio);
  const statefulTb = (((subs * 63) / (1024 * 1024)) * 30.4 * retentionMo) / 1024;
  const rfc7422Gb = Math.max(1.5, statefulTb * 1024 * 0.008);
  const siemSavings = Math.max(0, (statefulTb - rfc7422Gb / 1024) * 220);
  return {
    upfGbps: r2(upfGbps),
    cpTps: Math.round(cpTps),
    redundancy:
      subs >= 100000
        ? `Active-active geo-redundancy (2× DC + N+1 ${coreType})`
        : `Cluster N+1 Local (${coreType})`,
    pubIps,
    slash24Count,
    ipv4MarketUsd: slash24Count * 9200,
    portsPerSub,
    statefulLogsTbYear: r2(statefulTb),
    rfc7422LogsGbYear: r2(rfc7422Gb),
    siemSavingsUsdYear: Math.round(siemSavings),
    tradeoffVerdict:
      ratio <= 32
        ? `RFC 7422 RECOMMENDED: 1:${ratio} (${portsPerSub} ports per user) works for games, VPN and banking, with 99% fewer logs.`
        : `USE PBA: 1:${ratio} (${portsPerSub} ports per user) is too tight for fixed RFC 7422. Use dynamic PBA and IPv6 dual stack.`,
  };
}

export const SAMPLE_IPAM_TABLE = `Core-Loopbacks,10.10.0.0/24,228,CORE
Branch-Overlap-Bug,10.10.0.128/25,40,CORE
CGNAT-Pool-A,198.51.100.0/24,230,INET
IPv6-Subscribers,2001:db8:10::/48,512,INET`;

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

export function auditIpamCsvClient(csvText: string): IpamOutput {
  const rows = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((line) => {
      const [name, cidr, used, vrf] = line.split(",").map((s) => s.trim());
      return { name: name || "Subnet", cidr: cidr || "", used: Number(used) || 0, vrf: vrf || "GLOBAL" };
    })
    .filter((r) => r.cidr.includes("/"));

  const v4Parsed: Array<{ name: string; cidr: string; vrf: string; start: number; end: number; used: number }> = [];
  const overlaps: string[] = [];
  const saturated: string[] = [];
  let ipv6Count = 0;

  for (const r of rows) {
    if (r.cidr.includes(":")) {
      ipv6Count++;
      continue;
    }
    const [ip, plenStr] = r.cidr.split("/");
    const plen = Number(plenStr);
    if (!ip || Number.isNaN(plen) || plen < 8 || plen > 32) continue;
    const mask = plen === 0 ? 0 : (~0 << (32 - plen)) >>> 0;
    const start = (ipv4ToInt(ip) & mask) >>> 0;
    const size = 2 ** (32 - plen);
    const end = (start + size - 1) >>> 0;
    const usable = Math.max(1, size - (plen < 31 ? 2 : 0));
    const pct = (r.used / usable) * 100;
    if (pct >= 85) saturated.push(`${r.name} (${r.cidr}) : ${r2(pct)}% used (${r.used}/${usable})`);
    v4Parsed.push({ name: r.name, cidr: r.cidr, vrf: r.vrf, start, end, used: r.used });
  }

  for (let i = 0; i < v4Parsed.length; i++) {
    for (let j = i + 1; j < v4Parsed.length; j++) {
      const a = v4Parsed[i];
      const b = v4Parsed[j];
      if (a.vrf === b.vrf && a.start <= b.end && b.start <= a.end) {
        overlaps.push(`[${a.vrf}] ${a.name} (${a.cidr}) overlaps ${b.name} (${b.cidr})`);
      }
    }
  }
  const verdict = overlaps.length > 0 ? "CONFLICT_CRITICAL" : saturated.length > 0 ? "SATURATION_WARNING" : "CLEAN";
  return { totalPrefixes: rows.length, overlaps, saturated, ipv6Count, verdict };
}

export function simulatePcaClient(
  scenario: DisasterScenario,
  targetRto: number,
  targetRpo: number,
  geoDc: boolean,
  autoBgp: boolean,
  offlineBackups: boolean,
  hourlyCostUsd: number,
): PcaOutput {
  let rto =
    scenario === "PRIMARY_DC_OUTAGE"
      ? geoDc
        ? 22
        : 240
      : scenario === "SUBSEA_CABLE_CUT"
        ? autoBgp
          ? 8
          : 95
        : scenario === "CORE_UPF_BNG_FAILURE"
          ? geoDc
            ? 15
            : 130
          : offlineBackups
            ? 90
            : 720;
  if (!autoBgp && scenario === "PRIMARY_DC_OUTAGE") rto += 35;
  const rpo =
    scenario === "PRIMARY_DC_OUTAGE"
      ? geoDc
        ? 2
        : 60
      : scenario === "SUBSEA_CABLE_CUT"
        ? 0
        : scenario === "CORE_UPF_BNG_FAILURE"
          ? geoDc
            ? 1
            : 15
          : offlineBackups
            ? 15
            : 1440;
  const rtoOk = rto <= targetRto;
  const rpoOk = rpo <= targetRpo;
  return {
    simRtoMin: rto,
    simRpoMin: rpo,
    rtoOk,
    rpoOk,
    lossUsd: Math.round((rto / 60) * hourlyCostUsd),
    verdict: rtoOk && rpoOk ? "SLA_COMPLIANT" : rtoOk || rpoOk ? "PARTIAL_BREACH" : "CRITICAL_BREACH",
    steps: [
      "1. Move BGP and TI-LFA to the backup site and check RPKI ROV.",
      "2. Check PTP/SyncE timing and CGNAT/UPF capacity at the backup site.",
      "3. Check the offline immutable backups before you reopen all traffic.",
    ],
  };
}
