import { AlertTriangle, CheckCircle2, Database, Flame, Server, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { KpiCard } from "../../components/UiPrimitives";
import {
  auditIpamCsvClient,
  computeCoreCgnatClient,
  SAMPLE_IPAM_TABLE,
  simulatePcaClient,
  type CoreGen,
  type DisasterScenario,
} from "./coreNetEngine";

export function CoreCgnatIpamPanel() {
  const [coreType, setCoreType] = useState<CoreGen>("5G_SA_5GC");
  const [subs, setSubs] = useState(120000);
  const [mbpsPerSub, setMbpsPerSub] = useState(0.85);
  const [ratio, setRatio] = useState<16 | 32 | 64 | 128>(32);
  const [retentionMo, setRetentionMo] = useState(12);
  const [ipamCsv, setIpamCsv] = useState(SAMPLE_IPAM_TABLE);

  const core = useMemo(
    () => computeCoreCgnatClient(coreType, subs, mbpsPerSub, ratio, retentionMo),
    [coreType, subs, mbpsPerSub, ratio, retentionMo],
  );
  const ipam = useMemo(() => auditIpamCsvClient(ipamCsv), [ipamCsv]);

  return (
    <div className="space-y-5" data-testid="core-cgnat-ipam-panel">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          label={`Data plane (${coreType})`}
          value={`${core.upfGbps} Gbps`}
          subtitle={`Signalling ${core.cpTps} tx/s · ${core.redundancy}`}
          tone="accent"
        />
        <KpiCard
          label={`CGNAT pool (1:${ratio})`}
          value={`${core.slash24Count}× /24`}
          subtitle={`${core.pubIps} IPv4 (${core.portsPerSub} ports per user) · ~$${core.ipv4MarketUsd.toLocaleString("en-US")}`}
        />
        <KpiCard
          label="SIEM saving (RFC 7422)"
          value={`$${core.siemSavingsUsdYear.toLocaleString("en-US")}/year`}
          subtitle={`Stateful ${core.statefulLogsTbYear} TB → RFC 7422 ${core.rfc7422LogsGbYear} GB`}
          tone="success"
        />
        <KpiCard
          label="Address plan check"
          value={ipam.verdict}
          subtitle={`${ipam.overlaps.length} overlap · ${ipam.saturated.length} full · ${ipam.ipv6Count} IPv6`}
          tone={ipam.verdict === "CLEAN" ? "success" : "danger"}
        />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="seralis-card space-y-3 p-4">
          <h3 className="inline-flex items-center gap-1.5 text-sm font-semibold">
            <Server className="h-4 w-4 text-soft" aria-hidden="true" />
            5GC / EPC / BNG and CGNAT sizing (RFC 7422)
          </h3>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <label className="space-y-1">
              <span className="block font-medium">Core type</span>
              <select value={coreType} onChange={(e) => setCoreType(e.target.value as CoreGen)} className="w-full rounded-md border border-line bg-field px-2 py-1.5">
                <option value="5G_SA_5GC">5G SA Core (AMF/SMF/UPF)</option>
                <option value="4G_EPC">4G EPC (MME/SGW/PGW)</option>
                <option value="FIXED_BNG_FTTH">Fixed BNG / FTTH</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="block font-medium">Active subscribers</span>
              <input type="number" step={5000} value={subs} onChange={(e) => setSubs(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
            </label>
            <label className="space-y-1">
              <span className="block font-medium">Busy hour (Mbps per user)</span>
              <input type="number" step={0.1} value={mbpsPerSub} onChange={(e) => setMbpsPerSub(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
            </label>
            <label className="space-y-1">
              <span className="block font-medium">CGNAT sharing ratio</span>
              <select value={ratio} onChange={(e) => setRatio(Number(e.target.value) as 16 | 32 | 64 | 128)} className="w-full rounded-md border border-line bg-field px-2 py-1.5">
                <option value={16}>1:16 (4,032 ports per user)</option>
                <option value={32}>1:32 (2,016 ports per user, RFC 7422)</option>
                <option value={64}>1:64 (1,008 ports per user, PBA)</option>
                <option value={128}>1:128 (504 ports per user, tight)</option>
              </select>
            </label>
            <label className="col-span-2 space-y-1">
              <span className="block font-medium">NAT log retention (months)</span>
              <input type="number" min={1} max={36} value={retentionMo} onChange={(e) => setRetentionMo(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
            </label>
          </div>
          <p className="rounded-md bg-raised p-2.5 text-xs text-ok">
            {core.tradeoffVerdict}
          </p>
        </div>

        <div className="seralis-card space-y-3 p-4">
          <h3 className="inline-flex items-center gap-1.5 text-sm font-semibold">
            <Database className="h-4 w-4 text-soft" aria-hidden="true" />
            Address plan check (overlaps, and pools over 85% full)
          </h3>
          <label className="block text-xs">
            <span className="sr-only">Address plan CSV</span>
            <textarea
              aria-label="Address plan CSV (name,CIDR,used,VRF)"
              rows={4}
              value={ipamCsv}
              onChange={(e) => setIpamCsv(e.target.value)}
              className="w-full rounded-md border border-line bg-field p-2 font-mono text-2xs"
            />
          </label>
          <div className="space-y-1.5 text-xs">
            {ipam.overlaps.map((o) => (
              <p key={o} className="flex items-start gap-1.5 text-alert">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{o}</span>
              </p>
            ))}
            {ipam.saturated.map((s) => (
              <p key={s} className="flex items-start gap-1.5 text-warn">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{s}</span>
              </p>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export function PcaPraSimPanel() {
  const [scenario, setScenario] = useState<DisasterScenario>("PRIMARY_DC_OUTAGE");
  const [targetRto, setTargetRto] = useState(30);
  const [targetRpo, setTargetRpo] = useState(5);
  const [geoDc, setGeoDc] = useState(true);
  const [autoBgp, setAutoBgp] = useState(true);
  const [offlineBackups, setOfflineBackups] = useState(true);
  const [hourlyCost, setHourlyCost] = useState(18500);

  const pca = useMemo(
    () => simulatePcaClient(scenario, targetRto, targetRpo, geoDc, autoBgp, offlineBackups, hourlyCost),
    [scenario, targetRto, targetRpo, geoDc, autoBgp, offlineBackups, hourlyCost],
  );

  return (
    <div className="space-y-4" data-testid="core-pca-panel">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard label="Simulated RTO" value={`${pca.simRtoMin} min`} subtitle={`Target: ≤ ${targetRto} min`} tone={pca.rtoOk ? "success" : "danger"} />
        <KpiCard label="Simulated RPO" value={`${pca.simRpoMin} min`} subtitle={`Target: ≤ ${targetRpo} min`} tone={pca.rpoOk ? "success" : "danger"} />
        <KpiCard label="Estimated cost" value={`$${pca.lossUsd.toLocaleString("en-US")}`} subtitle={`Downtime: $${hourlyCost.toLocaleString("en-US")}/h`} tone="accent" />
        <KpiCard label="Continuity verdict" value={pca.verdict} subtitle="ISO 22301 business continuity" tone={pca.verdict === "SLA_COMPLIANT" ? "success" : "danger"} />
      </div>

      <div className="seralis-card space-y-4 p-4">
        <h3 className="inline-flex items-center gap-1.5 text-sm font-semibold">
          <Flame className="h-4 w-4 text-warn" aria-hidden="true" />
          Disaster recovery simulator
        </h3>
        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          <label className="col-span-2 space-y-1">
            <span className="block font-medium">Disaster scenario</span>
            <select aria-label="Disaster scenario" value={scenario} onChange={(e) => setScenario(e.target.value as DisasterScenario)} className="w-full rounded-md border border-line bg-field px-2 py-1.5">
              <option value="PRIMARY_DC_OUTAGE">Primary data centre lost</option>
              <option value="SUBSEA_CABLE_CUT">Subsea cable cut / BGP transit lost</option>
              <option value="CORE_UPF_BNG_FAILURE">5G core UPF / BNG failure</option>
              <option value="RANSOMWARE_CORE_LOCK">Ransomware on core systems</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="block font-medium">SLA RTO (min) / RPO</span>
            <div className="flex gap-1.5">
              <input type="number" aria-label="Target RTO, minutes" value={targetRto} onChange={(e) => setTargetRto(Number(e.target.value))} className="w-1/2 rounded-md border border-line bg-transparent px-2 py-1.5" />
              <input type="number" aria-label="Target RPO, minutes" value={targetRpo} onChange={(e) => setTargetRpo(Number(e.target.value))} className="w-1/2 rounded-md border border-line bg-transparent px-2 py-1.5" />
            </div>
          </label>
          <label className="space-y-1">
            <span className="block font-medium">Downtime cost ($/h)</span>
            <input type="number" step={1000} value={hourlyCost} onChange={(e) => setHourlyCost(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
          </label>
        </div>
        <div className="flex flex-wrap gap-4 text-xs">
          <label className="inline-flex items-center gap-1.5 font-medium">
            <input type="checkbox" checked={geoDc} onChange={(e) => setGeoDc(e.target.checked)} />
            Geo-redundant data centre active
          </label>
          <label className="inline-flex items-center gap-1.5 font-medium">
            <input type="checkbox" checked={autoBgp} onChange={(e) => setAutoBgp(e.target.checked)} />
            Automatic BGP failover
          </label>
          <label className="inline-flex items-center gap-1.5 font-medium">
            <input type="checkbox" checked={offlineBackups} onChange={(e) => setOfflineBackups(e.target.checked)} />
            Offline immutable backups
          </label>
        </div>
        <ul className="space-y-1 rounded-lg bg-raised p-3 text-xs">
          {pca.steps.map((s) => (
            <li key={s} className="flex items-start gap-1.5">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-soft" />
              <span>{s}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
