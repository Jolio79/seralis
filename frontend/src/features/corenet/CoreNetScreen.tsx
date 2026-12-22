import { Clock, Flame, Layers, Server, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { KpiCard } from "../../components/UiPrimitives";
import { CoreCgnatIpamPanel, PcaPraSimPanel } from "./CoreCgnatPcaPanels";
import {
  computeMplsClient,
  computePtpClient,
  type HoldoverOsc,
  type PrtcClass,
  type TbcClass,
  type TransportMode,
} from "./coreNetEngine";

type CoreTab = "mpls_ptp" | "cgnat_ipam" | "pca";

export function CoreNetScreen() {
  const [tab, setTab] = useState<CoreTab>("mpls_ptp");
  const [mode, setMode] = useState<TransportMode>("SR_MPLS");
  const [mtu, setMtu] = useState(1526);
  const [depth, setDepth] = useState(5);
  const [tiLfa, setTiLfa] = useState(true);
  const [hasLeak, setHasLeak] = useState(true);

  const [prtc, setPrtc] = useState<PrtcClass>("PRTC_B");
  const [tbc, setTbc] = useState<TbcClass>("CLASS_B");
  const [hops, setHops] = useState(10);
  const [synce, setSynce] = useState(true);
  const [asymM, setAsymM] = useState(35);
  const [osc, setOsc] = useState<HoldoverOsc>("OCXO");

  const mpls = useMemo(() => computeMplsClient(mode, mtu, depth, tiLfa, hasLeak), [mode, mtu, depth, tiLfa, hasLeak]);
  const ptp = useMemo(() => computePtpClient(prtc, tbc, hops, synce, asymM, osc), [prtc, tbc, hops, synce, asymM, osc]);

  const pct = (v: number) => `${Math.min(100, Math.max(2, (v / 1500) * 100))}%`;

  return (
    <div className="space-y-5" data-testid="corenet-screen">
      <div className="seralis-panel flex flex-wrap items-center justify-between gap-3 rounded-xl p-5">
        <div>
          <h2 className="text-base font-bold">
            Transport, timing, addressing and disaster recovery
          </h2>
          <p className="text-xs text-soft">
            ITU-T G.8271.1 (±1.5 µs for 5G TDD) · RFC 7422 CGNAT · VRF isolation · DORA / ISO 22301.
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Core network views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "mpls_ptp"}
            onClick={() => setTab("mpls_ptp")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${
              tab === "mpls_ptp" ? "seralis-signal-pill" : "text-soft hover:bg-raised"
            }`}
          >
            <Clock className="h-3.5 w-3.5" aria-hidden="true" />
            Transport &amp; timing
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "cgnat_ipam"}
            onClick={() => setTab("cgnat_ipam")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${
              tab === "cgnat_ipam" ? "seralis-signal-pill" : "text-soft hover:bg-raised"
            }`}
          >
            <Server className="h-3.5 w-3.5" aria-hidden="true" />
            Sizing &amp; address plan
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "pca"}
            onClick={() => setTab("pca")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${
              tab === "pca" ? "seralis-signal-pill" : "text-soft hover:bg-raised"
            }`}
          >
            <Flame className="h-3.5 w-3.5" aria-hidden="true" />
            Disaster recovery
          </button>
        </div>
      </div>

      {tab === "cgnat_ipam" ? (
        <CoreCgnatIpamPanel />
      ) : tab === "pca" ? (
        <PcaPraSimPanel />
      ) : (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <KpiCard
              label="PTP time error max|TE|"
              value={`${ptp.totalTeNs} ns`}
              subtitle={`5G TDD limit 1,500 ns · Margin ${ptp.marginNs} ns (${ptp.verdict})`}
              tone={ptp.verdict === "5G_TDD_PASS" ? "success" : "danger"}
            />
            <KpiCard
              label={`Holdover GNSS (${osc})`}
              value={`${ptp.holdoverHours} h`}
              subtitle={`${prtc} + ${hops}× T-BC ${tbc} (${synce ? "SyncE ON" : "SyncE OFF"})`}
            />
            <KpiCard
              label={`Transport score ${mode}`}
              value={`${mpls.score}/100`}
              subtitle={`Required MTU ${mpls.requiredMtu} B (${mpls.mtuOk ? "OK" : "TOO SMALL"})`}
              tone={mpls.verdict === "COMPLIANT" ? "success" : "danger"}
            />
            <KpiCard
              label="VRF isolation"
              value={mpls.rtLeaks > 0 ? `${mpls.rtLeaks} RT LEAK` : "ISOLATED"}
              subtitle={`Verdict: ${mpls.verdict}`}
              tone={mpls.rtLeaks > 0 ? "danger" : "success"}
            />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div className="seralis-card space-y-3 p-4">
              <h3 className="inline-flex items-center gap-1.5 text-sm font-semibold">
                <Clock className="h-4 w-4 text-soft" aria-hidden="true" />
                5G TDD timing budget (ITU-T G.8271.1: ±1,500 ns)
              </h3>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <label className="space-y-1">
                  <span className="block font-medium">PRTC source</span>
                  <select value={prtc} onChange={(e) => setPrtc(e.target.value as PrtcClass)} className="w-full rounded-md border border-line bg-field px-2 py-1.5">
                    <option value="PRTC_A">PRTC-A (±100 ns)</option>
                    <option value="PRTC_B">PRTC-B (±40 ns)</option>
                    <option value="E_PRTC">ePRTC (±30 ns)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="block font-medium">T-BC class (G.8273.2)</span>
                  <select value={tbc} onChange={(e) => setTbc(e.target.value as TbcClass)} className="w-full rounded-md border border-line bg-field px-2 py-1.5">
                    <option value="CLASS_A">Class A (cTE ±50 ns)</option>
                    <option value="CLASS_B">Class B (cTE ±20 ns)</option>
                    <option value="CLASS_C">Class C 5G Fronthaul (±10 ns)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="block font-medium">T-BC hops (1–30)</span>
                  <input type="number" min={1} max={30} value={hops} onChange={(e) => setHops(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
                </label>
                <label className="space-y-1">
                  <span className="block font-medium">Fibre asymmetry (m)</span>
                  <input type="number" min={0} max={500} value={asymM} onChange={(e) => setAsymM(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
                </label>
                <label className="space-y-1">
                  <span className="block font-medium">Holdover oscillator</span>
                  <select value={osc} onChange={(e) => setOsc(e.target.value as HoldoverOsc)} className="w-full rounded-md border border-line bg-field px-2 py-1.5">
                    <option value="TCXO">TCXO (900 ns/h)</option>
                    <option value="OCXO">OCXO (95 ns/h)</option>
                    <option value="RUBIDIUM">Rubidium (8 ns/h)</option>
                  </select>
                </label>
                <label className="flex items-end gap-1.5 pb-1.5 font-medium">
                  <input type="checkbox" checked={synce} onChange={(e) => setSynce(e.target.checked)} />
                  SyncE (G.8262) active
                </label>
              </div>
              <div className="space-y-1.5 pt-1" data-testid="ptp-budget-bar">
                <div className="flex h-4 w-full overflow-hidden rounded-full bg-raised">
                  <div className="bg-ink" style={{ width: pct(ptp.prtcNs) }} title={`PRTC ${ptp.prtcNs} ns`} />
                  <div className="bg-accent" style={{ width: pct(ptp.cteNs) }} title={`T-BC cTE ${ptp.cteNs} ns`} />
                  <div className="bg-warn" style={{ width: pct(ptp.dteNs + ptp.asymNs) }} title={`dTE + Asym ${(ptp.dteNs + ptp.asymNs).toFixed(2)} ns`} />
                  <div className="bg-alert" style={{ width: pct(ptp.appNs) }} title={`End-App ${ptp.appNs} ns`} />
                </div>
                <p className="font-mono text-2xs text-soft">
                  PRTC {ptp.prtcNs}ns · cTE {ptp.cteNs}ns · dTE {ptp.dteNs}ns · Asym {ptp.asymNs}ns · App {ptp.appNs}ns = {ptp.totalTeNs} / 1,500 ns
                </p>
              </div>
            </div>

            <div className="seralis-card space-y-3 p-4">
              <h3 className="inline-flex items-center gap-1.5 text-sm font-semibold">
                <Layers className="h-4 w-4 text-warn" aria-hidden="true" />
                MPLS / SR-MPLS / SRv6 transport and VRF isolation
              </h3>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <label className="space-y-1">
                  <span className="block font-medium">Transport</span>
                  <select aria-label="MPLS transport" value={mode} onChange={(e) => setMode(e.target.value as TransportMode)} className="w-full rounded-md border border-line bg-field px-2 py-1.5">
                    <option value="MPLS_LDP">MPLS-LDP</option>
                    <option value="SR_MPLS">Segment Routing SR-MPLS</option>
                    <option value="SRV6">Segment Routing SRv6</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="block font-medium">Interface MTU (bytes)</span>
                  <input type="number" value={mtu} onChange={(e) => setMtu(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
                </label>
                <label className="space-y-1">
                  <span className="block font-medium">Label / SID stack depth</span>
                  <input type="number" min={1} max={12} value={depth} onChange={(e) => setDepth(Number(e.target.value))} className="w-full rounded-md border border-line bg-transparent px-2 py-1.5" />
                </label>
                <div className="flex flex-col justify-end gap-3 pb-1">
                  <label className="inline-flex min-h-6 items-center gap-2 font-medium">
                    <input type="checkbox" className="h-4 w-4" checked={tiLfa} onChange={(e) => setTiLfa(e.target.checked)} />
                    TI-LFA FRR (&lt; 50 ms)
                  </label>
                  <label className="inline-flex min-h-6 items-center gap-2 font-medium">
                    <input type="checkbox" className="h-4 w-4" checked={hasLeak} onChange={(e) => setHasLeak(e.target.checked)} />
                    Simulate a VRF leak
                  </label>
                </div>
              </div>
              <div className="space-y-1.5 text-xs">
                {mpls.findings.length === 0 ? (
                  <p className="rounded-md bg-raised p-2 text-ok">
                    No route-target leak, MTU large enough, TI-LFA protection active.
                  </p>
                ) : (
                  mpls.findings.map((f) => (
                    <div key={f.code} className="rounded-md border border-alert/40 bg-alert/10 p-2 text-alert">
                      <p className="inline-flex items-center gap-1 font-semibold">
                        <ShieldAlert className="h-3.5 w-3.5" />
                        [{f.code}] {f.title}
                      </p>
                      <p className="mt-0.5 text-2xs">{f.detail}</p>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
