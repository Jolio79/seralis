import { AlertTriangle, Download, FileCheck2, ShieldCheck, Terminal } from "lucide-react";
import { useMemo, useState } from "react";
import { DemoPlayerBar } from "../../components/DemoPlayerBar";
import { ExpandablePanel } from "../../components/ExpandablePanel";
import { KpiCard } from "../../components/UiPrimitives";
import { useDemoTimeline } from "../../hooks/useDemoTimeline";
import { TelemetryDriftChart } from "./TelemetryDriftChart";
import {
  ANTI_LOCKIN_PROFILES,
  buildSampleOpenMetrics,
  computeDriftForecast,
  parseOpticalCliClient,
  SAMPLE_CISCO_CLI,
  SAMPLE_DRIFT_SERIES,
  SAMPLE_HUAWEI_CLI,
  SAMPLE_INCIDENTS,
} from "./telemetryEngine";

export function TelemetryScreen() {
  const [selectedDriftId, setSelectedDriftId] = useState<string>(SAMPLE_DRIFT_SERIES[0].id);
  const [cliText, setCliText] = useState<string>(SAMPLE_CISCO_CLI);
  const [slaNotice, setSlaNotice] = useState<string | null>(null);
  const [agentCmd, setAgentCmd] = useState<string>("show interfaces transceiver detail");
  const rulDemo = useDemoTimeline({ durationSec: 8, loop: true });

  const agentVerdict = useMemo(() => {
    const c = agentCmd.trim();
    if (!c) return { ok: false, msg: "[SG-04] Empty command refused." };
    if (/[;&|`$]|\$\(/.test(c)) {
      return { ok: false, msg: "[SG-04] BLOCKED: shell metacharacters are not allowed." };
    }
    if (/(?:^|\s)(?:configure|conf\b|config\b|set\b|delete\b|write\b|reload\b|reboot\b|commit\b|system-view\b|undo\b|shutdown\b)/i.test(c)) {
      return { ok: false, msg: `[SG-04] BLOCKED: write or reboot command ("${c}").` };
    }
    if (!/^(?:show |display |radio show |radio pm |get )/i.test(c)) {
      return { ok: false, msg: "[SG-04] BLOCKED: not on the read-only list (show/display/radio show)." };
    }
    return { ok: true, msg: `[SG-04] ALLOWED (read-only): ready to run, logged in the SHA-256 chain.` };
  }, [agentCmd]);

  const forecasts = useMemo(() => SAMPLE_DRIFT_SERIES.map(computeDriftForecast), []);
  const activeForecast = useMemo(
    () => forecasts.find((f) => f.series.id === selectedDriftId) ?? forecasts[0],
    [forecasts, selectedDriftId],
  );
  const parsedPorts = useMemo(() => parseOpticalCliClient(cliText), [cliText]);

  const handleDownloadOpenMetrics = () => {
    const blob = new Blob([buildSampleOpenMetrics()], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "seralis_telemetry_openmetrics.prom";
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSlaPdfInfo = () => {
    setSlaNotice(
      "Create the signed SLA evidence report on your computer with " +
        "`seralis sla-pdf batch.json --pdf-out sla_evidence.pdf` or POST /api/v1/telemetry/sla-pdf.",
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-field p-4">
        <div>
          <h2 className="text-base font-bold">
            One view across optical, radio, satellite and core
          </h2>
          <p className="text-xs text-soft">
            Sample data: fibre optics (SFF-8472), microwave (RFC 8561), satellite (DVB-S2X) and core routers.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleDownloadOpenMetrics}
            className="inline-flex items-center gap-1.5 rounded-md border border-line-strong px-3 py-1.5 text-xs font-semibold text-ink hover:bg-raised"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export OpenMetrics (.prom)
          </button>
          <button
            type="button"
            onClick={handleSlaPdfInfo}
            className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-raised px-3 py-1.5 text-xs font-semibold text-ok hover:bg-accent/10"
          >
            <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
            Signed SLA evidence (PDF)
          </button>
        </div>
      </div>

      {slaNotice ? (
        <p
          role="status"
          className="rounded-md border border-line-strong bg-raised px-3 py-2 font-mono text-xs text-body"
        >
          {slaNotice}
        </p>
      ) : null}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          label="Physical health"
          value="40.0 / 100"
          subtitle="Fibre · microwave · satellite · core"
          tone="danger"
        />
        <KpiCard
          label="Root incidents"
          value={SAMPLE_INCIDENTS.length}
          subtitle="4 secondary core alarms merged"
          tone="accent"
        />
        <KpiCard
          label="Next predicted failure"
          value={`Day ${Math.min(...forecasts.map((f) => f.daysToFailure))}`}
          subtitle={`${forecasts.length} silent drifts detected`}
          tone="danger"
        />
        <KpiCard
          label="SLA verdict (30 days)"
          value="99.8414%"
          subtitle="Target 99.90% · +25.3 min (credit due)"
          tone="danger"
        />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="space-y-3 rounded-xl border border-line bg-field p-4">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-alert" aria-hidden="true" />
            <h3 className="text-sm font-semibold">Root cause across layers</h3>
          </div>
          {SAMPLE_INCIDENTS.map((inc) => (
            <div
              key={inc.id}
              className="space-y-1.5 rounded-lg border border-line p-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-bold text-alert">
                  {inc.id} · {inc.rootLayer}
                </span>
                <span className="rounded-md bg-raised px-2 py-0.5 font-mono text-2xs font-bold text-body">
                  Confidence {inc.confidencePct}% · {inc.suppressedCount} alarm(s) grouped
                </span>
              </div>
              <p className="font-medium">{inc.rootCause}</p>
              <p className="text-soft">
                <strong>Effects on the core:</strong> {inc.downstreamEffects.join(" · ")}
              </p>
              <p className="text-ok">
                <strong>Field action:</strong> {inc.action}
              </p>
            </div>
          ))}
        </div>

        <ExpandablePanel
          title="Silent degradation forecast"
          testId="telemetry-rul-viewport"
          headerRight={
            <div className="flex flex-wrap gap-1">
              {forecasts.map((f) => (
                <button
                  key={f.series.id}
                  type="button"
                  onClick={() => setSelectedDriftId(f.series.id)}
                  className={`rounded px-2 py-1 text-xs font-semibold ${
                    selectedDriftId === f.series.id
                      ? "seralis-signal-pill"
                      : "border border-line text-body"
                  }`}
                >
                  {f.series.layer} (day {f.daysToFailure})
                </button>
              ))}
            </div>
          }
        >
          {(isExpanded) => (
            <div>
              <DemoPlayerBar
                playing={rulDemo.playing}
                progress={rulDemo.progress}
                speed={rulDemo.speed}
                scenarios={[{ id: "rul", label: "30 days towards a laser failure" }]}
                activeScenario="rul"
                statusLabel={
                  rulDemo.progress >= 0.85
                    ? "CRITICAL THRESHOLD REACHED · OSPF, BGP and IPsec affected"
                    : `Day ${Math.round(rulDemo.progress * activeForecast.daysToFailure)} · Drift of ${activeForecast.series.metricName}`
                }
                testIdPrefix="rul-demo"
                onTogglePlay={rulDemo.togglePlay}
                onReset={rulDemo.reset}
                onSpeedChange={rulDemo.setSpeed}
                onSeek={rulDemo.seek}
                onScenarioChange={() => undefined}
              />
              <TelemetryDriftChart
                forecast={activeForecast}
                expanded={isExpanded}
                timeProgress={rulDemo.playing || rulDemo.progress > 0 ? rulDemo.progress : 0}
              />
            </div>
          )}
        </ExpandablePanel>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="space-y-3 rounded-xl border border-line bg-field p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-soft" aria-hidden="true" />
              <h3 className="text-sm font-semibold">Read optical levels from CLI output</h3>
            </div>
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => setCliText(SAMPLE_CISCO_CLI)}
                className="rounded-md border border-line px-2 py-1 text-xs font-medium hover:bg-raised"
              >
                Cisco sample
              </button>
              <button
                type="button"
                onClick={() => setCliText(SAMPLE_HUAWEI_CLI)}
                className="rounded-md border border-line px-2 py-1 text-xs font-medium hover:bg-raised"
              >
                Huawei sample
              </button>
            </div>
          </div>
          <textarea
            aria-label="Raw optical CLI output, Cisco or Huawei"
            rows={4}
            value={cliText}
            onChange={(e) => setCliText(e.target.value)}
            className="w-full rounded-md border border-line bg-field p-2.5 font-mono text-xs text-ok"
          />
          <div className="space-y-1.5" data-testid="optical-dom-parsed-list">
            {parsedPorts.map((p) => (
              <div
                key={p.port}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-2 text-xs"
              >
                <span className="font-mono font-bold">
                  {p.port} · Rx {p.rxDbm} dBm · Bias {p.biasMa} mA · {p.tempC}°C
                </span>
                <span
                  className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                    p.status === "CRITICAL"
                      ? "bg-alert/15 text-alert"
                      : p.status === "WARNING"
                        ? "bg-warn/15 text-warn"
                        : "bg-raised text-ok"
                  }`}
                >
                  {p.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto rounded-xl border border-line bg-field p-4">
          <h3 className="mb-2 text-sm font-semibold">
            Where each vendor exposes the data (gNMI · SNMPv3 · read-only CLI)
          </h3>
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-line bg-field uppercase text-soft">
              <tr>
                <th className="px-2.5 py-2">Vendor</th>
                <th className="px-2.5 py-2">OID SNMPv3 / gNMI</th>
                <th className="px-2.5 py-2">Read-only CLI</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {ANTI_LOCKIN_PROFILES.map((pr) => (
                <tr key={pr.id}>
                  <td className="px-2.5 py-2 font-medium">
                    {pr.vendor}
                    <div className="text-2xs text-soft">
                      {pr.platform}
                    </div>
                  </td>
                  <td className="px-2.5 py-2 font-mono text-2xs text-body">
                    {pr.snmpOid}
                  </td>
                  <td className="px-2.5 py-2 font-mono text-2xs text-body">
                    {pr.cliCmd}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="space-y-3 rounded-xl border border-line bg-field p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-soft" aria-hidden="true" />
            <h3 className="text-sm font-semibold">
              Read-only guard: try a command (SG-04)
            </h3>
          </div>
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => setAgentCmd("show interfaces transceiver detail")}
              className="rounded-md border border-line px-2 py-1 text-xs font-medium hover:bg-raised"
            >
              Try a read (show)
            </button>
            <button
              type="button"
              data-testid="agent-test-write-btn"
              onClick={() => setAgentCmd("configure terminal")}
              className="rounded-md border border-alert/40 bg-alert/10 px-2 py-1 text-xs font-semibold text-alert"
            >
              Try a write (configure)
            </button>
          </div>
        </div>
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <input
            type="text"
            aria-label="CLI command to check against SG-04"
            value={agentCmd}
            onChange={(e) => setAgentCmd(e.target.value)}
            className="flex-1 rounded-md border border-line bg-field px-3 py-1.5 font-mono text-xs text-ink"
          />
          <span
            role="status"
            data-testid="agent-sg04-verdict"
            className={`rounded-md px-3 py-1.5 font-mono text-xs font-semibold ${
              agentVerdict.ok
                ? "bg-raised text-ok"
                : "bg-alert/15 text-alert"
            }`}
          >
            {agentVerdict.msg}
          </span>
        </div>
      </div>
    </div>
  );
}
