import { Download, Laptop, ShieldAlert, Upload } from "lucide-react";
import { useMemo, useState } from "react";
import { ScoreArcGauge } from "../../components/ScoreArcGauge";
import {
  auditHostSnapshotClient,
  diffSnapshotsClient,
  generateRemediationPreview,
  PRESET_LINUX_EDGE,
  PRESET_WIN11_DEV,
  PRESET_WIN11_HARDENED,
  type CheckStatus,
  type HostSnapshot,
} from "./hostsecEngine";

const STATUS_STYLE: Record<CheckStatus, string> = {
  FAIL: "bg-alert/15 text-alert border-alert/40",
  WARN: "bg-warn/15 text-warn border-warn/40",
  SKIP_NEEDS_ADMIN: "bg-field text-body border-line-strong",
  PASS: "bg-raised text-ok border-ok/40",
};

export function HostSecScreen() {
  const [snapshot, setSnapshot] = useState<HostSnapshot>(PRESET_WIN11_DEV);
  const [filter, setFilter] = useState<"ALL" | CheckStatus>("ALL");
  const [importError, setImportError] = useState<string | null>(null);

  const report = useMemo(() => auditHostSnapshotClient(snapshot), [snapshot]);
  const drift = useMemo(
    () => diffSnapshotsClient(PRESET_WIN11_HARDENED, snapshot),
    [snapshot],
  );
  const scriptPreview = useMemo(() => generateRemediationPreview(report), [report]);
  const visibleFindings = useMemo(
    () => (filter === "ALL" ? report.findings : report.findings.filter((f) => f.status === filter)),
    [report.findings, filter],
  );

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text()) as HostSnapshot;
      if (!parsed.os_family || !Array.isArray(parsed.listening_ports)) {
        throw new Error("Not a valid host snapshot. Create one with `seralis host-audit --live --snapshot-out`.");
      }
      setSnapshot(parsed);
      setImportError(null);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : "Could not read the JSON file.");
    }
  };

  const handleDownloadScript = () => {
    const ext = report.os_family === "windows" ? "ps1" : "sh";
    const blob = new Blob([scriptPreview + "\n"], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `seralis_remediate_${report.hostname_masked}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <ScoreArcGauge
          label="Hardening Index (CIS + PQC)"
          score={report.hardening_index}
          subtitle={`${report.hostname_masked} · ${report.os_family.toUpperCase()}`}
        />

        <div className="seralis-panel rounded-xl p-5">
          <div className="text-2xs font-semibold uppercase tracking-wide text-soft">
            Network exposure
          </div>
          <div className="mt-1 text-2xl font-bold text-ink">
            {report.exposed_ports} exposed / {report.loopback_ports} local
          </div>
          <div className="mt-0.5 text-2xs text-soft">
            Tells 0.0.0.0 from 127.0.0.1
          </div>
        </div>

        <div className="rounded-xl border border-line bg-field p-4">
          <div className="text-2xs font-semibold uppercase tracking-wide text-soft">
            Findings
          </div>
          <div className="mt-1 text-2xl font-bold text-ink">
            {report.failed_count} FAIL · {report.warn_count} WARN
          </div>
          <div className="mt-0.5 text-2xs text-soft">
            {report.skipped_admin_count} need admin rights, never forced
          </div>
        </div>

        <div className="rounded-xl border border-line bg-field p-4">
          <div className="text-2xs font-semibold uppercase tracking-wide text-soft">
            Drift from the hardened baseline
          </div>
          <div className="mt-1 text-2xl font-bold text-body">
            {drift.severity} ({drift.score_delta >= 0 ? `+${drift.score_delta}` : drift.score_delta})
          </div>
          <div className="mt-0.5 text-2xs text-soft">
            +{drift.new_exposed_ports.length} exposed port(s) · +{drift.new_services.length} service(s)
          </div>
        </div>
      </div>

      <section className="rounded-xl border border-line bg-field p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Laptop className="h-4 w-4 text-soft" />
            <h2 className="text-sm font-bold">
              Windows 11 and Linux host audit, read-only
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setSnapshot(PRESET_WIN11_DEV)}
              className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold hover:bg-raised"
            >
              Windows 11 (developer)
            </button>
            <button
              type="button"
              onClick={() => setSnapshot(PRESET_WIN11_HARDENED)}
              className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold hover:bg-raised"
            >
              Windows 11 (hardened)
            </button>
            <button
              type="button"
              onClick={() => setSnapshot(PRESET_LINUX_EDGE)}
              className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold hover:bg-raised"
            >
              Linux server
            </button>
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-line px-2.5 py-1 text-xs font-semibold hover:bg-raised">
              <Upload className="h-3.5 w-3.5" />
              Import a snapshot
              <input type="file" accept=".json" onChange={handleImportFile} className="hidden" />
            </label>
            <button
              type="button"
              onClick={handleDownloadScript}
              className="seralis-signal-pill inline-flex items-center gap-1.5 rounded-lg px-3 py-1 text-xs font-semibold transition hover:opacity-90"
            >
              <Download className="h-3.5 w-3.5" />
              Fix script &amp; rollback
            </button>
          </div>
        </div>

        {importError ? (
          <p className="mt-2 rounded-md border border-alert/40 bg-alert/10 p-2 text-xs text-alert">
            {importError}
          </p>
        ) : null}

        <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-5">
          {report.pillar_scores.map((p) => (
            <div
              key={p.id}
              className="rounded-lg border border-line bg-field p-2.5"
            >
              <div className="text-2xs font-medium text-soft">
                {p.label}
              </div>
              <div className="mt-1 text-base font-bold text-ink">
                {p.score}/100
              </div>
            </div>
          ))}
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-1.5">
          {(["ALL", "FAIL", "WARN", "SKIP_NEEDS_ADMIN", "PASS"] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setFilter(st)}
              className={`rounded-md px-2.5 py-1 text-2xs font-semibold ${
                filter === st
                  ? "seralis-signal-pill"
                  : "border border-line text-body"
              }`}
            >
              {st}
            </button>
          ))}
        </div>

        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-line text-2xs uppercase text-soft">
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Rule / CIS</th>
                <th className="py-2 pr-3">Finding &amp; masked evidence</th>
                <th className="py-2">Fix</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {visibleFindings.map((f) => (
                <tr key={f.rule_id}>
                  <td className="py-2.5 pr-3 align-top">
                    <span
                      className={`inline-block rounded-md border px-2 py-0.5 text-2xs font-bold ${STATUS_STYLE[f.status]}`}
                    >
                      {f.status}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 align-top font-mono text-2xs">
                    <div className="font-bold">{f.rule_id}</div>
                    <div className="text-soft">{f.cis_ref}</div>
                  </td>
                  <td className="py-2.5 pr-3 align-top">
                    <div className="font-semibold">{f.title}</div>
                    <div className="font-mono text-2xs text-soft">
                      {f.evidence_masked}
                    </div>
                  </td>
                  <td className="py-2.5 align-top text-body">
                    {f.remediation}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="rounded-xl border border-line bg-field p-4">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-warn" />
            <h3 className="text-sm font-bold">
              Reversible script (backup, dry run, rollback)
            </h3>
          </div>
          <p className="mt-1 text-xs text-soft">
            Never run automatically. First collect your own host, read-only, with{" "}
            <code className="font-mono">seralis host-audit --live --snapshot-out my_host.json</code>.
          </p>
          <pre
            tabIndex={0}
            aria-label="Preview of the reversible script"
            className="mt-2 overflow-x-auto rounded-lg bg-field p-3 font-mono text-2xs text-ink"
          >
            {scriptPreview}
          </pre>
        </section>
      </div>
    </div>
  );
}
