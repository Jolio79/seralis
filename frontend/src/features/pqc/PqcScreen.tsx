import { Download, Sparkles } from "lucide-react";
import { useState } from "react";
import {
  evaluatePqcSnippetOffline,
  type AuditRunReport,
  type PqcExpressResult,
  type PqcProfile,
} from "../../api/client";
import { KpiCard, SeverityBadge } from "../../components/UiPrimitives";

interface PqcScreenProps {
  report: AuditRunReport | null;
  cbom: Record<string, unknown> | null;
  sarif: Record<string, unknown> | null;
}

const SAMPLE_SNIPPET =
  "SSH RSA-2048; IPsec IKEv2 DH-MODP-2048 AES-128; TLS X25519MLKEM768 AES-256 SHA-384";

function downloadJson(filename: string, payload: Record<string, unknown>) {
  const blob = new Blob([JSON.stringify(payload, null, 2) + "\n"], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function PqcScreen({ report, cbom, sarif }: PqcScreenProps) {
  const [snippet, setSnippet] = useState(SAMPLE_SNIPPET);
  const [profile, setProfile] = useState<PqcProfile>("standard");
  const [expressResult, setExpressResult] = useState<PqcExpressResult>(() =>
    evaluatePqcSnippetOffline(SAMPLE_SNIPPET, "standard"),
  );

  const runExpressCheck = () => {
    setExpressResult(evaluatePqcSnippetOffline(snippet, profile));
  };

  const cryptoItems = report ? report.results.flatMap((r) => r.crypto_findings) : [];

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-line-strong bg-field p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-soft" />
            <h2 className="text-base font-semibold">
              Check one line of configuration
            </h2>
          </div>
          <select
            aria-label="Post-quantum profile"
            value={profile}
            onChange={(e) => setProfile(e.target.value as PqcProfile)}
            className="rounded-md border border-line bg-transparent px-2.5 py-1 text-xs"
          >
            <option value="standard">Standard profile (2030 / 2035)</option>
            <option value="sensitive">Sensitive profile (keys 2030 / signatures 2031)</option>
          </select>
        </div>

        <label htmlFor="pqc-express-input" className="sr-only">
          SSH, TLS or IPsec line to check
        </label>
        <textarea
          id="pqc-express-input"
          rows={3}
          value={snippet}
          onChange={(e) => setSnippet(e.target.value)}
          className="w-full rounded-md border border-line bg-field p-3 font-mono text-xs"
        />

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={runExpressCheck}
            className="rounded-md bg-accent px-4 py-2 text-xs font-semibold text-on-accent hover:bg-accent-strong"
          >
            Check against NIST IR 8547
          </button>
          <p className="text-xs text-soft">
            Score:{" "}
            <strong className="text-body">{expressResult.score} / 100</strong> ·{" "}
            {expressResult.policy_reference} ({expressResult.policy_published_date})
          </p>
        </div>

        {expressResult.findings.length > 0 ? (
          <div className="mt-4 overflow-x-auto rounded-lg border border-line">
            <table className="w-full text-left text-xs">
              <thead className="bg-field uppercase text-soft">
                <tr>
                  <th className="px-3 py-2">Algorithm</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Disallowed after</th>
                  <th className="px-3 py-2">What to do</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {expressResult.findings.map((item) => (
                  <tr key={`${item.protocol}-${item.algorithm}`}>
                    <td className="px-3 py-2 font-mono font-semibold">{item.algorithm}</td>
                    <td className="px-3 py-2">
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="px-3 py-2 font-mono">{item.pqc_disallowed_after ?? "—"}</td>
                    <td className="px-3 py-2 text-soft">
                      {item.remediation}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      {report ? (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-base font-semibold">
              Cryptography inventory ({cryptoItems.length} items)
            </h3>
            <div className="flex flex-wrap gap-2">
              {cbom ? (
                <button
                  type="button"
                  onClick={() => downloadJson("seralis_cbom_cyclonedx_1_7.json", cbom)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-raised px-3 py-1.5 text-xs font-semibold text-body hover:bg-raised"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export CycloneDX 1.7
                </button>
              ) : null}
              {sarif ? (
                <button
                  type="button"
                  onClick={() => downloadJson("seralis_results.sarif", sarif)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-line px-3 py-1.5 text-xs font-semibold hover:bg-raised"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export SARIF 2.1.0
                </button>
              ) : null}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <KpiCard
              label="Readiness of the network"
              value={`${report.summary.pqc_readiness_score} / 100`}
              tone="accent"
            />
            <KpiCard
              label="Break against quantum"
              value={report.summary.pqc_vulnerable_count}
              subtitle={`${report.summary.pqc_critical_count} critical (< 112 bits)`}
              tone="danger"
            />
            <KpiCard
              label="Not observed (to confirm)"
              value={report.summary.crypto_not_observed_count}
              subtitle="No key size is ever guessed"
            />
          </div>

          <div className="overflow-x-auto rounded-lg border border-line bg-field">
            <table className="w-full text-left text-xs">
              <thead className="bg-field uppercase text-soft">
                <tr>
                  <th className="px-3 py-2">Device</th>
                  <th className="px-3 py-2">Protocol</th>
                  <th className="px-3 py-2">Algorithm</th>
                  <th className="px-3 py-2">Evidence</th>
                  <th className="px-3 py-2">Disallowed after</th>
                  <th className="px-3 py-2">What to do (incl. RFC 8784)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {cryptoItems.map((cf, idx) => (
                  <tr key={`${cf.asset_external_id}-${cf.protocol}-${idx}`}>
                    <td className="px-3 py-2 font-mono">{cf.asset_external_id}</td>
                    <td className="px-3 py-2">{cf.protocol}</td>
                    <td className="px-3 py-2 font-mono font-semibold">{cf.algorithm}</td>
                    <td className="px-3 py-2 font-mono">{cf.evidence_level}</td>
                    <td className="px-3 py-2 font-mono">{cf.pqc_disallowed_after ?? "—"}</td>
                    <td className="px-3 py-2 text-soft">
                      {cf.remediation}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </div>
  );
}
