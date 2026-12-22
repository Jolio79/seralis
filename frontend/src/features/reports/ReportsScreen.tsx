import { CheckCircle2, FileText, Trash2 } from "lucide-react";
import { useState } from "react";
import type { AuditRunReport } from "../../api/client";

interface ReportsScreenProps {
  runId: string | null;
  report: AuditRunReport | null;
  isDemoMode: boolean;
  onDownloadPdf: () => Promise<void>;
  onPurgeRun: () => Promise<string>;
}

export function ReportsScreen({
  runId,
  report,
  isDemoMode,
  onDownloadPdf,
  onPurgeRun,
}: ReportsScreenProps) {
  const [confirmWord, setConfirmWord] = useState("");
  const [purgeMessage, setPurgeMessage] = useState<string | null>(null);
  const [pdfMessage, setPdfMessage] = useState<string | null>(null);

  const handlePdf = async () => {
    setPdfMessage(null);
    if (isDemoMode) {
      setPdfMessage(
        "The static demo cannot sign a PDF. Run `seralis audit --pdf-out` on your computer.",
      );
      return;
    }
    try {
      await onDownloadPdf();
      setPdfMessage("Signed PDF downloaded.");
    } catch (err) {
      setPdfMessage(err instanceof Error ? err.message : "Could not create the PDF.");
    }
  };

  const handlePurge = async () => {
    if (confirmWord !== "PURGE") return;
    try {
      const msg = await onPurgeRun();
      setPurgeMessage(msg);
      setConfirmWord("");
    } catch (err) {
      setPurgeMessage(err instanceof Error ? err.message : "The purge failed.");
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <section className="space-y-4 rounded-xl border border-line bg-field p-5">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-soft" />
          <h2 className="text-base font-semibold">Signed PDF report</h2>
        </div>
        <p className="text-xs text-soft">
          An executive report with your name and your client&apos;s, signed
          with PAdES (ECDSA P-384), a QR code and a SHA-256 audit chain that anyone
          can verify offline.
        </p>

        <button
          type="button"
          onClick={handlePdf}
          disabled={!report}
          className="inline-flex items-center gap-2 rounded-md bg-accent px-4 py-2 text-sm font-semibold text-on-accent hover:bg-accent-strong disabled:opacity-50"
        >
          <FileText className="h-4 w-4" />
          Download the signed PDF
        </button>

        {pdfMessage ? (
          <p className="rounded-md bg-raised p-3 text-xs">{pdfMessage}</p>
        ) : null}

        <div className="rounded-lg border border-line bg-field p-3">
          <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-ok">
            <CheckCircle2 className="h-4 w-4" /> Your client verifies it offline with
          </div>
          <pre
            tabIndex={0}
            aria-label="The seralis verify command"
            className="overflow-x-auto font-mono text-xs text-body"
          >
            seralis verify signed_report.pdf --chain audit_chain.json --cert seralis_signer.cert.pem
          </pre>
        </div>
      </section>

      <section className="space-y-4 rounded-xl border border-alert/40 bg-field p-5">
        <div className="flex items-center gap-2 text-alert">
          <Trash2 className="h-4 w-4" />
          <h2 className="text-base font-semibold">Attested purge</h2>
        </div>
        <p className="text-xs text-soft">
          Overwrites and deletes every AES-256-GCM encrypted file of the current engagement,
          then issues a purge certificate chained with
          SHA-256.
        </p>

        <div>
          <label htmlFor="purge-confirm" className="block text-xs font-medium">
            Type <span className="font-mono font-bold text-alert">PURGE</span> to
            confirm:
          </label>
          <input
            id="purge-confirm"
            value={confirmWord}
            onChange={(e) => setConfirmWord(e.target.value)}
            placeholder="PURGE"
            className="mt-1 w-full rounded-md border border-line bg-transparent px-3 py-2 font-mono text-sm"
          />
        </div>

        <button
          type="button"
          onClick={handlePurge}
          disabled={isDemoMode || !runId || confirmWord !== "PURGE"}
          className="inline-flex items-center gap-2 rounded-md bg-alert px-4 py-2 text-sm font-semibold text-on-alert hover:bg-alert-strong disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Trash2 className="h-4 w-4" />
          Run the attested purge
        </button>

        {purgeMessage ? (
          <p className="rounded-md bg-raised p-3 text-xs text-ok">
            {purgeMessage}
          </p>
        ) : null}
      </section>
    </div>
  );
}
