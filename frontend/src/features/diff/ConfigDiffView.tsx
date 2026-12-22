import { MergeView } from "@codemirror/merge";
import { EditorState } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { useEffect, useRef, useState } from "react";
import type { AuditDiffReport } from "../../api/client";
import { KpiCard } from "../../components/UiPrimitives";

interface ConfigDiffViewProps {
  diff: AuditDiffReport;
  beforeConfigs: Record<string, string>;
  afterConfigs: Record<string, string>;
}

export function ConfigDiffView({ diff, beforeConfigs, afterConfigs }: ConfigDiffViewProps) {
  const filenames = Object.keys(beforeConfigs).sort();
  const [selectedFile, setSelectedFile] = useState<string>(filenames[0] ?? "");
  const containerRef = useRef<HTMLDivElement | null>(null);

  const beforeText = beforeConfigs[selectedFile] ?? "";
  const afterText = afterConfigs[selectedFile] ?? "";

  useEffect(() => {
    const parent = containerRef.current;
    if (!parent || typeof window === "undefined") return;
    parent.innerHTML = "";
    try {
      const view = new MergeView({
        parent,
        a: {
          doc: beforeText,
          extensions: [EditorState.readOnly.of(true), EditorView.editable.of(false)],
        },
        b: {
          doc: afterText,
          extensions: [EditorState.readOnly.of(true), EditorView.editable.of(false)],
        },
      });
      return () => view.destroy();
    } catch {
      // Fallback for headless test environments without full DOM Range layout APIs.
      const fallback = document.createElement("pre");
      fallback.textContent = `--- BEFORE (${selectedFile})\n${beforeText}\n+++ AFTER (${selectedFile})\n${afterText}`;
      parent.appendChild(fallback);
      return undefined;
    }
  }, [beforeText, afterText, selectedFile]);

  return (
    <section aria-label="Before and after comparison" className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
        <KpiCard label="Score before" value={`${diff.score_before} / 100`} tone="danger" />
        <KpiCard label="Score after" value={`${diff.score_after} / 100`} tone="success" />
        <KpiCard
          label="Improvement"
          value={`+${diff.score_delta}`}
          subtitle={`${diff.resolved.length} findings resolved`}
          tone="accent"
        />
        <KpiCard
          label="Regressions"
          value={diff.introduced.length}
          subtitle={`${diff.persistent.length} persistent`}
          tone={diff.introduced.length === 0 ? "success" : "danger"}
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-ink">
          Before and after, side by side
        </h3>
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Device selection">
          {filenames.map((name) => (
            <button
              key={name}
              type="button"
              role="tab"
              aria-selected={selectedFile === name}
              onClick={() => setSelectedFile(name)}
              className={`rounded-md border px-2.5 py-1 font-mono text-xs ${
                selectedFile === name
                  ? "border-line-strong bg-raised text-body"
                  : "border-line text-soft hover:bg-raised"
              }`}
            >
              {name}
            </button>
          ))}
        </div>
      </div>

      <div
        ref={containerRef}
        data-testid="codemirror-diff-container"
        className="overflow-x-auto rounded-lg border border-line bg-field p-2"
      />
    </section>
  );
}
