import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { lazy, Suspense, useMemo, useState } from "react";
import type {
  AuditDiffReport,
  AuditFinding,
  AuditRunReport,
  Severity,
  TopologyGraph,
} from "../../api/client";
import { ExpandablePanel } from "../../components/ExpandablePanel";
import { ScoreArcGauge } from "../../components/ScoreArcGauge";
import {
  DryRunBanner,
  KpiCard,
  RiskBadge,
  SeverityBadge,
} from "../../components/UiPrimitives";
const LazyConfigDiffView = lazy(() =>
  import("../diff/ConfigDiffView").then((m) => ({ default: m.ConfigDiffView })),
);
const LazyTopologyGraphView = lazy(() =>
  import("../topology/TopologyGraphView").then((m) => ({ default: m.TopologyGraphView })),
);

interface DashboardScreenProps {
  report: AuditRunReport | null;
  diff: AuditDiffReport | null;
  topology: TopologyGraph | null;
  beforeConfigs: Record<string, string>;
  afterConfigs: Record<string, string>;
}

type DashboardSubView = "findings" | "diff" | "topology";

const columnHelper = createColumnHelper<AuditFinding>();

export function DashboardScreen({
  report,
  diff,
  topology,
  beforeConfigs,
  afterConfigs,
}: DashboardScreenProps) {
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [search, setSearch] = useState<string>("");
  const [selectedFinding, setSelectedFinding] = useState<AuditFinding | null>(null);
  const [subView, setSubView] = useState<DashboardSubView>("findings");

  const allFindings = useMemo(() => {
    if (!report) return [];
    return report.results.flatMap((r) => r.audit_findings);
  }, [report]);

  const filteredFindings = useMemo(() => {
    return allFindings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          f.rule_id.toLowerCase().includes(q) ||
          f.asset_external_id.toLowerCase().includes(q) ||
          f.title.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [allFindings, severityFilter, search]);

  const columns = useMemo(
    () => [
      columnHelper.accessor("severity", {
        header: "Severity",
        cell: (info) => <SeverityBadge severity={info.getValue() as Severity} />,
      }),
      columnHelper.accessor("rule_id", {
        header: "Rule",
        cell: (info) => <span className="font-mono text-xs">{info.getValue()}</span>,
      }),
      columnHelper.accessor("asset_external_id", {
        header: "Device",
        cell: (info) => <span className="font-mono text-xs">{info.getValue()}</span>,
      }),
      columnHelper.accessor("title", {
        header: "Finding",
        cell: (info) => <span className="text-xs font-medium">{info.getValue()}</span>,
      }),
      columnHelper.display({
        id: "risk",
        header: "CLI risk",
        cell: ({ row }) =>
          row.original.remediation_plan ? (
            <RiskBadge risk={row.original.remediation_plan.risk} />
          ) : (
            <span className="text-xs text-soft">—</span>
          ),
      }),
    ],
    [],
  );

  const table = useReactTable({
    data: filteredFindings,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
  });

  if (!report) {
    return (
      <div className="rounded-xl border border-line bg-field p-8 text-center text-sm text-soft">
        No audit yet. Open the <strong>sample audit</strong> or import
        configurations from the Import page.
      </div>
    );
  }

  const s = report.summary;
  const unparsedTotal = report.results.reduce((acc, r) => acc + r.unparsed_lines.length, 0);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <ScoreArcGauge
          label="Quantum readiness"
          score={Number.parseFloat(s.pqc_readiness_score)}
          subtitle={`${s.pqc_policy_reference} (${s.pqc_policy_published_date})`}
        />
        <KpiCard
          label="Devices audited"
          value={s.assets_count}
          subtitle={`${s.files_scanned} files analysed`}
        />
        <KpiCard
          label="Critical / High"
          value={`${s.findings_by_severity.critical ?? 0} / ${s.findings_by_severity.high ?? 0}`}
          subtitle={`${s.audit_findings_count} findings in total`}
          tone="danger"
        />
        <KpiCard
          label="Unparsed lines [SG-03]"
          value={unparsedTotal}
          subtitle="Listed, never dropped"
          tone={unparsedTotal === 0 ? "success" : "danger"}
        />
      </div>

      <div className="seralis-panel flex flex-wrap items-center justify-between gap-2 rounded-xl px-4 py-3">
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Dashboard views">
          <button
            type="button"
            role="tab"
            aria-selected={subView === "findings"}
            onClick={() => setSubView("findings")}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
              subView === "findings"
                ? "seralis-signal-pill"
                : "text-soft hover:bg-raised"
            }`}
          >
            Findings &amp; fixes ({allFindings.length})
          </button>
          {diff ? (
            <button
              type="button"
              role="tab"
              aria-selected={subView === "diff"}
              onClick={() => setSubView("diff")}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
                subView === "diff"
                  ? "seralis-signal-pill"
                  : "text-soft hover:bg-raised"
              }`}
            >
              Before / after ({diff.score_before} → {diff.score_after})
            </button>
          ) : null}
          {topology ? (
            <button
              type="button"
              role="tab"
              aria-selected={subView === "topology"}
              onClick={() => setSubView("topology")}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
                subView === "topology"
                  ? "seralis-signal-pill"
                  : "text-soft hover:bg-raised"
              }`}
            >
              Logical topology ({topology.nodes.length} nodes)
            </button>
          ) : null}
        </div>
      </div>

      {subView === "diff" && diff ? (
        <ExpandablePanel
          title="Configuration before and after"
          testId="dashboard-diff-viewport"
        >
          <Suspense
            fallback={
              <div className="rounded-xl border border-line bg-field p-6 text-center text-xs text-soft">
                Loading the diff viewer…
              </div>
            }
          >
            <LazyConfigDiffView
              diff={diff}
              beforeConfigs={beforeConfigs}
              afterConfigs={afterConfigs}
            />
          </Suspense>
        </ExpandablePanel>
      ) : subView === "topology" && topology ? (
        <Suspense
          fallback={
            <div className="rounded-xl border border-line bg-field p-6 text-center text-xs text-soft">
              Loading the topology graph…
            </div>
          }
        >
          <LazyTopologyGraphView topology={topology} />
        </Suspense>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by rule, device or finding..."
              aria-label="Filter findings"
              className="w-full max-w-sm rounded-md border border-line bg-field px-3 py-1.5 text-sm"
            />
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-md border border-line bg-field px-3 py-1.5 text-sm"
            >
              <option value="all">All severities ({allFindings.length})</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <ExpandablePanel
            title={`Findings & fixes (${filteredFindings.length})`}
            testId="dashboard-findings-viewport"
          >
            <div className="overflow-x-auto rounded-lg border border-line bg-field">
              <table className="w-full border-collapse text-left">
                <thead className="border-b border-line bg-field text-xs uppercase text-soft">
                  {table.getHeaderGroups().map((hg) => (
                    <tr key={hg.id}>
                      {hg.headers.map((header) => (
                        <th key={header.id} className="px-3 py-2.5 font-semibold">
                          {flexRender(header.column.columnDef.header, header.getContext())}
                        </th>
                      ))}
                    </tr>
                  ))}
                </thead>
                <tbody className="divide-y divide-line">
                  {table.getRowModel().rows.map((row) => (
                    <tr
                      key={row.id}
                      onClick={() => setSelectedFinding(row.original)}
                      className="cursor-pointer hover:bg-raised"
                    >
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id} className="px-3 py-2.5">
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ExpandablePanel>

          {selectedFinding ? (
            <div className="space-y-3 rounded-xl border border-line-strong bg-field p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={selectedFinding.severity} />
                  <span className="font-mono text-xs font-bold">{selectedFinding.rule_id}</span>
                  <span className="text-sm font-semibold">{selectedFinding.title}</span>
                </div>
                {selectedFinding.remediation_plan ? (
                  <RiskBadge risk={selectedFinding.remediation_plan.risk} />
                ) : null}
              </div>
              <p className="text-xs text-soft">
                {selectedFinding.description}
              </p>
              <DryRunBanner />
              {selectedFinding.remediation_plan ? (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div>
                    <p className="mb-1 text-xs font-semibold uppercase text-ok">
                      CLI commands ({selectedFinding.remediation_plan.vendor})
                    </p>
                    <pre
                      tabIndex={0}
                      aria-label="Remediation CLI commands"
                      className="overflow-x-auto rounded-md bg-field p-3 font-mono text-xs text-ok"
                    >
                      {selectedFinding.remediation_plan.commands.join("\n")}
                    </pre>
                  </div>
                  <div>
                    <p className="mb-1 text-xs font-semibold uppercase text-warn">
                      Matching rollback
                    </p>
                    <pre
                      tabIndex={0}
                      aria-label="Rollback CLI commands"
                      className="overflow-x-auto rounded-md bg-field p-3 font-mono text-xs text-warn"
                    >
                      {selectedFinding.remediation_plan.rollback.join("\n")}
                    </pre>
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}
