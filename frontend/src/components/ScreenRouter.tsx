import { lazy, Suspense } from "react";
import type {
  AuditDiffReport,
  AuditRunReport,
  PqcProfile,
  TopologyGraph,
} from "../api/client";
import type { ScreenKey } from "./navigation";

const LazyDashboardScreen = lazy(() =>
  import("../features/audits/DashboardScreen").then((m) => ({ default: m.DashboardScreen })),
);
const LazyImportScreen = lazy(() =>
  import("../features/auth/ImportScreen").then((m) => ({ default: m.ImportScreen })),
);
const LazyReportsScreen = lazy(() =>
  import("../features/reports/ReportsScreen").then((m) => ({ default: m.ReportsScreen })),
);
const LazyHomeScreen = lazy(() =>
  import("../features/home/HomeScreen").then((m) => ({ default: m.HomeScreen })),
);
const LazyPqcScreen = lazy(() =>
  import("../features/pqc/PqcScreen").then((m) => ({ default: m.PqcScreen })),
);
const LazyNetworkMapScreen = lazy(() =>
  import("../features/networkmap/NetworkMapScreen").then((m) => ({ default: m.NetworkMapScreen })),
);
const LazyLinkBudgetScreen = lazy(() =>
  import("../features/telecom/LinkBudgetScreen").then((m) => ({ default: m.LinkBudgetScreen })),
);

const LazyCaseStudyScreen = lazy(() =>
  import("../features/telecom/CaseStudyScreen").then((m) => ({ default: m.CaseStudyScreen })),
);
const LazyCoreNetScreen = lazy(() =>
  import("../features/corenet/CoreNetScreen").then((m) => ({ default: m.CoreNetScreen })),
);
const LazyTelemetryScreen = lazy(() =>
  import("../features/telemetry/TelemetryScreen").then((m) => ({ default: m.TelemetryScreen })),
);
const LazyHostSecScreen = lazy(() =>
  import("../features/hostsec/HostSecScreen").then((m) => ({ default: m.HostSecScreen })),
);
const LazyMethodScreen = lazy(() =>
  import("../features/security/MethodScreen").then((m) => ({ default: m.MethodScreen })),
);

function LazyFallback({ label }: { label: string }) {
  return (
    <div className="seralis-panel rounded-xl p-6 text-center text-xs text-soft">
      {label}
    </div>
  );
}

export interface ScreenRouterProps {
  screen: ScreenKey;
  onNavigate: (screen: ScreenKey) => void;
  token: string | null;
  username: string | null;
  isDemoMode: boolean;
  runId: string | null;
  report: AuditRunReport | null;
  diff: AuditDiffReport | null;
  cbom: Record<string, unknown> | null;
  sarif: Record<string, unknown> | null;
  topology: TopologyGraph | null;
  beforeConfigs: Record<string, string>;
  afterConfigs: Record<string, string>;
  onStartDemo: () => Promise<void>;
  onLogin: (user: string, password: string, totpCode?: string) => Promise<void>;
  onUploadAudit: (payload: {
    files: File[];
    auditorOrg: string;
    clientOrg: string;
    pqcProfile: PqcProfile;
    anonymize: boolean;
  }) => Promise<void>;
  onDownloadPdf: () => Promise<void>;
  onPurgeRun: () => Promise<string>;
}

export function ScreenRouter(props: ScreenRouterProps) {
  const { screen } = props;
  if (screen === "home") {
    return (
      <Suspense fallback={<LazyFallback label="Loading…" />}>
        <LazyHomeScreen onNavigate={props.onNavigate} onStartDemo={props.onStartDemo} />
      </Suspense>
    );
  }
  if (screen === "import") {
    return (
      <Suspense fallback={<LazyFallback label="Loading…" />}>
        <LazyImportScreen
          isAuthenticated={Boolean(props.token)}
          username={props.username}
          isDemoMode={props.isDemoMode}
          onStartDemo={props.onStartDemo}
          onLogin={props.onLogin}
          onUploadAudit={props.onUploadAudit}
        />
      </Suspense>
    );
  }
  if (screen === "dashboard") {
    return (
      <Suspense fallback={<LazyFallback label="Loading…" />}>
        <LazyDashboardScreen
          report={props.report}
          diff={props.diff}
          topology={props.topology}
          beforeConfigs={props.beforeConfigs}
          afterConfigs={props.afterConfigs}
        />
      </Suspense>
    );
  }
  if (screen === "pqc") {
    return (
      <Suspense fallback={<LazyFallback label="Loading…" />}>
        <LazyPqcScreen report={props.report} cbom={props.cbom} sarif={props.sarif} />
      </Suspense>
    );
  }
  if (screen === "reports") {
    return (
      <Suspense fallback={<LazyFallback label="Loading…" />}>
        <LazyReportsScreen
          runId={props.runId}
          report={props.report}
          isDemoMode={props.isDemoMode}
          onDownloadPdf={props.onDownloadPdf}
          onPurgeRun={props.onPurgeRun}
        />
      </Suspense>
    );
  }
  if (screen === "networkmap") {
    return (
      <Suspense fallback={<LazyFallback label="Loading the network map…" />}>
        <LazyNetworkMapScreen onNavigate={props.onNavigate} />
      </Suspense>
    );
  }
  const Screen = {
    link: LazyLinkBudgetScreen,
    casestudy: LazyCaseStudyScreen,
    corenet: LazyCoreNetScreen,
    telemetry: LazyTelemetryScreen,
    hostsec: LazyHostSecScreen,
    method: LazyMethodScreen,
  }[screen];
  return (
    <Suspense fallback={<LazyFallback label="Loading…" />}>
      <Screen />
    </Suspense>
  );
}
