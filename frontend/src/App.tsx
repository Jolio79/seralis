import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import {
  loadStaticDemoSnapshot,
  type AuditDiffReport,
  type AuditRunReport,
  type DemoSnapshot,
  type PqcProfile,
  type TopologyGraph,
} from "./api/client";
import { CommandPalette } from "./components/CommandPalette";
import { LocalSessionGuardBanner } from "./components/LocalSessionGuardBanner";
import { ScreenRouter } from "./components/ScreenRouter";
import { StatusBar } from "./components/StatusBar";
import { TopBar } from "./components/TopBar";
import { ALL_NAV_ITEMS, doorLabel, navItem, type ScreenKey } from "./components/navigation";

const queryClient = new QueryClient();

interface SeralisShellProps {
  initialDemoSnapshot?: DemoSnapshot;
}

const VALID_SCREENS = new Set<ScreenKey>(ALL_NAV_ITEMS.map((i) => i.key));

function readScreenFromHash(fallback: ScreenKey): ScreenKey {
  const raw = window.location.hash.replace(/^#\/?/, "").trim() as ScreenKey;
  return VALID_SCREENS.has(raw) ? raw : fallback;
}

export function SeralisShell({ initialDemoSnapshot }: SeralisShellProps) {
  const [dark, setDark] = useState(true);
  const [focusMode, setFocusMode] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [screen, setScreen] = useState<ScreenKey>(() =>
    readScreenFromHash(initialDemoSnapshot ? "dashboard" : "home"),
  );
  const [token, setToken] = useState<string | null>(null);
  const [username, setUsername] = useState<string | null>(null);
  const [isDemoMode, setIsDemoMode] = useState<boolean>(Boolean(initialDemoSnapshot));
  const [runId, setRunId] = useState<string | null>(null);
  const [report, setReport] = useState<AuditRunReport | null>(
    initialDemoSnapshot?.before ?? null,
  );
  const [diff, setDiff] = useState<AuditDiffReport | null>(initialDemoSnapshot?.diff ?? null);
  const [cbom, setCbom] = useState<Record<string, unknown> | null>(
    initialDemoSnapshot?.cbom ?? null,
  );
  const [sarif, setSarif] = useState<Record<string, unknown> | null>(
    initialDemoSnapshot?.sarif ?? null,
  );
  const [topology, setTopology] = useState<TopologyGraph | null>(
    initialDemoSnapshot?.topology ?? null,
  );
  const [beforeConfigs, setBeforeConfigs] = useState<Record<string, string>>(
    initialDemoSnapshot?.before_configs ?? {},
  );
  const [afterConfigs, setAfterConfigs] = useState<Record<string, string>>(
    initialDemoSnapshot?.after_configs ?? {},
  );
  const [bannerError, setBannerError] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  useEffect(() => {
    const targetHash = `#/${screen}`;
    if (window.location.hash !== targetHash) {
      window.history.replaceState(null, "", targetHash);
    }
  }, [screen]);

  useEffect(() => {
    const onHash = () => setScreen(readScreenFromHash("home"));
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    const onShortcut = (ev: KeyboardEvent) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onShortcut);
    return () => window.removeEventListener("keydown", onShortcut);
  }, []);

  const handleStartDemo = async () => {
    setBannerError(null);
    try {
      const snap = initialDemoSnapshot ?? (await loadStaticDemoSnapshot());
      setIsDemoMode(true);
      setRunId("demo-rfc5737");
      setReport(snap.before);
      setDiff(snap.diff);
      setCbom(snap.cbom);
      setSarif(snap.sarif);
      setTopology(snap.topology ?? null);
      setBeforeConfigs(snap.before_configs);
      setAfterConfigs(snap.after_configs);
      setScreen("dashboard");
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Could not load the sample audit.");
    }
  };

  const handleLogin = async (user: string, password: string, totpCode?: string) => {
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: user, password, totp_code: totpCode }),
    });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { detail?: string };
      throw new Error(body.detail ?? `HTTP error ${res.status}`);
    }
    const data = (await res.json()) as { access_token: string; username: string };
    setToken(data.access_token);
    setUsername(data.username);
    setIsDemoMode(false);
  };

  const handleUploadAudit = async (payload: {
    files: File[];
    auditorOrg: string;
    clientOrg: string;
    pqcProfile: PqcProfile;
    anonymize: boolean;
  }) => {
    const form = new FormData();
    for (const file of payload.files) form.append("files", file);
    form.append("auditor_org", payload.auditorOrg);
    form.append("client_org", payload.clientOrg);
    form.append("pqc_profile", payload.pqcProfile);
    form.append("anonymize", String(payload.anonymize));

    const headers: Record<string, string> = { "Idempotency-Key": `ui-${Date.now()}` };
    if (token) headers.Authorization = `Bearer ${token}`;

    const res = await fetch("/api/v1/audits", { method: "POST", body: form, headers });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { detail?: string };
      throw new Error(body.detail ?? `Audit failed (${res.status})`);
    }
    const stored = (await res.json()) as { run_id: string; report: AuditRunReport };
    setRunId(stored.run_id);
    setReport(stored.report);
    setDiff(null);

    const [cbomRes, sarifRes, topoRes] = await Promise.all([
      fetch(`/api/v1/audits/${stored.run_id}/cbom`, { headers }),
      fetch(`/api/v1/audits/${stored.run_id}/sarif`, { headers }),
      fetch(`/api/v1/audits/${stored.run_id}/topology`, { headers }),
    ]);
    if (cbomRes.ok) setCbom((await cbomRes.json()) as Record<string, unknown>);
    if (sarifRes.ok) setSarif((await sarifRes.json()) as Record<string, unknown>);
    if (topoRes.ok) setTopology((await topoRes.json()) as TopologyGraph);
    setScreen("dashboard");
  };

  const handleDownloadPdf = async () => {
    if (!runId) return;
    const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
    const res = await fetch(`/api/v1/audits/${runId}/pdf`, { headers });
    if (!res.ok) throw new Error(`PDF failed (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `seralis_${runId}.pdf`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handlePurgeRun = async (): Promise<string> => {
    if (!runId) return "No active engagement.";
    const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
    const res = await fetch(`/api/v1/audits/${runId}/purge`, { method: "POST", headers });
    if (!res.ok) throw new Error(`Purge failed (${res.status})`);
    const cert = (await res.json()) as { certificate_hash: string; files_purged: string[] };
    return `Attested purge done (${cert.files_purged.length} files purged · hash=${cert.certificate_hash})`;
  };

  const page = navItem(screen);

  return (
    <div className="seralis-canvas-bg flex h-dvh w-full flex-col overflow-hidden">
      <TopBar
        screen={screen}
        onSelect={setScreen}
        focusMode={focusMode}
        onToggleFocus={() => setFocusMode((f) => !f)}
        onOpenPalette={() => setPaletteOpen(true)}
        dark={dark}
        onToggleTheme={() => setDark((d) => !d)}
      />

      <main className="min-h-0 flex-1 overflow-y-auto px-4 py-7 md:px-8 md:py-9">
        <div className={focusMode ? "w-full" : "mx-auto max-w-[1160px]"}>
          <LocalSessionGuardBanner isDemoMode={isDemoMode} />
          {bannerError ? (
            <div className="mb-4 rounded-lg border border-alert/40 bg-alert/10 p-3 text-xs text-alert">
              {bannerError}
            </div>
          ) : null}
          {page.title ? (
            <div className="mb-6">
              <p className="font-mono text-2xs tracking-[0.2em] text-accent uppercase">{doorLabel(page.door)}</p>
              <h1 className="mt-2 text-2xl font-semibold tracking-[-0.015em] text-ink">{page.title}</h1>
              {page.intro ? <p className="mt-1.5 max-w-[62ch] text-sm text-soft">{page.intro}</p> : null}
            </div>
          ) : null}

            <ScreenRouter
              screen={screen}
              onNavigate={setScreen}
              token={token}
              username={username}
              isDemoMode={isDemoMode}
              runId={runId}
              report={report}
              diff={diff}
              cbom={cbom}
              sarif={sarif}
              topology={topology}
              beforeConfigs={beforeConfigs}
              afterConfigs={afterConfigs}
              onStartDemo={handleStartDemo}
              onLogin={handleLogin}
              onUploadAudit={handleUploadAudit}
              onDownloadPdf={handleDownloadPdf}
              onPurgeRun={handlePurgeRun}
            />
        </div>
      </main>

      <StatusBar isDemoMode={isDemoMode} username={username} />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setScreen}
        onStartDemo={() => void handleStartDemo()}
        onToggleTheme={() => setDark((d) => !d)}
      />
    </div>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <SeralisShell />
    </QueryClientProvider>
  );
}
