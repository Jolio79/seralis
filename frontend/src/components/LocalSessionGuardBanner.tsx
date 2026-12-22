import { AlertTriangle, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

const isDemoBuild = import.meta.env.MODE === "demo";

type GuardStatus = "ok" | "expired" | "offline";

export function LocalSessionGuardBanner({ isDemoMode }: { isDemoMode: boolean }) {
  const [status, setStatus] = useState<GuardStatus>("ok");

  const checkSession = useCallback(async () => {
    if (isDemoBuild || isDemoMode || typeof fetch === "undefined") return;
    try {
      const r = await fetch("/api/v1/audits", { credentials: "include" });
      if (r.status === 401) {
        setStatus("expired");
      } else if (r.ok) {
        setStatus("ok");
      }
    } catch {
      setStatus("offline");
    }
  }, [isDemoMode]);

  useEffect(() => {
    if (isDemoBuild || isDemoMode) return;
    const init = window.setTimeout(() => {
      void checkSession();
    }, 1500);
    const id = window.setInterval(() => {
      void checkSession();
    }, 30000);
    return () => {
      window.clearTimeout(init);
      window.clearInterval(id);
    };
  }, [checkSession, isDemoMode]);

  if (status === "ok" || isDemoBuild || isDemoMode) return null;

  return (
    <div
      role="alert"
      data-testid="local-session-guard-banner"
      className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn/40 bg-warn/15 px-3 py-2 text-xs text-warn"
    >
      <span className="inline-flex items-center gap-2 font-medium">
        <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden="true" />
        {status === "expired"
          ? "Sign in on the Import page to audit your own files. The sample audit works without an account."
          : "The local Seralis server is not responding. Restart it, then check again."}
      </span>
      <button
        type="button"
        onClick={() => void checkSession()}
        className="inline-flex items-center gap-1 rounded-md border border-warn/40 bg-field px-2 py-1 text-2xs font-semibold text-warn hover:bg-raised"
      >
        <RefreshCw className="h-3 w-3" aria-hidden="true" />
        Check again
      </button>
    </div>
  );
}
