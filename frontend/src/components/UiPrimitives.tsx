import { Moon, ShieldAlert, Sun } from "lucide-react";
import type { RemediationRisk, Severity } from "../api/client";

/** From the hottest to the calmest: the eye goes to what matters first. */
const SEV_STYLES: Record<Severity, string> = {
  critical: "bg-alert text-on-alert border-alert",
  high: "bg-alert/10 text-alert border-alert/40",
  medium: "bg-warn/10 text-warn border-warn/40",
  low: "text-body border-line-strong",
  info: "text-soft border-line",
};

const RISK_STYLES: Record<RemediationRisk, string> = {
  LOCKOUT_RISK: "bg-alert/15 text-alert border-alert/40",
  MAINTENANCE_WINDOW: "bg-warn/15 text-warn border-warn/40",
  SAFE_LIVE: "bg-raised text-ok border-ok/40",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-2xs font-semibold uppercase tracking-wide ${SEV_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}

export function RiskBadge({ risk }: { risk: RemediationRisk }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-2xs font-semibold ${RISK_STYLES[risk]}`}
    >
      {risk}
    </span>
  );
}

export function KpiCard({
  label,
  value,
  subtitle,
  tone = "default",
}: {
  label: string;
  value: string | number;
  subtitle?: string;
  tone?: "default" | "accent" | "danger" | "success";
}) {
  const toneClass =
    tone === "danger"
      ? "text-alert"
      : tone === "success"
        ? "text-ok"
        : tone === "accent"
          ? "text-ok"
          : "text-ink";

  return (
    <div className="seralis-panel rounded-xl p-5">
      <p className="font-mono text-2xs font-semibold uppercase tracking-widest text-soft">
        {label}
      </p>
      <p className={`seralis-mono-num mt-1.5 text-2xl font-bold tracking-tight ${toneClass}`}>
        {value}
      </p>
      {subtitle ? (
        <p className="mt-1 text-xs text-soft">{subtitle}</p>
      ) : null}
    </div>
  );
}

export function DryRunBanner() {
  return (
    <div
      role="note"
      className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-xs text-warn"
    >
      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <span>
        <strong>DRY-RUN ONLY [SG-04]:</strong> validate each CLI block in pre-production or in a
        maintenance window before you run it. Seralis never applies a change
        to a network device.
      </span>
    </div>
  );
}

export function ThemeToggle({
  dark,
  onToggle,
  className = "",
}: {
  dark: boolean;
  onToggle: () => void;
  className?: string;
}) {
  const label = dark ? "Switch to the light theme" : "Switch to the dark theme";
  return (
    <button type="button" onClick={onToggle} aria-label={label} title={label} className={className}>
      {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
    </button>
  );
}
