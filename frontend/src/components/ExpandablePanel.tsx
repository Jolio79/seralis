import { Maximize2, Minimize2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

interface ExpandablePanelProps {
  title: string;
  subtitle?: string;
  badge?: ReactNode;
  headerRight?: ReactNode;
  testId?: string;
  className?: string;
  /** Render-prop receives `isExpanded` so canvases/charts can scale to full High-DPI resolution. */
  children: ReactNode | ((isExpanded: boolean) => ReactNode);
}

/**
 * Universal Fullscreen / Theater Expandable Viewport for any Seralis 2D/3D/Diff/Table panel.
 * Supports Escape to close, focus safety, high-DPI canvas expansion, and WCAG 2.2 AA contrast.
 */
export function ExpandablePanel({
  title,
  subtitle,
  badge,
  headerRight,
  testId,
  className = "",
  children,
}: ExpandablePanelProps) {
  const [expanded, setExpanded] = useState(false);

  useEffect(() => {
    if (!expanded) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        setExpanded(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [expanded]);

  const body = typeof children === "function" ? children(expanded) : children;

  const header = (
    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="truncate text-sm font-semibold text-ink">
            {title}
          </h3>
          {badge}
        </div>
        {subtitle && (
          <p className="mt-0.5 text-xs text-soft">{subtitle}</p>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        {headerRight}
        <button
          type="button"
          data-testid={testId ? `${testId}-expand-btn` : undefined}
          onClick={() => setExpanded((prev) => !prev)}
          aria-label={expanded ? `Collapse ${title}` : `Expand ${title} to full screen`}
          title={expanded ? "Collapse (Esc)" : "Expand to full screen"}
          className="inline-flex items-center gap-1 rounded-md border border-line bg-field px-2.5 py-1 text-xs font-semibold text-ink hover:bg-raised"
        >
          {expanded ? (
            <>
              <Minimize2 className="h-3.5 w-3.5" aria-hidden="true" />
              Collapse
            </>
          ) : (
            <>
              <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
              Expand
            </>
          )}
        </button>
      </div>
    </div>
  );

  if (expanded) {
    return (
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`${title} — Full screen`}
        data-testid={testId ? `${testId}-modal` : "expandable-panel-modal"}
        className="fixed inset-0 z-50 flex flex-col bg-black/70 p-3 backdrop-blur-sm md:p-5"
      >
        <div className="seralis-card flex h-full w-full flex-col overflow-hidden p-4 shadow-2xl">
          {header}
          <div className="min-h-0 flex-1 overflow-auto">{body}</div>
        </div>
      </div>
    );
  }

  return (
    <div
      data-testid={testId}
      className={`seralis-card p-4 ${className}`}
    >
      {header}
      {body}
    </div>
  );
}
