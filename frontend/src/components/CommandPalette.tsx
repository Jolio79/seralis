import { Command, Play, Search, SunMoon, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { ALL_NAV_ITEMS, doorLabel, type ScreenKey } from "./navigation";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (screen: ScreenKey) => void;
  onStartDemo: () => void;
  onToggleTheme: () => void;
}

interface CommandEntry {
  id: string;
  label: string;
  category: string;
  keywords: string;
  run: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onStartDemo,
  onToggleTheme,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);

  const entries = useMemo<CommandEntry[]>(() => {
    const go = (key: ScreenKey) => () => {
      onNavigate(key);
      onClose();
    };
    const navEntries: CommandEntry[] = ALL_NAV_ITEMS.map((item) => ({
      id: `nav-${item.key}`,
      label: item.title ? `${item.label} : ${item.title}` : item.label,
      category: doorLabel(item.door),
      keywords: `${item.label} ${item.title ?? ""} ${item.keywords} ${doorLabel(item.door)}`.toLowerCase(),
      run: go(item.key),
    }));
    const quickTools: CommandEntry[] = [
      {
        id: "act-demo",
        label: "Load the sample audit (offline)",
        category: "Action Rapide",
        keywords: "demo rfc 5737 exemple charger",
        run: () => {
          onStartDemo();
          onClose();
        },
      },
      {
        id: "act-theme",
        label: "Switch theme (dark or light)",
        category: "Apparence",
        keywords: "theme dark light night day",
        run: () => {
          onToggleTheme();
          onClose();
        },
      },
    ];
    return [...quickTools, ...navEntries];
  }, [onNavigate, onClose, onStartDemo, onToggleTheme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((e) => e.keywords.includes(q) || e.label.toLowerCase().includes(q));
  }, [entries, query]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        onClose();
      } else if (ev.key === "ArrowDown" && filtered.length > 0) {
        ev.preventDefault();
        setActiveIdx((i) => (i + 1) % filtered.length);
      } else if (ev.key === "ArrowUp" && filtered.length > 0) {
        ev.preventDefault();
        setActiveIdx((i) => (i - 1 + filtered.length) % filtered.length);
      } else if (ev.key === "Enter" && filtered[activeIdx]) {
        ev.preventDefault();
        filtered[activeIdx].run();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose, filtered, activeIdx]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-20 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Seralis command palette"
        data-testid="command-palette-dialog"
        onClick={(e) => e.stopPropagation()}
        className="seralis-panel w-full max-w-lg overflow-hidden rounded-xl shadow-2xl"
      >
        <div className="flex items-center gap-2 border-b border-line px-3.5 py-2.5">
          <Search className="h-4 w-4 text-soft" aria-hidden="true" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Go to a page (audit, map, pqc, report)..."
            aria-label="Search a Seralis command"
            className="w-full bg-transparent text-xs text-ink placeholder:text-soft focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close the command palette"
            className="rounded-md p-1 text-soft hover:bg-raised"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        <ul
          role="listbox"
          aria-label="Available commands"
          className="max-h-72 divide-y divide-line overflow-y-auto"
        >
          {filtered.map((entry, idx) => (
            <li key={entry.id} role="option" aria-selected={idx === activeIdx}>
              <button
                type="button"
                onClick={entry.run}
                onMouseEnter={() => setActiveIdx(idx)}
                className={`flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs ${
                  idx === activeIdx
                    ? "bg-accent/12"
                    : "hover:bg-accent/10"
                }`}
              >
                <span className="flex items-center gap-2 font-medium text-ink">
                  {entry.id === "act-demo" ? (
                    <Play className="h-3.5 w-3.5 text-soft" />
                  ) : entry.id === "act-theme" ? (
                    <SunMoon className="h-3.5 w-3.5 text-warn" />
                  ) : (
                    <Command className="h-3.5 w-3.5 text-soft" />
                  )}
                  {entry.label}
                </span>
                <span className="font-mono text-2xs uppercase tracking-wider text-soft">
                  {entry.category}
                </span>
              </button>
            </li>
          ))}
          {filtered.length === 0 ? (
            <li className="px-4 py-6 text-center text-xs text-soft">
              Nothing matches "{query}".
            </li>
          ) : null}
        </ul>
      </div>
    </div>
  );
}
