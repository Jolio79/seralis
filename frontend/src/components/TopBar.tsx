import { Maximize2, Minimize2, Search } from "lucide-react";
import { useEffect, useRef } from "react";
import { ThemeToggle } from "./UiPrimitives";
import { ALL_NAV_ITEMS, DOORS, navItem, type ScreenKey } from "./navigation";
import { SeralisMark } from "./SeralisMark";

const TOOL =
  "inline-flex h-9 items-center gap-2 rounded-lg border border-line px-2.5 text-xs text-soft hover:border-line-strong hover:text-ink";

interface TopBarProps {
  screen: ScreenKey;
  onSelect: (key: ScreenKey) => void;
  focusMode: boolean;
  onToggleFocus: () => void;
  onOpenPalette: () => void;
  dark: boolean;
  onToggleTheme: () => void;
}

/** The doors, then the pages behind the open one. */
export function TopBar({ screen, onSelect, focusMode, onToggleFocus, onOpenPalette, dark, onToggleTheme }: TopBarProps) {
  const door = navItem(screen).door;
  const pages = ALL_NAV_ITEMS.filter((i) => i.door === door);
  const current = useRef<HTMLButtonElement | null>(null);

  // On a phone the row of pages scrolls sideways: keep the open one in view.
  useEffect(() => {
    current.current?.scrollIntoView?.({ block: "nearest", inline: "center" });
  }, [screen]);

  return (
    <header className="shrink-0">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-line bg-canvas px-4 py-2 md:px-7">
        <div className="flex items-center gap-3">
          <SeralisMark />
          <span className="text-xs font-semibold tracking-[0.14em] text-ink">SERALIS</span>
        </div>
        <nav aria-label="Sections" className="order-last -mx-1 flex w-full gap-x-5 overflow-x-auto px-1 lg:order-none lg:ml-3 lg:w-auto">
          {DOORS.map((d) => {
            const active = d.key === door;
            return (
              <button
                key={d.key}
                type="button"
                data-testid={`door-${d.key}`}
                aria-current={active ? "true" : undefined}
                onClick={() => onSelect(d.first)}
                className={`min-h-11 shrink-0 border-b-2 text-xs whitespace-nowrap ${
                  active ? "border-accent font-semibold text-ink" : "border-transparent text-soft hover:text-ink"
                }`}
              >
                {d.label}
              </button>
            );
          })}
        </nav>
        <div className="ml-auto flex items-center gap-2">
          <button type="button" data-testid="open-command-palette-btn" onClick={onOpenPalette} className={TOOL}>
            <Search className="h-4 w-4" aria-hidden="true" />
            <span className="hidden sm:inline">Search</span>
            <kbd className="hidden font-mono text-2xs text-dim sm:inline">Ctrl K</kbd>
          </button>
          <button
            type="button"
            data-testid="toggle-focus-mode-btn"
            onClick={onToggleFocus}
            aria-pressed={focusMode}
            aria-label="Full width"
            title="Full width"
            className={`${TOOL} max-md:hidden`}
          >
            {focusMode ? <Minimize2 className="h-4 w-4" aria-hidden="true" /> : <Maximize2 className="h-4 w-4" aria-hidden="true" />}
          </button>
          <ThemeToggle dark={dark} onToggle={onToggleTheme} className={TOOL} />
        </div>
      </div>
      {pages.length > 1 ? (
        <nav
          aria-label="Pages in this section"
          className="flex gap-x-6 overflow-x-auto border-b border-line bg-bar px-4 md:px-7"
        >
          {pages.map((item) => {
            const active = item.key === screen;
            return (
              <button
                key={item.key}
                ref={active ? current : undefined}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => onSelect(item.key)}
                className={`min-h-11 shrink-0 text-xs whitespace-nowrap ${active ? "font-semibold text-ink" : "text-soft hover:text-ink"}`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      ) : null}
    </header>
  );
}
