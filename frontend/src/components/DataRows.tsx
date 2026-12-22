import type { ReactNode } from "react";

export interface DataRow {
  name: string;
  value: ReactNode;
  /** `accent`: this waits for you. `alert`: a limit is missed. */
  tone?: "accent" | "alert";
}

/** Name on the left, figure on the right: the same reading on every Seralis card. */
export function DataRows({ rows }: { rows: DataRow[] }) {
  return (
    <dl className="text-xs">
      {rows.map(({ name, value, tone }) => (
        <div key={name} className="flex justify-between gap-4 border-t border-line py-2">
          <dt className="text-soft">{name}</dt>
          <dd
            className={`text-right font-mono ${tone === "accent" ? "text-accent" : tone === "alert" ? "text-alert" : "text-ink"}`}
          >
            {value}
          </dd>
        </div>
      ))}
    </dl>
  );
}
