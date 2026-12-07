import type { ReactNode } from "react";
import { cx } from "../../utils/cx";

export type BarRow = { key: string; label: ReactNode; value: number; display?: ReactNode; detail?: ReactNode };

/**
 * Ranked list of named amounts: a label, a bar scaled to the largest value, and the figure. One hue (the bar carries
 * magnitude, the label carries identity) on a lighter track. With `onSelect`, rows are buttons and `selected` is marked.
 */
export function BarList({ rows, label, selected, onSelect, empty = "No data" }: {
  rows: BarRow[];
  /** Accessible name of the list. */
  label: string;
  selected?: string | null;
  onSelect?: (key: string) => void;
  empty?: string;
}) {
  if (rows.length === 0) return <p className="py-6 text-center text-xs text-fg-muted">{empty}</p>;
  const max = Math.max(...rows.map(row => row.value), 1);
  return (
    <ul aria-label={label} className="grid gap-0.5">
      {rows.map(row => {
        const content = (
          <>
            <span className="flex items-baseline justify-between gap-3">
              <span className="min-w-0 truncate text-xs text-fg">{row.label}</span>
              <span className="shrink-0 text-xs font-semibold text-fg tabular-nums">{row.display ?? row.value.toLocaleString()}</span>
            </span>
            <span className="mt-1 block h-1.5 overflow-hidden rounded-full bg-surface-raised" aria-hidden>
              <span className="block h-full rounded-full bg-accent-cyan/80" style={{ width: `${Math.max(2, (row.value / max) * 100)}%` }} />
            </span>
            {row.detail && <span className="mt-1 block text-[11px] text-fg-muted">{row.detail}</span>}
          </>
        );
        return (
          <li key={row.key}>
            {onSelect ? (
              <button type="button" aria-pressed={selected === row.key} onClick={() => onSelect(row.key)}
                className={cx("block w-full rounded-sm border-l-2 px-3 py-2 text-left transition-colors",
                  selected === row.key ? "border-accent-cyan bg-surface-raised/60" : "border-transparent hover:bg-surface-raised/40")}>
                {content}
              </button>
            ) : <div className="px-3 py-2">{content}</div>}
          </li>
        );
      })}
    </ul>
  );
}
