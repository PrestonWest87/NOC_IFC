import type { ReactNode, TdHTMLAttributes, ThHTMLAttributes } from "react";
import { Radio, RadioGroup } from "@headlessui/react";
import type { LucideIcon } from "lucide-react";
import { cx } from "../../utils/cx";
import { TONE_TEXT, type Tone } from "./tones";

/** Labeled figure, e.g. "Open incidents 07". Lay several out with `flex divide-x divide-line`. */
export function Stat({ label, value, hint, tone = "neutral", className }: {
  label: ReactNode; value: ReactNode; hint?: ReactNode; tone?: Tone; className?: string;
}) {
  return (
    <div className={cx("min-w-0", className)}>
      <span className="block text-[10px] font-semibold tracking-[.1em] text-fg-muted uppercase">{label}</span>
      <strong className={cx("mt-1 block text-lg font-semibold tabular-nums", tone === "neutral" ? "text-fg" : TONE_TEXT[tone])}>{value}</strong>
      {hint && <span className="mt-0.5 block text-[11px] text-fg-muted">{hint}</span>}
    </div>
  );
}

/** Horizontally scrollable table with the app's header, row rule, and hover styling. `compact` tightens cell padding for wide tables. */
export function Table({ minWidth = 640, compact = false, className, children }: { minWidth?: number; compact?: boolean; className?: string; children: ReactNode }) {
  return (
    <div className={cx("overflow-x-auto", className)}>
      <table style={{ minWidth }} className={cx(
        "w-full border-collapse text-left text-xs [&_tbody_tr]:border-t [&_tbody_tr]:border-line [&_tbody_tr]:transition-colors [&_tbody_tr:hover]:bg-surface-raised/50",
        compact && "[&_td]:px-3 [&_td:first-child]:pl-5 [&_td:last-child]:pr-5 [&_th]:px-3 [&_th:first-child]:pl-5 [&_th:last-child]:pr-5",
      )}>
        {children}
      </table>
    </div>
  );
}

export function Th({ className, ...props }: ThHTMLAttributes<HTMLTableCellElement>) {
  return <th className={cx("px-5 py-3 text-[10px] font-medium tracking-[.08em] text-fg-muted uppercase", className)} {...props} />;
}

export function Td({ className, ...props }: TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cx("px-5 py-3 text-fg-secondary", className)} {...props} />;
}

/** Placeholder block for content that is loading. */
export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("animate-pulse rounded-sm bg-surface-raised", className)} aria-hidden />;
}

/** Message for an empty list or a view with nothing to show, with an optional next step. */
export function EmptyState({ icon: Icon, title, description, action, className }: {
  icon?: LucideIcon; title: ReactNode; description?: ReactNode; action?: ReactNode; className?: string;
}) {
  return (
    <div className={cx("flex flex-col items-center gap-2 px-6 py-10 text-center", className)}>
      {Icon && <Icon className="mb-1 size-6 text-fg-muted" strokeWidth={1.5} aria-hidden />}
      <p className="text-sm font-semibold text-fg">{title}</p>
      {description && <p className="max-w-sm text-xs text-fg-muted">{description}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

/** Small option switch, e.g. "24 hours / 7 days" in a panel header: a Headless UI radio group (arrow keys move the choice). */
export function SegmentedControl<T extends string>({ options, value, onChange, label }: {
  options: readonly { id: T; label: string }[];
  value: T;
  onChange: (id: T) => void;
  /** Accessible name for the group. */
  label: string;
}) {
  return (
    <RadioGroup value={value} onChange={onChange} aria-label={label} className="inline-flex gap-1 text-[11px]">
      {options.map(option => (
        <Radio key={option.id} value={option.id}
          className="cursor-pointer border-b border-transparent px-2 py-1 text-fg-muted transition-colors duration-150 data-checked:border-accent-cyan data-checked:font-semibold data-checked:text-fg data-hover:text-fg">
          {option.label}
        </Radio>
      ))}
    </RadioGroup>
  );
}
