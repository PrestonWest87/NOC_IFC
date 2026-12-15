import { cx } from "../../utils/cx";
import { Tooltip } from "../ui/Tooltip";

export type Level = "ok" | "warn" | "down" | "unknown";

const LEVEL_DOT: Record<Level, string> = { ok: "bg-accent-green", warn: "bg-accent-yellow", down: "bg-accent-red", unknown: "bg-fg-muted" };
const LEVEL_WORD: Record<Level, string> = { ok: "OK", warn: "Degraded", down: "Down", unknown: "Unknown" };

function Dot({ level }: { level: Level }) {
  return (
    <span className="relative flex size-2 shrink-0" aria-hidden>
      {level === "down" && <span className={cx("absolute inset-0 animate-ping rounded-full opacity-70", LEVEL_DOT[level])} />}
      <span className={cx("relative size-2 rounded-full transition-colors duration-500", LEVEL_DOT[level])} />
    </span>
  );
}

/**
 * One status-bar metric: a dot for the overall level, a label, and a short value. Hovering or focusing it lists
 * each part with its own level. The accessible name carries the same details, since the tooltip is hidden from
 * assistive technology.
 */
export function StatusMetric({ label, level, value, detail, onClick }: {
  label: string; level: Level; value: string; detail: { level: Level; text: string }[]; onClick?: () => void;
}) {
  const name = `${label}: ${LEVEL_WORD[level]}${value ? ` (${value})` : ""}. ${detail.map(line => line.text).join(". ")}`;
  const className = "inline-flex items-center gap-1.5 rounded-sm px-1.5 py-1 text-[11px] font-medium text-fg-secondary outline-offset-2";
  const body = <>
    <Dot level={level} />
    <span className="hidden sm:inline">{label}</span>
    {value && <span className="font-mono text-fg tabular-nums">{value}</span>}
  </>;
  return (
    <Tooltip wide interactive content={
      <span className="grid gap-1 py-0.5">
        {detail.map((line, index) => <span key={index} className="flex items-start gap-2"><span className="mt-1"><Dot level={line.level} /></span>{line.text}</span>)}
        {onClick && <span className="mt-0.5 text-fg-muted">Select to open</span>}
      </span>
    }>
      {onClick
        ? <button type="button" aria-label={name} onClick={onClick} className={cx(className, "cursor-pointer hover:bg-surface-raised")}>{body}</button>
        : <span tabIndex={0} aria-label={name} className={cx(className, "cursor-default")}>{body}</span>}
    </Tooltip>
  );
}
