import type { ReactNode } from "react";
import { cx } from "../../utils/cx";
import { RISK_LEVELS, type RiskLevel, type Tone } from "./tones";

const TONE_BADGE: Record<Tone, string> = {
  neutral: "bg-surface-raised text-fg-secondary",
  accent: "bg-accent-cyan/15 text-accent-cyan",
  info: "bg-accent-blue/15 text-accent-blue",
  success: "bg-accent-green/15 text-accent-green",
  warning: "bg-accent-yellow/15 text-accent-yellow",
  alert: "bg-accent-orange/15 text-accent-orange",
  danger: "bg-accent-red/15 text-accent-red",
  violet: "bg-accent-purple/15 text-accent-purple",
};

const TONE_DOT: Record<Tone, string> = {
  neutral: "bg-fg-muted",
  accent: "bg-accent-cyan",
  info: "bg-accent-blue",
  success: "bg-accent-green",
  warning: "bg-accent-yellow",
  alert: "bg-accent-orange",
  danger: "bg-accent-red",
  violet: "bg-accent-purple",
};

/** Small uppercase status label. */
export function Badge({ tone = "neutral", className, children }: { tone?: Tone; className?: string; children: ReactNode }) {
  return (
    <span className={cx("inline-flex items-center gap-1 rounded-sm px-1.5 py-0.5 text-[10px] font-semibold tracking-[.06em] whitespace-nowrap uppercase", TONE_BADGE[tone], className)}>
      {children}
    </span>
  );
}

/** Colored dot with an optional label. `pulse` draws a soft ping for live or attention states. */
export function StatusDot({ tone = "neutral", pulse = false, className, children }: {
  tone?: Tone; pulse?: boolean; className?: string; children?: ReactNode;
}) {
  return (
    <span className={cx("inline-flex items-center gap-2 text-[11px] text-fg-secondary", className)}>
      <span className="relative flex size-2 shrink-0" aria-hidden>
        {pulse && <span className={cx("absolute inset-0 animate-ping rounded-full opacity-60 [animation-duration:2.5s]", TONE_DOT[tone])} />}
        <span className={cx("relative size-2 rounded-full", TONE_DOT[tone])} />
      </span>
      {children}
    </span>
  );
}

const RISK_BADGE: Record<RiskLevel, string> = {
  GREEN: "bg-shade-green text-risk-green",
  BLUE: "bg-shade-blue text-risk-blue",
  YELLOW: "bg-shade-yellow text-risk-yellow",
  ORANGE: "bg-shade-orange text-risk-orange",
  RED: "bg-shade-red text-risk-red",
};

/** Risk level badge using the dedicated risk palette. Unknown values render as a neutral badge. */
export function RiskBadge({ level, className }: { level: string | null | undefined; className?: string }) {
  const normalized = String(level ?? "").toUpperCase() as RiskLevel;
  if (!RISK_LEVELS.includes(normalized)) return <Badge className={className}>{level || "Unknown"}</Badge>;
  return (
    <span className={cx("inline-flex items-center rounded-sm px-1.5 py-0.5 text-[10px] font-bold tracking-[.08em]", RISK_BADGE[normalized], className)}>
      {normalized}
    </span>
  );
}

const NOTICE: Record<"info" | "success" | "warning" | "danger", string> = {
  info: "border-accent-blue/40 bg-accent-blue/10",
  success: "border-accent-green/40 bg-accent-green/10",
  warning: "border-accent-yellow/40 bg-accent-yellow/10",
  danger: "border-accent-red/40 bg-accent-red/10",
};

/** Inline message for a form or section result. `danger` is announced immediately (`role="alert"`). */
export function Notice({ tone = "info", className, children }: {
  tone?: keyof typeof NOTICE; className?: string; children: ReactNode;
}) {
  return (
    <div role={tone === "danger" ? "alert" : "status"} className={cx("rounded-sm border px-3 py-2 text-xs leading-5 text-fg", NOTICE[tone], className)}>
      {children}
    </div>
  );
}
