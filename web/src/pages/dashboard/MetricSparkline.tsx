import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { AxisDomainItem, NumberDomain } from "recharts";
import { formatInChicago } from "../../utils/timezone";

export type SparkPoint = { t: number; value: number };

const HEIGHT = 36;
const ZERO_BASELINE: [AxisDomainItem, AxisDomainItem] = [0, "dataMax"];
const tooltipTime = (t: number) => formatInChicago(new Date(t), { weekday: "short", hour: "numeric", timeZone: "America/Chicago" });

/**
 * Stat-tile trend: one series in the de-emphasis ink with the latest point in the accent, on a real time axis (missing
 * hours stay gaps) with a zero baseline. Hovering shows a crosshair and the hour's value. The accessible name summarizes
 * the range, since the tile's own number is the current value.
 */
export function MetricSparkline({ points, label, windowStart, windowEnd, period = "hourly high over 7 days", formatTime = tooltipTime, yDomain = ZERO_BASELINE }: {
  points: SparkPoint[];
  label: string;
  windowStart: number;
  windowEnd: number;
  /** What each point is, for the accessible summary. */
  period?: string;
  formatTime?: (t: number) => string;
  /** Y-axis range: two bounds, or a function of the data's [min, max]. */
  yDomain?: [AxisDomainItem, AxisDomainItem] | ((data: NumberDomain) => NumberDomain);
}) {
  if (points.length < 2) {
    return <p className="flex h-9 items-end text-[11px] text-fg-muted">Collecting trend data…</p>;
  }
  const values = points.map(point => point.value);
  const last = points[points.length - 1];
  const summary = `${label}, ${period}: lowest ${Math.min(...values)}, highest ${Math.max(...values)}, latest ${last.value}.`;

  return (
    <div role="img" aria-label={summary} className="text-fg-muted">
      <ResponsiveContainer width="100%" height={HEIGHT}>
        <AreaChart data={points} margin={{ top: 4, right: 4, bottom: 0, left: 4 }}>
          <XAxis dataKey="t" type="number" scale="time" domain={[windowStart, windowEnd]} hide />
          <YAxis domain={yDomain} hide />
          <Tooltip cursor={{ stroke: "var(--border-primary)", strokeWidth: 1 }} isAnimationActive={false} content={props => <SparkTooltip {...props} formatTime={formatTime} />} />
          <Area type="monotone" dataKey="value" stroke="currentColor" strokeWidth={1.5} fill="currentColor" fillOpacity={0.08} isAnimationActive={false}
            dot={props => props.index === points.length - 1
              ? <circle key="last" cx={props.cx} cy={props.cy} r={3} fill="var(--accent-cyan)" stroke="var(--bg-card)" strokeWidth={2} />
              : <g key={props.index} />}
            activeDot={{ r: 3, fill: "var(--text-primary)", stroke: "var(--bg-card)", strokeWidth: 2 }} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

function SparkTooltip({ active, payload, formatTime }: { active?: boolean; payload?: readonly { payload?: unknown }[]; formatTime: (t: number) => string }) {
  const point = active ? payload?.[0]?.payload as SparkPoint | undefined : undefined;
  if (!point) return null;
  return (
    <div className="rounded-sm border border-line bg-card px-2 py-1 text-[11px] whitespace-nowrap text-fg-secondary shadow-md">
      {formatTime(point.t)} · <span className="font-semibold text-fg tabular-nums">{point.value}</span>
    </div>
  );
}
