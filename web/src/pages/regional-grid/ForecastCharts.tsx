import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "../../components/ui/Badge";
import { EmptyState, Stat } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import { formatDt } from "./geo";
import { CONDITION_TAGS, PRIORITY_GROUPS, type ForecastDayMetrics, type OutlookStatus, type SpcHazardMetrics } from "./forecastMetrics";

const TOOLTIP = {
  contentStyle: {
    background: "var(--bg-card)",
    border: "1px solid var(--border-primary)",
    borderRadius: 4,
    fontSize: 12,
    color: "var(--text-primary)",
  },
};
const LEGEND = { wrapperStyle: { fontSize: 10, color: "var(--text-secondary)" } };
const CATEGORY_COLORS: Record<string, string> = {
  HIGH: "var(--accent-purple)",
  MDT: "var(--accent-red)",
  ENH: "var(--accent-orange)",
  SLGT: "var(--accent-yellow)",
  MRGL: "var(--accent-green)",
  TSTM: "var(--accent-cyan)",
};
const HAZARD_COLORS: Record<string, string> = {
  Tornado: "var(--accent-red)",
  Hail: "var(--accent-purple)",
  Wind: "var(--accent-cyan)",
  "All severe": "var(--accent-orange)",
};

/** Replaces the default daily table with priority-based forecast charts and SPC risk metrics. */
export function ForecastCharts({ metrics }: { metrics: ForecastDayMetrics }) {
  const conditionRows = PRIORITY_GROUPS.map(priority => {
    const row: Record<string, string | number> = { priority };
    for (const condition of metrics.condition_mentions) {
      const byPriority = condition.by_priority.find(item => item.priority === priority);
      row[condition.label] = byPriority?.count ?? 0;
    }
    return row;
  });
  const hasConditionMentions = metrics.condition_mentions.some(item => item.count > 0);

  return (
    <div className="mt-4 grid gap-4 xl:grid-cols-2">
      <Panel flush title="Forecast coverage by priority" description="Tracked locations compared with sites receiving a forecast for this day.">
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={metrics.priority_breakdown} margin={{ left: 0, right: 12, top: 8, bottom: 4 }}>
            <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
            <XAxis dataKey="priority" tick={{ fill: "var(--text-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
            <YAxis allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
            <Legend {...LEGEND} />
            <Bar dataKey="site_count" name="Tracked sites" fill="var(--text-muted)" radius={[3, 3, 0, 0]} isAnimationActive={false} />
            <Bar dataKey="forecasted_site_count" name="With forecast" fill="var(--accent-blue)" radius={[3, 3, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </Panel>

      <Panel flush title="Precipitation chance by priority" description="Average of each site's highest daily NWS probability-of-precipitation value.">
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={metrics.priority_breakdown} margin={{ left: 0, right: 12, top: 8, bottom: 4 }}>
            <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
            <XAxis dataKey="priority" tick={{ fill: "var(--text-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
            <YAxis domain={[0, 100]} unit="%" tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip {...TOOLTIP} formatter={(value) => [`${Number(value).toFixed(1)}%`, "Average peak chance"]} />
            <Bar dataKey="average_peak_precipitation" name="Average peak chance" fill="var(--accent-blue)" radius={[3, 3, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
        <p className="px-4 pb-3 text-[10px] text-fg-muted">
          Sites with any nonzero precipitation chance: {metrics.precipitation_site_count} of {metrics.forecasted_site_count}.
        </p>
      </Panel>

      <Panel flush title="Forecast-text condition mentions by priority"
        description="Unique sites whose NWS text includes these terms; categories can overlap and are not severity scores.">
        {!hasConditionMentions ? <EmptyState title="No keyword mentions" description="No storm, rain/flood, snow/ice, wind, heat/cold, or fire-weather terms were found in the selected day's NWS forecast text." /> : (
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={conditionRows} margin={{ left: 0, right: 12, top: 8, bottom: 18 }}>
              <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
              <XAxis dataKey="priority" tick={{ fill: "var(--text-muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
              <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
              <Legend {...LEGEND} />
              {CONDITION_TAGS.map((condition, index) => (
                <Bar key={condition.label} dataKey={condition.label} name={condition.chartLabel}
                  fill={["var(--accent-red)", "var(--accent-blue)", "var(--accent-cyan)", "var(--accent-orange)", "var(--accent-yellow)", "var(--accent-green)"][index]}
                  isAnimationActive={false} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        )}
      </Panel>

      <SpcOutlookCharts metrics={metrics} />
    </div>
  );
}

function SpcOutlookCharts({ metrics }: { metrics: ForecastDayMetrics }) {
  const spc = metrics.spc;
  if (!spc) {
    return (
      <Panel flush title="SPC severe outlook" description="Detailed site-matched outlooks are available for Days 1–3 only.">
        <EmptyState title="Beyond SPC Days 1–3" description="No separate site-matched SPC categorical, probability, or significant-event hatch product is included for this forecast day." />
      </Panel>
    );
  }

  const categories = spc.categorical
    .filter(category => category.category !== "None" && category.site_count > 0)
    .map(category => category.category);
  const categoricalRows = PRIORITY_GROUPS.map(priority => {
    const row: Record<string, string | number> = { priority };
    for (const category of categories) {
      row[category] = spc.categorical.find(item => item.category === category)
        ?.by_priority.find(item => item.priority === priority)?.count ?? 0;
    }
    return row;
  });
  const probabilityRows = PRIORITY_GROUPS.map(priority => {
    const row: Record<string, string | number | null> = { priority };
    for (const hazard of spc.hazards) {
      row[hazard.name] = hazard.by_priority.find(item => item.priority === priority)?.maximum_probability ?? null;
    }
    return row;
  });
  const hatchRows = PRIORITY_GROUPS.map(priority => {
    const row: Record<string, string | number> = { priority };
    for (const hazard of spc.hazards) {
      row[hazard.name] = hazard.by_priority.find(item => item.priority === priority)?.significant_hatch_site_count ?? 0;
    }
    return row;
  });
  const probabilityAvailable = spc.hazards.some(hazard => hazard.status !== "unavailable");
  const hatchAvailable = spc.hazards.some(hazard => hazard.status !== "unavailable");

  return (
    <Panel flush title={`SPC convective outlook · Day ${spc.day_index}`}
      description="Published SPC categories and probabilities matched to authorized site coordinates.">
      <div className="mb-3 flex flex-wrap items-center gap-2 px-4 pt-3">
        <StatusBadge status={spc.status} />
        <span className="text-[10px] text-fg-muted">{spc.coordinate_site_count} sites have coordinates for point-in-polygon matching.</span>
        <span className="text-[10px] text-fg-muted">
          Latest successful feed update: {spc.last_success_at ? formatDt(spc.last_success_at) : "unknown"}.
        </span>
      </div>
      {spc.status === "partial" || spc.status === "unavailable" ? (
        <p role="status" className="mx-4 mb-3 rounded-sm border border-status-warning-border bg-status-warning-bg px-3 py-2 text-[10px] text-status-warning-fg">
          Some SPC feeds are unavailable or stale. Missing bars are not a zero-risk assessment.
        </p>
      ) : null}

      {categories.length > 0 ? (
        <section className="px-3">
          <h4 className="mb-1 text-[11px] font-semibold text-fg">Categorical risk-area matches by priority</h4>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={categoricalRows} margin={{ left: 0, right: 10, top: 5, bottom: 5 }}>
              <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
              <XAxis dataKey="priority" tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 9 }} axisLine={false} tickLine={false} />
              <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
              <Legend {...LEGEND} />
              {categories.map(category => <Bar key={category} dataKey={category} name={category}
                fill={CATEGORY_COLORS[category] ?? "var(--text-muted)"} stackId="risk" isAnimationActive={false} />)}
            </BarChart>
          </ResponsiveContainer>
        </section>
      ) : spc.categorical_status === "unavailable" ? (
        <p className="px-4 py-3 text-[11px] text-fg-muted">SPC categorical data is unavailable.</p>
      ) : (
        <p className="px-4 py-3 text-[11px] text-fg-muted">No monitored coordinates intersect an SPC categorical risk area.</p>
      )}

      <div className="grid gap-3 p-3">
        {spc.hazards.map(hazard => <HazardMetricCard key={hazard.name} hazard={hazard} dayIndex={spc.day_index} />)}
      </div>

      {probabilityAvailable && (
        <section className="px-3 pb-3">
          <h4 className="mb-1 text-[11px] font-semibold text-fg">Highest published probability by priority</h4>
          <p className="mb-1 text-[10px] text-fg-muted">Chance of the event within 25 miles of a point; not facility-specific odds.</p>
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={probabilityRows} margin={{ left: 0, right: 12, top: 5, bottom: 5 }}>
              <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
              <XAxis dataKey="priority" tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis domain={[0, 100]} unit="%" tick={{ fill: "var(--text-muted)", fontSize: 9 }} axisLine={false} tickLine={false} />
              <Tooltip {...TOOLTIP} formatter={(value) => [value == null ? "No polygon match" : `${Number(value).toFixed(1)}%`, "Highest published probability"]} />
              <Legend {...LEGEND} />
              {spc.hazards.map(hazard => <Bar key={hazard.name} dataKey={hazard.name} name={hazard.name}
                fill={HAZARD_COLORS[hazard.name] ?? "var(--text-muted)"} isAnimationActive={false} />)}
            </BarChart>
          </ResponsiveContainer>
        </section>
      )}

      {hatchAvailable && (
        <section className="px-3 pb-4">
          <h4 className="mb-1 text-[11px] font-semibold text-fg">
            {spc.day_index < 3 ? "Significant-event hatch matches by priority" : "SPC significant-probability area matches by priority"}
          </h4>
          <p className="mb-1 text-[10px] text-fg-muted">
            {spc.day_index < 3
              ? "Hatching marks at least a 10% probability within 25 miles for significant events: EF2+ tornado, hail ≥2 in., or wind ≥74 mph."
              : "Day 3 uses the combined significant-probability / conditional-intensity product; it is not split into tornado, hail, and wind."}
          </p>
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={hatchRows} margin={{ left: 0, right: 12, top: 5, bottom: 5 }}>
              <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" vertical={false} />
              <XAxis dataKey="priority" tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 9 }} axisLine={false} tickLine={false} />
              <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
              <Legend {...LEGEND} />
              {spc.hazards.map(hazard => <Bar key={hazard.name} dataKey={hazard.name}
                name={`${hazard.name} ${spc.day_index < 3 ? "significant hatch" : "significant-probability area"}`}
                fill={HAZARD_COLORS[hazard.name] ?? "var(--text-muted)"} isAnimationActive={false} />)}
            </BarChart>
          </ResponsiveContainer>
        </section>
      )}
      <p className="px-4 pb-4 text-[10px] leading-4 text-fg-muted">
        SPC probability is the chance of an event within 25 miles of a point. Site counts are point-in-polygon matches at
        monitored site coordinates; they are not facility-specific odds. Day 3 publishes combined severe probabilities rather
        than separate tornado, hail, and wind probabilities.
      </p>
    </Panel>
  );
}

function HazardMetricCard({ hazard, dayIndex }: { hazard: SpcHazardMetrics; dayIndex: number }) {
  return (
    <div className="rounded-sm border border-line bg-canvas/30 p-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <h4 className="text-xs font-semibold text-fg">{hazard.name}</h4>
        <StatusBadge status={hazard.status} />
      </div>
      <div className="grid grid-cols-3 gap-px border border-line bg-line">
        <div className="bg-card px-2 py-2"><Stat label="Highest outlook" value={hazard.maximum_probability === null ? "—" : `${hazard.maximum_probability}%`} /></div>
        <div className="bg-card px-2 py-2"><Stat label="Probability area sites" value={hazard.probability_site_count} /></div>
        <div className="bg-card px-2 py-2"><Stat label={dayIndex < 3 ? "Significant hatch sites" : "Significant area sites"} value={hazard.significant_hatch_site_count} /></div>
      </div>
      {hazard.status === "empty" && <p className="mt-2 text-[10px] text-fg-muted">No published {hazard.name.toLowerCase()} outlook polygon intersects a monitored site coordinate.</p>}
      {hazard.status === "unavailable" && <p className="mt-2 text-[10px] text-status-warning-fg">This hazard feed is unavailable; zero values are not a no-risk finding.</p>}
    </div>
  );
}

function StatusBadge({ status }: { status: OutlookStatus }) {
  const tone = status === "current" ? "success"
    : status === "empty" ? "neutral"
      : status === "stale" || status === "partial" ? "warning" : "danger";
  const label = status === "current" ? "Current"
    : status === "empty" ? "No risk area returned"
      : status === "stale" ? "Stale last-good data"
        : status === "partial" ? "Partial data" : "Unavailable";
  return <Badge tone={tone}>{label}</Badge>;
}
