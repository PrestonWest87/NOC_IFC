import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge } from "../../components/ui/Badge";
import { EmptyState, Stat } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import { formatDt } from "./geo";
import {
  CONDITION_TAGS,
  PRIORITY_GROUPS,
  type ForecastDayMetrics,
  type OutlookStatus,
  type SiteTypeForecastBreakdown,
  type SpcHazardMetrics,
} from "./forecastMetrics";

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

/** Renders selected-day priority charts and SPC metrics in the current all-site or selected-type scope. */
export function ForecastCharts({ metrics, compact = false }: { metrics: ForecastDayMetrics; compact?: boolean }) {
  const selectedTypes = metrics.site_type_breakdowns.map(item => item.site_type);
  const hasTypeFilter = selectedTypes.length > 0;
  const scopeDescription = hasTypeFilter
    ? `Selected types only: ${selectedTypes.join(", ")}.`
    : "All authorized site types.";
  const scopeTitle = hasTypeFilter ? " · selected types only" : "";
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
    <div className={compact ? "grid gap-3 md:grid-cols-2" : "mt-4 grid gap-4 xl:grid-cols-2"}>
      <Panel flush title={`Forecast coverage by priority${scopeTitle}`}
        description={`Tracked locations compared with sites receiving a forecast for this day. ${scopeDescription}`}>
        <ResponsiveContainer width="100%" height={compact ? 180 : 250}>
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

      <Panel flush title={`Precipitation chance by priority${scopeTitle}`}
        description={`Average of each site's highest daily NWS probability-of-precipitation value. ${scopeDescription}`}>
        <ResponsiveContainer width="100%" height={compact ? 180 : 250}>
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

      <Panel flush title={`Forecast-text condition mentions by priority${scopeTitle}`}
        description={`Unique sites whose NWS text includes these terms; categories can overlap and are not severity scores. ${scopeDescription}`}>
        {!hasConditionMentions ? <EmptyState title="No keyword mentions" description="No storm, rain/flood, snow/ice, wind, heat/cold, or fire-weather terms were found in the selected day's NWS forecast text." /> : (
          <ResponsiveContainer width="100%" height={compact ? 220 : 300}>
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

      <SpcOutlookCharts metrics={metrics} compact={compact} />
      {!compact && <SiteTypeBreakdownCharts breakdowns={metrics.site_type_breakdowns} />}
    </div>
  );
}

function SiteTypeBreakdownCharts({ breakdowns }: { breakdowns: SiteTypeForecastBreakdown[] }) {
  if (breakdowns.length === 0) return null;

  const chartHeight = Math.max(220, Math.min(560, breakdowns.length * 28));
  const conditionTags = CONDITION_TAGS.filter(tag => breakdowns.some(type =>
    type.condition_mentions.find(condition => condition.label === tag.label)?.count));
  const conditionRows = breakdowns.map(type => {
    const row: Record<string, string | number> = { site_type: type.site_type };
    for (const tag of conditionTags) {
      row[tag.label] = type.condition_mentions.find(condition => condition.label === tag.label)?.count ?? 0;
    }
    return row;
  });
  const spcBreakdowns = breakdowns.filter((type): type is SiteTypeForecastBreakdown & { spc: NonNullable<SiteTypeForecastBreakdown["spc"]> } => !!type.spc);
  const hazardNames = [...new Set(spcBreakdowns.flatMap(type => type.spc.hazards.map(hazard => hazard.name)))];
  const availableHazardNames = hazardNames.filter(name => spcBreakdowns.some(type =>
    type.spc.hazards.some(hazard => hazard.name === name && hazard.status !== "unavailable")));
  const categoricalAvailable = spcBreakdowns.some(type => type.spc.categorical_status !== "unavailable");
  const hasUnavailableSpcData = spcBreakdowns.some(type =>
    type.spc.status === "partial" || type.spc.status === "unavailable"
    || type.spc.categorical_status === "partial" || type.spc.categorical_status === "unavailable"
    || type.spc.hazards.some(hazard => hazard.status === "partial" || hazard.status === "unavailable"));
  const probabilityRows = spcBreakdowns.map(type => {
    const row: Record<string, string | number | null> = { site_type: type.site_type };
    for (const name of availableHazardNames) {
      const hazard = type.spc.hazards.find(item => item.name === name);
      row[name] = hazard?.status === "unavailable" ? null : hazard?.maximum_probability ?? null;
    }
    return row;
  });
  const hatchRows = spcBreakdowns.map(type => {
    const row: Record<string, string | number | null> = { site_type: type.site_type };
    for (const name of availableHazardNames) {
      const hazard = type.spc.hazards.find(item => item.name === name);
      row[name] = hazard?.status === "unavailable" ? null : hazard?.significant_hatch_site_count ?? null;
    }
    return row;
  });
  const categoryNames = [...new Set(spcBreakdowns.flatMap(type =>
    type.spc.categorical.filter(category => type.spc.categorical_status !== "unavailable"
      && category.category !== "None" && category.site_count > 0)
      .map(category => category.category)))];
  const categoryRows = spcBreakdowns.map(type => {
    const row: Record<string, string | number | null> = { site_type: type.site_type };
    for (const category of categoryNames) {
      row[category] = type.spc.categorical_status === "unavailable"
        ? null
        : type.spc.categorical.find(item => item.category === category)?.site_count ?? 0;
    }
    return row;
  });

  return (
    <div className="xl:col-span-2 grid gap-4 md:grid-cols-2">
      <Panel flush title="Forecast coverage by selected site type" description="Tracked locations compared with sites receiving a forecast for this day.">
        <ResponsiveContainer width="100%" height={chartHeight}>
          <BarChart data={breakdowns} layout="vertical" margin={{ left: 0, right: 12, top: 4, bottom: 4 }}>
            <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
            <XAxis type="number" allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <YAxis type="category" dataKey="site_type" width={132} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
            <Legend {...LEGEND} />
            <Bar dataKey="site_count" name="Tracked sites" fill="var(--text-muted)" isAnimationActive={false} />
            <Bar dataKey="forecasted_site_count" name="With forecast" fill="var(--accent-blue)" isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </Panel>

      <Panel flush title="Average peak precipitation by selected site type"
        description="Average daily peak NWS precipitation chance across sites with available probability values.">
        <ResponsiveContainer width="100%" height={chartHeight}>
          <BarChart data={breakdowns} layout="vertical" margin={{ left: 0, right: 16, top: 4, bottom: 4 }}>
            <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
            <XAxis type="number" domain={[0, 100]} unit="%" tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <YAxis type="category" dataKey="site_type" width={132} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip {...TOOLTIP} formatter={value => [value == null ? "No POP data" : `${Number(value).toFixed(1)}%`, "Average peak chance"]} />
            <Bar dataKey="average_peak_precipitation" name="Average peak chance" fill="var(--accent-blue)" isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
        <p className="px-4 pb-3 text-[10px] text-fg-muted">
          Sites with nonzero precipitation chance: {breakdowns.reduce((sum, type) => sum + type.precipitation_site_count, 0)} across the selected types.
        </p>
      </Panel>

      <Panel flush title="Sites with nonzero precipitation chance by type"
        description="Count of selected-type sites with a daily peak NWS precipitation probability above zero.">
        <ResponsiveContainer width="100%" height={chartHeight}>
          <BarChart data={breakdowns} layout="vertical" margin={{ left: 0, right: 12, top: 4, bottom: 4 }}>
            <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
            <XAxis type="number" allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <YAxis type="category" dataKey="site_type" width={132} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
            <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
            <Bar dataKey="precipitation_site_count" name="Sites with nonzero chance" fill="var(--accent-cyan)" isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </Panel>

      <Panel flush title="Forecast-text mentions by selected site type"
        description="Unique sites whose NWS forecast text includes these terms; indicators can overlap and are not severity scores.">
        {conditionTags.length === 0 ? <EmptyState title="No keyword mentions" description="No selected site type has a matching forecast-text condition mention." /> : (
          <ResponsiveContainer width="100%" height={chartHeight}>
            <BarChart data={conditionRows} layout="vertical" margin={{ left: 0, right: 12, top: 4, bottom: 4 }}>
              <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
              <XAxis type="number" allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis type="category" dataKey="site_type" width={132} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
              <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
              <Legend {...LEGEND} />
              {conditionTags.map((tag, index) => (
                <Bar key={tag.label} dataKey={tag.label} name={tag.chartLabel}
                  fill={["var(--accent-red)", "var(--accent-blue)", "var(--accent-cyan)", "var(--accent-orange)", "var(--accent-yellow)", "var(--accent-green)"][index]}
                  isAnimationActive={false} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        )}
      </Panel>

      {spcBreakdowns.length > 0 && (
        <Panel flush title={`SPC feed status by selected site type · Day ${spcBreakdowns[0].spc.day_index}`}
          description="SPC matches use authorized site coordinates and are not facility-specific odds.">
          <div className="grid gap-2 p-3 sm:grid-cols-2">
            {spcBreakdowns.map(type => (
              <div key={type.site_type} className="flex flex-wrap items-center gap-2 rounded-sm border border-line bg-canvas/30 px-2 py-1.5">
                <span className="text-[11px] font-medium text-fg">{type.site_type}</span>
                <span className="text-[10px] text-fg-muted">Overall</span>
                <StatusBadge status={type.spc.status} />
                <span className="text-[10px] text-fg-muted">Categorical</span>
                <StatusBadge status={type.spc.categorical_status} />
              </div>
            ))}
          </div>
          {hasUnavailableSpcData && (
            <p role="status" className="mx-3 mb-3 rounded-sm border border-status-warning-border bg-status-warning-bg px-3 py-2 text-[10px] text-status-warning-fg">
              Some selected-type SPC feeds are unavailable or partial. Missing values are not a zero-risk assessment.
            </p>
          )}
        </Panel>
      )}

      {spcBreakdowns.length > 0 && (
        <Panel flush title={`SPC highest published probability by site type · Day ${spcBreakdowns[0].spc.day_index}`}
          description="Maximum published outlook probability among selected-type site coordinates; not facility-specific odds.">
          {availableHazardNames.length > 0 ? (
            <ResponsiveContainer width="100%" height={chartHeight}>
              <BarChart data={probabilityRows} layout="vertical" margin={{ left: 0, right: 16, top: 4, bottom: 4 }}>
                <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
                <XAxis type="number" domain={[0, 100]} unit="%" tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="site_type" width={132} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
                <Tooltip {...TOOLTIP} formatter={value => [value == null ? "No polygon match" : `${Number(value).toFixed(1)}%`, "Highest published probability"]} />
                <Legend {...LEGEND} />
                {availableHazardNames.map(name => <Bar key={name} dataKey={name} name={name}
                  fill={HAZARD_COLORS[name] ?? "var(--text-muted)"} isAnimationActive={false} />)}
              </BarChart>
            </ResponsiveContainer>
          ) : <p className="px-4 py-3 text-[11px] text-fg-muted">SPC probability feeds are unavailable for this date.</p>}
        </Panel>
      )}

      {spcBreakdowns.length > 0 && (
        <Panel flush title={`SPC categories and significant areas by site type · Day ${spcBreakdowns[0].spc.day_index}`}
          description={spcBreakdowns[0].spc.day_index < 3
            ? "Day 1–2 hatching marks at least a 10% probability within 25 miles for an EF2+ tornado, hail ≥2 inches, or wind ≥74 mph."
            : "Day 3 uses the combined significant-probability / conditional-intensity product."}>
          {!categoricalAvailable ? (
            <p className="px-4 py-3 text-[11px] text-fg-muted">SPC categorical feeds are unavailable for the selected site types.</p>
          ) : categoryNames.length === 0 ? (
            <p className="px-4 py-3 text-[11px] text-fg-muted">No selected site coordinates intersected an SPC categorical risk area.</p>
          ) : (
            <>
              <h4 className="px-4 pt-3 text-[11px] font-semibold text-fg">Categorical risk-area matches</h4>
              <ResponsiveContainer width="100%" height={chartHeight}>
                <BarChart data={categoryRows} layout="vertical" margin={{ left: 0, right: 12, top: 4, bottom: 4 }}>
                  <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="site_type" width={132} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
                  <Legend {...LEGEND} />
                  {categoryNames.map(category => <Bar key={category} dataKey={category} name={category}
                    fill={CATEGORY_COLORS[category] ?? "var(--text-muted)"} stackId="risk" isAnimationActive={false} />)}
                </BarChart>
              </ResponsiveContainer>
            </>
          )}
          {availableHazardNames.length === 0 ? (
            <p className="px-4 py-3 text-[11px] text-fg-muted">SPC probability and significant-area feeds are unavailable for the selected site types.</p>
          ) : (
            <>
              <h4 className="px-4 pt-3 text-[11px] font-semibold text-fg">
                {spcBreakdowns[0].spc.day_index < 3 ? "Significant-event hatch matches" : "Significant-probability area matches"}
              </h4>
              <ResponsiveContainer width="100%" height={chartHeight}>
                <BarChart data={hatchRows} layout="vertical" margin={{ left: 0, right: 12, top: 4, bottom: 4 }}>
                  <CartesianGrid stroke="var(--border-primary)" strokeDasharray="3 4" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="site_type" width={132} tick={{ fill: "var(--text-muted)", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <Tooltip {...TOOLTIP} cursor={{ fill: "var(--bg-tertiary)" }} />
                  <Legend {...LEGEND} />
                  {availableHazardNames.map(name => <Bar key={name} dataKey={name} name={name}
                    fill={HAZARD_COLORS[name] ?? "var(--text-muted)"} isAnimationActive={false} />)}
                </BarChart>
              </ResponsiveContainer>
            </>
          )}
        </Panel>
      )}
    </div>
  );
}

function SpcOutlookCharts({ metrics, compact = false }: { metrics: ForecastDayMetrics; compact?: boolean }) {
  const spc = metrics.spc;
  const selectedTypes = metrics.site_type_breakdowns.map(item => item.site_type);
  const scopeDescription = selectedTypes.length > 0
    ? ` Selected types only: ${selectedTypes.join(", ")}.`
    : " All authorized site types.";
  if (!spc) {
    return (
      <Panel flush title={`SPC severe outlook${selectedTypes.length > 0 ? " · selected types only" : ""}`}
        description={`Detailed site-matched outlooks are available for Days 1–3 only.${scopeDescription}`}>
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
    <Panel flush title={`SPC convective outlook · Day ${spc.day_index}${selectedTypes.length > 0 ? " · selected types only" : ""}`}
      description={`Published SPC categories and probabilities matched to authorized site coordinates.${scopeDescription}`}>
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
          <ResponsiveContainer width="100%" height={compact ? 170 : 220}>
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
          <ResponsiveContainer width="100%" height={compact ? 180 : 240}>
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
          <ResponsiveContainer width="100%" height={compact ? 180 : 240}>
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
