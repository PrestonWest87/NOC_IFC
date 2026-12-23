import { useDeferredValue, useMemo, useState, type CSSProperties, type Dispatch, type FormEvent, type SetStateAction } from "react";
import { createPortal } from "react-dom";
import { useMutation } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, ArrowUpDown, CheckCircle2, FileDown, Search, Send, Sparkles, X } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import { Field, Input, Select } from "../../components/ui/Form";
import { MarkdownContent } from "../../components/MarkdownContent";
import { AiOffState } from "../../components/AiOffState";
import { csvSafe, downloadCsv } from "../../utils/csv";
import { chicagoDateString } from "../../utils/timezone";
import { cx } from "../../utils/cx";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { BrandMark } from "../../components/BrandMark";
import { DEFAULT_BRANDING, useBranding } from "../../utils/branding";
import { stripReportEmojis } from "../../utils/reportText";
import { formatDt, hazardText, priorityTier, type AffectedSite } from "./geo";
import type { RegionalData } from "./useRegionalData";
import { AI_OFF, EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import {
  ForecastOutlook,
  SiteTypeBreakdownSelector,
  type ForecastOutlookState,
  type HazardForecastContext,
} from "./ForecastOutlook";
import { ForecastPrintCharts } from "./ForecastPrintCharts";
import { MAX_SITE_TYPE_BREAKDOWNS, siteTypeLabel } from "./forecastMetrics";
import {
  buildHazardSiteCallouts,
  buildHazardSiteTypeBreakdowns,
  buildWeatherActionPlan,
  filterAffectedSitesByType,
  filterLocationsByType,
  type HazardSiteCallout,
  type HazardSiteTypeBreakdown,
  type WeatherActionPlan,
} from "./hazardAnalytics";
import { printRegionalReport } from "./printRegionalReport";
import type { RegionalForecastPeriod } from "./useRegionalData";

const SITREP_LIMIT = 50;

/** Every site–hazard intersection for the filtered sites, with counts and the priority SitRep broadcast. */

type HazardSortKey = "site" | "priority" | "district" | "type" | "hazard" | "severity" | "effective" | "expires";
type HazardSort = { key: HazardSortKey; direction: 1 | -1 };
const BRIEF_INTERSECTION_LIMIT = 100;
const BRIEF_FORECAST_SITE_LIMIT = 50;
const HAZARD_CSV_HEADERS = [
  "Record type", "Site ID", "Site", "Priority", "District", "Site type", "Hazard", "Severity",
  "Effective (source timestamp)", "Expires (source timestamp)", "Forecast date", "Forecast status",
  "Forecast period(s)", "Expected conditions", "Precipitation chance", "Temperature", "Wind",
  "SPC detail", "SPC feed status", "SPC matched sites", "SPC maximum probability", "SPC significant-area matches",
  "Forecast site-type scope", "Forecast coverage", "Forecasted sites", "Forecast sites",
  "Sites with nonzero precipitation chance", "Average peak precipitation chance", "Forecast-text indicators",
  "Selected site-type scope", "Scoped monitored sites", "Scoped sites with mapped overlap", "Scoped intersections",
  "Type monitored sites", "Type sites with mapped overlap", "Type intersections", "Type P1 sites", "Type P2 sites",
  "Type current hazard labels", "Type forecast and SPC detail",
  "Weather response phase", "Recommended action", "Recommendation evidence",
];
export type HazardBriefResult = { scopeKey: string; content: string };
const SORT_COLUMNS: { key: HazardSortKey; label: string }[] = [
  { key: "site", label: "Site" },
  { key: "priority", label: "Priority" },
  { key: "district", label: "District" },
  { key: "type", label: "Type" },
  { key: "hazard", label: "Hazard" },
  { key: "severity", label: "Severity" },
  { key: "effective", label: "Effective" },
  { key: "expires", label: "Expires" },
];

export function HazardTab({
  data,
  briefing,
  setBriefing,
  canGenerate,
  canSendEmail,
  forecastState,
  setForecastState,
  forecastContext,
  setForecastContext,
}: {
  data: RegionalData;
  briefing: HazardBriefResult | null;
  setBriefing: (brief: HazardBriefResult) => void;
  canGenerate: boolean;
  canSendEmail: boolean;
  forecastState: ForecastOutlookState;
  setForecastState: Dispatch<SetStateAction<ForecastOutlookState>>;
  forecastContext: HazardForecastContext | null;
  setForecastContext: (context: HazardForecastContext | null) => void;
}) {
  const [search, setSearch] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [districtFilter, setDistrictFilter] = useState("");
  const [hazardFilter, setHazardFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [sort, setSort] = useState<HazardSort>({ key: "priority", direction: 1 });
  const deferredSearch = useDeferredValue(search.trim().toLowerCase());
  const authorizedSiteTypes = useMemo(
    () => distinctValues(data.sites.map(site => siteTypeLabel(site.loc_type))),
    [data.sites],
  );
  const siteTypeOptions = useMemo(() => distinctValues([
    ...authorizedSiteTypes,
    ...data.affectedSites.map(site => siteTypeLabel(site.Type)),
    ...(data.forecastOutlook?.forecasts ?? []).map(site => siteTypeLabel(site.site_type)),
  ]), [authorizedSiteTypes, data.affectedSites, data.forecastOutlook?.forecasts]);
  const selectedSiteTypes = useMemo(
    () => siteTypeOptions.filter(siteType => forecastState.selectedSiteTypes.includes(siteType))
      .slice(0, MAX_SITE_TYPE_BREAKDOWNS),
    [forecastState.selectedSiteTypes, siteTypeOptions],
  );
  const scopedSites = useMemo(
    () => filterLocationsByType(data.sites, selectedSiteTypes),
    [data.sites, selectedSiteTypes],
  );
  const scopedForecastContext = useMemo(() => {
    if (!forecastContext
      || !sameSiteTypeScope(forecastContext.siteTypes, selectedSiteTypes)
      || forecastState.selectedDate && forecastContext.date !== forecastState.selectedDate) {
      return null;
    }
    return forecastContext;
  }, [forecastContext, forecastState.selectedDate, selectedSiteTypes]);

  const rows = useMemo(() => {
    const seen = new Set<string>();
    return filterAffectedSitesByType(data.affectedSites, data.sites, selectedSiteTypes)
      .filter(site => {
        const name = displayValue(site["Monitored Site"]);
        const hazard = displayValue(site.Hazard);
        if (!name || !hazard) return false;
        const key = `${name.toLowerCase()}|${displayValue(site.District).toLowerCase()}|${displayValue(site.Type).toLowerCase()}|${hazard.toLowerCase()}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .sort((a, b) => (priorityTier(a.Priority) - priorityTier(b.Priority))
        || (severityRank(b) - severityRank(a))
        || compareText(a["Monitored Site"], b["Monitored Site"]));
  }, [data.affectedSites, data.sites, selectedSiteTypes]);

  const priorityOptions = useMemo(
    () => [...new Set(rows.map(row => priorityTier(row.Priority)))].sort((a, b) => a - b),
    [rows],
  );
  const districtOptions = useMemo(() => distinctValues(rows.map(row => row.District)), [rows]);
  const hazardOptions = useMemo(() => distinctValues(rows.map(row => hazardText(row.Hazard))), [rows]);
  const severityOptions = useMemo(() => distinctValues(rows.map(row => row.Severity)), [rows]);

  const visibleRows = useMemo(() => {
    const filtered = rows.filter(row => {
      const searchValues = [
        row["Monitored Site"], row.Priority, row.District, row.Type, hazardText(row.Hazard),
        row.Severity, row.HazardEffective, row.HazardExpires,
      ].map(value => displayValue(value).toLowerCase());
      return (!deferredSearch || searchValues.some(value => value.includes(deferredSearch)))
        && (!priorityFilter || priorityTier(row.Priority) === Number(priorityFilter))
        && (!districtFilter || displayValue(row.District) === districtFilter)
        && (!hazardFilter || hazardText(row.Hazard) === hazardFilter)
        && (!severityFilter || displayValue(row.Severity) === severityFilter);
    });
    return filtered.sort((a, b) => compareRows(a, b, sort));
  }, [rows, deferredSearch, priorityFilter, districtFilter, hazardFilter, severityFilter, sort]);
  const siteTypeBreakdowns = useMemo(
    () => buildHazardSiteTypeBreakdowns(scopedSites, rows, selectedSiteTypes, scopedForecastContext?.metrics),
    [rows, scopedForecastContext?.metrics, scopedSites, selectedSiteTypes],
  );
  const siteCallouts = useMemo(
    () => buildHazardSiteCallouts(scopedSites, rows, scopedForecastContext),
    [rows, scopedForecastContext, scopedSites],
  );
  const actionPlan = useMemo(
    () => buildWeatherActionPlan(rows, scopedForecastContext),
    [rows, scopedForecastContext],
  );
  const siteTypeBreakdownTruncated = selectedSiteTypes.length === 0
    && siteTypeOptions.length > MAX_SITE_TYPE_BREAKDOWNS;
  const forecastCsvRows = useMemo(() => buildForecastCsvRows(scopedForecastContext), [scopedForecastContext]);

  const sitesWithMappedOverlap = uniqueSiteCount(rows);
  const p1Sites = uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) === 1));
  const p2Sites = uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) === 2));
  const filtered = Boolean(search.trim() || priorityFilter || districtFilter || hazardFilter || severityFilter);

  if (!data.analytics && (data.locationsLoading || data.compileLoading)) return <Skeleton className="h-96" />;

  const clearFilters = () => {
    setSearch("");
    setPriorityFilter("");
    setDistrictFilter("");
    setHazardFilter("");
    setSeverityFilter("");
  };

  const exportCsv = () => {
    const hazardRows = visibleRows.map(row => safeCsvRow([
      "Current mapped intersection", "", row["Monitored Site"], row.Priority, row.District, row.Type,
      hazardText(row.Hazard), row.Severity, row.HazardEffective, row.HazardExpires,
      ...Array(HAZARD_CSV_HEADERS.length - 10).fill(""),
    ]));
    const scope = selectedSiteTypes.length ? selectedSiteTypes.join(", ") : "All authorized site types";
    const scopeRow = Array(HAZARD_CSV_HEADERS.length).fill("");
    scopeRow[0] = "Hazard scope summary";
    scopeRow[29] = scope;
    scopeRow[30] = String(scopedSites.length);
    scopeRow[31] = String(sitesWithMappedOverlap);
    scopeRow[32] = String(rows.length);
    const typeRows = siteTypeBreakdowns.map(item => {
      const row = Array(HAZARD_CSV_HEADERS.length).fill("");
      row[0] = "Site type summary";
      row[5] = item.site_type;
      row[33] = String(item.total_sites);
      row[34] = String(item.at_risk_sites);
      row[35] = String(item.total_intersections);
      row[36] = String(item.p1_sites);
      row[37] = String(item.p2_sites);
      row[38] = item.top_hazards.map(hazard => `${hazard.hazard} (${hazard.count})`).join("; ");
      row[39] = scopedForecastContext ? siteTypeForecastSummary(item.forecast) : "Selected-day forecast not loaded";
      return row.map(value => csvSafe(displayValue(value)));
    });
    const recommendationRows = actionPlan.phases.flatMap(phase => phase.recommendations.map(item => {
      const row = Array(HAZARD_CSV_HEADERS.length).fill("");
      row[0] = "Weather recommendation";
      row[29] = scope;
      row[40] = phase.label;
      row[41] = `${item.category}: ${item.action}`;
      row[42] = item.evidence;
      return row.map(value => csvSafe(displayValue(value)));
    }));
    const body = [scopeRow.map(value => csvSafe(displayValue(value))), ...typeRows, ...hazardRows, ...forecastCsvRows, ...recommendationRows]
      .map(row => [...row, ...Array(Math.max(0, HAZARD_CSV_HEADERS.length - row.length)).fill("")].slice(0, HAZARD_CSV_HEADERS.length));
    const forecastDate = scopedForecastContext?.date;
    const filename = `Hazard_Analytics${forecastDate ? `_Forecast_${forecastDate.replace(/-/g, "")}` : ""}_${chicagoDateString().replace(/-/g, "")}.csv`;
    downloadCsv(filename, HAZARD_CSV_HEADERS, body);
  };

  return (
    <div className="grid gap-5">
      {siteTypeOptions.length > 0 && (
        <SiteTypeBreakdownSelector
          mode="hazard"
          options={siteTypeOptions}
          value={selectedSiteTypes}
          onChange={siteTypes => setForecastState(current => ({ ...current, selectedSiteTypes: siteTypes }))}
        />
      )}
      <section aria-label="Hazard summary" className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-4">
        {[
          { label: "Sites with mapped overlap", value: sitesWithMappedOverlap, tone: sitesWithMappedOverlap ? "warning" as const : "success" as const },
          { label: "P1 mapped overlaps", value: p1Sites, hint: p1Sites ? "High operational priority" : "No current mapped overlap", tone: p1Sites ? "danger" as const : "success" as const },
          { label: "P2 mapped overlaps", value: p2Sites },
          { label: "Unique hazards", value: new Set(rows.map(row => hazardText(row.Hazard))).size },
        ].map(item => <div key={item.label} className="bg-card px-5 py-4"><Stat label={item.label} value={item.value} hint={item.hint} tone={item.tone} /></div>)}
      </section>

      <ForecastOutlook data={data} view="hazard" canSendEmail={canSendEmail}
        state={forecastState} setState={setForecastState}
        onHazardForecastChange={setForecastContext} />

      <HazardExposureAnalysis
        breakdowns={siteTypeBreakdowns}
        rows={rows}
        siteTypeBreakdownTruncated={siteTypeBreakdownTruncated}
        selectedSiteTypes={selectedSiteTypes}
        forecastContext={scopedForecastContext}
      />

      <HazardSiteCallouts callouts={siteCallouts} forecastDate={scopedForecastContext?.date ?? null} />

      <WeatherActionRecommendations
        plan={actionPlan}
        selectedSiteTypes={selectedSiteTypes}
        forecastContext={scopedForecastContext}
      />

      <HazardWeatherBriefPanel
        sites={scopedSites}
        rows={rows}
        siteTypeBreakdowns={siteTypeBreakdowns}
        siteTypeBreakdownTruncated={siteTypeBreakdownTruncated}
        siteCallouts={siteCallouts}
        actionPlan={actionPlan}
        selectedSiteTypes={selectedSiteTypes}
        selectedForecastDate={forecastState.selectedDate}
        forecastContext={scopedForecastContext}
        briefing={briefing}
        setBriefing={setBriefing}
        canGenerate={canGenerate}
      />

      <Panel flush title="Site and hazard intersections"
        description={`Current intersections follow the shared site-type scope (${selectedSiteTypes.length ? selectedSiteTypes.join(", ") : "all authorized types"}). Search, priority, district, hazard, and severity filters narrow only this table and its CSV intersection rows; the KPIs, forecast, breakdowns, callouts, recommendations, PDF, and brief keep the shared scope.`}
        action={<Button size="sm" icon={FileDown} disabled={!scopedSites.length && !rows.length && !forecastCsvRows.length}
          title="Exports the shared selected-site-type scope; current hazard rows reflect the table filters." onClick={exportCsv}>Export CSV</Button>}>
        <div className="grid gap-3 border-b border-line px-5 py-3">
          <div className="flex flex-wrap items-end gap-2">
            <label className="relative w-full sm:max-w-xs">
              <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
              <Input type="search" value={search} onChange={event => setSearch(event.target.value)} maxLength={200}
                placeholder="Search site, hazard, district…" aria-label="Search site and hazard intersections" className="pl-9" />
            </label>
            <Select aria-label="Filter by priority" value={priorityFilter} onChange={event => setPriorityFilter(event.target.value)} className="w-full sm:w-36">
              <option value="">All priorities</option>
              {priorityOptions.map(priority => <option key={priority} value={priority}>P{priority}</option>)}
            </Select>
            <Select aria-label="Filter by district" value={districtFilter} onChange={event => setDistrictFilter(event.target.value)} className="w-full sm:w-40">
              <option value="">All districts</option>
              {districtOptions.map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
            <Select aria-label="Filter by hazard" value={hazardFilter} onChange={event => setHazardFilter(event.target.value)} className="w-full sm:w-56">
              <option value="">All hazards</option>
              {hazardOptions.map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
            <Select aria-label="Filter by severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)} className="w-full sm:w-40">
              <option value="">All severities</option>
              {severityOptions.map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
            {filtered && <Button size="sm" variant="ghost" icon={X} onClick={clearFilters}>Clear filters</Button>}
          </div>
          <p role="status" aria-live="polite" className="text-[11px] text-fg-muted">
            Showing {visibleRows.length} of {rows.length} intersections
          </p>
        </div>

        {rows.length === 0
          ? <EmptyState icon={CheckCircle2} title="No current intersections" description={`No monitored site in ${selectedSiteTypes.length ? "the selected site types" : "the authorized site types"} intersects the current hazard geometry. This is not a forecast or facility-impact determination.`} />
          : visibleRows.length === 0
            ? <EmptyState title="No matching intersections" description="Change or clear the current search and filters to see hazard records." />
            : (
              <div className="max-h-[560px] overflow-y-auto" role="region" aria-label="Scrollable site and hazard intersections" tabIndex={0}>
                <Table minWidth={1120} compact>
                  <thead className="sticky top-0 z-10 bg-card">
                    <tr>
                      {SORT_COLUMNS.map(column => (
                        <Th key={column.key}
                          aria-sort={sort.key === column.key ? (sort.direction === 1 ? "ascending" : "descending") : "none"}
                          className="p-0">
                          <button type="button" onClick={() => setSort(current => current.key === column.key
                            ? { ...current, direction: current.direction === 1 ? -1 : 1 }
                            : { key: column.key, direction: column.key === "priority" ? 1 : -1 })}
                            className={cx("inline-flex w-full items-center gap-1 px-3 py-3 text-left uppercase hover:text-fg", sort.key === column.key && "text-fg")}>
                            {column.label}
                            {sort.key === column.key
                              ? (sort.direction === 1 ? <ArrowUp className="size-3" aria-hidden /> : <ArrowDown className="size-3" aria-hidden />)
                              : <ArrowUpDown className="size-3 opacity-40" aria-hidden />}
                          </button>
                        </Th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {visibleRows.map(row => {
                      const name = displayValue(row["Monitored Site"]);
                      const hazard = hazardText(row.Hazard);
                      const tier = priorityTier(row.Priority);
                      return (
                        <tr key={`${name}|${displayValue(row.District)}|${displayValue(row.Type)}|${hazard}`}>
                          <Td className="font-medium text-fg">{name}</Td>
                          <Td><Badge tone={tier === 1 ? "danger" : tier === 2 ? "alert" : "neutral"}>{displayValue(row.Priority) || `P${tier}`}</Badge></Td>
                          <Td>{displayValue(row.District) || "—"}</Td>
                          <Td>{displayValue(row.Type) || "—"}</Td>
                          <Td className="max-w-[320px] text-fg">{hazard}</Td>
                          <Td>{displayValue(row.Severity) || "—"}</Td>
                          <Td className="whitespace-nowrap">{row.HazardEffective ? formatDt(row.HazardEffective) : "—"}</Td>
                          <Td className="whitespace-nowrap">{row.HazardExpires ? formatDt(row.HazardExpires) : "—"}</Td>
                        </tr>
                      );
                    })}
                  </tbody>
                </Table>
              </div>
            )}
      </Panel>

      {canSendEmail && <HazardSitrepForm rows={rows} selectedSiteTypes={selectedSiteTypes} />}
    </div>
  );
}

const displayValue = (value: unknown) => String(value ?? "").trim();

function safeCsvRow(values: unknown[]) {
  return values.map(value => csvSafe(displayValue(value)));
}

function buildForecastCsvRows(context: HazardForecastContext | null): string[][] {
  if (!context) return [];

  const metrics = context.metrics;
  const scope = context.siteTypes.length ? context.siteTypes.join(", ") : "All authorized site types";
  const conditionMentions = metrics.condition_mentions
    .filter(condition => condition.count > 0)
    .map(condition => `${condition.label}: ${condition.count}`)
    .join(" | ");
  const summaryRow = safeCsvRow([
    "NWS forecast summary", ...Array(9).fill(""),
    context.date, context.status, ...Array(10).fill(""),
    scope,
    `${metrics.forecasted_site_count} of ${metrics.site_count}`,
    metrics.forecasted_site_count,
    metrics.site_count,
    metrics.precipitation_site_count,
    typeof metrics.average_peak_precipitation === "number"
      ? `${metrics.average_peak_precipitation.toFixed(1)}%` : "",
    conditionMentions,
  ]);

  const siteRows = [...context.sites]
    .sort((left, right) => priorityTier(left.priority) - priorityTier(right.priority)
      || compareText(left.site, right.site))
    .map(site => {
      const periods = site.forecast_periods
        .filter(period => displayValue(period.start_time).slice(0, 10) === context.date)
        .sort((left, right) => displayValue(left.start_time).localeCompare(displayValue(right.start_time)));
      const periodLabel = (period: RegionalForecastPeriod) => displayValue(period.name)
        || (period.is_daytime === true ? "Day" : period.is_daytime === false ? "Night" : formatDt(period.start_time));
      const combine = (value: (period: RegionalForecastPeriod) => string) =>
        periods.map(period => `${periodLabel(period)}: ${value(period) || "—"}`).join(" | ");
      const expectedConditions = combine(period => [
        displayValue(period.short_forecast),
        displayValue(period.detailed_forecast),
      ].filter(Boolean).join(" — "));
      const precipitation = combine(period => typeof period.probability_of_precipitation === "number"
        ? `${period.probability_of_precipitation}%` : "");
      const temperatures = combine(period => typeof period.temperature === "number"
        ? `${period.temperature}°${displayValue(period.temperature_unit) || "F"}` : "");
      const wind = combine(period => [period.wind_speed, period.wind_direction].map(displayValue).filter(Boolean).join(" "));
      const status = periods.length > 0 ? site.status : site.status === "ok" ? "no_periods" : site.status;

      return safeCsvRow([
        "NWS forecast", site.site_id, site.site, site.priority, site.district, site.site_type,
        "", "", "", "", context.date, status,
        periods.map(periodLabel).join(" | "), expectedConditions, precipitation, temperatures, wind,
        "", "", "", "", "", "", "", "", "", "", "", "",
      ]);
    });

  const spc = metrics.spc;
  if (!spc) return [summaryRow, ...siteRows];

  const empty = ["SPC outlook summary", "", "", "", "", "", "", "", "", "", context.date, "", "", "", "", "", ""];
  const spcRows = [
    ...spc.categorical.map(category => safeCsvRow([
      ...empty, `Day ${spc.day_index} categorical: ${category.category}`, spc.categorical_status,
      category.site_count, "", "", "", "", "", "", "", "",
    ])),
    ...spc.hazards.map(hazard => safeCsvRow([
      ...empty, `Day ${spc.day_index} ${hazard.name}`, hazard.status,
      hazard.probability_site_count, hazard.maximum_probability === null ? "" : `${hazard.maximum_probability}%`,
      hazard.significant_hatch_site_count, "", "", "", "", "", "", "",
    ])),
  ];
  return [summaryRow, ...siteRows, ...spcRows];
}

function compareText(left: unknown, right: unknown) {
  return displayValue(left).localeCompare(displayValue(right), undefined, { numeric: true, sensitivity: "base" });
}

function distinctValues(values: unknown[]) {
  return [...new Set(values.map(displayValue).filter(Boolean))]
    .sort((left, right) => left.localeCompare(right, undefined, { numeric: true, sensitivity: "base" }));
}

function uniqueSiteCount(rows: AffectedSite[]) {
  return new Set(rows.map(row => {
    const site = displayValue(row["Monitored Site"]).toLocaleLowerCase();
    return site
      ? `${site}|${displayValue(row.District).toLocaleLowerCase()}|${displayValue(row.Type).toLocaleLowerCase()}`
      : "";
  }).filter(Boolean)).size;
}

function severityRank(row: AffectedSite) {
  const hazard = displayValue(row.Hazard).toUpperCase();
  const severity = displayValue(row.Severity).toUpperCase();
  if (hazard.includes("PDS") || severity.includes("PDS")) return 100;
  if (hazard.includes("SPC: HIGH")) return 95;
  if (severity.includes("WARNING")) return 90;
  if (severity.includes("HIGH")) return 85;
  if (hazard.includes("SPC: MDT")) return 80;
  if (severity.includes("WATCH")) return 70;
  if (hazard.includes("SPC: ENH")) return 65;
  if (severity.includes("MEDIUM")) return 50;
  if (severity.includes("ADVISORY")) return 40;
  if (hazard.includes("SPC: SLGT")) return 35;
  if (hazard.includes("SPC: MRGL")) return 25;
  return 0;
}

function isCriticalInfrastructure(row: AffectedSite) {
  const identity = `${displayValue(row.Type)} ${displayValue(row["Monitored Site"])}`.toUpperCase();
  return identity.includes("GENERAT")
    || identity.includes("POWER PLANT")
    || identity.includes("FIBER") && (identity.includes("CABINET") || identity.includes("HUT"));
}

function compareRows(left: AffectedSite, right: AffectedSite, sort: HazardSort) {
  let comparison = 0;
  if (sort.key === "priority") {
    comparison = priorityTier(left.Priority) - priorityTier(right.Priority);
  } else if (sort.key === "severity") {
    comparison = severityRank(left) - severityRank(right);
  } else if (sort.key === "effective" || sort.key === "expires") {
    const leftValue = Date.parse(displayValue(sort.key === "effective" ? left.HazardEffective : left.HazardExpires));
    const rightValue = Date.parse(displayValue(sort.key === "effective" ? right.HazardEffective : right.HazardExpires));
    const leftMissing = !Number.isFinite(leftValue), rightMissing = !Number.isFinite(rightValue);
    if (leftMissing !== rightMissing) return leftMissing ? 1 : -1;
    if (!leftMissing) comparison = leftValue - rightValue;
  } else {
    const value = (row: AffectedSite) => {
      if (sort.key === "site") return row["Monitored Site"];
      if (sort.key === "district") return row.District;
      if (sort.key === "type") return row.Type;
      if (sort.key === "hazard") return hazardText(row.Hazard);
      return row.Severity;
    };
    comparison = compareText(value(left), value(right));
  }

  if (comparison) return comparison * sort.direction;
  return priorityTier(left.Priority) - priorityTier(right.Priority)
    || severityRank(right) - severityRank(left)
    || compareText(left["Monitored Site"], right["Monitored Site"])
    || compareText(left.Hazard, right.Hazard);
}

function compareBriefPriority(left: AffectedSite, right: AffectedSite) {
  return priorityTier(left.Priority) - priorityTier(right.Priority)
    || Number(isCriticalInfrastructure(right)) - Number(isCriticalInfrastructure(left))
    || severityRank(right) - severityRank(left)
    || compareText(left["Monitored Site"], right["Monitored Site"])
    || compareText(left.Hazard, right.Hazard);
}

function boundedCount(value: unknown, fallback: number) {
  const count = Number(value);
  return Number.isInteger(count) && count >= 0 && count <= 100_000 ? count : fallback;
}

type HazardForecastBriefSite = {
  site_id: number;
  site: string;
  priority: string;
  district: string;
  site_type: string;
  status: string;
  expected_conditions: string;
  peak_precipitation: number;
};

function buildForecastBriefSites(context: HazardForecastContext | null): HazardForecastBriefSite[] {
  if (!context) return [];
  return context.sites.map(site => {
    const periods = site.forecast_periods
      .filter(period => displayValue(period.start_time).slice(0, 10) === context.date)
      .sort((left, right) => displayValue(left.start_time).localeCompare(displayValue(right.start_time)));
    const expectedConditions = periods.map(period => {
      const label = displayValue(period.name)
        || (period.is_daytime === true ? "Day" : period.is_daytime === false ? "Night" : formatDt(period.start_time));
      const details = [
        displayValue(period.short_forecast),
        displayValue(period.detailed_forecast) ? `Details: ${displayValue(period.detailed_forecast)}` : "",
        typeof period.probability_of_precipitation === "number" ? `${period.probability_of_precipitation}% precipitation chance` : "",
        typeof period.temperature === "number" ? `${period.temperature}°${displayValue(period.temperature_unit) || "F"}` : "",
        [period.wind_speed, period.wind_direction].map(displayValue).filter(Boolean).join(" "),
      ].filter(Boolean).join("; ");
      return `${label}: ${details || "No detailed conditions supplied"}`;
    }).join(" | ").slice(0, 500);
    return {
      site_id: site.site_id,
      site: displayValue(site.site) || `Site ${site.site_id}`,
      priority: displayValue(site.priority) || "Unknown",
      district: displayValue(site.district) || "Unknown",
      site_type: displayValue(site.site_type) || "Unspecified",
      status: periods.length > 0 ? site.status : site.status === "ok" ? "no_periods" : site.status,
      expected_conditions: expectedConditions,
      peak_precipitation: Math.max(0, ...periods.map(period => period.probability_of_precipitation ?? 0)),
    };
  })
    .sort((left, right) => priorityTier(left.priority) - priorityTier(right.priority)
      || Number(isCriticalForecastSite(right)) - Number(isCriticalForecastSite(left))
      || right.peak_precipitation - left.peak_precipitation
      || compareText(left.site, right.site))
    .slice(0, BRIEF_FORECAST_SITE_LIMIT);
}

function isCriticalForecastSite(site: Pick<HazardForecastBriefSite, "site" | "site_type">) {
  const identity = `${site.site_type} ${site.site}`.toUpperCase();
  return identity.includes("GENERAT")
    || identity.includes("POWER PLANT")
    || identity.includes("FIBER") && (identity.includes("CABINET") || identity.includes("HUT"));
}

function printHazardBrief(forecastDate?: string) {
  const label = forecastDate ? ` ${forecastDate}` : "";
  printRegionalReport(`NOC IFC Regional Hazard Executive Brief${label}`);
}

function HazardExposureAnalysis({
  breakdowns,
  rows,
  siteTypeBreakdownTruncated,
  selectedSiteTypes,
  forecastContext,
}: {
  breakdowns: HazardSiteTypeBreakdown[];
  rows: AffectedSite[];
  siteTypeBreakdownTruncated: boolean;
  selectedSiteTypes: string[];
  forecastContext: HazardForecastContext | null;
}) {
  const scope = selectedSiteTypes.length ? selectedSiteTypes.join(", ") : "all authorized site types";

  return (
    <Panel
      title="Current and forecast exposure by site type"
      description={`Every count below follows the shared Hazard Analytics scope: ${scope}. Current mapped overlaps and selected-day NWS/SPC outlooks are reported separately.`}
    >
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="rounded-sm border border-line bg-canvas/30 p-3">
          <h3 className="mb-3 text-xs font-semibold text-fg">Sites with mapped overlap by priority</h3>
          <HazardPriorityChart rows={rows} variant="screen" />
        </div>
        <div className="rounded-sm border border-line bg-canvas/30 p-3">
          <h3 className="mb-3 text-xs font-semibold text-fg">Current intersections by hazard</h3>
          <HazardTypeChart rows={rows} variant="screen" />
        </div>
        <div className="rounded-sm border border-line bg-canvas/30 p-3">
          <h3 className="mb-3 text-xs font-semibold text-fg">Current exposed sites by type</h3>
          <SiteTypeImpactChart breakdowns={breakdowns} />
        </div>
      </div>

      <div className="mt-4 overflow-x-auto">
        <Table minWidth={1060} compact>
          <thead>
            <tr>
              <Th>Site type</Th>
              <Th>Monitored</Th>
              <Th>Current mapped overlap</Th>
              <Th>Current intersections</Th>
              <Th>P1 / P2 exposed</Th>
              <Th>Most frequent current labels</Th>
              <Th>Selected-day NWS / SPC detail</Th>
            </tr>
          </thead>
          <tbody>
            {breakdowns.map(item => (
              <tr key={item.site_type}>
                <Td className="font-medium text-fg">{item.site_type}</Td>
                <Td>{item.total_sites}</Td>
                <Td>{item.at_risk_sites}</Td>
                <Td>{item.total_intersections}</Td>
                <Td>{item.p1_sites} / {item.p2_sites}</Td>
                <Td className="max-w-[260px] whitespace-normal">
                  {item.top_hazards.length
                    ? item.top_hazards.map(hazard => `${hazard.hazard} (${hazard.count})`).join("; ")
                    : "No current intersections"}
                </Td>
                <Td className="max-w-[360px] whitespace-normal">
                  {forecastContext ? siteTypeForecastSummary(item.forecast) : "Selected-day forecast not loaded"}
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      </div>
      {siteTypeBreakdownTruncated && (
        <p className="mt-2 text-[10px] text-fg-muted">
          Per-type detail is limited to {MAX_SITE_TYPE_BREAKDOWNS} types. Aggregate current and forecast totals still cover the full selected scope.
        </p>
      )}
      {!forecastContext && (
        <p className="mt-2 text-[10px] text-fg-muted">
          Selected-day NWS/SPC detail is not available yet; current exposure remains scoped and displayed independently.
        </p>
      )}
    </Panel>
  );
}

function siteTypeForecastSummary(metrics: HazardSiteTypeBreakdown["forecast"]) {
  if (!metrics) return "No type-specific forecast detail";
  const conditions = metrics.condition_mentions
    .filter(item => item.count > 0)
    .map(item => `${item.label} (${item.count})`);
  const spcCategories = metrics.spc?.categorical
    .filter(item => item.site_count > 0)
    .map(item => `${item.category} outlook (${item.site_count})`) ?? [];
  const spcHazards = metrics.spc?.hazards
    .filter(item => item.probability_site_count > 0 || item.significant_hatch_site_count > 0)
    .map(item => `${item.name}: ${item.probability_site_count} probability / ${item.significant_hatch_site_count} hatch matches`) ?? [];
  const detail = [...conditions, ...spcCategories, ...spcHazards].join("; ");
  return `${metrics.forecasted_site_count}/${metrics.site_count} forecasted${detail ? ` · ${detail}` : " · no matched condition indicators"}`;
}

function SiteTypeImpactChart({ breakdowns }: { breakdowns: HazardSiteTypeBreakdown[] }) {
  const maximum = Math.max(1, ...breakdowns.map(item => item.at_risk_sites));
  const description = breakdowns.map(item => `${item.site_type}: ${item.at_risk_sites} sites with mapped overlap`).join(", ");

  return breakdowns.length > 0 ? (
    <div className="grid gap-2" role="img" aria-label={description || "No site-type data"}>
      {breakdowns.map(item => (
        <div key={item.site_type} className="grid grid-cols-[minmax(5rem,0.7fr)_minmax(0,1.3fr)_2rem] items-center gap-2 text-[10px]">
          <span className="truncate text-fg-secondary" title={item.site_type}>{item.site_type}</span>
          <div className="h-2 overflow-hidden rounded-full bg-canvas">
            <div className="h-full rounded-full bg-accent-cyan" style={{ width: `${item.at_risk_sites / maximum * 100}%` }} />
          </div>
          <strong className="text-right text-fg">{item.at_risk_sites}</strong>
        </div>
      ))}
    </div>
  ) : <p className="text-[11px] text-fg-muted">No authorized site types are available.</p>;
}

function HazardSiteCallouts({ callouts, forecastDate }: {
  callouts: HazardSiteCallout[];
  forecastDate: string | null;
}) {
  return (
    <Panel
      title="Priority site callouts"
      description="Shows up to six named sites prioritized by operational priority and source evidence. A mapped overlap is not confirmation of facility impact."
    >
      {callouts.length > 0 ? (
        <div className="grid gap-3 lg:grid-cols-2">
          {callouts.map(callout => {
            const tier = priorityTier(callout.priority);
            return (
              <article key={`${callout.siteId ?? callout.site}|${callout.siteType}|${callout.district}`}
                className="rounded-sm border border-line bg-canvas/30 p-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h3 className="text-xs font-semibold text-fg">{callout.site}</h3>
                    <p className="mt-1 text-[10px] text-fg-muted">{callout.siteType} · {callout.district}</p>
                  </div>
                  <Badge tone={tier === 1 ? "danger" : tier === 2 ? "alert" : "neutral"}>
                    {callout.priority || `P${tier}`}
                  </Badge>
                </div>
                {callout.currentHazards.length > 0 && (
                  <p className="mt-2 text-[11px] leading-5 text-fg-secondary">
                    <strong className="text-fg">Current mapped overlap:</strong>{" "}
                    {callout.currentHazards.join("; ")}
                    {callout.currentSeverities.length > 0 ? ` · ${callout.currentSeverities.join(", ")}` : ""}
                  </p>
                )}
                {callout.forecastHasWeatherSignal && (
                  <p className="mt-2 text-[11px] leading-5 text-fg-secondary">
                    <strong className="text-fg">NWS forecast{forecastDate ? ` · ${forecastDate}` : ""}:</strong>{" "}
                    {callout.expectedConditions || "Weather-related conditions are indicated."}
                    {callout.forecastStatus && callout.forecastStatus !== "ok" ? ` · ${callout.forecastStatus}` : ""}
                  </p>
                )}
              </article>
            );
          })}
        </div>
      ) : (
        <p className="text-xs text-fg-muted">
          No named site callouts are supported by the current intersections or selected-day weather text in this scope.
        </p>
      )}
    </Panel>
  );
}

function WeatherActionRecommendations({ plan, selectedSiteTypes, forecastContext }: {
  plan: WeatherActionPlan;
  selectedSiteTypes: string[];
  forecastContext: HazardForecastContext | null;
}) {
  const scope = selectedSiteTypes.length ? selectedSiteTypes.join(", ") : "all authorized site types";
  return (
    <Panel
      title="Weather response recommendations"
      description={`A reviewed, evidence-triggered operations checklist for ${scope}. Use official NWS/local authority instructions and established site procedures; do not treat these recommendations as confirmation of damage or a substitute for emergency direction.`}
    >
      <div className="mb-3 flex flex-wrap gap-2 text-[10px] text-fg-muted">
        <span className="rounded-sm border border-line bg-canvas/30 px-2 py-1">
          {plan.hasWeatherSignals ? "Weather signal found in supplied data" : "No matching weather-specific signal found"}
        </span>
        <span className="rounded-sm border border-line bg-canvas/30 px-2 py-1">
          {forecastContext
            ? `NWS selected day ${forecastContext.date} · ${forecastContext.status} · ${formatDt(forecastContext.generatedAtUtc)}`
            : "No selected-day forecast detail available"}
        </span>
      </div>
      <div className="grid gap-3 md:grid-cols-2" aria-label="Recommendations by weather-response phase">
        {plan.phases.map(phase => (
          <section key={phase.key} className="rounded-sm border border-line bg-canvas/30 p-3">
            <h3 className="text-xs font-semibold text-fg">{phase.label}</h3>
            <ul className="mt-2 grid gap-3">
              {phase.recommendations.map(item => (
                <li key={`${phase.key}|${item.category}`} className="text-[11px] leading-5 text-fg-secondary">
                  <strong className="text-fg">{item.category}:</strong> {item.action}
                  <details className="mt-1 text-[10px] text-fg-muted">
                    <summary className="cursor-pointer">Evidence and basis</summary>
                    <p className="mt-1">{item.evidence}</p>
                  </details>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </Panel>
  );
}

function sameSiteTypeScope(left: string[], right: string[]) {
  const normalizedLeft = [...left].sort((a, b) => a.localeCompare(b));
  const normalizedRight = [...right].sort((a, b) => a.localeCompare(b));
  return normalizedLeft.length === normalizedRight.length
    && normalizedLeft.every((value, index) => value === normalizedRight[index]);
}

function HazardWeatherBriefPanel({
  sites,
  rows,
  siteTypeBreakdowns,
  siteTypeBreakdownTruncated,
  siteCallouts,
  actionPlan,
  selectedSiteTypes,
  selectedForecastDate,
  forecastContext,
  briefing,
  setBriefing,
  canGenerate,
}: {
  sites: RegionalData["sites"];
  rows: AffectedSite[];
  siteTypeBreakdowns: HazardSiteTypeBreakdown[];
  siteTypeBreakdownTruncated: boolean;
  siteCallouts: HazardSiteCallout[];
  actionPlan: WeatherActionPlan;
  selectedSiteTypes: string[];
  selectedForecastDate: string;
  forecastContext: HazardForecastContext | null;
  briefing: HazardBriefResult | null;
  setBriefing: (brief: HazardBriefResult) => void;
  canGenerate: boolean;
}) {
  const { ai } = useIntegrations();
  const intersections = useMemo(() => [...rows]
    .sort(compareBriefPriority)
    .slice(0, BRIEF_INTERSECTION_LIMIT)
    .map(row => ({
      site: displayValue(row["Monitored Site"]),
      priority: displayValue(row.Priority) || "Unknown",
      district: displayValue(row.District) || "Unknown",
      site_type: displayValue(row.Type) || "Unknown",
      hazard: hazardText(row.Hazard),
      severity: displayValue(row.Severity) || "Unknown",
      effective: displayValue(row.HazardEffective),
      expires: displayValue(row.HazardExpires),
    })), [rows]);
  const forecastSites = useMemo(() => buildForecastBriefSites(forecastContext), [forecastContext]);
  const currentSiteTypeBreakdowns = useMemo(() => siteTypeBreakdowns.map(({
    site_type,
    total_sites,
    at_risk_sites,
      total_intersections,
      p1_sites,
      p2_sites,
      top_hazards,
  }) => ({
    site_type,
    total_sites,
    at_risk_sites,
    total_intersections,
    p1_sites,
    p2_sites,
    top_hazards,
  })), [siteTypeBreakdowns]);
  const highestRisk = useMemo(() => {
    const highest = [...rows].sort((left, right) => severityRank(right) - severityRank(left))[0];
    return highest ? hazardText(highest.Hazard) || "None" : "None";
  }, [rows]);
  const reportInput = useMemo(() => ({
    analytics: {
      total_sites: boundedCount(sites.length, 0),
      at_risk_sites: boundedCount(uniqueSiteCount(rows), 0),
      highest_risk: highestRisk,
      selected_site_types: selectedSiteTypes,
      site_type_breakdowns: currentSiteTypeBreakdowns,
      site_type_breakdowns_truncated: siteTypeBreakdownTruncated,
    },
    affected_sites: intersections,
    total_intersections: rows.length,
    forecast_date: forecastContext?.date ?? null,
    forecast_status: forecastContext?.status ?? null,
    forecast_generated_at_utc: forecastContext?.generatedAtUtc ?? null,
    forecast_data: forecastContext?.metrics ?? null,
    forecast_sites: forecastContext ? forecastSites : null,
    total_forecast_sites: forecastContext?.sites.length ?? 0,
  }), [
    siteTypeBreakdownTruncated,
    currentSiteTypeBreakdowns,
    forecastContext,
    forecastSites,
    highestRisk,
    intersections,
    rows,
    selectedSiteTypes,
    sites.length,
  ]);
  const scopeKey = useMemo(
    () => JSON.stringify({
      forecast_date: forecastContext?.date ?? (selectedForecastDate || null),
      site_types: [...selectedSiteTypes].sort((left, right) => left.localeCompare(right)),
      current_sites: sites
        .map(site => ({
          id: site.id ?? null,
          name: site.name,
          site_type: site.loc_type ?? null,
          priority: site.priority ?? null,
          district: site.district ?? null,
        }))
        .sort((left, right) => String(left.id ?? left.name).localeCompare(String(right.id ?? right.name))),
      current_intersections: rows.map(row => ({
        site: displayValue(row["Monitored Site"]),
        type: displayValue(row.Type),
        district: displayValue(row.District),
        priority: displayValue(row.Priority),
        hazard: displayValue(row.Hazard),
        severity: displayValue(row.Severity),
        effective: displayValue(row.HazardEffective),
        expires: displayValue(row.HazardExpires),
      })),
      forecast: forecastContext ? {
        date: forecastContext.date,
        site_types: [...forecastContext.siteTypes].sort((left, right) => left.localeCompare(right)),
        status: forecastContext.status,
        generated_at_utc: forecastContext.generatedAtUtc,
        metrics: forecastContext.metrics,
        sites: forecastContext.sites.map(site => ({
          site_id: site.site_id,
          status: site.status,
          site_type: site.site_type,
          forecast_periods: site.forecast_periods,
        })),
      } : null,
    }) ?? "",
    [forecastContext, rows, selectedForecastDate, selectedSiteTypes, sites],
  );
  const currentBrief = briefing?.scopeKey === scopeKey ? briefing.content : null;

  const generate = useMutation({
    mutationFn: () => api.post<{ brief?: string }>("/llm/hazard-weather-brief", reportInput)
      .then(response => ({ ...response.data, scopeKey })),
    onSuccess: result => setBriefing({ scopeKey: result.scopeKey, content: result.brief || "Hazard and forecast brief generated." }),
    onError: error => toast({
      tone: "danger",
      title: "Hazard brief not generated",
      message: getApiErrorMessage(error, "Check the AI configuration."),
    }),
  });

  const briefScope = rows.length > BRIEF_INTERSECTION_LIMIT
    ? `It includes the top ${BRIEF_INTERSECTION_LIMIT} priority-ranked current intersections of ${rows.length}.`
    : `It includes all ${rows.length} current intersections.`;
  const forecastScope = forecastContext
    ? `Selected-day NWS/SPC metrics for ${forecastContext.date}${selectedSiteTypes.length
      ? ` and selected site types ${selectedSiteTypes.join(", ")}`
      : " across all authorized site types"} are included.`
    : "No selected-day forecast is currently available; generate again when forecast data is loaded.";
  const typeScope = selectedSiteTypes.length
    ? `Selected site types: ${selectedSiteTypes.join(", ")}.`
    : "All authorized site types.";

  return (
    <Panel
      title={<span className="inline-flex items-center gap-2"><Sparkles className="size-4 text-accent-cyan" aria-hidden />AI hazard operational brief</span>}
      description={`The shared Hazard Analytics scope applies. ${typeScope} ${briefScope} ${forecastScope} Local table filters do not narrow this brief. It distinguishes supplied evidence from recommended follow-up; regenerate after source updates to refresh the assessment.`}
      action={<div className="flex flex-wrap gap-2">
        <Button size="sm" icon={FileDown} disabled={!currentBrief}
          title={!currentBrief ? "Generate a brief for the current scope before exporting." : undefined}
          onClick={() => printHazardBrief(forecastContext?.date ?? (selectedForecastDate || undefined))}>
          Export PDF
        </Button>
        {canGenerate && (
          <Button size="sm" icon={Sparkles} loading={generate.isPending}
            disabled={!ai || (rows.length === 0 && !forecastContext)}
            title={!ai ? AI_OFF : rows.length === 0 && !forecastContext ? "There are no current intersections or selected-day forecasts to brief." : undefined}
            onClick={() => generate.mutate()}>
            {currentBrief ? "Regenerate brief" : "Generate brief"}
          </Button>
        )}
      </div>}>
      <div aria-busy={generate.isPending}>
        <p role="status" aria-live="polite" aria-atomic="true" className="mb-2 text-[11px] text-fg-muted">
          {generate.isPending ? "Generating the hazard and forecast brief…" : generate.isSuccess && currentBrief ? "Hazard and forecast brief generated." : ""}
        </p>
        {currentBrief
          ? <section aria-label="AI-generated hazard and forecast brief" className="max-w-[1000px] text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg"><MarkdownContent content={currentBrief} /></section>
          : !ai ? <AiOffState inline />
            : rows.length === 0 && !forecastContext
              ? <p className="text-xs text-fg-muted">No current site-hazard intersections or selected-day forecast are available to brief.</p>
              : <p className="text-xs text-fg-muted">{canGenerate ? "Generate a brief to review named current exposures and the selected-day forecast. Export PDF is enabled when generation completes." : "No hazard brief has been generated in this session."}</p>}
      </div>
      {currentBrief && (
        <HazardBriefPrintDocument
          sites={sites}
          rows={rows}
          siteTypeBreakdowns={siteTypeBreakdowns}
          siteTypeBreakdownTruncated={siteTypeBreakdownTruncated}
          siteCallouts={siteCallouts}
          actionPlan={actionPlan}
          selectedSiteTypes={selectedSiteTypes}
          selectedForecastDate={selectedForecastDate}
          briefing={currentBrief}
          forecastContext={forecastContext}
        />
      )}
    </Panel>
  );
}

function HazardBriefPrintDocument({
  sites,
  rows,
  siteTypeBreakdowns,
  siteTypeBreakdownTruncated,
  siteCallouts,
  actionPlan,
  selectedSiteTypes,
  selectedForecastDate,
  briefing,
  forecastContext,
}: {
  sites: RegionalData["sites"];
  rows: AffectedSite[];
  siteTypeBreakdowns: HazardSiteTypeBreakdown[];
  siteTypeBreakdownTruncated: boolean;
  siteCallouts: HazardSiteCallout[];
  actionPlan: WeatherActionPlan;
  selectedSiteTypes: string[];
  selectedForecastDate: string;
  briefing: string;
  forecastContext: HazardForecastContext | null;
}) {
  const branding = useBranding().data ?? DEFAULT_BRANDING;
  const priorityRows = [...rows].sort(compareBriefPriority).slice(0, BRIEF_INTERSECTION_LIMIT);
  const forecastSites = buildForecastBriefSites(forecastContext);
  const p1Sites = uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) === 1));
  const p2Sites = uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) === 2));
  const uniqueHazards = new Set(rows.map(row => hazardText(row.Hazard))).size;
  const generatedAt = formatDt(new Date().toISOString());
  const forecastMetrics = forecastContext?.metrics;
  const trackedSites = sites.length;
  const siteTypeScope = selectedSiteTypes.length ? selectedSiteTypes.join(", ") : "All authorized site types";
  const printStyle = {
    "--report-primary": branding.primary_color,
    "--report-accent": branding.accent_color,
  } as CSSProperties;

  return createPortal(
    <article className="regional-brief-print" style={printStyle}>
      <header className="hazard-print-cover">
        <div className="hazard-print-brand">
          <span className="hazard-print-mark" aria-hidden="true">
            <BrandMark branding={branding} className={branding.logo_data_url ? "max-h-8 max-w-8 object-contain" : "size-5"} />
          </span>
          <div><strong>{branding.organization_name}</strong><span>{branding.department_names.situational_awareness}</span></div>
          {branding.pdf_classification_label && <span className="hazard-print-classification">{branding.pdf_classification_label}</span>}
        </div>
        <div className="hazard-print-title">
          <p>{branding.module_labels.regional_grid} · WEATHER & HAZARD INTELLIGENCE</p>
          <h1>Hazard &amp; Forecast Executive Brief</h1>
          <span>Current site exposure and selected-day forecast outlook</span>
        </div>
      </header>

      <div className="hazard-print-metadata">
        <div><span>Prepared</span><strong>{generatedAt} · America/Chicago</strong></div>
        <div><span>Selected forecast date</span><strong>{forecastContext?.date ?? (selectedForecastDate || "Not available")}</strong></div>
        <div><span>Selected site-type scope</span><strong>{siteTypeScope}</strong></div>
        <div><span>Data freshness</span><strong>{forecastContext
          ? `${forecastContext.status} · ${formatDt(forecastContext.generatedAtUtc)}`
          : "No selected-day forecast loaded"}</strong></div>
      </div>

      <section className="hazard-print-kpis" aria-label="Executive indicators">
        <div><span>Tracked sites</span><strong>{trackedSites}</strong></div>
        <div><span>Sites with current mapped overlap</span><strong>{uniqueSiteCount(rows)}</strong></div>
        <div><span>P1 sites</span><strong>{p1Sites}</strong></div>
        <div><span>P2 sites</span><strong>{p2Sites}</strong></div>
        <div><span>Unique hazards</span><strong>{uniqueHazards}</strong></div>
        {forecastMetrics && <div><span>Forecast coverage</span><strong>{forecastMetrics.forecasted_site_count}/{forecastMetrics.site_count}</strong></div>}
      </section>

      <section className="hazard-print-section hazard-print-narrative">
        <div className="hazard-print-section-heading"><span>01</span><h2>Executive assessment</h2></div>
        <div className="hazard-print-markdown"><MarkdownContent content={stripReportEmojis(briefing)} /></div>
      </section>

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>02</span><h2>Current exposure profile</h2></div>
        <div className="hazard-print-chart-grid">
          <div className="hazard-print-chart-card">
            <h3>Mapped-overlap sites by operational priority</h3>
            <HazardPriorityChart rows={rows} />
          </div>
          <div className="hazard-print-chart-card">
            <h3>Most frequent intersecting hazards</h3>
            <HazardTypeChart rows={rows} />
          </div>
        </div>
        <p className="hazard-print-caption">
          Priority is the facility’s operational tier. A mapped intersection indicates situational awareness only; it does not confirm damage, outage, or a facility-specific impact probability.
        </p>
        <div className="hazard-print-table-heading">
          <h3>Exposure by selected site type</h3>
          <span>{siteTypeBreakdowns.length} type{siteTypeBreakdowns.length === 1 ? "" : "s"}</span>
        </div>
        <table className="hazard-print-table">
          <thead><tr><th>Site type</th><th>Monitored</th><th>Current exposed</th><th>Intersections</th><th>P1 / P2</th><th>Most frequent current labels</th><th>Forecast / SPC</th></tr></thead>
          <tbody>
            {siteTypeBreakdowns.map(item => (
              <tr key={item.site_type}>
                <td>{item.site_type}</td><td>{item.total_sites}</td><td>{item.at_risk_sites}</td>
                <td>{item.total_intersections}</td><td>{item.p1_sites} / {item.p2_sites}</td>
                <td>{item.top_hazards.map(hazard => `${hazard.hazard} (${hazard.count})`).join("; ") || "No current intersections"}</td>
                <td>{forecastContext ? siteTypeForecastSummary(item.forecast) : "Not loaded"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {siteTypeBreakdownTruncated && (
          <p className="hazard-print-caption">
            Per-type detail is limited to {MAX_SITE_TYPE_BREAKDOWNS} types; aggregate counts cover the full selected scope.
          </p>
        )}
      </section>

      {forecastContext && forecastMetrics && (
        <section className="hazard-print-section">
          <div className="hazard-print-section-heading"><span>03</span><h2>Selected-day forecast outlook</h2></div>
          <div className="hazard-print-forecast-summary">
            <div><span>Valid date</span><strong>{forecastContext.date}</strong></div>
            <div><span>NWS forecast coverage</span><strong>{forecastMetrics.forecasted_site_count} of {forecastMetrics.site_count} sites</strong></div>
            <div><span>Sites with nonzero precipitation chance</span><strong>{forecastMetrics.precipitation_site_count}</strong></div>
            <div><span>SPC product</span><strong>{forecastMetrics.spc ? `Day ${forecastMetrics.spc.day_index} · ${forecastMetrics.spc.status}` : "Not available for this date"}</strong></div>
          </div>
          <p className="hazard-print-caption">
            NWS forecasts describe expected conditions, not alerts or impact predictions. SPC probability areas and site counts are outlook context—not facility-specific odds.
          </p>
          <ForecastPrintCharts metrics={forecastMetrics} />
          <div className="hazard-print-table-heading">
            <h3>Priority-ranked site forecasts</h3>
            <span>{forecastSites.length} of {forecastContext.sites.length} sites shown</span>
          </div>
          <table className="hazard-print-table">
            <thead><tr><th>Site</th><th>Priority</th><th>Type / district</th><th>Forecast status</th><th>Selected-day conditions</th></tr></thead>
            <tbody>
              {forecastSites.map(site => (
                <tr key={site.site_id}>
                  <td>{site.site}</td><td>{site.priority}</td><td>{site.site_type} / {site.district}</td>
                  <td>{site.status}</td><td>{site.expected_conditions || "No period detail available."}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {forecastContext.sites.length > forecastSites.length && (
            <p className="hazard-print-caption">Site-level forecast detail is prioritized and truncated; coverage and SPC summary charts reflect the full selected forecast scope.</p>
          )}
        </section>
      )}

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>04</span><h2>Priority site callouts</h2></div>
        {siteCallouts.length === 0 ? <p className="hazard-print-empty">No named callouts are supported by the current/selected weather data.</p> : (
          <table className="hazard-print-table">
            <thead><tr><th>Site</th><th>Priority</th><th>Type / district</th><th>Current mapped labels</th><th>Selected-day NWS conditions</th></tr></thead>
            <tbody>
              {siteCallouts.map(callout => (
                <tr key={`${callout.siteId ?? callout.site}|${callout.siteType}|${callout.district}`}>
                  <td>{callout.site}</td><td>{callout.priority}</td><td>{callout.siteType} / {callout.district}</td>
                  <td>{callout.currentHazards.length
                    ? `${callout.currentHazards.join("; ")}${callout.currentSeverities.length ? ` · ${callout.currentSeverities.join(", ")}` : ""}`
                    : "No current mapped overlap"}</td>
                  <td>{callout.forecastHasWeatherSignal
                    ? `${callout.expectedConditions}${callout.forecastStatus && callout.forecastStatus !== "ok" ? ` · ${callout.forecastStatus}` : ""}`
                    : "No matching selected-day weather text"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="hazard-print-caption">Current geometry matches are situational awareness only; NWS point forecasts are expected conditions, not impact predictions.</p>
      </section>

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>05</span><h2>Weather response recommendations</h2></div>
        <p className="hazard-print-caption">
          Evidence-triggered operational guidance for {siteTypeScope}. Validate against current official alerts, local authorities, and site emergency procedures.
        </p>
        <div className="hazard-print-recommendations">
          {actionPlan.phases.map(phase => (
            <section key={phase.key}>
              <h3>{phase.label}</h3>
              <ul>
                {phase.recommendations.map(item => (
                  <li key={`${phase.key}|${item.category}`}>
                    <strong>{item.category}:</strong> {item.action}
                    <span>{item.evidence}</span>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      </section>

      <section className="hazard-print-section">
        <div className="hazard-print-section-heading"><span>06</span><h2>Priority site and hazard intersections</h2></div>
        <p className="hazard-print-caption">
          {rows.length > priorityRows.length
            ? `Showing the top ${priorityRows.length} of ${rows.length} current intersections in priority order.`
            : `${rows.length} current site/hazard intersections in the selected site-type scope.`}
        </p>
        {priorityRows.length === 0 ? <p className="hazard-print-empty">No current site/hazard intersections were reported.</p> : (
          <table className="hazard-print-table">
            <thead><tr><th>Site</th><th>Priority</th><th>Site type</th><th>District</th><th>Hazard</th><th>Severity</th><th>Effective</th><th>Expires</th></tr></thead>
            <tbody>
              {priorityRows.map((row, index) => (
                <tr key={`${row["Monitored Site"]}-${row.Hazard}-${index}`}>
                  <td>{displayValue(row["Monitored Site"])}</td><td>{displayValue(row.Priority)}</td>
                  <td>{displayValue(row.Type) || "—"}</td><td>{displayValue(row.District) || "—"}</td>
                  <td>{hazardText(row.Hazard)}</td><td>{displayValue(row.Severity) || "—"}</td>
                  <td>{row.HazardEffective ? formatDt(row.HazardEffective) : "—"}</td>
                  <td>{row.HazardExpires ? formatDt(row.HazardExpires) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <footer className="hazard-print-footer">
        <strong>Interpretation &amp; limitations</strong>
        <p>Point-in-polygon matches are situational awareness, not proof of facility impact. NWS precipitation probabilities are not probabilities of damage. SPC Day 1–2 significant-event hatching indicates at least a 10% probability within 25 miles for specified significant events; Day 3 is a combined product. Missing or unavailable feed data must not be interpreted as zero risk.</p>
        <span>Prepared from {branding.module_labels.regional_grid} data · {generatedAt} · {branding.organization_name}</span>
        {branding.pdf_footer && <span>{branding.pdf_footer}</span>}
      </footer>
    </article>,
    document.body,
  );
}

function HazardPriorityChart({ rows, variant = "print" }: { rows: AffectedSite[]; variant?: "screen" | "print" }) {
  const tiers = [1, 2, 3, 4, 5];
  const values = tiers.map(tier => ({ label: `P${tier}`, count: uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) === tier)) }));
  values.push({ label: "Other", count: uniqueSiteCount(rows.filter(row => priorityTier(row.Priority) > 5)) });
  const maximum = Math.max(1, ...values.map(value => value.count));
  return (
    <div className={variant === "print" ? "hazard-print-bars" : "grid gap-2"} role="img" aria-label={values.map(value => `${value.label}: ${value.count} sites`).join(", ")}>
      {values.map(value => (
        <div className={variant === "print" ? "hazard-print-bar-row" : "grid grid-cols-[2.5rem_minmax(0,1fr)_2rem] items-center gap-2 text-[10px]"} key={value.label}>
          <span className={variant === "screen" ? "font-semibold text-fg-secondary" : undefined}>{value.label}</span>
          <div className={variant === "print" ? "hazard-print-bar-track" : "h-2 overflow-hidden rounded-full bg-canvas"}>
            <i className={variant === "screen" ? "block h-full rounded-full bg-accent-cyan" : undefined} style={{ width: `${value.count / maximum * 100}%` }} />
          </div>
          <strong className={variant === "screen" ? "text-right text-fg" : undefined}>{value.count}</strong>
        </div>
      ))}
    </div>
  );
}

function HazardTypeChart({ rows, variant = "print" }: { rows: AffectedSite[]; variant?: "screen" | "print" }) {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const hazard = hazardText(row.Hazard) || "Unknown";
    counts.set(hazard, (counts.get(hazard) ?? 0) + 1);
  }
  const values = [...counts.entries()].map(([label, count]) => ({ label, count }))
    .sort((left, right) => right.count - left.count || compareText(left.label, right.label))
    .slice(0, 6);
  const maximum = Math.max(1, ...values.map(value => value.count));
  return values.length ? (
    <div className={variant === "print" ? "hazard-print-bars" : "grid gap-2"} role="img" aria-label={values.map(value => `${value.label}: ${value.count} intersections`).join(", ")}>
      {values.map(value => (
        <div className={variant === "print" ? "hazard-print-bar-row hazard-print-bar-row-wide" : "grid grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)_2rem] items-center gap-2 text-[10px]"} key={value.label}>
          <span className={variant === "screen" ? "truncate text-fg-secondary" : undefined} title={value.label}>{value.label}</span>
          <div className={variant === "print" ? "hazard-print-bar-track" : "h-2 overflow-hidden rounded-full bg-canvas"}>
            <i className={variant === "screen" ? "block h-full rounded-full bg-accent-orange" : undefined} style={{ width: `${value.count / maximum * 100}%` }} />
          </div>
          <strong className={variant === "screen" ? "text-right text-fg" : undefined}>{value.count}</strong>
        </div>
      ))}
    </div>
  ) : <p className={variant === "print" ? "hazard-print-empty" : "text-[11px] text-fg-muted"}>No current hazard intersections.</p>;
}

/** HTML SitRep of the top intersections (priority order), built by the server. */
function HazardSitrepForm({ rows, selectedSiteTypes }: {
  rows: AffectedSite[];
  selectedSiteTypes: string[];
}) {
  const { email } = useIntegrations();
  const [to, setTo] = useState("");
  const send = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>("/email/hazard-sitrep", {
      to,
      site_type_scope: selectedSiteTypes,
      sites: rows.slice(0, SITREP_LIMIT).map(row => ({
        site: String(row["Monitored Site"] || ""),
        site_type: siteTypeLabel(row.Type),
        district: String(row.District || "Unknown"),
        priority: String(row.Priority || ""),
        hazard: String(row.Hazard || ""),
        severity: String(row.Severity || ""),
      })),
    }).then(r => r.data),
    onSuccess: result => result.status === "ok"
      ? toast({ tone: "success", title: "Hazard SitRep sent", message: `Sent to ${to}` })
      : toast({ tone: "danger", title: "SitRep not sent", message: result.message || "SMTP send failed." }),
    onError: error => toast({ tone: "danger", title: "SitRep not sent", message: getApiErrorMessage(error, "SMTP send failed.") }),
  });
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Send className="size-4 text-fg-muted" aria-hidden />Priority hazard SitRep</span>}
      description={`Emails the first ${SITREP_LIMIT} priority-ordered current mapped intersections in the shared site-type scope. A geometry match is situational awareness, not confirmation of facility impact.`}>
      <form className="flex max-w-3xl flex-col gap-3 sm:flex-row sm:items-end" onSubmit={(event: FormEvent) => { event.preventDefault(); send.mutate(); }}>
        <Field label="Recipients" hint="Separate multiple addresses with commas." className="flex-1"><Input value={to} onChange={e => setTo(e.target.value)} placeholder="leadership@example.com" required /></Field>
        <Button type="submit" variant="primary" icon={Send} loading={send.isPending} disabled={!to.trim() || !email} title={email ? undefined : EMAIL_OFF} className="sm:mb-[22px]">Send SitRep</Button>
      </form>
    </Panel>
  );
}
