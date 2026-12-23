import { useEffect, useMemo, useState, type Dispatch, type FormEvent, type SetStateAction } from "react";
import { useMutation } from "@tanstack/react-query";
import { ExternalLink, RefreshCw, Send, Sparkles } from "lucide-react";
import { Badge, Notice } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { Panel } from "../../components/ui/PageShell";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { MarkdownContent } from "../../components/MarkdownContent";
import { AI_OFF, EMAIL_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { formatDt, priorityTier } from "./geo";
import { ForecastCharts } from "./ForecastCharts";
import {
  buildDays,
  buildForecastDayMetrics,
  CONDITION_TAGS,
  MAX_SITE_TYPE_BREAKDOWNS,
  siteTypeLabel,
  summarizeSpc,
  type ForecastDay,
  type ForecastDayMetrics,
  type ForecastEntry,
} from "./forecastMetrics";
import type { RegionalData, RegionalForecastOutlook, RegionalSiteForecast } from "./useRegionalData";

type ConditionCount = { label: string; count: number };

export type HazardForecastContext = {
  date: string;
  siteTypes: string[];
  status: RegionalForecastOutlook["status"];
  generatedAtUtc: string;
  sites: RegionalSiteForecast[];
  metrics: ForecastDayMetrics;
};

export type ExecutiveForecastReportSnapshot = {
  context: HazardForecastContext | null;
  briefing: string | null;
};

export type ForecastOutlookState = {
  selectedDate: string;
  selectedSiteTypes: string[];
  briefings: Record<string, string>;
};

const ADDITIONAL_OUTLOOKS = [
  { label: "SPC severe outlook · Days 4–8", url: "https://www.spc.noaa.gov/products/exper/day4-8/" },
  { label: "SPC fire-weather outlooks", url: "https://www.spc.noaa.gov/products/fire_wx/" },
  { label: "WPC excessive-rainfall outlook · Days 1–3", url: "https://www.wpc.ncep.noaa.gov/qpf/ero.php" },
  { label: "WPC precipitation forecasts", url: "https://www.wpc.ncep.noaa.gov/qpf/" },
];

/** Multi-source weather outlook shared by the Regional Grid Executive and Hazard tabs. */
export function ForecastOutlook({
  data,
  view,
  canGenerate = false,
  canSendEmail = false,
  state,
  setState,
  onHazardForecastChange,
  onExecutiveReportChange,
}: {
  data: RegionalData;
  view: "executive" | "hazard";
  canGenerate?: boolean;
  canSendEmail?: boolean;
  state: ForecastOutlookState;
  setState: Dispatch<SetStateAction<ForecastOutlookState>>;
  onHazardForecastChange?: (context: HazardForecastContext | null) => void;
  onExecutiveReportChange?: (snapshot: ExecutiveForecastReportSnapshot) => void;
}) {
  const { ai } = useIntegrations();
  const { selectedDate, selectedSiteTypes, briefings } = state;
  const rawOutlook = data.forecastOutlook;
  const siteTypeOptions = useMemo(() => [...new Set([
    ...(rawOutlook?.forecasts ?? []).map(site => siteTypeLabel(site.site_type)),
    ...(view === "hazard" ? data.sites.map(site => siteTypeLabel(site.loc_type)) : []),
    ...(view === "hazard" ? data.affectedSites.map(site => siteTypeLabel(site.Type)) : []),
  ])].sort((left, right) =>
    left.localeCompare(right, undefined, { numeric: true, sensitivity: "base" })),
  [data.affectedSites, data.sites, rawOutlook?.forecasts, view]);
  const selectedSiteTypeValues = useMemo(
    () => siteTypeOptions.filter(siteType => selectedSiteTypes.includes(siteType)).slice(0, MAX_SITE_TYPE_BREAKDOWNS),
    [selectedSiteTypes, siteTypeOptions],
  );
  const outlook = useMemo(
    () => filterForecastOutlook(rawOutlook, selectedSiteTypeValues),
    [rawOutlook, selectedSiteTypeValues],
  );
  const days = useMemo(() => buildDays(outlook), [outlook]);
  const activeDay = days.find(day => day.date === selectedDate) ?? days[0];
  const spcSummaries = useMemo(() => summarizeSpc(data.geojson, outlook?.forecasts ?? []), [data.geojson, outlook?.forecasts]);
  const activeDayIndex = activeDay ? days.findIndex(day => day.date === activeDay.date) : -1;
  const activeSpcSummary = activeDayIndex >= 0 && activeDayIndex < 3 ? spcSummaries[activeDayIndex] : undefined;
  const siteTypesToBreakDown = useMemo(
    () => selectedSiteTypeValues.length > 0
      ? selectedSiteTypeValues
      : view === "hazard" ? siteTypeOptions.slice(0, MAX_SITE_TYPE_BREAKDOWNS) : [],
    [selectedSiteTypeValues, siteTypeOptions, view],
  );
  const activeDayMetrics = useMemo(
    () => activeDay && outlook
      ? buildForecastDayMetrics(activeDay, outlook, activeSpcSummary, data.geojson, siteTypesToBreakDown)
      : undefined,
    [activeDay, activeSpcSummary, data.geojson, outlook, siteTypesToBreakDown],
  );
  const activeForecastContext = useMemo(
    () => activeDay && outlook && activeDayMetrics
      ? {
          date: activeDay.date,
          siteTypes: selectedSiteTypeValues,
          status: outlook.status,
          generatedAtUtc: outlook.generated_at_utc,
          sites: outlook.forecasts,
          metrics: activeDayMetrics,
        }
      : null,
    [activeDay, activeDayMetrics, outlook, selectedSiteTypeValues],
  );

  const activeReportKey = activeDay ? forecastDayReportKey(activeDay.date, selectedSiteTypeValues) : "";
  const briefing = activeReportKey ? briefings[activeReportKey] ?? "" : "";

  useEffect(() => {
    if (!activeDay?.date || selectedDate === activeDay.date) return;
    setState(current => ({ ...current, selectedDate: activeDay.date }));
  }, [activeDay?.date, selectedDate, setState]);

  useEffect(() => {
    onHazardForecastChange?.(activeForecastContext);
    if (view === "executive") {
      onExecutiveReportChange?.({
        context: activeForecastContext,
        briefing: briefing || null,
      });
    }
  }, [activeForecastContext, briefing, onExecutiveReportChange, onHazardForecastChange, view]);

  const generateBrief = useMutation({
    mutationFn: async () => {
      const date = activeDay?.date;
      if (!date || !activeDayMetrics) throw new Error("Select a forecast day first.");
      const reportKey = forecastDayReportKey(date, selectedSiteTypeValues);
      const response = await api.post<{ brief?: string }>("/llm/forecast-day-brief", {
        date,
        forecast_data: activeDayMetrics,
      });
      return { reportKey, brief: response.data.brief };
    },
    onSuccess: result => setState(current => ({
      ...current,
      briefings: { ...current.briefings, [result.reportKey]: result.brief || "Brief generated." },
    })),
    onError: error => toast({
      tone: "danger",
      title: "Forecast brief not generated",
      message: getApiErrorMessage(error, "Check the AI configuration."),
    }),
  });

  const coverageTone = outlook?.status === "ok" ? "success"
    : outlook?.status === "partial" || outlook?.status === "no_coordinates" ? "warning"
      : outlook?.status === "unavailable" ? "danger" : "neutral";

  return (
    <Panel
      title="7-day weather and hazard outlook"
      description={selectedSiteTypeValues.length > 0
        ? `Showing only selected site types: ${selectedSiteTypeValues.join(", ")}.`
        : view === "hazard"
          ? "This selected-day outlook uses the same site-type scope as current Hazard Analytics."
          : "National Weather Service forecasts for each authorized monitored location, with SPC outlook areas for the next three days."}
      action={outlook && <Badge tone={coverageTone}>{coverageLabel(outlook)}</Badge>}
    >
      {data.forecastError && (
        <div className="mb-4">
          <Notice tone={outlook ? "warning" : "danger"}>
            {outlook ? "The latest NWS refresh failed; showing the last forecast response available." : "The NWS forecast request failed."}
            <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => { void data.refetchForecast(); }}>Retry</Button>
          </Notice>
        </div>
      )}

      {!outlook && data.forecastLoading ? (
        <Skeleton className="h-72" />
      ) : !outlook ? (
        <>
          <EmptyState title="Forecast unavailable" description="No NWS weekly outlook is available yet. Check the API connection and try again." />
          <SupplementalOutlooks />
        </>
      ) : (
        <>
          {view === "executive" && siteTypeOptions.length > 0 && (
            <SiteTypeBreakdownSelector
              options={siteTypeOptions}
              value={selectedSiteTypeValues}
              onChange={selectedSiteTypes => setState(current => ({ ...current, selectedSiteTypes }))}
            />
          )}

          <section aria-label="Forecast coverage" className="mb-4 grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-4">
            <div className="bg-card px-4 py-3"><Stat label="Sites with forecasts" value={`${outlook.forecasted_site_count}/${outlook.site_count}`} /></div>
            <div className="bg-card px-4 py-3"><Stat label="Forecast periods" value={outlook.period_count} hint="Up to 14 day/night periods per site" /></div>
            <div className="bg-card px-4 py-3"><Stat label="Sites missing coordinates" value={outlook.missing_coordinate_site_count + outlook.invalid_coordinate_site_count} /></div>
            <div className="bg-card px-4 py-3"><Stat label="Last checked" value={formatDt(outlook.generated_at_utc)} /></div>
          </section>

          {outlook.site_count === 0 ? (
            <EmptyState title="No sites in this forecast scope" description="Clear the site-type filter or add authorized monitored locations to build a site-level forecast." />
          ) : days.length === 0 ? (
            <Notice tone="warning">
              {outlook.status === "no_coordinates"
                ? "No site in this forecast scope has valid coordinates for a site-level NWS forecast."
                : "NWS returned no usable forecast periods for sites in this forecast scope."}
            </Notice>
          ) : (
            <>
              {outlook.unavailable_site_count > 0 && (
                <p className="mb-3 text-xs text-fg-muted">
                  Forecasts were unavailable for {outlook.unavailable_site_count} site{outlook.unavailable_site_count === 1 ? "" : "s"} with valid coordinates.
                </p>
              )}
              {outlook.missing_coordinate_site_count + outlook.invalid_coordinate_site_count > 0 && (
                <p className="mb-3 text-xs text-fg-muted">
                  {outlook.missing_coordinate_site_count + outlook.invalid_coordinate_site_count} site{outlook.missing_coordinate_site_count + outlook.invalid_coordinate_site_count === 1 ? "" : "s"} need valid latitude/longitude for a local forecast.
                </p>
              )}
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4 2xl:grid-cols-7">
                {days.map(day => <DayCard key={day.date} day={day} selected={activeDay?.date === day.date}
                  onSelect={() => setState(current => ({ ...current, selectedDate: day.date }))} />)}
              </div>
              {activeDay && (
                <div className="mt-4 rounded-sm border border-line bg-canvas/30 p-4">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-fg">{dayLabel(activeDay.date)} · site-level forecast detail</h3>
                      <p className="mt-1 text-[11px] text-fg-muted">
                        {selectedSiteTypeValues.length > 0
                          ? `Only ${selectedSiteTypeValues.join(", ")} sites are included. Expected conditions from NWS point forecasts; these are not alerts or impact predictions.`
                          : "Expected conditions from the NWS point forecast; these are not alerts or impact predictions."}
                      </p>
                    </div>
                    {view === "executive" && <Badge tone="info">{new Set(activeDay.entries.map(entry => entry.site.site_id)).size} sites</Badge>}
                  </div>
                  {view === "hazard" ? <ForecastTable entries={activeDay.entries} /> : (
                    <details className="group mt-3">
                      <summary className="cursor-pointer text-xs font-medium text-accent-cyan select-none">
                        Show site-by-site details ({activeDay.entries.length} periods)
                      </summary>
                      <ForecastTable entries={activeDay.entries} />
                    </details>
                  )}
                  <ConditionIndicators entries={activeDay.entries} />
                  {activeDayMetrics && <ForecastCharts metrics={activeDayMetrics} />}
                  {view === "executive" && (
                    <section className="mt-4 rounded-sm border border-line bg-card p-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <h4 className="inline-flex items-center gap-2 text-xs font-semibold text-fg">
                            <Sparkles className="size-3.5 text-accent-cyan" aria-hidden />Selected-day AI weather brief
                          </h4>
                          <p className="mt-1 text-[10px] text-fg-muted">
                            {selectedSiteTypeValues.length > 0
                              ? `Generated from this date’s NWS and SPC metrics for selected types only: ${selectedSiteTypeValues.join(", ")}.`
                              : "Generated from this date’s NWS and SPC metrics for all authorized site types."}
                          </p>
                        </div>
                        {canGenerate && (
                          <Button size="sm" icon={Sparkles} loading={generateBrief.isPending}
                            disabled={!ai || !activeDayMetrics} title={ai ? undefined : AI_OFF}
                            onClick={() => generateBrief.mutate()}>
                            {briefing ? "Regenerate brief" : "Generate brief"}
                          </Button>
                        )}
                      </div>
                      {briefing
                        ? (
                          <div className="mt-3 rounded-sm border border-line bg-canvas/30 p-4 text-xs leading-6 text-fg-secondary [&_h1]:mb-3 [&_h1]:text-base [&_h1]:font-semibold [&_h1]:text-fg [&_h2]:mb-2 [&_h2]:mt-4 [&_h2]:text-sm [&_h2]:font-semibold [&_h2]:text-fg [&_h3]:mb-1 [&_h3]:mt-3 [&_h3]:font-semibold [&_h3]:text-fg [&_p]:mb-2 [&_strong]:text-fg [&_ul]:mb-3 [&_ul]:list-disc [&_ul]:pl-5">
                            <MarkdownContent content={briefing} />
                          </div>
                        )
                        : canGenerate
                          ? !ai ? <p className="mt-2 text-xs text-fg-muted">{AI_OFF}</p>
                            : <p className="mt-2 text-xs text-fg-muted">Generate a brief for {dayLabel(activeDay.date)} when ready.</p>
                          : <p className="mt-2 text-xs text-fg-muted">No brief has been generated for this date.</p>}
                    </section>
                  )}
                  {canSendEmail && activeDayMetrics && (
                    <ForecastSitrepForm
                      key={activeDay.date}
                      date={activeDay.date}
                      metrics={activeDayMetrics}
                      briefing={briefing}
                    />
                  )}
                </div>
              )}
            </>
          )}

          <SupplementalOutlooks />
        </>
      )}
    </Panel>
  );
}

function SupplementalOutlooks() {
  return (
    <div className="mt-5 grid gap-3">
      <section aria-label="Additional official outlooks" className="rounded-sm border border-line bg-canvas/30 p-3">
        <h3 className="text-xs font-semibold text-fg">Additional official outlook products</h3>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-2">
          {ADDITIONAL_OUTLOOKS.map(source => (
            <a key={source.url} href={source.url} target="_blank" rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-[11px] text-accent-cyan hover:underline">
              {source.label}<ExternalLink className="size-3" aria-hidden />
            </a>
          ))}
        </div>
        <p className="mt-2 text-[10px] leading-4 text-fg-muted">
          These national products provide broader severe-storm, fire-weather, and rainfall context; they are not currently intersected with facility coordinates. Active NWS watches and warnings, wildfires, and earthquakes remain in the current-hazards views. Earthquakes and active fires are not presented as forecastable events. NWS point forecasts may be cached for up to one hour; “Last checked” is IFC response time, not an NWS model-issuance timestamp.
        </p>
      </section>
    </div>
  );
}

export function SiteTypeBreakdownSelector({
  options,
  value,
  onChange,
  mode = "forecast",
}: {
  options: string[];
  value: string[];
  onChange: (value: string[]) => void;
  mode?: "forecast" | "hazard";
}) {
  const allOptions = options.map(siteType => ({ value: siteType, label: siteType }));
  const availableOptions = value.length >= MAX_SITE_TYPE_BREAKDOWNS
    ? allOptions.filter(option => value.includes(option.value))
    : allOptions;
  const title = mode === "hazard" ? "Filter Hazard Analytics by site type" : "Filter forecast by site type";

  return (
    <section className="mt-4 rounded-sm border border-line bg-card p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h4 className="text-xs font-semibold text-fg">{title}</h4>
          <p className="mt-1 text-[10px] text-fg-muted">
            {mode === "hazard"
              ? "This one selection scopes current exposure, forecasts, type breakdowns, site callouts, recommendations, the AI brief, PDF, CSV, and SitRep."
              : "When selected, only these types appear in the coverage summary, day cards, site details, charts, AI brief, and email."}
          </p>
        </div>
        <div className="flex gap-1">
          {options.length <= MAX_SITE_TYPE_BREAKDOWNS && (
            <Button size="sm" variant="ghost" disabled={value.length === options.length}
              onClick={() => onChange(options)}>
              Select all
            </Button>
          )}
          <Button size="sm" variant="ghost" disabled={value.length === 0} onClick={() => onChange([])}>
            Clear
          </Button>
        </div>
      </div>
      <div className="mt-2 max-w-2xl">
        <SearchableMultiSelect
          label="Site types"
          options={availableOptions}
          value={value}
          onChange={onChange}
          placeholder="Choose site types"
          noOptionsMessage={`Select up to ${MAX_SITE_TYPE_BREAKDOWNS} site types; remove a selected type to choose another.`}
        />
      </div>
      <p className="mt-1 text-[10px] text-fg-muted">
        Choose up to {MAX_SITE_TYPE_BREAKDOWNS} authorized types. Clear the selection to show all authorized site types.
      </p>
    </section>
  );
}

function DayCard({ day, selected, onSelect }: { day: ForecastDay; selected: boolean; onSelect: () => void }) {
  const sites = new Set(day.entries.map(entry => entry.site.site_id)).size;
  const chances = day.entries.map(entry => entry.period.probability_of_precipitation)
    .filter((value): value is number => typeof value === "number" && Number.isFinite(value));
  const peakPrecipitation = chances.length ? Math.max(...chances) : null;
  const highs = day.entries.filter(entry => entry.period.is_daytime).map(entry => entry.period.temperature)
    .filter((value): value is number => typeof value === "number" && Number.isFinite(value));
  const lows = day.entries.filter(entry => entry.period.is_daytime === false).map(entry => entry.period.temperature)
    .filter((value): value is number => typeof value === "number" && Number.isFinite(value));
  const conditions = conditionCounts(day.entries).slice(0, 3);

  return (
    <button type="button" aria-pressed={selected} onClick={onSelect}
      className={`min-w-0 rounded-sm border p-3 text-left transition-colors ${selected ? "border-accent-cyan bg-accent-cyan/10" : "border-line bg-canvas/30 hover:border-fg-muted"}`}>
      <span className="block text-xs font-semibold text-fg">{dayLabel(day.date)}</span>
      <span className="mt-1 block text-[10px] text-fg-muted">{sites} monitored site{sites === 1 ? "" : "s"}</span>
      <span className="mt-2 block text-[11px] text-fg-secondary" title="Peak probability across this day's site forecast periods">
        Peak precip. chance {peakPrecipitation === null ? "—" : `${peakPrecipitation}%`}
      </span>
      <span className="block text-[10px] text-fg-muted" title="Highest daytime high and lowest overnight low across forecasted sites">
        Max high {formatTemp(highs.length ? Math.max(...highs) : null)} · min low {formatTemp(lows.length ? Math.min(...lows) : null)}
      </span>
      {conditions.length > 0 && (
        <span className="mt-2 block space-y-1">
          {conditions.map(condition => <span key={condition.label} className="block truncate text-[10px] text-fg-secondary">{condition.label} · {condition.count} site{condition.count === 1 ? "" : "s"}</span>)}
        </span>
      )}
    </button>
  );
}

function ForecastTable({ entries }: { entries: ForecastEntry[] }) {
  const sorted = [...entries].sort((a, b) => priorityTier(a.site.priority) - priorityTier(b.site.priority)
    || String(a.site.site ?? "").localeCompare(String(b.site.site ?? ""))
    || String(a.period.start_time ?? "").localeCompare(String(b.period.start_time ?? "")));
  return (
    <div className="mt-3 max-h-[360px] overflow-auto rounded-sm border border-line">
      <Table minWidth={850} compact>
        <thead className="sticky top-0 z-10 bg-card"><tr><Th>Site</Th><Th>Site type</Th><Th>Priority</Th><Th>Period</Th><Th>Expected conditions</Th><Th>Precip.</Th><Th>Temp.</Th><Th>Wind</Th></tr></thead>
        <tbody>
          {sorted.map((entry, index) => (
            <tr key={`${entry.site.site_id}-${entry.period.start_time ?? entry.period.name}-${index}`}>
              <Td className="font-medium text-fg">{entry.site.site || `Site ${entry.site.site_id}`}</Td>
              <Td>{siteTypeLabel(entry.site.site_type)}</Td>
              <Td>{entry.site.priority || "—"}</Td>
              <Td className="whitespace-nowrap">{entry.period.name || formatDt(entry.period.start_time)}</Td>
              <Td className="min-w-40 text-fg">
                <span>{entry.period.short_forecast || "—"}</span>
                {entry.period.detailed_forecast && (
                  <details className="mt-1 text-[10px] text-fg-muted">
                    <summary className="cursor-pointer">Detailed forecast</summary>
                    <p className="mt-1 whitespace-normal">{entry.period.detailed_forecast}</p>
                  </details>
                )}
              </Td>
              <Td>{typeof entry.period.probability_of_precipitation === "number" ? `${entry.period.probability_of_precipitation}%` : "—"}</Td>
              <Td className="whitespace-nowrap">{formatTemp(entry.period.temperature, entry.period.temperature_unit)}</Td>
              <Td className="whitespace-nowrap">{[entry.period.wind_speed, entry.period.wind_direction].filter(Boolean).join(" ") || "—"}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </div>
  );
}

function ConditionIndicators({ entries }: { entries: ForecastEntry[] }) {
  const indicators = conditionCounts(entries);
  return (
    <div className="mt-3">
      <p className="text-[10px] font-semibold tracking-wide text-fg-muted uppercase">Forecast-text indicators · not a severity score</p>
      {indicators.length === 0
        ? <p className="mt-1 text-[11px] text-fg-muted">No storm, precipitation, winter-weather, wind, temperature-extreme, or fire-weather keywords were found in this day’s NWS forecast text.</p>
        : <div className="mt-1 flex flex-wrap gap-1.5">{indicators.map(item => <Badge key={item.label} tone="info">{item.label}: {item.count} site{item.count === 1 ? "" : "s"}</Badge>)}</div>}
    </div>
  );
}

function conditionCounts(entries: ForecastEntry[]): ConditionCount[] {
  return CONDITION_TAGS.map(tag => {
    const sites = new Set(entries
      .filter(entry => tag.pattern.test(`${entry.period.short_forecast ?? ""} ${entry.period.detailed_forecast ?? ""}`))
      .map(entry => entry.site.site_id));
    return { label: tag.label, count: sites.size };
  }).filter(item => item.count > 0).sort((a, b) => b.count - a.count);
}

function ForecastSitrepForm({ date, metrics, briefing }: {
  date: string;
  metrics: ForecastDayMetrics;
  briefing: string;
}) {
  const { email } = useIntegrations();
  const [to, setTo] = useState("");
  const [notes, setNotes] = useState("");
  const send = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>("/email/forecast-sitrep", {
      to,
      date,
      forecast_data: metrics,
      briefing,
      analyst_notes: notes,
    }).then(response => response.data),
    onSuccess: result => result.status === "ok"
      ? toast({ tone: "success", title: "Forecast SitRep sent", message: `Sent to ${to}` })
      : toast({ tone: "danger", title: "Forecast SitRep not sent", message: result.message || "SMTP send failed." }),
    onError: error => toast({
      tone: "danger",
      title: "Forecast SitRep not sent",
      message: getApiErrorMessage(error, "SMTP send failed."),
    }),
  });

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Send className="size-4 text-fg-muted" aria-hidden />Selected-day forecast email</span>}
      description={metrics.site_type_breakdowns.length > 0
        ? `Sends forecast metrics and charts for the selected site types only (${metrics.site_type_breakdowns.map(item => item.site_type).join(", ")}), with the AI brief and notes first.`
        : "Sends all authorized site-type forecast metrics and charts, with the AI brief and notes first."}>
      <form className="grid max-w-3xl gap-3" onSubmit={(event: FormEvent) => { event.preventDefault(); send.mutate(); }}>
        <Field label="Recipients" hint="Separate multiple addresses with commas.">
          <Input value={to} onChange={event => setTo(event.target.value)} placeholder="leadership@example.com" required />
        </Field>
        <Field label="Analyst notes" hint="Optional context included with the selected-day outlook.">
          <Textarea rows={3} maxLength={10_000} value={notes} onChange={event => setNotes(event.target.value)} />
        </Field>
        <Button type="submit" variant="primary" icon={Send} loading={send.isPending}
          disabled={!to.trim() || !email} title={email ? undefined : EMAIL_OFF} className="justify-self-start">
          Send forecast SitRep
        </Button>
      </form>
    </Panel>
  );
}

function dayLabel(date: string) {
  const parsed = new Date(`${date}T12:00:00Z`);
  return Number.isNaN(parsed.getTime()) ? date
    : new Intl.DateTimeFormat("en-US", { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" }).format(parsed);
}

function formatTemp(value?: number | null, unit?: string | null) {
  return typeof value === "number" && Number.isFinite(value) ? `${value}°${unit || "F"}` : "—";
}

function coverageLabel(outlook: RegionalForecastOutlook) {
  if (outlook.status === "ok") return "NWS coverage complete";
  if (outlook.status === "partial") return "Partial NWS coverage";
  if (outlook.status === "unavailable") return "NWS forecast unavailable";
  if (outlook.status === "no_coordinates") return "Site coordinates needed";
  return "No monitored sites";
}

function forecastDayReportKey(date: string, siteTypes: string[]) {
  return `${date}:${JSON.stringify(siteTypes)}`;
}

function filterForecastOutlook(
  outlook: RegionalForecastOutlook | undefined,
  selectedSiteTypes: string[],
): RegionalForecastOutlook | undefined {
  if (!outlook || selectedSiteTypes.length === 0) return outlook;

  const selected = new Set(selectedSiteTypes);
  const forecasts = outlook.forecasts.filter(site => selected.has(siteTypeLabel(site.site_type)));
  const siteCount = forecasts.length;
  const forecastedSiteCount = forecasts.filter(site => site.status === "ok").length;
  const missingCoordinateSiteCount = forecasts.filter(site => site.status === "missing_coordinates").length;
  const invalidCoordinateSiteCount = forecasts.filter(site => site.status === "invalid_coordinates").length;
  const unavailableSiteCount = forecasts.filter(site => site.status === "unavailable").length;
  const uniqueCoordinates = new Set(forecasts
    .filter(site => typeof site.latitude === "number" && Number.isFinite(site.latitude)
      && site.latitude >= -90 && site.latitude <= 90
      && typeof site.longitude === "number" && Number.isFinite(site.longitude)
      && site.longitude >= -180 && site.longitude <= 180)
    .map(site => `${site.latitude}:${site.longitude}`));
  const status = siteCount === 0 ? "no_locations"
    : forecastedSiteCount === siteCount ? "ok"
      : forecastedSiteCount === 0 && unavailableSiteCount === 0 ? "no_coordinates"
        : forecastedSiteCount === 0 ? "unavailable" : "partial";

  return {
    ...outlook,
    status,
    site_count: siteCount,
    forecasted_site_count: forecastedSiteCount,
    missing_coordinate_site_count: missingCoordinateSiteCount,
    invalid_coordinate_site_count: invalidCoordinateSiteCount,
    unavailable_site_count: unavailableSiteCount,
    unique_coordinate_count: uniqueCoordinates.size,
    period_count: forecasts.reduce((total, site) => total + site.forecast_periods.length, 0),
    forecasts,
  };
}
