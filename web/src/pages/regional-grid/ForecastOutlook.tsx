import { useMemo, useState } from "react";
import { ExternalLink, RefreshCw } from "lucide-react";
import { Badge, Notice } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import { formatDt, pointInPolygon, priorityTier, SPC_ORDER, type Json } from "./geo";
import type { RegionalData, RegionalForecastOutlook, RegionalForecastPeriod, RegionalSiteForecast } from "./useRegionalData";

type ForecastEntry = { site: RegionalSiteForecast; period: RegionalForecastPeriod };
type ForecastDay = { date: string; entries: ForecastEntry[] };
type ConditionCount = { label: string; count: number };
type SpcSummary = { day: string; status: string; loaded: boolean; lastSuccessAt?: string; featureCount: number; siteCount: number; highestRisk: string; categories: string[] };

const CONDITION_TAGS = [
  { label: "Storm mentions", pattern: /\b(thunderstorms?|tornado|hail)\b/i },
  { label: "Rain/flood mentions", pattern: /\b(rain|showers?|flood)\b/i },
  { label: "Snow/ice mentions", pattern: /\b(snow|sleet|ice|freezing|blizzard)\b/i },
  { label: "Wind mentions", pattern: /\b(wind|gust|breezy)\b/i },
  { label: "Heat/cold mentions", pattern: /\b(heat|hot|cold|freeze|frost)\b/i },
  { label: "Fire-weather mentions", pattern: /\b(red flag|fire weather|low humidity)\b/i },
];

const ADDITIONAL_OUTLOOKS = [
  { label: "SPC severe outlook · Days 4–8", url: "https://www.spc.noaa.gov/products/exper/day4-8/" },
  { label: "SPC fire-weather outlooks", url: "https://www.spc.noaa.gov/products/fire_wx/" },
  { label: "WPC excessive-rainfall outlook · Days 1–3", url: "https://www.wpc.ncep.noaa.gov/qpf/ero.php" },
  { label: "WPC precipitation forecasts", url: "https://www.wpc.ncep.noaa.gov/qpf/" },
];

/** Multi-source weather outlook shared by the Regional Grid Executive and Hazard tabs. */
export function ForecastOutlook({ data, view }: { data: RegionalData; view: "executive" | "hazard" }) {
  const [selectedDate, setSelectedDate] = useState("");
  const outlook = data.forecastOutlook;
  const days = useMemo(() => buildDays(outlook), [outlook]);
  const activeDay = days.find(day => day.date === selectedDate) ?? days[0];
  const spcSummaries = useMemo(() => summarizeSpc(data.geojson, outlook?.forecasts ?? []), [data.geojson, outlook?.forecasts]);

  const coverageTone = outlook?.status === "ok" ? "success"
    : outlook?.status === "partial" || outlook?.status === "no_coordinates" ? "warning"
      : outlook?.status === "unavailable" ? "danger" : "neutral";

  return (
    <Panel
      title="7-day weather and hazard outlook"
      description="National Weather Service forecasts for each authorized monitored location, with SPC outlook areas for the next three days."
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
          <SupplementalOutlooks summaries={spcSummaries} loading={data.feed.otherLoading} />
        </>
      ) : (
        <>
          <section aria-label="Forecast coverage" className="mb-4 grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-4">
            <div className="bg-card px-4 py-3"><Stat label="Sites with forecasts" value={`${outlook.forecasted_site_count}/${outlook.site_count}`} /></div>
            <div className="bg-card px-4 py-3"><Stat label="Forecast periods" value={outlook.period_count} hint="Up to 14 day/night periods per site" /></div>
            <div className="bg-card px-4 py-3"><Stat label="Sites missing coordinates" value={outlook.missing_coordinate_site_count + outlook.invalid_coordinate_site_count} /></div>
            <div className="bg-card px-4 py-3"><Stat label="Last checked" value={formatDt(outlook.generated_at_utc)} /></div>
          </section>

          {outlook.site_count === 0 ? (
            <EmptyState title="No monitored locations" description="Add monitored locations to build a site-level forecast." />
          ) : days.length === 0 ? (
            <Notice tone="warning">
              {outlook.status === "no_coordinates"
                ? "No authorized site has valid coordinates for a site-level NWS forecast."
                : "NWS returned no usable forecast periods for the monitored locations."}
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
                {days.map(day => <DayCard key={day.date} day={day} selected={activeDay?.date === day.date} onSelect={() => setSelectedDate(day.date)} />)}
              </div>
              {activeDay && (
                <div className="mt-4 rounded-sm border border-line bg-canvas/30 p-4">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-fg">{dayLabel(activeDay.date)} · site-level forecast detail</h3>
                      <p className="mt-1 text-[11px] text-fg-muted">
                        Expected conditions from the NWS point forecast; these are not alerts or impact predictions.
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
                </div>
              )}
            </>
          )}

          <SupplementalOutlooks summaries={spcSummaries} loading={data.feed.otherLoading} />
        </>
      )}
    </Panel>
  );
}

function SupplementalOutlooks({ summaries, loading }: { summaries: SpcSummary[]; loading: boolean }) {
  return (
    <div className="mt-5 grid gap-3">
      <section aria-label="SPC convective outlooks">
        <h3 className="mb-2 text-xs font-semibold tracking-wide text-fg uppercase">SPC convective outlook · Days 1–3</h3>
        <p className="mb-2 text-[10px] text-fg-muted">Site counts are point-in-polygon matches at stored facility coordinates, not buffer or facility-impact estimates.</p>
        <div className="grid gap-2 md:grid-cols-3">
          {summaries.map(summary => <SpcCard key={summary.day} summary={summary} loading={loading} />)}
        </div>
      </section>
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
      <Table minWidth={760} compact>
        <thead className="sticky top-0 z-10 bg-card"><tr><Th>Site</Th><Th>Priority</Th><Th>Period</Th><Th>Expected conditions</Th><Th>Precip.</Th><Th>Temp.</Th><Th>Wind</Th></tr></thead>
        <tbody>
          {sorted.map((entry, index) => (
            <tr key={`${entry.site.site_id}-${entry.period.start_time ?? entry.period.name}-${index}`}>
              <Td className="font-medium text-fg">{entry.site.site || `Site ${entry.site.site_id}`}</Td>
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

function SpcCard({ summary, loading }: { summary: SpcSummary; loading: boolean }) {
  const awaiting = !summary.loaded && loading;
  const unavailable = ["missing", "error"].includes(summary.status) || (!summary.loaded && !awaiting);
  const stale = summary.status === "stale";
  const tone = awaiting ? "neutral" : unavailable ? "danger" : stale ? "warning" : summary.featureCount > 0 ? "alert" : "success";
  const statusLabel = awaiting ? "Loading" : unavailable ? "Unavailable" : stale ? "Stale last-good data"
    : summary.status === "empty" ? "No risk area returned" : summary.status === "ok" ? "Current" : "Status unknown";
  return (
    <div className="rounded-sm border border-line bg-canvas/30 p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-fg">{summary.day}</span>
        <Badge tone={tone}>{statusLabel}</Badge>
      </div>
      {awaiting
        ? <p className="mt-2 text-[11px] text-fg-muted">Loading SPC outlook areas.</p>
        : unavailable
          ? <p className="mt-2 text-[11px] text-fg-muted">SPC data has not been loaded or the feed failed.</p>
          : (
            <>
              <p className="mt-2 text-[11px] text-fg-secondary">
                {summary.siteCount} monitored site{summary.siteCount === 1 ? "" : "s"} intersect mapped outlook areas
              </p>
              <p className="mt-1 text-[10px] text-fg-muted">
                {summary.featureCount} mapped area{summary.featureCount === 1 ? "" : "s"} · highest category {summary.highestRisk}
              </p>
              {summary.categories.length > 0 && <p className="mt-1 text-[10px] text-fg-muted">Categories: {summary.categories.join(", ")}</p>}
            </>
          )}
      <p className="mt-1 text-[10px] text-fg-muted">
        Feed last successful: {summary.lastSuccessAt ? formatDt(summary.lastSuccessAt) : "unknown"}
      </p>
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

function buildDays(outlook?: RegionalForecastOutlook): ForecastDay[] {
  const grouped = new Map<string, ForecastEntry[]>();
  for (const site of outlook?.forecasts ?? []) {
    for (const period of site.forecast_periods ?? []) {
      const date = period.start_time?.slice(0, 10);
      if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
      const entries = grouped.get(date) ?? [];
      entries.push({ site, period });
      grouped.set(date, entries);
    }
  }
  return [...grouped.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .slice(0, 7)
    .map(([date, entries]) => ({ date, entries }));
}

function summarizeSpc(geojson: Json, sites: RegionalSiteForecast[]): SpcSummary[] {
  return ["spc_day1", "spc_day2", "spc_day3"].map((layer, index) => {
    const collection = geojson?.[layer];
    const loaded = collection !== undefined;
    const features: Json[] = Array.isArray(collection?.features) ? collection.features : [];
    const status = String(geojson?.meta?.[layer]?.status ?? (collection ? "unknown" : "missing"));
    const lastSuccessAt = String(geojson?.meta?.[layer]?.last_success_at ?? "") || undefined;
    const riskBySite = new Map<number, string>();

    for (const feature of features) {
        const label = String(feature?.properties?.LABEL || feature?.properties?.label || "TSTM").toUpperCase();
        for (const site of sites) {
          if (typeof site.latitude !== "number" || typeof site.longitude !== "number"
            || !Number.isFinite(site.latitude) || !Number.isFinite(site.longitude)
            || site.latitude < -90 || site.latitude > 90 || site.longitude < -180 || site.longitude > 180
            || !geometryContainsPoint(feature?.geometry, site.longitude, site.latitude)) continue;
        const current = riskBySite.get(site.site_id);
        if (!current || riskRank(label) < riskRank(current)) riskBySite.set(site.site_id, label);
      }
    }

    const categories = [...new Set(riskBySite.values())].sort((left, right) => riskRank(left) - riskRank(right));
    return {
      day: `Day ${index + 1}`,
      status,
      loaded,
      lastSuccessAt,
      featureCount: features.length,
      siteCount: riskBySite.size,
      highestRisk: categories[0] ?? "None",
      categories,
    };
  });
}

function geometryContainsPoint(geometry: Json, longitude: number, latitude: number): boolean {
  const containsPolygon = (rings: Json) => {
    if (!Array.isArray(rings) || !Array.isArray(rings[0])) return false;
    return pointInPolygon(longitude, latitude, rings[0])
      && !rings.slice(1).some((ring: Json) => Array.isArray(ring) && pointInPolygon(longitude, latitude, ring));
  };
  if (geometry?.type === "Polygon") return containsPolygon(geometry.coordinates);
  if (geometry?.type === "MultiPolygon" && Array.isArray(geometry.coordinates)) {
    return geometry.coordinates.some((polygon: Json) => containsPolygon(polygon));
  }
  return false;
}

function riskRank(label: string) {
  const index = SPC_ORDER.indexOf(label);
  return index < 0 ? SPC_ORDER.length : index;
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
