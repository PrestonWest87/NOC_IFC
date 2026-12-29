import { pointInPolygon, SPC_ORDER, type Json } from "./geo";
import type { RegionalForecastOutlook, RegionalForecastPeriod, RegionalSiteForecast } from "./useRegionalData";

export type ForecastEntry = { site: RegionalSiteForecast; period: RegionalForecastPeriod };
export type ForecastDay = { date: string; entries: ForecastEntry[] };
export type PriorityGroup = "P1" | "P2" | "P3" | "P4" | "P5" | "Other";

export const PRIORITY_GROUPS: PriorityGroup[] = ["P1", "P2", "P3", "P4", "P5", "Other"];
export const CONDITION_TAGS = [
  { label: "Storm mentions", chartLabel: "Storm / tornado / hail", pattern: /\b(thunderstorms?|tornado|hail)\b/i },
  { label: "Rain/flood mentions", chartLabel: "Rain / flood", pattern: /\b(rain|showers?|flood)\b/i },
  { label: "Snow/ice mentions", chartLabel: "Snow / ice", pattern: /\b(snow|sleet|ice|freezing|blizzard)\b/i },
  { label: "Wind mentions", chartLabel: "Wind", pattern: /\b(wind|gust|breezy)\b/i },
  { label: "Heat/cold mentions", chartLabel: "Heat / cold", pattern: /\b(heat|hot|cold|freeze|frost)\b/i },
  { label: "Fire-weather mentions", chartLabel: "Fire weather", pattern: /\b(red flag|fire weather|low humidity)\b/i },
] as const;

export type PriorityForecastMetrics = {
  priority: PriorityGroup;
  site_count: number;
  coordinate_site_count: number;
  forecasted_site_count: number;
  precipitation_site_count: number;
  average_peak_precipitation: number | null;
};

export type ConditionMentionMetrics = {
  label: string;
  count: number;
  by_priority: { priority: PriorityGroup; count: number }[];
};

export type SpcCategoryMetrics = {
  category: string;
  site_count: number;
  by_priority: { priority: PriorityGroup; count: number }[];
};

export type SpcHazardPriorityMetrics = {
  priority: PriorityGroup;
  probability_site_count: number;
  maximum_probability: number | null;
  significant_hatch_site_count: number;
};

export type SpcHazardMetrics = {
  name: "Tornado" | "Hail" | "Wind" | "All severe";
  status: OutlookStatus;
  probability_site_count: number;
  maximum_probability: number | null;
  significant_hatch_site_count: number;
  by_priority: SpcHazardPriorityMetrics[];
};

export type OutlookStatus = "current" | "empty" | "stale" | "partial" | "unavailable";

export type SpcSummary = {
  day: string;
  dayIndex: number;
  status: OutlookStatus;
  categoricalStatus: OutlookStatus;
  loaded: boolean;
  lastSuccessAt?: string;
  featureCount: number;
  siteCount: number;
  coordinateSiteCount: number;
  highestRisk: string;
  categories: string[];
  categorical: SpcCategoryMetrics[];
  hazards: SpcHazardMetrics[];
};

export type ForecastDayMetrics = {
  site_count: number;
  forecasted_site_count: number;
  precipitation_site_count: number;
  average_peak_precipitation: number | null;
  priority_breakdown: PriorityForecastMetrics[];
  condition_mentions: ConditionMentionMetrics[];
  spc: {
    day_index: number;
    status: OutlookStatus;
    categorical_status: OutlookStatus;
    coordinate_site_count: number;
    last_success_at?: string;
    categorical: SpcCategoryMetrics[];
    hazards: SpcHazardMetrics[];
  } | null;
  site_type_breakdowns: SiteTypeForecastBreakdown[];
};

export type SiteTypeForecastBreakdown = {
  site_type: string;
  site_count: number;
  coordinate_site_count: number;
  forecasted_site_count: number;
  precipitation_site_count: number;
  average_peak_precipitation: number | null;
  condition_mentions: { label: string; count: number }[];
  spc: {
    day_index: number;
    status: OutlookStatus;
    categorical_status: OutlookStatus;
    coordinate_site_count: number;
    categorical: { category: string; site_count: number }[];
    hazards: {
      name: SpcHazardMetrics["name"];
      status: OutlookStatus;
      probability_site_count: number;
      maximum_probability: number | null;
      significant_hatch_site_count: number;
    }[];
  } | null;
};

const SPC_DAYS = [
  {
    category: "spc_day1",
    hazards: [
      { name: "Tornado", probability: "spc_day1_tornado", hatch: "spc_day1_tornado_hatch" },
      { name: "Hail", probability: "spc_day1_hail", hatch: "spc_day1_hail_hatch" },
      { name: "Wind", probability: "spc_day1_wind", hatch: "spc_day1_wind_hatch" },
    ],
  },
  {
    category: "spc_day2",
    hazards: [
      { name: "Tornado", probability: "spc_day2_tornado", hatch: "spc_day2_tornado_hatch" },
      { name: "Hail", probability: "spc_day2_hail", hatch: "spc_day2_hail_hatch" },
      { name: "Wind", probability: "spc_day2_wind", hatch: "spc_day2_wind_hatch" },
    ],
  },
  {
    category: "spc_day3",
    hazards: [
      { name: "All severe", probability: "spc_day3_probability", hatch: "spc_day3_significant_hatch" },
    ],
  },
] as const;

export function buildDays(outlook?: RegionalForecastOutlook): ForecastDay[] {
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

export function summarizeSpc(geojson: Json, sites: RegionalSiteForecast[]): SpcSummary[] {
  const coordinateSites = sites.filter(hasValidCoordinates);
  return SPC_DAYS.map((day, index) => {
    const categoryLayer = readLayer(geojson, day.category);
    const categoryFeatures = categoryLayer.features;
    const riskBySite = new Map<number, string>();

    if (categoryLayer.loaded) {
      for (const site of coordinateSites) riskBySite.set(site.site_id, "None");
      for (const feature of categoryFeatures) {
        const label = String(feature?.properties?.LABEL || feature?.properties?.label || "TSTM").toUpperCase();
        for (const site of coordinateSites) {
          if (geometryContainsPoint(feature?.geometry, site.longitude!, site.latitude!)) {
            const current = riskBySite.get(site.site_id);
            if (!current || riskRank(label) < riskRank(current)) riskBySite.set(site.site_id, label);
          }
        }
      }
    }

    const categories = [...new Set([...riskBySite.values()].filter(value => value !== "None"))]
      .sort((left, right) => riskRank(left) - riskRank(right));
    const categorical = categoryLayer.loaded
      ? SPC_ORDER.map(category => {
        const byPriority = countByPriority(coordinateSites, site => riskBySite.get(site.site_id) === category);
        return { category, site_count: byPriority.reduce((sum, item) => sum + item.count, 0), by_priority: byPriority };
      })
      : [];
    const hazards = day.hazards.map(hazard => summarizeHazard(
      geojson,
      coordinateSites,
      hazard.name,
      hazard.probability,
      hazard.hatch,
    ));
    const statuses = [categoryLayer.status, ...hazards.map(hazard => hazard.status)];
    const status = combinedStatus(statuses);
    const successes = [categoryLayer.lastSuccessAt, ...day.hazards.flatMap(hazard => [
      readLayer(geojson, hazard.probability).lastSuccessAt,
      readLayer(geojson, hazard.hatch).lastSuccessAt,
      ])]
      .filter((value): value is string => !!value)
      .sort();
    const lastSuccessAt = successes.length ? successes[successes.length - 1] : undefined;

    return {
      day: `Day ${index + 1}`,
      dayIndex: index + 1,
      status,
      categoricalStatus: categoryLayer.status,
      loaded: categoryLayer.loaded,
      lastSuccessAt,
      featureCount: categoryFeatures.length,
      siteCount: riskBySite.size > 0 ? [...riskBySite.values()].filter(value => value !== "None").length : 0,
      coordinateSiteCount: coordinateSites.length,
      highestRisk: categories[0] ?? "None",
      categories,
      categorical,
      hazards,
    };
  });
}

export function buildForecastDayMetrics(
  day: ForecastDay,
  outlook: RegionalForecastOutlook | undefined,
  spcSummary: SpcSummary | undefined,
  geojson: Json,
  siteTypesToBreakDown: string[] = [],
): ForecastDayMetrics {
  const allSites = outlook?.forecasts ?? [];
  const totals = calculateForecastMetrics(day, allSites, spcSummary);
  const siteTypeBreakdowns = [...new Set(siteTypesToBreakDown)]
    .slice(0, MAX_SITE_TYPE_BREAKDOWNS)
    .map(siteType => {
    const sites = allSites.filter(site => siteTypeLabel(site.site_type) === siteType);
    const siteIds = new Set(sites.map(site => site.site_id));
    const typeDay = { ...day, entries: day.entries.filter(entry => siteIds.has(entry.site.site_id)) };
    const typeSpc = spcSummary
      ? summarizeSpc(geojson, sites).find(summary => summary.dayIndex === spcSummary.dayIndex)
      : undefined;
    const metrics = calculateForecastMetrics(typeDay, sites, typeSpc);
    return {
      site_type: siteType,
      site_count: metrics.site_count,
      coordinate_site_count: metrics.priority_breakdown.reduce((sum, item) => sum + item.coordinate_site_count, 0),
      forecasted_site_count: metrics.forecasted_site_count,
      precipitation_site_count: metrics.precipitation_site_count,
      average_peak_precipitation: metrics.average_peak_precipitation,
      condition_mentions: metrics.condition_mentions.map(({ label, count }) => ({ label, count })),
      spc: metrics.spc ? {
        day_index: metrics.spc.day_index,
        status: metrics.spc.status,
        categorical_status: metrics.spc.categorical_status,
        coordinate_site_count: metrics.spc.coordinate_site_count,
        categorical: metrics.spc.categorical.map(({ category, site_count }) => ({ category, site_count })),
        hazards: metrics.spc.hazards.map(({
          name, status, probability_site_count, maximum_probability, significant_hatch_site_count,
        }) => ({ name, status, probability_site_count, maximum_probability, significant_hatch_site_count })),
      } : null,
    };
    });
  return { ...totals, site_type_breakdowns: siteTypeBreakdowns };
}

function calculateForecastMetrics(
  day: ForecastDay,
  allSites: RegionalSiteForecast[],
  spcSummary: SpcSummary | undefined,
): Omit<ForecastDayMetrics, "site_type_breakdowns"> {
  const entriesBySite = new Map<number, ForecastEntry[]>();
  for (const entry of day.entries) {
    const entries = entriesBySite.get(entry.site.site_id) ?? [];
    entries.push(entry);
    entriesBySite.set(entry.site.site_id, entries);
  }

  const allGroupSites = new Map<PriorityGroup, RegionalSiteForecast[]>(
    PRIORITY_GROUPS.map(priority => [priority, []]),
  );
  const forecastedCounts = new Map<PriorityGroup, number>(PRIORITY_GROUPS.map(priority => [priority, 0]));
  const precipitationCounts = new Map<PriorityGroup, number>(PRIORITY_GROUPS.map(priority => [priority, 0]));
  const precipitationValues = new Map<PriorityGroup, number[]>(PRIORITY_GROUPS.map(priority => [priority, []]));
  const conditionCounts = new Map<string, Map<PriorityGroup, number>>(
    CONDITION_TAGS.map(tag => [tag.label, new Map(PRIORITY_GROUPS.map(priority => [priority, 0]))]),
  );
  const siteMaxPrecipitation = new Map<number, number | null>();

  for (const site of allSites) {
    const priority = priorityGroup(site.priority);
    allGroupSites.get(priority)!.push(site);
    const entries = entriesBySite.get(site.site_id) ?? [];
    if (entries.length === 0) continue;

    forecastedCounts.set(priority, forecastedCounts.get(priority)! + 1);
    const values = entries.map(entry => entry.period.probability_of_precipitation)
      .filter((value): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100);
    const peak = values.length ? Math.max(...values) : null;
    siteMaxPrecipitation.set(site.site_id, peak);
    if (peak !== null) {
      precipitationValues.get(priority)!.push(peak);
      if (peak > 0) precipitationCounts.set(priority, precipitationCounts.get(priority)! + 1);
    }

    const forecastText = entries.map(entry =>
      `${entry.period.short_forecast ?? ""} ${entry.period.detailed_forecast ?? ""}`).join(" ");
    for (const tag of CONDITION_TAGS) {
      if (tag.pattern.test(forecastText)) {
        const valuesForPriority = conditionCounts.get(tag.label)!;
        valuesForPriority.set(priority, valuesForPriority.get(priority)! + 1);
      }
    }
  }

  const priorityBreakdown = PRIORITY_GROUPS.map(priority => {
    const groupSites = allGroupSites.get(priority)!;
    const values = precipitationValues.get(priority)!;
    return {
      priority,
      site_count: groupSites.length,
      coordinate_site_count: groupSites.filter(hasValidCoordinates).length,
      forecasted_site_count: forecastedCounts.get(priority)!,
      precipitation_site_count: precipitationCounts.get(priority)!,
      average_peak_precipitation: average(values),
    };
  });
  const conditionMentions = CONDITION_TAGS.map(tag => {
    const byPriority = PRIORITY_GROUPS.map(priority => ({
      priority,
      count: conditionCounts.get(tag.label)!.get(priority)!,
    }));
    return {
      label: tag.label,
      count: byPriority.reduce((sum, item) => sum + item.count, 0),
      by_priority: byPriority,
    };
  });

  return {
    site_count: allSites.length,
    forecasted_site_count: entriesBySite.size,
    precipitation_site_count: [...siteMaxPrecipitation.values()].filter(value => value !== null && value > 0).length,
    average_peak_precipitation: average([...siteMaxPrecipitation.values()].filter((value): value is number => value !== null)),
    priority_breakdown: priorityBreakdown,
    condition_mentions: conditionMentions,
    spc: spcSummary ? {
      day_index: spcSummary.dayIndex,
      status: spcSummary.status,
      categorical_status: spcSummary.categoricalStatus,
      coordinate_site_count: spcSummary.coordinateSiteCount,
      last_success_at: spcSummary.lastSuccessAt,
      categorical: spcSummary.categorical,
      hazards: spcSummary.hazards,
    } : null,
  };
}

export const MAX_SITE_TYPE_BREAKDOWNS = 20;

export function siteTypeLabel(value: unknown): string {
  return typeof value === "string" && value.trim() ? value.trim() : "Unspecified";
}

export function priorityGroup(priority: unknown): PriorityGroup {
  const match = String(priority ?? "").match(/(?:^|[^0-9])P?([1-5])(?:[^0-9]|$)/i);
  return match ? `P${match[1]}` as PriorityGroup : "Other";
}

function summarizeHazard(
  geojson: Json,
  sites: RegionalSiteForecast[],
  name: SpcHazardMetrics["name"],
  probabilityLayerName: string,
  hatchLayerName: string,
): SpcHazardMetrics {
  const probabilityLayer = readLayer(geojson, probabilityLayerName);
  const hatchLayer = readLayer(geojson, hatchLayerName);
  const probabilityBySite = new Map<number, number | null>();
  const hatchSiteIds = new Set<number>();

  for (const feature of probabilityLayer.features) {
    for (const site of sites) {
      if (!geometryContainsPoint(feature?.geometry, site.longitude!, site.latitude!)) continue;
      const probability = probabilityPercent(feature?.properties);
      const current = probabilityBySite.get(site.site_id);
      probabilityBySite.set(site.site_id, probability === null ? current ?? null
        : current === null || current === undefined ? probability : Math.max(current, probability));
    }
  }
  for (const feature of hatchLayer.features) {
    for (const site of sites) {
      if (geometryContainsPoint(feature?.geometry, site.longitude!, site.latitude!)) {
        hatchSiteIds.add(site.site_id);
      }
    }
  }

  const byPriority = PRIORITY_GROUPS.map(priority => {
    const groupSites = sites.filter(site => priorityGroup(site.priority) === priority);
    const groupProbabilities = groupSites
      .filter(site => probabilityBySite.has(site.site_id))
      .map(site => probabilityBySite.get(site.site_id))
      .filter((value): value is number => value !== null && value !== undefined);
    return {
      priority,
      probability_site_count: groupSites.filter(site => probabilityBySite.has(site.site_id)).length,
      maximum_probability: groupProbabilities.length ? Math.max(...groupProbabilities) : null,
      significant_hatch_site_count: groupSites.filter(site => hatchSiteIds.has(site.site_id)).length,
    };
  });
  const probabilities = [...probabilityBySite.values()].filter((value): value is number => value !== null);
  return {
    name,
    status: combinedStatus([probabilityLayer.status, hatchLayer.status]),
    probability_site_count: probabilityBySite.size,
    maximum_probability: probabilities.length ? Math.max(...probabilities) : null,
    significant_hatch_site_count: hatchSiteIds.size,
    by_priority: byPriority,
  };
}

function readLayer(geojson: Json, layerName: string) {
  const collection = geojson?.[layerName];
  const features: Json[] = Array.isArray(collection?.features) ? collection.features : [];
  const loaded = Array.isArray(collection?.features);
  const feedStatus = String(geojson?.meta?.[layerName]?.status ?? (loaded ? "unknown" : "missing"));
  const status: OutlookStatus = !loaded || ["missing", "error", "unavailable"].includes(feedStatus)
    ? "unavailable"
    : feedStatus === "stale" ? "stale"
      : features.length === 0 || feedStatus === "empty" ? "empty" : "current";
  const lastSuccessAt = String(geojson?.meta?.[layerName]?.last_success_at ?? "") || undefined;
  return { loaded, features, status, lastSuccessAt };
}

function combinedStatus(statuses: OutlookStatus[]): OutlookStatus {
  if (statuses.every(status => status === "unavailable")) return "unavailable";
  if (statuses.some(status => status === "unavailable")) return "partial";
  if (statuses.some(status => status === "stale")) return "stale";
  return statuses.every(status => status === "empty") ? "empty" : "current";
}

function countByPriority(
  sites: RegionalSiteForecast[],
  include: (site: RegionalSiteForecast) => boolean,
) {
  return PRIORITY_GROUPS.map(priority => ({
    priority,
    count: sites.filter(site => priorityGroup(site.priority) === priority && include(site)).length,
  }));
}

function average(values: number[]): number | null {
  return values.length ? Math.round(values.reduce((sum, value) => sum + value, 0) / values.length * 10) / 10 : null;
}

function probabilityPercent(properties: Json): number | null {
  for (const key of ["LABEL2", "label2", "LABEL", "label", "DN", "dn", "probability", "PROB"]) {
    const value = properties?.[key];
    if (typeof value === "number" && Number.isFinite(value)) return normalizeProbability(value);
    if (typeof value !== "string") continue;
    const percent = value.match(/(\d+(?:\.\d+)?)\s*%/);
    if (percent) return normalizeProbability(Number(percent[1]));
    if (/^\s*\d+(?:\.\d+)?\s*$/.test(value)) return normalizeProbability(Number(value));
  }
  return null;
}

function normalizeProbability(value: number): number | null {
  const normalized = value > 0 && value <= 1 ? value * 100 : value;
  return Number.isFinite(normalized) && normalized >= 0 && normalized <= 100
    ? Math.round(normalized * 10) / 10
    : null;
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

function hasValidCoordinates(site: RegionalSiteForecast): site is RegionalSiteForecast & { latitude: number; longitude: number } {
  return typeof site.latitude === "number" && Number.isFinite(site.latitude) && site.latitude >= -90 && site.latitude <= 90
    && typeof site.longitude === "number" && Number.isFinite(site.longitude) && site.longitude >= -180 && site.longitude <= 180;
}

function riskRank(label: string) {
  const index = SPC_ORDER.indexOf(label);
  return index < 0 ? SPC_ORDER.length : index;
}
