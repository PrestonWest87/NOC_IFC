import { hazardText, priorityTier, type AffectedSite, type Location } from "./geo";
import {
  MAX_SITE_TYPE_BREAKDOWNS,
  siteTypeLabel,
  type ForecastDayMetrics,
  type SiteTypeForecastBreakdown,
} from "./forecastMetrics";
import type { HazardForecastContext } from "./ForecastOutlook";
import type { RegionalSiteForecast } from "./useRegionalData";

export type HazardSiteTypeBreakdown = {
  site_type: string;
  total_sites: number;
  at_risk_sites: number;
  total_intersections: number;
  p1_sites: number;
  p2_sites: number;
  top_hazards: { hazard: string; count: number }[];
  forecast: SiteTypeForecastBreakdown | null;
};

export type HazardSiteCallout = {
  siteId?: number;
  site: string;
  priority: string;
  district: string;
  siteType: string;
  currentHazards: string[];
  currentSeverities: string[];
  forecastStatus: string | null;
  expectedConditions: string;
  forecastHasWeatherSignal: boolean;
  peakPrecipitation: number | null;
};

export type WeatherActionItem = {
  category: string;
  action: string;
  evidence: string;
};

export type WeatherActionPhase = {
  key: "prepare" | "during" | "after" | "next_hours";
  label: string;
  recommendations: WeatherActionItem[];
};

export type WeatherActionPlan = {
  hasWeatherSignals: boolean;
  phases: WeatherActionPhase[];
};

const MAX_CALLOUTS = 6;

const WEATHER_SIGNALS = [
  {
    key: "severe",
    label: "Thunderstorm, tornado, hail, or lightning signals",
    pattern: /\b(thunderstorms?|tornado(?:es)?|hail|lightning|severe storm|spc:\s*(?:high|mdt|enh|slgt|mrgl))\b/i,
    actions: {
      prepare: "Verify the official warning/outlook timing and site escalation contacts; confirm approved shelter and backup-communications procedures before the threat window.",
      during: "Monitor official updates and site alarms/communications; pause field dispatch into warned areas and follow established shelter procedures.",
      after: "After official all-clear and safe access, remotely verify power, communications, alarms, and control-room telemetry; dispatch inspections only under site procedures.",
      next_hours: "Recheck warnings and site telemetry over the next several hours; keep affected priority sites under review until notices expire and checks are complete.",
    },
  },
  {
    key: "flood",
    label: "Rain or flooding signals",
    pattern: /\b(flood(?:ing)?|flash flood|rain|showers?|downpour|water level|river)\b/i,
    actions: {
      prepare: "Review official rainfall/flood alerts and access routes; verify flood alarms, drainage/pumps, and backup-power status at the named sites.",
      during: "Track official flood updates and site alarms; keep personnel away from floodwater and do not dispatch across inundated routes.",
      after: "When safe, check for water ingress, pump alarms, power, and communications; do not enter flooded equipment areas until cleared.",
      next_hours: "Monitor rainfall, river/access updates, and flood-sensor or power telemetry for delayed rises; record only verified site status.",
    },
  },
  {
    key: "winter",
    label: "Snow, ice, or freezing signals",
    pattern: /\b(snow|sleet|ice|freezing|freeze|frost|blizzard|winter storm|wind chill)\b/i,
    actions: {
      prepare: "Review freeze-protection, heat-trace, indoor-temperature, backup-power, and road-access status for the selected site types.",
      during: "Monitor facility temperature and power alarms; defer travel or outdoor work where ice, visibility, or access conditions are unsafe.",
      after: "Once safe, check freeze-related alarms, leaks, icing, and access issues; restore equipment under facility procedures.",
      next_hours: "Track forecast temperatures and advisories and recheck vulnerable-site temperature and power alarms through the next shift.",
    },
  },
  {
    key: "wind",
    label: "Wind alert or gust signals",
    pattern: /\b(wind|gust|gale|hurricane|tropical storm|derecho)\b/i,
    actions: {
      prepare: "Review official wind notices and approved inspection/securement status for antennas, towers, and outdoor equipment; do any work only before conditions become unsafe.",
      during: "Avoid tower, roof, and outdoor dispatch during warning or high-wind conditions; monitor communications and power alarms remotely.",
      after: "Once safe, verify links and power remotely and inspect outdoor equipment before dispatch; escalate only verified damage through site procedures.",
      next_hours: "Recheck wind forecasts and affected link, power, and alarm telemetry over the next several hours.",
    },
  },
  {
    key: "temperature",
    label: "Heat or cold signals",
    pattern: /\b(heat|hot|cold|freeze|frost|extreme temperature|wind chill)\b/i,
    actions: {
      prepare: "Review HVAC/environmental telemetry, backup cooling or heating, and power alarms at the selected site types.",
      during: "Monitor enclosure temperatures and HVAC/power alarms; use thermal or load contingencies only as defined by site procedures.",
      after: "Verify equipment temperatures, HVAC operation, power, and communications after conditions stabilize.",
      next_hours: "Continue temperature and power monitoring through the next forecast update; log anomalies and hand off unresolved issues.",
    },
  },
  {
    key: "fire",
    label: "Fire-weather, wildfire, or smoke signals",
    pattern: /\b(red flag|fire weather|low humidity|wildfire|smoke)\b/i,
    actions: {
      prepare: "Check local fire-authority notices and the site fire plan; verify communications and backup power, and defer ignition-producing work when the plan requires it.",
      during: "Monitor official fire/weather and smoke information; follow local fire plans and avoid dispatch into active fire or unsafe smoke conditions.",
      after: "When authorities and site procedures permit access, verify communications, power, and accessible equipment before normal dispatch resumes.",
      next_hours: "Recheck fire-authority notices, smoke information, and site telemetry during the next hours; report verified status.",
    },
  },
] as const;

const PHASES: { key: WeatherActionPhase["key"]; label: string }[] = [
  { key: "prepare", label: "Before / prepare" },
  { key: "during", label: "During the event" },
  { key: "after", label: "Immediately afterward" },
  { key: "next_hours", label: "Following hours" },
];

const WEATHER_TEXT_PATTERNS = WEATHER_SIGNALS.map(signal => signal.pattern);

function normalized(value: unknown) {
  return String(value ?? "").trim().toLocaleLowerCase();
}

function findLocation(row: AffectedSite, locations: Location[]) {
  const name = normalized(row["Monitored Site"]);
  const district = normalized(row.District);
  const type = normalized(siteTypeLabel(row.Type));
  if (!name) return undefined;
  return locations.find(location =>
    normalized(location.name) === name
      && (!district || normalized(location.district) === district)
      && (!row.Type || normalized(siteTypeLabel(location.loc_type)) === type))
    ?? locations.find(location =>
      normalized(location.name) === name && (!district || normalized(location.district) === district))
    ?? locations.find(location => normalized(location.name) === name);
}

export function affectedSiteType(row: AffectedSite, locations: Location[]) {
  return siteTypeLabel(findLocation(row, locations)?.loc_type ?? row.Type);
}

export function filterAffectedSitesByType(
  rows: AffectedSite[],
  locations: Location[],
  selectedSiteTypes: string[],
) {
  if (selectedSiteTypes.length === 0) return rows;
  const selected = new Set(selectedSiteTypes);
  return rows.filter(row => selected.has(affectedSiteType(row, locations)));
}

export function filterLocationsByType(locations: Location[], selectedSiteTypes: string[]) {
  if (selectedSiteTypes.length === 0) return locations;
  const selected = new Set(selectedSiteTypes);
  return locations.filter(location => selected.has(siteTypeLabel(location.loc_type)));
}

export function buildHazardSiteTypeBreakdowns(
  locations: Location[],
  rows: AffectedSite[],
  selectedSiteTypes: string[],
  forecastMetrics?: ForecastDayMetrics,
): HazardSiteTypeBreakdown[] {
  const allTypes = [...new Set([
    ...locations.map(location => siteTypeLabel(location.loc_type)),
    ...rows.map(row => affectedSiteType(row, locations)),
    ...(forecastMetrics?.site_type_breakdowns ?? []).map(item => siteTypeLabel(item.site_type)),
  ])].sort((left, right) =>
    left.localeCompare(right, undefined, { numeric: true, sensitivity: "base" }));
  const types = (selectedSiteTypes.length > 0 ? selectedSiteTypes : allTypes)
    .slice(0, MAX_SITE_TYPE_BREAKDOWNS);

  return types.map(siteType => {
    const typeLocations = locations.filter(location => siteTypeLabel(location.loc_type) === siteType);
    const typeRows = rows.filter(row => affectedSiteType(row, locations) === siteType);
    const byHazard = new Map<string, { hazard: string; count: number }>();
    for (const row of typeRows) {
      const label = hazardText(row.Hazard) || "Unknown";
      const key = label.toLocaleLowerCase();
      const current = byHazard.get(key);
      byHazard.set(key, { hazard: current?.hazard ?? label, count: (current?.count ?? 0) + 1 });
    }

    return {
      site_type: siteType,
      total_sites: typeLocations.length,
      at_risk_sites: uniqueNames(typeRows),
      total_intersections: typeRows.length,
      p1_sites: uniqueNames(typeRows.filter(row => priorityTier(row.Priority) === 1)),
      p2_sites: uniqueNames(typeRows.filter(row => priorityTier(row.Priority) === 2)),
      top_hazards: [...byHazard.values()]
        .sort((left, right) => right.count - left.count || left.hazard.localeCompare(right.hazard))
        .slice(0, 3),
      forecast: forecastMetrics?.site_type_breakdowns.find(item => item.site_type === siteType) ?? null,
    };
  });
}

function uniqueNames(rows: AffectedSite[]) {
  return new Set(rows.map(siteIdentity).filter(Boolean)).size;
}

function siteIdentity(row: AffectedSite) {
  const site = normalized(row["Monitored Site"]);
  if (!site) return "";
  return `${site}|${normalized(row.District)}|${normalized(row.Type)}`;
}

export function hasWeatherSignal(text: string) {
  return WEATHER_TEXT_PATTERNS.some(pattern => matchesWeatherSignal(text, pattern));
}

function matchesWeatherSignal(text: string, pattern: RegExp) {
  const withoutNegatedMentions = text.replace(
    /\b(?:no|not\s+expected\s+to|not|unlikely(?:\s+to)?|little\s+chance\s+of)\s+(?:expected\s+to\s+)?(?:significant\s+)?(?:thunderstorms?|tornado(?:es)?|hail|lightning|severe storms?|flood(?:ing)?|flash flood|rain|showers?|downpour|water level|river|snow|sleet|ice|freezing|freeze|frost|blizzard|winter storm|wind chill|wind|gust|gale|hurricane|tropical storm|derecho|heat|hot|cold|extreme temperature|red flag|fire weather|low humidity|wildfire|smoke)\b/gi,
    "",
  );
  return pattern.test(withoutNegatedMentions);
}

function forecastConditions(site: RegionalSiteForecast, date: string) {
  const periods = (site.forecast_periods ?? [])
    .filter(period => String(period.start_time ?? "").slice(0, 10) === date)
    .sort((left, right) => String(left.start_time ?? "").localeCompare(String(right.start_time ?? "")));
  const expectedConditions = periods.map(period => {
    const label = String(period.name ?? "").trim()
      || (period.is_daytime === true ? "Day" : period.is_daytime === false ? "Night" : "");
    const details = [
      String(period.short_forecast ?? "").trim(),
      String(period.detailed_forecast ?? "").trim(),
      typeof period.probability_of_precipitation === "number" ? `${period.probability_of_precipitation}% precipitation chance` : "",
      typeof period.temperature === "number" ? `${period.temperature}°${String(period.temperature_unit ?? "F")}` : "",
      [period.wind_speed, period.wind_direction].map(value => String(value ?? "").trim()).filter(Boolean).join(" "),
    ].filter(Boolean).join("; ");
    return [label, details].filter(Boolean).join(": ");
  }).filter(Boolean).join(" | ").slice(0, 700);
  const precipitation = periods
    .map(period => period.probability_of_precipitation)
    .filter((value): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100);

  return {
    periods,
    expectedConditions,
    peakPrecipitation: precipitation.length ? Math.max(...precipitation) : null,
    hasWeatherSignal: hasWeatherSignal(expectedConditions),
  };
}

function criticalInfrastructure(siteType: string, site: string) {
  const identity = `${siteType} ${site}`.toUpperCase();
  return identity.includes("GENERAT")
    || identity.includes("POWER PLANT")
    || identity.includes("FIBER") && (identity.includes("CABINET") || identity.includes("HUT"));
}

function severityRank(row: AffectedSite) {
  const hazard = String(row.Hazard ?? "").toUpperCase();
  const severity = String(row.Severity ?? "").toUpperCase();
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

export function buildHazardSiteCallouts(
  locations: Location[],
  rows: AffectedSite[],
  forecastContext: HazardForecastContext | null,
): HazardSiteCallout[] {
  type MutableCallout = HazardSiteCallout & { severityScore: number };
  const callouts = new Map<string, MutableCallout>();
  for (const row of rows) {
    const location = findLocation(row, locations);
    const site = String(row["Monitored Site"] ?? "").trim();
    const siteType = siteTypeLabel(location?.loc_type ?? row.Type);
    const district = String(location?.district ?? row.District ?? "").trim() || "Unknown";
    const siteId = typeof location?.id === "number" ? location.id : undefined;
    const identity = siteId !== undefined
      ? `id:${siteId}`
      : forecastIdentity(site, siteType, district);
    const callout = callouts.get(identity) ?? {
      siteId,
      site,
      priority: String(row.Priority ?? location?.priority ?? "Unknown"),
      district,
      siteType,
      currentHazards: [],
      currentSeverities: [],
      forecastStatus: null,
      expectedConditions: "",
      forecastHasWeatherSignal: false,
      peakPrecipitation: null,
      severityScore: 0,
    };
    const hazard = hazardText(row.Hazard);
    const severity = String(row.Severity ?? "").trim();
    if (hazard && !callout.currentHazards.includes(hazard)) callout.currentHazards.push(hazard);
    if (severity && !callout.currentSeverities.includes(severity)) callout.currentSeverities.push(severity);
    callout.severityScore = Math.max(callout.severityScore, severityRank(row));
    callouts.set(identity, callout);
  }

  if (forecastContext) {
    for (const forecastSite of forecastContext.sites) {
      const conditions = forecastConditions(forecastSite, forecastContext.date);
      if (!conditions.hasWeatherSignal) continue;
      const identity = `id:${forecastSite.site_id}`;
      const existing = callouts.get(identity)
        ?? callouts.get(forecastIdentity(forecastSite.site, forecastSite.site_type, forecastSite.district));
      const callout: MutableCallout = existing ?? {
        siteId: forecastSite.site_id,
        site: String(forecastSite.site ?? `Site ${forecastSite.site_id}`),
        priority: String(forecastSite.priority ?? "Unknown"),
        district: String(forecastSite.district ?? "Unknown"),
        siteType: siteTypeLabel(forecastSite.site_type),
        currentHazards: [],
        currentSeverities: [],
        forecastStatus: null,
        expectedConditions: "",
        forecastHasWeatherSignal: false,
        peakPrecipitation: null,
        severityScore: 0,
      };
      callout.forecastStatus = conditions.periods.length > 0
        ? forecastSite.status
        : forecastSite.status === "ok" ? "no_periods" : forecastSite.status;
      callout.expectedConditions = conditions.expectedConditions;
      callout.forecastHasWeatherSignal = conditions.hasWeatherSignal;
      callout.peakPrecipitation = conditions.peakPrecipitation;
      callouts.set(existing ? (existing.siteId !== undefined ? `id:${existing.siteId}` : forecastIdentity(existing.site, existing.siteType, existing.district)) : identity, callout);
    }
  }

  return [...callouts.values()]
    .filter(callout => callout.currentHazards.length > 0 || callout.forecastHasWeatherSignal)
    .sort((left, right) =>
      Number(right.currentHazards.length > 0) - Number(left.currentHazards.length > 0)
      || priorityTier(left.priority) - priorityTier(right.priority)
      || Number(criticalInfrastructure(right.siteType, right.site)) - Number(criticalInfrastructure(left.siteType, left.site))
      || right.severityScore - left.severityScore
      || Number(right.forecastHasWeatherSignal) - Number(left.forecastHasWeatherSignal)
      || (right.peakPrecipitation ?? -1) - (left.peakPrecipitation ?? -1)
      || left.site.localeCompare(right.site, undefined, { numeric: true, sensitivity: "base" }))
    .slice(0, MAX_CALLOUTS)
    .map(({ severityScore: _severityScore, ...callout }) => callout);
}

function forecastIdentity(site: unknown, siteType: unknown, district: unknown) {
  return `${normalized(site)}|${siteTypeLabel(siteType).toLocaleLowerCase()}|${normalized(district)}`;
}

function shortList(values: Iterable<string>, limit = 3) {
  return [...new Set([...values].map(value => value.trim()).filter(Boolean))].slice(0, limit);
}

function signalEvidence(signal: {
  currentHazards: Set<string>;
  currentSites: Set<string>;
  currentTypes: Set<string>;
  forecastConditions: Set<string>;
  forecastSites: Set<string>;
  forecastTypes: Set<string>;
  forecastDate: string | null;
}) {
  const parts: string[] = [];
  if (signal.currentHazards.size > 0) {
    const hazards = shortList(signal.currentHazards).join(", ");
    const sites = shortList(signal.currentSites).join(", ");
    const types = shortList(signal.currentTypes).join(", ");
    parts.push(`Current mapped label(s): ${hazards}${sites ? ` at ${sites}` : ""}${types ? ` (${types})` : ""}`);
  }
  if (signal.forecastConditions.size > 0) {
    const conditions = shortList(signal.forecastConditions, 2).join("; ");
    const sites = shortList(signal.forecastSites).join(", ");
    const types = shortList(signal.forecastTypes).join(", ");
    parts.push(`Selected-day NWS forecast${signal.forecastDate ? ` (${signal.forecastDate})` : ""}: ${conditions}${sites ? ` at ${sites}` : ""}${types ? ` (${types})` : ""}`);
  }
  return parts.join(". ") + (parts.length ? "." : "No matching weather signal was identified in the supplied scope.");
}

export function buildWeatherActionPlan(
  rows: AffectedSite[],
  forecastContext: HazardForecastContext | null,
): WeatherActionPlan {
  const signals = new Map(WEATHER_SIGNALS.map(signal => [signal.key, {
    config: signal,
    currentHazards: new Set<string>(),
    currentSites: new Set<string>(),
    currentTypes: new Set<string>(),
    forecastConditions: new Set<string>(),
    forecastSites: new Set<string>(),
    forecastTypes: new Set<string>(),
    forecastDate: null as string | null,
  }]));

  for (const row of rows) {
    const text = `${hazardText(row.Hazard)} ${String(row.Severity ?? "")}`;
    for (const signal of WEATHER_SIGNALS) {
      if (!matchesWeatherSignal(text, signal.pattern)) continue;
      const evidence = signals.get(signal.key)!;
      evidence.currentHazards.add(hazardText(row.Hazard) || signal.label);
      const name = String(row["Monitored Site"] ?? "").trim();
      const siteType = String(row.Type ?? "").trim();
      if (name) evidence.currentSites.add(name);
      if (siteType) evidence.currentTypes.add(siteType);
    }
  }

  if (forecastContext) {
    for (const site of forecastContext.sites) {
      const conditions = forecastConditions(site, forecastContext.date).expectedConditions;
      if (!conditions) continue;
      for (const signal of WEATHER_SIGNALS) {
        if (!matchesWeatherSignal(conditions, signal.pattern)) continue;
        const evidence = signals.get(signal.key)!;
        evidence.forecastConditions.add(conditions.slice(0, 220));
        evidence.forecastDate = forecastContext.date;
        const name = String(site.site ?? "").trim();
        const siteType = String(site.site_type ?? "").trim();
        if (name) evidence.forecastSites.add(name);
        if (siteType) evidence.forecastTypes.add(siteType);
      }
    }
  }

  const activeSignals = [...signals.values()].filter(signal =>
    signal.currentHazards.size > 0 || signal.forecastConditions.size > 0);
  const routineActions: Record<WeatherActionPhase["key"], string> = {
    prepare: "Confirm NWS/SPC feed freshness and the expected forecast window; identify on-call contacts for the selected site types.",
    during: "Continue official-alert and site-telemetry monitoring. No event-specific action is triggered by the supplied weather text; this is not an all-clear.",
    after: "For any locally observed event, verify conditions and site alarms remotely; dispatch inspection only under established procedures.",
    next_hours: "Refresh official alerts and forecast at the next update, and hand off any stale or partial source data.",
  };

  return {
    hasWeatherSignals: activeSignals.length > 0,
    phases: PHASES.map(phase => ({
      ...phase,
      recommendations: activeSignals.length > 0
        ? activeSignals.map(signal => ({
            category: signal.config.label,
            action: signal.config.actions[phase.key],
            evidence: signalEvidence(signal),
          }))
        : [{
            category: "Routine monitoring",
            action: routineActions[phase.key],
            evidence: "No matching weather-specific signal was identified in the supplied current intersections or selected-day forecast. Missing or partial feed data is not an all-clear.",
          }],
    })),
  };
}
