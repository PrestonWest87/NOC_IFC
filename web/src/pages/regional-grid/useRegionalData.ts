import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import api from "../../utils/api";
import { toggleMapWeather, useMapWeather } from "../../components/MapContainer";
import { useAuth } from "../../utils/AuthContext";
import { isCurrentNws, STALE_STATUSES, type AffectedSite, type Json, type Location } from "./geo";

export type TabId = "geospatial" | "executive" | "hazard" | "matrix" | "alerts" | "atmos";
export type LayerKey = "spc" | "warn" | "watch" | "oos" | "active_wildfires" | "earthquakes";
export type Toggles = Record<LayerKey, boolean>;

export type RegionalForecastPeriod = {
  number?: number | null; name?: string | null; start_time?: string | null; end_time?: string | null; is_daytime?: boolean | null;
  temperature?: number | null; temperature_unit?: string | null; probability_of_precipitation?: number | null;
  wind_speed?: string | null; wind_direction?: string | null; short_forecast?: string | null; detailed_forecast?: string | null;
};

export type RegionalSiteForecast = {
  site_id: number; site?: string | null; district?: string | null; priority?: string | null;
  site_type?: string | null;
  latitude?: number | null; longitude?: number | null;
  status: "ok" | "missing_coordinates" | "invalid_coordinates" | "unavailable";
  forecast_periods: RegionalForecastPeriod[];
};

export type RegionalForecastOutlook = {
  source: string; source_url: string; generated_at_utc: string; horizon_days: number;
  status: "ok" | "partial" | "unavailable" | "no_locations" | "no_coordinates";
  site_count: number; forecasted_site_count: number; missing_coordinate_site_count: number;
  invalid_coordinate_site_count: number; unavailable_site_count: number; unique_coordinate_count: number;
  period_count: number; forecasts: RegionalSiteForecast[];
};

const NO_LAYERS: Toggles = { spc: false, warn: false, watch: false, oos: false, active_wildfires: false, earthquakes: false };
const LAYERS_KEY = "regional-grid-layers";
const DETAILED_SPC_LAYERS = [
  "spc_day1_tornado", "spc_day1_hail", "spc_day1_wind",
  "spc_day1_tornado_hatch", "spc_day1_hail_hatch", "spc_day1_wind_hatch",
  "spc_day2_tornado", "spc_day2_hail", "spc_day2_wind",
  "spc_day2_tornado_hatch", "spc_day2_hail_hatch", "spc_day2_wind_hatch",
  "spc_day3_probability", "spc_day3_significant_hatch",
];

/** The layer switches as last left in this browser; unknown or missing keys stay off. */
function savedLayers(): Toggles {
  try {
    const saved = JSON.parse(localStorage.getItem(LAYERS_KEY) || "{}") as Partial<Toggles>;
    return Object.fromEntries(Object.keys(NO_LAYERS).map(key => [key, saved[key as LayerKey] === true])) as Toggles;
  } catch {
    return NO_LAYERS;
  }
}

/** Values not in `excluded`, so newly appearing values start selected. */
function included(values: string[], excluded: Set<string>) {
  return values.filter(value => !excluded.has(value));
}

/**
 * Regional data shared by the tabs. Queries run only for tabs that use them; NWS and SPC/USGS layers are requested by
 * name for the whole region, never scoped to the map viewport, so panning or zooming does not drop layers or impacted
 * sites. `/regional/compile-map` returns the positional payload
 * `[processedGeo, {}, diagnostics, toggledSites, masterAffectedSites, analytics]`; expired or not-yet-effective CAP
 * messages are dropped client-side against the server clock so expiry applies between polls.
 */
export function useRegionalData(tab: TabId) {
  const { user } = useAuth();
  const authScope = JSON.stringify([
    user?.id ?? user?.username ?? null,
    [...(user?.allowed_site_types ?? [])].sort(),
  ]);
  const [ownToggles, setToggles] = useState<Toggles>(savedLayers);
  useEffect(() => { localStorage.setItem(LAYERS_KEY, JSON.stringify(ownToggles)); }, [ownToggles]);
  // Warnings and watches are the shared map toggles, so these switches and the map's Show warnings/watches buttons agree.
  const weather = useMapWeather();
  const toggles = useMemo(() => ({ ...ownToggles, warn: weather.warnings, watch: weather.watches }), [ownToggles, weather.warnings, weather.watches]);
  const [excludedEvents, setExcludedEvents] = useState<Set<string>>(new Set());
  const [excludedTypes, setExcludedTypes] = useState<Set<string>>(new Set());
  const [excludedPriorities, setExcludedPriorities] = useState<Set<string>>(new Set());
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 10000);
    return () => window.clearInterval(timer);
  }, []);

  const geospatial = tab === "geospatial";
  const analyticsView = tab === "executive" || tab === "hazard";
  const locationsEnabled = tab !== "alerts";
  const geoMapEnabled = geospatial || analyticsView || tab === "atmos";
  const nwsEnabled = tab !== "matrix";

  const nwsLayers = useMemo(() => {
    const names = new Set<string>();
    if (analyticsView || tab === "atmos") { names.add("nws_ar"); names.add("nws_oos"); }
    else if (geospatial) {
      if (toggles.warn || toggles.watch) names.add("nws_ar");
      if (toggles.oos) names.add("nws_oos");
    }
    return [...names].sort().join(",") || "summary";
  }, [tab, analyticsView, geospatial, toggles]);

  const otherLayers = useMemo(() => {
    const names = new Set<string>();
    if (analyticsView) {
      names.add("spc_day1"); names.add("spc_day2"); names.add("spc_day3");
      DETAILED_SPC_LAYERS.forEach(name => names.add(name));
    } else if (geospatial && toggles.spc) {
      names.add("spc_day1");
    }
    if (tab === "atmos") { names.add("spc_day1"); names.add("spc_day2"); names.add("spc_day3"); }
    if (analyticsView || (geospatial && toggles.earthquakes)) { names.add("usgs_ar"); names.add("usgs_oos"); }
    return [...names].sort().join(",");
  }, [tab, analyticsView, geospatial, toggles]);

  const locationsQuery = useQuery({
    queryKey: ["regional-locations", authScope],
    queryFn: () => api.get<Location[]>("/regional/locations").then(r => r.data),
    refetchInterval: 120000, staleTime: 60000, refetchOnWindowFocus: false, enabled: locationsEnabled && !!user,
  });
  const nwsQuery = useQuery({
    queryKey: ["regional-nws-layers", nwsLayers],
    queryFn: () => api.get<Json>("/regional/geojson", { params: { layers: nwsLayers } }).then(r => r.data),
    refetchInterval: 15000, staleTime: 5000, refetchOnWindowFocus: false, placeholderData: keepPreviousData, enabled: nwsEnabled,
  });
  const otherQuery = useQuery({
    queryKey: ["regional-other-layers", otherLayers],
    queryFn: () => api.get<Json>("/regional/geojson", { params: { layers: otherLayers } }).then(r => r.data),
    refetchInterval: 120000, staleTime: 60000, refetchOnWindowFocus: false, placeholderData: keepPreviousData, enabled: geoMapEnabled && otherLayers.length > 0,
  });
  const forecastScope = JSON.stringify(
    (locationsQuery.data ?? [])
      .map(location => [
        location.id ?? null, location.name, location.district ?? null,
        location.priority ?? null, location.lat, location.lon,
      ])
      .sort((left, right) => String(left[0] ?? left[1]).localeCompare(String(right[0] ?? right[1]))),
  );
  const outlookQuery = useQuery({
    queryKey: ["regional-weekly-outlook", authScope, forecastScope],
    queryFn: () => api.get<RegionalForecastOutlook>("/regional/outlook").then(r => r.data),
    refetchInterval: 300000, staleTime: 240000, refetchOnWindowFocus: false,
    enabled: analyticsView && locationsQuery.isSuccess && !!user,
  });
  const wildfiresQuery = useQuery({
    queryKey: ["regional-wildfires"],
    queryFn: () => api.get<Json>("/regional/wildfires").then(r => r.data),
    refetchInterval: 300000, staleTime: 120000, refetchOnWindowFocus: false, placeholderData: keepPreviousData, enabled: geospatial && toggles.active_wildfires,
  });

  const locations = useMemo(() => locationsQuery.data ?? [], [locationsQuery.data]);
  const geojson: Json = useMemo(() => ({
    ...(otherQuery.data || {}),
    ...(nwsQuery.data || {}),
    meta: { ...otherQuery.data?.meta, ...nwsQuery.data?.meta },
  }), [otherQuery.data, nwsQuery.data]);

  // Server time advanced by local elapsed time since the NWS response, so expiry does not depend on the browser clock.
  const currentTimeMs = useMemo(() => {
    const serverTime = Date.parse(String(nwsQuery.data?.meta?.server_time || ""));
    if (!Number.isFinite(serverTime) || !nwsQuery.dataUpdatedAt) return nowMs;
    return serverTime + Math.max(0, nowMs - nwsQuery.dataUpdatedAt);
  }, [nwsQuery.data, nwsQuery.dataUpdatedAt, nowMs]);

  const types = useMemo(() => [...new Set(locations.map(location => location.loc_type).filter((type): type is string => !!type))], [locations]);
  const priorities = useMemo(() => [...new Set(locations.map(location => String(location.priority ?? "")).filter(Boolean))].sort(), [locations]);
  const sites = useMemo(() => locations.filter(location =>
    !excludedTypes.has(location.loc_type ?? "") && !excludedPriorities.has(String(location.priority ?? ""))), [locations, excludedTypes, excludedPriorities]);

  const eventTypes: string[] = useMemo(() => (Array.isArray(geojson?.nws_events) ? geojson.nws_events : []), [geojson]);
  const selectedEvents = useMemo(() => included(eventTypes, excludedEvents), [eventTypes, excludedEvents]);

  const hasHazardLayer = toggles.spc || toggles.warn || toggles.watch || toggles.oos || toggles.earthquakes || toggles.active_wildfires;
  const compileKey = JSON.stringify({
    toggles,
    events: [...selectedEvents].sort(),
    include_analytics: analyticsView,
    feed_versions: Object.fromEntries(Object.entries(geojson?.meta || {}).map(([name, value]) => [name, (value as Json)?.updated_at])),
    sites: sites.map(site => [site.id, site.name, site.lat, site.lon, site.priority]),
  });
  const compileQuery = useQuery({
    queryKey: ["regional-compile-map", compileKey],
    queryFn: () => api.post<Json>("/regional/compile-map", {
      toggles,
      selected_events: selectedEvents,
      include_analytics: analyticsView,
      map_df: sites.map(site => ({
        Name: site.name, Type: site.loc_type, District: site.district || "Central",
        Priority: site.priority, Lat: site.lat, Lon: site.lon, current_spc_risk: site.current_spc_risk,
      })),
    }).then(r => r.data),
    // Hazard polygons come from this compile too, so it runs once locations load even when there are no sites.
    enabled: geoMapEnabled && (analyticsView || (geospatial && hasHazardLayer)) && locationsQuery.isSuccess,
    refetchInterval: geospatial && (toggles.warn || toggles.watch || toggles.oos) ? 15000 : analyticsView ? 30000 : 120000,
    staleTime: 60000, refetchOnWindowFocus: false, placeholderData: keepPreviousData,
  });

  const compiled = Array.isArray(compileQuery.data) ? compileQuery.data : null;
  const diagnostics: string[] = useMemo(() => compiled?.[2] || [], [compiled]);
  const processedGeo: Json = useMemo(() => Object.fromEntries(
    Object.entries(compiled?.[0] || {}).map(([name, collection]) => {
      const data = collection as Json;
      if (!Array.isArray(data?.features)) return [name, data];
      const features = data.features.filter((feature: Json) => isCurrentNws(feature.properties, currentTimeMs));
      // Same object when nothing expired, so deck.gl does not re-tessellate the layer on every 10 s clock tick.
      return [name, features.length === data.features.length ? data : { ...data, features }];
    }),
  ), [compiled, currentTimeMs]);
  const affectedSites: AffectedSite[] = useMemo(() => ((compiled?.[4] || []) as AffectedSite[]).filter(site =>
    !(site.HazardExpires || site.HazardEffective) || isCurrentNws({ expires: site.HazardExpires, effective: site.HazardEffective }, currentTimeMs),
  ), [compiled, currentTimeMs]);
  const analytics: Json = compiled?.[5] || null;

  const meta: Json = geojson?.meta || {};
  const nwsMeta: Json = meta.nws_region || meta.nws_ar || meta.nws_oos;
  const precisionCounts: Record<string, number> = nwsMeta?.coverage?.coverage_precision_counts || {};
  const nwsFallbackCount = Object.entries(precisionCounts).filter(([precision]) => precision.includes("fallback")).reduce((total, [, count]) => total + Number(count || 0), 0);

  const toggleSet = (setter: typeof setExcludedEvents) => (value: string) => setter(current => {
    const next = new Set(current);
    if (next.has(value)) next.delete(value); else next.add(value);
    return next;
  });

  return {
    toggles,
    toggleLayer: (key: LayerKey) => key === "warn" ? toggleMapWeather("warnings") : key === "watch" ? toggleMapWeather("watches")
      : setToggles(current => ({ ...current, [key]: !current[key] })),
    eventTypes, selectedEvents, toggleEvent: toggleSet(setExcludedEvents),
    types, selectedTypes: included(types, excludedTypes), toggleType: toggleSet(setExcludedTypes),
    priorities, selectedPriorities: included(priorities, excludedPriorities), togglePriority: toggleSet(setExcludedPriorities),
    locationsLoading: locationsQuery.isLoading,
    forecastOutlook: outlookQuery.data, forecastLoading: outlookQuery.isLoading,
    forecastError: outlookQuery.isError, refetchForecast: outlookQuery.refetch,
    sites, geojson, currentTimeMs,
    wildfires: wildfiresQuery.data, wildfiresError: wildfiresQuery.isError, refetchWildfires: wildfiresQuery.refetch,
    compileLoading: compileQuery.isLoading || compileQuery.isPlaceholderData, compileError: compileQuery.isError, refetchCompile: compileQuery.refetch,
    processedGeo, affectedSites, analytics,
    unresolvedAlerts: diagnostics.filter(message => String(message).startsWith("[ZONE ALERT]")),
    feed: {
      nwsEnabled, geoMapEnabled,
      nwsMeta,
      nwsStatus: (nwsMeta?.status as string | undefined) || "missing",
      nwsError: nwsQuery.isError,
      otherLoading: otherLayers.length > 0 && otherQuery.isFetching,
      otherError: otherLayers.length > 0 && otherQuery.isError,
      nwsFallbackCount,
      nwsFallback: Boolean(nwsMeta?.coverage?.fallback) || nwsFallbackCount > 0,
      usgsFallback: ["usgs_ar", "usgs_oos"].some(name => meta[name]?.coverage?.precision === "conservative_bbox_fallback"),
      staleFeeds: Object.entries(meta).filter(([, value]) => STALE_STATUSES.includes((value as Json)?.status)).map(([name]) => name),
      wildfireMeta: wildfiresQuery.data?.meta,
    },
  };
}

export type RegionalData = ReturnType<typeof useRegionalData>;
