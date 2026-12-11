import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import api from "../../utils/api";
import { isCurrentNws, STALE_STATUSES, type AffectedSite, type Json, type Location } from "./geo";

export type TabId = "geospatial" | "executive" | "hazard" | "matrix" | "alerts" | "atmos";
export type LayerKey = "radar" | "spc" | "warn" | "watch" | "oos" | "active_wildfires" | "earthquakes";
export type Toggles = Record<LayerKey, boolean>;

const NO_LAYERS: Toggles = { radar: false, spc: false, warn: false, watch: false, oos: false, active_wildfires: false, earthquakes: false };

/** Values not in `excluded`, so newly appearing values start selected. */
function included(values: string[], excluded: Set<string>) {
  return values.filter(value => !excluded.has(value));
}

/**
 * Regional data shared by the tabs. Queries run only for tabs that use them; NWS and SPC/USGS layers are requested by
 * name and (on the Geospatial tab) scoped to the map viewport. `/regional/compile-map` returns the positional payload
 * `[processedGeo, {}, diagnostics, toggledSites, masterAffectedSites, analytics]`; expired or not-yet-effective CAP
 * messages are dropped client-side against the server clock so expiry applies between polls.
 */
export function useRegionalData(tab: TabId) {
  const [toggles, setToggles] = useState<Toggles>(NO_LAYERS);
  const [excludedEvents, setExcludedEvents] = useState<Set<string>>(new Set());
  const [excludedTypes, setExcludedTypes] = useState<Set<string>>(new Set());
  const [excludedPriorities, setExcludedPriorities] = useState<Set<string>>(new Set());
  const [viewport, setViewport] = useState<[number, number, number, number] | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const viewportTimer = useRef<number | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 10000);
    return () => {
      window.clearInterval(timer);
      if (viewportTimer.current != null) window.clearTimeout(viewportTimer.current);
    };
  }, []);

  const onViewportChange = useCallback((bounds: [number, number, number, number]) => {
    const rounded = bounds.map(value => Number(value.toFixed(3))) as [number, number, number, number];
    if (viewportTimer.current != null) window.clearTimeout(viewportTimer.current);
    viewportTimer.current = window.setTimeout(() => {
      setViewport(current => current && current.every((value, index) => value === rounded[index]) ? current : rounded);
      viewportTimer.current = null;
    }, 250);
  }, []);

  const geospatial = tab === "geospatial";
  const analyticsView = tab === "executive" || tab === "hazard";
  const locationsEnabled = tab !== "alerts";
  const geoMapEnabled = geospatial || analyticsView || tab === "atmos";
  const nwsEnabled = tab !== "matrix";
  const viewportParam = geospatial && viewport ? viewport.join(",") : "";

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
    if (analyticsView || (geospatial && toggles.spc)) names.add("spc_day1");
    if (tab === "atmos") { names.add("spc_day1"); names.add("spc_day2"); names.add("spc_day3"); }
    if (analyticsView || (geospatial && toggles.earthquakes)) { names.add("usgs_ar"); names.add("usgs_oos"); }
    return [...names].sort().join(",");
  }, [tab, analyticsView, geospatial, toggles]);

  const locationsQuery = useQuery({
    queryKey: ["regional-locations"],
    queryFn: () => api.get<Location[]>("/regional/locations").then(r => r.data),
    refetchInterval: 120000, staleTime: 60000, refetchOnWindowFocus: false, enabled: locationsEnabled,
  });
  const nwsQuery = useQuery({
    queryKey: ["regional-nws-layers", nwsLayers, viewportParam],
    queryFn: () => api.get<Json>("/regional/geojson", { params: { layers: nwsLayers, ...(viewportParam ? { bbox: viewportParam } : {}) } }).then(r => r.data),
    refetchInterval: 15000, staleTime: 5000, refetchOnWindowFocus: false, placeholderData: keepPreviousData, enabled: nwsEnabled,
  });
  const otherQuery = useQuery({
    queryKey: ["regional-other-layers", otherLayers, viewportParam],
    queryFn: () => api.get<Json>("/regional/geojson", { params: { layers: otherLayers, ...(viewportParam ? { bbox: viewportParam } : {}) } }).then(r => r.data),
    refetchInterval: 120000, staleTime: 60000, refetchOnWindowFocus: false, placeholderData: keepPreviousData, enabled: geoMapEnabled && otherLayers.length > 0,
  });
  const wildfiresQuery = useQuery({
    queryKey: ["regional-wildfires", viewportParam],
    queryFn: () => api.get<Json>("/regional/wildfires", { params: viewportParam ? { bbox: viewportParam } : {} }).then(r => r.data),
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
    viewport: geospatial ? viewportParam : null,
    sites: sites.map(site => [site.id, site.name, site.lat, site.lon, site.priority]),
  });
  const compileQuery = useQuery({
    queryKey: ["regional-compile-map", compileKey],
    queryFn: () => api.post<Json>("/regional/compile-map", {
      toggles,
      selected_events: selectedEvents,
      include_analytics: analyticsView,
      viewport_bounds: geospatial ? viewport : undefined,
      map_df: sites.map(site => ({
        Name: site.name, Type: site.loc_type, District: site.district || "Central",
        Priority: site.priority, Lat: site.lat, Lon: site.lon, current_spc_risk: site.current_spc_risk,
      })),
    }).then(r => r.data),
    enabled: geoMapEnabled && (analyticsView || (geospatial && hasHazardLayer)) && sites.length > 0,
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
    toggleLayer: (key: LayerKey) => setToggles(current => ({ ...current, [key]: !current[key] })),
    eventTypes, selectedEvents, toggleEvent: toggleSet(setExcludedEvents),
    types, selectedTypes: included(types, excludedTypes), toggleType: toggleSet(setExcludedTypes),
    priorities, selectedPriorities: included(priorities, excludedPriorities), togglePriority: toggleSet(setExcludedPriorities),
    onViewportChange,
    locationsLoading: locationsQuery.isLoading,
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
