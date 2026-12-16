import { useCallback, useMemo, useRef, useState } from "react";
import { GeoJsonLayer, ScatterplotLayer } from "@deck.gl/layers";
import type { MapViewState, PickingInfo } from "@deck.gl/core";
import { CheckCircle2, ChevronDown, Layers, MapPin } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Badge } from "../../components/ui/Badge";
import { EmptyState } from "../../components/ui/Data";
import { MapContainer } from "../../components/MapContainer";
import { ConusMap } from "../../components/ConusMap";
import { formatInChicago } from "../../utils/timezone";
import { cx } from "../../utils/cx";
import { buildFeatureIndex, formatFireDate, hazardText, plainText, pointInPolygon, priorityTier, SPC_FILL, type Json, type RGBA } from "./geo";
import type { LayerKey, RegionalData } from "./useRegionalData";
import { Button } from "../../components/ui/Button";

// Fills the viewport below the status bar, so scrolling past the controls leaves only the map and impacted sites on screen.
const MAP_HEIGHT = "max(460px, calc(100dvh - 6.5rem))";
const CONTROLS_OPEN_KEY = "noc_regional_layers_open";
const INITIAL_VIEW: MapViewState = { latitude: 34.8, longitude: -92.2, zoom: 5.5, pitch: 0 };
/** Map layer toggles. `swatch` is a CSS background approximating the layer's colors on the map (NWS fills vary by event). */
type LayerOption = { key: LayerKey; label: string; hint: string; swatch: string };
const WEATHER_LAYERS: LayerOption[] = [
  { key: "warn", label: "Warnings", hint: "Arkansas NWS warnings", swatch: "rgb(223 116 120)" },
  { key: "watch", label: "Watches and advisories", hint: "Arkansas NWS watches, advisories, PDS", swatch: "rgb(215 168 102)" },
  { key: "oos", label: "Border strip", hint: "Alerts within 50 mi outside Arkansas", swatch: "repeating-linear-gradient(-45deg, rgb(131 169 202) 0 3px, transparent 3px 6px)" },
  { key: "spc", label: "SPC convective outlook", hint: "Day 1 categorical risk", swatch: "linear-gradient(90deg, rgb(124 205 124), rgb(246 246 123), rgb(230 153 0), rgb(255 0 0))" },
];
const FIRE_LAYERS: LayerOption[] = [
  { key: "active_wildfires", label: "Active wildfires", hint: "WFCA perimeters and satellite footprints", swatch: "rgb(255 120 0)" },
  { key: "earthquakes", label: "Earthquakes", hint: "USGS, magnitude 2 and up", swatch: "linear-gradient(90deg, rgb(131 169 202), rgb(215 168 102), rgb(223 116 120))" },
];
const normalizeId = (value: unknown) => String(value || "").trim().replace(/[{}]/g, "").toLowerCase();

/** Live overlay: layer and filter rail, the hazard map with hover details, and sites hit by the visible layers. */
export function GeospatialTab({ data }: { data: RegionalData }) {
  const { toggles, geojson, processedGeo, affectedSites, wildfires, sites } = data;
  const spcDay1 = geojson?.spc_day1;
  const [radarLoop, setRadarLoop] = useState(false);
  const onLayers = [...WEATHER_LAYERS, ...FIRE_LAYERS].filter(layer => toggles[layer.key]);
  const activeLayers = onLayers.length;
  // Collapsed state is remembered per browser.
  const [controlsOpen, setControlsOpen] = useState(() => localStorage.getItem(CONTROLS_OPEN_KEY) !== "0");
  const toggleControls = () => {
    localStorage.setItem(CONTROLS_OPEN_KEY, controlsOpen ? "0" : "1");
    setControlsOpen(!controlsOpen);
  };

  const earthquakes = useMemo(() => {
    const seen = new Set<string>();
    return [...(geojson?.usgs_ar?.features || []), ...(geojson?.usgs_oos?.features || [])]
      .filter((feature: Json) => {
        const [lon, lat] = feature.geometry?.coordinates || [];
        const key = String(feature.id || `${feature.properties?.time || ""}:${lon}:${lat}`);
        if (seen.has(key)) return false;
        seen.add(key);
        return Number.isFinite(Number(lon)) && Number.isFinite(Number(lat)) && Number(feature.properties?.mag || 0) >= 2;
      })
      .map((feature: Json) => {
        const mag = Number(feature.properties?.mag || 0);
        const color: RGBA = mag >= 5 ? [223, 116, 120, 220] : mag >= 4 ? [224, 143, 95, 220] : mag >= 3 ? [215, 168, 102, 220] : [131, 169, 202, 220];
        const [lon, lat, depth] = feature.geometry.coordinates;
        return { name: feature.properties?.place || "Unknown", mag, depth: depth ?? 0, time: feature.properties?.time ? new Date(feature.properties.time).toISOString() : null, radius: mag * 3000 + 1000, color, lon: Number(lon), lat: Number(lat) };
      });
  }, [geojson?.usgs_ar, geojson?.usgs_oos]);

  // Official perimeters and satellite footprints carry the fire's extent; points stand in only for fires without either.
  const fires = useMemo(() => {
    const incidents: Json[] = Array.isArray(wildfires) ? wildfires : wildfires?.incidents || [];
    const perimeters: Json[] = Array.isArray(wildfires) ? [] : wildfires?.perimeters || [];
    const footprints: Json[] = Array.isArray(wildfires) ? [] : wildfires?.footprints || [];
    const mapped = new Set([...perimeters, ...footprints].map(fire => normalizeId(fire.irwin_id)).filter(Boolean));
    return {
      points: incidents.filter(fire => fire.lon != null && fire.lat != null && (!normalizeId(fire.irwin_id) || !mapped.has(normalizeId(fire.irwin_id)))),
      perimeters: perimeters.filter(fire => fire.geometry).map(fire => ({ type: "Feature", geometry: fire.geometry, properties: fire })),
      footprints: footprints.filter(fire => fire.geometry).map(fire => ({ type: "Feature", geometry: fire.geometry, properties: fire })),
    };
  }, [wildfires]);

  const layers = useMemo(() => {
    const result = [];
    if (toggles.spc && spcDay1?.features?.length) {
      result.push(new GeoJsonLayer({
        id: "spc", data: spcDay1, pickable: true, stroked: true, filled: true, lineWidthMinPixels: 1,
        getFillColor: (feature: Json) => SPC_FILL[feature.properties?.LABEL] || [0, 0, 0, 0], getLineColor: [0, 0, 0, 255],
      }));
    }
    const nws = (id: string, collection: Json) => collection?.features?.length && result.push(new GeoJsonLayer({
      id, data: collection, pickable: true, stroked: true, filled: true, lineWidthMinPixels: 2,
      getFillColor: (feature: Json) => feature.properties?.fill_color || [255, 60, 60, 100],
      getLineColor: (feature: Json) => feature.properties?.line_color || [255, 255, 255, 200],
    }));
    if (toggles.warn) nws("ar_warn", processedGeo?.ar_warn);
    if (toggles.watch) nws("ar_watch", processedGeo?.ar_watch);
    if (toggles.oos) { nws("oos_warn", processedGeo?.oos_warn); nws("oos_watch", processedGeo?.oos_watch); }
    if (toggles.active_wildfires) {
      if (fires.footprints.length) {
        result.push(new GeoJsonLayer({
          id: "wildfire-footprints", data: { type: "FeatureCollection", features: fires.footprints } as Json, pickable: true, stroked: true, filled: true,
          getFillColor: [255, 167, 38, 65], getLineColor: [255, 183, 77, 230], lineWidthMinPixels: 2,
        }));
      }
      if (fires.perimeters.length) {
        result.push(new GeoJsonLayer({
          id: "wildfire-perimeters", data: { type: "FeatureCollection", features: fires.perimeters } as Json, pickable: true, stroked: true, filled: true,
          getFillColor: [255, 45, 0, 85], getLineColor: [255, 120, 0, 240], lineWidthMinPixels: 2,
        }));
      }
      if (fires.points.length) {
        result.push(new ScatterplotLayer({
          id: "wildfires", data: fires.points, pickable: true, stroked: true, filled: true, opacity: 0.9,
          getRadius: 1200, radiusMinPixels: 4, radiusMaxPixels: 8, lineWidthMinPixels: 1,
          getPosition: (fire: Json) => [fire.lon, fire.lat], getFillColor: (fire: Json) => fire.color || [255, 87, 34, 220], getLineColor: [0, 0, 0, 255],
        }));
      }
    }
    if (toggles.earthquakes && earthquakes.length) {
      result.push(new ScatterplotLayer({
        id: "earthquakes", data: earthquakes, pickable: true, stroked: true, filled: true, opacity: 0.9,
        getRadius: quake => quake.radius, radiusMinPixels: 4, radiusMaxPixels: 30, lineWidthMinPixels: 1,
        getPosition: quake => [quake.lon, quake.lat], getFillColor: quake => quake.color, getLineColor: [0, 0, 0, 255],
      }));
    }
    if (sites.length) {
      result.push(new ScatterplotLayer({
        id: "facilities", data: sites, pickable: true, stroked: true, filled: true, opacity: 0.9,
        radiusMinPixels: 4, radiusMaxPixels: 12, lineWidthMinPixels: 1,
        getPosition: site => [site.lon, site.lat], getRadius: site => priorityTier(site.priority) === 1 ? 12 : 6,
        getFillColor: [255, 255, 255, 220], getLineColor: [0, 0, 0, 255],
      }));
    }
    return result;
  }, [toggles, spcDay1, processedGeo, fires, earthquakes, sites]);

  // Hover: the picked object plus every visible NWS polygon under the cursor.
  const featureIndex = useMemo(() => buildFeatureIndex(processedGeo, toggles), [processedGeo, toggles]);
  const lastHover = useRef("");
  const [hover, setHover] = useState<{ lines: string[]; x: number; y: number } | null>(null);
  const onHover = useCallback((info: PickingInfo) => {
    const [lng, lat] = info.coordinate || [];
    if (lng == null || lat == null) { setHover(null); return; }
    const alerts: string[] = [];
    let lines: string[] = [];
    const object = info.picked ? (info.object as Json) : null;
    const layerId = info.layer?.id ?? "";
    if (object) {
      const props = object.properties || {};
      if (layerId === "facilities") {
        lines.push(`${plainText(object.name)} · Priority ${plainText(object.priority)}`);
        for (const site of affectedSites) if (site["Monitored Site"] === object.name && site.Hazard && !alerts.includes(hazardText(site.Hazard))) alerts.push(hazardText(site.Hazard));
      } else if (layerId === "spc") {
        alerts.push(`SPC: ${plainText(props.LABEL || props.info || "Unknown")}`);
      } else if (layerId === "wildfires") {
        lines = [plainText(object.name), `Acres: ${Math.round(Number(object.acres) || 0).toLocaleString()}`, `Contained: ${object.contained != null ? `${plainText(object.contained)}%` : "Unknown"}`,
          `Started: ${formatFireDate(object.started)}`, `Last updated: ${formatFireDate(object.updated)}`, object.county ? `County: ${plainText(object.county)}` : "", object.cause ? `Cause: ${plainText(object.cause)}` : ""].filter(Boolean);
      } else if (layerId === "wildfire-footprints") {
        lines = [plainText(props.name), `Estimated satellite footprint: ${props.area_acres != null ? Math.round(Number(props.area_acres)).toLocaleString() : "Unknown"} acres`,
          props.detection_count != null ? `Detections: ${plainText(props.detection_count)}` : "", props.sensors?.length ? `Sensors: ${plainText(props.sensors.join(", "))}` : "",
          `Last updated: ${formatFireDate(props.updated)}`, "Source: WFCA FIRMS satellite data"].filter(Boolean);
      } else if (layerId === "wildfire-perimeters") {
        lines = [plainText(props.name), `Reported acres: ${props.acres != null ? Math.round(Number(props.acres)).toLocaleString() : "Unknown"}`, `Contained: ${props.contained != null ? `${plainText(props.contained)}%` : "Unknown"}`,
          `Started: ${formatFireDate(props.started)}`, `Last updated: ${formatFireDate(props.perimeter_updated)}`, props.map_method ? `Map method: ${plainText(props.map_method)}` : ""].filter(Boolean);
      } else if (layerId === "earthquakes") {
        lines = [plainText(object.name), `Magnitude ${plainText(object.mag)}`, `Depth ${Number(object.depth).toFixed(1)} km`, `Time: ${object.time ? formatInChicago(object.time) : "Unknown"}`];
      }
    }
    for (const entry of featureIndex) {
      const [minX, minY, maxX, maxY] = entry.bbox;
      if (lng < minX || lng > maxX || lat < minY || lat > maxY) continue;
      if (entry.rings.some(ring => pointInPolygon(lng, lat, ring))) {
        const event = plainText(entry.props?.info || entry.props?.event || "Alert");
        const headline = plainText(entry.props?.headline || "");
        const line = headline ? `${event} — ${headline.slice(0, 120)}` : event;
        if (!alerts.includes(line)) alerts.push(line);
      }
    }
    if (!alerts.length && !lines.length) {
      if (lastHover.current) { lastHover.current = ""; setHover(null); }
      return;
    }
    const all = [...lines, ...alerts.slice(0, 6).map(alert => `• ${alert}`), ...(alerts.length > 6 ? [`+${alerts.length - 6} more`] : [])];
    const key = all.join("\n");
    if (key === lastHover.current) return;
    lastHover.current = key;
    setHover({ lines: all, x: info.x, y: info.y });
  }, [featureIndex, affectedSites]);

  // One row per site for the layers currently switched on.
  const impacted = useMemo(() => {
    const bySite = new Map<string, { name: string; district?: string; type?: string; priority?: string | number; hazards: string[] }>();
    for (const site of affectedSites) {
      const hazard = String(site.Hazard || "");
      const visible = (hazard.includes("SPC:") && toggles.spc) || (hazard.includes("Active Wildfire:") && toggles.active_wildfires)
        || (hazard.includes("EQ (") && toggles.earthquakes) || (hazard.includes("[OOS]") && toggles.oos)
        || (hazard.includes("[AR]") && site.Severity === "Warning" && toggles.warn) || (hazard.includes("[AR]") && site.Severity === "Watch/Advisory" && toggles.watch);
      if (!visible) continue;
      const name = String(site["Monitored Site"] || "Unknown");
      const row = bySite.get(name) ?? { name, district: site.District, type: site.Type, priority: site.Priority, hazards: [] };
      if (!row.hazards.includes(hazard)) row.hazards.push(hazard);
      bySite.set(name, row);
    }
    return [...bySite.values()].sort((a, b) => (priorityTier(a.priority) - priorityTier(b.priority)) || a.name.localeCompare(b.name));
  }, [affectedSites, toggles]);

  return (
    <div className="grid gap-4">
      {/* Layers and filters sit above the map so the map gets the full width beside the impacted-sites list. */}
      <Panel title={<span className="inline-flex items-center gap-2"><Layers className="size-4 text-fg-muted" aria-hidden />Layers and filters</span>}
        action={
          <div className="flex items-center gap-3">
            <LayerToggle label="Precipitation loop" hint="Animated RainViewer radar panel below the map" swatch="linear-gradient(90deg, rgb(115 189 179), rgb(131 169 202))"
              checked={radarLoop} onChange={() => setRadarLoop(value => !value)} />
            <Badge tone={activeLayers ? "info" : "neutral"}>{activeLayers} on</Badge>
            <Button size="icon-sm" variant="ghost" aria-expanded={controlsOpen} aria-controls="regional-layer-controls"
              aria-label={controlsOpen ? "Collapse layers and filters" : "Expand layers and filters"} onClick={toggleControls}
              icon={ChevronDown} className={cx("transition-transform", controlsOpen && "rotate-180")} />
          </div>
        }>
        {!controlsOpen ? (
          <p className="text-[11px] text-fg-muted">{activeLayers ? `On: ${onLayers.map(layer => layer.label).join(", ")}` : "No map layers on."}</p>
        ) : (
          <div id="regional-layer-controls">
            <div className="flex flex-wrap gap-x-6 gap-y-3">
              <LayerGroup title="Weather" layers={WEATHER_LAYERS} data={data} />
              <LayerGroup title="Fire and geologic" layers={FIRE_LAYERS} data={data} />
            </div>
            {(toggles.active_wildfires || toggles.earthquakes) && (
              <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-fg-secondary">
                {toggles.active_wildfires && <li>Solid red outlines are reported fire perimeters; dashed orange areas are estimated satellite footprints.</li>}
                {toggles.earthquakes && <li>Earthquakes: blue M2–3, yellow M3–4, orange M4–5, red M5+.</li>}
              </ul>
            )}
            <div className="mt-4 grid gap-4 border-t border-line pt-4 md:grid-cols-3">
              <ChipGroup label="Hazard types" values={data.eventTypes} selected={data.selectedEvents} onToggle={data.toggleEvent} empty="No active hazards to filter." />
              <ChipGroup label="Facility types" values={data.types} selected={data.selectedTypes} onToggle={data.toggleType} />
              <ChipGroup label="Priority" values={data.priorities} selected={data.selectedPriorities} onToggle={data.togglePriority} format={value => `P${value.replace(/^P/i, "")}`} />
            </div>
          </div>
        )}
      </Panel>

      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-4 xl:grid-cols-[minmax(0,1fr)_320px] 3xl:grid-cols-[minmax(0,1fr)_380px]" style={{ "--map-h": MAP_HEIGHT } as React.CSSProperties}>
        <div className="grid min-w-0 gap-4">
          <div className="relative">
            <MapContainer height={MAP_HEIGHT} weather>
              <ConusMap layers={layers} initialViewState={INITIAL_VIEW} onHover={onHover} sharedAlerts={false} />
              {hover && (
                <div className="pointer-events-none absolute z-30 grid max-h-72 max-w-80 gap-0.5 overflow-hidden rounded-sm border border-line bg-card px-3 py-2 text-[11px] text-fg shadow-lg"
                  style={{ left: hover.x + 12, top: hover.y - 8 }}>
                  {hover.lines.map((line, index) => <span key={index}>{line}</span>)}
                </div>
              )}
            </MapContainer>
            {data.compileLoading && <span role="status" className="absolute top-3 left-3 z-20 rounded-sm border border-line bg-card/95 px-2 py-1 text-[11px] text-fg-secondary">Updating layers…</span>}
          </div>
          {radarLoop && (
            <Panel flush title="Precipitation loop" description="RainViewer animated radar">
              <iframe title="Animated precipitation radar" src="https://www.rainviewer.com/map.html?loc=34.8,-92.2,6&oFa=0&oC=1&oU=0&oCS=1&oF=0&oAP=1&c=3&o=83&lm=1&layer=radar&sm=1&sn=1"
                className="block aspect-[2/1] max-h-[560px] min-h-[320px] w-full border-0" allowFullScreen />
            </Panel>
          )}
        </div>

        <div className="xl:h-(--map-h)">
          <Panel flush className="flex h-full flex-col [&>div:last-child]:flex [&>div:last-child]:min-h-0 [&>div:last-child]:flex-1 [&>div:last-child]:flex-col" title={<span className="inline-flex items-center gap-2"><MapPin className="size-4 text-fg-muted" aria-hidden />Impacted sites</span>}
            description="Sites intersecting the layers switched on" action={<Badge tone={impacted.length ? "warning" : "success"}>{impacted.length}</Badge>}>
            {impacted.length === 0
              ? <div className="grid min-h-0 flex-1 place-content-center"><EmptyState icon={CheckCircle2} title="No impacted sites" description="No monitored site intersects the hazard layers currently on the map." /></div>
              : (
                <ul className="max-h-[560px] min-h-0 flex-1 divide-y divide-line overflow-y-auto xl:max-h-none">
                  {impacted.map(site => (
                    <li key={site.name} className="px-5 py-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-semibold text-fg">{site.name}</span>
                        <Badge tone={priorityTier(site.priority) === 1 ? "danger" : "neutral"}>P{priorityTier(site.priority)}</Badge>
                      </div>
                      <p className="mt-0.5 text-[11px] text-fg-muted">{[site.district, site.type].filter(Boolean).join(" · ")}</p>
                      <ul className="mt-1.5 grid gap-0.5">{site.hazards.map(hazard => <li key={hazard} className="text-[11px] text-accent-orange">{hazardText(hazard)}</li>)}</ul>
                    </li>
                  ))}
                </ul>
              )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

function LayerGroup({ title, layers, data }: { title: string; layers: LayerOption[]; data: RegionalData }) {
  return (
    <fieldset className="min-w-0">
      <legend className="mb-1.5 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">{title}</legend>
      <div className="flex flex-wrap gap-1.5">
        {layers.map(layer => (
          <LayerToggle key={layer.key} label={layer.label} hint={layer.hint} swatch={layer.swatch}
            checked={data.toggles[layer.key]} onChange={() => data.toggleLayer(layer.key)} />
        ))}
      </div>
    </fieldset>
  );
}

/** One compact layer switch: color swatch, name, and switch; the description is its tooltip and screen-reader text. */
function LayerToggle({ label, hint, swatch, checked, onChange }: { label: string; hint: string; swatch: string; checked: boolean; onChange: () => void }) {
  return (
    <button type="button" role="switch" aria-checked={checked} onClick={onChange} title={hint}
      className={cx("group flex items-center gap-2.5 rounded-md border px-2.5 py-1.5 text-left whitespace-nowrap transition-colors",
        checked ? "border-accent-cyan/40 bg-accent-cyan/8" : "border-line hover:bg-surface-raised/70")}>
      <span aria-hidden className={cx("size-3 shrink-0 rounded-[3px] ring-1 ring-white/15 transition-opacity", !checked && "opacity-45 group-hover:opacity-80")} style={{ background: swatch }} />
      <span className={cx("text-[13px]", checked ? "font-medium text-fg" : "text-fg-secondary")}>
        {label}<span className="sr-only">: {hint}</span>
      </span>
      <span aria-hidden className={cx("relative h-4 w-7 shrink-0 rounded-full transition-colors", checked ? "bg-accent-cyan" : "bg-line")}>
        <span className={cx("absolute top-0.5 left-0.5 size-3 rounded-full shadow-sm transition-[translate,background-color] duration-200 ease-snappy", checked ? "translate-x-3 bg-canvas" : "bg-fg-muted")} />
      </span>
    </button>
  );
}

function ChipGroup({ label, values, selected, onToggle, empty, format = value => value }: {
  label: string; values: string[]; selected: string[]; onToggle: (value: string) => void; empty?: string; format?: (value: string) => string;
}) {
  return (
    <fieldset>
      <legend className="mb-2 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">{label}</legend>
      {values.length === 0 ? <p className="text-[11px] text-fg-muted">{empty ?? "None loaded."}</p> : (
        <div className="flex max-h-24 flex-wrap gap-1.5 overflow-y-auto">
          {values.map(value => {
            const on = selected.includes(value);
            return (
              <button key={value} type="button" aria-pressed={on} onClick={() => onToggle(value)}
                className={cx("rounded-sm border px-2 py-1 text-[11px] transition-colors", on ? "border-accent-cyan/60 bg-accent-cyan/10 text-fg" : "border-line text-fg-muted hover:text-fg")}>
                {format(value)}
              </button>
            );
          })}
        </div>
      )}
    </fieldset>
  );
}
