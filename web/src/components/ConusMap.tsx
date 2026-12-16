import { MapLibreOverlay } from "@deck.gl/maplibre";
import type { MapLibreOverlayProps } from "@deck.gl/maplibre";
import { GeoJsonLayer } from "@deck.gl/layers";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useContext, useEffect, useMemo, useState } from "react";
import { Layer, Map as MapLibreMap, Source, useMap } from "@vis.gl/react-maplibre";
import type { Deck, MapViewState } from "@deck.gl/core";
import { setWorkerUrl, type Map as MaplibreMap, type MapSourceDataEvent, type StyleSpecification } from "maplibre-gl";
import maplibreWorkerUrl from "maplibre-gl/dist/maplibre-gl-worker.mjs?worker&url";
import "maplibre-gl/dist/maplibre-gl.css";
import { Locate, Minus, Plus } from "lucide-react";
import { MapWeatherContext } from "./MapContainer";
import { Button } from "./ui/Button";
import type { Json } from "../pages/regional-grid/geo";
import api from "../utils/api";

setWorkerUrl(maplibreWorkerUrl);

const RADAR_SLOT = "noc-radar-slot";
const CONUS_BOUNDS: [number, number, number, number] = [-125, 24, -66, 50];
const DEFAULT_VIEW: MapViewState = {
  longitude: -92.2,
  latitude: 34.8,
  zoom: 5.5,
  pitch: 0,
};

/** Local, contiguous-US-only vector basemap with no remote style/tile dependency. */
const CONUS_STYLE: StyleSpecification = {
  version: 8,
  name: "NOC Contiguous US",
  sources: {
    conus_states: {
      type: "geojson",
      data: "/maps/conus-states-v1.geojson",
      attribution: "U.S. Census Bureau 2017 cartographic boundaries via us-atlas",
    },
    arkansas_border_counties: {
      type: "geojson",
      data: "/maps/arkansas-border-counties-v1.geojson",
      attribution: "U.S. Census Bureau 2017 cartographic boundaries via us-atlas",
    },
    arkansas_major_roads: {
      type: "geojson",
      data: "/maps/arkansas-major-roads-v1.geojson",
      attribution: "U.S. Census Bureau 2025 TIGER/Line, Arkansas Primary and Secondary Roads",
    },
  },
  layers: [
    {
      id: "noc-background",
      type: "background",
      paint: { "background-color": "#08111f" },
    },
    {
      id: "noc-state-fill",
      type: "fill",
      source: "conus_states",
      paint: { "fill-color": "#102035", "fill-outline-color": "#6c86a3" },
    },
    {
      id: "noc-state-boundaries",
      type: "line",
      source: "conus_states",
      paint: { "line-color": "#7089a5", "line-width": 1.1, "line-opacity": 0.9 },
    },
    {
      id: "noc-arkansas-region-counties",
      type: "line",
      source: "arkansas_border_counties",
      minzoom: 4.5,
      paint: { "line-color": "#b19ac9", "line-width": 0.9, "line-opacity": 0.9, "line-dasharray": [3, 2] },
    },
    {
      id: "noc-arkansas-secondary-roads",
      type: "line",
      source: "arkansas_major_roads",
      minzoom: 6.5,
      filter: ["==", ["get", "mtfcc"], "S1200"],
      layout: { "line-cap": "round", "line-join": "round" },
      paint: {
        "line-color": "#6e89a5",
        "line-width": ["interpolate", ["linear"], ["zoom"], 6.5, 0.55, 9, 1, 13, 1.8],
        "line-opacity": 0.75,
      },
    },
    {
      id: "noc-arkansas-primary-roads",
      type: "line",
      source: "arkansas_major_roads",
      minzoom: 3.5,
      filter: ["==", ["get", "mtfcc"], "S1100"],
      layout: { "line-cap": "round", "line-join": "round" },
      paint: {
        "line-color": "#d6b77c",
        "line-width": ["interpolate", ["linear"], ["zoom"], 3.5, 0.65, 8, 1.6, 13, 2.4],
        "line-opacity": 0.95,
      },
    },
    // Invisible marker at the top of the basemap: radar tiles insert beneath it, so they stay under deck.gl's interleaved layers.
    { id: RADAR_SLOT, type: "background", paint: { "background-opacity": 0 } },
  ],
} as const;

const ROADLESS_CONUS_STYLE: StyleSpecification = {
  ...CONUS_STYLE,
  layers: CONUS_STYLE.layers.filter(layer => !layer.id.endsWith("-roads")),
};

type DeckOverlayProps = Pick<
  MapLibreOverlayProps,
  "layers" | "onClick" | "onHover" | "getTooltip" | "getCursor"
>;

interface ConusMapProps extends DeckOverlayProps {
  initialViewState?: MapViewState;
  /** Fly the camera here whenever the value changes (initialViewState only applies on mount). */
  focus?: { longitude: number; latitude: number; zoom: number } | null;
  style?: React.CSSProperties;
  /** MapLibre children, such as a `Popup`. */
  children?: React.ReactNode;
  /** Omit the Arkansas road layers for fiber-only maps; existing callers retain them. */
  roadless?: boolean;
  /** Locally change the basemap background without recoloring Deck.gl incident overlays. */
  baseStyle?: "dark" | "light";
  /** Current WGS 84 viewport, emitted on mount and after map movement. */
  onViewportChange?: (bounds: [number, number, number, number]) => void;
  /** Draw the shared Tornado/Severe Thunderstorm warning and watch overlay; off where the page draws its own NWS layers. */
  sharedAlerts?: boolean;
}

/** Ease the camera to `focus` when its coordinates or zoom change. */
function FocusCamera({ focus }: { focus?: ConusMapProps["focus"] }) {
  const { current: map } = useMap();
  const { longitude, latitude, zoom } = focus ?? {};
  useEffect(() => {
    if (map && longitude != null && latitude != null && zoom != null) map.flyTo({ center: [longitude, latitude], zoom, duration: 800 });
  }, [map, longitude, latitude, zoom]);
  return null;
}

/**
 * Put the camera at this page's starting view on mount, and offer zoom and reset buttons. The MapLibre instance is
 * reused across pages (`reuseMaps`), so without the jump a page opened wherever the previous map was left.
 */
function ViewControls({ view }: { view: MapViewState }) {
  const { current: map } = useMap();
  const reset = (duration: number) => map?.easeTo({ center: [view.longitude, view.latitude], zoom: view.zoom, pitch: view.pitch ?? 0, bearing: view.bearing ?? 0, duration });
  // Mount only: a page's later view changes go through `focus`.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { reset(0); }, [map]);
  return (
    <div role="toolbar" aria-label="Zoom" className="absolute top-2 left-2 z-20 flex flex-col gap-1">
      <Button size="icon-sm" icon={Plus} aria-label="Zoom in" className="shadow-md" onClick={() => map?.zoomIn()} />
      <Button size="icon-sm" icon={Minus} aria-label="Zoom out" className="shadow-md" onClick={() => map?.zoomOut()} />
      <Button size="icon-sm" icon={Locate} aria-label="Reset view" className="shadow-md" onClick={() => reset(600)} />
    </div>
  );
}

/** Keep MapLibre's canvas in sync with its element when a page or fullscreen layout resizes. */
function ResizeMap() {
  const { current: map } = useMap();
  useEffect(() => {
    if (!map) return;
    const observer = new ResizeObserver(() => map.resize());
    observer.observe(map.getContainer());
    return () => observer.disconnect();
  }, [map]);
  return null;
}

function ViewportReporter({ onChange }: { onChange?: ConusMapProps["onViewportChange"] }) {
  const { current: map } = useMap();
  useEffect(() => {
    if (!map || !onChange) return;
    const report = () => {
      const bounds = map.getBounds();
      onChange([bounds.getWest(), bounds.getSouth(), bounds.getEast(), bounds.getNorth()]);
    };
    report();
    map.on("moveend", report);
    return () => { map.off("moveend", report); };
  }, [map, onChange]);
  return null;
}

// NOAA MRMS quality-controlled base reflectivity (the radar.weather.gov composite, ~1 km, transparent where there is no
// echo), requested as WMS tiles at the zoom being viewed so state-level views stay sharp. It updates about every 2 minutes.
const RADAR_TILES = "https://opengeo.ncep.noaa.gov/geoserver/conus/conus_bref_qcd/ows?SERVICE=WMS&VERSION=1.1.1&REQUEST=GetMap&LAYERS=conus_bref_qcd&STYLES=&FORMAT=image/png&TRANSPARENT=true&SRS=EPSG:3857&BBOX={bbox-epsg-3857}&WIDTH=256&HEIGHT=256";
const RADAR_POLL_MS = 60_000;

/** MRMS radar tiles, re-fetched every minute; the previous frame stays drawn beneath until the new one's tiles load. */
function RadarTiles() {
  const { current: mapRef } = useMap();
  const map = mapRef?.getMap();
  const [frames, setFrames] = useState(() => [Date.now()]);
  const latest = frames[frames.length - 1];
  useEffect(() => {
    const id = setInterval(() => setFrames(current => [current[current.length - 1], Date.now()]), RADAR_POLL_MS);
    return () => clearInterval(id);
  }, []);
  useEffect(() => {
    if (!map || frames.length < 2) return;
    const drop = (event: MapSourceDataEvent) => { if (event.sourceId === `radar-${latest}` && event.tile && event.isSourceLoaded) setFrames([latest]); };
    map.on("sourcedata", drop);
    return () => { map.off("sourcedata", drop); };
  }, [map, frames.length, latest]);
  return frames.map(frame => (
    <Source key={frame} id={`radar-${frame}`} type="raster" tiles={[`${RADAR_TILES}&_=${frame}`]} tileSize={256} maxzoom={8} bounds={[-126, 21, -66, 50]}>
      <Layer id={`radar-layer-${frame}`} type="raster" beforeId={RADAR_SLOT} paint={{ "raster-opacity": 0.7 }} />
    </Source>
  ));
}

function BasemapBackground({ style }: { style: "dark" | "light" }) {
  const { current: mapRef } = useMap();
  const map = mapRef?.getMap();
  useEffect(() => {
    if (!map) return;
    let applied = false;
    const apply = () => {
      if (applied || !map.isStyleLoaded() || !map.getLayer("noc-background")) return;
      map.setPaintProperty("noc-background", "background-color", style === "light" ? "#e8edf2" : "#08111f");
      applied = true;
      map.off("styledata", apply);
    };
    apply();
    if (!applied) map.on("styledata", apply);
    return () => { map.off("styledata", apply); };
  }, [map, style]);
  return null;
}

const noop = () => {};
const defaultCursor: NonNullable<MapLibreOverlayProps["getCursor"]> = ({ isDragging }) => isDragging ? "grabbing" : "grab";
/** One overlay per MapLibre instance; with `reuseMaps` that is one for the app's lifetime. */
const overlays = new WeakMap<MaplibreMap, MapLibreOverlay>();

/**
 * Draw deck.gl inside MapLibre's WebGL context, above every basemap layer (no `beforeId`). A separate overlay canvas
 * would open a second context per map. The overlay stays attached to the reused map and only its layers and handlers
 * change per page: a deck created for a reused map reads a stale canvas size (luma caches its context on the WebGL
 * context), which drew markers offset from the basemap.
 */
function DeckGLOverlay({ layers, onClick, onHover, getTooltip, getCursor }: DeckOverlayProps) {
  const { current: mapRef } = useMap();
  const map = mapRef?.getMap();
  useEffect(() => {
    if (!map) return;
    let overlay = overlays.get(map);
    if (!overlay) {
      const created = new MapLibreOverlay({ interleaved: true });
      map.addControl(created);
      overlays.set(map, created);
      // luma attaches to MapLibre's context with autoResize off and copies canvas.width/height when its own
      // ResizeObserver fires, which can run before MapLibre resizes the canvas. A stale drawing buffer drew every deck
      // layer scaled into a corner after moving to a larger map, so re-sync after MapLibre has resized.
      map.on("resize", () => {
        const deck = (created as unknown as { _deck?: Deck })._deck;
        const canvas = map.getCanvas();
        deck?.getCanvasContext()?.setDrawingBufferSize(canvas.width, canvas.height);
        map.triggerRepaint();
      });
      overlay = created;
    }
    overlay.setProps({ layers, onClick: onClick ?? noop, onHover: onHover ?? noop, getTooltip: getTooltip ?? null, getCursor: getCursor ?? defaultCursor });
  });
  // Leaving the page clears its layers and handlers from the shared overlay.
  useEffect(() => () => {
    if (map) overlays.get(map)?.setProps({ layers: [], onClick: noop, onHover: noop, getTooltip: null, getCursor: defaultCursor });
  }, [map]);
  return null;
}

/** Shared local basemap and explicitly overlaid deck.gl renderer. */
export function ConusMap({
  layers = [],
  onClick,
  onHover,
  getTooltip,
  getCursor,
  initialViewState = DEFAULT_VIEW,
  focus,
  style,
  children,
  roadless = false,
  baseStyle = "dark",
  onViewportChange,
  sharedAlerts = true,
}: ConusMapProps) {
  // Radar, warnings, and watches are switched by the enclosing MapContainer's controls.
  const weather = useContext(MapWeatherContext);
  const showWarnings = sharedAlerts && weather.warnings;
  const showWatches = sharedAlerts && weather.watches;
  const highAlerts = useQuery({
    queryKey: ["map-high-alert-weather-warnings"],
    queryFn: () => api.get<Json>("/maps/high-alert-weather-warnings").then(response => response.data),
    enabled: showWarnings || showWatches,
    refetchInterval: 30000,
    staleTime: 5000,
    refetchOnWindowFocus: false,
  });
  // The feed carries Tornado/Severe Thunderstorm warnings and watches; split them by event name.
  const alertLayer = useCallback((kind: "Warning" | "Watch", on: boolean) => {
    const features = on ? (highAlerts.data?.features ?? []).filter((feature: Json) => String(feature.properties?.event ?? "").endsWith(kind)) : [];
    return features.length ? new GeoJsonLayer({
      id: `high-alert-weather-${kind.toLowerCase()}s`,
      data: features,
      pickable: false,
      stroked: true,
      filled: true,
      lineWidthMinPixels: kind === "Warning" ? 3 : 2,
      getFillColor: (feature: Json) => feature.properties?.fill_color ?? [255, 60, 60, 100],
      getLineColor: (feature: Json) => feature.properties?.line_color ?? [255, 255, 255, 255],
    }) : null;
  }, [highAlerts.data]);
  const watchLayer = useMemo(() => alertLayer("Watch", showWatches), [alertLayer, showWatches]);
  const warningLayer = useMemo(() => alertLayer("Warning", showWarnings), [alertLayer, showWarnings]);
  // Radar (a MapLibre layer) is beneath watches, which are beneath warnings; each page's symbols stay on top.
  const allLayers = useMemo(() => [
    ...(watchLayer ? [watchLayer] : []),
    ...(warningLayer ? [warningLayer] : []),
    ...layers,
  ], [watchLayer, warningLayer, layers]);
  return (
    <MapLibreMap
      // One MapLibre instance moves between pages: a removed map stayed in memory (~10 MB each) and the basemap was re-parsed per visit.
      reuseMaps
      mapStyle={roadless ? ROADLESS_CONUS_STYLE : CONUS_STYLE}
      maxBounds={CONUS_BOUNDS}
      initialViewState={initialViewState}
      renderWorldCopies={false}
      minZoom={3}
      maxZoom={16}
      style={{ width: "100%", height: "100%", ...style }}
    >
      <DeckGLOverlay layers={allLayers} onClick={onClick} onHover={onHover} getTooltip={getTooltip} getCursor={getCursor} />
      <ViewControls view={initialViewState} />
      <FocusCamera focus={focus} />
      <ResizeMap />
      <ViewportReporter onChange={onViewportChange} />
      <BasemapBackground style={baseStyle} />
      {weather.radar && <RadarTiles />}
      {children}
    </MapLibreMap>
  );
}
