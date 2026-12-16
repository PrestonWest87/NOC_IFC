import { MapLibreOverlay } from "@deck.gl/maplibre";
import type { MapLibreOverlayProps } from "@deck.gl/maplibre";
import { GeoJsonLayer } from "@deck.gl/layers";
import { useQuery } from "@tanstack/react-query";
import { useContext, useEffect, useMemo } from "react";
import { Map as MapLibreMap, useMap } from "@vis.gl/react-maplibre";
import type { Deck, MapViewState } from "@deck.gl/core";
import { setWorkerUrl, type Map as MaplibreMap, type StyleSpecification } from "maplibre-gl";
import maplibreWorkerUrl from "maplibre-gl/dist/maplibre-gl-worker.mjs?worker&url";
import "maplibre-gl/dist/maplibre-gl.css";
import { Locate, Minus, Plus } from "lucide-react";
import { MapRadarContext } from "./MapContainer";
import { Button } from "./ui/Button";
import { useRadarLayer, type Json } from "../pages/regional-grid/geo";
import api from "../utils/api";

setWorkerUrl(maplibreWorkerUrl);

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
}: ConusMapProps) {
  // Radar is switched on by the enclosing MapContainer's controls.
  const radar = useRadarLayer(useContext(MapRadarContext));
  const highAlertWarnings = useQuery({
    queryKey: ["map-high-alert-weather-warnings"],
    queryFn: () => api.get<Json>("/maps/high-alert-weather-warnings").then(response => response.data),
    refetchInterval: 30000,
    staleTime: 5000,
    refetchOnWindowFocus: false,
  });
  const warningLayer = useMemo(() => highAlertWarnings.data?.features?.length ? new GeoJsonLayer({
    id: "high-alert-weather-warnings",
    data: highAlertWarnings.data,
    pickable: false,
    stroked: true,
    filled: true,
    lineWidthMinPixels: 3,
    getFillColor: (feature: Json) => feature.properties?.fill_color ?? [255, 60, 60, 100],
    getLineColor: (feature: Json) => feature.properties?.line_color ?? [255, 255, 255, 255],
  }) : null, [highAlertWarnings.data]);
  // Radar is beneath the always-on warning layer; each page's symbols stay on top.
  const allLayers = useMemo(() => [
    ...(radar ? [radar] : []),
    ...(warningLayer ? [warningLayer] : []),
    ...layers,
  ], [radar, warningLayer, layers]);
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
      {children}
    </MapLibreMap>
  );
}
