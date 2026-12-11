import { MapLibreOverlay } from "@deck.gl/maplibre";
import type { MapLibreOverlayProps } from "@deck.gl/maplibre";
import { useEffect, useMemo, useState } from "react";
import { CloudRain } from "lucide-react";
import { Map as MapLibreMap, useControl, useMap } from "@vis.gl/react-maplibre";
import type { MapViewState } from "@deck.gl/core";
import { setWorkerUrl, type Map as MaplibreMap, type StyleSpecification } from "maplibre-gl";
import maplibreWorkerUrl from "maplibre-gl/dist/maplibre-gl-worker.mjs?worker&url";
import "maplibre-gl/dist/maplibre-gl.css";
import { Button } from "./ui/Button";
import { useRadarLayer } from "../pages/regional-grid/geo";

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

type DeckOverlayProps = Pick<
  MapLibreOverlayProps,
  "layers" | "onClick" | "onHover" | "getTooltip" | "getCursor"
>;

interface ConusMapProps extends DeckOverlayProps {
  onViewportChange?: (bounds: [number, number, number, number]) => void;
  initialViewState?: MapViewState;
  /** Fly the camera here whenever the value changes (initialViewState only applies on mount). */
  focus?: { longitude: number; latitude: number; zoom: number } | null;
  style?: React.CSSProperties;
  /** Show a Show/Hide radar button (top left) that draws the NEXRAD overlay beneath `layers`. */
  radarToggle?: boolean;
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

/**
 * Draw deck.gl inside MapLibre's WebGL context, above every basemap layer (no `beforeId`). A separate overlay canvas
 * would open a second context per map, and those pile up toward the browser's context limit as pages remount maps.
 */
function DeckGLOverlay(props: DeckOverlayProps) {
  const overlayProps: MapLibreOverlayProps = {
    interleaved: true,
    layers: props.layers,
    ...(props.onClick !== undefined ? { onClick: props.onClick } : {}),
    ...(props.onHover !== undefined ? { onHover: props.onHover } : {}),
    ...(props.getTooltip !== undefined ? { getTooltip: props.getTooltip } : {}),
    ...(props.getCursor !== undefined ? { getCursor: props.getCursor } : {}),
  };
  const overlay = useControl<MapLibreOverlay>(() => new MapLibreOverlay(overlayProps));
  overlay.setProps(overlayProps);
  return null;
}

/** Shared local basemap and explicitly overlaid deck.gl renderer. */
export function ConusMap({
  layers = [],
  onClick,
  onHover,
  getTooltip,
  getCursor,
  onViewportChange,
  initialViewState = DEFAULT_VIEW,
  focus,
  style,
  radarToggle = false,
}: ConusMapProps) {
  const [radarOn, setRadarOn] = useState(false);
  const radar = useRadarLayer(radarToggle && radarOn);
  // Radar is drawn first so the page's layers stay on top.
  const allLayers = useMemo(() => radar ? [radar, ...layers] : layers, [radar, layers]);
  const reportViewport = (event: { target: MaplibreMap }) => {
    if (!onViewportChange) return;
    const bounds = event.target.getBounds();
    onViewportChange([
      bounds.getWest(), bounds.getSouth(), bounds.getEast(), bounds.getNorth(),
    ]);
  };
  return (
    <>
    <MapLibreMap
      // One MapLibre instance moves between pages: a removed map stayed in memory (~10 MB each) and the basemap was re-parsed per visit.
      reuseMaps
      mapStyle={CONUS_STYLE}
      maxBounds={CONUS_BOUNDS}
      initialViewState={initialViewState}
      renderWorldCopies={false}
      minZoom={3}
      maxZoom={16}
      onLoad={reportViewport}
      onMoveEnd={reportViewport}
      style={{ width: "100%", height: "100%", ...style }}
    >
      <DeckGLOverlay layers={allLayers} onClick={onClick} onHover={onHover} getTooltip={getTooltip} getCursor={getCursor} />
      <FocusCamera focus={focus} />
      <ResizeMap />
    </MapLibreMap>
    {radarToggle && (
      <Button size="sm" icon={CloudRain} aria-pressed={radarOn} onClick={() => setRadarOn(value => !value)}
        className="absolute top-2 left-2 z-20 shadow-md">{radarOn ? "Hide radar" : "Show radar"}</Button>
    )}
    </>
  );
}
