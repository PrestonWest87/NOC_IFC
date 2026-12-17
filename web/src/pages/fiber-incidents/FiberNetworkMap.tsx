import { GeoJsonLayer } from "@deck.gl/layers";
import type { PickingInfo } from "@deck.gl/core";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import { ConusMap } from "../../components/ConusMap";
import { MapContainer } from "../../components/MapContainer";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { Json } from "../regional-grid/geo";
import { formatFiberLength, type FiberIncidentSpanOverlay } from "./fiberIncidents";

type Bounds = [number, number, number, number];

export type FiberRouteEndpointSelection = {
  id: string;
  stationId: string;
  kind: "SPLICE_POINT" | "HANDHOLE";
};

export function FiberNetworkMap({
  spanOverlays = [],
  selectedIncidentId = null,
  onIncidentSelect,
  endpointSelection = null,
  onEndpointSelect,
  showStationIds = false,
  initialZoom = 6.7,
  height = "clamp(520px, calc(100dvh - 320px), 900px)",
}: {
  spanOverlays?: FiberIncidentSpanOverlay[];
  selectedIncidentId?: number | null;
  onIncidentSelect?: (incidentId: number) => void;
  endpointSelection?: "start" | "end" | null;
  onEndpointSelect?: (point: FiberRouteEndpointSelection) => void;
  showStationIds?: boolean;
  initialZoom?: number;
  height?: string;
}) {
  const [bounds, setBounds] = useState<Bounds | null>(null);
  const [zoom, setZoom] = useState(initialZoom);
  const [hover, setHover] = useState<{ x: number; y: number; lines: string[] } | null>(null);
  const onViewportChange = useCallback((current: Bounds) => {
    const rounded = current.map(value => Number(value.toFixed(3))) as Bounds;
    setBounds(previous => previous?.every((value, index) => value === rounded[index]) ? previous : rounded);
  }, []);
  const network = useQuery({
    queryKey: ["fiber-incidents", "network-layer", bounds],
    enabled: bounds !== null,
    queryFn: () => api.get<Json>("/fiber-incidents/network-layer", { params: { bbox: bounds!.join(",") } }).then(response => response.data),
    retry: false,
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  const onZoomChange = useCallback((current: number) => {
    setZoom(previous => previous === current ? previous : current);
  }, []);
  const baseLayer = useMemo(() => network.data ? new GeoJsonLayer({
    id: "fiber-network-base",
    data: network.data,
    pickable: true,
    filled: true,
    stroked: true,
    pointRadiusUnits: "pixels",
    pointRadiusMinPixels: 6,
    getPointRadius: (feature: Json) => feature.properties?.kind === "HANDHOLE" ? 9 : 6,
    getFillColor: (feature: Json) => feature.geometry?.type === "Point"
      ? feature.properties?.kind === "HANDHOLE" ? [255, 190, 76, 255] : [60, 205, 245, 255]
      : String(feature.properties?.statusCode ?? "") === "11" ? [125, 145, 165, 190] : [35, 115, 150, 220],
    getLineColor: (feature: Json) => feature.geometry?.type === "Point"
      ? [5, 18, 30, 245]
      : String(feature.properties?.statusCode ?? "") === "11" ? [80, 105, 130, 180] : [35, 115, 150, 220],
    lineWidthMinPixels: 1,
    getLineWidth: 2,
  }) : null, [network.data]);
  const hitLayer = useMemo(() => network.data ? new GeoJsonLayer({
    id: "fiber-network-hit-target",
    data: network.data,
    pickable: true,
    autoHighlight: true,
    highlightColor: [100, 210, 255, 100],
    filled: true,
    stroked: true,
    pointRadiusUnits: "pixels",
    getPointRadius: 16,
    pointRadiusMinPixels: 16,
    pointRadiusMaxPixels: 16,
    getFillColor: [60, 170, 235, 18],
    getLineColor: [60, 170, 235, 18],
    lineWidthUnits: "pixels",
    getLineWidth: 14,
    lineWidthMinPixels: 14,
    lineWidthMaxPixels: 14,
    lineCapRounded: true,
    lineJointRounded: true,
  }) : null, [network.data]);
  const stationLabelData = useMemo(() => {
    const features = network.data?.features;
    return {
      type: "FeatureCollection",
      features: Array.isArray(features)
        ? features.filter((feature: Json) => feature?.geometry?.type === "Point"
          && (String(feature.properties?.subtypeCode ?? "") === "1" || String(feature.properties?.subtypeCode ?? "") === "6")
          && typeof feature.properties?.stationId === "string")
        : [],
    } as Json;
  }, [network.data]);
  const stationLabelLayer = useMemo(() => {
    const minimumZoom = showStationIds ? 7.5 : 9;
    if (zoom < minimumZoom || !stationLabelData.features.length) return null;
    return new GeoJsonLayer({
      id: "fiber-network-station-labels",
      data: stationLabelData,
      pointType: "text",
      pickable: false,
      filled: false,
      stroked: false,
      getText: (feature: Json) => String(feature.properties?.stationId ?? ""),
      getTextSize: 10,
      textSizeUnits: "pixels",
      textSizeMinPixels: 9,
      textSizeMaxPixels: 12,
      getTextColor: (feature: Json) => String(feature.properties?.subtypeCode ?? "") === "6"
        ? [255, 220, 150, 255]
        : [218, 243, 255, 255],
      getTextBackgroundColor: [5, 16, 30, 220],
      textBackground: true,
      textBackgroundPadding: [3, 2],
      textFontFamily: "Inter, sans-serif",
      textCharacterSet: "auto",
      getTextAnchor: "middle",
      getTextAlignmentBaseline: "top",
      getTextPixelOffset: [0, 10],
    });
  }, [showStationIds, stationLabelData, zoom]);
  const incidentData = useMemo(() => {
    // Every line takes its incident's status: yellow while work is under way (some spans restored), green once all are.
    const statusByIncident = new Map<number, IncidentRestoration>();
    for (const span of spanOverlays) {
      const restored = span.restorationState === "RESTORED";
      const current = statusByIncident.get(span.incidentId);
      statusByIncident.set(span.incidentId, current === undefined ? (restored ? "RESTORED" : "UNREPAIRED")
        : current === (restored ? "RESTORED" : "UNREPAIRED") ? current : "PARTIALLY_RESTORED");
    }
    const features: Json[] = [];
    for (const span of spanOverlays) {
      try {
        const geometry = JSON.parse(span.geometryGeoJson) as Json;
        if (geometry === null || typeof geometry !== "object" || Array.isArray(geometry)
          || (geometry.type !== "LineString" && geometry.type !== "MultiLineString")) continue;
        features.push({
          type: "Feature",
          geometry,
          properties: { incidentId: span.incidentId, restorationStatus: statusByIncident.get(span.incidentId), name: span.name, state: span.restorationState, lengthM: span.measuredLengthM },
        });
      } catch {
        // A corrupt saved row is omitted; never substitute an inferred path.
      }
    }
    return { type: "FeatureCollection", features } as Json;
  }, [spanOverlays]);
  const onHover = useCallback((info: PickingInfo) => {
    const properties = (info.object as { properties?: Record<string, unknown> } | null)?.properties;
    if (!properties) {
      setHover(null);
      return;
    }
    if (info.layer?.id === "fiber-network-base" || info.layer?.id === "fiber-network-hit-target") {
      const name = typeof properties.name === "string" ? properties.name : "Fiber network feature";
      const lines = [name];
      if (typeof properties.kind === "string") lines.push(properties.kind === "SPLICE_POINT" ? "Splice point" : "Handhole");
      if (typeof properties.span === "string") lines.push(`Span ${properties.span}`);
      if (typeof properties.section === "string") lines.push(`Section ${properties.section}`);
      if (typeof properties.cableClass === "string") lines.push(`Class ${properties.cableClass}`);
      else if (typeof properties.classCode === "string") lines.push(`Class code ${properties.classCode}`);
      if (properties.lengthM === null || typeof properties.lengthM === "number") {
        lines.push(formatFiberLength(properties.lengthM, true));
      }
      setHover({ x: info.x, y: info.y, lines });
      return;
    }
    const incidentProperties = properties as {
      incidentId?: unknown;
      restorationStatus?: IncidentRestoration;
      name?: string;
      state?: string;
      lengthM?: number | null;
    };
    setHover(info.layer?.id === "fiber-incident-spans"
      && typeof incidentProperties.incidentId === "number"
      && incidentProperties.restorationStatus
      ? { x: info.x, y: info.y, lines: [
        incidentProperties.name ?? "Fiber span",
        `Incident #${incidentProperties.incidentId} · ${RESTORATION_LABELS[incidentProperties.restorationStatus]}`,
        `${formatFiberLength(incidentProperties.lengthM, true)} · this span ${incidentProperties.state === "RESTORED" ? "restored" : "damaged"}`,
        "Click for incident details",
      ] }
      : null);
  }, []);
  const onMapClick = useCallback((info: PickingInfo) => {
    const properties = (info.object as { properties?: Record<string, unknown> } | null)?.properties;
    if (endpointSelection) {
      if (info.layer?.id !== "fiber-network-base" && info.layer?.id !== "fiber-network-hit-target") return;
      if (!properties) return;
      const id = typeof properties.id === "string" ? properties.id : null;
      const stationId = typeof properties.stationId === "string" ? properties.stationId : null;
      const kind = properties.kind;
      const subtypeCode = String(properties.subtypeCode ?? "");
      const expectedKind = subtypeCode === "1" ? "SPLICE_POINT" : subtypeCode === "6" ? "HANDHOLE" : null;
      if (id && stationId && expectedKind && kind === expectedKind) {
        onEndpointSelect?.({ id, stationId, kind: expectedKind });
      }
      return;
    }
    if (typeof properties?.incidentId === "number") onIncidentSelect?.(properties.incidentId);
  }, [endpointSelection, onEndpointSelect, onIncidentSelect]);
  const incidentLayer = useMemo(() => spanOverlays.length ? new GeoJsonLayer({
    id: "fiber-incident-spans",
    data: incidentData,
    pickable: true,
    filled: false,
    stroked: true,
    lineWidthMinPixels: 2,
    getLineColor: (feature: Json): [number, number, number, number] => {
      const selected = feature.properties?.incidentId === selectedIncidentId;
      const status = feature.properties?.restorationStatus;
      if (status === "RESTORED") return selected ? [40, 200, 125, 255] : [45, 170, 125, 185];
      if (status === "PARTIALLY_RESTORED") return selected ? [240, 180, 45, 255] : [205, 150, 40, 185];
      return selected ? [245, 65, 75, 255] : [205, 65, 75, 180];
    },
    getLineWidth: (feature: Json) => feature.properties?.incidentId === selectedIncidentId ? 5 : 3,
  }) : null, [incidentData, selectedIncidentId, spanOverlays.length]);
  const layers = useMemo(() => [
    ...(baseLayer ? [baseLayer] : []),
    ...(hitLayer ? [hitLayer] : []),
    ...(stationLabelLayer ? [stationLabelLayer] : []),
    ...(incidentLayer ? [incidentLayer] : []),
  ], [baseLayer, hitLayer, incidentLayer, stationLabelLayer]);

  return (
    <MapContainer height={height}>
      <div className="relative h-full min-h-[280px]">
        <ConusMap
          roadless
          onViewportChange={onViewportChange}
          initialViewState={{ longitude: -92.4, latitude: 34.85, zoom: initialZoom, pitch: 0 }}
          layers={layers}
          onZoomChange={onZoomChange}
          onClick={onMapClick}
          onHover={onHover}
          getCursor={({ isDragging, isHovering }) => isDragging ? "grabbing" : endpointSelection ? "crosshair" : isHovering ? "pointer" : "grab"}
        />
        {endpointSelection && (
          <div role="status" aria-live="polite" className="absolute top-3 left-3 z-20 max-w-[calc(100%-5rem)] rounded-sm border border-accent-cyan/50 bg-card/95 px-3 py-2 text-[11px] text-fg shadow-md">
            Select the {endpointSelection} point: click a splice (subtype 1) or handhole (subtype 6).
          </div>
        )}
        {showStationIds && zoom < 7.5 && (
          <div role="status" className="absolute top-3 right-3 z-20 max-w-[calc(100%-5rem)] rounded-sm border border-line bg-card/95 px-3 py-2 text-[11px] text-fg-muted shadow-md">
            Zoom in to show station IDs; hover any point for its ID.
          </div>
        )}
        {!showStationIds && network.data && zoom < 9 && (
          <div role="status" className="absolute top-3 right-3 z-20 max-w-[calc(100%-5rem)] rounded-sm border border-line bg-card/95 px-3 py-2 text-[11px] text-fg-muted shadow-md">
            Zoom in to reveal station-ID labels; hover points and cables for details.
          </div>
        )}
        {hover && (
          <div className="pointer-events-none absolute z-30 grid max-w-72 gap-0.5 rounded-sm border border-line bg-card px-3 py-2 text-[11px] text-fg-secondary shadow-lg"
            style={{ left: hover.x + 12, top: hover.y - 8 }}>
            {hover.lines.map((line, index) => <span key={line} className={index === 0 ? "font-semibold text-fg" : undefined}>{line}</span>)}
          </div>
        )}
        <div role="group" aria-label="Incident restoration status legend"
          className="absolute bottom-3 left-3 z-20 flex max-w-[calc(100%-1.5rem)] flex-wrap gap-x-3 gap-y-1 rounded-sm border border-line bg-card/95 px-3 py-2 text-[11px] text-fg-secondary shadow-md">
          <LegendItem color="bg-accent-red" label={RESTORATION_LABELS.UNREPAIRED} />
          <LegendItem color="bg-amber-400" label={RESTORATION_LABELS.PARTIALLY_RESTORED} />
          <LegendItem color="bg-emerald-500" label={RESTORATION_LABELS.RESTORED} />
        </div>
        {(network.isFetching || network.error) && (
          <div className="absolute right-3 bottom-10 z-20 max-w-sm rounded-sm border border-line bg-card/95 px-3 py-2 text-[11px] text-fg-secondary shadow-md" role={network.error ? "alert" : "status"}>
            {network.isFetching ? "Loading fiber network…" : getApiErrorMessage(network.error, "Fiber network unavailable.")}
          </div>
        )}
      </div>
    </MapContainer>
  );
}

type IncidentRestoration = "UNREPAIRED" | "PARTIALLY_RESTORED" | "RESTORED";
const RESTORATION_LABELS: Record<IncidentRestoration, string> = {
  UNREPAIRED: "Unrepaired",
  PARTIALLY_RESTORED: "In progress",
  RESTORED: "Fully restored",
};

function LegendItem({ color, label }: { color: string; label: string }) {
  return <span className="inline-flex items-center gap-1.5 whitespace-nowrap"><span className={`h-1 w-4 rounded-full ${color}`} aria-hidden />{label}</span>;
}
