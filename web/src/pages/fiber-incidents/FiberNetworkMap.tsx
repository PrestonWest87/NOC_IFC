import { GeoJsonLayer } from "@deck.gl/layers";
import type { PickingInfo } from "@deck.gl/core";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useRef, useState } from "react";
import { ConusMap } from "../../components/ConusMap";
import { MapContainer } from "../../components/MapContainer";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { Json } from "../regional-grid/geo";
import { formatFiberLength, type FiberIncidentSpanOverlay } from "./fiberIncidents";

type Bounds = [number, number, number, number];

/** Click/hover target radius around each network point. */
const HIT_RADIUS_PX = 16;

/** The endpoint a network feature stands for, or null when it is not a selectable splice/handhole. */
function endpointOf(feature: unknown): (FiberRouteEndpointSelection & { name: string }) | null {
  const { properties, geometry } = (feature ?? {}) as { properties?: Record<string, unknown>; geometry?: { type?: string; coordinates?: unknown } };
  const kind = properties?.kind;
  if (typeof properties?.id !== "string" || typeof properties.stationId !== "string"
    || (kind !== "SPLICE_POINT" && kind !== "HANDHOLE")
    || geometry?.type !== "Point" || !Array.isArray(geometry.coordinates)) return null;
  const name = typeof properties.name === "string" ? properties.name : properties.stationId;
  return { id: properties.id, stationId: properties.stationId, kind, coordinates: geometry.coordinates as [number, number], name };
}

export type FiberRouteEndpointSelection = {
  id: string;
  stationId: string;
  kind: "SPLICE_POINT" | "HANDHOLE";
  coordinates: [number, number];
};

/** Start/end markers for the endpoint picker, in WGS 84 longitude/latitude. */
export type FiberRouteEndpoints = { start?: [number, number] | null; end?: [number, number] | null };

// Stable default, so a board without incidents doesn't rebuild the incident layer on every render.
const NO_SPANS: FiberIncidentSpanOverlay[] = [];

export function FiberNetworkMap({
  spanOverlays = NO_SPANS,
  selectedIncidentId = null,
  onIncidentSelect,
  endpointSelection = null,
  onEndpointSelect,
  showStationIds = false,
  initialZoom = 6.7,
  height = "clamp(520px, calc(100dvh - 320px), 900px)",
  weather = false,
  endpoints,
  routePreview = null,
  focus = null,
}: {
  spanOverlays?: FiberIncidentSpanOverlay[];
  selectedIncidentId?: number | null;
  onIncidentSelect?: (incidentId: number) => void;
  endpointSelection?: "start" | "end" | null;
  onEndpointSelect?: (point: FiberRouteEndpointSelection) => void;
  showStationIds?: boolean;
  initialZoom?: number;
  height?: string;
  /** Offer the shared radar, warnings, and watches toggles. */
  weather?: boolean;
  endpoints?: FiberRouteEndpoints;
  /** Traced route to highlight (a GeoJSON FeatureCollection of lines). */
  routePreview?: Json | null;
  /** Fly the camera here when it changes. */
  focus?: { longitude: number; latitude: number; zoom: number } | null;
}) {
  const [bounds, setBounds] = useState<Bounds | null>(null);
  const [zoom, setZoom] = useState(initialZoom);
  const [hover, setHover] = useState<{ x: number; y: number; lines: string[] } | null>(null);
  // Points stacked under one endpoint click; only the topmost would be pickable otherwise.
  const [stacked, setStacked] = useState<{ x: number; y: number; points: (FiberRouteEndpointSelection & { name: string })[] } | null>(null);
  const loadFailed = useRef(false);
  // Keep the loaded area while the view stays inside it, so zooming in or small pans reuse what is drawn instead of
  // refetching; otherwise request the view plus a quarter on each side.
  const onViewportChange = useCallback((view: Bounds) => {
    setBounds(previous => previous && !loadFailed.current && containsBounds(previous, view) ? previous : padBounds(view));
  }, []);
  const network = useQuery({
    queryKey: ["fiber-incidents", "network-layer", bounds],
    enabled: bounds !== null,
    queryFn: () => api.get<Json>("/fiber-incidents/network-layer", { params: { bbox: bounds!.join(",") } }).then(response => response.data),
    // Keep drawing the last viewport's network while a pan or zoom loads, instead of blanking it.
    placeholderData: keepPreviousData,
    retry: false,
    staleTime: 30_000,
    refetchOnWindowFocus: false,
  });
  loadFailed.current = network.isError;
  // Handholes are only endpoint candidates, so only the picker draws them.
  const networkData = useMemo(() => {
    const data = network.data;
    if (!data || onEndpointSelect || !Array.isArray(data.features)) return data;
    return { ...data, features: data.features.filter((feature: Json) => feature?.properties?.kind !== "HANDHOLE") } as Json;
  }, [network.data, onEndpointSelect]);
  const onZoomChange = useCallback((current: number) => {
    setZoom(previous => previous === current ? previous : current);
  }, []);
  // While picking an endpoint, points keep a clickable size even when zoomed out.
  const detail: NetworkDetail = zoom < 8.5 && !endpointSelection ? "state" : zoom < 11 ? "region" : "local";
  const baseLayer = useMemo(() => {
    if (!networkData) return null;
    const size = NETWORK_SIZES[detail];
    // The server applies the mapping's existing-status and Enabled rules; anything else is proposed or disabled.
    const isProposed = (feature: Json) => feature.properties?.inService === false;
    return new GeoJsonLayer({
      id: "fiber-network-base",
      data: networkData,
      pickable: true,
      filled: true,
      stroked: true,
      pointRadiusUnits: "pixels",
      getPointRadius: (feature: Json) => feature.properties?.kind === "HANDHOLE" ? size.handhole : size.splice,
      getFillColor: (feature: Json) => [...(feature.properties?.kind === "HANDHOLE" ? NETWORK_COLORS.handhole : NETWORK_COLORS.splice), 255],
      getLineColor: (feature: Json) => feature.geometry?.type === "Point"
        ? [5, 18, 30, 245]
        : [...(isProposed(feature) ? NETWORK_COLORS.proposed : NETWORK_COLORS.existing), isProposed(feature) ? 200 : 240],
      lineWidthUnits: "pixels",
      getLineWidth: (feature: Json) => feature.geometry?.type === "Point" ? size.outline : isProposed(feature) ? size.proposed : size.existing,
      lineCapRounded: true,
      lineJointRounded: true,
      updateTriggers: { getPointRadius: detail, getLineWidth: detail },
    });
  }, [detail, networkData]);
  const hitLayer = useMemo(() => networkData ? new GeoJsonLayer({
    id: "fiber-network-hit-target",
    data: networkData,
    pickable: true,
    autoHighlight: true,
    highlightColor: [100, 210, 255, 100],
    filled: true,
    stroked: true,
    pointRadiusUnits: "pixels",
    getPointRadius: HIT_RADIUS_PX,
    pointRadiusMinPixels: HIT_RADIUS_PX,
    pointRadiusMaxPixels: HIT_RADIUS_PX,
    getFillColor: [0, 0, 0, 0],
    getLineColor: [0, 0, 0, 0],
    lineWidthUnits: "pixels",
    getLineWidth: 14,
    lineWidthMinPixels: 14,
    lineWidthMaxPixels: 14,
    lineCapRounded: true,
    lineJointRounded: true,
  }) : null, [networkData]);
  const labelZoom = Math.floor(zoom);
  const stationLabelData = useMemo(() => {
    const features = networkData?.features;
    // Keep one label per ~90 px screen cell so dense routes stay readable; hovering still shows every ID.
    const cell = 90 * 360 / (512 * 2 ** labelZoom);
    const taken = new Set<string>();
    return {
      type: "FeatureCollection",
      features: Array.isArray(features)
        ? features.filter((feature: Json) => {
          if (feature?.geometry?.type !== "Point" || typeof feature.properties?.stationId !== "string"
            || !["SPLICE_POINT", "HANDHOLE"].includes(String(feature.properties?.kind ?? ""))) return false;
          const [longitude, latitude] = feature.geometry.coordinates as [number, number];
          const key = `${Math.floor(longitude / cell)}:${Math.floor(latitude / cell)}`;
          if (taken.has(key)) return false;
          taken.add(key);
          return true;
        })
        : [],
    } as Json;
  }, [labelZoom, networkData]);
  const labelsVisible = zoom >= (showStationIds ? 7.5 : 9);
  const stationLabelLayer = useMemo(() => {
    if (!labelsVisible || !stationLabelData.features.length) return null;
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
      getTextColor: (feature: Json) => feature.properties?.kind === "HANDHOLE"
        ? [225, 200, 255, 255]
        : [218, 243, 255, 255],
      getTextBackgroundColor: [5, 16, 30, 220],
      textBackground: true,
      textBackgroundPadding: [3, 2],
      textFontFamily: "Inter, sans-serif",
      textCharacterSet: "auto",
      getTextAnchor: "middle",
      getTextAlignmentBaseline: "top",
      getTextPixelOffset: [0, NETWORK_SIZES[detail].handhole + 2],
    });
  }, [detail, labelsVisible, stationLabelData]);
  // Incidents on each network cable (by GIS span ID), so the cable and its incident spans share one popup and click.
  const incidentsBySpan = useMemo(() => {
    // The incident's status is for the hover; each line is colored by its own span (see getLineColor).
    const statusByIncident = new Map<number, IncidentRestoration>();
    for (const span of spanOverlays) {
      const restored = span.restorationState === "RESTORED";
      const current = statusByIncident.get(span.incidentId);
      statusByIncident.set(span.incidentId, current === undefined ? (restored ? "RESTORED" : "UNREPAIRED")
        : current === (restored ? "RESTORED" : "UNREPAIRED") ? current : "PARTIALLY_RESTORED");
    }
    const bySpan = new Map<string, { span: FiberIncidentSpanOverlay; status: IncidentRestoration }[]>();
    for (const span of spanOverlays) {
      const entries = bySpan.get(span.gisSpanId) ?? [];
      if (!entries.some(entry => entry.span.incidentId === span.incidentId)) entries.push({ span, status: statusByIncident.get(span.incidentId)! });
      bySpan.set(span.gisSpanId, entries);
    }
    return { statusByIncident, bySpan };
  }, [spanOverlays]);
  const cablesById = useMemo(() => {
    const cables = new Map<string, Record<string, unknown>>();
    for (const feature of Array.isArray(networkData?.features) ? networkData.features as Json[] : []) {
      if (feature?.geometry?.type !== "Point" && typeof feature?.properties?.id === "string") cables.set(feature.properties.id, feature.properties);
    }
    return cables;
  }, [networkData]);
  const incidentData = useMemo(() => {
    const features: Json[] = [];
    for (const span of spanOverlays) {
      try {
        const geometry = JSON.parse(span.geometryGeoJson) as Json;
        if (geometry === null || typeof geometry !== "object" || Array.isArray(geometry)
          || (geometry.type !== "LineString" && geometry.type !== "MultiLineString")) continue;
        features.push({
          type: "Feature",
          geometry,
          properties: { incidentId: span.incidentId, gisSpanId: span.gisSpanId, restorationStatus: incidentsBySpan.statusByIncident.get(span.incidentId), state: span.restorationState },
        });
      } catch {
        // A corrupt saved row is omitted; never substitute an inferred path.
      }
    }
    return { type: "FeatureCollection", features } as Json;
  }, [incidentsBySpan, spanOverlays]);
  const onHover = useCallback((info: PickingInfo) => {
    const properties = (info.object as { properties?: Record<string, unknown> } | null)?.properties;
    const layerId = info.layer?.id;
    if (!properties || (layerId !== "fiber-network-base" && layerId !== "fiber-network-hit-target" && layerId !== "fiber-incident-spans")) {
      setHover(null);
      return;
    }
    if (typeof properties.kind === "string") {
      const name = typeof properties.name === "string" ? properties.name : "Fiber network feature";
      setHover({ x: info.x, y: info.y, lines: [name, properties.kind === "SPLICE_POINT" ? "Splice point" : "Handhole"] });
      return;
    }
    // A cable and an incident span drawn over it describe the same fiber: one popup for both.
    const spanId = String(layerId === "fiber-incident-spans" ? properties.gisSpanId : properties.id);
    const incidents = incidentsBySpan.bySpan.get(spanId) ?? [];
    const cable = cablesById.get(spanId) ?? (layerId === "fiber-incident-spans" ? undefined : properties);
    const name = typeof cable?.name === "string" ? cable.name : incidents[0]?.span.name ?? "Fiber network feature";
    const details = [
      typeof cable?.span === "string" ? `Span ${cable.span}` : null,
      typeof cable?.section === "string" ? `Section ${cable.section}` : null,
      typeof cable?.cableClass === "string" ? `Class ${cable.cableClass}` : typeof cable?.classCode === "string" ? `Class code ${cable.classCode}` : null,
    ].filter(Boolean).join(" · ");
    const lengthM = cable && (cable.lengthM === null || typeof cable.lengthM === "number") ? cable.lengthM as number | null : incidents[0]?.span.measuredLengthM;
    const lines = [name];
    if (details) lines.push(details);
    if (lengthM !== undefined) lines.push(formatFiberLength(lengthM, true));
    for (const { span, status } of incidents) {
      lines.push(`Incident #${span.incidentId} · ${RESTORATION_LABELS[status]} · this span ${span.restorationState === "RESTORED" ? "restored" : "damaged"}`);
    }
    if (incidents.length && onIncidentSelect) lines.push("Click for incident details");
    setHover({ x: info.x, y: info.y, lines });
  }, [cablesById, incidentsBySpan, onIncidentSelect]);
  const onMapClick = useCallback((info: PickingInfo) => {
    const properties = (info.object as { properties?: Record<string, unknown> } | null)?.properties;
    if (endpointSelection) {
      setStacked(null);
      if (info.layer?.id !== "fiber-network-base" && info.layer?.id !== "fiber-network-hit-target") return;
      const clicked = endpointOf(info.object);
      if (!clicked || !info.coordinate) return;
      const points = ((Array.isArray(networkData?.features) ? networkData.features : []) as unknown[])
        .map(endpointOf).filter((point): point is NonNullable<typeof point> => point !== null);
      // A station ID used by more than one loaded point can't say which was chosen; its GlobalID can.
      const unique = (point: NonNullable<ReturnType<typeof endpointOf>>) =>
        points.some(other => other.id !== point.id && other.stationId === point.stationId) ? { ...point, stationId: point.id } : point;
      // Every point whose click target covers the cursor, so splices drawn close together can each be chosen.
      const [longitude, latitude] = info.coordinate as [number, number];
      const degreesPerPixel = 360 / (512 * 2 ** zoom);
      const underCursor = points.filter(point => Math.hypot(
        (point.coordinates[0] - longitude) / degreesPerPixel,
        (point.coordinates[1] - latitude) / (degreesPerPixel * Math.cos(latitude * Math.PI / 180))) <= HIT_RADIUS_PX);
      if (underCursor.length > 1) setStacked({ x: info.x, y: info.y, points: underCursor.map(unique) });
      else onEndpointSelect?.(unique(clicked));
      return;
    }
    const incidentId = typeof properties?.incidentId === "number" ? properties.incidentId
      : typeof properties?.id === "string" ? incidentsBySpan.bySpan.get(properties.id)?.[0]?.span.incidentId : undefined;
    if (incidentId !== undefined) onIncidentSelect?.(incidentId);
  }, [endpointSelection, incidentsBySpan, networkData, onEndpointSelect, onIncidentSelect, zoom]);
  const incidentLayer = useMemo(() => spanOverlays.length ? new GeoJsonLayer({
    id: "fiber-incident-spans",
    data: incidentData,
    pickable: true,
    filled: false,
    stroked: true,
    lineWidthMinPixels: 2,
    getLineColor: (feature: Json): [number, number, number, number] => {
      const selected = feature.properties?.incidentId === selectedIncidentId;
      // Damaged spans stay red; a repaired span is amber until the whole incident is restored, then green.
      if (feature.properties?.state !== "RESTORED") return selected ? [245, 65, 75, 255] : [205, 65, 75, 180];
      if (feature.properties?.restorationStatus === "RESTORED") return selected ? [40, 200, 125, 255] : [45, 170, 125, 185];
      return selected ? [240, 180, 45, 255] : [205, 150, 40, 185];
    },
    getLineWidth: (feature: Json) => feature.properties?.incidentId === selectedIncidentId ? 5 : 3,
  }) : null, [incidentData, selectedIncidentId, spanOverlays.length]);
  const previewLayer = useMemo(() => routePreview ? new GeoJsonLayer({
    id: "fiber-route-preview",
    data: routePreview,
    pickable: false,
    filled: false,
    stroked: true,
    lineWidthUnits: "pixels",
    getLineWidth: 6,
    getLineColor: [255, 255, 255, 210],
    lineCapRounded: true,
    lineJointRounded: true,
  }) : null, [routePreview]);
  const startMarker = endpoints?.start;
  const endMarker = endpoints?.end;
  const endpointLayer = useMemo(() => {
    const features = ([["Start", startMarker], ["End", endMarker]] as const)
      .filter(([, position]) => position)
      .map(([label, position]) => ({ type: "Feature", geometry: { type: "Point", coordinates: position }, properties: { label } }));
    return features.length ? new GeoJsonLayer({
      id: "fiber-route-endpoints",
      data: { type: "FeatureCollection", features } as Json,
      pickable: false,
      pointType: "circle+text",
      pointRadiusUnits: "pixels",
      getPointRadius: 8,
      getFillColor: [255, 255, 255, 255],
      getLineColor: [5, 18, 30, 255],
      lineWidthUnits: "pixels",
      getLineWidth: 3,
      stroked: true,
      getText: (feature: Json) => String(feature.properties?.label ?? ""),
      getTextSize: 11,
      getTextColor: [5, 18, 30, 255],
      getTextBackgroundColor: [255, 255, 255, 240],
      textBackground: true,
      textBackgroundPadding: [4, 2],
      textFontFamily: "Inter, sans-serif",
      textFontWeight: 700,
      getTextAlignmentBaseline: "bottom",
      getTextPixelOffset: [0, -12],
    }) : null;
  }, [startMarker, endMarker]);
  const layers = useMemo(() => [
    ...(baseLayer ? [baseLayer] : []),
    ...(hitLayer ? [hitLayer] : []),
    ...(previewLayer ? [previewLayer] : []),
    ...(stationLabelLayer ? [stationLabelLayer] : []),
    ...(incidentLayer ? [incidentLayer] : []),
    ...(endpointLayer ? [endpointLayer] : []),
  ], [baseLayer, endpointLayer, hitLayer, incidentLayer, previewLayer, stationLabelLayer]);

  return (
    <MapContainer height={height} weather={weather}>
      <div className="relative h-full min-h-[280px]">
        <ConusMap
          roadless
          onViewportChange={onViewportChange}
          initialViewState={{ longitude: -92.4, latitude: 34.85, zoom: initialZoom, pitch: 0 }}
          layers={layers}
          onZoomChange={onZoomChange}
          focus={focus}
          onClick={onMapClick}
          onHover={onHover}
          getCursor={({ isDragging, isHovering }) => isDragging ? "grabbing" : isHovering ? "pointer" : endpointSelection ? "crosshair" : "grab"}
        />
        {endpointSelection && (
          <div role="status" aria-live="polite" className="absolute top-3 left-14 z-20 max-w-[calc(100%-5rem)] rounded-sm border border-accent-cyan/50 bg-card/95 px-3 py-2 text-[11px] text-fg shadow-md">
            Click a splice or handhole to set the <strong>{endpointSelection}</strong> point.
          </div>
        )}
        {stacked && endpointSelection && (
          <div role="dialog" aria-label="Points at this location"
            className="absolute z-40 grid max-w-72 gap-1 rounded-sm border border-accent-cyan/50 bg-card px-2 py-2 text-[11px] text-fg-secondary shadow-lg"
            style={{ left: stacked.x + 12, top: stacked.y - 8 }}
            onKeyDown={event => { if (event.key === "Escape") setStacked(null); }}>
            <span className="px-1 font-semibold text-fg">{stacked.points.length} points here: choose the {endpointSelection} point</span>
            {stacked.points.map((point, index) => (
              <button key={point.id} type="button" autoFocus={index === 0}
                className="rounded-sm px-2 py-1 text-left hover:bg-accent-cyan/15 focus-visible:bg-accent-cyan/15 focus-visible:outline-none"
                onClick={() => { setStacked(null); onEndpointSelect?.(point); }}>
                {point.name} · {point.kind === "SPLICE_POINT" ? "Splice" : "Handhole"}
              </button>
            ))}
            <button type="button" className="rounded-sm px-2 py-1 text-left text-fg-muted hover:bg-line/40" onClick={() => setStacked(null)}>Cancel</button>
          </div>
        )}
        {hover && (
          <div className="pointer-events-none absolute z-30 grid max-w-72 gap-0.5 rounded-sm border border-line bg-card px-3 py-2 text-[11px] text-fg-secondary shadow-lg"
            style={{ left: hover.x + 12, top: hover.y - 8 }}>
            {hover.lines.map((line, index) => <span key={index} className={index === 0 ? "font-semibold text-fg" : undefined}>{line}</span>)}
          </div>
        )}
        <div role="group" aria-label="Map legend"
          className="absolute bottom-3 left-3 z-20 flex max-w-[calc(100%-1.5rem)] flex-wrap items-center gap-x-3 gap-y-1 rounded-sm border border-line bg-card/95 px-3 py-2 text-[11px] text-fg-secondary shadow-md">
          <LegendItem rgb={NETWORK_COLORS.splice} dot label="Splice" />
          {onEndpointSelect && <LegendItem rgb={NETWORK_COLORS.handhole} dot label="Handhole" />}
          <LegendItem rgb={NETWORK_COLORS.existing} label="Existing cable" />
          <LegendItem rgb={NETWORK_COLORS.proposed} label="Proposed / disabled cable" />
          {/* The endpoint picker draws no incidents. */}
          {!onEndpointSelect && (
            <>
              <span aria-hidden className="h-3 w-px bg-line" />
              <LegendItem color="bg-accent-red" label="Damaged span" />
              <LegendItem color="bg-amber-400" label="Repaired span, incident in progress" />
              <LegendItem color="bg-emerald-500" label={RESTORATION_LABELS.RESTORED} />
            </>
          )}
        </div>
        <div className="pointer-events-none absolute right-3 bottom-10 z-20 grid max-w-sm justify-items-end gap-1 text-[11px]">
          {network.data && !labelsVisible && (
            <div role="status" className="rounded-sm border border-line bg-card/95 px-3 py-2 text-fg-muted shadow-md">
              {showStationIds ? "Zoom in to show station IDs; hover any point for its ID." : "Zoom in to reveal station-ID labels; hover points and cables for details."}
            </div>
          )}
          {/* Only the first load shows progress; later viewports keep the previous network drawn while they load. */}
          {((network.isFetching && !network.data) || network.error) && (
            <div className="rounded-sm border border-line bg-card/95 px-3 py-2 text-fg-secondary shadow-md" role={network.error ? "alert" : "status"}>
              {network.error ? getApiErrorMessage(network.error, "Fiber network unavailable.") : "Loading fiber network…"}
            </div>
          )}
        </div>
      </div>
    </MapContainer>
  );
}

const containsBounds = (outer: Bounds, inner: Bounds) =>
  outer[0] <= inner[0] && outer[1] <= inner[1] && outer[2] >= inner[2] && outer[3] >= inner[3];

/** The view widened by a quarter on each side, rounded outward to 3 decimals and kept within WGS 84. */
function padBounds([west, south, east, north]: Bounds): Bounds {
  const padX = (east - west) / 4;
  const padY = (north - south) / 4;
  return [
    Math.max(-180, Math.floor((west - padX) * 1000) / 1000),
    Math.max(-90, Math.floor((south - padY) * 1000) / 1000),
    Math.min(180, Math.ceil((east + padX) * 1000) / 1000),
    Math.min(90, Math.ceil((north + padY) * 1000) / 1000),
  ];
}

type IncidentRestoration = "UNREPAIRED" | "PARTIALLY_RESTORED" | "RESTORED";
const RESTORATION_LABELS: Record<IncidentRestoration, string> = {
  UNREPAIRED: "Unrepaired",
  PARTIALLY_RESTORED: "In progress",
  RESTORED: "Fully restored",
};

// Network base colors, shared by the map layer and its legend; all stay clear of the incident red/amber/green.
const NETWORK_COLORS = {
  splice: [60, 205, 245],
  // Violet: red, amber and green are reserved for incident spans.
  handhole: [185, 130, 250],
  existing: [110, 170, 215],
  proposed: [130, 145, 165],
} as const;

// Pixel sizes per zoom band: statewide is a light trace without outlines, closer views grow to full-size markers.
type NetworkDetail = "state" | "region" | "local";
const NETWORK_SIZES: Record<NetworkDetail, { splice: number; handhole: number; outline: number; existing: number; proposed: number }> = {
  state: { splice: 1.5, handhole: 1.5, outline: 0, existing: 2, proposed: 1.5 },
  region: { splice: 3, handhole: 4.5, outline: 1, existing: 2, proposed: 1.5 },
  local: { splice: 6, handhole: 9, outline: 1.5, existing: 3, proposed: 2 },
};

function LegendItem({ color, rgb, dot = false, label }: { color?: string; rgb?: readonly number[]; dot?: boolean; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span className={`${dot ? "size-2" : "h-1 w-4"} rounded-full ${color ?? ""}`} style={rgb ? { backgroundColor: `rgb(${rgb.join(",")})` } : undefined} aria-hidden />
      {label}
    </span>
  );
}
