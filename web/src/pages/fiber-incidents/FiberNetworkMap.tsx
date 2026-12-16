import { GeoJsonLayer } from "@deck.gl/layers";
import type { PickingInfo } from "@deck.gl/core";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { ConusMap } from "../../components/ConusMap";
import { MapContainer } from "../../components/MapContainer";
import { Button } from "../../components/ui/Button";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { Json } from "../regional-grid/geo";
import type { FiberIncidentSpanOverlay } from "./fiberIncidents";

type Bounds = [number, number, number, number];

export function FiberNetworkMap({ spanOverlays = [], selectedIncidentId = null, onIncidentSelect }: {
  spanOverlays?: FiberIncidentSpanOverlay[];
  selectedIncidentId?: number | null;
  onIncidentSelect?: (incidentId: number) => void;
}) {
  const [bounds, setBounds] = useState<Bounds | null>(null);
  const [baseStyle, setBaseStyle] = useState<"dark" | "light">("dark");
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
  const baseLayer = useMemo(() => network.data ? new GeoJsonLayer({
    id: "fiber-network-base",
    data: network.data,
    pickable: false,
    filled: false,
    stroked: true,
    lineWidthMinPixels: 1,
    getLineColor: [60, 190, 245, 210],
    getLineWidth: 2,
  }) : null, [network.data]);
  const incidentData = useMemo(() => {
    const spansByIncident = new Map<number, FiberIncidentSpanOverlay[]>();
    for (const span of spanOverlays) {
      const current = spansByIncident.get(span.incidentId) ?? [];
      current.push(span);
      spansByIncident.set(span.incidentId, current);
    }
    const features: Json[] = [];
    for (const span of spanOverlays) {
      try {
        const geometry = JSON.parse(span.geometryGeoJson) as Json;
        if (geometry === null || typeof geometry !== "object" || Array.isArray(geometry)
          || (geometry.type !== "LineString" && geometry.type !== "MultiLineString")) continue;
        const incidentSpans = spansByIncident.get(span.incidentId) ?? [];
        const restoredCount = incidentSpans.filter(item => item.restorationState === "RESTORED").length;
        const restorationStatus = restoredCount === incidentSpans.length ? "RESTORED"
          : restoredCount > 0 ? "PARTIALLY_RESTORED" : "UNREPAIRED";
        features.push({
          type: "Feature",
          geometry,
          properties: { incidentId: span.incidentId, restorationStatus },
        });
      } catch {
        // A corrupt saved row is omitted; never substitute an inferred path.
      }
    }
    return { type: "FeatureCollection", features } as Json;
  }, [spanOverlays]);
  const onMapClick = useCallback((info: PickingInfo) => {
    const properties = (info.object as { properties?: { incidentId?: unknown } } | null)?.properties;
    if (typeof properties?.incidentId === "number") onIncidentSelect?.(properties.incidentId);
  }, [onIncidentSelect]);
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
    ...(incidentLayer ? [incidentLayer] : []),
  ], [baseLayer, incidentLayer]);

  return (
    <MapContainer height="clamp(460px, 64dvh, 820px)">
      <div className="relative h-full min-h-[460px]">
        <ConusMap
          roadless
          baseStyle={baseStyle}
          onViewportChange={onViewportChange}
          initialViewState={{ longitude: -92.4, latitude: 34.85, zoom: 6.7, pitch: 0 }}
          layers={layers}
          onClick={onMapClick}
        />
        <div className="absolute top-3 right-3 z-20">
          <Button size="sm" icon={baseStyle === "dark" ? Sun : Moon} onClick={() => setBaseStyle(style => style === "dark" ? "light" : "dark")}>
            {baseStyle === "dark" ? "Light base" : "Dark base"}
          </Button>
        </div>
        <div className="absolute bottom-3 left-3 z-20 flex flex-wrap gap-3 border border-line bg-card/95 px-3 py-2 text-[10px] text-fg-secondary" role="group" aria-label="Incident restoration status legend">
          <LegendItem color="bg-accent-red" label="Unrepaired" />
          <LegendItem color="bg-amber-400" label="Partially restored" />
          <LegendItem color="bg-emerald-500" label="Fully restored" />
        </div>
        {(network.isFetching || network.error) && (
          <div className="absolute right-3 bottom-3 z-20 max-w-sm border border-line bg-card/95 px-3 py-2 text-xs text-fg shadow-md" role={network.error ? "alert" : "status"}>
            {network.isFetching ? "Loading fiber network…" : getApiErrorMessage(network.error, "Fiber network unavailable.")}
          </div>
        )}
      </div>
    </MapContainer>
  );
}

function LegendItem({ color, label }: { color: string; label: string }) {
  return <span className="inline-flex items-center gap-1.5"><span className={`h-1 w-4 ${color}`} aria-hidden />{label}</span>;
}
