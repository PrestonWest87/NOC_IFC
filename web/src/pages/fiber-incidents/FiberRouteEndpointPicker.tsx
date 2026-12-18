import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CircleCheck, Crosshair, LoaderCircle, Map as MapIcon, TriangleAlert } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Field, Input } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { cx } from "../../utils/cx";
import type { Json } from "../regional-grid/geo";
import { FiberNetworkMap, type FiberRouteEndpointSelection } from "./FiberNetworkMap";
import { formatFiberLength } from "./fiberIncidents";

type EndpointSide = "start" | "end";

/** Route check for the current endpoints; READY and UNVERIFIED can be saved, INVALID cannot. */
export type FiberRouteCheck = { status: "CHECKING" | "READY" | "INVALID" | "UNVERIFIED"; message?: string };

type RoutePreviewResponse = {
  status: "READY" | "INVALID" | "UNVERIFIED";
  message: string | null;
  spanCount: number;
  totalMeasuredLengthM: number | null;
  spans: { name: string; geometry: string; measuredLengthM: number | null }[];
  startGeometry: string | null;
  endGeometry: string | null;
};

const pointOf = (geometry: string | null): [number, number] | null => {
  try {
    const parsed = geometry ? JSON.parse(geometry) as Json : null;
    return parsed?.type === "Point" && Array.isArray(parsed.coordinates) ? parsed.coordinates as [number, number] : null;
  } catch {
    return null;
  }
};

/** The value after it has stopped changing for `delay` ms, so typing does not trace on every key. */
function useSettled<T>(value: T, delay: number) {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setSettled(value), delay);
    return () => clearTimeout(id);
  }, [value, delay]);
  return settled;
}

export function FiberRouteEndpointPicker({
  startId,
  endId,
  onStartIdChange,
  onEndIdChange,
  onRouteCheck,
  startError,
  endError,
  layout = "stacked",
}: {
  startId: string;
  endId: string;
  onStartIdChange: (value: string) => void;
  onEndIdChange: (value: string) => void;
  /** Reports the route check as it changes; null while an endpoint is missing. */
  onRouteCheck?: (check: FiberRouteCheck | null) => void;
  startError?: string;
  endError?: string;
  layout?: "stacked" | "wide";
}) {
  // The wizard has room for the map up front; the incident panel opens it on request.
  const [mapOpen, setMapOpen] = useState(layout === "wide");
  const [active, setActive] = useState<EndpointSide>(startId ? "end" : "start");
  const [clicked, setClicked] = useState<Partial<Record<EndpointSide, { id: string; coordinates: [number, number] }>>>({});

  const start = useSettled(startId.trim(), 400);
  const end = useSettled(endId.trim(), 400);
  const settled = start === startId.trim() && end === endId.trim();
  const ready = Boolean(start && end && start.toLowerCase() !== end.toLowerCase());
  const preview = useQuery({
    queryKey: ["fiber-incidents", "route-preview", start, end],
    queryFn: () => api.get<RoutePreviewResponse>("/fiber-incidents/route-preview", { params: { start, end } }).then(response => response.data),
    enabled: ready,
    retry: false,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  });

  const check: FiberRouteCheck | null = !ready ? null
    : !settled || preview.isFetching ? { status: "CHECKING" }
      : preview.error ? { status: "UNVERIFIED", message: getApiErrorMessage(preview.error, "The route could not be checked.") }
        : preview.data ? { status: preview.data.status, message: preview.data.message ?? undefined }
          : { status: "CHECKING" };
  const checkKey = check ? `${check.status}|${check.message ?? ""}` : "";
  useEffect(() => {
    onRouteCheck?.(check);
    // Report only when the outcome changes, not on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [checkKey]);

  const route = settled && preview.data?.status === "READY" ? preview.data : null;
  const routeLines = useMemo(() => route ? {
    type: "FeatureCollection",
    features: route.spans.flatMap(span => {
      try {
        return [{ type: "Feature", geometry: JSON.parse(span.geometry) as Json, properties: { name: span.name } }];
      } catch {
        return [];
      }
    }),
  } as Json : null, [route]);
  // Frame the whole traced route once it is known.
  const focus = useMemo(() => {
    const coordinates: [number, number][] = (routeLines?.features ?? []).flatMap((feature: Json) =>
      feature.geometry?.type === "MultiLineString" ? feature.geometry.coordinates.flat() : feature.geometry?.coordinates ?? []);
    if (!coordinates.length) return null;
    const longitudes = coordinates.map(point => point[0]);
    const latitudes = coordinates.map(point => point[1]);
    const [west, east, south, north] = [Math.min(...longitudes), Math.max(...longitudes), Math.min(...latitudes), Math.max(...latitudes)];
    const extent = Math.max(east - west, (north - south) * 1.3, 0.005);
    return { longitude: (west + east) / 2, latitude: (south + north) / 2, zoom: Math.min(14, Math.max(6, Math.log2(360 / extent) - 1)) };
  }, [routeLines]);

  const markerFor = (side: EndpointSide, id: string) =>
    pointOf(side === "start" ? route?.startGeometry ?? null : route?.endGeometry ?? null)
    ?? (clicked[side] && clicked[side]!.id.toLowerCase() === id.trim().toLowerCase() ? clicked[side]!.coordinates : null);
  const endpoints = { start: markerFor("start", startId), end: markerFor("end", endId) };

  const pick = (side: EndpointSide) => {
    setActive(side);
    setMapOpen(true);
  };

  const selectPoint = (point: FiberRouteEndpointSelection) => {
    setClicked(current => ({ ...current, [active]: { id: point.stationId, coordinates: point.coordinates } }));
    if (active === "start") {
      onStartIdChange(point.stationId);
      if (!endId.trim()) setActive("end");
    } else {
      onEndIdChange(point.stationId);
      if (!startId.trim()) setActive("start");
    }
  };

  const endpointField = (side: EndpointSide) => {
    const value = side === "start" ? startId : endId;
    const picking = mapOpen && active === side;
    return (
      <Field label={side === "start" ? "Start station ID" : "End station ID"} required error={side === "start" ? startError : endError}
        hint={picking ? "Click a splice or handhole on the map, or type its station ID." : "Station ID or GlobalID."}>
        <div className="flex gap-2">
          <Input required maxLength={128} value={value} className="min-w-0 flex-1" placeholder="Station ID or GlobalID"
            onChange={event => side === "start" ? onStartIdChange(event.target.value) : onEndIdChange(event.target.value)} />
          <Button size="sm" icon={Crosshair} variant={picking ? "primary" : "secondary"} aria-pressed={picking} onClick={() => pick(side)}>
            {picking ? "Picking" : "Pick on map"}
          </Button>
        </div>
      </Field>
    );
  };

  return (
    <div className={cx("grid gap-3", layout === "wide" ? "sm:col-span-2 sm:grid-cols-2" : "sm:grid-cols-1")}>
      {endpointField("start")}
      {endpointField("end")}
      <div className={cx("grid gap-2", layout === "wide" && "sm:col-span-2")}>
        {check && <RouteCheckLine check={check} route={route} />}
        {mapOpen
          ? (
            <div className="grid gap-1">
              <FiberNetworkMap height={layout === "wide" ? "380px" : "320px"} initialZoom={6.3} showStationIds
                endpointSelection={active} onEndpointSelect={selectPoint} endpoints={endpoints} routePreview={routeLines} focus={focus} />
              <div className="flex justify-end">
                <Button size="sm" variant="ghost" onClick={() => setMapOpen(false)}>Hide map</Button>
              </div>
            </div>
          )
          : <div><Button size="sm" icon={MapIcon} onClick={() => setMapOpen(true)}>Show map</Button></div>}
      </div>
    </div>
  );
}

function RouteCheckLine({ check, route }: { check: FiberRouteCheck; route: RoutePreviewResponse | null }) {
  if (check.status === "CHECKING") {
    return <p role="status" className="flex items-center gap-1.5 text-[11px] text-fg-muted"><LoaderCircle className="size-3.5 animate-spin" aria-hidden />Checking the route…</p>;
  }
  if (check.status === "READY" && route) {
    return (
      <p role="status" className="flex items-center gap-1.5 text-[11px] text-accent-green">
        <CircleCheck className="size-3.5" aria-hidden />
        Route found: {route.spanCount} {route.spanCount === 1 ? "span" : "spans"} · {formatFiberLength(route.totalMeasuredLengthM, true)}
      </p>
    );
  }
  return (
    <p role={check.status === "INVALID" ? "alert" : "status"}
      className={cx("flex items-start gap-1.5 text-[11px]", check.status === "INVALID" ? "text-accent-red" : "text-fg-muted")}>
      <TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />{check.message}
    </p>
  );
}
