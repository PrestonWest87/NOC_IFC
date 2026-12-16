import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { PolygonLayer, ScatterplotLayer } from "@deck.gl/layers";
import type { PickingInfo } from "@deck.gl/core";
import { MapPin, RefreshCw } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import { Select } from "../../components/ui/Form";
import type { Tone } from "../../components/ui/tones";
import { MapContainer } from "../../components/MapContainer";
import { Popup } from "@vis.gl/react-maplibre";
import { ConusMap } from "../../components/ConusMap";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { cx } from "../../utils/cx";
import { useSourceSync } from "./sync";

type Crime = { id: number; category?: string; raw_title?: string; timestamp?: string; distance_miles?: number | null; severity?: string; lat?: number | null; lon?: number | null };
type Kind = "violent" | "property" | "disorder" | "other";
type RGBA = [number, number, number, number];

const HQ: [number, number] = [-92.3235, 34.6755];
const CAMPUS: [number, number][] = [
  [-92.325885, 34.678235], [-92.326196, 34.675942], [-92.324565, 34.675888], [-92.324636, 34.674884],
  [-92.32406120583306, 34.67474187702983], [-92.3238084241607, 34.67452124894587], [-92.32373734260989, 34.674349128685705],
  [-92.32376809344501, 34.673623615079805], [-92.32351586802497, 34.67332173763069], [-92.3220985004393, 34.67324489899573],
  [-92.32198879648926, 34.673705411555176], [-92.32118128553886, 34.673676198116304], [-92.32110794479303, 34.67493955311931],
  [-92.32189171929349, 34.67527638012709], [-92.32180319236035, 34.67672422178229], [-92.3216835943636, 34.678465279952555],
  [-92.32589779219425, 34.67833455896807], [-92.325885, 34.678235],
];
const RADII = [1, 3, 5, 10];
const MAP_HEIGHT = "clamp(520px, calc(100dvh - 320px), 900px)";
/** Zoom that fits each geofence radius. */
const ZOOM: Record<number, number> = { 1: 13.5, 3: 12, 5: 11.3, 10: 10.3 };
const METERS_PER_MILE = 1609.34;
const timestamp = (crime: Crime) => Date.parse(crime.timestamp ?? "") || 0;

/** Category groups; map colors approximate the theme accents (deck.gl needs RGB values, not CSS variables). */
const KINDS: Record<Kind, { label: string; tone: Tone; color: RGBA; dot: string }> = {
  violent: { label: "Violent", tone: "danger", color: [223, 116, 120, 220], dot: "bg-accent-red" },
  property: { label: "Property", tone: "alert", color: [224, 143, 95, 220], dot: "bg-accent-orange" },
  disorder: { label: "Disorder", tone: "warning", color: [215, 168, 102, 220], dot: "bg-accent-yellow" },
  other: { label: "Other", tone: "info", color: [131, 169, 202, 220], dot: "bg-accent-blue" },
};

function kindOf(category = ""): Kind {
  const value = category.toLowerCase();
  if (/violent|assault|weapon/.test(value)) return "violent";
  if (/theft|burglary|property/.test(value)) return "property";
  if (/trespass|disturbance|narcotic/.test(value)) return "disorder";
  return "other";
}

/** LRPD incidents within a geofence of HQ over the last 7 days: map and newest-first list. */
export function CrimeTab({ canSync }: { canSync: boolean }) {
  const [radius, setRadius] = useState(1);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const query = useQuery({
    queryKey: ["crimes", radius],
    queryFn: () => api.get<Crime[]>("/threat/crime-incidents", { params: { hours_back: 168, max_distance: radius } }).then(r => r.data),
    refetchInterval: 180000,
  });
  const sync = useSourceSync("/threat/fetch-crime-data", "Crime data refresh", [["crimes"]]);

  const crimes = useMemo(() => [...(query.data ?? [])].sort((a, b) =>
    timestamp(b) - timestamp(a) || (a.distance_miles ?? Infinity) - (b.distance_miles ?? Infinity)), [query.data]);
  const selected = crimes.find(crime => crime.id === selectedId) ?? null;
  const focus = selected?.lat != null && selected.lon != null
    ? { longitude: selected.lon, latitude: selected.lat, zoom: Math.max(ZOOM[radius], 13) }
    : { longitude: HQ[0], latitude: HQ[1], zoom: ZOOM[radius] };

  const layers = useMemo(() => {
    const plotted = crimes.filter(crime => crime.lat != null && crime.lon != null);
    return [
      new ScatterplotLayer({ id: "hq-radius", data: [HQ], getPosition: d => d, getRadius: radius * METERS_PER_MILE, getFillColor: [115, 189, 179, 14], getLineColor: [115, 189, 179, 90], stroked: true, lineWidthMinPixels: 1 }),
      new PolygonLayer({ id: "campus-boundary", data: [CAMPUS], getPolygon: d => d, getFillColor: [132, 185, 148, 30], getLineColor: [132, 185, 148, 200], lineWidthMinPixels: 2 }),
      new ScatterplotLayer({ id: "hq-marker", data: [HQ], getPosition: d => d, getRadius: 60, radiusMinPixels: 5, radiusMaxPixels: 10, getFillColor: [115, 189, 179, 230], getLineColor: [255, 255, 255, 255], stroked: true, lineWidthMinPixels: 2 }),
      new ScatterplotLayer<Crime>({
        id: "crime-scatter", data: plotted, pickable: true, autoHighlight: true,
        getPosition: crime => [crime.lon!, crime.lat!], getFillColor: crime => KINDS[kindOf(crime.category)].color,
        getRadius: 35, radiusMinPixels: 4,
        updateTriggers: { getFillColor: plotted.length },
      }),
      ...(selected?.lat != null && selected.lon != null ? [new ScatterplotLayer({
        id: "crime-selected", data: [[selected.lon, selected.lat]], getPosition: d => d as [number, number], getRadius: 55, radiusMinPixels: 9,
        getFillColor: [0, 0, 0, 0], getLineColor: [255, 255, 255, 255], stroked: true, lineWidthMinPixels: 3,
      })] : []),
    ];
  }, [crimes, radius, selected]);

  const tooltip = ({ object, layer }: PickingInfo) => {
    if (layer?.id !== "crime-scatter" || !object) return null;
    const crime = object as Crime;
    return {
      text: [crime.raw_title || "Incident", crime.category, crime.distance_miles != null ? `${crime.distance_miles.toFixed(1)} mi from HQ` : "", formatInChicago(crime.timestamp, undefined, "")].filter(Boolean).join("\n"),
      style: { background: "var(--bg-card)", color: "var(--text-primary)", fontSize: "12px", border: "1px solid var(--border-primary)", borderRadius: "4px", padding: "8px", whiteSpace: "pre-line" },
    };
  };

  return (
    <div className="grid gap-5">
      <section aria-label="Perimeter filters" className="flex flex-col gap-3 border-b border-line pb-4 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-fg">
          {query.isLoading ? "Loading incidents…" : <><strong className="font-semibold">{crimes.length}</strong> incident{crimes.length === 1 ? "" : "s"} within {radius} mi of HQ · last 7 days</>}
        </p>
        <div className="flex items-center gap-2">
          <Select value={radius} onChange={e => { setRadius(Number(e.target.value)); setSelectedId(null); }} aria-label="Geofence radius" className="h-8 w-32 text-xs">
            {RADII.map(miles => <option key={miles} value={miles}>{miles} mile{miles > 1 ? "s" : ""}</option>)}
          </Select>
          {canSync && <Button size="sm" icon={RefreshCw} loading={sync.pending} onClick={sync.run} tooltip="Fetch the latest incidents from the Little Rock Police Department (LRPD)">Refresh crime data</Button>}
        </div>
      </section>

      {query.isError && <Notice tone="danger">{getApiErrorMessage(query.error, "Crime incidents could not be loaded.")}</Notice>}

      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(340px,.75fr)]">
        <div className="grid gap-2">
          <MapContainer height={MAP_HEIGHT} weather>
            <ConusMap layers={layers} initialViewState={{ ...focus, pitch: 0 }} focus={focus} getTooltip={tooltip}
              onClick={({ object, layer }) => { if (layer?.id === "crime-scatter" && object) setSelectedId((object as Crime).id); }}>
              {selected?.lat != null && selected.lon != null && (
                <Popup longitude={selected.lon} latitude={selected.lat} anchor="bottom" offset={14} closeOnClick={false} onClose={() => setSelectedId(null)} maxWidth="280px">
                  <div className="grid gap-1 text-xs">
                    <Badge tone={KINDS[kindOf(selected.category)].tone} className="justify-self-start">{selected.category || KINDS[kindOf(selected.category)].label}</Badge>
                    {selected.raw_title && <p className="font-medium text-fg">{selected.raw_title}</p>}
                    <p className="text-fg-secondary">{formatInChicago(selected.timestamp, undefined, "Time unknown")}</p>
                    {selected.distance_miles != null && <p className="text-fg-secondary">{selected.distance_miles.toFixed(1)} mi from HQ</p>}
                  </div>
                </Popup>
              )}
            </ConusMap>
          </MapContainer>
          <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-fg-secondary" aria-label="Map legend">
            {Object.values(KINDS).map(kind => <li key={kind.label} className="flex items-center gap-1.5"><span className={cx("size-2 rounded-full", kind.dot)} aria-hidden />{kind.label}</li>)}
            <li className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-accent-cyan" aria-hidden />HQ and geofence</li>
          </ul>
        </div>

        <div className="min-h-0" style={{ height: MAP_HEIGHT }}>
          <Panel flush className="flex h-full flex-col [&>div:last-child]:flex [&>div:last-child]:min-h-0 [&>div:last-child]:flex-1 [&>div:last-child]:flex-col" title="Incidents near HQ" description="Newest first · select to locate">
            {query.isLoading ? <div className="min-h-0 flex-1 p-5"><Skeleton className="h-full" /></div>
              : crimes.length === 0 ? <div className="grid min-h-0 flex-1 place-content-center"><EmptyState icon={MapPin} title="No incidents" description={`Nothing logged within ${radius} mile${radius > 1 ? "s" : ""} of HQ in the last 7 days.`} /></div>
              : (
                <ul className="min-h-0 flex-1 divide-y divide-line overflow-y-auto">
                  {crimes.map(crime => {
                    const kind = KINDS[kindOf(crime.category)];
                    const active = crime.id === selectedId;
                    return (
                      <li key={crime.id}>
                        <button type="button" aria-pressed={active} onClick={() => setSelectedId(active ? null : crime.id)}
                          className={cx("w-full px-5 py-3 text-left transition-colors hover:bg-surface-raised/60", active && "bg-surface-raised")}>
                          <span className="flex items-center gap-2">
                            <Badge tone={kind.tone}>{crime.category || kind.label}</Badge>
                            <span className="font-mono text-[11px] text-fg-secondary">{crime.distance_miles != null ? `${crime.distance_miles.toFixed(1)} mi` : "—"}</span>
                            {crime.severity && <span className="ml-auto text-[11px] text-fg-muted">{crime.severity}</span>}
                          </span>
                          <span className="mt-1.5 line-clamp-2 block text-xs text-fg">{crime.raw_title}</span>
                          <span className="mt-0.5 block text-[11px] text-fg-muted">{formatInChicago(crime.timestamp)}{crime.lat == null && " · no coordinates"}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
