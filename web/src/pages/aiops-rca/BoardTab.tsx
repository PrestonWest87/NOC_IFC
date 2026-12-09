import { useMemo, useState } from "react";
import type { MapViewState, PickingInfo } from "@deck.gl/core";
import "maplibre-gl/dist/maplibre-gl.css";
import { Activity, CheckCircle2, Clock, CloudRain, Radio, Send, TriangleAlert, Wrench } from "lucide-react";
import { MapContainer } from "../../components/MapContainer";
import { ConusMap } from "../../components/ConusMap";
import { Panel } from "../../components/ui/PageShell";
import { Notice } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { useRadarLayer } from "../regional-grid/geo";
import { EmptyState, Skeleton, Stat } from "../../components/ui/Data";
import { getApiErrorMessage } from "../../utils/api";
import { formatTimeInChicago } from "../../utils/timezone";
import { IncidentCard } from "./IncidentCard";
import { SiteDialog } from "./SiteDialog";
import { SITE_STATUS, SITE_STATUS_ORDER, siteHoverLines, siteLayers, type SitePoint } from "./siteMap";
import type { RcaData } from "./useRcaData";

const INITIAL_VIEW: MapViewState = { latitude: 34.8, longitude: -92.2, zoom: 6, pitch: 0 };

/** Live board: fleet events, summary figures, the site map with the event log, and the incident list. */
export function BoardTab({ data, permissions, canAnalyze }: {
  data: RcaData; canAnalyze: boolean;
  permissions: { dispatch: boolean; acknowledge: boolean; maintain: boolean };
}) {
  const [managing, setManaging] = useState<string | null>(null);
  const [hover, setHover] = useState<{ x: number; y: number; lines: string[] } | null>(null);
  const [radar, setRadar] = useState(false);
  const radarLayer = useRadarLayer(radar);
  // Radar is drawn first so sites stay on top.
  const layers = useMemo(() => [...(radarLayer ? [radarLayer] : []), ...siteLayers(data.sites)], [data.sites, radarLayer]);
  const site = managing ? data.sites.find(entry => entry.name === managing) : undefined;
  const fleet = data.analysis.data?.fleet_outages ?? [];

  const down = data.sites.filter(entry => entry.alert_count > 0);
  const count = (status: keyof typeof SITE_STATUS) => down.filter(entry => entry.status === status).length;
  const figures = [
    { label: "Sites down", value: down.length, tone: down.length ? "danger" : "success", icon: TriangleAlert },
    { label: "Unresolved alerts", value: down.reduce((sum, entry) => sum + entry.alert_count, 0), tone: "neutral", icon: Activity },
    { label: "Needs dispatch", value: count("needsDispatch") + count("actionRequired"), tone: "warning", icon: Radio },
    { label: "Investigating", value: count("investigating"), tone: "warning", icon: Clock },
    { label: "Tickets dispatched", value: count("dispatched"), tone: "violet", icon: Send },
    { label: "Under maintenance", value: data.sites.filter(entry => entry.under_maintenance).length, tone: "info", icon: Wrench },
  ] as const;

  const onHover = (info: PickingInfo<SitePoint>) =>
    setHover(info.object && info.layer?.id === "sites" ? { x: info.x, y: info.y, lines: siteHoverLines(info.object) } : null);

  return (
    <div className="grid gap-5">
      {fleet.map(event => (
        <Notice key={event.provider} tone="danger">
          <strong className="font-semibold">Fleet event: {event.provider} carrier outage</strong> affecting {event.affected_sites.length} tracked sites.
          Individual root causes at those sites are overridden by the fleet event.
        </Notice>
      ))}
      {data.board.isError && <Notice tone="danger">{getApiErrorMessage(data.board.error, "The board could not be loaded.")}</Notice>}

      <section aria-label="Board summary" className="grid grid-cols-2 gap-px border border-line bg-line sm:grid-cols-3 2xl:grid-cols-6">
        {figures.map(figure => (
          <div key={figure.label} className="flex items-center justify-between gap-3 bg-card px-5 py-4">
            <Stat label={figure.label} value={data.board.isPending ? "—" : String(figure.value).padStart(2, "0")}
              tone={figure.value === 0 ? "neutral" : figure.tone} />
            <figure.icon className="size-5 shrink-0 text-fg-muted" strokeWidth={1.6} aria-hidden />
          </div>
        ))}
      </section>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px] 3xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="relative min-w-0">
          <MapContainer height="clamp(560px, calc(100dvh - 300px), 1000px)">
            <ConusMap layers={layers} initialViewState={INITIAL_VIEW} onHover={onHover}
              onClick={(info: PickingInfo<SitePoint>) => { if (info.object && info.layer?.id === "sites") setManaging(info.object.name); }}
              getCursor={({ isDragging, isHovering }) => isDragging ? "grabbing" : isHovering ? "pointer" : "grab"} />
            <Button size="sm" icon={CloudRain} aria-pressed={radar} onClick={() => setRadar(value => !value)}
              className="absolute top-2 left-2 z-20 shadow-md">{radar ? "Hide radar" : "Show radar"}</Button>
            {hover && (
              <div className="pointer-events-none absolute z-30 grid max-w-72 gap-0.5 rounded-sm border border-line bg-card px-3 py-2 text-[11px] text-fg-secondary shadow-lg"
                style={{ left: hover.x + 12, top: hover.y - 8 }}>
                {hover.lines.map((line, index) => <span key={line} className={index === 0 ? "font-semibold text-fg" : undefined}>{line}</span>)}
              </div>
            )}
            <div role="group" aria-label="Site status legend"
              className="absolute bottom-3 left-3 z-20 flex max-w-[calc(100%-1.5rem)] flex-wrap gap-x-3 gap-y-1 rounded-sm border border-line bg-card/95 px-3 py-2 text-[11px] text-fg-secondary shadow-md">
              {SITE_STATUS_ORDER.map(status => (
                <span key={status} className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <span className="size-2.5 rounded-full border border-white/70" style={{ background: SITE_STATUS[status].swatch }} aria-hidden />
                  {SITE_STATUS[status].label}
                </span>
              ))}
              <span className="inline-flex items-center gap-1.5 whitespace-nowrap"><span className="size-2.5 rounded-full border-2 border-accent-blue" aria-hidden />Maintenance</span>
              <span className="inline-flex items-center gap-1.5 whitespace-nowrap" title="Markers joined to a shared point have identical coordinates.">
                <span className="h-px w-3 bg-fg-muted" aria-hidden />Co-located
              </span>
            </div>
          </MapContainer>
        </div>

        <Panel flush title={<span className="inline-flex items-center gap-2"><Clock className="size-4 text-fg-muted" aria-hidden />Event log</span>} description="Newest first">
          {data.board.isPending ? <div className="grid gap-2 p-5">{[0, 1, 2, 3].map(index => <Skeleton key={index} className="h-8" />)}</div>
            : data.events.length === 0 ? <EmptyState icon={Clock} title="No events recorded" />
            : (
              <ol className="max-h-[clamp(500px,calc(100dvh-360px),940px)] divide-y divide-line overflow-y-auto">
                {data.events.map(event => (
                  <li key={event.id} className="px-5 py-2.5 text-xs leading-5">
                    <time className="mr-2 font-mono text-[11px] font-semibold text-accent-cyan tabular-nums">{event.timestamp ? formatTimeInChicago(event.timestamp) : "—"}</time>
                    <span className="text-fg-secondary">{(event.message ?? "").replace(/[^\x20-\x7E]/g, "").trim()}</span>
                  </li>
                ))}
              </ol>
            )}
        </Panel>
      </div>

      <section aria-labelledby="rca-incidents" className="grid gap-3">
        <div className="flex items-baseline justify-between gap-3">
          <h2 id="rca-incidents" className="text-sm font-semibold text-fg">Incidents</h2>
          <span className="text-[11px] text-fg-muted">{canAnalyze ? "Highest priority first · analysis refreshes every 60 s while live" : "Root-cause analysis needs Action: Run RCA Analysis"}</span>
        </div>
        {data.board.isPending ? <Skeleton className="h-40" />
          : data.incidents.length === 0
            ? <Panel><EmptyState icon={CheckCircle2} title="Grid operational" description="No unresolved alerts at the sites you can see." /></Panel>
            : data.incidents.map(name => (
              <IncidentCard key={name} name={name} site={data.sites.find(entry => entry.name === name)} data={data}
                permissions={permissions} canAnalyze={canAnalyze} onManage={() => setManaging(name)} />
            ))}
      </section>

      {site && <SiteDialog key={site.name} site={site} data={data} permissions={permissions} onClose={() => setManaging(null)} />}
    </div>
  );
}
