import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { GeoJsonLayer } from "@deck.gl/layers";
import type { MapViewState } from "@deck.gl/core";
import { Bell, BellRing, CheckCircle2, ChevronDown, Save } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, SegmentedControl, Skeleton } from "../../components/ui/Data";
import { Select } from "../../components/ui/Form";
import { ConusMap } from "../../components/ConusMap";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { useAuth } from "../../utils/AuthContext";
import { cx } from "../../utils/cx";
import { formatDt, isCurrentNws, SPC_FILL, STALE_STATUSES, type Json, type Location } from "./geo";

const WATCHABLE = [
  "Tornado Warning", "Tornado Watch", "Severe Thunderstorm Warning", "Severe Thunderstorm Watch", "Severe Weather Statement",
  "Flash Flood Warning", "Flash Flood Watch", "Flood Warning", "Flood Watch", "Winter Storm Warning", "Winter Storm Watch",
  "Winter Weather Advisory", "Ice Storm Warning", "Ice Storm Watch", "Blizzard Warning", "Snow Squall Warning",
  "High Wind Warning", "High Wind Watch", "Extreme Wind Warning", "Hurricane Warning", "Hurricane Watch",
  "Tropical Storm Warning", "Tropical Storm Watch", "Red Flag Warning", "Fire Weather Watch", "Extreme Cold Warning",
  "Extreme Cold Watch", "Freeze Warning", "Freeze Watch", "Excessive Heat Warning", "Heat Advisory", "Special Marine Warning",
];
const DEFAULT_SITE = "LR - Campus";
const SPC_VIEW: MapViewState = { latitude: 38, longitude: -95, zoom: 3.5, pitch: 0 };
const SPC_DAYS = [{ id: "spc_day1", label: "Day 1" }, { id: "spc_day2", label: "Day 2" }, { id: "spc_day3", label: "Day 3" }] as const;
type SpcDay = (typeof SPC_DAYS)[number]["id"];
type Period = { name?: string; icon?: string; temperature?: number; temperatureUnit?: string; shortForecast?: string; detailedForecast?: string; windSpeed?: string; windDirection?: string; isDaytime?: boolean };

/** Personal watch list of NWS event types, a 7-day forecast per site, SPC Day 1–3 outlooks, and live radar. */
export function AtmosTab({ sites, geojson, feedStatus, nowMs }: { sites: Location[]; geojson: Json; feedStatus: string; nowMs: number }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const prefsQuery = useQuery({
    queryKey: ["regional-weather-prefs", user?.username],
    queryFn: () => api.get<string[]>("/regional/weather-prefs").then(r => r.data),
    enabled: !!user?.username, staleTime: 300000, refetchOnWindowFocus: false,
  });
  // Unsaved edits; null means "show what the server has".
  const [draft, setDraft] = useState<string[] | null>(null);
  const prefs = useMemo(() => draft ?? (Array.isArray(prefsQuery.data) ? prefsQuery.data : []), [draft, prefsQuery.data]);
  const save = useMutation({
    mutationFn: (next: string[]) => api.post("/regional/weather-prefs", next),
    onSuccess: (_, next) => {
      queryClient.setQueryData(["regional-weather-prefs", user?.username], next);
      setDraft(null);
      toast({ tone: "success", title: "Watch list saved" });
    },
    onError: error => toast({ tone: "danger", title: "Watch list not saved", message: getApiErrorMessage(error) }),
  });

  const events = useMemo(() => [...new Set([...WATCHABLE, ...(geojson?.nws_events || [])])].sort(), [geojson?.nws_events]);
  const watched = useMemo(() => {
    if (!prefs.length) return [];
    const matches: Json[] = [];
    for (const collection of [geojson?.nws_ar, geojson?.nws_oos]) {
      for (const feature of collection?.features || []) {
        if (matches.length >= 50) break;
        if (isCurrentNws(feature.properties, nowMs) && prefs.includes(feature.properties?.event)) matches.push(feature.properties);
      }
    }
    return matches;
  }, [geojson?.nws_ar, geojson?.nws_oos, prefs, nowMs]);

  const enableNotifications = async () => {
    if (!("Notification" in window)) {
      toast({ tone: "warning", title: "Notifications unavailable", message: "This browser does not support desktop notifications." });
      return;
    }
    const permission = await Notification.requestPermission();
    if (permission === "granted") new Notification("Atmos Weather", { body: "Browser notifications are enabled." });
    else toast({ tone: "warning", title: "Notifications blocked", message: "Allow notifications for this site in your browser settings." });
  };

  const dirty = draft !== null;
  return (
    <div className="grid gap-5">
      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(340px,.8fr)_minmax(0,1.2fr)]">
        <Panel title={<span className="inline-flex items-center gap-2"><Bell className="size-4 text-fg-muted" aria-hidden />Watch list</span>}
          description="NWS event types you want to track"
          action={<Button size="sm" variant="ghost" icon={BellRing} onClick={enableNotifications}>Browser notifications</Button>}>
          {prefsQuery.isLoading ? <Skeleton className="h-40" /> : (
            <>
              <div className="flex max-h-72 flex-wrap gap-1.5 overflow-y-auto">
                {events.map(event => {
                  const on = prefs.includes(event);
                  return (
                    <button key={event} type="button" aria-pressed={on} onClick={() => setDraft(on ? prefs.filter(item => item !== event) : [...prefs, event])}
                      className={cx("rounded-sm border px-2 py-1 text-[11px] transition-colors", on ? "border-accent-cyan/60 bg-accent-cyan/10 text-fg" : "border-line text-fg-muted hover:text-fg")}>
                      {event}
                    </button>
                  );
                })}
              </div>
              <div className="mt-4 flex items-center gap-3">
                <Button size="sm" variant="primary" icon={Save} loading={save.isPending} disabled={!dirty} onClick={() => save.mutate(prefs)}>Save watch list</Button>
                {dirty && <Button size="sm" variant="ghost" onClick={() => setDraft(null)}>Discard</Button>}
                <span className="ml-auto text-[11px] text-fg-muted">{prefs.length} selected</span>
              </div>
            </>
          )}
        </Panel>

        <Panel flush title="Watched alerts" description="Active alerts matching your watch list" action={<Badge tone={watched.length ? "warning" : "neutral"}>{watched.length}</Badge>}>
          {prefs.length === 0 ? <EmptyState icon={Bell} title="Nothing watched" description="Choose event types in the watch list to track them here." />
            : STALE_STATUSES.includes(feedStatus) ? <div className="p-5"><Notice tone="warning">NWS alert freshness is {feedStatus}; the absence of watched alerts cannot be confirmed.</Notice></div>
            : watched.length === 0 ? <EmptyState icon={CheckCircle2} title="No watched alerts" description="None of your watched event types are active in the monitored zones." />
            : (
              <ul className="max-h-96 divide-y divide-line overflow-y-auto">
                {watched.slice(0, 20).map((alert, index) => (
                  <li key={`${alert.id ?? alert.event}-${index}`} className="px-5 py-3">
                    <p className="text-[13px] font-semibold text-accent-red">{alert.event}</p>
                    <p className="mt-0.5 line-clamp-2 text-[11px] text-fg-secondary">{alert.areaDesc || "Unknown area"}</p>
                    <p className="mt-0.5 text-[11px] text-fg-muted">Issued {formatDt(alert.sent)} · expires {formatDt(alert.expires)} · event ends {formatDt(alert.ends || alert.eventEndingTime)}</p>
                  </li>
                ))}
              </ul>
            )}
        </Panel>
      </div>

      <Forecast sites={sites} />

      <div className="grid grid-cols-[minmax(0,1fr)] gap-5 2xl:grid-cols-2">
        <SpcOutlooks geojson={geojson} />
        <Panel flush title="Live radar" description="Windy.com radar centered on Little Rock">
          <iframe title="Live atmospheric radar" className="block aspect-[2/1] max-h-[560px] min-h-[320px] w-full border-0" allowFullScreen
            src="https://embed.windy.com/embed.html?type=map&location=coordinates&metricRain=in&metricTemp=F&metricWind=mph&zoom=5&overlay=radar&product=radar&level=surface&lat=34.746&lon=-92.289" />
        </Panel>
      </div>
    </div>
  );
}

function Forecast({ sites }: { sites: Location[] }) {
  const [chosen, setChosen] = useState("");
  const names = sites.map(site => site.name).filter(Boolean);
  const siteName = names.includes(chosen) ? chosen : names.includes(DEFAULT_SITE) ? DEFAULT_SITE : names[0] ?? "";
  const site = sites.find(item => item.name === siteName);
  const latitude = site?.lat;
  const longitude = site?.lon;
  const hasCoordinates = latitude != null && longitude != null;
  const valid = typeof latitude === "number" && Number.isFinite(latitude) && latitude >= -90 && latitude <= 90
    && typeof longitude === "number" && Number.isFinite(longitude) && longitude >= -180 && longitude <= 180;
  const query = useQuery({
    queryKey: ["regional-forecast", siteName, latitude, longitude],
    queryFn: () => api.get<Period[]>("/regional/forecast", { params: { lat: latitude!, lon: longitude! } }).then(r => r.data),
    enabled: !!site && valid, refetchInterval: 300000, staleTime: 240000, refetchOnWindowFocus: false,
  });
  const periods = Array.isArray(query.data) ? query.data.slice(0, 14) : [];

  return (
    <Panel title="7-day site forecast" description="National Weather Service forecast for a monitored facility"
      action={names.length > 0 && (
        <Select value={siteName} onChange={e => setChosen(e.target.value)} aria-label="Monitored facility" className="h-8 w-56 text-xs">
          {names.map(name => <option key={name} value={name}>{name}</option>)}
        </Select>
      )}>
      {!site ? <p className="text-xs text-fg-muted">No monitored locations to show. Add sites in Administration → Facilities & sites, or widen the facility filters on the Geospatial overlay.</p>
        : !hasCoordinates ? <Notice tone="warning">This facility has no saved latitude/longitude. Update it in Administration → Facilities & sites.</Notice>
        : !valid ? <Notice tone="warning">This facility has invalid coordinates. Latitude must be -90–90 and longitude -180–180.</Notice>
        : query.isLoading ? <Skeleton className="h-44" />
        : query.isError ? <Notice tone="danger">{getApiErrorMessage(query.error, "The National Weather Service forecast request failed.")}</Notice>
        : periods.length === 0 ? <Notice tone="warning">The National Weather Service returned no forecast for this location. Check the API logs for the lookup result.</Notice>
        : (
          <>
            <ol className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
              {periods.slice(0, 7).map((period, index) => (
                <li key={index} className="grid justify-items-center gap-1 rounded-sm border border-line bg-canvas/40 px-2 py-3 text-center">
                  <span className="text-[11px] font-semibold text-fg">{period.name}</span>
                  {period.icon && <img src={period.icon} alt="" className="size-11 rounded-sm" loading="lazy" />}
                  <span className={cx("font-mono text-lg font-semibold", period.isDaytime ? "text-accent-orange" : "text-accent-blue")}>{period.temperature}°{period.temperatureUnit}</span>
                  <span className="line-clamp-2 text-[11px] leading-4 text-fg-secondary">{period.shortForecast}</span>
                  <span className="text-[10px] text-fg-muted">{period.windSpeed} {period.windDirection}</span>
                </li>
              ))}
            </ol>
            <details className="group mt-4">
              <summary className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-accent-cyan select-none">
                Detailed forecast<ChevronDown className="size-3.5 transition-transform group-open:rotate-180" aria-hidden />
              </summary>
              <ul className="mt-3 grid gap-2 lg:grid-cols-2">
                {periods.map((period, index) => (
                  <li key={index} className={cx("rounded-sm border-l-2 bg-canvas/40 px-3 py-2", period.isDaytime ? "border-accent-orange" : "border-accent-blue")}>
                    <p className="text-xs font-semibold text-fg">{period.name}</p>
                    <p className="mt-0.5 text-[11px] leading-5 text-fg-secondary">{period.detailedForecast}</p>
                  </li>
                ))}
              </ul>
            </details>
          </>
        )}
    </Panel>
  );
}

function SpcOutlooks({ geojson }: { geojson: Json }) {
  const [day, setDay] = useState<SpcDay>("spc_day1");
  const outlook = geojson?.[day];
  const layers = useMemo(() => outlook?.features?.length ? [new GeoJsonLayer({
    id: `spc-outlook-${day}`, data: outlook, pickable: false, stroked: true, filled: true, lineWidthMinPixels: 1,
    getFillColor: (feature: Json) => SPC_FILL[feature.properties?.LABEL] || [0, 0, 0, 0], getLineColor: [0, 0, 0, 255],
  })] : [], [outlook, day]);
  return (
    <Panel flush title="SPC convective outlooks" description="Storm Prediction Center risk areas out to 72 hours"
      action={<SegmentedControl label="Outlook day" options={SPC_DAYS} value={day} onChange={setDay} />}>
      {!outlook?.features?.length
        ? <EmptyState icon={CheckCircle2} title="No convective risk" description="SPC expects no categorical convective risk for this period." />
        : <div className="relative aspect-[2/1] min-h-[320px] max-h-[600px] w-full"><ConusMap layers={layers} initialViewState={SPC_VIEW} style={{ position: "absolute", inset: 0 }} /></div>}
    </Panel>
  );
}
