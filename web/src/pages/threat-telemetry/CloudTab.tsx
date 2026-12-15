import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CalendarClock, CheckCircle2, ChevronDown, CloudOff, ExternalLink, RefreshCw } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice, StatusDot } from "../../components/ui/Badge";
import { EmptyState, SegmentedControl, Skeleton } from "../../components/ui/Data";
import type { Tone } from "../../components/ui/tones";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { activeIncidents, openMaintenance, useActiveCloudOutages, type Outage } from "./cloud";
import { safeUrl } from "../threat-hunting/iocs";
import { useSourceSync } from "./sync";

type M365Service = { id: string; name: string; status: "operational" | "incident" | "unknown" | string; status_label?: string; active_incidents?: { id: string; title?: string; link?: string }[] };
type M365Status = {
  feed_status?: "current" | "degraded" | string;
  services?: M365Service[];
  last_success_at?: string | null;
  last_duration_ms?: number | null;
  last_error?: string | null;
  source_url?: string;
};

const SERVICE_TONE: Record<string, Tone> = { operational: "success", incident: "alert", unknown: "neutral" };
const FEED_TONE: Record<string, Tone> = { current: "success", degraded: "warning" };

/** Microsoft 365 service health, active provider incidents, provider maintenance, and incidents resolved in the last 72 hours. */
export function CloudTab({ canSync }: { canSync: boolean }) {
  const m365 = useQuery({ queryKey: ["microsoft-365-status"], queryFn: () => api.get<M365Status>("/threat/microsoft-365-status").then(r => r.data), refetchInterval: 120000 });
  const outages = useActiveCloudOutages();
  const recent = useQuery({ queryKey: ["resolved-outages", 3], queryFn: () => api.get<Outage[]>("/threat/cloud-outages", { params: { active_only: false, days_back: 3 } }).then(r => r.data) });
  const sync = useSourceSync("/threat/sync-cloud-status", "Cloud status sync", [["outages"], ["microsoft-365-status"], ["resolved-outages"], ["outages-dash"]]);
  const [provider, setProvider] = useState("all");

  const active = useMemo(() => activeIncidents(outages.data), [outages.data]);
  const providers = useMemo(() => [...new Set(active.map(outage => outage.provider).filter((name): name is string => !!name))].sort(), [active]);
  const shown = provider === "all" || !providers.includes(provider) ? active : active.filter(outage => outage.provider === provider);
  const maintenance = useMemo(() => openMaintenance(outages.data), [outages.data]);
  const ongoing = maintenance.filter(outage => outage.maintenance_status === "in_progress");
  const planned = maintenance.filter(outage => outage.maintenance_status === "planned");
  const resolved = (recent.data ?? []).filter(outage => outage.is_resolved && !outage.is_maintenance);
  const status = m365.data;

  return (
    <div className="grid gap-5">
      <section aria-label="Cloud summary" className="flex flex-col gap-3 border-b border-line pb-4 sm:flex-row sm:items-center sm:justify-between">
        <p className="flex items-center gap-2 text-sm text-fg">
          {outages.isLoading ? "Checking provider status…" : active.length === 0
            ? <><CheckCircle2 className="size-4 text-accent-green" aria-hidden />All tracked SaaS and IaaS providers are clear.</>
            : <><CloudOff className="size-4 text-accent-orange" aria-hidden /><span><strong className="font-semibold">{active.length}</strong> active incident{active.length === 1 ? "" : "s"} across <strong className="font-semibold">{providers.length}</strong> provider{providers.length === 1 ? "" : "s"}</span></>}
        </p>
        {canSync && <Button size="sm" icon={RefreshCw} loading={sync.pending} disabled={sync.coolingDown} onClick={sync.run}>{sync.coolingDown ? "Synced" : "Sync cloud status"}</Button>}
      </section>

      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(340px,.85fr)_minmax(0,1.15fr)]">
        <Panel flush title="Microsoft 365 service health" description="Microsoft's public incident feed"
          action={status?.feed_status && <Badge tone={FEED_TONE[status.feed_status] ?? "neutral"}>Feed {status.feed_status.replace(/_/g, " ")}</Badge>}>
          {m365.isLoading ? <div className="p-5"><Skeleton className="h-56" /></div>
            : m365.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(m365.error, "Microsoft 365 status could not be loaded.")}</Notice></div>
            : (
              <>
                <ul className="divide-y divide-line">
                  {(status?.services ?? []).map(service => (
                    <li key={service.id} className="px-5 py-3">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-[13px] text-fg">{service.name}</span>
                        <StatusDot tone={SERVICE_TONE[service.status] ?? "neutral"} pulse={service.status === "incident"}>{service.status_label ?? service.status}</StatusDot>
                      </div>
                      {service.active_incidents?.map(incident => (
                        <a key={incident.id} href={incident.link} target="_blank" rel="noopener noreferrer" className="mt-1.5 block text-[11px] leading-4 text-accent-orange hover:underline">{incident.title}</a>
                      ))}
                    </li>
                  ))}
                </ul>
                <div className="grid gap-1 border-t border-line px-5 py-3 text-[11px] text-fg-muted">
                  <p>
                    Last successful poll {formatInChicago(status?.last_success_at, undefined, "never")}
                    {status?.last_duration_ms != null && ` · ${status.last_duration_ms} ms`}
                    {status?.last_error && <span className="text-accent-orange"> · Latest poll: {status.last_error}</span>}
                  </p>
                  <p>
                    Public notices only; “no active incident” does not verify tenant or end-user connectivity.{" "}
                    {status?.source_url && <a href={status.source_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-0.5 text-accent-cyan hover:underline">Microsoft status<ExternalLink className="size-3" aria-hidden /></a>}
                  </p>
                </div>
              </>
            )}
        </Panel>

        <div className="grid gap-5">
          <Panel flush title="Active provider incidents" description="SaaS and IaaS status feeds · provider maintenance is listed separately"
            action={providers.length > 1 && <SegmentedControl label="Provider" value={providers.includes(provider) ? provider : "all"} onChange={setProvider}
              options={[{ id: "all", label: "All" }, ...providers.map(name => ({ id: name, label: name }))]} />}>
            {outages.isLoading ? <div className="p-5"><Skeleton className="h-40" /></div>
              : outages.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(outages.error, "Provider incidents could not be loaded.")}</Notice></div>
              : shown.length === 0 ? <EmptyState icon={CheckCircle2} title="No active incidents" description="None of the tracked provider status feeds list an active incident." />
              : <ul className="divide-y divide-line">{shown.map(outage => <IncidentRow key={outage.id} outage={outage} />)}</ul>}
          </Panel>

          <Panel flush title="Provider maintenance" description="Ongoing and planned maintenance windows · Central time · not counted as incidents">
            {outages.isLoading ? <div className="p-5"><Skeleton className="h-24" /></div>
              : outages.isError ? null
              : maintenance.length === 0 ? <EmptyState icon={CalendarClock} title="No maintenance scheduled" description="None of the tracked provider status feeds list ongoing or planned maintenance." />
              : (
                <>
                  <MaintenanceGroup title="Ongoing" items={ongoing} />
                  <MaintenanceGroup title="Planned" items={planned} />
                </>
              )}
          </Panel>

          <details className="group rounded-sm border border-line bg-card">
            <summary className="flex cursor-pointer items-center justify-between gap-3 px-5 py-3.5 select-none">
              <span>
                <span className="block text-sm font-semibold text-fg">Resolved incidents</span>
                <span className="mt-0.5 block text-[11px] text-fg-muted">Last 72 hours{recent.data && ` · ${resolved.length}`}</span>
              </span>
              <ChevronDown className="size-4 text-fg-muted transition-transform group-open:rotate-180" aria-hidden />
            </summary>
            <div className="border-t border-line">
              {recent.isLoading ? <div className="p-5"><Skeleton className="h-24" /></div>
                : resolved.length === 0 ? <p className="px-5 py-4 text-xs text-fg-muted">No incidents resolved in the last 72 hours.</p>
                : <ul className="max-h-80 divide-y divide-line overflow-y-auto">{resolved.map(outage => <IncidentRow key={outage.id} outage={outage} resolved />)}</ul>}
            </div>
          </details>
        </div>
      </div>
    </div>
  );
}

function MaintenanceGroup({ title, items }: { title: string; items: Outage[] }) {
  if (items.length === 0) return null;
  return (
    <section aria-label={`${title} maintenance`} className="border-b border-line last:border-b-0">
      <h4 className="bg-surface-raised/60 px-5 py-1.5 text-[11px] font-semibold tracking-wide text-fg-muted uppercase">{title} · {items.length}</h4>
      <ul className="max-h-96 divide-y divide-line overflow-y-auto">{items.map(outage => <MaintenanceRow key={outage.id} outage={outage} />)}</ul>
    </section>
  );
}

const WINDOW_FORMAT: Intl.DateTimeFormatOptions = { timeZone: "America/Chicago", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short" };

function MaintenanceRow({ outage }: { outage: Outage }) {
  const link = safeUrl(outage.link);
  const ongoing = outage.maintenance_status === "in_progress";
  const windowText = outage.window_start
    ? `${formatInChicago(outage.window_start, WINDOW_FORMAT)} – ${formatInChicago(outage.window_end, WINDOW_FORMAT, "end not stated")}`
    : "Window not stated in the notice";
  return (
    <li className="px-5 py-3">
      <div className="flex items-baseline justify-between gap-3">
        <p className="text-xs"><span className="font-semibold text-fg">{outage.provider}</span>{outage.service && <span className="text-fg-secondary"> · {outage.service}</span>}</p>
        <Badge tone={ongoing ? "warning" : "info"}>{ongoing ? "In progress" : "Planned"}</Badge>
      </div>
      <p className="mt-1 text-[11px] text-fg-secondary">{windowText}</p>
      {outage.title && (link
        ? <a href={link} target="_blank" rel="noopener noreferrer" className="mt-1 block text-xs text-fg hover:underline">{outage.title}</a>
        : <p className="mt-1 text-xs text-fg">{outage.title}</p>)}
    </li>
  );
}

function IncidentRow({ outage, resolved = false }: { outage: Outage; resolved?: boolean }) {
  const link = safeUrl(outage.link);
  return (
    <li className="px-5 py-3">
      <div className="flex items-baseline justify-between gap-3">
        <p className="text-xs"><span className="font-semibold text-fg">{outage.provider}</span>{outage.service && <span className="text-fg-secondary"> · {outage.service}</span>}</p>
        <time className="shrink-0 text-[11px] text-fg-muted">{formatInChicago(outage.updated_at, undefined, "")}</time>
      </div>
      {outage.title && (link
        ? <a href={link} target="_blank" rel="noopener noreferrer" className={`mt-1 block text-xs hover:underline ${resolved ? "text-fg-secondary" : "text-accent-orange"}`}>{outage.title}</a>
        : <p className="mt-1 text-xs text-fg-secondary">{outage.title}</p>)}
      {!resolved && outage.description && <p className="mt-1 line-clamp-3 text-[11px] leading-4 text-fg-muted">{outage.description}</p>}
    </li>
  );
}
