import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, CloudLightning, X } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton } from "../../components/ui/Data";
import type { Tone } from "../../components/ui/tones";
import api from "../../utils/api";
import { cx } from "../../utils/cx";
import { formatDt, isCurrentNws, STALE_STATUSES, type Json } from "./geo";

type LogAlert = Json & { _id: string };

function severityTone(severity?: string): Tone {
  return severity === "Extreme" || severity === "Severe" || severity === "High" ? "danger" : severity === "Moderate" ? "alert" : "neutral";
}

/** Readable log of every current NWS watch, warning, and statement, with a detail panel for the selected alert. */
export function AlertsTab({ feedStatus, nowMs }: { feedStatus: string; nowMs: number }) {
  const query = useQuery({
    queryKey: ["regional-alerts-log"],
    queryFn: () => api.get<Json[]>("/regional/weather-alerts-log").then(r => r.data),
    refetchInterval: 15000, staleTime: 60000, refetchOnWindowFocus: false,
  });
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const alerts: LogAlert[] = useMemo(() => (query.data ?? [])
    .map((alert, index) => ({ ...alert, _id: String(alert["Alert ID"] || alert.id || [alert.Event, alert["Affected Area"], alert.Effective, alert.Headline, index].join("|")) }))
    .filter(alert => isCurrentNws({ expires: alert.Expires, effective: alert.Effective, messageType: alert["Message Type"] }, nowMs)), [query.data, nowMs]);
  const selected = alerts.find(alert => alert._id === selectedId) ?? null;
  const unverified = STALE_STATUSES.includes(feedStatus);

  const list = query.isLoading ? <div className="p-5"><Skeleton className="h-72" /></div>
    : query.isError ? <div className="p-5"><Notice tone="danger">The weather-alert log could not be loaded. A no-alert state cannot be confirmed.</Notice></div>
    : unverified && alerts.length === 0 ? <div className="p-5"><Notice tone="warning">NWS alert freshness is {feedStatus}; the absence of alerts cannot be confirmed.</Notice></div>
    : alerts.length === 0 ? <EmptyState icon={CheckCircle2} title="No active alerts" description="No NWS watches, warnings, or statements are active for Arkansas and the border strip." />
    : (
      <ul className="max-h-[640px] divide-y divide-line overflow-y-auto">
        {alerts.map(alert => {
          const active = alert._id === selectedId;
          return (
            <li key={alert._id}>
              <button type="button" aria-pressed={active} onClick={() => setSelectedId(active ? null : alert._id)}
                className={cx("w-full px-5 py-3 text-left transition-colors hover:bg-surface-raised/60", active && "bg-surface-raised")}>
                <span className="flex items-center gap-2">
                  <span className="text-[13px] font-semibold text-fg">{alert.Event}</span>
                  <Badge tone={severityTone(alert.Severity)}>{alert.Severity || "Unknown"}</Badge>
                  <span className="ml-auto shrink-0 text-[11px] text-fg-muted">Expires {formatDt(alert.Expires)}</span>
                </span>
                <span className="mt-1 line-clamp-1 block text-[11px] text-fg-secondary">{alert["Affected Area"] || "—"}</span>
                {alert.Headline && <span className="mt-0.5 line-clamp-1 block text-[11px] text-fg-muted">{alert.Headline}</span>}
              </button>
            </li>
          );
        })}
      </ul>
    );

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1.1fr)_minmax(380px,.9fr)]">
      <div className="grid gap-3">
        {unverified && alerts.length > 0 && <Notice tone="warning">NWS alert freshness is {feedStatus}; this list may be incomplete.</Notice>}
        <Panel flush title="Active weather alerts" description="NWS watches, warnings, and statements · refreshes every 15 seconds" action={<Badge tone={alerts.length ? "warning" : "success"}>{alerts.length}</Badge>}>
          {list}
        </Panel>
      </div>
      <div className="xl:sticky xl:top-4">
        <Panel>
          {selected ? <AlertDetail alert={selected} onClose={() => setSelectedId(null)} />
            : <EmptyState icon={CloudLightning} title="Select an alert" description="Its timing, affected area, description, and instructions appear here." />}
        </Panel>
      </div>
    </div>
  );
}

function AlertDetail({ alert, onClose }: { alert: LogAlert; onClose: () => void }) {
  const instructions = alert.Instructions && alert.Instructions !== "No explicit instructions provided." ? alert.Instructions : null;
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <h3 className="text-base font-semibold text-accent-red">{alert.Event}</h3>
          <p className="mt-1 text-[11px] text-fg-secondary">{alert["Affected Area"]}</p>
        </div>
        <Button size="icon-sm" variant="ghost" icon={X} aria-label="Close alert" onClick={onClose} />
      </div>
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 border-y border-line py-3 text-xs">
        {[
          ["Message", alert["Message Type"] || "Alert"], ["Severity · certainty", `${alert.Severity || "—"} · ${alert.Certainty || "—"}`],
          ["Issued", formatDt(alert.Sent)], ["Effective", formatDt(alert.Effective)],
          ["Expires", formatDt(alert.Expires)], ["Expected event end", formatDt(alert["Expected End"])],
        ].map(([label, value]) => (
          <div key={label}><dt className="text-[10px] tracking-wide text-fg-muted uppercase">{label}</dt><dd className="mt-0.5 text-fg">{value}</dd></div>
        ))}
      </dl>
      <section>
        <h4 className="mb-1.5 text-[10px] font-semibold tracking-[.12em] text-fg-muted uppercase">NWS description</h4>
        <p className="max-h-80 overflow-y-auto text-xs leading-6 whitespace-pre-wrap text-fg-secondary">{alert.Description || "No detailed description provided by NWS."}</p>
      </section>
      {instructions && (
        <section className="rounded-sm border border-accent-red/40 bg-accent-red/8 p-3">
          <h4 className="mb-1 text-[10px] font-semibold tracking-[.12em] text-accent-red uppercase">Instructions</h4>
          <p className="text-xs leading-5 whitespace-pre-wrap text-fg">{instructions}</p>
        </section>
      )}
    </div>
  );
}
