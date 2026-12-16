import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Brain, DatabaseZap, RefreshCw } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Stat, Table, Td, Th } from "../../components/ui/Data";
import type { Tone } from "../../components/ui/tones";
import { MarkdownContent } from "../../components/MarkdownContent";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { AI_OFF, useIntegrations } from "../../hooks/useSystemStatus";
import { AiOffState } from "../../components/AiOffState";

type SiemEvent = { id?: number | string; timestamp?: string; index_name?: string; severity?: string; message?: string; source_ip?: string; event_category?: string };
type EventsPage = { items?: SiemEvent[]; total?: number; page?: number; page_size?: number; hours_back?: number };

const TRIAGE_LIMIT = 50;

function severityTone(severity = ""): Tone {
  const value = severity.toUpperCase();
  if (value === "CRITICAL") return "danger";
  if (value === "HIGH" || value === "ERROR") return "alert";
  if (value === "MEDIUM" || value === "WARN" || value === "WARNING") return "warning";
  if (value === "LOW" || value === "INFO") return "info";
  return "neutral";
}

/** High-severity Elastic events cached locally over the last 24 hours, with cache sync and AI triage. */
export function SiemTab({ canSync, canTriage }: { canSync: boolean; canTriage: boolean }) {
  const { ai } = useIntegrations();
  const queryClient = useQueryClient();
  const [triage, setTriage] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["elastic-events"],
    queryFn: () => api.get<EventsPage>("/hunting/elastic-events", { params: { hours_back: 24, page: 1, page_size: 100 } }).then(r => r.data),
    refetchInterval: 120000, retry: 1,
  });
  const events = useMemo(() => query.data?.items ?? [], [query.data]);
  const elastic = useQuery({ queryKey: ["elastic-status"], queryFn: () => api.get<{ configured: boolean }>("/hunting/elastic-status").then(r => r.data) });
  const notConfigured = elastic.data?.configured === false;

  const sync = useMutation({
    mutationFn: () => api.post<{ result?: { imported?: number } }>("/hunting/sync-elastic-cache", null, { params: { hours_back: 24 } }).then(r => r.data),
    onSuccess: data => {
      queryClient.invalidateQueries({ queryKey: ["elastic-events"] });
      toast({ tone: "success", title: "Elastic cache synced", message: data.result?.imported != null ? `${data.result.imported} events imported` : undefined });
    },
    onError: error => toast({ tone: "danger", title: "Elastic sync failed", message: getApiErrorMessage(error, "Elastic cache sync failed.") }),
  });
  const runTriage = useMutation({
    mutationFn: () => api.post<{ summary?: string }>("/hunting/generate-siem-triage", { events: events.slice(0, TRIAGE_LIMIT) }).then(r => r.data),
    onSuccess: data => setTriage(data.summary || "No summary was generated."),
    onError: error => toast({ tone: "danger", title: "AI triage failed", message: getApiErrorMessage(error, "No summary was generated.") }),
  });

  const stats = useMemo(() => {
    const severe = events.filter(event => ["CRITICAL", "HIGH"].includes((event.severity || "").toUpperCase())).length;
    return { ips: new Set(events.map(event => event.source_ip).filter(Boolean)).size, severe, density: events.length ? Math.round((severe / events.length) * 100) : 0 };
  }, [events]);

  return (
    <div className="grid gap-5">
      <section aria-label="SIEM summary" className="flex flex-col gap-4 border-b border-line pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap gap-x-8 gap-y-3 sm:gap-0 sm:divide-x sm:divide-line">
          <Stat className="sm:pr-5" label="Local events · 24h" value={query.isLoading ? "—" : query.data?.total ?? events.length} />
          <Stat className="sm:px-5" label="Unique source IPs" value={query.isLoading ? "—" : stats.ips} />
          <Stat className="sm:pl-5" label="Critical / high share" value={query.isLoading ? "—" : `${stats.density}%`} tone={stats.severe ? "danger" : "neutral"} />
        </div>
        <div className="flex gap-2">
          {canTriage && <Button size="sm" icon={Brain} loading={runTriage.isPending} disabled={events.length === 0 || !ai} title={ai ? undefined : AI_OFF} onClick={() => runTriage.mutate()}>AI triage</Button>}
          {canSync && <Button size="sm" icon={RefreshCw} loading={sync.isPending} disabled={notConfigured} title={notConfigured ? "Elasticsearch is not set up." : undefined} onClick={() => sync.mutate()}>Sync from Elastic</Button>}
        </div>
      </section>

      {canTriage && !ai && !triage && <AiOffState inline />}
      {triage && (
        <Panel title={<span className="inline-flex items-center gap-2"><Brain className="size-4 text-accent-cyan" aria-hidden />SIEM triage summary</span>}
          description={`AI summary of the ${Math.min(events.length, TRIAGE_LIMIT)} most recent events`}>
          <div className="max-w-[1000px] text-[13px] leading-6 text-fg-secondary [&_h2]:text-fg [&_h3]:text-fg [&_strong]:text-fg"><MarkdownContent content={triage} /></div>
        </Panel>
      )}

      <Panel flush title="High-severity events" description={query.dataUpdatedAt ? `Local cache · refreshed ${formatInChicago(new Date(query.dataUpdatedAt).toISOString())}` : "Local cache"}
        action={query.data && <Badge>{events.length}{query.data.total && query.data.total > events.length ? ` of ${query.data.total}` : ""}</Badge>}>
        {query.isLoading ? <div className="p-5"><Skeleton className="h-72" /></div>
          : query.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(query.error, "Elastic events could not be loaded.")}</Notice></div>
          : events.length === 0 && notConfigured ? <EmptyState icon={DatabaseZap} title="Elasticsearch is not set up" description="No Elasticsearch server address is configured, so there are no SIEM events to show or sync." />
          : events.length === 0 ? <EmptyState icon={Activity} title="No events in the last 24 hours" description={canSync ? "Sync from Elastic to refresh the local cache, or check that the Elastic worker job is running." : "Check that the Elastic worker job is running."} />
          : (
            <div className="max-h-[620px] overflow-y-auto">
              <Table minWidth={760} compact>
                <thead className="sticky top-0 z-10 bg-card"><tr><Th>Time</Th><Th>Severity</Th><Th>Category</Th><Th>Source IP</Th><Th>Message</Th></tr></thead>
                <tbody>
                  {events.map((event, index) => (
                    <tr key={event.id ?? index}>
                      <Td className="whitespace-nowrap">{formatInChicago(event.timestamp, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" })}</Td>
                      <Td><Badge tone={severityTone(event.severity)}>{event.severity || "Unknown"}</Badge></Td>
                      <Td>{event.event_category || "—"}</Td>
                      <Td className="font-mono text-[11px] text-fg">{event.source_ip || "—"}</Td>
                      <Td className="max-w-[420px] truncate" title={event.message}>{event.message || "—"}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </div>
          )}
      </Panel>
    </div>
  );
}
