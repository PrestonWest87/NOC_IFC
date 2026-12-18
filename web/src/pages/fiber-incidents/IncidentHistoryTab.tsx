import { useInfiniteQuery } from "@tanstack/react-query";
import { Archive, Sparkles } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/Data";
import { Panel } from "../../components/ui/PageShell";
import { formatInChicago } from "../../utils/timezone";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { FiberIncident } from "./fiberIncidents";

export function IncidentHistoryTab({ onDetails, onBrief }: {
  onDetails: (incidentId: number) => void;
  onBrief: (incident: FiberIncident) => void;
}) {
  const history = useInfiniteQuery({
    queryKey: ["fiber-incidents", "history"],
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam }) => api.get<FiberIncident[]>("/fiber-incidents/history", {
      params: { beforeId: pageParam, limit: 100 },
    }).then(response => response.data),
    getNextPageParam: page => page.length === 100 ? page[page.length - 1]?.id : undefined,
    refetchOnWindowFocus: false,
  });
  const incidents = history.data?.pages.flat() ?? [];

  return (
    <Panel title="Incident history" description="Closed fiber incidents and their saved routes, crew snapshots, and close-out records.">
      {history.isLoading ? <p className="py-4 text-xs text-fg-muted" role="status">Loading incident history…</p>
        : history.error ? <p className="py-4 text-xs text-accent-red" role="alert">{getApiErrorMessage(history.error, "Incident history could not be loaded.")}</p>
          : incidents.length === 0 ? <EmptyState icon={Archive} title="No closed fiber incidents" description="Closed incidents will appear here." />
            : <>
                <div className="divide-y divide-line">
                  {incidents.map(incident => (
                    <article key={incident.id} className="grid gap-2 py-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center">
                      <div className="min-w-0">
                        <h2 className="truncate text-xs font-semibold text-fg">{incident.aLocation} → {incident.zLocation}</h2>
                        <p className="text-[10px] text-fg-muted">Incident {incident.id} · closed {formatInChicago(incident.closedAtUtc)}</p>
                        {incident.closureReason && <p className="mt-1 line-clamp-2 text-[11px] text-fg-secondary">{incident.closureReason}</p>}
                      </div>
                      <div className="flex justify-end gap-2">
                        <Button size="sm" variant="ghost" icon={Sparkles} onClick={() => onBrief(incident)}>AI brief</Button>
                        <Button size="sm" onClick={() => onDetails(incident.id)}>Open archive</Button>
                      </div>
                    </article>
                  ))}
                </div>
                {history.hasNextPage && <div className="mt-3 flex justify-center"><Button size="sm" loading={history.isFetchingNextPage} onClick={() => void history.fetchNextPage()}>Load older incidents</Button></div>}
              </>}
    </Panel>
  );
}
