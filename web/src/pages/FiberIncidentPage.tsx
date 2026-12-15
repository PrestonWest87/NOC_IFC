import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Cable, Plus } from "lucide-react";
import { AddIncidentDialog } from "./fiber-incidents/AddIncidentDialog";
import { CloseIncidentDialog } from "./fiber-incidents/CloseIncidentDialog";
import { FiberNetworkMap } from "./fiber-incidents/FiberNetworkMap";
import { IncidentHistoryTab } from "./fiber-incidents/IncidentHistoryTab";
import { IncidentDetailDialog } from "./fiber-incidents/IncidentDetailDialog";
import type { FiberIncidentBoardIncident, FiberIncidentBoardResponse } from "./fiber-incidents/fiberIncidents";
import { Button } from "../components/ui/Button";
import { EmptyState, Stat } from "../components/ui/Data";
import { PageShell, Panel, type PageTab } from "../components/ui/PageShell";
import { useTabParam } from "../hooks/useTabParam";
import { formatInChicago } from "../utils/timezone";
import { hasActionPermission } from "../utils/permissions";
import { useAuth } from "../utils/AuthContext";
import { getApiErrorMessage } from "../utils/api";
import api from "../utils/api";

const TABS: readonly PageTab<"active" | "history">[] = [
  { id: "active", label: "Active Incidents" },
  { id: "history", label: "Incident History" },
];
const EMPTY_INCIDENTS: FiberIncidentBoardIncident[] = [];

export function FiberIncidentPage() {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(TABS);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);
  const [detailIncidentId, setDetailIncidentId] = useState<number | null>(null);
  const [closingIncident, setClosingIncident] = useState<FiberIncidentBoardIncident | null>(null);
  const queryClient = useQueryClient();
  const canCreate = hasActionPermission(user, "Action: Create Fiber Incidents");
  const canClose = hasActionPermission(user, "Action: Close Fiber Incidents");
  const board = useQuery({
    queryKey: ["fiber-incidents", "active-board"],
    queryFn: () => api.get<FiberIncidentBoardResponse>("/fiber-incidents/active-board").then(response => response.data),
    refetchInterval: 3_000,
    staleTime: 1_000,
    refetchOnWindowFocus: false,
  });
  const incidents = board.data?.incidents ?? EMPTY_INCIDENTS;
  const incidentsRef = useRef(incidents);
  const selectedId = incidents.some(item => item.incident.id === selectedIncidentId)
    ? selectedIncidentId
    : incidents[0]?.incident.id ?? null;

  useEffect(() => {
    incidentsRef.current = incidents;
  }, [incidents]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setSelectedIncidentId(current => {
        const currentIncidents = incidentsRef.current;
        if (currentIncidents.length < 2) return current;
        const index = currentIncidents.findIndex(item => item.incident.id === current);
        return currentIncidents[(index + 1 + currentIncidents.length) % currentIncidents.length].incident.id;
      });
    }, 10_000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <>
      <PageShell title="Fiber Incident Console" tabs={TABS} activeTab={tab} onTabChange={setTab}
        actions={canCreate && <Button variant="primary" size="sm" icon={Plus} onClick={() => setDialogOpen(true)}>Add incident</Button>}>
        {tab === "active" ? (
          <div className="grid gap-5">
            <div className="grid gap-4 border border-line bg-card px-5 py-4 sm:grid-cols-2 xl:grid-cols-4">
              <Stat label="Active incidents" value={board.data?.totals.activeIncidentCount ?? "—"} />
              <Stat label="Unique active fiber" value={board.data ? formatLength(board.data.totals.totalUniqueSpanLengthM, board.data.totals.lengthMeasurementsComplete) : "—"}
                hint={`${board.data?.totals.uniqueActiveSpanCount ?? 0} unique spans`} />
              <Stat label="Deployed crews" value={board.data ? board.data.totals.deployedAeccCrewCount + board.data.totals.deployedContractorCrewCount : "—"}
                hint={board.data ? `AECC ${board.data.totals.deployedAeccCrewCount} · Contractor ${board.data.totals.deployedContractorCrewCount}` : ""} />
              <Stat label="Dispatched / incomplete" value={board.data ? `${board.data.totals.dispatchedCrewCount} / ${board.data.totals.incompleteCrewCount}` : "—"}
                hint={`${board.data?.totals.assignedCrewCount ?? 0} assigned crews`} />
            </div>

            <FiberNetworkMap spanOverlays={board.data?.spanOverlays} selectedIncidentId={selectedId}
              onIncidentSelect={id => { setSelectedIncidentId(id); setDetailIncidentId(id); }} />

            <Panel title="Active incidents" description="Board refreshes every 3 seconds. The selected incident rotates every 10 seconds; select a row to focus it.">
              {board.isLoading ? <p className="py-4 text-xs text-fg-muted" role="status">Loading active incidents…</p>
                : board.error ? <p className="py-4 text-xs text-accent-red" role="alert">{getApiErrorMessage(board.error, "Active incidents could not be loaded.")}</p>
                  : incidents.length === 0 ? <EmptyState icon={Cable} title="No active fiber incidents" description="Use Add incident to record an outage." />
                    : <div className="divide-y divide-line">
                        {incidents.map(item => <IncidentRow key={item.incident.id} item={item}
                          selected={item.incident.id === selectedId}
                          onSelect={() => setSelectedIncidentId(item.incident.id)}
                          onDetails={() => setDetailIncidentId(item.incident.id)}
                          onClose={canClose ? () => setClosingIncident(item) : undefined} />)}
                      </div>}
            </Panel>
          </div>
        ) : (
          <IncidentHistoryTab onDetails={id => setDetailIncidentId(id)} />
        )}
      </PageShell>
      {dialogOpen && <AddIncidentDialog open onClose={() => setDialogOpen(false)} onCreated={incident => {
        setSelectedIncidentId(incident.id);
        void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] });
      }} />}
      {detailIncidentId !== null && <IncidentDetailDialog incidentId={detailIncidentId} onClose={() => setDetailIncidentId(null)} />}
      {closingIncident && <CloseIncidentDialog incident={closingIncident}
        unrestoredSpanCount={board.data?.spanOverlays.filter(span => span.incidentId === closingIncident.incident.id && span.restorationState !== "RESTORED").length ?? 0}
        onClose={() => setClosingIncident(null)} onClosed={() => {
          void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] });
          void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "history"] });
        }} />}
    </>
  );
}

function IncidentRow({ item, selected, onSelect, onDetails, onClose }: {
  item: FiberIncidentBoardIncident;
  selected: boolean;
  onSelect: () => void;
  onDetails: () => void;
  onClose?: () => void;
}) {
  const incident = item.incident;
  return (
    <article className={`grid gap-2 px-2 py-2 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center ${selected ? "bg-surface-raised" : "hover:bg-surface-raised/50"}`}>
      <button type="button" aria-pressed={selected} onClick={onSelect}
        className="grid min-w-0 gap-2 text-left sm:grid-cols-[minmax(0,1.3fr)_repeat(3,minmax(0,1fr))] sm:items-center">
        <span className="min-w-0 px-1">
          <strong className="block truncate text-xs text-fg">{incident.aLocation} → {incident.zLocation}</strong>
          <span className="block truncate text-[11px] text-fg-muted">{incident.startSpliceId} → {incident.endSpliceId}</span>
        </span>
        <span className="px-1 text-[11px] text-fg-secondary">Age {formatAge(item.ageMinutes)} · {formatInChicago(incident.startedAtUtc)}</span>
        <span className="px-1 text-[11px] text-fg-secondary">{formatLength(item.totalMeasuredLengthM, item.lengthMeasurementsComplete)}</span>
        <span className="px-1 text-[11px] text-fg-secondary">
          {item.restorationPercent == null ? "Restoration incomplete" : `${item.restorationPercent.toFixed(1)}% restored`}
          {` · ${item.deployedAeccCrewCount} AECC / ${item.deployedContractorCrewCount} contractor`}
          {incident.routeState !== "READY" && ` · GIS ${incident.routeState.toLowerCase()}`}
        </span>
      </button>
      <div className="flex items-center gap-1">
        <Button size="sm" onClick={onDetails}>Details</Button>
        {onClose && <Button variant="danger" size="sm" onClick={onClose}>Close</Button>}
      </div>
    </article>
  );
}

function formatLength(meters: number | null, complete: boolean): string {
  if (meters === null) return "Incomplete";
  const prefix = complete ? "" : "≥ ";
  return `${prefix}${(meters / 1609.344).toFixed(2)} mi · ${(meters / 1000).toFixed(2)} km${complete ? "" : " · incomplete"}`;
}

function formatAge(minutes: number): string {
  const whole = Math.floor(minutes);
  const days = Math.floor(whole / 1440);
  const hours = Math.floor((whole % 1440) / 60);
  const remainder = whole % 60;
  return days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${remainder}m` : `${remainder}m`;
}
