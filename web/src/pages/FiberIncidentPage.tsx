import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Cable, Clock, HardHat, Plus, Ruler, Sparkles, Truck, type LucideIcon } from "lucide-react";
import { AddIncidentDialog } from "./fiber-incidents/AddIncidentDialog";
import { CloseIncidentDialog } from "./fiber-incidents/CloseIncidentDialog";
import { FiberNetworkMap } from "./fiber-incidents/FiberNetworkMap";
import { IncidentHistoryTab } from "./fiber-incidents/IncidentHistoryTab";
import { IncidentDetailDialog } from "./fiber-incidents/IncidentDetailDialog";
import { IncidentBriefDialog } from "./fiber-incidents/IncidentBriefDialog";
import { CompaniesTab } from "./fiber-incidents/CompaniesTab";
import { fiberLength, formatAge, formatFiberLength, type FiberIncident, type FiberIncidentBoardIncident, type FiberIncidentBoardResponse } from "./fiber-incidents/fiberIncidents";
import { Button } from "../components/ui/Button";
import { Badge, Notice } from "../components/ui/Badge";
import { EmptyState, Skeleton, Stat } from "../components/ui/Data";
import { PageShell, Panel, type PageTab } from "../components/ui/PageShell";
import type { Tone } from "../components/ui/tones";
import { useTabParam } from "../hooks/useTabParam";
import { formatInChicago } from "../utils/timezone";
import { hasActionPermission } from "../utils/permissions";
import { useAuth } from "../utils/AuthContext";
import { cx } from "../utils/cx";
import { getApiErrorMessage } from "../utils/api";
import api from "../utils/api";

const TABS: readonly PageTab<"active" | "history" | "companies">[] = [
  { id: "active", label: "Active Incidents" },
  { id: "history", label: "Incident History" },
  { id: "companies", label: "Companies & Crew Types" },
];
const EMPTY_INCIDENTS: FiberIncidentBoardIncident[] = [];

export function FiberIncidentPage() {
  const { user } = useAuth();
  const [tab, setTab] = useTabParam(TABS);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);
  const [detailIncidentId, setDetailIncidentId] = useState<number | null>(null);
  const [closingIncident, setClosingIncident] = useState<FiberIncidentBoardIncident | null>(null);
  const [briefIncident, setBriefIncident] = useState<FiberIncident | null>(null);
  const queryClient = useQueryClient();
  const canCreate = hasActionPermission(user, "fiber.incidents.create");
  const canClose = hasActionPermission(user, "fiber.incidents.close");
  const canManage = hasActionPermission(user, "fiber.incidents.manage");
  const canGenerate = hasActionPermission(user, "reports.generate");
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
            {board.error && <Notice tone="danger">{getApiErrorMessage(board.error, "Active incidents could not be loaded.")}</Notice>}
            <BoardSummary data={board.data} />

            <FiberNetworkMap weather spanOverlays={board.data?.spanOverlays} selectedIncidentId={selectedId}
              onIncidentSelect={id => { setSelectedIncidentId(id); setDetailIncidentId(id); }} />

            <section aria-labelledby="fiber-active-incidents" className="grid gap-3">
              <div className="flex items-baseline justify-between gap-3">
                <h2 id="fiber-active-incidents" className="text-sm font-semibold text-fg">Active incidents</h2>
                <span className="text-[11px] text-fg-muted">Board refreshes every 3 s · the map highlights each incident for 10 s · select a card to focus it</span>
              </div>
              {board.isPending ? <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">{[0, 1, 2].map(index => <Skeleton key={index} className="h-36" />)}</div>
                : incidents.length === 0
                  ? <Panel><EmptyState icon={Cable} title="No active fiber incidents" description={canCreate ? "Use Add incident to record an outage." : undefined} /></Panel>
                  : <ol className="grid items-start gap-4 lg:grid-cols-2 2xl:grid-cols-3">
                      {incidents.map(item => <IncidentCard key={item.incident.id} item={item}
                        selected={item.incident.id === selectedId}
                        onSelect={() => setSelectedIncidentId(item.incident.id)}
                        onDetails={() => setDetailIncidentId(item.incident.id)}
                        onBrief={() => setBriefIncident(item.incident)}
                        onClose={canClose ? () => setClosingIncident(item) : undefined} />)}
                    </ol>}
            </section>
          </div>
        ) : tab === "history" ? (
          <IncidentHistoryTab onDetails={id => setDetailIncidentId(id)} onBrief={setBriefIncident} />
        ) : (
          <CompaniesTab canEdit={canManage} />
        )}
      </PageShell>
      {dialogOpen && <AddIncidentDialog open onClose={() => setDialogOpen(false)} onCreated={incident => {
        setSelectedIncidentId(incident.id);
        void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] });
      }} />}
      {detailIncidentId !== null && <IncidentDetailDialog incidentId={detailIncidentId} onClose={() => setDetailIncidentId(null)} />}
      {briefIncident && <IncidentBriefDialog incident={briefIncident} canGenerate={canGenerate} onClose={() => setBriefIncident(null)} />}
      {closingIncident && <CloseIncidentDialog incident={closingIncident}
        unrestoredSpanCount={board.data?.spanOverlays.filter(span => span.incidentId === closingIncident.incident.id && span.restorationState !== "RESTORED").length ?? 0}
        onClose={() => setClosingIncident(null)} onClosed={result => {
          if (result.briefGenerationId) {
            sessionStorage.setItem(`fiber_brief_gen_id_${result.incident.incident.id}`, result.briefGenerationId);
          }
          void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] });
          void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "history"] });
        }} />}
    </>
  );
}

/** Board figures in the same strip as the AIOps and Resource Allocation boards. */
function BoardSummary({ data }: { data?: FiberIncidentBoardResponse }) {
  const totals = data?.totals;
  const length = fiberLength(totals?.totalUniqueSpanLengthM);
  const incomplete = totals && !totals.lengthMeasurementsComplete;
  const deployedGroups = totals?.crewBreakdown.filter(group => group.deployedCount > 0) ?? [];
  const deployedHint = deployedGroups.length
    ? deployedGroups.map(group => `${group.companyName} · ${group.crewTypeName}: ${group.deployedCount}`).join(" · ")
    : "No crews currently deployed";
  const figures: { label: string; value: string; hint?: string; tone: Tone; icon: LucideIcon }[] = [
    { label: "Active incidents", value: totals ? String(totals.activeIncidentCount) : "—", icon: Cable,
      tone: totals?.activeIncidentCount ? "danger" : "success" },
    { label: "Affected fiber", value: length ? `${incomplete ? "≥ " : ""}${length.mi}` : "—", icon: Ruler, tone: length ? "warning" : "neutral",
      hint: totals ? `${length ? `${length.km} · ` : ""}${totals.uniqueActiveSpanCount} unique ${totals.uniqueActiveSpanCount === 1 ? "span" : "spans"}${incomplete && totals.uniqueActiveSpanCount ? " · some lengths unknown" : ""}` : undefined },
    { label: "Deployed crews", value: totals ? String(totals.deployedCrewCount) : "—", icon: HardHat, tone: "neutral",
      hint: totals ? deployedHint : undefined },
    { label: "Dispatched / incomplete", value: totals ? `${totals.dispatchedCrewCount} / ${totals.incompleteCrewCount}` : "—", icon: Truck, tone: "neutral",
      hint: totals ? `${totals.assignedCrewCount} assigned ${totals.assignedCrewCount === 1 ? "crew" : "crews"}` : undefined },
  ];
  return (
    <section aria-label="Board summary" className="grid grid-cols-2 gap-px border border-line bg-line xl:grid-cols-4">
      {figures.map(figure => (
        <div key={figure.label} className="flex items-start justify-between gap-3 bg-card px-5 py-4">
          <Stat label={figure.label} value={figure.value} hint={figure.hint} tone={figure.tone} />
          <figure.icon className="size-5 shrink-0 text-fg-muted" strokeWidth={1.6} aria-hidden />
        </div>
      ))}
    </section>
  );
}

function IncidentCard({ item, selected, onSelect, onDetails, onBrief, onClose }: {
  item: FiberIncidentBoardIncident;
  selected: boolean;
  onSelect: () => void;
  onDetails: () => void;
  onBrief: () => void;
  onClose?: () => void;
}) {
  const incident = item.incident;
  const percent = item.restorationPercent;
  return (
    <li className={cx("grid gap-3 border bg-card px-4 py-3 transition-colors", selected ? "border-accent-cyan/70" : "border-line hover:bg-surface-raised/50")}>
      <button type="button" aria-pressed={selected} onClick={onSelect} className="grid min-w-0 gap-1 text-left">
        <span className="flex min-w-0 items-center gap-2">
          <strong className="min-w-0 truncate text-xs font-semibold text-fg">{incident.aLocation} → {incident.zLocation}</strong>
          {incident.routeState !== "READY" && <Badge tone="warning" className="ml-auto shrink-0">Source {incident.routeState.toLowerCase()}</Badge>}
        </span>
        <span className="truncate text-[11px] text-fg-muted">#{incident.id} · {incident.startSpliceId} → {incident.endSpliceId}</span>
        <span className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-fg-secondary">
          <span className="inline-flex items-center gap-1"><Ruler className="size-3 text-fg-muted" aria-hidden />{formatFiberLength(item.totalMeasuredLengthM, item.lengthMeasurementsComplete)}</span>
          <span className="inline-flex items-center gap-1" title={`Started ${formatInChicago(incident.startedAtUtc)}`}><Clock className="size-3 text-fg-muted" aria-hidden />{formatAge(item.ageMinutes)}</span>
          <span className="inline-flex items-center gap-1"><HardHat className="size-3 text-fg-muted" aria-hidden />{item.deployedCrewCount} deployed{item.crewBreakdown.some(group => group.deployedCount > 0) && ` · ${item.crewBreakdown.filter(group => group.deployedCount > 0).map(group => `${group.companyName} ${group.crewTypeName}: ${group.deployedCount}`).join(", ")}`}</span>
        </span>
      </button>
      <div className="grid gap-1">
        <div className="flex justify-between text-[10px] text-fg-muted">
          <span>Restoration</span><span className="tabular-nums">{percent == null ? "Unknown" : `${percent.toFixed(0)}%`}</span>
        </div>
        <div role="progressbar" aria-label={`Incident ${incident.id} restoration`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent ?? undefined}
          className="h-1 overflow-hidden rounded-full bg-surface-raised">
          <div className={cx("h-full", percent === 100 ? "bg-accent-green" : "bg-accent-yellow")} style={{ width: `${percent ?? 0}%` }} />
        </div>
      </div>
      <div className="flex gap-1 border-t border-line pt-2">
        <Button size="sm" onClick={onDetails}>Details</Button>
        <Button size="sm" icon={Sparkles} onClick={onBrief}>Brief</Button>
        {onClose && <Button size="sm" variant="danger" onClick={onClose} className="ml-auto">Close incident</Button>}
      </div>
    </li>
  );
}
