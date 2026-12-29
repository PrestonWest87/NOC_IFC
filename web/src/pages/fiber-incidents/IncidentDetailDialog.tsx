import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Download, Plus, RotateCw } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState } from "../../components/ui/Data";
import { Field } from "../../components/ui/Form";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { hasActionPermission } from "../../utils/permissions";
import { useAuth } from "../../utils/AuthContext";
import { IncidentManagementPanel } from "./IncidentManagementPanel";
import { IncidentEmailPanel } from "./IncidentEmailPanel";
import { fiberLength, formatAge, formatFiberLength, type FiberIncidentDetailResponse, type IncidentArtifact, type NetworkOrderCircuit } from "./fiberIncidents";
import { Badge } from "../../components/ui/Badge";
import { Stat } from "../../components/ui/Data";

export function IncidentDetailDialog({ incidentId, onClose }: { incidentId: number | null; onClose: () => void }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canManage = hasActionPermission(user, "fiber.incidents.manage");
  const canSend = hasActionPermission(user, "fiber.incidents.communications.send");
  const canClose = hasActionPermission(user, "fiber.incidents.close");
  const [artifactError, setArtifactError] = useState<string | null>(null);
  const detail = useQuery({
    queryKey: ["fiber-incidents", "detail", incidentId],
    queryFn: () => api.get<FiberIncidentDetailResponse>(`/fiber-incidents/${incidentId}`).then(response => response.data),
    enabled: incidentId !== null,
    staleTime: 5_000,
  });
  const incident = detail.data?.incident;
  const download = useMutation({
    mutationFn: () => api.get<Blob>(`/fiber-incidents/${incidentId}/artifacts/kmz`, { responseType: "blob" }).then(response => response.data),
    onSuccess: blob => {
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = detail.data?.artifact?.fileName ?? `fiber-incident-${incidentId}.kmz`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    },
    onError: reason => setArtifactError(getApiErrorMessage(reason, "The KMZ could not be downloaded.")),
  });
  const retry = useMutation({
    mutationFn: () => api.post<IncidentArtifact>(`/fiber-incidents/${incidentId}/artifacts/kmz/retry`).then(response => response.data),
    onSuccess: () => {
      setArtifactError(null);
      void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "detail", incidentId] });
      void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "history"] });
    },
    onError: reason => setArtifactError(getApiErrorMessage(reason, "The KMZ retry could not be completed.")),
  });

  return (
    <Dialog open={incidentId !== null} onClose={onClose} size="lg"
      title={incident ? `Fiber incident ${incident.id}` : "Fiber incident details"}
      description={incident ? `${incident.aLocation} → ${incident.zLocation}` : undefined}>
      {detail.isLoading ? <p className="py-6 text-xs text-fg-muted" role="status">Loading incident history…</p>
        : detail.error ? <p className="py-6 text-xs text-accent-red" role="alert">{getApiErrorMessage(detail.error, "Incident details could not be loaded.")}</p>
          : incident && detail.data ? (
            <div className="grid gap-5">
              <FiberSummary detail={detail.data} />
              <section className="grid gap-3 sm:grid-cols-2">
                <Detail label="Network route" value={incident.routeState.charAt(0) + incident.routeState.slice(1).toLowerCase()} />
                <Detail label="Started" value={formatInChicago(incident.startedAtUtc)} />
                <Detail label="A/Z station IDs" value={`${incident.startSpliceId} → ${incident.endSpliceId}`} />
                <Detail label="On-site contact" value={[incident.onSiteContactName, incident.onSiteContactPhone, incident.onSiteContactEmail].filter(Boolean).join(" · ")} />
                <Detail label="Route source" value={incident.routeSourceRevision ?? "Not yet verified"} />
                <Detail label="Last route retrieval" value={formatInChicago(incident.routeRetrievedAtUtc)} />
              </section>

              {incident.status === "CLOSED" && <section className="grid gap-2 border-t border-line pt-4">
                <h3 className="text-xs font-semibold text-fg">Close-out archive</h3>
                {incident.closureReason && <Detail label="Closure reason" value={incident.closureReason} />}
                {incident.closureBrief && <pre className="max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-surface-raised p-3 text-[11px] text-fg-secondary">{incident.closureBrief}</pre>}
                <p className="text-[11px] text-fg-secondary">KMZ: {detail.data.artifact?.status ?? "Unavailable"}
                  {detail.data.artifact?.sourceRevision ? ` · Source ${detail.data.artifact.sourceRevision}` : ""}
                </p>
                <div className="flex flex-wrap gap-2">
                  {detail.data.artifact?.status === "READY" && <Button size="sm" icon={Download} loading={download.isPending} onClick={() => download.mutate()}>Download KMZ</Button>}
                  {canClose && (detail.data.artifact?.status === "UNAVAILABLE" || detail.data.artifact?.status === "FAILED")
                    && <Button size="sm" icon={RotateCw} loading={retry.isPending} onClick={() => retry.mutate()}>Retry KMZ</Button>}
                </div>
                {artifactError && <p role="alert" className="text-[11px] text-accent-red">{artifactError}</p>}
              </section>}

              <AffectedSpans key={incident.id} incidentId={incident.id} sections={detail.data.sections} />

              <div className="grid gap-5 sm:grid-cols-2">
                <IncidentCircuitsSection incidentId={incident.id} circuits={detail.data.circuits}
                  canManage={canManage && incident.status === "ACTIVE"} />
                <section className="grid content-start gap-2">
                  <h3 className="text-xs font-semibold text-fg">Staffing ({detail.data.crewGroups.reduce((total, group) => total + group.crewCount, 0)} crews)</h3>
                  {detail.data.crewGroups.length === 0 ? <p className="text-[11px] text-fg-muted">No staffing groups assigned.</p>
                    : detail.data.crewGroups.map(group => <p key={group.id} className="text-[11px] text-fg-secondary">
                        {group.companyName} · {group.crewTypeName}: {group.crewCount} {group.crewCount === 1 ? "crew" : "crews"}
                        <span className="block text-[10px] text-fg-muted">Leads: {group.leadNames.join(", ")}</span>
                        {(group.leadName || group.phone || group.email) && <span className="block text-[10px] text-fg-muted">
                          Lead contact: {[group.leadName, group.phone, group.email].filter(Boolean).join(" · ")}
                        </span>}
                        <span className="block text-[10px] text-fg-muted">{[
                          group.dispatchedAtUtc && `Dispatched ${formatInChicago(group.dispatchedAtUtc)}`,
                          group.onSiteAtUtc && `On site ${formatInChicago(group.onSiteAtUtc)}`,
                          group.workStartedAtUtc && `Work started ${formatInChicago(group.workStartedAtUtc)}`,
                          group.workCompletedAtUtc && `Work completed ${formatInChicago(group.workCompletedAtUtc)}`,
                          group.releasedAtUtc && `Released ${formatInChicago(group.releasedAtUtc)}`,
                        ].filter(Boolean).join(" · ") || "No milestones recorded"}</span>
                      </p>)}
                </section>
              </div>

              <section className="grid gap-2">
                <h3 className="text-xs font-semibold text-fg">Timeline</h3>
                {detail.data.timeline.length === 0
                  ? <EmptyState title="No timeline entries" />
                  : <ol className="grid gap-2 border-l border-line pl-4">
                      {detail.data.timeline.map(event => (
                        <li key={event.id} className="grid gap-0.5">
                          <p className="text-[11px] font-semibold text-fg">{event.eventType.replace(/_/g, " ")}</p>
                          <p className="text-[10px] text-fg-muted">{formatInChicago(event.eventAtUtc)} · {event.actorDisplayName ?? "System"}</p>
                          {event.body && <p className="text-xs text-fg-secondary">{event.body}</p>}
                        </li>
                      ))}
                    </ol>}
              </section>
              {canManage && <IncidentManagementPanel incidentId={incident.id} detail={detail.data} />}
              {canSend && <IncidentEmailPanel incidentId={incident.id} />}
            </div>
          ) : <p className="py-6 text-xs text-fg-muted">Incident not found.</p>}
    </Dialog>
  );
}

type CircuitReference = Pick<NetworkOrderCircuit, "circuitNetworkOrderId" | "company" | "aLocation" | "zLocation">;

const circuitIdentity = (circuit: CircuitReference) => JSON.stringify([
  circuit.circuitNetworkOrderId.trim().toLowerCase(),
  circuit.company.trim().toLowerCase(),
  circuit.aLocation.trim().toLowerCase(),
  circuit.zLocation.trim().toLowerCase(),
]);

function IncidentCircuitsSection({ incidentId, circuits, canManage }: {
  incidentId: number;
  circuits: FiberIncidentDetailResponse["circuits"];
  canManage: boolean;
}) {
  const queryClient = useQueryClient();
  const detailKey = ["fiber-incidents", "detail", incidentId] as const;
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const orders = useQuery({
    queryKey: ["fiber-incidents", "network-orders"],
    queryFn: () => api.get<NetworkOrderCircuit[]>("/fiber-incidents/reference-data/network-orders").then(response => response.data),
    enabled: canManage,
    staleTime: 60_000,
  });
  const linked = new Set(circuits.map(circuitIdentity));
  const available = (orders.data ?? []).filter(order => !linked.has(circuitIdentity(order)));
  const add = useMutation({
    mutationFn: (circuitIds: number[]) =>
      api.post<FiberIncidentDetailResponse>(`/fiber-incidents/${incidentId}/circuits`, { circuitIds }).then(response => response.data),
    onMutate: async () => {
      await queryClient.cancelQueries({ queryKey: detailKey, exact: true });
    },
    onSuccess: async updated => {
      setSelectedIds([]);
      setError(null);
      queryClient.setQueryData(detailKey, updated);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] }),
        queryClient.invalidateQueries({ queryKey: detailKey, exact: true, refetchType: "active" }),
      ]);
    },
    onError: reason => setError(getApiErrorMessage(reason, "The circuits could not be added to this incident.")),
  });

  return (
    <section className="grid content-start gap-2">
      <h3 className="text-xs font-semibold text-fg">Circuits ({circuits.length})</h3>
      {circuits.length === 0 ? <p className="text-[11px] text-fg-muted">No circuits linked.</p>
        : circuits.map(circuit => <p key={circuit.id} className="text-[11px] text-fg-secondary">{circuit.circuitNetworkOrderId} · {circuit.company} · {circuit.aLocation} → {circuit.zLocation}</p>)}
      {canManage && (
        <div className="grid gap-2 border-t border-line pt-3">
          {orders.isLoading && <p className="text-[11px] text-fg-muted" role="status">Loading Network Orders/Circuits…</p>}
          {orders.error && <p role="alert" className="text-[11px] text-accent-red">{getApiErrorMessage(orders.error, "Circuit references could not be loaded.")}</p>}
          {orders.isSuccess && orders.data.length === 0
            && <p className="text-[11px] text-fg-muted">No Network Orders/Circuits are configured yet.</p>}
          {orders.isSuccess && orders.data.length > 0 && available.length === 0
            && <p className="text-[11px] text-fg-muted">All configured Network Orders/Circuits are already linked.</p>}
          {orders.isSuccess && available.length > 0 && <>
            <Field label="Network Orders / Circuits" hint="Added entries are snapshotted for this incident.">
              <SearchableMultiSelect label="Network Orders / Circuits" value={selectedIds}
                onChange={setSelectedIds} placeholder="Search circuits"
                disabled={add.isPending}
                options={available.map(order => ({
                  value: String(order.id),
                  label: `${order.circuitNetworkOrderId} · ${order.company} · ${order.aLocation} → ${order.zLocation}`,
                }))} />
            </Field>
            <div>
              <Button size="sm" icon={Plus} loading={add.isPending}
                disabled={selectedIds.length === 0 || add.isPending}
                onClick={() => add.mutate(selectedIds.map(Number))}>Add selected circuits</Button>
            </div>
          </>}
          {error && <p role="alert" className="text-[11px] text-accent-red">{error}</p>}
        </div>
      )}
    </section>
  );
}

const AFFECTED_SPANS_PAGE_SIZE = 25;

function AffectedSpans({ incidentId, sections }: { incidentId: number; sections: FiberIncidentDetailResponse["sections"] }) {
  const [page, setPage] = useState(() => Math.max(0, Math.ceil(sections.length / AFFECTED_SPANS_PAGE_SIZE) - 1));
  const [expanded, setExpanded] = useState(() => sections.length <= AFFECTED_SPANS_PAGE_SIZE);
  const previousCount = useRef(sections.length);
  const pageCount = Math.ceil(sections.length / AFFECTED_SPANS_PAGE_SIZE);
  const currentPage = Math.max(0, Math.min(page, pageCount - 1));
  const firstIndex = currentPage * AFFECTED_SPANS_PAGE_SIZE;
  const visibleSections = sections.slice(firstIndex, firstIndex + AFFECTED_SPANS_PAGE_SIZE);
  const contentId = `fiber-incident-${incidentId}-affected-spans`;

  useEffect(() => {
    if (sections.length > previousCount.current) {
      setPage(Math.max(0, Math.ceil(sections.length / AFFECTED_SPANS_PAGE_SIZE) - 1));
      setExpanded(true);
    } else if (sections.length < previousCount.current) {
      setPage(current => Math.min(current, Math.max(0, pageCount - 1)));
    }
    previousCount.current = sections.length;
  }, [sections.length, pageCount]);

  return (
    <section className="grid gap-2">
      <button type="button" aria-expanded={expanded} aria-controls={contentId}
        onClick={() => setExpanded(value => !value)}
        className="flex w-full items-center justify-between gap-3 border-y border-line py-2 text-left text-xs font-semibold text-fg">
          <span>Affected spans ({sections.length})</span>
          <span className="flex items-center gap-2 text-[10px] font-normal text-fg-muted">
            {sections.length > 0 && (pageCount > 1 ? `Page ${currentPage + 1} of ${pageCount}` : `${sections.length} ${sections.length === 1 ? "span" : "spans"}`)}
            <ChevronDown className={`size-3.5 transition-transform${expanded ? " rotate-180" : ""}`} aria-hidden />
          </span>
      </button>
      <div id={contentId} hidden={!expanded}>
        {sections.length === 0
          ? <p className="py-2 text-[11px] text-fg-muted">No confirmed source spans are saved for this incident.</p>
          : <>
              <div className="max-h-80 divide-y divide-line overflow-y-auto border-b border-line">
                {visibleSections.map(section => (
                  <div key={section.id} className="grid gap-1 py-2 sm:grid-cols-[1fr_auto] sm:items-center">
                    <span className="text-xs text-fg">{section.name}
                      {[section.spanNumber && `Span ${section.spanNumber}`, section.section && `Section ${section.section}`]
                        .filter(Boolean).map(label => <span key={label} className="text-fg-muted"> · {label}</span>)}
                    </span>
                    <span className="flex items-center gap-2 text-[11px] text-fg-secondary">
                      {formatFiberLength(section.measuredLengthM, true)}
                      <Badge tone={section.restorationState === "RESTORED" ? "success" : "danger"}>{section.restorationState === "RESTORED" ? "Restored" : "Damaged"}</Badge>
                    </span>
                  </div>
                ))}
              </div>
              {pageCount > 1 && <nav aria-label="Affected spans pagination" className="flex items-center justify-between gap-2 pt-2">
                <Button size="sm" variant="ghost" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</Button>
                <span className="text-[10px] text-fg-muted" role="status">
                  Showing {firstIndex + 1}–{Math.min(firstIndex + AFFECTED_SPANS_PAGE_SIZE, sections.length)} of {sections.length}
                </span>
                <Button size="sm" variant="ghost" disabled={currentPage >= pageCount - 1} onClick={() => setPage(currentPage + 1)}>Next</Button>
              </nav>}
            </>}
      </div>
    </section>
  );
}

/** Affected and restored fiber, as on the board, from the saved spans. */
function FiberSummary({ detail }: { detail: FiberIncidentDetailResponse }) {
  const { incident, sections } = detail;
  const known = sections.every(section => section.measuredLengthM != null);
  const sum = (items: typeof sections) => items.length ? items.reduce((total, section) => total + (section.measuredLengthM ?? 0), 0) : null;
  const affected = fiberLength(sum(sections));
  const restoredSections = sections.filter(section => section.restorationState === "RESTORED");
  const restored = fiberLength(sum(restoredSections) ?? (sections.length ? 0 : null));
  const end = incident.closedAtUtc ? Date.parse(incident.closedAtUtc) : Date.now();
  return (
    <section aria-label="Incident summary" className="grid grid-cols-2 gap-px border border-line bg-line sm:grid-cols-4">
      <Stat className="bg-card px-4 py-3" label="Status" value={incident.status === "ACTIVE" ? "Active" : "Closed"} tone={incident.status === "ACTIVE" ? "danger" : "neutral"}
        hint={`${incident.status === "ACTIVE" ? "Open" : "Was open"} ${formatAge((end - Date.parse(incident.startedAtUtc)) / 60_000)}`} />
      <Stat className="bg-card px-4 py-3" label="Affected fiber" value={affected ? `${known ? "" : "≥ "}${affected.mi}` : "—"} tone={affected ? "warning" : "neutral"}
        hint={affected ? `${affected.km} · ${sections.length} ${sections.length === 1 ? "span" : "spans"}` : "No measured spans"} />
      <Stat className="bg-card px-4 py-3" label="Restored fiber" value={restored ? restored.mi : "—"} tone={restoredSections.length && restoredSections.length === sections.length ? "success" : "neutral"}
        hint={restored ? `${restored.km} · ${restoredSections.length} of ${sections.length} spans` : undefined} />
       <Stat className="bg-card px-4 py-3" label="Crews" value={String(detail.crewGroups.reduce((total, group) => total + group.crewCount, 0))}
         hint={`${detail.crewGroups.filter(group => group.dispatchedAtUtc && !group.workCompletedAtUtc && !group.releasedAtUtc).reduce((total, group) => total + group.crewCount, 0)} deployed`} />
    </section>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return <div className="min-w-0"><p className="text-[10px] font-semibold text-fg-muted uppercase">{label}</p><p className="mt-0.5 break-words text-xs text-fg">{value || "—"}</p></div>;
}
