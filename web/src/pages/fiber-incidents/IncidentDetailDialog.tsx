import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, RotateCw } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState } from "../../components/ui/Data";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { hasActionPermission } from "../../utils/permissions";
import { useAuth } from "../../utils/AuthContext";
import { IncidentManagementPanel } from "./IncidentManagementPanel";
import { IncidentEmailPanel } from "./IncidentEmailPanel";
import type { IncidentArtifact } from "./fiberIncidents";
import type { FiberIncidentDetailResponse } from "./fiberIncidents";

export function IncidentDetailDialog({ incidentId, onClose }: { incidentId: number | null; onClose: () => void }) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canManage = hasActionPermission(user, "Action: Manage Fiber Incidents");
  const canSend = hasActionPermission(user, "Action: Send Fiber Incident Updates");
  const canClose = hasActionPermission(user, "Action: Close Fiber Incidents");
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
              <section className="grid gap-3 sm:grid-cols-2">
                <Detail label="Status" value={`${incident.status} · route ${incident.routeState.toLowerCase()}`} />
                <Detail label="Started" value={formatInChicago(incident.startedAtUtc)} />
                <Detail label="A/Z splice points" value={`${incident.startSpliceId} → ${incident.endSpliceId}`} />
                <Detail label="On-site contact" value={[incident.onSiteContactName, incident.onSiteContactPhone, incident.onSiteContactEmail].filter(Boolean).join(" · ")} />
                <Detail label="Route source" value={incident.routeSourceRevision ?? "Not yet verified"} />
                <Detail label="Last route retrieval" value={formatInChicago(incident.routeRetrievedAtUtc)} />
              </section>

              {incident.status === "CLOSED" && <section className="grid gap-2 border-t border-line pt-4">
                <h3 className="text-xs font-semibold text-fg">Close-out archive</h3>
                {incident.closureReason && <Detail label="Closure reason" value={incident.closureReason} />}
                {incident.closureBrief && <pre className="max-h-48 overflow-auto whitespace-pre-wrap border border-line bg-surface-raised p-3 text-[11px] text-fg-secondary">{incident.closureBrief}</pre>}
                <p className="text-[11px] text-fg-secondary">KMZ: {detail.data.artifact?.status ?? "Unavailable"}
                  {detail.data.artifact?.sourceRevision ? ` · GIS ${detail.data.artifact.sourceRevision}` : ""}
                </p>
                <div className="flex flex-wrap gap-2">
                  {detail.data.artifact?.status === "READY" && <Button size="sm" icon={Download} loading={download.isPending} onClick={() => download.mutate()}>Download KMZ</Button>}
                  {canClose && (detail.data.artifact?.status === "UNAVAILABLE" || detail.data.artifact?.status === "FAILED")
                    && <Button size="sm" icon={RotateCw} loading={retry.isPending} onClick={() => retry.mutate()}>Retry KMZ</Button>}
                </div>
                {artifactError && <p role="alert" className="text-[11px] text-accent-red">{artifactError}</p>}
              </section>}

              <section className="grid gap-2">
                <h3 className="text-xs font-semibold text-fg">Affected spans ({detail.data.sections.length})</h3>
                {detail.data.sections.length === 0
                  ? <p className="text-[11px] text-fg-muted">No confirmed GIS spans are saved for this incident.</p>
                  : <div className="divide-y divide-line border-y border-line">
                      {detail.data.sections.map(section => (
                        <div key={section.id} className="grid gap-1 py-2 sm:grid-cols-[1fr_auto] sm:items-center">
                          <span className="text-xs text-fg">{section.name} <span className="text-fg-muted">· {section.gisSpanId}</span></span>
                          <span className="text-[11px] text-fg-secondary">{section.restorationState} · {section.measuredLengthM == null ? "Length unknown" : `${(section.measuredLengthM / 1000).toFixed(2)} km`}</span>
                        </div>
                      ))}
                    </div>}
              </section>

              <div className="grid gap-5 sm:grid-cols-2">
                <section className="grid content-start gap-2">
                  <h3 className="text-xs font-semibold text-fg">Circuits ({detail.data.circuits.length})</h3>
                  {detail.data.circuits.length === 0 ? <p className="text-[11px] text-fg-muted">No circuits linked.</p>
                    : detail.data.circuits.map(circuit => <p key={circuit.id} className="text-[11px] text-fg-secondary">{circuit.circuitNetworkOrderId} · {circuit.company} · {circuit.aLocation} → {circuit.zLocation}</p>)}
                </section>
                <section className="grid content-start gap-2">
                  <h3 className="text-xs font-semibold text-fg">Crews ({detail.data.crews.length})</h3>
                  {detail.data.crews.length === 0 ? <p className="text-[11px] text-fg-muted">No crews assigned.</p>
                    : detail.data.crews.map(crew => <p key={crew.id} className="text-[11px] text-fg-secondary">
                        {crew.crewName} · {crew.companyName ?? crew.crewType}
                        <span className="block text-[10px] text-fg-muted">{[
                          crew.dispatchedAtUtc && `Dispatch ${formatInChicago(crew.dispatchedAtUtc)}`,
                          crew.onSiteAtUtc && `On site ${formatInChicago(crew.onSiteAtUtc)}`,
                          crew.workStartedAtUtc && `Work started ${formatInChicago(crew.workStartedAtUtc)}`,
                          crew.workCompletedAtUtc && `Complete ${formatInChicago(crew.workCompletedAtUtc)}`,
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
              {canManage && <IncidentManagementPanel incidentId={incident.id} detail={detail.data} onUpdated={updated => {
                queryClient.setQueryData(["fiber-incidents", "detail", incident.id], updated);
                void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] });
              }} />}
              {canSend && <IncidentEmailPanel incidentId={incident.id} />}
            </div>
          ) : <p className="py-6 text-xs text-fg-muted">Incident not found.</p>}
    </Dialog>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return <div className="min-w-0"><p className="text-[10px] font-semibold text-fg-muted uppercase">{label}</p><p className="mt-0.5 break-words text-xs text-fg">{value || "—"}</p></div>;
}
