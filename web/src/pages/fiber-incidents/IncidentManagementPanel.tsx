import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { FiberIncidentDetailResponse, IncidentCrewIdentity } from "./fiberIncidents";

interface UpdateRequest {
  path: string;
  body: unknown;
}

const localDateTime = () => {
  const now = new Date();
  return new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
};

export function IncidentManagementPanel({ incidentId, detail, onUpdated }: {
  incidentId: number;
  detail: FiberIncidentDetailResponse;
  onUpdated: (detail: FiberIncidentDetailResponse) => void;
}) {
  const queryClient = useQueryClient();
  const [selectedCrewId, setSelectedCrewId] = useState("");
  const [crewType, setCrewType] = useState<"AECC" | "CONTRACTOR">("AECC");
  const [companyName, setCompanyName] = useState("");
  const [crewName, setCrewName] = useState("");
  const [leadName, setLeadName] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [milestone, setMilestone] = useState("DISPATCHED");
  const [milestoneAt, setMilestoneAt] = useState(localDateTime);
  const [routeStart, setRouteStart] = useState("");
  const [routeEnd, setRouteEnd] = useState("");
  const [routeSnapshotId, setRouteSnapshotId] = useState("");
  const [rangeStart, setRangeStart] = useState("");
  const [rangeEnd, setRangeEnd] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const identities = useQuery({
    queryKey: ["fiber-incidents", "crew-identities"],
    queryFn: () => api.get<IncidentCrewIdentity[]>("/fiber-incidents/crew-identities").then(response => response.data),
    staleTime: 30_000,
  });
  const update = useMutation({
    mutationFn: ({ path, body }: UpdateRequest) => api.post<FiberIncidentDetailResponse>(path, body).then(response => response.data),
    onSuccess: (detail, request) => {
      setError(null);
      if (request.path.endsWith("/timeline")) setNote("");
      onUpdated(detail);
      void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] });
    },
    onError: reason => setError(getApiErrorMessage(reason, "The incident update could not be saved.")),
  });
  const createIdentity = useMutation({
    mutationFn: () => api.post<IncidentCrewIdentity>("/fiber-incidents/crew-identities", {
      crewType, companyName: companyName || null, crewName, leadName: leadName || null,
      email: email || null, phone: phone || null,
    }).then(response => response.data),
    onSuccess: identity => {
      setError(null);
      setSelectedCrewId(String(identity.id));
      setCompanyName(""); setCrewName(""); setLeadName(""); setEmail(""); setPhone("");
      void queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "crew-identities"] });
    },
    onError: reason => setError(getApiErrorMessage(reason, "The crew identity could not be created.")),
  });
  const readyRoutes = detail.routeSnapshots.filter(route => route.routeState === "READY");
  const selectedRouteId = Number(routeSnapshotId || readyRoutes[0]?.id || 0);
  const routeSplicePoints = detail.routePoints.filter(point => point.routeSnapshotId === selectedRouteId && point.kind === "SPLICE_POINT");

  const createCrew = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    createIdentity.mutate();
  };

  const recordMilestone = (assignmentId: number) => {
    const time = new Date(milestoneAt);
    if (!Number.isFinite(time.getTime())) {
      setError("Enter a valid milestone time.");
      return;
    }
    update.mutate({
      path: `/fiber-incidents/${incidentId}/crews/${assignmentId}/milestones`,
      body: { milestone, milestoneAt: time.toISOString() },
    });
  };

  const addRoute = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    update.mutate({ path: `/fiber-incidents/${incidentId}/routes`, body: { startSpliceId: routeStart, endSpliceId: routeEnd } });
  };

  const restoreRange = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    update.mutate({
      path: `/fiber-incidents/${incidentId}/sections/restore-range`,
      body: { routeSnapshotId: selectedRouteId, startSpliceId: rangeStart, endSpliceId: rangeEnd },
    });
  };

  const addNote = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    update.mutate({ path: `/fiber-incidents/${incidentId}/timeline`, body: { body: note } });
  };

  return (
    <section className="grid gap-4 border-t border-line pt-4">
      <h3 className="text-xs font-semibold text-fg">Incident management</h3>
      {error && <p role="alert" className="border border-accent-red/40 bg-accent-red/10 px-3 py-2 text-xs text-accent-red">{error}</p>}

      <section className="grid gap-2">
        <h4 className="text-[11px] font-semibold text-fg-secondary">Crew assignments</h4>
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Crew identity" className="min-w-60 flex-1">
            <Select value={selectedCrewId} onChange={event => setSelectedCrewId(event.target.value)}>
              <option value="">Select a crew</option>
              {(identities.data ?? []).map(identity => <option key={identity.id} value={identity.id}>
                {identity.crewName} · {identity.companyName ?? identity.crewType}
              </option>)}
            </Select>
          </Field>
          <Button size="sm" disabled={!selectedCrewId || update.isPending} onClick={() => update.mutate({
            path: `/fiber-incidents/${incidentId}/crews`, body: { crewIdentityId: Number(selectedCrewId) },
          })}>Assign crew</Button>
        </div>
        {identities.error && <p role="alert" className="text-[11px] text-accent-red">{getApiErrorMessage(identities.error, "Crew identities could not be loaded.")}</p>}
        <details className="border border-line px-3 py-2">
          <summary className="cursor-pointer text-[11px] font-semibold text-fg-secondary">Create crew identity</summary>
          <form onSubmit={createCrew} className="mt-3 grid gap-2 sm:grid-cols-2">
            <Field label="Crew type" required>
              <Select value={crewType} onChange={event => setCrewType(event.target.value as "AECC" | "CONTRACTOR")}>
                <option value="AECC">AECC</option><option value="CONTRACTOR">Contractor</option>
              </Select>
            </Field>
            {crewType === "CONTRACTOR" && <Field label="Company" required><Input required maxLength={128} value={companyName} onChange={event => setCompanyName(event.target.value)} /></Field>}
            <Field label="Crew name" required><Input required maxLength={128} value={crewName} onChange={event => setCrewName(event.target.value)} /></Field>
            <Field label="Lead name"><Input maxLength={128} value={leadName} onChange={event => setLeadName(event.target.value)} /></Field>
            <Field label="Email"><Input type="email" maxLength={254} value={email} onChange={event => setEmail(event.target.value)} /></Field>
            <Field label="Phone"><Input type="tel" maxLength={64} value={phone} onChange={event => setPhone(event.target.value)} /></Field>
            <div className="sm:col-span-2"><Button size="sm" type="submit" loading={createIdentity.isPending}>Save crew identity</Button></div>
          </form>
        </details>
        {detail.crews.map(crew => <div key={crew.id} className="grid gap-2 border border-line p-3 sm:grid-cols-[1fr_auto_auto] sm:items-end">
          <p className="text-xs text-fg">{crew.crewName} · {crew.companyName ?? crew.crewType}
            <span className="block text-[10px] text-fg-muted">{crew.workCompletedAtUtc ? "Completed" : crew.dispatchedAtUtc ? "Deployed" : "Assigned"}</span>
          </p>
          <Field label="Milestone">
            <Select value={milestone} onChange={event => setMilestone(event.target.value)}>
              <option value="DISPATCHED">Dispatched</option><option value="ON_SITE">On site</option>
              <option value="WORK_STARTED">Work started</option><option value="WORK_COMPLETED">Work completed</option>
            </Select>
          </Field>
          <div className="flex items-end gap-2">
            <Field label="Milestone time"><Input type="datetime-local" value={milestoneAt} onChange={event => setMilestoneAt(event.target.value)} /></Field>
            <Button size="sm" disabled={update.isPending} onClick={() => recordMilestone(crew.id)}>Record</Button>
          </div>
        </div>)}
      </section>

      <section className="grid gap-2 sm:grid-cols-2">
        <form onSubmit={addRoute} className="grid content-start gap-2 border border-line p-3">
          <h4 className="text-[11px] font-semibold text-fg-secondary">Add connected damage route</h4>
          <Field label="Start splice ID" required><Input required maxLength={128} value={routeStart} onChange={event => setRouteStart(event.target.value)} /></Field>
          <Field label="End splice ID" required><Input required maxLength={128} value={routeEnd} onChange={event => setRouteEnd(event.target.value)} /></Field>
          <Button size="sm" type="submit" disabled={update.isPending}>Query and add route</Button>
        </form>
        <form onSubmit={restoreRange} className="grid content-start gap-2 border border-line p-3">
          <h4 className="text-[11px] font-semibold text-fg-secondary">Restore a route range</h4>
          <Field label="Confirmed route" required>
            <Select required value={String(selectedRouteId || "")} onChange={event => {
              setRouteSnapshotId(event.target.value); setRangeStart(""); setRangeEnd("");
            }}>
              {readyRoutes.map(route => <option key={route.id} value={route.id}>{route.kind} · {route.startSpliceId} → {route.endSpliceId}</option>)}
            </Select>
          </Field>
          <Field label="Range start splice" required>
            <Select required value={rangeStart} onChange={event => setRangeStart(event.target.value)}>
              <option value="">Choose splice</option>{routeSplicePoints.map(point => <option key={point.id} value={point.gisFeatureId}>{point.name}</option>)}
            </Select>
          </Field>
          <Field label="Range end splice" required>
            <Select required value={rangeEnd} onChange={event => setRangeEnd(event.target.value)}>
              <option value="">Choose splice</option>{routeSplicePoints.map(point => <option key={point.id} value={point.gisFeatureId}>{point.name}</option>)}
            </Select>
          </Field>
          <Button size="sm" type="submit" disabled={!selectedRouteId || update.isPending}>Restore selected range</Button>
        </form>
      </section>

      <form onSubmit={addNote} className="grid gap-2">
        <Field label="Add timeline note"><Textarea rows={2} maxLength={20_000} value={note} onChange={event => setNote(event.target.value)} /></Field>
        <div><Button size="sm" type="submit" disabled={!note.trim() || update.isPending}>Add note</Button></div>
      </form>
    </section>
  );
}
