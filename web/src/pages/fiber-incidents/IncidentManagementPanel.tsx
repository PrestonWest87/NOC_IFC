import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import { Plus } from "lucide-react";
import { FiberRouteEndpointPicker, type FiberRouteCheck } from "./FiberRouteEndpointPicker";
import { COMPANIES_KEY, type FiberIncidentCrewGroup, type FiberIncidentDetailResponse, type IncidentCompany } from "./fiberIncidents";
import { formatInChicago } from "../../utils/timezone";
import { CONTACT_FIELD_LIMITS } from "../../utils/contactValidation";
import {
  hasCrewContactErrors,
  readFieldValidation,
  validateCrewContact,
  type CrewContactErrors,
  type CrewContactField,
  type CrewContactValues,
} from "./crewContactValidation";

interface UpdateRequest {
  path: string;
  body: unknown;
  method?: "post" | "put";
}

export function IncidentManagementPanel({ incidentId, detail }: {
  incidentId: number;
  detail: FiberIncidentDetailResponse;
}) {
  const queryClient = useQueryClient();
  const detailKey = ["fiber-incidents", "detail", incidentId] as const;
  const [crewTypeId, setCrewTypeId] = useState("");
  const [crewCount, setCrewCount] = useState("1");
  const [leadNames, setLeadNames] = useState("");
  const [leadContact, setLeadContact] = useState<CrewContactValues>({ leadName: "", phone: "", email: "" });
  const [newContactAttempted, setNewContactAttempted] = useState(false);
  const [newContactErrors, setNewContactErrors] = useState<CrewContactErrors>({});
  const [crewGroupContactErrors, setCrewGroupContactErrors] = useState<Record<number, CrewContactErrors>>({});
  const [routeStart, setRouteStart] = useState("");
  const [routeEnd, setRouteEnd] = useState("");
  const [routeSnapshotId, setRouteSnapshotId] = useState("");
  const [rangeStart, setRangeStart] = useState("");
  const [rangeEnd, setRangeEnd] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  // Field errors show after a submit attempt on that form, then update as fields are fixed.
  const [routeAttempted, setRouteAttempted] = useState(false);
  const [rangeAttempted, setRangeAttempted] = useState(false);
  const [routeCheck, setRouteCheck] = useState<FiberRouteCheck | null>(null);
  const companies = useQuery({
    queryKey: COMPANIES_KEY,
    queryFn: () => api.get<IncidentCompany[]>("/fiber-incidents/companies").then(response => response.data),
    staleTime: 30_000,
  });
  const update = useMutation({
    mutationFn: ({ path, body, method = "post" }: UpdateRequest) =>
      (method === "put" ? api.put<FiberIncidentDetailResponse>(path, body) : api.post<FiberIncidentDetailResponse>(path, body))
        .then(response => response.data),
    onMutate: async () => {
      // Do not let an older detail read race with this saved mutation response.
      await queryClient.cancelQueries({ queryKey: detailKey, exact: true });
    },
    onSuccess: async (updated, request) => {
      setError(null);
      if (request.path.endsWith("/timeline")) setNote("");
      if (request.path.endsWith("/crew-groups")) {
        setCrewTypeId("");
        setCrewCount("1");
        setLeadNames("");
        setLeadContact({ leadName: "", phone: "", email: "" });
        setNewContactAttempted(false);
        setNewContactErrors({});
        setCrewGroupContactErrors({});
      }
      const groupMatch = /\/crew-groups\/(\d+)$/.exec(request.path);
      if (groupMatch) {
        setCrewGroupContactErrors(current => ({ ...current, [Number(groupMatch[1])]: {} }));
      }
      queryClient.setQueryData(detailKey, updated);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["fiber-incidents", "active-board"] }),
        // Force a fresh read after the committed write; the mutation response still updates the dialog immediately.
        queryClient.invalidateQueries({ queryKey: detailKey, exact: true, refetchType: "active" }),
      ]);
    },
    onError: (reason, request) => {
      const fieldProblem = readFieldValidation(reason);
      if (fieldProblem) {
        const contactErrors: CrewContactErrors = {};
        for (const field of fieldProblem.fields) {
          if (field === "leadName" || field === "phone" || field === "email") contactErrors[field] = fieldProblem.message;
        }
        if (hasCrewContactErrors(contactErrors) && request.path.endsWith("/crew-groups")) {
          setNewContactAttempted(true);
          setNewContactErrors(contactErrors);
          setError(null);
          return;
        }
        const groupMatch = /\/crew-groups\/(\d+)$/.exec(request.path);
        if (hasCrewContactErrors(contactErrors) && groupMatch) {
          setCrewGroupContactErrors(current => ({ ...current, [Number(groupMatch[1])]: contactErrors }));
          setError(null);
          return;
        }
      }
      setError(getApiErrorMessage(reason, "The incident update could not be saved."));
    },
  });
  const readyRoutes = detail.routeSnapshots.filter(route => route.routeState === "READY");
  const selectedRouteId = Number(routeSnapshotId || readyRoutes[0]?.id || 0);
  const routeSplicePoints = detail.routePoints.filter(point => point.routeSnapshotId === selectedRouteId && (point.kind === "SPLICE_POINT" || point.kind === "HANDHOLE"));

  const recordMilestone = (groupId: number, milestone: string) => {
    update.mutate({
      path: `/fiber-incidents/${incidentId}/crew-groups/${groupId}/milestones`,
      body: { milestone },
    });
  };

  const addCrewGroup = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    const parsedCount = Number(crewCount);
    const leads = leadNames.split(/\r?\n/).map(name => name.trim()).filter(Boolean);
    if (!crewTypeId || !Number.isInteger(parsedCount) || parsedCount < 1 || parsedCount > 500 || !leads.length) {
      setError("Choose a crew type, enter a count from 1 to 500, and provide at least one lead name.");
      return;
    }
    setNewContactAttempted(true);
    const contactErrors = validateCrewContact(leadContact);
    setNewContactErrors(contactErrors);
    if (hasCrewContactErrors(contactErrors)) return;
    update.mutate({
      path: `/fiber-incidents/${incidentId}/crew-groups`,
      body: {
        crewTypeId: Number(crewTypeId),
        crewCount: parsedCount,
        leadNames: leads,
        leadName: leadContact.leadName.trim() || null,
        phone: leadContact.phone.trim() || null,
        email: leadContact.email.trim() || null,
      },
    });
  };

  const setNewLeadContact = (field: CrewContactField, value: string) => {
    const next = { ...leadContact, [field]: value };
    setLeadContact(next);
    if (newContactAttempted) setNewContactErrors(validateCrewContact(next));
  };

  const availableTypes = companies.data?.flatMap(company => company.crewTypes) ?? [];
  const assignedTypeIds = new Set(detail.crewGroups.map(group => group.crewTypeId));
  const unassignedTypes = availableTypes.filter(type => !assignedTypeIds.has(type.id));
  const routeErrors = {
    start: routeStart.trim() ? undefined : "Enter or pick the start station.",
    end: !routeEnd.trim() ? "Enter or pick the end station."
      : routeEnd.trim().toLowerCase() === routeStart.trim().toLowerCase() ? "Choose a different station from the start." : undefined,
  };
  const rangeErrors = {
    start: rangeStart ? undefined : "Choose the range start splice.",
    end: rangeEnd ? undefined : "Choose the range end splice.",
  };

  const addRoute = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setRouteAttempted(true);
    // An INVALID trace already shows its reason under the endpoints.
    if (routeErrors.start || routeErrors.end || routeCheck?.status === "INVALID") return;
    setRouteAttempted(false);
    update.mutate({ path: `/fiber-incidents/${incidentId}/routes`, body: { startSpliceId: routeStart, endSpliceId: routeEnd } });
  };

  const restoreRange = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setRangeAttempted(true);
    if (rangeErrors.start || rangeErrors.end) return;
    setRangeAttempted(false);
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
        <h4 className="text-[11px] font-semibold text-fg-secondary">Company / crew-type groups</h4>
        {companies.error && <p role="alert" className="text-[11px] text-accent-red">{getApiErrorMessage(companies.error, "Configured crew types could not be loaded.")}</p>}
        {detail.crewGroups.map(group => <CrewGroupCard key={group.id} group={group} pending={update.isPending}
          serverErrors={crewGroupContactErrors[group.id] ?? {}}
          onSave={(count, leads, contact) => update.mutate({
            method: "put",
            path: `/fiber-incidents/${incidentId}/crew-groups/${group.id}`,
            body: {
              crewCount: count,
              leadNames: leads,
              leadName: contact.leadName.trim() || null,
              phone: contact.phone.trim() || null,
              email: contact.email.trim() || null,
            },
          })}
          onMilestone={milestone => recordMilestone(group.id, milestone)} />)}
        {detail.crewGroups.length === 0 && <p className="text-[11px] text-fg-muted">No staffing groups assigned.</p>}
        <form onSubmit={addCrewGroup} noValidate className="grid gap-2 border border-line p-3 sm:grid-cols-2 xl:grid-cols-4">
          <Field label="Company / crew type" required>
            <Select required value={crewTypeId} onChange={event => setCrewTypeId(event.target.value)}>
              <option value="">Choose a type</option>
              {(companies.data ?? []).map(company => {
                const types = company.crewTypes.filter(type => !assignedTypeIds.has(type.id));
                return types.length ? <optgroup key={company.id} label={company.name}>
                  {types.map(type => <option key={type.id} value={type.id}>{type.name}</option>)}
                </optgroup> : null;
              })}
            </Select>
          </Field>
          <Field label="Crew count" required>
            <Input required type="number" min={1} max={500} step={1} value={crewCount} onChange={event => setCrewCount(event.target.value)} />
          </Field>
          <Field label="Lead names" required hint="One per line.">
            <Textarea required rows={2} maxLength={2600} value={leadNames} onChange={event => setLeadNames(event.target.value)} />
          </Field>
          <Field label="Lead name" error={newContactAttempted ? newContactErrors.leadName : undefined}>
            <Input maxLength={CONTACT_FIELD_LIMITS.name} value={leadContact.leadName}
              onChange={event => setNewLeadContact("leadName", event.target.value)} />
          </Field>
          <Field label="Lead phone" hint="Provide a phone number or email address."
            error={newContactAttempted ? newContactErrors.phone : undefined}>
            <Input type="tel" maxLength={CONTACT_FIELD_LIMITS.phone} autoComplete="tel" value={leadContact.phone}
              onChange={event => setNewLeadContact("phone", event.target.value)} />
          </Field>
          <Field label="Lead email" error={newContactAttempted ? newContactErrors.email : undefined}>
            <Input type="email" maxLength={CONTACT_FIELD_LIMITS.email} autoComplete="email" value={leadContact.email}
              onChange={event => setNewLeadContact("email", event.target.value)} />
          </Field>
          <div className="flex items-end">
            <Button size="sm" icon={Plus} type="submit"
              disabled={update.isPending || !unassignedTypes.length}>Add group</Button>
          </div>
          {companies.data?.length === 0 && <p className="text-[11px] text-fg-muted sm:col-span-2 xl:col-span-4">Configure companies and crew types in the Companies & Crew Types tab first.</p>}
        </form>
      </section>

      <section className="grid gap-2 sm:grid-cols-2">
        <form onSubmit={addRoute} noValidate className="grid content-start gap-2 border border-line p-3">
          <h4 className="text-[11px] font-semibold text-fg-secondary">Add connected damage route</h4>
          <FiberRouteEndpointPicker startId={routeStart} endId={routeEnd} onStartIdChange={setRouteStart} onEndIdChange={setRouteEnd}
            onRouteCheck={setRouteCheck} startError={routeAttempted ? routeErrors.start : undefined} endError={routeAttempted ? routeErrors.end : undefined} />
          <Button size="sm" type="submit" disabled={update.isPending}>Query and add route</Button>
        </form>
        <form onSubmit={restoreRange} noValidate className="grid content-start gap-2 border border-line p-3">
          <h4 className="text-[11px] font-semibold text-fg-secondary">Restore a route range</h4>
          <Field label="Confirmed route" required>
            <Select required value={String(selectedRouteId || "")} onChange={event => {
              setRouteSnapshotId(event.target.value); setRangeStart(""); setRangeEnd("");
            }}>
              {readyRoutes.map(route => <option key={route.id} value={route.id}>{route.kind} · {route.startSpliceId} → {route.endSpliceId}</option>)}
            </Select>
          </Field>
          <Field label="Range start splice" required error={rangeAttempted ? rangeErrors.start : undefined}>
            <Select required value={rangeStart} onChange={event => setRangeStart(event.target.value)}>
              <option value="">Choose splice</option>{routeSplicePoints.map(point => <option key={point.id} value={point.gisFeatureId}>{point.name}</option>)}
            </Select>
          </Field>
          <Field label="Range end splice" required error={rangeAttempted ? rangeErrors.end : undefined}>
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

function CrewGroupCard({ group, pending, serverErrors, onSave, onMilestone }: {
  group: FiberIncidentCrewGroup;
  pending: boolean;
  serverErrors: CrewContactErrors;
  onSave: (count: number, leads: string[], contact: CrewContactValues) => void;
  onMilestone: (milestone: string) => void;
}) {
  const [count, setCount] = useState(String(group.crewCount));
  const [leadsText, setLeadsText] = useState(group.leadNames.join("\n"));
  const [contact, setContact] = useState<CrewContactValues>({
    leadName: group.leadName ?? "",
    phone: group.phone ?? "",
    email: group.email ?? "",
  });
  const [contactAttempted, setContactAttempted] = useState(false);
  const [milestone, setMilestone] = useState("DISPATCHED");
  const released = group.releasedAtUtc !== null;
  useEffect(() => {
    setCount(String(group.crewCount));
    setLeadsText(group.leadNames.join("\n"));
    setContact({
      leadName: group.leadName ?? "",
      phone: group.phone ?? "",
      email: group.email ?? "",
    });
    setContactAttempted(false);
  }, [group.crewCount, group.leadNames, group.leadName, group.phone, group.email]);

  const leads = leadsText.split(/\r?\n/).map(name => name.trim()).filter(Boolean);
  const parsedCount = Number(count);
  const contactErrors = contactAttempted ? validateCrewContact(contact) : serverErrors;
  const canSaveCore = Number.isInteger(parsedCount) && parsedCount >= 1 && parsedCount <= 500
    && leads.length > 0 && leads.length <= 20 && leads.every(name => name.length <= 128)
    && !released;
  const changed = parsedCount !== group.crewCount || leads.join("\n") !== group.leadNames.join("\n")
    || contact.leadName !== (group.leadName ?? "") || contact.phone !== (group.phone ?? "") || contact.email !== (group.email ?? "");
  const save = () => {
    setContactAttempted(true);
    if (hasCrewContactErrors(validateCrewContact(contact))) return;
    onSave(parsedCount, leads, contact);
  };
  const setLeadContact = (field: CrewContactField, value: string) => {
    setContact(current => ({ ...current, [field]: value }));
    setContactAttempted(true);
  };
  const timestamps = [
    group.dispatchedAtUtc && `Dispatched ${formatInChicago(group.dispatchedAtUtc)}`,
    group.onSiteAtUtc && `On site ${formatInChicago(group.onSiteAtUtc)}`,
    group.workStartedAtUtc && `Work started ${formatInChicago(group.workStartedAtUtc)}`,
    group.workCompletedAtUtc && `Work completed ${formatInChicago(group.workCompletedAtUtc)}`,
    group.releasedAtUtc && `Released ${formatInChicago(group.releasedAtUtc)}`,
  ].filter(Boolean);

  return (
    <article className="grid gap-3 border border-line p-3">
      <header className="flex flex-wrap items-baseline justify-between gap-2">
        <h5 className="text-xs font-semibold text-fg">{group.companyName} · {group.crewTypeName}</h5>
        <span className="text-[10px] text-fg-muted">
          {released ? "Released · no longer deployed" : group.workCompletedAtUtc ? "Work completed" : group.dispatchedAtUtc ? "Deployed" : "Assigned"}
        </span>
      </header>
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
        <Field label="Crew count">
          <Input type="number" min={1} max={500} step={1} value={count} disabled={released}
            onChange={event => setCount(event.target.value)} />
        </Field>
        <Field label="Lead names" hint="One per line.">
          <Textarea rows={2} maxLength={2600} value={leadsText} disabled={released}
            onChange={event => setLeadsText(event.target.value)} />
        </Field>
        <Field label="Lead name" error={contactErrors.leadName}>
          <Input maxLength={CONTACT_FIELD_LIMITS.name} value={contact.leadName} disabled={released}
            onChange={event => setLeadContact("leadName", event.target.value)} />
        </Field>
        <Field label="Lead phone" hint="Provide a phone number or email address." error={contactErrors.phone}>
          <Input type="tel" maxLength={CONTACT_FIELD_LIMITS.phone} autoComplete="tel" value={contact.phone} disabled={released}
            onChange={event => setLeadContact("phone", event.target.value)} />
        </Field>
        <Field label="Lead email" error={contactErrors.email}>
          <Input type="email" maxLength={CONTACT_FIELD_LIMITS.email} autoComplete="email" value={contact.email} disabled={released}
            onChange={event => setLeadContact("email", event.target.value)} />
        </Field>
        <div className="flex items-end">
          <Button size="sm" disabled={pending || !canSaveCore || !changed}
            onClick={save}>Save group</Button>
        </div>
      </div>
      {timestamps.length > 0 && <p className="text-[10px] text-fg-muted">{timestamps.join(" · ")}</p>}
      {!released && (
        <div className="flex flex-wrap items-end gap-2 border-t border-line pt-2">
          <Field label="Record milestone">
            <Select value={milestone} onChange={event => setMilestone(event.target.value)}>
              <option value="DISPATCHED">Dispatched</option>
              <option value="ON_SITE">On site</option>
              <option value="WORK_STARTED">Work started</option>
              <option value="WORK_COMPLETED">Work completed</option>
              <option value="RELEASED">Released</option>
            </Select>
          </Field>
          <Button size="sm" disabled={pending} onClick={() => onMilestone(milestone)}>Record now</Button>
          <span className="text-[10px] text-fg-muted">Timestamp is set automatically. Released is terminal and does not require Work completed.</span>
        </div>
      )}
    </article>
  );
}
