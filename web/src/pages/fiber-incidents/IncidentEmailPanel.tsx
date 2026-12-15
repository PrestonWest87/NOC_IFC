import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Send, Trash2 } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { EmptyState } from "../../components/ui/Data";
import { Field, Input, Textarea } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { IncidentCommunicationUpdateInput, IncidentCommunicationView } from "./fiberIncidents";

export function IncidentEmailPanel({ incidentId }: { incidentId: number }) {
  const queryClient = useQueryClient();
  const queryKey = ["fiber-incidents", "communications", incidentId];
  const communications = useQuery({
    queryKey,
    queryFn: () => api.get<IncidentCommunicationView[]>(`/fiber-incidents/${incidentId}/communications`).then(response => response.data),
    staleTime: 5_000,
  });
  const create = useMutation({
    mutationFn: () => api.post<IncidentCommunicationView>(`/fiber-incidents/${incidentId}/communications`).then(response => response.data),
    onSuccess: () => { void queryClient.invalidateQueries({ queryKey }); },
  });
  const latestDraft = communications.data?.find(item => item.communication.state !== "SENT") ?? null;

  return (
    <section className="grid gap-3 border-t border-line pt-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h3 className="text-xs font-semibold text-fg">Affected-party updates</h3>
          <p className="mt-0.5 text-[10px] text-fg-muted">Company-specific circuit details stay with that company's recipients.</p>
        </div>
        {!latestDraft && <Button size="sm" icon={Plus} loading={create.isPending} onClick={() => create.mutate()}>New update draft</Button>}
      </div>
      {communications.isLoading ? <p className="text-xs text-fg-muted" role="status">Loading update history…</p>
        : communications.error ? <p className="text-xs text-accent-red" role="alert">{getApiErrorMessage(communications.error, "Update history could not be loaded.")}</p>
          : latestDraft ? <CommunicationEditor key={`${latestDraft.communication.id}-${latestDraft.communication.updatedAtUtc}`}
              incidentId={incidentId} item={latestDraft}
              onChanged={() => { void queryClient.invalidateQueries({ queryKey }); }} />
            : <EmptyState title="No incident updates yet" description="Create an editable draft to begin." />}
      {(communications.data ?? []).some(item => item.deliveries.length > 0) && (
        <div className="grid gap-1 border-t border-line pt-3">
          <h4 className="text-[11px] font-semibold text-fg-secondary">Delivery history</h4>
          {(communications.data ?? []).flatMap(item => item.deliveries.map(delivery => (
            <p key={delivery.id} className="text-[10px] text-fg-muted">
              {delivery.company ?? "Manual recipients"} · {delivery.status}
              {delivery.operationalEmailId ? ` · Operational Email #${delivery.operationalEmailId}` : ""}
              {delivery.failureDetail ? ` · ${delivery.failureDetail}` : ""}
            </p>
          )))}
        </div>
      )}
      {create.error && <p role="alert" className="text-[11px] text-accent-red">{getApiErrorMessage(create.error, "The update draft could not be created.")}</p>}
    </section>
  );
}

interface EditableGroup {
  company: string | null;
  recipients: string;
  circuits: IncidentCommunicationView["previews"][number]["circuits"];
}

function CommunicationEditor({ incidentId, item, onChanged }: {
  incidentId: number;
  item: IncidentCommunicationView;
  onChanged: () => void;
}) {
  const [subject, setSubject] = useState(item.communication.subject);
  const [body, setBody] = useState(item.communication.body);
  const [groups, setGroups] = useState<EditableGroup[]>(() => item.previews.map(preview => ({
    company: preview.company,
    recipients: preview.recipients.join(", "),
    circuits: preview.circuits,
  })));
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const update = useMutation({
    mutationFn: (input: IncidentCommunicationUpdateInput) => api.put<IncidentCommunicationView>(
      `/fiber-incidents/${incidentId}/communications/${item.communication.id}`, input).then(response => response.data),
    onSuccess: () => { setError(null); onChanged(); },
    onError: reason => setError(getApiErrorMessage(reason, "The draft could not be saved.")),
  });
  const send = useMutation({
    mutationFn: () => api.post<IncidentCommunicationView>(
      `/fiber-incidents/${incidentId}/communications/${item.communication.id}/send`).then(response => response.data),
    onSuccess: () => { setError(null); setConfirmOpen(false); onChanged(); },
    onError: reason => setError(getApiErrorMessage(reason, "The incident update could not be sent.")),
  });
  const value = (): IncidentCommunicationUpdateInput => ({
    subject,
    body,
    groups: groups.map(group => ({
      company: group.company,
      recipients: group.recipients.split(/[;,]/).map(value => value.trim()).filter(Boolean),
    })),
  });
  const savedGroups = item.previews.map(preview => ({
    company: preview.company,
    recipients: preview.recipients.join(", "),
  }));
  const dirty = subject !== item.communication.subject || body !== item.communication.body
    || JSON.stringify(groups.map(group => ({ company: group.company, recipients: group.recipients }))) !== JSON.stringify(savedGroups);
  const canSend = !dirty && groups.length > 0 && groups.every(group => group.recipients.split(/[;,]/).some(address => address.trim()));
  const stateEditable = item.communication.state !== "SENDING" && item.communication.state !== "SENT";

  const save = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    update.mutate(value());
  };

  return (
    <div className="grid gap-3 border border-line p-3">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[11px] font-semibold text-fg">Draft #{item.communication.id} · {item.communication.state}</p>
        {item.communication.state === "PARTIAL" || item.communication.state === "FAILED"
          ? <span className="text-[10px] text-accent-amber">Retry sends failed groups only.</span> : null}
      </div>
      <form onSubmit={save} className="grid gap-3">
        <Field label="Subject" required><Input required maxLength={250} disabled={!stateEditable} value={subject} onChange={event => setSubject(event.target.value)} /></Field>
        <Field label="Update body" required hint="This text is shared; circuit details are appended separately for each company.">
          <Textarea required maxLength={200_000} rows={5} disabled={!stateEditable} value={body} onChange={event => setBody(event.target.value)} />
        </Field>
        <section className="grid gap-2">
          <div className="flex items-center justify-between">
            <h4 className="text-[11px] font-semibold text-fg-secondary">Company recipient groups</h4>
            {stateEditable && <Button size="sm" icon={Plus} onClick={() => setGroups(current => current.some(group => group.company === null)
              ? current : [...current, { company: null, recipients: "", circuits: [] }])}>Add manual recipients</Button>}
          </div>
          {groups.map((group, index) => {
            const previewCircuits = group.circuits.map(circuit =>
              `${circuit.circuitNetworkOrderId} · ${circuit.aLocation} → ${circuit.zLocation}`).join("\n");
            const previewBody = previewCircuits ? `${body.trimEnd()}\n\nAffected circuits:\n${previewCircuits}` : body;
            return (
              <div key={`${group.company ?? "manual"}-${index}`} className="grid gap-2 border border-line p-2">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[10px] font-semibold text-fg-secondary">{group.company ?? "Manual recipient group"}</p>
                  {stateEditable && <Button variant="ghost" size="sm" icon={Trash2} onClick={() => setGroups(current => current.filter((_, position) => position !== index))}>Remove group</Button>}
                </div>
                <Field label="To recipients" hint={group.company ? "Only this company's circuit details are included." : "No circuit details are included."}>
                  <Input disabled={!stateEditable} placeholder="name@example.com, other@example.com" value={group.recipients}
                    onChange={event => setGroups(current => current.map((entry, position) => position === index ? { ...entry, recipients: event.target.value } : entry))} />
                </Field>
                <pre className="max-h-32 overflow-auto whitespace-pre-wrap border border-line bg-surface-raised p-2 text-[10px] text-fg-secondary">{previewBody}</pre>
              </div>
            );
          })}
        </section>
        {stateEditable && <Button size="sm" type="submit" loading={update.isPending}>Save reviewed draft</Button>}
      </form>
      {error && <p role="alert" className="border border-accent-red/40 bg-accent-red/10 px-2 py-1.5 text-[11px] text-accent-red">{error}</p>}
      {stateEditable && <Button variant="primary" size="sm" icon={Send} disabled={!canSend || update.isPending || send.isPending}
        onClick={() => setConfirmOpen(true)}>{item.communication.state === "PARTIAL" || item.communication.state === "FAILED" ? "Retry failed groups" : "Send reviewed update"}</Button>}

      <Dialog open={confirmOpen} onClose={() => setConfirmOpen(false)} title="Send incident update?"
        description="Operational Email will create a separate message for each company group. Verify each preview above before sending."
        footer={<>
          <Button onClick={() => setConfirmOpen(false)}>Cancel</Button>
          <Button variant="primary" loading={send.isPending} onClick={() => send.mutate()}>Confirm send</Button>
        </>}>
        <p className="text-xs text-fg-secondary">{groups.length} company group(s) · {subject}</p>
      </Dialog>
    </div>
  );
}
