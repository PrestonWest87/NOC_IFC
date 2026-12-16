import { useState, type FormEvent, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, Check, Plus, Trash2 } from "lucide-react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Field, Input, Select } from "../../components/ui/Form";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { CreateFiberIncidentInput, FiberIncident, FiberIncidentDetailResponse, NetworkOrderCircuit } from "./fiberIncidents";

interface CrewForm {
  crewType: "AECC" | "CONTRACTOR";
  companyName: string;
  crewName: string;
  leadName: string;
  email: string;
  phone: string;
}

interface IncidentForm {
  startedAt: string;
  aLocation: string;
  zLocation: string;
  startSpliceId: string;
  endSpliceId: string;
  onSiteContactName: string;
  onSiteContactPhone: string;
  onSiteContactEmail: string;
  circuitIds: number[];
}

const localDateTime = () => {
  const now = new Date();
  return new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
};

const STEPS = ["Outage endpoints", "On-site contact", "Circuits", "Crews", "Review and create"] as const;

const emptyForm = (): IncidentForm => ({
  startedAt: localDateTime(),
  aLocation: "",
  zLocation: "",
  startSpliceId: "",
  endSpliceId: "",
  onSiteContactName: "",
  onSiteContactPhone: "",
  onSiteContactEmail: "",
  circuitIds: [],
});

export function AddIncidentDialog({ open, onClose, onCreated }: {
  open: boolean;
  onClose: () => void;
  onCreated: (incident: FiberIncident) => void;
}) {
  const [form, setForm] = useState(emptyForm);
  const [crews, setCrews] = useState<CrewForm[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [index, setIndex] = useState(0);
  const orders = useQuery({
    queryKey: ["fiber-incidents", "network-orders"],
    queryFn: () => api.get<NetworkOrderCircuit[]>("/fiber-incidents/reference-data/network-orders").then(response => response.data),
    enabled: open,
    staleTime: 60_000,
  });
  const create = useMutation({
    mutationFn: (input: CreateFiberIncidentInput) => api.post<FiberIncidentDetailResponse>("/fiber-incidents", input).then(response => response.data.incident),
    onSuccess: incident => { onCreated(incident); onClose(); },
    onError: reason => setError(getApiErrorMessage(reason, "The incident could not be created.")),
  });

  // Each step renders only its own fields, so the browser's required/format checks validate one step per Next.
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const startedAt = new Date(form.startedAt);
    if (index === 0 && !Number.isFinite(startedAt.getTime())) {
      setError("Enter a valid incident start time.");
      return;
    }
    if (index === 1 && !form.onSiteContactPhone.trim() && !form.onSiteContactEmail.trim()) {
      setError("Enter an on-site contact phone or email address.");
      return;
    }
    setError(null);
    if (index < STEPS.length - 1) {
      setIndex(index + 1);
      return;
    }
    create.mutate({
      startedAt: startedAt.toISOString(),
      aLocation: form.aLocation,
      zLocation: form.zLocation,
      startSpliceId: form.startSpliceId,
      endSpliceId: form.endSpliceId,
      onSiteContactName: form.onSiteContactName,
      onSiteContactPhone: form.onSiteContactPhone || null,
      onSiteContactEmail: form.onSiteContactEmail || null,
      circuitIds: form.circuitIds,
      initialCrews: crews.map(crew => ({
        crewType: crew.crewType,
        companyName: crew.companyName || null,
        crewName: crew.crewName,
        leadName: crew.leadName || null,
        email: crew.email || null,
        phone: crew.phone || null,
      })),
    });
  };

  const setField = <K extends keyof IncidentForm,>(field: K, value: IncidentForm[K]) =>
    setForm(current => ({ ...current, [field]: value }));
  const setCrew = <K extends keyof CrewForm,>(index: number, field: K, value: CrewForm[K]) =>
    setCrews(current => current.map((crew, position) => position === index ? { ...crew, [field]: value } : crew));

  const selectedOrders = (orders.data ?? []).filter(order => form.circuitIds.includes(order.id));
  const startedLabel = new Date(form.startedAt).toLocaleString();

  return (
    <Dialog open={open} onClose={onClose} title={`Add fiber incident · ${STEPS[index]}`}
      description={`Step ${index + 1} of ${STEPS.length}. Nothing is saved until you create the incident on the last step. A confirmed network route will be snapshotted when available.`}
      size="lg" footer={<>
        <Button variant="ghost" onClick={onClose} className="mr-auto">Cancel</Button>
        {index > 0 && <Button icon={ArrowLeft} onClick={() => { setError(null); setIndex(index - 1); }}>Back</Button>}
        {index === STEPS.length - 1
          ? <Button variant="primary" icon={Check} type="submit" form="fiber-incident-form" loading={create.isPending}>Create incident</Button>
          : <Button variant="primary" icon={ArrowRight} type="submit" form="fiber-incident-form">Next</Button>}
      </>}>
      <ol aria-label="Steps" className="mb-4 flex flex-wrap gap-1.5">
        {STEPS.map((title, position) => (
          <li key={title} aria-current={position === index ? "step" : undefined}
            className={position === index ? "rounded-sm bg-accent-cyan/15 px-2 py-0.5 text-[11px] font-semibold text-fg" : "rounded-sm px-2 py-0.5 text-[11px] text-fg-muted"}>
            {title}
          </li>
        ))}
      </ol>
      <form id="fiber-incident-form" onSubmit={submit} className="grid gap-5">
        {index === 0 && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Incident start" required>
              <Input type="datetime-local" required autoFocus value={form.startedAt} onChange={event => setField("startedAt", event.target.value)} />
            </Field>
            <div className="hidden sm:block" />
            <Field label="A location" required>
              <Input required maxLength={255} value={form.aLocation} onChange={event => setField("aLocation", event.target.value)} />
            </Field>
            <Field label="Z location" required>
              <Input required maxLength={255} value={form.zLocation} onChange={event => setField("zLocation", event.target.value)} />
            </Field>
            <Field label="Start splice ID" required>
              <Input required maxLength={128} value={form.startSpliceId} onChange={event => setField("startSpliceId", event.target.value)} />
            </Field>
            <Field label="End splice ID" required>
              <Input required maxLength={128} value={form.endSpliceId} onChange={event => setField("endSpliceId", event.target.value)} />
            </Field>
          </div>
        )}

        {index === 1 && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="On-site contact name" required>
              <Input required autoFocus maxLength={128} value={form.onSiteContactName} onChange={event => setField("onSiteContactName", event.target.value)} />
            </Field>
            <div className="hidden sm:block" />
            <Field label="On-site contact phone" hint="Enter a phone number or email address.">
              <Input type="tel" maxLength={64} value={form.onSiteContactPhone} onChange={event => setField("onSiteContactPhone", event.target.value)} />
            </Field>
            <Field label="On-site contact email">
              <Input type="email" maxLength={254} value={form.onSiteContactEmail} onChange={event => setField("onSiteContactEmail", event.target.value)} />
            </Field>
          </div>
        )}

        {index === 2 && (
          <Field label="Network Orders / Circuits" hint={orders.isLoading ? "Loading reference data…" : "Optional. Select any affected circuits."}>
            <SearchableMultiSelect label="Network Orders / Circuits" value={form.circuitIds.map(String)} placeholder="Search circuits"
              onChange={values => setField("circuitIds", values.map(Number))}
              options={(orders.data ?? []).map(order => ({ value: String(order.id), label: `${order.circuitNetworkOrderId} · ${order.company} · ${order.aLocation} → ${order.zLocation}` }))} />
            {orders.error && <p role="alert" className="text-[11px] text-accent-red">{getApiErrorMessage(orders.error, "Circuit references could not be loaded.")}</p>}
          </Field>
        )}

        {index === 3 && (
          <section className="grid gap-3">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-xs font-semibold text-fg">Initial crews <span className="font-normal text-fg-muted">(optional)</span></h2>
              <Button size="sm" icon={Plus} onClick={() => setCrews(current => [...current, { crewType: "AECC", companyName: "", crewName: "", leadName: "", email: "", phone: "" }])}>Add crew</Button>
            </div>
            {crews.length === 0 && <p className="text-xs text-fg-muted">No crews yet. You can also add crews after the incident is created.</p>}
            {crews.map((crew, position) => (
              <div key={position} className="grid gap-3 border border-line p-3 sm:grid-cols-2">
                <Field label="Crew type" required>
                  <Select value={crew.crewType} onChange={event => setCrew(position, "crewType", event.target.value as CrewForm["crewType"])}>
                    <option value="AECC">AECC</option>
                    <option value="CONTRACTOR">Contractor</option>
                  </Select>
                </Field>
                {crew.crewType === "CONTRACTOR" && <Field label="Company" required><Input required maxLength={128} value={crew.companyName} onChange={event => setCrew(position, "companyName", event.target.value)} /></Field>}
                <Field label="Crew name" required><Input required maxLength={128} value={crew.crewName} onChange={event => setCrew(position, "crewName", event.target.value)} /></Field>
                <Field label="Lead name"><Input maxLength={128} value={crew.leadName} onChange={event => setCrew(position, "leadName", event.target.value)} /></Field>
                <Field label="Crew email"><Input type="email" maxLength={254} value={crew.email} onChange={event => setCrew(position, "email", event.target.value)} /></Field>
                <Field label="Crew phone"><Input type="tel" maxLength={64} value={crew.phone} onChange={event => setCrew(position, "phone", event.target.value)} /></Field>
                <div className="sm:col-span-2">
                  <Button variant="ghost" size="sm" icon={Trash2} onClick={() => setCrews(current => current.filter((_, other) => other !== position))}>Remove crew</Button>
                </div>
              </div>
            ))}
          </section>
        )}

        {index === 4 && (
          <dl className="grid gap-2 text-xs">
            <ReviewItem title="Outage endpoints">
              <p>Started {startedLabel}</p>
              <p>{form.aLocation} → {form.zLocation}</p>
              <p><span className="text-fg-muted">Splices:</span> {form.startSpliceId} → {form.endSpliceId}</p>
            </ReviewItem>
            <ReviewItem title="On-site contact">
              <p>{[form.onSiteContactName, form.onSiteContactPhone, form.onSiteContactEmail].filter(Boolean).join(" · ")}</p>
            </ReviewItem>
            <ReviewItem title="Circuits">
              {selectedOrders.length
                ? selectedOrders.map(order => <p key={order.id}>{order.circuitNetworkOrderId} · {order.company}</p>)
                : <p>None</p>}
            </ReviewItem>
            <ReviewItem title="Crews">
              {crews.length
                ? crews.map((crew, position) => <p key={position}>{crew.crewName} · {crew.crewType === "CONTRACTOR" ? crew.companyName : "AECC"}{crew.leadName && ` · ${crew.leadName}`}</p>)
                : <p>None</p>}
            </ReviewItem>
          </dl>
        )}

        {error && <p role="alert" className="border border-accent-red/40 bg-accent-red/10 px-3 py-2 text-xs text-accent-red">{error}</p>}
      </form>
    </Dialog>
  );
}

function ReviewItem({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="rounded-sm border border-line p-3">
      <dt className="font-semibold text-fg">{title}</dt>
      <div className="mt-1 grid gap-0.5 text-fg-secondary">{children}</div>
    </div>
  );
}
