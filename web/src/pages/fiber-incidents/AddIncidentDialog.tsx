import { useState, type FormEvent } from "react";
import { Plus, Trash2 } from "lucide-react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Field, Input, Select } from "../../components/ui/Form";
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

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!form.onSiteContactPhone.trim() && !form.onSiteContactEmail.trim()) {
      setError("Enter an on-site contact phone or email address.");
      return;
    }
    const startedAt = new Date(form.startedAt);
    if (!Number.isFinite(startedAt.getTime())) {
      setError("Enter a valid incident start time.");
      return;
    }
    setError(null);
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

  return (
    <Dialog open={open} onClose={onClose} title="Add fiber incident"
      description="Record the outage endpoints and on-site contact. A confirmed GIS route will be snapshotted when available."
      size="lg" footer={<>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="primary" type="submit" form="fiber-incident-form" loading={create.isPending}>Create incident</Button>
      </>}>
      <form id="fiber-incident-form" onSubmit={submit} className="grid gap-5">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Incident start" required>
            <Input type="datetime-local" required value={form.startedAt} onChange={event => setField("startedAt", event.target.value)} />
          </Field>
          <Field label="On-site contact name" required>
            <Input required maxLength={128} value={form.onSiteContactName} onChange={event => setField("onSiteContactName", event.target.value)} />
          </Field>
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
          <Field label="On-site contact phone" hint="Enter a phone number or email address.">
            <Input type="tel" maxLength={64} value={form.onSiteContactPhone} onChange={event => setField("onSiteContactPhone", event.target.value)} />
          </Field>
          <Field label="On-site contact email">
            <Input type="email" maxLength={254} value={form.onSiteContactEmail} onChange={event => setField("onSiteContactEmail", event.target.value)} />
          </Field>
        </div>

        <Field label="Network Orders / Circuits" hint={orders.isLoading ? "Loading reference data…" : "Select any affected circuits."}>
          <Select multiple size={5} value={form.circuitIds.map(String)} className="min-h-32"
            onChange={event => setField("circuitIds", Array.from(event.currentTarget.selectedOptions, option => Number(option.value)))}>
            {(orders.data ?? []).map(order => (
              <option key={order.id} value={order.id}>
                {order.circuitNetworkOrderId} · {order.company} · {order.aLocation} → {order.zLocation}
              </option>
            ))}
          </Select>
          {orders.error && <p role="alert" className="text-[11px] text-accent-red">{getApiErrorMessage(orders.error, "Circuit references could not be loaded.")}</p>}
        </Field>

        <section className="grid gap-3">
          <div className="flex items-center justify-between gap-3">
            <h2 className="text-xs font-semibold text-fg">Initial crews <span className="font-normal text-fg-muted">(optional)</span></h2>
            <Button size="sm" icon={Plus} onClick={() => setCrews(current => [...current, { crewType: "AECC", companyName: "", crewName: "", leadName: "", email: "", phone: "" }])}>Add crew</Button>
          </div>
          {crews.map((crew, index) => (
            <div key={index} className="grid gap-3 border border-line p-3 sm:grid-cols-2">
              <Field label="Crew type" required>
                <Select value={crew.crewType} onChange={event => setCrew(index, "crewType", event.target.value as CrewForm["crewType"])}>
                  <option value="AECC">AECC</option>
                  <option value="CONTRACTOR">Contractor</option>
                </Select>
              </Field>
              {crew.crewType === "CONTRACTOR" && <Field label="Company" required><Input required maxLength={128} value={crew.companyName} onChange={event => setCrew(index, "companyName", event.target.value)} /></Field>}
              <Field label="Crew name" required><Input required maxLength={128} value={crew.crewName} onChange={event => setCrew(index, "crewName", event.target.value)} /></Field>
              <Field label="Lead name"><Input maxLength={128} value={crew.leadName} onChange={event => setCrew(index, "leadName", event.target.value)} /></Field>
              <Field label="Crew email"><Input type="email" maxLength={254} value={crew.email} onChange={event => setCrew(index, "email", event.target.value)} /></Field>
              <Field label="Crew phone"><Input type="tel" maxLength={64} value={crew.phone} onChange={event => setCrew(index, "phone", event.target.value)} /></Field>
              <div className="sm:col-span-2">
                <Button variant="ghost" size="sm" icon={Trash2} onClick={() => setCrews(current => current.filter((_, position) => position !== index))}>Remove crew</Button>
              </div>
            </div>
          ))}
        </section>

        {error && <p role="alert" className="border border-accent-red/40 bg-accent-red/10 px-3 py-2 text-xs text-accent-red">{error}</p>}
      </form>
    </Dialog>
  );
}
