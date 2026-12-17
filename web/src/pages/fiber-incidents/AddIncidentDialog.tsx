import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, Check, Plus, Trash2 } from "lucide-react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Field, Input, Select } from "../../components/ui/Form";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import type { CreateFiberIncidentInput, FiberIncident, FiberIncidentDetailResponse, NetworkOrderCircuit } from "./fiberIncidents";
import { FiberRouteEndpointPicker, type FiberRouteCheck } from "./FiberRouteEndpointPicker";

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

type Errors = Partial<Record<string, string>>;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Field errors for one wizard step; crew fields are keyed `crew.<index>.<field>`. */
function stepErrors(step: number, form: IncidentForm, crews: CrewForm[], route: FiberRouteCheck | null): Errors {
  const errors: Errors = {};
  if (step === 0) {
    if (!Number.isFinite(new Date(form.startedAt).getTime())) errors.startedAt = "Enter when the outage started.";
    if (!form.aLocation.trim()) errors.aLocation = "Enter the A location.";
    if (!form.zLocation.trim()) errors.zLocation = "Enter the Z location.";
    if (!form.startSpliceId.trim()) errors.startSpliceId = "Enter or pick the start station.";
    if (!form.endSpliceId.trim()) errors.endSpliceId = "Enter or pick the end station.";
    else if (form.endSpliceId.trim().toLowerCase() === form.startSpliceId.trim().toLowerCase()) errors.endSpliceId = "Choose a different station from the start.";
    // The picker shows the reason under the map; this only stops Next.
    if (route?.status === "INVALID") errors.route = route.message ?? "These stations do not identify one route.";
  }
  if (step === 1) {
    if (!form.onSiteContactName.trim()) errors.onSiteContactName = "Enter the on-site contact's name.";
    if (!form.onSiteContactPhone.trim() && !form.onSiteContactEmail.trim()) {
      errors.onSiteContactPhone = errors.onSiteContactEmail = "Enter a phone number or an email address.";
    } else if (form.onSiteContactEmail.trim() && !EMAIL.test(form.onSiteContactEmail.trim())) {
      errors.onSiteContactEmail = "Enter a valid email address.";
    }
  }
  if (step === 3) {
    crews.forEach((crew, index) => {
      if (crew.crewType === "CONTRACTOR" && !crew.companyName.trim()) errors[`crew.${index}.companyName`] = "Enter the contractor's company.";
      if (!crew.crewName.trim()) errors[`crew.${index}.crewName`] = "Enter a crew name.";
      if (crew.email.trim() && !EMAIL.test(crew.email.trim())) errors[`crew.${index}.email`] = "Enter a valid email address.";
    });
  }
  return errors;
}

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
  // Errors show once Next has been pressed on the current step, then update as fields are fixed.
  const [attemptedStep, setAttemptedStep] = useState<number | null>(null);
  const [routeCheck, setRouteCheck] = useState<FiberRouteCheck | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const orders = useQuery({
    queryKey: ["fiber-incidents", "network-orders"],
    queryFn: () => api.get<NetworkOrderCircuit[]>("/fiber-incidents/reference-data/network-orders").then(response => response.data),
    enabled: open,
    staleTime: 60_000,
  });
  const create = useMutation({
    mutationFn: (input: CreateFiberIncidentInput) => api.post<FiberIncidentDetailResponse>("/fiber-incidents", input).then(response => response.data.incident),
    onSuccess: incident => { onCreated(incident); onClose(); },
    onError: reason => {
      const message = getApiErrorMessage(reason, "The incident could not be created.");
      // Route rejections belong to the endpoints step, so take the operator back there.
      if (/station ID|GlobalID|route/i.test(message)) setIndex(0);
      setError(message);
    },
  });

  const errors = attemptedStep === index ? stepErrors(index, form, crews, routeCheck) : {};
  const goTo = (step: number) => { setError(null); setAttemptedStep(null); setIndex(step); };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (Object.keys(stepErrors(index, form, crews, routeCheck)).length) {
      setAttemptedStep(index);
      // Move focus to the first flagged field once its error has rendered.
      requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>("[aria-invalid='true']")?.focus());
      return;
    }
    if (index < STEPS.length - 1) {
      goTo(index + 1);
      return;
    }
    setError(null);
    const startedAt = new Date(form.startedAt);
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
    // A stray click or Escape must not discard a five-step form.
    <Dialog open={open} onClose={onClose} dismissible={false} title={`Add fiber incident · ${STEPS[index]}`}
      description={`Step ${index + 1} of ${STEPS.length}. Nothing is saved until you create the incident on the last step. A confirmed network route will be snapshotted when available.`}
      size="lg" footer={<>
        <Button variant="ghost" onClick={onClose} className="mr-auto">Cancel</Button>
        {index > 0 && <Button icon={ArrowLeft} onClick={() => goTo(index - 1)}>Back</Button>}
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
      <form id="fiber-incident-form" ref={formRef} onSubmit={submit} noValidate className="grid gap-5">
        {index === 0 && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Incident start" required error={errors.startedAt}>
              <Input type="datetime-local" required autoFocus value={form.startedAt} onChange={event => setField("startedAt", event.target.value)} />
            </Field>
            <div className="hidden sm:block" />
            <Field label="A location" required error={errors.aLocation}>
              <Input required maxLength={255} value={form.aLocation} onChange={event => setField("aLocation", event.target.value)} />
            </Field>
            <Field label="Z location" required error={errors.zLocation}>
              <Input required maxLength={255} value={form.zLocation} onChange={event => setField("zLocation", event.target.value)} />
            </Field>
            <FiberRouteEndpointPicker layout="wide" startId={form.startSpliceId} endId={form.endSpliceId}
              onStartIdChange={value => setField("startSpliceId", value)}
              onEndIdChange={value => setField("endSpliceId", value)}
              onRouteCheck={setRouteCheck} startError={errors.startSpliceId} endError={errors.endSpliceId} />
          </div>
        )}

        {index === 1 && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="On-site contact name" required error={errors.onSiteContactName}>
              <Input required autoFocus maxLength={128} value={form.onSiteContactName} onChange={event => setField("onSiteContactName", event.target.value)} />
            </Field>
            <div className="hidden sm:block" />
            <Field label="On-site contact phone" hint="Enter a phone number or email address." error={errors.onSiteContactPhone}>
              <Input type="tel" maxLength={64} value={form.onSiteContactPhone} onChange={event => setField("onSiteContactPhone", event.target.value)} />
            </Field>
            <Field label="On-site contact email" error={errors.onSiteContactEmail}>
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
                {crew.crewType === "CONTRACTOR" && <Field label="Company" required error={errors[`crew.${position}.companyName`]}><Input required maxLength={128} value={crew.companyName} onChange={event => setCrew(position, "companyName", event.target.value)} /></Field>}
                <Field label="Crew name" required error={errors[`crew.${position}.crewName`]}><Input required maxLength={128} value={crew.crewName} onChange={event => setCrew(position, "crewName", event.target.value)} /></Field>
                <Field label="Lead name"><Input maxLength={128} value={crew.leadName} onChange={event => setCrew(position, "leadName", event.target.value)} /></Field>
                <Field label="Crew email" error={errors[`crew.${position}.email`]}><Input type="email" maxLength={254} value={crew.email} onChange={event => setCrew(position, "email", event.target.value)} /></Field>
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
              <p><span className="text-fg-muted">Station IDs:</span> {form.startSpliceId} → {form.endSpliceId}</p>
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
