import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, Check, Plus, Trash2 } from "lucide-react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Field, Input, Select, Textarea } from "../../components/ui/Form";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import { COMPANIES_KEY, type CreateFiberIncidentInput, type FiberIncident, type FiberIncidentDetailResponse, type IncidentCompany, type NetworkOrderCircuit } from "./fiberIncidents";
import { FiberRouteEndpointPicker, type FiberRouteCheck } from "./FiberRouteEndpointPicker";
import { CONTACT_FIELD_LIMITS } from "../../utils/contactValidation";
import { readFieldValidation, validateCrewContact, type CrewContactField } from "./crewContactValidation";

interface CrewGroupForm {
  crewTypeId: string;
  crewCount: string;
  leadNames: string;
  leadName: string;
  phone: string;
  email: string;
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

/** Field errors for one wizard step; group fields are keyed `group.<index>.<field>`. */
function stepErrors(step: number, form: IncidentForm, groups: CrewGroupForm[], route: FiberRouteCheck | null): Errors {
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
    const typeIds: string[] = [];
    groups.forEach((group, index) => {
      if (!group.crewTypeId || Number(group.crewTypeId) <= 0) errors[`group.${index}.crewTypeId`] = "Choose a company and crew type.";
      else typeIds.push(group.crewTypeId);
      const count = Number(group.crewCount);
      if (!Number.isInteger(count) || count < 1 || count > 500) errors[`group.${index}.crewCount`] = "Enter a count from 1 to 500.";
      const leads = group.leadNames.split(/\r?\n/).map(name => name.trim()).filter(Boolean);
      if (leads.length === 0 || leads.length > 20 || leads.some(name => name.length > 128)) {
        errors[`group.${index}.leadNames`] = "Enter 1–20 lead names, up to 128 characters each (one per line).";
      } else if (new Set(leads.map(name => name.toLocaleLowerCase())).size !== leads.length) {
        errors[`group.${index}.leadNames`] = "Lead names must not contain duplicates.";
      }
      const contactErrors = validateCrewContact({
        leadName: group.leadName,
        phone: group.phone,
        email: group.email,
      });
      for (const [field, message] of Object.entries(contactErrors)) {
        if (message) errors[`group.${index}.${field}`] = message;
      }
    });
    if (new Set(typeIds).size !== typeIds.length) errors.groups = "A company/crew-type group can be added only once.";
  }
  return errors;
}

const STEPS = ["Outage endpoints", "On-site contact", "Circuits", "Initial staffing", "Review and create"] as const;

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
  const [groups, setGroups] = useState<CrewGroupForm[]>([]);
  const [serverGroupErrors, setServerGroupErrors] = useState<Errors>({});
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
  const companies = useQuery({
    queryKey: COMPANIES_KEY,
    queryFn: () => api.get<IncidentCompany[]>("/fiber-incidents/companies").then(response => response.data),
    enabled: open,
    staleTime: 30_000,
  });
  const create = useMutation({
    mutationFn: (input: CreateFiberIncidentInput) => api.post<FiberIncidentDetailResponse>("/fiber-incidents", input).then(response => response.data.incident),
    onSuccess: incident => { onCreated(incident); onClose(); },
    onError: reason => {
      const fieldProblem = readFieldValidation(reason);
      const groupErrors: Errors = {};
      for (const field of fieldProblem?.fields ?? []) {
        const match = /^initialCrewGroups\[(\d+)\]\.(leadName|phone|email)$/.exec(field);
        if (match && fieldProblem) groupErrors[`group.${match[1]}.${match[2] as CrewContactField}`] = fieldProblem.message;
      }
      if (Object.keys(groupErrors).length) {
        setServerGroupErrors(groupErrors);
        setIndex(3);
        setAttemptedStep(3);
        setError(null);
        return;
      }
      const message = getApiErrorMessage(reason, "The incident could not be created.");
      // Route rejections belong to the endpoints step, so take the operator back there.
      if (/station ID|GlobalID|route/i.test(message)) setIndex(0);
      setError(message);
    },
  });

  const errors = attemptedStep === index
    ? { ...stepErrors(index, form, groups, routeCheck), ...serverGroupErrors }
    : {};
  const goTo = (step: number) => { setError(null); setAttemptedStep(null); setIndex(step); };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (Object.keys(stepErrors(index, form, groups, routeCheck)).length) {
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
      initialCrewGroups: groups.map(group => ({
        crewTypeId: Number(group.crewTypeId),
        crewCount: Number(group.crewCount),
        leadNames: group.leadNames.split(/\r?\n/).map(name => name.trim()).filter(Boolean),
        leadName: group.leadName.trim() || null,
        phone: group.phone.trim() || null,
        email: group.email.trim() || null,
      })),
    });
  };

  const setField = <K extends keyof IncidentForm,>(field: K, value: IncidentForm[K]) =>
    setForm(current => ({ ...current, [field]: value }));
  const setGroup = <K extends keyof CrewGroupForm,>(groupIndex: number, field: K, value: CrewGroupForm[K]) => {
    setServerGroupErrors({});
    setGroups(current => current.map((group, position) => position === groupIndex ? { ...group, [field]: value } : group));
  };

  const selectedOrders = (orders.data ?? []).filter(order => form.circuitIds.includes(order.id));
  const crewTypes = companies.data?.flatMap(company => company.crewTypes) ?? [];
  const groupName = (group: CrewGroupForm) => {
    const type = crewTypes.find(candidate => candidate.id === Number(group.crewTypeId));
    return type ? `${type.companyName} · ${type.name}` : "Choose crew type";
  };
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
              <h2 className="text-xs font-semibold text-fg">Initial company / crew-type groups <span className="font-normal text-fg-muted">(optional)</span></h2>
              <Button size="sm" icon={Plus} disabled={!crewTypes.length}
                onClick={() => {
                  setServerGroupErrors({});
                  setGroups(current => [...current, {
                    crewTypeId: "", crewCount: "1", leadNames: "", leadName: "", phone: "", email: "",
                  }]);
                }}>Add group</Button>
            </div>
            {companies.isLoading && <p role="status" className="text-[11px] text-fg-muted">Loading configured crew types…</p>}
            {companies.error && <p role="alert" className="text-[11px] text-accent-red">{getApiErrorMessage(companies.error, "Configured crew types could not be loaded.")}</p>}
            {!companies.isLoading && !companies.error && crewTypes.length === 0
              && <p className="text-[11px] text-fg-muted">No crew types are configured yet. An authorized manager can add companies and crew types in the Companies & Crew Types tab.</p>}
            {groups.length === 0 && <p className="text-xs text-fg-muted">No staffing groups yet. You can also add groups after the incident is created.</p>}
            {groups.map((group, position) => (
              <div key={position} className="grid gap-3 border border-line p-3 sm:grid-cols-2">
                <Field label="Company / crew type" required error={errors[`group.${position}.crewTypeId`]}>
                  <Select required value={group.crewTypeId} onChange={event => setGroup(position, "crewTypeId", event.target.value)}>
                    <option value="">Choose a crew type</option>
                    {(companies.data ?? []).map(company => (
                      <optgroup key={company.id} label={company.name}>
                        {company.crewTypes.map(type => <option key={type.id} value={type.id}>{type.name}</option>)}
                      </optgroup>
                    ))}
                  </Select>
                </Field>
                <Field label="Crew count" required error={errors[`group.${position}.crewCount`]}>
                  <Input required type="number" min={1} max={500} step={1} value={group.crewCount}
                    onChange={event => setGroup(position, "crewCount", event.target.value)} />
                </Field>
                <Field label="Lead names" required hint="Enter one or more names, one per line." error={errors[`group.${position}.leadNames`]} className="sm:col-span-2">
                  <Textarea required rows={2} maxLength={2600} value={group.leadNames}
                    onChange={event => setGroup(position, "leadNames", event.target.value)} />
                </Field>
                <Field label="Lead name" error={errors[`group.${position}.leadName`]}>
                  <Input maxLength={CONTACT_FIELD_LIMITS.name} value={group.leadName}
                    onChange={event => setGroup(position, "leadName", event.target.value)} />
                </Field>
                <Field label="Lead phone" hint="Provide a phone number or email address." error={errors[`group.${position}.phone`]}>
                  <Input type="tel" maxLength={CONTACT_FIELD_LIMITS.phone} autoComplete="tel" value={group.phone}
                    onChange={event => setGroup(position, "phone", event.target.value)} />
                </Field>
                <Field label="Lead email" error={errors[`group.${position}.email`]}>
                  <Input type="email" maxLength={CONTACT_FIELD_LIMITS.email} autoComplete="email" value={group.email}
                    onChange={event => setGroup(position, "email", event.target.value)} />
                </Field>
                <div className="sm:col-span-2">
                  <Button variant="ghost" size="sm" icon={Trash2} onClick={() => {
                    setServerGroupErrors({});
                    setGroups(current => current.filter((_, other) => other !== position));
                  }}>Remove group</Button>
                </div>
              </div>
            ))}
            {errors.groups && <p role="alert" className="text-[11px] text-accent-red">{errors.groups}</p>}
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
            <ReviewItem title="Initial staffing">
              {groups.length
                ? groups.map((group, position) => <p key={position}>
                    {groupName(group)} · {group.crewCount} {Number(group.crewCount) === 1 ? "crew" : "crews"}
                    · leads: {group.leadNames.split(/\r?\n/).map(name => name.trim()).filter(Boolean).join(", ")}
                    · lead contact: {[group.leadName, group.phone, group.email].filter(Boolean).join(" · ")}
                  </p>)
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
