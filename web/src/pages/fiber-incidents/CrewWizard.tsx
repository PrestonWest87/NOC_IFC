import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Check } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Dialog } from "../../components/ui/Dialog";
import { Field, Input, Select } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { CREW_IDENTITIES_KEY, type IncidentCrewIdentity } from "./fiberIncidents";

const STEPS = ["Crew", "Contact", "Review and create"] as const;
const EDIT_STEPS = ["Crew", "Contact", "Review and save"] as const;
type CrewType = IncidentCrewIdentity["crewType"];

/**
 * Step-by-step crew creation, like the Add incident wizard: each step renders only its own fields, so the browser's
 * required/format checks gate Next. Nothing is saved until the last step. With `editing` it updates that crew instead;
 * incidents it is already assigned to keep their snapshot. Needs Manage Fiber Incidents.
 */
export function CrewWizard({ editing, onClose, onCreated }: {
  editing?: IncidentCrewIdentity;
  onClose: () => void;
  onCreated?: (crew: IncidentCrewIdentity) => void;
}) {
  const queryClient = useQueryClient();
  const [index, setIndex] = useState(0);
  const [crew, setCrew] = useState({
    crewType: editing?.crewType ?? "AECC" as CrewType,
    companyName: editing?.crewType === "CONTRACTOR" ? editing.companyName ?? "" : "",
    crewName: editing?.crewName ?? "",
    leadName: editing?.leadName ?? "",
    email: editing?.email ?? "",
    phone: editing?.phone ?? "",
  });
  const steps = editing ? EDIT_STEPS : STEPS;
  const [error, setError] = useState<string | null>(null);
  const set = <K extends keyof typeof crew,>(field: K, value: (typeof crew)[K]) => setCrew(current => ({ ...current, [field]: value }));
  const contractor = crew.crewType === "CONTRACTOR";

  const save = useMutation({
    mutationFn: () => {
      const body = {
        crewType: crew.crewType, companyName: contractor ? crew.companyName : null, crewName: crew.crewName,
        leadName: crew.leadName || null, email: crew.email || null, phone: crew.phone || null,
      };
      return (editing
        ? api.put<IncidentCrewIdentity>(`/fiber-incidents/crew-identities/${editing.id}`, body)
        : api.post<IncidentCrewIdentity>("/fiber-incidents/crew-identities", body)).then(response => response.data);
    },
    onSuccess: saved => {
      void queryClient.invalidateQueries({ queryKey: CREW_IDENTITIES_KEY });
      toast({ tone: "success", title: `Crew ${saved.crewName} ${editing ? "saved" : "added"}` });
      onCreated?.(saved);
      onClose();
    },
    onError: reason => setError(getApiErrorMessage(reason, editing ? "The crew could not be saved." : "The crew could not be created.")),
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    if (index < steps.length - 1) setIndex(index + 1);
    else save.mutate();
  };

  return (
    <Dialog open onClose={onClose} title={`${editing ? "Edit crew" : "New crew"} · ${steps[index]}`}
      description={`Step ${index + 1} of ${steps.length}. Nothing is saved until you ${editing ? "save" : "create"} the crew on the last step.`}
      footer={<>
        <Button variant="ghost" onClick={onClose} className="mr-auto">Cancel</Button>
        {index > 0 && <Button icon={ArrowLeft} onClick={() => { setError(null); setIndex(index - 1); }}>Back</Button>}
        {index === steps.length - 1
          ? <Button variant="primary" icon={Check} type="submit" form="crew-wizard-form" loading={save.isPending}>{editing ? "Save crew" : "Create crew"}</Button>
          : <Button variant="primary" icon={ArrowRight} type="submit" form="crew-wizard-form">Next</Button>}
      </>}>
      <ol aria-label="Steps" className="mb-4 flex flex-wrap gap-1.5">
        {steps.map((title, position) => (
          <li key={title} aria-current={position === index ? "step" : undefined}
            className={position === index ? "rounded-sm bg-accent-cyan/15 px-2 py-0.5 text-[11px] font-semibold text-fg" : "rounded-sm px-2 py-0.5 text-[11px] text-fg-muted"}>
            {title}
          </li>
        ))}
      </ol>
      <form id="crew-wizard-form" onSubmit={submit} className="grid gap-3">
        {index === 0 && <>
          <Field label="Crew type" required hint={contractor ? "Contractor crews belong to an outside company." : "An in-house AECC crew."}>
            <Select autoFocus value={crew.crewType} onChange={event => set("crewType", event.target.value as CrewType)}>
              <option value="AECC">AECC</option>
              <option value="CONTRACTOR">Contractor</option>
            </Select>
          </Field>
          {contractor && <Field label="Company" required><Input required maxLength={128} value={crew.companyName} onChange={event => set("companyName", event.target.value)} /></Field>}
          <Field label="Crew name" required hint="How dispatchers will pick this crew, for example Splice Team 3.">
            <Input required maxLength={128} value={crew.crewName} onChange={event => set("crewName", event.target.value)} />
          </Field>
          <Field label="Lead name"><Input maxLength={128} value={crew.leadName} onChange={event => set("leadName", event.target.value)} /></Field>
        </>}

        {index === 1 && <>
          <Field label="Email" hint="Optional."><Input type="email" autoFocus maxLength={254} value={crew.email} onChange={event => set("email", event.target.value)} /></Field>
          <Field label="Phone" hint="Optional."><Input type="tel" maxLength={64} value={crew.phone} onChange={event => set("phone", event.target.value)} /></Field>
        </>}

        {index === 2 && editing && <p className="text-xs text-fg-muted">Incidents this crew is already assigned to keep the details it had when assigned.</p>}
        {index === 2 && (
          <dl className="grid gap-2 rounded-sm border border-line p-3 text-xs sm:grid-cols-[auto_1fr] sm:gap-x-4">
            {[
              ["Crew", crew.crewName],
              ["Type", contractor ? `Contractor · ${crew.companyName}` : "AECC"],
              ["Lead", crew.leadName],
              ["Email", crew.email],
              ["Phone", crew.phone],
            ].map(([label, value]) => <div key={label} className="contents"><dt className="text-fg-muted">{label}</dt><dd className="text-fg">{value || "—"}</dd></div>)}
          </dl>
        )}

        {error && <p role="alert" className="border border-accent-red/40 bg-accent-red/10 px-3 py-2 text-xs text-accent-red">{error}</p>}
      </form>
    </Dialog>
  );
}
