import { useState, type FormEvent } from "react";
import { Plus, Save, Trash2 } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/Data";
import { Field, Input } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import { CONTACT_FIELD_LIMITS, validateContactField } from "../../utils/contactValidation";
import { COMPANIES_KEY, type IncidentCompany, type IncidentCrewType } from "./fiberIncidents";

type CrewTypeField = "name" | "leadName" | "phone" | "email";
type CrewTypeValues = Record<CrewTypeField, string>;
type CrewTypePayload = { name: string; leadName: string | null; phone: string | null; email: string | null };
type CrewTypeErrors = Partial<Record<CrewTypeField, string>>;
type Request = {
  method: "post" | "put" | "delete";
  path: string;
  body?: unknown;
  scope?: "page" | "crewType";
};

const EMPTY_CREW_TYPE: CrewTypeValues = { name: "", leadName: "", phone: "", email: "" };

function isCrewTypeField(value: unknown): value is CrewTypeField {
  return value === "name" || value === "leadName" || value === "phone" || value === "email";
}

function crewTypeValuesFromRecord(type: IncidentCrewType): CrewTypeValues {
  return {
    name: type.name,
    leadName: type.leadName ?? "",
    phone: type.phone ?? "",
    email: type.email ?? "",
  };
}

function validateCrewType(values: CrewTypeValues): CrewTypeErrors {
  const errors: CrewTypeErrors = {};
  const name = values.name.trim();
  if (!name) errors.name = "Crew type name is required.";
  else {
    const error = validateContactField("name", values.name);
    if (error) errors.name = error;
  }
  const leadNameError = validateContactField("name", values.leadName);
  if (leadNameError) errors.leadName = leadNameError;
  const phoneError = validateContactField("phone", values.phone);
  if (phoneError) errors.phone = phoneError;
  const emailError = validateContactField("email", values.email);
  if (emailError) errors.email = emailError;
  if (!values.phone.trim() && !values.email.trim()) {
    const contactRequired = "Enter at least a phone number or an email address.";
    errors.phone = contactRequired;
    errors.email = contactRequired;
  }
  return errors;
}

function crewTypePayload(values: CrewTypeValues): CrewTypePayload {
  return {
    name: values.name.trim(),
    leadName: values.leadName.trim() || null,
    phone: values.phone.trim() || null,
    email: values.email.trim() || null,
  };
}

function crewTypeErrorsFromApi(error: unknown): CrewTypeErrors {
  const response = (error as { response?: { data?: { detail?: unknown } } })?.response;
  const detail = response?.data?.detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const value = detail as { fields?: unknown; message?: unknown };
    if (Array.isArray(value.fields) && typeof value.message === "string") {
      const fieldErrors: CrewTypeErrors = {};
      for (const field of value.fields.filter(isCrewTypeField)) {
        fieldErrors[field] = value.message;
      }
      if (Object.keys(fieldErrors).length) return fieldErrors;
    }
  }
  return { name: getApiErrorMessage(error, "The crew type could not be saved.") };
}

function hasErrors(errors: CrewTypeErrors): boolean {
  return Object.keys(errors).length > 0;
}

export function CompaniesTab({ canEdit }: { canEdit: boolean }) {
  const queryClient = useQueryClient();
  const [companyName, setCompanyName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const companies = useQuery({
    queryKey: COMPANIES_KEY,
    queryFn: () => api.get<IncidentCompany[]>("/fiber-incidents/companies").then(response => response.data),
    staleTime: 30_000,
  });
  const save = useMutation({
    mutationFn: async ({ method, path, body }: Request) => {
      if (method === "delete") return api.delete(path);
      if (method === "put") return api.put(path, body);
      return api.post(path, body);
    },
    onSuccess: () => {
      setError(null);
      void queryClient.invalidateQueries({ queryKey: COMPANIES_KEY });
    },
    onError: (reason, request) => {
      if (request.scope !== "crewType") {
        setError(getApiErrorMessage(reason, "The company or crew type could not be saved."));
      }
    },
  });

  const createCompany = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const name = companyName.trim();
    if (!name) return;
    save.mutate({ method: "post", path: "/fiber-incidents/companies", body: { name } });
    setCompanyName("");
  };

  return (
    <section className="grid gap-4">
      <header className="grid gap-1">
        <h2 className="text-sm font-semibold text-fg">Companies & crew types</h2>
        <p className="text-[11px] text-fg-muted">
          Configure companies, crew types, and reusable lead contact details. Lead name is optional; provide a phone number or email address.
          Incident crew counts, individual lead names, and milestones remain on each incident.
        </p>
      </header>
      {error && <p role="alert" className="border border-accent-red/40 bg-accent-red/10 px-3 py-2 text-xs text-accent-red">{error}</p>}
      {canEdit && (
        <form onSubmit={createCompany} className="flex flex-wrap items-end gap-2 border border-line bg-card p-3">
          <Field label="New company" required className="min-w-60 flex-1">
            <Input required maxLength={128} value={companyName} onChange={event => setCompanyName(event.target.value)} />
          </Field>
          <Button size="sm" variant="primary" icon={Plus} type="submit" disabled={!companyName.trim() || save.isPending}>Add company</Button>
        </form>
      )}
      {companies.isLoading ? <p role="status" className="text-xs text-fg-muted">Loading companies…</p>
        : companies.error ? <p role="alert" className="text-xs text-accent-red">{getApiErrorMessage(companies.error, "Companies could not be loaded.")}</p>
          : companies.data?.length ? (
            <div className="grid gap-3">
              {companies.data.map(company => (
                <CompanyCard key={company.id} company={company} canEdit={canEdit} pending={save.isPending}
                  onSaveCompany={name => save.mutate({ method: "put", path: `/fiber-incidents/companies/${company.id}`, body: { name } })}
                  onDeleteCompany={() => {
                    if (window.confirm(`Delete ${company.name}? Companies with crew types cannot be deleted.`)) {
                      save.mutate({ method: "delete", path: `/fiber-incidents/companies/${company.id}` });
                    }
                  }}
                  onCreateCrewType={async values => {
                    await save.mutateAsync({
                      method: "post",
                      path: `/fiber-incidents/companies/${company.id}/crew-types`,
                      body: values,
                      scope: "crewType",
                    });
                  }}
                  onSaveCrewType={async (type, values) => {
                    await save.mutateAsync({
                      method: "put",
                      path: `/fiber-incidents/companies/${company.id}/crew-types/${type.id}`,
                      body: values,
                      scope: "crewType",
                    });
                  }}
                  onDeleteCrewType={type => {
                    if (window.confirm(`Delete ${type.name}? Types used on an incident are retained for history.`)) {
                      save.mutate({
                        method: "delete",
                        path: `/fiber-incidents/companies/${company.id}/crew-types/${type.id}`,
                      });
                    }
                  }} />
              ))}
            </div>
          ) : <EmptyState title="No companies configured" description={canEdit ? "Add a company to start configuring crew types." : undefined} />}
    </section>
  );
}

function CompanyCard({ company, canEdit, pending, onSaveCompany, onDeleteCompany, onCreateCrewType, onSaveCrewType, onDeleteCrewType }: {
  company: IncidentCompany;
  canEdit: boolean;
  pending: boolean;
  onSaveCompany: (name: string) => void;
  onDeleteCompany: () => void;
  onCreateCrewType: (values: CrewTypePayload) => Promise<void>;
  onSaveCrewType: (type: IncidentCrewType, values: CrewTypePayload) => Promise<void>;
  onDeleteCrewType: (type: IncidentCrewType) => void;
}) {
  const [companyName, setCompanyName] = useState(company.name);
  const [newCrewType, setNewCrewType] = useState<CrewTypeValues>(EMPTY_CREW_TYPE);
  const [newCrewTypeAttempted, setNewCrewTypeAttempted] = useState(false);
  const [newCrewTypeErrors, setNewCrewTypeErrors] = useState<CrewTypeErrors>({});
  const [crewTypeValues, setCrewTypeValues] = useState<Record<number, CrewTypeValues>>({});
  const [crewTypeAttempted, setCrewTypeAttempted] = useState<Record<number, boolean>>({});
  const [crewTypeErrors, setCrewTypeErrors] = useState<Record<number, CrewTypeErrors>>({});

  const updateNewCrewType = (field: CrewTypeField, value: string) => {
    const next = { ...newCrewType, [field]: value };
    setNewCrewType(next);
    if (newCrewTypeAttempted) setNewCrewTypeErrors(validateCrewType(next));
  };

  const addCrewType = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setNewCrewTypeAttempted(true);
    const errors = validateCrewType(newCrewType);
    setNewCrewTypeErrors(errors);
    if (hasErrors(errors)) return;
    try {
      await onCreateCrewType(crewTypePayload(newCrewType));
      setNewCrewType(EMPTY_CREW_TYPE);
      setNewCrewTypeAttempted(false);
      setNewCrewTypeErrors({});
    } catch (reason) {
      setNewCrewTypeErrors(crewTypeErrorsFromApi(reason));
    }
  };

  const valuesFor = (type: IncidentCrewType) => crewTypeValues[type.id] ?? crewTypeValuesFromRecord(type);

  const updateExistingCrewType = (type: IncidentCrewType, field: CrewTypeField, value: string) => {
    const next = { ...valuesFor(type), [field]: value };
    setCrewTypeValues(current => ({ ...current, [type.id]: next }));
    if (crewTypeAttempted[type.id]) {
      setCrewTypeErrors(current => ({ ...current, [type.id]: validateCrewType(next) }));
    }
  };

  const saveCrewType = async (type: IncidentCrewType) => {
    const values = valuesFor(type);
    setCrewTypeAttempted(current => ({ ...current, [type.id]: true }));
    const errors = validateCrewType(values);
    setCrewTypeErrors(current => ({ ...current, [type.id]: errors }));
    if (hasErrors(errors)) return;
    try {
      const payload = crewTypePayload(values);
      await onSaveCrewType(type, payload);
      setCrewTypeValues(current => ({
        ...current,
        [type.id]: {
          name: payload.name,
          leadName: payload.leadName ?? "",
          phone: payload.phone ?? "",
          email: payload.email ?? "",
        },
      }));
      setCrewTypeErrors(current => ({ ...current, [type.id]: {} }));
    } catch (reason) {
      setCrewTypeErrors(current => ({ ...current, [type.id]: crewTypeErrorsFromApi(reason) }));
    }
  };

  return (
    <article className="grid gap-3 border border-line bg-card p-3">
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Company" className="min-w-60 flex-1">
          <Input maxLength={128} value={companyName} disabled={!canEdit}
            onChange={event => setCompanyName(event.target.value)} />
        </Field>
        {canEdit && <>
          <Button size="sm" icon={Save} disabled={pending || !companyName.trim() || companyName.trim() === company.name}
            onClick={() => onSaveCompany(companyName.trim())}>Save</Button>
          <Button size="sm" variant="danger" icon={Trash2} disabled={pending || company.crewTypes.length > 0}
            onClick={onDeleteCompany}>Delete</Button>
        </>}
      </div>
      <section className="grid gap-2 border-t border-line pt-3">
        <h3 className="text-[11px] font-semibold text-fg-secondary">Crew types</h3>
        {company.crewTypes.length === 0 && <p className="text-[11px] text-fg-muted">No crew types configured.</p>}
        {company.crewTypes.map(type => {
          const values = valuesFor(type);
          const errors = crewTypeErrors[type.id] ?? {};
          const changed = values.name.trim() !== type.name
            || optionalValue(values.leadName) !== optionalValue(type.leadName)
            || optionalValue(values.phone) !== optionalValue(type.phone)
            || optionalValue(values.email) !== optionalValue(type.email);
          return (
            <div key={type.id} className="grid gap-2 rounded-sm border border-line p-2">
              <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                <Field label="Crew type" error={errors.name} required>
                  <Input maxLength={CONTACT_FIELD_LIMITS.name} value={values.name} disabled={!canEdit}
                    onChange={event => updateExistingCrewType(type, "name", event.target.value)} />
                </Field>
                <Field label="Lead name" error={errors.leadName}>
                  <Input maxLength={CONTACT_FIELD_LIMITS.name} value={values.leadName} disabled={!canEdit}
                    onChange={event => updateExistingCrewType(type, "leadName", event.target.value)} />
                </Field>
                <Field label="Lead phone" error={errors.phone}>
                  <Input type="tel" maxLength={CONTACT_FIELD_LIMITS.phone} value={values.phone} disabled={!canEdit}
                    autoComplete="tel" placeholder="+1 (555) 555-0123 ext 4"
                    onChange={event => updateExistingCrewType(type, "phone", event.target.value)} />
                </Field>
                <Field label="Lead email" error={errors.email}>
                  <Input type="email" maxLength={CONTACT_FIELD_LIMITS.email} value={values.email} disabled={!canEdit}
                    autoComplete="email" placeholder="lead@example.com"
                    onChange={event => updateExistingCrewType(type, "email", event.target.value)} />
                </Field>
              </div>
              {canEdit && <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" icon={Save} disabled={pending || !changed}
                  onClick={() => void saveCrewType(type)}>Save crew type</Button>
                <Button size="sm" variant="danger" icon={Trash2} disabled={pending}
                  onClick={() => onDeleteCrewType(type)}>Delete</Button>
              </div>}
            </div>
          );
        })}
        {canEdit && (
          <form onSubmit={event => void addCrewType(event)} noValidate className="grid gap-2 rounded-sm border border-dashed border-line p-2">
            <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
              <Field label="Add crew type" error={newCrewTypeErrors.name} required>
                <Input maxLength={CONTACT_FIELD_LIMITS.name} value={newCrewType.name}
                  onChange={event => updateNewCrewType("name", event.target.value)} />
              </Field>
              <Field label="Lead name" error={newCrewTypeErrors.leadName}>
                <Input maxLength={CONTACT_FIELD_LIMITS.name} value={newCrewType.leadName}
                  onChange={event => updateNewCrewType("leadName", event.target.value)} />
              </Field>
              <Field label="Lead phone" error={newCrewTypeErrors.phone}>
                <Input type="tel" maxLength={CONTACT_FIELD_LIMITS.phone} value={newCrewType.phone}
                  autoComplete="tel" placeholder="+1 (555) 555-0123 ext 4"
                  onChange={event => updateNewCrewType("phone", event.target.value)} />
              </Field>
              <Field label="Lead email" error={newCrewTypeErrors.email}>
                <Input type="email" maxLength={CONTACT_FIELD_LIMITS.email} value={newCrewType.email}
                  autoComplete="email" placeholder="lead@example.com"
                  onChange={event => updateNewCrewType("email", event.target.value)} />
              </Field>
            </div>
            <div>
              <Button size="sm" icon={Plus} type="submit" disabled={pending}>Add crew type</Button>
            </div>
          </form>
        )}
      </section>
    </article>
  );
}

function optionalValue(value: string | null | undefined): string | null {
  return value?.trim() || null;
}
