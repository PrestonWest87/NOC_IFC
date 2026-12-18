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

type CrewTypeValues = { name: string };
type CrewTypePayload = { name: string };
type CrewTypeErrors = { name?: string };
type Request = {
  method: "post" | "put" | "delete";
  path: string;
  body?: unknown;
  scope?: "page" | "crewType";
};

const EMPTY_CREW_TYPE: CrewTypeValues = { name: "" };

function crewTypeValuesFromRecord(type: IncidentCrewType): CrewTypeValues {
  return { name: type.name };
}

function validateCrewType(values: CrewTypeValues): CrewTypeErrors {
  const name = values.name.trim();
  if (!name) return { name: "Crew type name is required." };
  const error = validateContactField("name", values.name);
  return error ? { name: error } : {};
}

function crewTypePayload(values: CrewTypeValues): CrewTypePayload {
  return { name: values.name.trim() };
}

function crewTypeErrorsFromApi(error: unknown): CrewTypeErrors {
  const response = (error as { response?: { data?: { detail?: unknown } } })?.response;
  const detail = response?.data?.detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const value = detail as { fields?: unknown; message?: unknown };
    if (Array.isArray(value.fields) && typeof value.message === "string" && value.fields.includes("name")) {
      return { name: value.message };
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
          Configure reusable companies and crew types. Each incident crew group has its own lead contact, staffing, and milestones.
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

  const updateNewCrewType = (value: string) => {
    const next = { name: value };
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

  const updateExistingCrewType = (type: IncidentCrewType, value: string) => {
    const next = { name: value };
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
      setCrewTypeValues(current => ({ ...current, [type.id]: { name: payload.name } }));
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
          const changed = values.name.trim() !== type.name;
          return (
            <div key={type.id} className="flex flex-wrap items-end gap-2 rounded-sm border border-line p-2">
              <Field label="Crew type" error={errors.name} required className="min-w-60 flex-1">
                <Input maxLength={CONTACT_FIELD_LIMITS.name} value={values.name} disabled={!canEdit}
                  onChange={event => updateExistingCrewType(type, event.target.value)} />
              </Field>
              {canEdit && <>
                <Button size="sm" icon={Save} disabled={pending || !changed}
                  onClick={() => void saveCrewType(type)}>Save crew type</Button>
                <Button size="sm" variant="danger" icon={Trash2} disabled={pending}
                  onClick={() => onDeleteCrewType(type)}>Delete</Button>
              </>}
            </div>
          );
        })}
        {canEdit && (
          <form onSubmit={event => void addCrewType(event)} noValidate className="flex flex-wrap items-end gap-2 rounded-sm border border-dashed border-line p-2">
            <Field label="Add crew type" error={newCrewTypeErrors.name} required className="min-w-60 flex-1">
              <Input maxLength={CONTACT_FIELD_LIMITS.name} value={newCrewType.name}
                onChange={event => updateNewCrewType(event.target.value)} />
            </Field>
            <Button size="sm" icon={Plus} type="submit" disabled={pending}>Add crew type</Button>
          </form>
        )}
      </section>
    </article>
  );
}
