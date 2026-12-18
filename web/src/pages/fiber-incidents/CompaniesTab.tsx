import { useState, type FormEvent } from "react";
import { Plus, Save, Trash2 } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/Data";
import { Field, Input } from "../../components/ui/Form";
import { getApiErrorMessage } from "../../utils/api";
import api from "../../utils/api";
import { COMPANIES_KEY, type IncidentCompany, type IncidentCrewType } from "./fiberIncidents";

type Request = {
  method: "post" | "put" | "delete";
  path: string;
  body?: unknown;
};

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
    onError: reason => setError(getApiErrorMessage(reason, "The company or crew type could not be saved.")),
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
          Configure the companies and crew types available for incidents. Crew counts and lead names are recorded on each incident.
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
                  onCreateCrewType={name => save.mutate({
                    method: "post", path: `/fiber-incidents/companies/${company.id}/crew-types`, body: { name },
                  })}
                  onSaveCrewType={(type, name) => save.mutate({
                    method: "put",
                    path: `/fiber-incidents/companies/${company.id}/crew-types/${type.id}`,
                    body: { name },
                  })}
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
  onCreateCrewType: (name: string) => void;
  onSaveCrewType: (type: IncidentCrewType, name: string) => void;
  onDeleteCrewType: (type: IncidentCrewType) => void;
}) {
  const [companyName, setCompanyName] = useState(company.name);
  const [crewTypeName, setCrewTypeName] = useState("");
  const [crewTypeNames, setCrewTypeNames] = useState<Record<number, string>>({});

  const saveCrewType = (type: IncidentCrewType) => {
    const name = (crewTypeNames[type.id] ?? type.name).trim();
    if (name) onSaveCrewType(type, name);
  };

  const addCrewType = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const name = crewTypeName.trim();
    if (!name) return;
    onCreateCrewType(name);
    setCrewTypeName("");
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
          const name = crewTypeNames[type.id] ?? type.name;
          return (
            <div key={type.id} className="flex flex-wrap items-end gap-2">
              <Field label="Crew type" className="min-w-48 flex-1">
                <Input maxLength={128} value={name} disabled={!canEdit}
                  onChange={event => setCrewTypeNames(current => ({ ...current, [type.id]: event.target.value }))} />
              </Field>
              {canEdit && <>
                <Button size="sm" icon={Save} disabled={pending || !name.trim() || name.trim() === type.name}
                  onClick={() => saveCrewType(type)}>Save</Button>
                <Button size="sm" variant="danger" icon={Trash2} disabled={pending}
                  onClick={() => onDeleteCrewType(type)}>Delete</Button>
              </>}
            </div>
          );
        })}
        {canEdit && (
          <form onSubmit={addCrewType} className="flex flex-wrap items-end gap-2">
            <Field label="Add crew type" required className="min-w-48 flex-1">
              <Input required maxLength={128} value={crewTypeName} onChange={event => setCrewTypeName(event.target.value)} />
            </Field>
            <Button size="sm" icon={Plus} type="submit" disabled={pending || !crewTypeName.trim()}>Add type</Button>
          </form>
        )}
      </section>
    </article>
  );
}
