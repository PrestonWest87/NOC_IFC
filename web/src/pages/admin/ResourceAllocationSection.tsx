import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Plus, Save, Trash2 } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Field, Input, Select } from "../../components/ui/Form";
import { Notice } from "../../components/ui/Badge";
import { Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { CsvImportControl } from "../../components/CsvImportControl";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { CATEGORIES_KEY, EQUIPMENT_CSV, EQUIPMENT_KEY, PERSONNEL_CSV, exportEquipmentCsv, exportPersonnelCsv, useCsvImport, type Equipment, type EquipmentCategory, type Personnel } from "../resources/resources";

type Location = { id?: number; name?: string };

/**
 * Resource Allocation configuration: home base, equipment types, and tech/equipment CSV. Opens with Manage Resource
 * Allocation Settings, which the routes it reads accept; importing records also needs the Resource Allocation page and Manage Resources.
 */
export function ResourceAllocationSection({ canImport }: { canImport: boolean }) {
  const locations = useQuery({
    queryKey: ["admin-locations"],
    queryFn: () => api.get<Location[]>("/settings/facilities").then(response => response.data),
  });
  return (
    <div className="grid gap-5">
      <SectionHeader title="Resource Allocation" description="Home base, equipment types, and tech and equipment records for the Resource Allocation page." />
      <HomeBasePanel locations={Array.isArray(locations.data) ? locations.data : []} />
      <ResourceCsvPanel canImport={canImport} />
      <EquipmentTypesPanel />
    </div>
  );
}

/** Resource Allocation home base: where CAMPUS equipment and personnel live. */
function HomeBasePanel({ locations }: { locations: Location[] }) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<string | null>(null);
  const homeQuery = useQuery({
    queryKey: ["resources-home-base"],
    queryFn: () => api.get<{ site_id: number | null; name: string }>("/resources/home-base").then(response => response.data),
  });
  const current = String(homeQuery.data?.site_id ?? "");
  const save = useMutation({
    mutationFn: (siteId: number | null) => api.put<{ site_id: number | null; name: string }>("/resources/home-base", { site_id: siteId }),
    onSuccess: response => {
      queryClient.setQueryData(["resources-home-base"], response.data);
      queryClient.invalidateQueries({ queryKey: ["resources-equipment"] });
      queryClient.invalidateQueries({ queryKey: ["resources-personnel"] });
      setDraft(null);
      toast({ tone: "success", title: `Home base set to ${response.data.name}` });
    },
    onError: error => toast({ tone: "danger", title: "Home base not saved", message: getApiErrorMessage(error) }),
  });
  const named = locations.filter(site => site.name && site.id != null).sort((a, b) => a.name!.localeCompare(b.name!));
  return (
    <Panel title="Resource home base" description="Where Resource Allocation equipment and personnel are based when not deployed.">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Home base site">
          <Select value={draft ?? current} onChange={e => setDraft(e.target.value)}>
            <option value="">LR Campus (default)</option>
            {named.map(site => <option key={site.id} value={site.id}>{site.name}</option>)}
          </Select>
        </Field>
        {draft !== null && draft !== current && (
          <Button variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate(draft ? Number(draft) : null)}>Save</Button>
        )}
      </div>
    </Panel>
  );
}

/**
 * Equipment types for Resource Allocation (Manage Resource Allocation Settings, like the API). A rename keeps the type's key, so items keep
 * their type; a type still used by equipment cannot be deleted. New types appear in every picker, filter, and breakdown.
 */
function EquipmentTypesPanel() {
  const queryClient = useQueryClient();
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [label, setLabel] = useState("");
  const types = useQuery({ queryKey: CATEGORIES_KEY, queryFn: () => api.get<EquipmentCategory[]>("/resources/equipment-categories").then(r => r.data) });
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: CATEGORIES_KEY });
    queryClient.invalidateQueries({ queryKey: EQUIPMENT_KEY });
  };
  const failed = (title: string) => (error: unknown) => toast({ tone: "danger", title, message: getApiErrorMessage(error) });
  const create = useMutation({
    mutationFn: () => api.post<EquipmentCategory>("/resources/equipment-categories", { label }).then(r => r.data),
    onSuccess: type => { setLabel(""); refresh(); toast({ tone: "success", title: `${type.label} added` }); },
    onError: failed("Equipment type not added"),
  });
  const rename = useMutation({
    mutationFn: ({ key, label: next }: { key: string; label: string }) => api.put<EquipmentCategory>(`/resources/equipment-categories/${encodeURIComponent(key)}`, { label: next }).then(r => r.data),
    onSuccess: type => { setDrafts(({ [type.key]: _saved, ...rest }) => rest); refresh(); toast({ tone: "success", title: `Renamed to ${type.label}` }); },
    onError: failed("Equipment type not renamed"),
  });
  const remove = useMutation({
    mutationFn: (type: EquipmentCategory) => api.delete(`/resources/equipment-categories/${encodeURIComponent(type.key)}`).then(() => type),
    onSuccess: type => { refresh(); toast({ tone: "success", title: `${type.label} deleted` }); },
    onError: failed("Equipment type not deleted"),
  });
  const pending = create.isPending || rename.isPending || remove.isPending;

  return (
    <Panel flush title="Equipment types" description="Types for Resource Allocation equipment. Renaming keeps every item's type; a type in use cannot be deleted.">
      {types.isPending ? <div className="p-5"><Skeleton className="h-32" /></div>
        : types.isError ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(types.error, "Equipment types could not be loaded.")}</Notice></div> : (
        <Table minWidth={560} compact>
          <thead><tr><Th>Type</Th><Th className="w-28">Items</Th><Th className="w-40" aria-label="Actions" /></tr></thead>
          <tbody>
            {types.data.map(type => {
              const draft = drafts[type.key] ?? type.label;
              const changed = draft.trim() !== type.label;
              return (
                <tr key={type.key}>
                  <Td className="py-2">
                    <Input aria-label={`${type.label} name`} className="h-8" maxLength={64} value={draft} disabled={pending}
                      onChange={event => setDrafts(current => ({ ...current, [type.key]: event.target.value }))} />
                  </Td>
                  <Td className="tabular-nums">{type.item_count}</Td>
                  <Td className="py-2">
                    <div className="flex justify-end gap-1">
                      <Button size="sm" variant={changed ? "primary" : "secondary"} icon={Save} disabled={!changed || !draft.trim() || pending}
                        onClick={() => rename.mutate({ key: type.key, label: draft.trim() })}>Save</Button>
                      <ConfirmButton size="icon-sm" variant="ghost" icon={Trash2} className="text-accent-red" aria-label={`Delete ${type.label}`}
                        tooltip={type.item_count ? `Used by ${type.item_count} item(s)` : "Delete type"} disabled={type.item_count > 0 || pending}
                        confirmTitle={`Delete ${type.label}?`} confirmDescription="No equipment uses this type. It is removed from every picker." confirmLabel="Delete"
                        onConfirm={() => remove.mutate(type)} />
                    </div>
                  </Td>
                </tr>
              );
            })}
          </tbody>
        </Table>
      )}
      <form className="flex flex-wrap items-end gap-2 border-t border-line px-5 py-3" onSubmit={event => { event.preventDefault(); if (label.trim()) create.mutate(); }}>
        <Field label="New type" className="min-w-64 flex-1"><Input maxLength={64} value={label} placeholder="Fuel trailer" onChange={event => setLabel(event.target.value)} /></Field>
        <Button type="submit" size="sm" icon={Plus} loading={create.isPending} disabled={!label.trim() || pending} className="h-9">Add type</Button>
      </form>
    </Panel>
  );
}

/** Resource Allocation equipment and tech records as CSV. The import adds and updates by id or name and never deletes. */
function ResourceCsvPanel({ canImport }: { canImport: boolean }) {
  const equipment = useCsvImport("equipment");
  const personnel = useCsvImport("personnel");
  const exportCsv = async (type: "equipment" | "personnel") => {
    try {
      if (type === "equipment") exportEquipmentCsv((await api.get<Equipment[]>("/resources/equipment")).data);
      else exportPersonnelCsv((await api.get<Personnel[]>("/resources/personnel")).data);
    } catch (error) {
      toast({ tone: "danger", title: "Export failed", message: getApiErrorMessage(error) });
    }
  };
  const onError = (message: string) => toast({ tone: "danger", title: "CSV not imported", message });
  const row = (type: "equipment" | "personnel", label: string, upload: typeof equipment) => (
    <div className="flex flex-wrap items-center gap-2">
      <span className="w-24 text-sm font-semibold text-fg">{label}</span>
      <Button size="sm" icon={Download} onClick={() => { void exportCsv(type); }} className="h-9">Export CSV</Button>
      {canImport && <CsvImportControl label={type} mergeOnly pending={upload.isPending} onImport={csvText => upload.mutate(csvText)} onError={onError}
        template={{ filename: `${type}-template.csv`, headers: type === "equipment" ? EQUIPMENT_CSV : PERSONNEL_CSV }} />}
    </div>
  );
  return (
    <Panel title="Resource Allocation data" description={canImport
      ? "Export, edit, and re-import equipment and techs. Rows match by id, or by name when id is blank; nothing is deleted. Import techs before equipment that names them."
      : "Export equipment and techs. Importing needs Manage Resources."}>
      <div className="grid gap-3">
        {row("personnel", "Techs", personnel)}
        {row("equipment", "Equipment", equipment)}
      </div>
    </Panel>
  );
}
