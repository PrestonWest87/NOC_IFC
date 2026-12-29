import { useMemo, useState, type ReactNode } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { HardHat, Pencil, Plus, Search, Trash2, Truck, type LucideIcon } from "lucide-react";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Input, Select } from "../../components/ui/Form";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { toast } from "../../utils/toast";
import { EquipmentDialog, PersonnelDialog } from "./RecordDialogs";
import {
  EQUIPMENT_KEY, EQUIPMENT_STATUSES, PERSONNEL_KEY, PERSONNEL_STATUSES, SITES_KEY, equipmentStatus, formatOffDutyUntil,
  locationKinds, personnelStatus, techContact, type Equipment, type Personnel, type ResourceData,
} from "./resources";

const labels = (source: Record<string, { label: string }>) => Object.fromEntries(Object.entries(source).map(([key, value]) => [key, value.label]));

function useDelete(type: "equipment" | "personnel") {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api.delete(`/resources/${type}/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: EQUIPMENT_KEY });
      queryClient.invalidateQueries({ queryKey: PERSONNEL_KEY });
      queryClient.invalidateQueries({ queryKey: SITES_KEY });
      toast({ tone: "success", title: "Deleted" });
    },
    onError: error => toast({ tone: "danger", title: "Not deleted", message: getApiErrorMessage(error, "The record could not be deleted.") }),
  });
}

/** Search box, filter selects, count, and the add button above a records table. */
export function Toolbar({ search, onSearch, placeholder, filters, shown, total, noun, onAdd }: {
  search: string; onSearch: (value: string) => void; placeholder: string; filters: ReactNode;
  shown: number; total: number; noun: string; onAdd?: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <label className="relative w-full sm:w-[260px]">
        <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
        <Input type="search" value={search} onChange={event => onSearch(event.target.value)} placeholder={placeholder} aria-label="Search" className="pl-9" />
      </label>
      {filters}
      <div className="flex items-center gap-2 sm:ml-auto">
        <span className="text-[11px] text-fg-muted">{shown === total ? `${total} ${noun}` : `${shown} of ${total} ${noun}`}</span>
        {onAdd && <Button size="sm" variant="primary" icon={Plus} onClick={onAdd}>Add</Button>}
      </div>
    </div>
  );
}

export function FilterSelect({ label, all, value, options, onChange }: { label: string; all: string; value: string; options: Record<string, string>; onChange: (value: string) => void }) {
  return (
    <Select aria-label={label} value={value} onChange={event => onChange(event.target.value)} className="w-auto min-w-36">
      <option value="">{all}</option>
      {Object.entries(options).map(([key, text]) => <option key={key} value={key}>{text}</option>)}
    </Select>
  );
}

function RecordsBody({ data, loading, icon, empty, children }: { data: ResourceData; loading: boolean; icon: LucideIcon; empty: string | null; children: ReactNode }) {
  return (
    <Panel flush>
      {loading ? <div className="p-5"><Skeleton className="h-64" /></div>
        : data.failed ? <div className="p-5"><Notice tone="danger">{getApiErrorMessage(data.failed.error, "Resource data could not be loaded.")}</Notice></div>
        : empty ? <EmptyState icon={icon} title={empty} />
        : children}
    </Panel>
  );
}

const updated = (at: string, by: string | null) => (
  <span className="text-[11px] text-fg-muted">{formatInChicago(at)}{by && <><br />{by}</>}</span>
);

export function RowActions({ name, onEdit, onDelete, deleting, deleteNote }: { name: string; onEdit: () => void; onDelete: () => void; deleting: boolean; deleteNote?: string }) {
  return (
    <div className="flex justify-end gap-1">
      <Button size="icon-sm" variant="ghost" icon={Pencil} aria-label={`Edit ${name}`} onClick={onEdit} />
      <ConfirmButton size="icon-sm" variant="ghost" icon={Trash2} aria-label={`Delete ${name}`} loading={deleting} confirmTitle={`Delete ${name}?`} confirmLabel="Delete"
        confirmDescription={`${deleteNote ? `${deleteNote} ` : ""}This cannot be undone.`} onConfirm={onDelete} />
    </div>
  );
}

/** Equipment records with search and status/category/location filters; Manage Resources adds, edits, and deletes. */
export function EquipmentTab({ data, canEdit }: { data: ResourceData; canEdit: boolean }) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState({ status: "", category: "", location: "" });
  const [editing, setEditing] = useState<Equipment | null | undefined>(undefined);
  const remove = useDelete("equipment");
  const term = search.trim().toLowerCase();
  const rows = useMemo(() => data.equipment.filter(item =>
    (!filter.status || item.status === filter.status)
    && (!filter.category || item.category === filter.category)
    && (!filter.location || item.location.kind === filter.location)
    && (!term || [item.name, item.status_description, item.location.label].some(text => text.toLowerCase().includes(term)))),
  [data.equipment, filter, term]);

  return (
    <div className="grid gap-4">
      <Toolbar search={search} onSearch={setSearch} placeholder="Search equipment" shown={rows.length} total={data.equipment.length} noun="items"
        onAdd={canEdit ? () => setEditing(null) : undefined}
        filters={<>
          <FilterSelect label="Status" all="All statuses" value={filter.status} options={labels(EQUIPMENT_STATUSES)} onChange={status => setFilter(current => ({ ...current, status }))} />
          <FilterSelect label="Category" all="All categories" value={filter.category} options={data.categoryLabels} onChange={category => setFilter(current => ({ ...current, category }))} />
          <FilterSelect label="Location" all="All locations" value={filter.location} options={locationKinds(data.home)} onChange={location => setFilter(current => ({ ...current, location }))} />
        </>} />
      <RecordsBody data={data} loading={data.loading} icon={Truck} empty={rows.length ? null : data.equipment.length ? "No equipment matches the filters" : "No equipment yet"}>
        <Table minWidth={860}>
          <thead><tr><Th>Name</Th><Th>Category</Th><Th>Status</Th><Th>Location</Th><Th>Updated</Th>{canEdit && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
          <tbody>
            {rows.map(item => (
              <tr key={item.id}>
                <Td className="font-semibold text-fg">{item.name}{item.is_permanent && <span className="ml-2 text-[11px] font-normal text-fg-muted">installed</span>}</Td>
                <Td className="whitespace-nowrap">{data.categoryLabels[item.category] ?? item.category}</Td>
                <Td className="max-w-[320px]">
                  <Badge tone={equipmentStatus(item.status).tone}>{equipmentStatus(item.status).label}</Badge>
                  {item.status_description && <p className="mt-1 text-[11px] whitespace-pre-wrap text-fg-muted">{item.status_description}</p>}
                </Td>
                <Td>{item.location.label}</Td>
                <Td>{updated(item.updated_at, item.updated_by)}</Td>
                {canEdit && <Td><RowActions name={item.name} onEdit={() => setEditing(item)} onDelete={() => remove.mutate(item.id)} deleting={remove.isPending && remove.variables === item.id} /></Td>}
              </tr>
            ))}
          </tbody>
        </Table>
      </RecordsBody>
      {editing !== undefined && <EquipmentDialog item={editing} categories={data.categories} sites={data.sites} techs={data.personnel} home={data.home} onClose={() => setEditing(undefined)} />}
    </div>
  );
}

/** Tech records with search and status/location filters; Manage Resources adds, edits, and deletes. */
export function PersonnelTab({ data, canEdit }: { data: ResourceData; canEdit: boolean }) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState({ status: "", site: "" });
  const [editing, setEditing] = useState<Personnel | null | undefined>(undefined);
  const remove = useDelete("personnel");
  const term = search.trim().toLowerCase();
  const rows = useMemo(() => data.personnel.filter(tech =>
    (!filter.status || tech.status === filter.status)
    && (!filter.site || tech.site_kind === filter.site)
    && (!term || [tech.name, techContact(tech), tech.site_name].some(text => text.toLowerCase().includes(term)))),
  [data.personnel, filter, term]);
  const held = (techId: number) => data.equipment.filter(item => item.location.tech_id === techId);

  return (
    <div className="grid gap-4">
      <Toolbar search={search} onSearch={setSearch} placeholder="Search techs" shown={rows.length} total={data.personnel.length} noun="techs"
        onAdd={canEdit ? () => setEditing(null) : undefined}
        filters={<>
          <FilterSelect label="Status" all="All statuses" value={filter.status} options={labels(PERSONNEL_STATUSES)} onChange={status => setFilter(current => ({ ...current, status }))} />
          <FilterSelect label="Location" all="All locations" value={filter.site} options={{ CAMPUS: `Home base (${data.home})`, SITE: "Monitored site", REMOTE: "Remote" }} onChange={site => setFilter(current => ({ ...current, site }))} />
        </>} />
      <RecordsBody data={data} loading={data.loading} icon={HardHat} empty={rows.length ? null : data.personnel.length ? "No techs match the filters" : "No techs yet"}>
        <Table minWidth={900}>
          <thead><tr><Th>Name</Th><Th>Email</Th><Th>Phone</Th><Th>Status</Th><Th>Location</Th><Th>Carrying</Th><Th>Updated</Th>{canEdit && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
          <tbody>
            {rows.map(tech => {
              const carrying = held(tech.id);
              return (
                <tr key={tech.id}>
                  <Td className="font-semibold text-fg">{tech.name}</Td>
                  <Td>{tech.email ? <a href={`mailto:${tech.email}`} className="hover:underline">{tech.email}</a> : <span className="text-fg-muted">—</span>}</Td>
                  <Td className="whitespace-nowrap">{tech.phone ? <a href={`tel:${tech.phone}`} className="hover:underline">{tech.phone}</a> : <span className="text-fg-muted">—</span>}</Td>
                  <Td>
                    <Badge tone={personnelStatus(tech.status).tone}>{personnelStatus(tech.status).label}</Badge>
                    {tech.status === "OFF_DUTY" && tech.off_duty_until && (
                      <span className="mt-1 block whitespace-nowrap text-[10px] text-fg-muted">Back {formatOffDutyUntil(tech.off_duty_until)}</span>
                    )}
                  </Td>
                  <Td>{tech.site_name}</Td>
                  <Td className="max-w-[220px] text-[11px]">{carrying.length ? carrying.map(item => item.name).join(", ") : <span className="text-fg-muted">—</span>}</Td>
                  <Td>{updated(tech.updated_at, tech.updated_by)}</Td>
                  {canEdit && (
                    <Td>
                      <RowActions name={tech.name} onEdit={() => setEditing(tech)} onDelete={() => remove.mutate(tech.id)} deleting={remove.isPending && remove.variables === tech.id}
                        deleteNote={carrying.length ? `The ${carrying.length} item(s) they carry return to the home base (${data.home}); deployed items go into Maintenance.` : undefined} />
                    </Td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </Table>
      </RecordsBody>
      {editing !== undefined && <PersonnelDialog item={editing} sites={data.sites} home={data.home} onClose={() => setEditing(undefined)} />}
    </div>
  );
}
