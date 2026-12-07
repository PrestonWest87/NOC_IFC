import { useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ScatterplotLayer } from "@deck.gl/layers";
import type { PickingInfo } from "@deck.gl/core";
import { Download, MapPin, Plus, RefreshCw, Save, Trash2, Upload, Users } from "lucide-react";
import { ConusMap } from "../../components/ConusMap";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Field, FileInput, Input, Select } from "../../components/ui/Form";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Dialog } from "../../components/ui/Dialog";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";
import { SiteContactsDialog } from "./SiteContactsDialog";
import { CsvImportControl } from "../../components/CsvImportControl";
import { CATEGORIES_KEY, EQUIPMENT_KEY, exportEquipmentCsv, exportPersonnelCsv, useCsvImport, type Equipment, type EquipmentCategory, type Personnel } from "../resources/resources";

/** Monitored location as returned by `/settings/facilities`; unknown fields are kept and sent back on save. */
type Location = {
  id?: number;
  name?: string;
  loc_type?: string;
  type?: string;
  district?: string;
  priority?: string | number | null;
  lat?: number | null;
  lon?: number | null;
  [field: string]: unknown;
};
type MapSite = { name: string; lat: number; lon: number; type: string };
type ImportMode = "add" | "upsert" | "replace";

const IMPORT_MODES: Record<ImportMode, string> = { add: "Add new only", upsert: "Update existing", replace: "Replace all" };
const ARKANSAS_VIEW = { latitude: 34.8, longitude: -92.2, zoom: 6, pitch: 0 };

/** Facility map, read-only directory, JSON import, inline edits, and per-site contacts. Edits are administrator-only. */
export function FacilitiesSection({ canEdit }: { canEdit: boolean }) {
  const locationsQuery = useQuery({
    queryKey: ["admin-locations"],
    queryFn: () => api.get<Location[]>("/settings/facilities").then(response => response.data),
    retry: 2,
    refetchOnMount: "always",
  });
  const locations = useMemo(() => Array.isArray(locationsQuery.data) ? locationsQuery.data : [], [locationsQuery.data]);

  return (
    <div className="grid gap-5">
      <SectionHeader
        title="Facilities & sites"
        description="Monitored locations shown on the operational maps and used for alert correlation."
        status={locationsQuery.data && <Badge>{locations.length} site{locations.length === 1 ? "" : "s"}</Badge>}
      />
      {locationsQuery.isError && (
        <Notice tone="danger">
          Facility locations could not be loaded.
          <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => locationsQuery.refetch()} className="ml-2">Retry</Button>
        </Notice>
      )}
      {canEdit && <HomeBasePanel locations={locations} />}
      {canEdit && <EquipmentTypesPanel />}
      {canEdit && <ResourceCsvPanel />}
      <FacilityMap locations={locations} loading={locationsQuery.isLoading} />
      {!canEdit && <Directory locations={locations} />}
      {canEdit && <ImportPanel />}
      {canEdit && locationsQuery.data && <EditTable key={locationsQuery.dataUpdatedAt} initial={locations} />}
    </div>
  );
}

/** Resource Allocation home base: where CAMPUS equipment and personnel live. Administrator-only, like the PUT. */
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
 * Equipment types for Resource Allocation (administrator-only, like the API). A rename keeps the type's key, so items keep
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
function ResourceCsvPanel() {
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
      <CsvImportControl label={type} mergeOnly pending={upload.isPending} onImport={csvText => upload.mutate(csvText)} onError={onError} />
    </div>
  );
  return (
    <Panel title="Resource Allocation data" description="Export, edit, and re-import equipment and techs. Rows match by id, or by name when id is blank; nothing is deleted. Import techs before equipment that names them.">
      <div className="grid gap-3">
        {row("personnel", "Techs", personnel)}
        {row("equipment", "Equipment", equipment)}
      </div>
    </Panel>
  );
}

function FacilityMap({ locations, loading }: { locations: Location[]; loading: boolean }) {
  const [selected, setSelected] = useState<MapSite | null>(null);
  const sites = useMemo<MapSite[]>(() => locations
    .filter(l => l.lat != null && l.lon != null)
    .map(l => ({ name: l.name || "Unnamed", lat: Number(l.lat), lon: Number(l.lon), type: l.type || l.loc_type || "" })), [locations]);

  const layers = useMemo(() => sites.length === 0 ? [] : [
    new ScatterplotLayer<MapSite>({
      id: "facilities",
      data: sites,
      getPosition: d => [d.lon, d.lat],
      getFillColor: [56, 189, 248, 200],
      getRadius: 1800,
      radiusMinPixels: 6,
      radiusMaxPixels: 15,
      pickable: true,
      stroked: true,
      getLineColor: [255, 255, 255, 200],
      lineWidthMinPixels: 1,
    }),
  ], [sites]);

  return (
    <Panel flush title="Facility map" description={`${sites.length} site${sites.length === 1 ? "" : "s"} with coordinates · select a marker for details`}>
      <div className="relative h-[380px] 3xl:h-[460px]">
        {loading ? <Skeleton className="absolute inset-0 rounded-none" /> : sites.length === 0 ? (
          <EmptyState icon={MapPin} title="No mapped sites" description="No facility locations with coordinates are loaded." className="h-full justify-center" />
        ) : (
          <ConusMap
            layers={layers}
            initialViewState={ARKANSAS_VIEW}
            style={{ height: "100%" }}
            onClick={(info: PickingInfo<MapSite>) => { if (info.object && info.layer?.id === "facilities") setSelected(info.object); }}
            getCursor={({ isDragging, isHovering }) => isDragging ? "grabbing" : isHovering ? "pointer" : "grab"}
          />
        )}
      </div>
      <Dialog open={selected !== null} onClose={() => setSelected(null)} size="sm" title={selected?.name ?? ""}
        footer={<Button variant="ghost" onClick={() => setSelected(null)}>Close</Button>}>
        {selected && (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
            <dt className="text-fg-muted">Type</dt><dd className="font-semibold text-fg">{selected.type || "N/A"}</dd>
            <dt className="text-fg-muted">Latitude</dt><dd className="font-mono text-fg">{selected.lat.toFixed(4)}</dd>
            <dt className="text-fg-muted">Longitude</dt><dd className="font-mono text-fg">{selected.lon.toFixed(4)}</dd>
          </dl>
        )}
      </Dialog>
    </Panel>
  );
}

function Directory({ locations }: { locations: Location[] }) {
  return (
    <Panel flush title="Facility directory" description="Read-only for your role. An administrator manages imports and edits.">
      {locations.length === 0 ? <EmptyState title="No locations" description="No locations are available for your assigned site types." /> : (
        <div className="max-h-96 overflow-y-auto">
          <Table minWidth={480}>
            <thead><tr><Th>Name</Th><Th>Site type</Th><Th>District</Th></tr></thead>
            <tbody>
              {locations.map(location => (
                <tr key={location.id ?? location.name}>
                  <Td className="font-medium text-fg">{location.name}</Td>
                  <Td>{location.loc_type || location.type || "Unknown type"}</Td>
                  <Td>{location.district || "Unknown district"}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </Panel>
  );
}

function ImportPanel() {
  const queryClient = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<ImportMode>("add");

  const importLocations = useMutation({
    mutationFn: async ({ file, mode }: { file: File; mode: ImportMode }) => {
      const data: unknown = JSON.parse(await file.text());
      return api.post("/admin/location/import", data, { params: { mode } });
    },
    onSuccess: () => {
      toast({ tone: "success", title: "Locations imported" });
      setFile(null);
      if (fileRef.current) fileRef.current.value = "";
      queryClient.invalidateQueries({ queryKey: ["admin-locations"] });
    },
    onError: error => toast({ tone: "danger", title: "Import failed", message: getApiErrorMessage(error) }),
  });
  const run = () => file && importLocations.mutate({ file, mode });

  return (
    <Panel title="Import locations" description="Upload a JSON array of locations.">
      <div className="grid items-end gap-4 md:grid-cols-[minmax(0,1fr)_200px_auto]">
        <Field label="JSON file"><FileInput ref={fileRef} accept=".json" onChange={e => setFile(e.target.files?.[0] || null)} /></Field>
        <Field label="Mode">
          <Select value={mode} onChange={e => setMode(e.target.value as ImportMode)}>
            {(Object.keys(IMPORT_MODES) as ImportMode[]).map(m => <option key={m} value={m}>{IMPORT_MODES[m]}</option>)}
          </Select>
        </Field>
        {mode === "replace" ? (
          <ConfirmButton icon={Upload} disabled={!file} loading={importLocations.isPending} confirmTitle="Replace all locations?"
            confirmDescription="Every existing location is replaced by the file's contents. Sites not in the file are removed along with their contacts."
            confirmLabel="Replace all" onConfirm={run}>Import (replace all)</ConfirmButton>
        ) : (
          <Button variant="primary" icon={Upload} disabled={!file} loading={importLocations.isPending} onClick={run}>Import</Button>
        )}
      </div>
    </Panel>
  );
}

function EditTable({ initial }: { initial: Location[] }) {
  const queryClient = useQueryClient();
  const [rows, setRows] = useState(() => initial.map(location => ({ ...location })));
  const [contactsSite, setContactsSite] = useState<{ id: number; name: string } | null>(null);

  const save = useMutation({
    mutationFn: (data: Location[]) => api.put("/admin/location", data),
    onSuccess: () => {
      toast({ tone: "success", title: "Locations saved" });
      queryClient.invalidateQueries({ queryKey: ["admin-locations"] });
    },
    onError: error => toast({ tone: "danger", title: "Locations not saved", message: getApiErrorMessage(error) }),
  });

  const update = (index: number, field: keyof Location, value: unknown) =>
    setRows(current => current.map((row, i) => i === index ? { ...row, [field]: value } : row));

  return (
    <Panel flush title="Edit locations" description="Adjust names, types, districts, priorities, and coordinates, then save.">
      {rows.length === 0 ? <EmptyState title="No locations loaded yet" description="Import a JSON file to add locations." /> : (
        <>
          <div className="max-h-[560px] overflow-y-auto">
            <Table minWidth={960}>
              <thead className="sticky top-0 z-10 bg-card">
                <tr><Th>Name</Th><Th>Site type</Th><Th>District</Th><Th>Priority</Th><Th>Latitude</Th><Th>Longitude</Th><Th>ID</Th><Th>Contacts</Th></tr>
              </thead>
              <tbody>
                {rows.map((row, index) => (
                  <tr key={row.id ?? index}>
                    <Td className="py-2"><Input aria-label={`Name ${index + 1}`} className="h-8 min-w-36" value={row.name || ""} onChange={e => update(index, "name", e.target.value)} /></Td>
                    <Td className="py-2"><Input aria-label={`Site type ${index + 1}`} className="h-8 min-w-28" value={row.loc_type || ""} onChange={e => update(index, "loc_type", e.target.value)} /></Td>
                    <Td className="py-2"><Input aria-label={`District ${index + 1}`} className="h-8 min-w-28" value={row.district || ""} onChange={e => update(index, "district", e.target.value)} /></Td>
                    <Td className="py-2"><Input aria-label={`Priority ${index + 1}`} className="h-8 w-24" value={row.priority ?? ""} onChange={e => update(index, "priority", e.target.value)} /></Td>
                    <Td className="py-2"><Input aria-label={`Latitude ${index + 1}`} className="h-8 w-28 font-mono" type="number" step="any" value={row.lat ?? ""} onChange={e => update(index, "lat", Number(e.target.value))} /></Td>
                    <Td className="py-2"><Input aria-label={`Longitude ${index + 1}`} className="h-8 w-28 font-mono" type="number" step="any" value={row.lon ?? ""} onChange={e => update(index, "lon", Number(e.target.value))} /></Td>
                    <Td className="py-2 font-mono text-[11px] text-fg-muted">{row.id}</Td>
                    <Td className="py-2">
                      <Button size="sm" icon={Users} disabled={row.id == null} aria-label={`Manage contacts for ${row.name || "site"}`}
                        onClick={() => setContactsSite({ id: Number(row.id), name: String(row.name || "Unnamed site") })}>Manage</Button>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </div>
          <div className="border-t border-line px-5 py-3">
            <Button size="sm" variant="primary" icon={Save} loading={save.isPending} onClick={() => save.mutate(rows)}>Save changes</Button>
          </div>
        </>
      )}
      <SiteContactsDialog site={contactsSite} onClose={() => setContactsSite(null)} />
    </Panel>
  );
}
