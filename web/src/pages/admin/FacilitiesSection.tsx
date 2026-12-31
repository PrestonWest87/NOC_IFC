import { useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ScatterplotLayer } from "@deck.gl/layers";
import type { PickingInfo } from "@deck.gl/core";
import { ArrowDown, ArrowUp, ArrowUpDown, Download, FileDown, MapPin, Plus, RefreshCw, Save, Search, Trash2, Undo2, Upload, Users, X } from "lucide-react";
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
import { cx } from "../../utils/cx";
import { csvSafe, downloadCsv, parseCsvRecords } from "../../utils/csv";
import { SiteContactsDialog } from "./SiteContactsDialog";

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
/** Location CSV columns, in the import's field names; contacts are managed per site and are not included. */
const LOCATION_CSV = ["name", "loc_type", "district", "priority", "lat", "lon"] as const;

/** CSV rows as import objects: blank cells are left out so the server applies its defaults; unknown columns are rejected. */
function locationsFromCsv(text: string) {
  return parseCsvRecords(text).map((row, index) => {
    const unknown = Object.keys(row).filter(key => !(LOCATION_CSV as readonly string[]).includes(key) && key !== "type");
    if (unknown.length) throw new Error(`Unsupported location CSV column(s): ${unknown.join(", ")}. Use ${LOCATION_CSV.join(", ")}.`);
    if (!row.name) throw new Error(`CSV row ${index + 2}: name is required.`);
    return Object.fromEntries(Object.entries(row).filter(([, value]) => value !== ""));
  });
}
const ARKANSAS_VIEW = { latitude: 34.8, longitude: -92.2, zoom: 6, pitch: 0 };

/** Facility map, read-only directory, JSON import, inline edits, and per-site contacts. Edits need Manage Facility Locations. */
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
      <FacilityMap locations={locations} loading={locationsQuery.isLoading} />
      {!canEdit && <Directory locations={locations} />}
      {canEdit && <ImportPanel locations={locations} />}
      {canEdit && locationsQuery.data && <EditTable key={locationsQuery.dataUpdatedAt} initial={locations} />}
    </div>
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
      <div className="relative h-[clamp(320px,55dvh,620px)] w-full">
        {loading ? <Skeleton className="absolute inset-0 rounded-none" /> : sites.length === 0 ? (
          <EmptyState icon={MapPin} title="No mapped sites" description="No facility locations with coordinates are loaded." className="h-full justify-center" />
        ) : (
          <ConusMap
            layers={layers}
            initialViewState={ARKANSAS_VIEW}
            style={{ position: "absolute", inset: 0 }}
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
    <Panel flush title="Facility directory" description="This section is read-only with your current access. Importing or editing locations needs Manage Facility Locations permission.">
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

function ImportPanel({ locations }: { locations: Location[] }) {
  const queryClient = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<ImportMode>("add");

  const importLocations = useMutation({
    mutationFn: async ({ file, mode }: { file: File; mode: ImportMode }) => {
      const text = await file.text();
      const data: unknown = file.name.toLowerCase().endsWith(".csv") ? locationsFromCsv(text) : JSON.parse(text);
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
    <Panel title="Import locations" description={`Upload a CSV (columns ${LOCATION_CSV.join(", ")}; name required) or a JSON array of locations. Rows match existing sites by name.`}
      action={<div className="flex gap-2">
        <Button size="sm" variant="ghost" icon={FileDown} aria-label="Download blank locations CSV template" onClick={() => downloadCsv("locations-template.csv", LOCATION_CSV, [])}>Template</Button>
        <Button size="sm" icon={Download} disabled={!locations.length}
          onClick={() => downloadCsv("locations.csv", LOCATION_CSV, locations.map(site => LOCATION_CSV.map(column => csvSafe(String(site[column] ?? "")))))}>Export CSV</Button>
      </div>}>
      <div className="grid items-end gap-4 md:grid-cols-[minmax(0,1fr)_200px_auto]">
        <Field label="CSV or JSON file"><FileInput ref={fileRef} accept=".csv,.json,text/csv,application/json" onChange={e => setFile(e.target.files?.[0] || null)} /></Field>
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

type SortKey = "name" | "loc_type" | "district" | "priority" | "lat" | "lon" | "id";
const EDIT_COLUMNS: { key: SortKey; label: string }[] = [
  { key: "name", label: "Name" }, { key: "loc_type", label: "Site type" }, { key: "district", label: "District" },
  { key: "priority", label: "Priority" }, { key: "lat", label: "Latitude" }, { key: "lon", label: "Longitude" }, { key: "id", label: "ID" },
];
const NUMERIC_SORT = new Set<SortKey>(["lat", "lon", "id"]);
const text = (value: unknown) => String(value ?? "").trim();
/** Priority as a number ("P1", "1" → 1); blank sorts last. */
/** Mirrors the server's LocationRules so bad cells are flagged before saving. */
function locationErrors(row: Location): Partial<Record<"name" | "lat" | "lon" | "priority", string>> {
  const errors: Partial<Record<"name" | "lat" | "lon" | "priority", string>> = {};
  if (row.id == null) {
    // A new location is inserted only with a name and coordinates (the server checks the same).
    if (!text(row.name).trim()) errors.name = "A new location needs a name.";
    if (row.lat == null) errors.lat = "A new location needs a latitude.";
    if (row.lon == null) errors.lon = "A new location needs a longitude.";
  }
  const lat = row.lat == null ? null : Number(row.lat);
  const lon = row.lon == null ? null : Number(row.lon);
  if (lat != null && !(lat >= -90 && lat <= 90)) errors.lat = "Latitude must be between -90 and 90.";
  if (lon != null && !(lon >= -180 && lon <= 180)) errors.lon = "Longitude must be between -180 and 180.";
  if (text(row.priority).trim() && !/^\s*P[1-5](?![0-9])/i.test(text(row.priority))) errors.priority = "Priority must start with P1 to P5, for example P3 or P3-Moderate.";
  return errors;
}

const priorityRank = (value: unknown) => Number(text(value).match(/\d+/)?.[0] ?? Infinity);

function compareRows(a: Location, b: Location, key: SortKey) {
  if (key === "priority") return priorityRank(a.priority) - priorityRank(b.priority);
  if (NUMERIC_SORT.has(key)) {
    const x = Number(a[key]), y = Number(b[key]);
    const xMissing = a[key] == null || Number.isNaN(x), yMissing = b[key] == null || Number.isNaN(y);
    return xMissing || yMissing ? Number(xMissing) - Number(yMissing) : x - y;
  }
  const x = text(a[key]), y = text(b[key]);
  // Blank values sort after filled ones.
  if (!x || !y) return Number(!x) - Number(!y);
  return x.localeCompare(y, undefined, { numeric: true, sensitivity: "base" });
}

/** Distinct non-blank values of a field, naturally sorted, for a filter menu. */
const distinct = (rows: Location[], field: "loc_type" | "district" | "priority") =>
  [...new Set(rows.map(row => text(row[field])).filter(Boolean))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));

function EditTable({ initial }: { initial: Location[] }) {
  const queryClient = useQueryClient();
  const [rows, setRows] = useState(() => initial.map(location => ({ ...location })));
  const [contactsSite, setContactsSite] = useState<{ id: number; name: string } | null>(null);
  const [search, setSearch] = useState("");
  const [siteType, setSiteType] = useState("");
  const [district, setDistrict] = useState("");
  const [priority, setPriority] = useState("");
  const [coordinates, setCoordinates] = useState<"all" | "missing" | "present">("all");
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: "name", dir: 1 });

  const [removed, setRemoved] = useState<Set<number>>(() => new Set());
  const save = useMutation({
    // `remove=1&remove=2`: the API binds repeated keys, not axios's default `remove[]`.
    mutationFn: (data: { rows: Location[]; remove: number[] }) =>
      api.put("/admin/location", data.rows, { params: { remove: data.remove }, paramsSerializer: { indexes: null } }),
    onSuccess: () => {
      toast({ tone: "success", title: "Locations saved" });
      queryClient.invalidateQueries({ queryKey: ["admin-locations"] });
    },
    onError: error => toast({ tone: "danger", title: "Locations not saved", message: getApiErrorMessage(error) }),
  });

  const update = (index: number, field: keyof Location, value: unknown) =>
    setRows(current => current.map((row, i) => i === index ? { ...row, [field]: value } : row));
  const isChanged = (index: number) => removed.has(index) || JSON.stringify(rows[index]) !== JSON.stringify(initial[index]);
  const changedCount = rows.filter((_row, index) => isChanged(index)).length;
  const errors = useMemo(() => rows.map((row, index) => removed.has(index) ? {} : locationErrors(row)), [rows, removed]);
  const removeIds = [...removed].map(index => rows[index].id).filter((id): id is number => id != null);
  const toggleRemoved = (index: number) => setRemoved(current => {
    const next = new Set(current);
    if (!next.delete(index)) next.add(index);
    return next;
  });
  const addRow = () => {
    clearFilters();
    setSort({ key: "name", dir: 1 });
    setRows(current => [...current, { name: "", loc_type: "", district: "", priority: "", lat: null, lon: null }]);
  };
  const submit = () => {
    const index = errors.findIndex(error => Object.keys(error).length > 0);
    if (index < 0) return save.mutate({ rows: rows.filter((_row, i) => !removed.has(i)), remove: removeIds });
    const row = rows[index];
    toast({ tone: "danger", title: "Locations not saved", message: `Row ${index + 1}${row.name ? ` (${row.name})` : ""}: ${Object.values(errors[index])[0]}` });
  };

  // Indices of the rows to show, in order. Recomputed when the filters or sort change, not on every keystroke, so a
  // row being edited never jumps to a new position or disappears because its new value no longer matches a filter.
  const view = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const shown = rows.map((_row, index) => index).filter(index => {
      const row = rows[index];
      const hasCoordinates = row.lat != null && row.lon != null && !Number.isNaN(Number(row.lat)) && !Number.isNaN(Number(row.lon));
      return (!needle || [row.name, row.loc_type, row.district, row.priority, row.id].some(value => text(value).toLowerCase().includes(needle)))
        && (!siteType || text(row.loc_type) === siteType)
        && (!district || text(row.district) === district)
        && (!priority || text(row.priority) === priority)
        && (coordinates === "all" || (coordinates === "present") === hasCoordinates);
    });
    const isNew = (index: number) => (rows[index].id == null ? 0 : 1);
    return shown.sort((a, b) => isNew(a) - isNew(b) || compareRows(rows[a], rows[b], sort.key) * sort.dir || a - b);
  }, [search, siteType, district, priority, coordinates, sort, rows.length]);

  const filtered = Boolean(search || siteType || district || priority || coordinates !== "all");
  const clearFilters = () => { setSearch(""); setSiteType(""); setDistrict(""); setPriority(""); setCoordinates("all"); };
  const toggleSort = (key: SortKey) => setSort(current => current.key === key ? { key, dir: current.dir === 1 ? -1 : 1 } : { key, dir: 1 });

  return (
    <Panel flush title="Edit locations" description="Add, remove, or adjust locations, then save. New rows sort to the top. Select a column heading to sort.">
      {rows.length === 0 ? <EmptyState title="No locations loaded yet" description="Add a location here, or import a CSV or JSON file." action={<Button size="sm" icon={Plus} onClick={addRow}>Add location</Button>} /> : (
        <>
          <div className="grid gap-3 border-b border-line px-5 py-3">
            <div className="flex flex-wrap items-end gap-2">
              <label className="relative w-full sm:w-64">
                <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
                <Input type="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search name, type, district, ID" aria-label="Search locations" className="pl-9" />
              </label>
              <Select aria-label="Filter by site type" value={siteType} onChange={e => setSiteType(e.target.value)} className="w-40">
                <option value="">All site types</option>
                {distinct(rows, "loc_type").map(value => <option key={value}>{value}</option>)}
              </Select>
              <Select aria-label="Filter by district" value={district} onChange={e => setDistrict(e.target.value)} className="w-40">
                <option value="">All districts</option>
                {distinct(rows, "district").map(value => <option key={value}>{value}</option>)}
              </Select>
              <Select aria-label="Filter by priority" value={priority} onChange={e => setPriority(e.target.value)} className="w-36">
                <option value="">All priorities</option>
                {distinct(rows, "priority").map(value => <option key={value}>{value}</option>)}
              </Select>
              <Select aria-label="Filter by coordinates" value={coordinates} onChange={e => setCoordinates(e.target.value as typeof coordinates)} className="w-44">
                <option value="all">Any coordinates</option>
                <option value="missing">Missing coordinates</option>
                <option value="present">Has coordinates</option>
              </Select>
              {filtered && <Button size="sm" variant="ghost" icon={X} onClick={clearFilters}>Clear filters</Button>}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] text-fg-muted" role="status">Showing {view.length} of {rows.length}</span>
              {changedCount > 0 && <Badge tone="warning">{changedCount} unsaved</Badge>}
              <div className="ml-auto flex gap-2">
                <Button size="sm" icon={Plus} onClick={addRow}>Add location</Button>
                <Button size="sm" variant="ghost" icon={Undo2} disabled={changedCount === 0 || save.isPending}
                  onClick={() => { setRows(initial.map(location => ({ ...location }))); setRemoved(new Set()); }}>Revert</Button>
                {removeIds.length > 0
                  ? <ConfirmButton size="sm" variant="danger" icon={Save} loading={save.isPending} onConfirm={submit}
                    confirmTitle={`Delete ${removeIds.length} ${removeIds.length === 1 ? "location" : "locations"}?`} confirmLabel="Save and delete"
                    confirmDescription="Saving deletes the removed locations and their contacts. Equipment and techs at them return to the home base. This cannot be undone.">Save changes</ConfirmButton>
                  : <Button size="sm" variant="primary" icon={Save} loading={save.isPending} disabled={changedCount === 0} onClick={submit}>Save changes</Button>}
              </div>
            </div>
          </div>
          <div className="max-h-[620px] overflow-y-auto">
            <Table minWidth={960}>
              <thead className="sticky top-0 z-10 bg-card">
                <tr>
                  {EDIT_COLUMNS.map(column => (
                    <th key={column.key} aria-sort={sort.key === column.key ? (sort.dir === 1 ? "ascending" : "descending") : "none"}
                      className="p-0 text-[10px] font-medium tracking-[.08em] text-fg-muted">
                      <button type="button" onClick={() => toggleSort(column.key)}
                        className={cx("inline-flex w-full items-center gap-1 px-5 py-3 text-left uppercase hover:text-fg", sort.key === column.key && "text-fg")}>
                        {column.label}
                        {sort.key === column.key
                          ? (sort.dir === 1 ? <ArrowUp className="size-3" aria-hidden /> : <ArrowDown className="size-3" aria-hidden />)
                          : <ArrowUpDown className="size-3 opacity-40" aria-hidden />}
                      </button>
                    </th>
                  ))}
                  <Th>Contacts</Th>
                  <Th><span className="sr-only">Remove</span></Th>
                </tr>
              </thead>
              <tbody>
                {view.length === 0 && (
                  <tr><Td colSpan={EDIT_COLUMNS.length + 2} className="py-8 text-center text-fg-muted">No locations match these filters.</Td></tr>
                )}
                {view.map(index => {
                  const row = rows[index];
                  const coordinate = (value: string) => value === "" ? null : Number(value);
                  return (
                    <tr key={row.id ?? `new-${index}`} className={cx(isChanged(index) && "bg-accent-yellow/5", removed.has(index) && "opacity-50 [&_input]:line-through")}>
                      <Td className={cx("py-2", isChanged(index) && "shadow-[inset_2px_0_0_var(--accent-yellow)]")}>
                        <Input aria-label={`Name ${index + 1}`} className="h-8 min-w-56" invalid={Boolean(errors[index].name)} title={errors[index].name} placeholder={row.id == null ? "New location name" : undefined} value={row.name || ""} onChange={e => update(index, "name", e.target.value)} />
                      </Td>
                      <Td className="py-2"><Input aria-label={`Site type ${index + 1}`} className="h-8 min-w-28" value={row.loc_type || ""} onChange={e => update(index, "loc_type", e.target.value)} /></Td>
                      <Td className="py-2"><Input aria-label={`District ${index + 1}`} className="h-8 min-w-28" value={row.district || ""} onChange={e => update(index, "district", e.target.value)} /></Td>
                      <Td className="py-2"><Input aria-label={`Priority ${index + 1}`} className="h-8 w-24" invalid={Boolean(errors[index].priority)} title={errors[index].priority} value={row.priority ?? ""} onChange={e => update(index, "priority", e.target.value)} /></Td>
                      <Td className="py-2"><Input aria-label={`Latitude ${index + 1}`} className="h-8 w-28 font-mono" invalid={Boolean(errors[index].lat)} title={errors[index].lat} type="number" step="any" value={row.lat ?? ""} onChange={e => update(index, "lat", coordinate(e.target.value))} /></Td>
                      <Td className="py-2"><Input aria-label={`Longitude ${index + 1}`} className="h-8 w-28 font-mono" invalid={Boolean(errors[index].lon)} title={errors[index].lon} type="number" step="any" value={row.lon ?? ""} onChange={e => update(index, "lon", coordinate(e.target.value))} /></Td>
                      <Td className="py-2 font-mono text-[11px] text-fg-muted">{row.id}</Td>
                      <Td className="py-2">
                        <Button size="sm" icon={Users} disabled={row.id == null} aria-label={`Manage contacts for ${row.name || "site"}`}
                          onClick={() => setContactsSite({ id: Number(row.id), name: String(row.name || "Unnamed site") })}>Manage</Button>
                      </Td>
                      <Td className="py-2">
                        {removed.has(index)
                          ? <Button size="icon-sm" variant="ghost" icon={Undo2} aria-label={`Keep ${row.name || "this location"}`} onClick={() => toggleRemoved(index)} />
                          : <Button size="icon-sm" variant="ghost" icon={Trash2} aria-label={`Remove ${row.name || "this location"}`} onClick={() => toggleRemoved(index)} />}
                      </Td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
          </div>
        </>
      )}
      <SiteContactsDialog site={contactsSite} onClose={() => setContactsSite(null)} />
    </Panel>
  );
}
